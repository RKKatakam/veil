
#[allow(dead_code)]
#[path = "../examples/wasm_smoke.rs"]
mod wasm_smoke;

use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use veil_core::{
    clock,
    fsck::{fsck, Severity},
    gc::{gc, GcOptions},
    lock::RepoLock,
    tree::lookup,
    Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath, VeilError,
};

static CLOCK: Mutex<()> = Mutex::new(());

fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

fn fixtures() -> &'static Path {
    Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures"))
}

fn load_dir(from: &Path) -> Arc<MemoryBackend> {
    fn walk(root: &Path, dir: &Path, into: &MemoryBackend) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let path = e.path();
            if e.file_type().unwrap().is_dir() {
                walk(root, &path, into);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_str().unwrap().replace('\\', "/");
                into.write(&p(&rel), &std::fs::read(&path).unwrap()).unwrap();
            }
        }
    }
    let fs = Arc::new(MemoryBackend::new());
    walk(from, from, &fs);
    fs
}

fn read_at(repo: &Repo, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    let tree = repo.snapshot(rev).unwrap().tree;
    let e = lookup(repo.store(), &tree, &p(path)).unwrap()?;
    repo.store().read_entry(&e).ok()
}

fn pack_entry_kinds(fs: &MemoryBackend) -> [usize; 3] {
    let mut kinds = [0; 3];
    let dir = p(".veil/objects/pack");
    for e in fs.list_dir(&dir).unwrap() {
        let Some(stem) = e.name.strip_suffix(".idx") else { continue };
        let idx = fs.read(&dir.join(&e.name)).unwrap();
        let pack = fs.read(&dir.join(&format!("{stem}.pack"))).unwrap();
        let count = u32::from_le_bytes(idx[8..12].try_into().unwrap()) as usize;
        let offsets = 12 + 256 * 4 + count * 32;
        for i in 0..count {
            let at = offsets + i * 8;
            let off = u64::from_le_bytes(idx[at..at + 8].try_into().unwrap()) as usize;
            kinds[pack[off] as usize] += 1;
        }
    }
    kinds
}

#[test]
fn the_smoke_scenario_runs() {
    let _c = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    clock::set_clock(Arc::new(|| 1_750_000_000_000i64));
    let report = wasm_smoke::smoke();
    clock::reset_clock();
    let report = report.unwrap_or_else(|e| panic!("{e}"));
    for step in ["init:", "read back:", "log:", "diff:", "seal:", "merge:", "pull:", "gc:"] {
        assert!(report.contains(step), "{step} missing from:\n{report}");
    }
    if !cfg!(feature = "zstd") {
        assert!(report.contains("0 compressed, 0 deltas"), "{report}");
    }
}

#[test]
fn repositories_written_by_native_vl_read_and_verify() {
    for format in [veil_core::repo::REPO_FORMAT] {
        let set = fixtures().join(format!("format-{format}"));
        let fs = load_dir(&set.join("alice"));
        let kinds = pack_entry_kinds(&fs);
        assert!(kinds[1] > 0 && kinds[2] > 0, "format {format}: the fixture has compressed and delta entries: {kinds:?}");
        let id = Identity::from_json(&std::fs::read_to_string(set.join("home-alice/identity.json")).unwrap()).unwrap();
        let repo = Repo::open(fs.clone(), Some(id.clone()), "alice").unwrap();
        assert_eq!(repo.format(), format);
        assert!(repo.store().verify_packs().unwrap().is_empty(), "format {format}");
        let main = repo.view().tags["main"].target;
        assert_eq!(read_at(&repo, &main, "README.md").as_deref(), Some(&b"Fixture project\n"[..]));
        assert!(String::from_utf8(read_at(&repo, &main, "docs/big.txt").unwrap()).is_ok());
        assert_eq!(
            read_at(&repo, &main, "secrets/.env.notes").as_deref(),
            Some(&b"team-only notes v2\n"[..]),
            "format {format}: sealed content unseals"
        );
        for oid in repo.store().list_objects().unwrap() {
            repo.store().get_raw(&oid).unwrap_or_else(|e| panic!("format {format}: {}: {e}", oid.short()));
        }
        let report = fsck(fs, Some(id)).unwrap();
        let bad: Vec<String> = report
            .findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::Corrupt | Severity::Warning))
            .map(|f| f.to_string())
            .collect();
        assert!(bad.is_empty(), "format {format}: fsck: {bad:#?}");
    }
}

#[test]
fn the_installed_clock_stamps_snapshots_and_operations() {
    let _c = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    let t = 1_234_567_890_123i64;
    clock::set_clock(Arc::new(move || t));
    assert!(clock::clock_installed());
    let fs = Arc::new(MemoryBackend::new());
    let mut repo = Repo::init(fs.clone(), Some(Identity::generate("t")), "t").unwrap();
    fs.write(&p("a.txt"), b"a\n").unwrap();
    let wc = repo.snapshot_workspace("default", &*fs).unwrap().snapshot;
    let snap_ts = repo.snapshot(&wc).unwrap().timestamp;
    let op_ts = repo.op_log(1).unwrap()[0].1.timestamp;
    clock::reset_clock();
    assert_eq!(snap_ts, t);
    assert_eq!(op_ts, t + 1);
    assert!(!clock::clock_installed());
}

#[test]
fn gc_packs_read_back_after_reopening() {
    let fs = Arc::new(MemoryBackend::new());
    let mut repo = Repo::init(fs.clone(), Some(Identity::generate("g")), "g").unwrap();
    let mut text = String::new();
    for i in 0..5 {
        for j in 0..200 {
            text.push_str(&format!("line {j} of version {i}\n"));
        }
        fs.write(&p("big.txt"), text.as_bytes()).unwrap();
        repo.snapshot_workspace("default", &*fs).unwrap();
        repo.commit_working_copy("default", &format!("v{i}")).unwrap();
    }
    let opts = GcOptions {
        grace: Duration::ZERO,
        ..GcOptions::default()
    };
    let report = gc(&mut repo, &opts).unwrap();
    if cfg!(feature = "zstd") {
        assert!(report.pack_stats.compressed + report.pack_stats.deltas > 0, "{:?}", report.pack_stats);
    } else {
        assert_eq!(report.pack_stats.stored, report.pack_stats.objects, "{:?}", report.pack_stats);
        assert_eq!(pack_entry_kinds(&fs)[1..], [0, 0]);
    }
    let id = repo.identity().cloned();
    drop(repo);
    let repo = Repo::open(fs.clone(), id, "g").unwrap();
    assert!(repo.store().verify_packs().unwrap().is_empty());
    let wc = repo.workspace_wc("default").unwrap();
    let parent = repo.snapshot(&wc).unwrap().parents[0];
    assert_eq!(read_at(&repo, &parent, "big.txt").unwrap(), text.as_bytes());
    let mut repo = repo;
    gc(&mut repo, &opts).unwrap();
    assert_eq!(read_at(&repo, &parent, "big.txt").unwrap(), text.as_bytes());
}

#[cfg(not(feature = "os"))]
#[test]
fn without_os_locks_fail_fast_reclaim_leaks_and_never_rob_others() {
    use veil_core::lock::LOCK_PATH;
    let fs: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
    let held = RepoLock::acquire(fs.clone()).unwrap();
    let raw = fs.read(&p(LOCK_PATH)).unwrap();
    let text = String::from_utf8(raw.clone()).unwrap();
    assert!(text.contains("\"host\":\"instance-"), "{text}");
    assert!(text.contains("\"pid\":0"), "{text}");
    let started = std::time::Instant::now();
    match RepoLock::acquire(fs.clone()) {
        Err(VeilError::Locked(_)) => {}
        other => panic!("expected Locked, got {other:?}"),
    }
    assert!(started.elapsed() < Duration::from_secs(2));

    drop(held);
    fs.write(&p(LOCK_PATH), &raw).unwrap();
    let again = RepoLock::acquire(fs.clone()).expect("a leaked lock of this instance is reclaimed");
    drop(again);

    let foreign = text.replacen("\"host\":\"instance-", "\"host\":\"instance-other", 1);
    fs.write(&p(LOCK_PATH), foreign.as_bytes()).unwrap();
    assert!(matches!(RepoLock::acquire(fs.clone()), Err(VeilError::Locked(_))));
    assert_eq!(fs.read(&p(LOCK_PATH)).unwrap(), foreign.as_bytes(), "left alone");
}

#[cfg(feature = "os")]
#[test]
fn with_os_a_held_lock_is_waited_for() {
    let fs: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
    let _held = RepoLock::acquire(fs.clone()).unwrap();
    let opts = veil_core::lock::LockOptions {
        wait: Duration::from_millis(200),
        ..Default::default()
    };
    let started = std::time::Instant::now();
    assert!(matches!(RepoLock::acquire_with(fs.clone(), &opts), Err(VeilError::Locked(_))));
    assert!(started.elapsed() >= Duration::from_millis(200));
}

#[test]
fn a_repository_for_native_vl() {
    let fs = Arc::new(MemoryBackend::new());
    let id = Identity::generate("alice");
    let mut repo = Repo::init(fs.clone(), Some(id.clone()), "alice").unwrap();
    fs.write(&p(".veilpolicy"), b"secrets/ cloak team\n").unwrap();
    fs.write(&p("secrets/.env.plan"), b"team-only plan\n").unwrap();
    fs.write(&p("README.md"), b"written without an operating system\n").unwrap();
    repo.snapshot_workspace("default", &*fs).unwrap();
    let (first, _) = repo.commit_working_copy("default", "portable: first").unwrap();
    let ws = repo.ephemeral_workspace(first).unwrap();
    ws.write("src/lib.rs", "pub fn portable() {}\n").unwrap();
    let (side, _) = repo.commit_ephemeral(&ws, "portable: side").unwrap();
    let wc = repo.workspace_wc("default").unwrap();
    repo.merge("default", wc, vec![side], "portable: merge", None).unwrap();
    gc(
        &mut repo,
        &GcOptions {
            grace: Duration::ZERO,
            ..GcOptions::default()
        },
    )
    .unwrap();
    fs.write(&p("src/lib.rs"), b"pub fn portable() {}\n").unwrap();
    fs.write(&p("NOTES.txt"), b"after gc\n").unwrap();
    repo.snapshot_workspace("default", &*fs).unwrap();
    repo.commit_working_copy("default", "portable: after gc").unwrap();
    assert!(repo.store().stats().unwrap().packs >= 1);
    drop(repo);

    let Some(dir) = std::env::var_os("VEIL_PORTABLE_EXPORT") else { return };
    let dir = Path::new(&dir);
    fn export(fs: &MemoryBackend, from: &VPath, to: &Path) {
        for e in fs.list_dir(from).unwrap() {
            let child = from.join(&e.name);
            let path = to.join(&e.name);
            match e.kind {
                veil_core::vfs::NodeKind::Dir => {
                    std::fs::create_dir_all(&path).unwrap();
                    export(fs, &child, &path);
                }
                veil_core::vfs::NodeKind::File => std::fs::write(&path, fs.read(&child).unwrap()).unwrap(),
                veil_core::vfs::NodeKind::Symlink => {}
            }
        }
    }
    std::fs::create_dir_all(dir.join("repo")).unwrap();
    std::fs::create_dir_all(dir.join("home")).unwrap();
    export(&fs, &VPath::root(), &dir.join("repo"));
    std::fs::write(dir.join("home/identity.json"), id.to_json()).unwrap();
}

#[test]
fn compressed_objects_from_the_server_decode() {
    use veil_core::hub::encoding;
    let raw = [&b"veil:blob\n"[..], &b"portable ".repeat(40)].concat();
    let id = ObjectId::hash(&raw);
    let enc = [
        &[encoding::ZSTD][..],
        &[
            0x28, 0xb5, 0x2f, 0xfd, 0x64, 0x72, 0x00, 0xd5, 0x00, 0x00, 0x98, 0x76, 0x65, 0x69, 0x6c, 0x3a, 0x62, 0x6c, 0x6f, 0x62, 0x0a,
            0x70, 0x6f, 0x72, 0x74, 0x61, 0x62, 0x6c, 0x65, 0x20, 0x01, 0x00, 0xb9, 0xa8, 0x96, 0x30, 0x0c, 0xca, 0xa2, 0xb4,
        ],
    ]
    .concat();
    assert_eq!(&*encoding::decode(&id, &enc, 1 << 20).unwrap(), &raw[..]);
    assert!(encoding::decode(&id, &enc, raw.len() as u64 - 1).is_err());
    assert!(encoding::decode(&ObjectId::hash(b"veil:blob\n"), &enc, 1 << 20).is_err());
    assert_eq!(&*encoding::decode(&id, &raw, 1 << 20).unwrap(), &raw[..]);
    assert_eq!(&*encoding::decode(&id, &encoding::encode(&raw), 1 << 20).unwrap(), &raw[..]);
}



#[test]
fn web_client_portable_helpers_have_no_secret_decryption_and_verify_signatures() {
    use veil_core::{
        crypto::Envelope,
        hub::{
            grant::{Grant, GrantBody},
            project::empty_tree_id,
            web::{
                classify_file_meta, diff_text_bounded, inspect_object_no_secrets, seal_new_browser_device, verify_grant_token,
                WebFileState, WebObjectSummary,
            },
        },
        identity::SeedSigner,
        object::{Object, Snapshot},
    };

    let _c = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    clock::set_clock(Arc::new(|| 1_750_000_000_000i64));
    let alice = Identity::generate("alice");

    let marker = b"PORTABLE_WEB_SECRET_CANARY_99887766";
    let env = Envelope::seal_deterministic(&[9u8; 32], "team#0102030405060708", marker).unwrap();
    let raw_sealed = Object::Sealed(env).encode();
    let summary = inspect_object_no_secrets(&raw_sealed).unwrap();
    assert_eq!(summary, WebObjectSummary::Sealed);
    let json = serde_json::to_string(&summary).unwrap();
    assert!(!json.contains("PORTABLE_WEB_SECRET_CANARY_99887766"));
    assert_eq!(classify_file_meta(r#"{"sealed":true,"encoding":"object","kind":"file"}"#).unwrap(), WebFileState::Sealed);
    assert_eq!(classify_file_meta(r#"{"sealed":false,"encoding":"object","kind":"file"}"#).unwrap(), WebFileState::Sealed);

    let mut snap = Snapshot::root(empty_tree_id());
    snap.author = "alice".into();
    snap.timestamp = 1_750_000_000_000;
    snap.sign(&alice);
    let raw_snap = Object::Snapshot(snap.clone()).encode();
    match inspect_object_no_secrets(&raw_snap).unwrap() {
        WebObjectSummary::Snapshot { signature_valid, .. } => assert_eq!(signature_valid, Some(true)),
        other => panic!("expected Snapshot summary, got {other:?}"),
    }
    let mut tampered = snap;
    tampered.author = "mallory".into();
    let raw_tampered = Object::Snapshot(tampered).encode();
    match inspect_object_no_secrets(&raw_tampered).unwrap() {
        WebObjectSummary::Snapshot { signature_valid, .. } => assert_eq!(signature_valid, Some(false)),
        other => panic!("expected Snapshot summary, got {other:?}"),
    }

    let signer = SeedSigner::from_seed(&[3u8; 32]);
    let grant = Grant::issue(
        &signer,
        &GrantBody {
            project: "acme".into(),
            device: Some(alice.verifying_hex()),
            root: empty_tree_id(),
            epoch: 1,
            person_epoch: 2,
            expires: 2_000_000_000_000,
        },
    );
    assert!(verify_grant_token(&grant, &signer.verifying_hex(), 1_750_000_000_000).is_some());
    assert!(verify_grant_token(&grant, &signer.verifying_hex(), 2_000_000_000_000).is_none());

    let diff = diff_text_bounded("line 1\nold\n", "line 1\nnew\n", 1024);
    assert!(!diff.binary && !diff.too_large);
    assert_eq!(diff.hunks.len(), 1);
    assert!(diff_text_bounded("a\0b", "a\0c", 1024).binary);
    assert!(diff_text_bounded("1234567890", "1234567899", 4).too_large);

    let bundle = seal_new_browser_device("alice", "cred-portable-1", &[0x33; 32]).unwrap();
    assert!(bundle.public_identity.starts_with("veil1"));
    assert_ne!(bundle.signing_key, alice.verifying_hex());
    assert!(!bundle.sealed_identity_hex.contains("signing_seed"));
    clock::reset_clock();
}

#[test]
fn web_browser_device_prf_sealing_and_worker_secret_decryption() {
    use std::collections::BTreeMap;
    use veil_core::{
        crypto::Envelope,
        hub::{
            access::AccessPolicy,
            web::seal_new_browser_device,
            web_secrets::{open_secret_in_worker, verify_sealed_browser_device},
        },
        keychain::{project_fingerprint, Keychain},
        object::Object,
        policy::rule_scope,
        vfs::MemoryBackend,
        ObjectId,
    };

    let _c = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    clock::set_clock(Arc::new(|| 1_750_000_000_000i64));

    let bob_vl = Identity::generate("bob");
    let prf = [0xa5u8; 32];
    let cred_id = "cred-bob-passkey-1";
    let browser = seal_new_browser_device("bob", cred_id, &prf).unwrap();
    assert_ne!(browser.signing_key, bob_vl.verifying_hex(), "browser device must never copy vl keys");
    assert_ne!(browser.member_id, bob_vl.public_hex());

    let verified = verify_sealed_browser_device(cred_id, &prf, &browser.sealed_identity_hex).unwrap();
    assert_eq!(verified.public_identity, browser.public_identity);
    assert_eq!(verified.fingerprint, browser.fingerprint);
    assert!(verify_sealed_browser_device(cred_id, &[0x11; 32], &browser.sealed_identity_hex).is_err());
    assert!(verify_sealed_browser_device("other-cred", &prf, &browser.sealed_identity_hex).is_err());

    let admin = Identity::generate("alice");
    let backend = Arc::new(MemoryBackend::new());
    let kc = Keychain::new(backend, Some(admin), "repo-portable-s26".into());
    kc.set_format(8);
    kc.create_scope("team").unwrap();
    let team_ring = kc.load_ring("team").unwrap().unwrap();
    let proj_id = team_ring.verify().unwrap().project.unwrap();
    let proj_fp = project_fingerprint(&proj_id);

    let access = AccessPolicy::parse("billing/ finance\ninfra/ ops\n");
    let billing_scope = rule_scope(&access, "billing");
    let infra_scope = rule_scope(&access, "infra");
    kc.create_scope(&billing_scope).unwrap();
    kc.create_scope(&infra_scope).unwrap();

    kc.grant(&billing_scope, &browser.public_identity, "bob").unwrap();

    let (bill_label_g0, bill_key_g0) = kc.sealing_key(&billing_scope).unwrap();
    let bill_blob_g0 = Object::Blob(b"STRIPE_KEY=sk_live_portable_g0\n".to_vec()).encode();
    let bill_env_g0 = Envelope::seal_deterministic(&bill_key_g0, &bill_label_g0, &bill_blob_g0).unwrap();
    let bill_raw_g0 = Object::Sealed(bill_env_g0).encode();
    let bill_oid_g0 = ObjectId::hash(&bill_raw_g0).hex();

    kc.rotate(&billing_scope).unwrap();
    let (bill_label_g1, bill_key_g1) = kc.sealing_key(&billing_scope).unwrap();
    let bill_blob_g1 = Object::Blob(b"STRIPE_KEY=sk_live_portable_g1\n".to_vec()).encode();
    let bill_env_g1 = Envelope::seal_deterministic(&bill_key_g1, &bill_label_g1, &bill_blob_g1).unwrap();
    let bill_raw_g1 = Object::Sealed(bill_env_g1).encode();
    let bill_oid_g1 = ObjectId::hash(&bill_raw_g1).hex();

    let (infra_label, infra_key) = kc.sealing_key(&infra_scope).unwrap();
    let infra_blob = Object::Blob(b"ROOT_KEY=secret\n".to_vec()).encode();
    let infra_raw = Object::Sealed(Envelope::seal_deterministic(&infra_key, &infra_label, &infra_blob).unwrap()).encode();
    let infra_oid = ObjectId::hash(&infra_raw).hex();

    let billing_ring = kc.load_ring(&billing_scope).unwrap().unwrap();
    let mut rings = BTreeMap::new();
    rings.insert(billing_scope.clone(), serde_json::to_string(&billing_ring).unwrap());
    let rings_json = serde_json::to_string(&rings).unwrap();

    let opened_g0 = open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        &rings_json,
        Some(&proj_fp),
        Some(&bill_oid_g0),
        &bill_raw_g0,
    )
    .unwrap();
    assert_eq!(opened_g0.text.as_deref(), Some("STRIPE_KEY=sk_live_portable_g0\n"));

    let opened_g1 = open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        &rings_json,
        Some(&proj_fp),
        Some(&bill_oid_g1),
        &bill_raw_g1,
    )
    .unwrap();
    assert_eq!(opened_g1.text.as_deref(), Some("STRIPE_KEY=sk_live_portable_g1\n"));

    assert!(open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        &rings_json,
        Some(&proj_fp),
        Some(&infra_oid),
        &infra_raw,
    )
    .is_err());
    assert!(open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        &rings_json,
        Some("1111-2222-3333-4444-5555"),
        Some(&bill_oid_g1),
        &bill_raw_g1,
    )
    .is_err());
    let vault_forged = Object::Sealed(Envelope::seal_random(&bill_key_g1, &format!("vault:{bill_label_g1}"), &Object::Blob(b"forged".to_vec()).encode()).unwrap()).encode();
    let vault_oid = ObjectId::hash(&vault_forged).hex();
    assert!(open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        &rings_json,
        Some(&proj_fp),
        Some(&vault_oid),
        &vault_forged,
    )
    .is_err());

    kc.revoke(&billing_scope, &browser.public_identity).unwrap();
    let (bill_label_g2, bill_key_g2) = kc.sealing_key(&billing_scope).unwrap();
    let bill_blob_g2 = Object::Blob(b"STRIPE_KEY=post_revoke\n".to_vec()).encode();
    let bill_raw_g2 = Object::Sealed(
        Envelope::seal_deterministic(&bill_key_g2, &bill_label_g2, &bill_blob_g2).unwrap(),
    )
    .encode();
    let bill_oid_g2 = ObjectId::hash(&bill_raw_g2).hex();
    let revoked_ring = kc.load_ring(&billing_scope).unwrap().unwrap();
    let mut rev_rings = BTreeMap::new();
    rev_rings.insert(billing_scope, serde_json::to_string(&revoked_ring).unwrap());
    let rev_rings_json = serde_json::to_string(&rev_rings).unwrap();
    assert!(open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        &rev_rings_json,
        Some(&proj_fp),
        Some(&bill_oid_g2),
        &bill_raw_g2,
    )
    .is_err());
    assert!(open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        &rev_rings_json,
        Some(&proj_fp),
        Some(&bill_oid_g1),
        &bill_raw_g1,
    )
    .is_err());
    assert!(open_secret_in_worker(
        cred_id,
        &prf,
        &browser.sealed_identity_hex,
        "{}",
        Some(&proj_fp),
        Some(&bill_oid_g1),
        &bill_raw_g1,
    )
    .is_err());

    clock::reset_clock();
}

#[test]
fn web_browser_device_sealing_is_authenticated_randomised_and_domain_separated() {
    use veil_core::{
        crypto::{domains, Envelope, Suite},
        hub::{
            web::{browser_device_label, seal_new_browser_device},
            web_secrets::{open_secret_in_worker, verify_sealed_browser_device},
        },
        object::Object,
    };

    let _c = CLOCK.lock().unwrap_or_else(|e| e.into_inner());
    let prf = [0x3cu8; 32];
    let cred = "cred-rv-s26";
    let a = seal_new_browser_device("carol", cred, &prf).unwrap();
    let b = seal_new_browser_device("carol", cred, &prf).unwrap();
    assert_eq!(verify_sealed_browser_device(cred, &prf, &a.sealed_identity_hex).unwrap().public_identity, a.public_identity);
    assert_eq!(verify_sealed_browser_device(cred, &prf, &b.sealed_identity_hex).unwrap().public_identity, b.public_identity);

    assert_ne!(a.public_identity, b.public_identity);
    let raw_a = hex::decode(&a.sealed_identity_hex).unwrap();
    let raw_b = hex::decode(&b.sealed_identity_hex).unwrap();
    let (env_a, env_b) = (Envelope::from_bytes(&raw_a).unwrap(), Envelope::from_bytes(&raw_b).unwrap());
    let nonce = |e: &Envelope| match e.suite {
        Suite::XChaCha20Poly1305 { nonce } => nonce,
        _ => panic!("the browser device is sealed with XChaCha20-Poly1305"),
    };
    assert_ne!(nonce(&env_a), nonce(&env_b), "a nonce was used twice under one key");
    assert_eq!(env_a.scope, browser_device_label(cred).unwrap());
    assert!(env_a.scope.starts_with(domains::WEB_DEVICE_IDENTITY_LABEL_PREFIX));

    for needle in ["signing_seed", "secret", "carol", &a.signing_key, &a.member_id["veil1".len()..]] {
        assert!(!raw_a.windows(needle.len()).any(|w| w == needle.as_bytes()), "the sealed record shows '{needle}'");
    }

    for at in [0, 1, 2, raw_a.len() / 2, raw_a.len() - 1] {
        let mut bad = raw_a.clone();
        bad[at] ^= 0x01;
        assert!(verify_sealed_browser_device(cred, &prf, &hex::encode(&bad)).is_err(), "byte {at} changed and the record opened");
    }
    assert!(verify_sealed_browser_device(cred, &prf, &hex::encode(&raw_a[..raw_a.len() - 1])).is_err());
    assert!(verify_sealed_browser_device(cred, &prf, "").is_err());
    let mut moved = Envelope::from_bytes(&raw_a).unwrap();
    moved.scope = browser_device_label("another-cred").unwrap();
    assert!(verify_sealed_browser_device("another-cred", &prf, &hex::encode(moved.to_bytes())).is_err());
    let mut near = prf;
    near[31] ^= 1;
    assert!(verify_sealed_browser_device(cred, &near, &a.sealed_identity_hex).is_err());

    let label = browser_device_label(cred).unwrap();
    let plain = Identity::generate("carol").to_json();
    let raw_key = Envelope::seal_random(&prf, &label, plain.as_bytes()).unwrap();
    assert!(verify_sealed_browser_device(cred, &prf, &hex::encode(raw_key.to_bytes())).is_err());
    let other = blake3::derive_key(domains::HUB_WEB_SESSION, &prf);
    let other_domain = Envelope::seal_random(&other, &label, plain.as_bytes()).unwrap();
    assert!(verify_sealed_browser_device(cred, &prf, &hex::encode(other_domain.to_bytes())).is_err());
    let right = blake3::derive_key(domains::HUB_WEB_PRF_KEY, &prf);
    let same_domain = Envelope::seal_random(&right, &label, plain.as_bytes()).unwrap();
    assert!(verify_sealed_browser_device(cred, &prf, &hex::encode(same_domain.to_bytes())).is_ok(), "the documented derivation");

    let as_file = Object::Sealed(Envelope::from_bytes(&raw_a).unwrap()).encode();
    let refused = open_secret_in_worker(cred, &prf, &a.sealed_identity_hex, "{}", None, None, &as_file).unwrap_err();
    assert!(matches!(refused, VeilError::Policy(_)), "{refused:?}");
}
