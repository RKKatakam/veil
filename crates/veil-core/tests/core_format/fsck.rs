
use std::sync::Arc;

use veil_core::{
    commands::EmbargoSpec,
    fsck::{fsck, fsck_repo, FsckReport, Severity},
    object::TreeEntry,
    tree::lookup, Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath,
};

const WS: &str = "default";

fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

struct Fixture {
    repo: Repo,
    fs: Arc<MemoryBackend>,
    _id: Identity,
    main: ObjectId,
}

fn fixture() -> Fixture {
    let fs = Arc::new(MemoryBackend::new());
    let id = Identity::generate("alice");
    let mut repo = Repo::init(fs.clone(), Some(id.clone()), "alice").unwrap();
    fs.write(&p(".veilpolicy"), b"secrets/ cloak team\n").unwrap();
    fs.write(&p("src/lib.rs"), b"pub fn f() {}\n").unwrap();
    fs.write(&p("secrets/.env.db"), b"password: hunter2\n").unwrap();
    repo.snapshot_workspace(WS, &*fs).unwrap();
    let (v1, _) = repo.commit_working_copy(WS, "v1").unwrap();
    repo.describe(v1, "v1, reworded").unwrap();
    let v1 = repo.snapshot(&repo.workspace_wc(WS).unwrap()).unwrap().parents[0];
    repo.set_tag("main", v1, false).unwrap();
    let ws = repo.ephemeral_workspace(v1).unwrap();
    ws.write("src/lib.rs", "pub fn f() { fixed() }\n").unwrap();
    let (fix, _) = repo.commit_ephemeral(&ws, "fix").unwrap();
    let m = repo
        .merge(
            WS,
            v1,
            vec![fix],
            "embargoed fix",
            Some(EmbargoSpec {
                scope: "team".into(),
                until: None,
            }),
        )
        .unwrap();
    repo.create_workspace("agent", vec![m.snapshot]).unwrap();
    Fixture {
        repo,
        fs,
        _id: id,
        main: m.snapshot,
    }
}

fn object_path(id: &ObjectId) -> VPath {
    let h = id.hex();
    p(&format!(".veil/objects/{}/{}", &h[..2], &h[2..]))
}

fn entry(repo: &Repo, snap: &ObjectId, path: &str) -> TreeEntry {
    lookup(repo.store(), &repo.snapshot(snap).unwrap().tree, &p(path))
        .unwrap()
        .unwrap()
}

fn assert_clean(r: &FsckReport) {
    let bad: Vec<String> = r
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Corrupt | Severity::Warning))
        .map(|f| f.to_string())
        .collect();
    assert!(bad.is_empty(), "unexpected findings: {bad:#?}");
}

fn has(r: &FsckReport, sev: Severity, needle: &str) -> bool {
    r.of(sev).any(|f| f.message.contains(needle))
}

#[test]
fn healthy_repository_is_clean() {
    let f = fixture();
    let r = fsck_repo(&f.repo).unwrap();
    assert_clean(&r);
    assert!(r.is_ok());
    assert!(r.snapshots >= 6 && r.operations >= 8 && r.keyrings == 1 && r.embargoes == 1);
    assert_eq!(r.sealed_unreadable, 0, "the owner can open everything");
    let outsider = fsck(f.fs.clone(), Some(Identity::generate("eve"))).unwrap();
    assert_clean(&outsider);
    assert!(outsider.sealed_unreadable > 0);
}

#[test]
fn flipped_bytes_are_a_hash_mismatch() {
    let f = fixture();
    let e = entry(&f.repo, &f.main, ".veilpolicy");
    let mut raw = f.fs.read(&object_path(&e.id)).unwrap();
    raw[12] ^= 0x20;
    f.fs.write(&object_path(&e.id), &raw).unwrap();
    let r = fsck_repo(&f.repo).unwrap();
    assert!(!r.is_ok());
    assert!(
        has(&r, Severity::Corrupt, "does not match its hash"),
        "{:#?}",
        r.findings
    );
}

#[test]
fn undecodable_objects_are_corrupt_even_if_unreachable() {
    let f = fixture();
    let raw = b"veil:tree\n{not json".to_vec();
    let id = ObjectId::hash(&raw);
    f.fs.write(&object_path(&id), &raw).unwrap();
    let r = fsck_repo(&f.repo).unwrap();
    assert!(has(&r, Severity::Corrupt, "cannot be decoded"), "{:#?}", r.findings);
    assert_eq!(r.objects_unreachable, 1);
}
