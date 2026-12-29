
use crate::adversarial_support::{file_entry, new_repo, p, read_at, snap, WS};
use std::{
    collections::{HashMap, HashSet},
    time::Duration,
};

use veil_core::{
    cache::LruCache,
    commands::TagSpec,
    crypto::{Envelope, Suite},
    gc::{gc, GcOptions},
    object::Object,
    oplog::Operation,
    pack::{EntryKind as PackKind, Pack, PackBuilder},
    EntryKind, MemoryBackend, ObjectId, Repo, StorageBackend, VeilError,
};

fn now_gc() -> GcOptions {
    GcOptions {
        grace: Duration::ZERO,
        ..GcOptions::default()
    }
}

fn all_raw(repo: &Repo) -> HashMap<ObjectId, Vec<u8>> {
    let store = repo.store();
    store
        .list_objects()
        .unwrap()
        .into_iter()
        .map(|id| (id, store.get_raw(&id).unwrap()))
        .collect()
}

fn assert_history_intact(repo: &Repo, expected: &[(ObjectId, Operation)]) {
    assert_eq!(repo.op_log(usize::MAX).unwrap(), expected);
    let store = repo.store();
    let mut seen = HashSet::new();
    let mut snaps: Vec<_> = expected.iter().flat_map(|(_, op)| op.view.refs()).collect();
    assert!(!snaps.is_empty());
    let mut trees = Vec::new();
    while let Some(id) = snaps.pop() {
        if !seen.insert(id) {
            continue;
        }
        let s = repo
            .snapshot(&id)
            .unwrap_or_else(|e| panic!("snapshot {}: {e}", id.short()));
        snaps.extend(s.parents.iter().copied());
        trees.push(s.tree);
    }
    while let Some(id) = trees.pop() {
        if !seen.insert(id) {
            continue;
        }
        let t = store.tree(&id).unwrap_or_else(|e| panic!("tree {}: {e}", id.short()));
        for e in &t.entries {
            match e.kind {
                EntryKind::Dir => trees.push(e.id),
                EntryKind::File | EntryKind::Symlink => {
                    let raw = store
                        .get_raw(&e.id)
                        .unwrap_or_else(|err| panic!("{} {}: {err}", e.name, e.id.short()));
                    assert_eq!(ObjectId::hash(&raw), e.id);
                }
                EntryKind::Conflict => {
                    let c = store.conflict(&e.id).unwrap_or_else(|err| panic!("{} conflict: {err}", e.name));
                    for id in c.referenced_ids() {
                        let raw = store.get_raw(&id).unwrap_or_else(|err| panic!("{} {}: {err}", e.name, id.short()));
                        assert_eq!(ObjectId::hash(&raw), id);
                    }
                }
            }
        }
    }
}

fn history(repo: &mut Repo, fs: &MemoryBackend, files: usize, snapshots: usize) {
    for s in 0..snapshots {
        for f in 0..files {
            if f % 3 == s % 3 || s == 0 {
                let body: String = (0..40).map(|l| format!("file {f} line {l} rev {}\n", s / 3)).collect();
                fs.write(&p(&format!("src/m{}/f{f}.txt", f % 4)), body.as_bytes())
                    .unwrap();
            }
        }
        snap(repo, fs);
        if s % 2 == 1 {
            repo.commit_working_copy(WS, &format!("change {s}")).unwrap();
        }
    }
}

#[test]
fn pack_round_trip_every_object_kind() {
    let (mut repo, fs, _) = new_repo("alice");
    history(&mut repo, &fs, 12, 6);
    fs.write(&p(".veilpolicy"), b"secret/ cloak team\n").unwrap();
    fs.write(&p("secret/.env.plan"), b"the plan\n").unwrap();
    let wc = snap(&mut repo, &*fs);
    let side = |repo: &mut Repo, text: &str| {
        let ws = repo.ephemeral_workspace(wc).unwrap();
        ws.write("src/m0/f0.txt", text).unwrap();
        repo.commit_ephemeral(&ws, text).unwrap().0
    };
    let ours = side(&mut repo, "ours\n");
    let theirs = side(&mut repo, "theirs\n");
    let merge = repo.merge(WS, ours, vec![theirs], "unresolved", None).unwrap();
    assert_eq!(merge.conflicts, ["src/m0/f0.txt"]);
    let spec = TagSpec { annotate: Some("release notes".into()), ..TagSpec::default() };
    let annotation = repo.set_tag_with("v1", ours, &spec).unwrap().annotation.unwrap();

    let retained = repo.op_log(usize::MAX).unwrap();
    assert!(retained.iter().any(|(_, op)| op.view.annotations().contains(&annotation)));
    let before = all_raw(&repo);
    let kinds: HashSet<_> = before.values().map(|r| Object::decode(r).unwrap().kind_name()).collect();
    assert_eq!(kinds, HashSet::from(["blob", "tree", "snapshot", "sealed", "conflict", "atag"]));

    let r = gc(&mut repo, &now_gc()).unwrap();
    assert_eq!(r.deleted, 0, "nothing is garbage while every op is retained");
    #[cfg(feature = "zstd")]
    assert!(r.pack_stats.deltas > 0, "successive versions are delta-compressed");
    assert!(r.pack_stats.stored > 0, "sealed objects are stored uncompressed");
    let stats = repo.store().stats().unwrap();
    assert_eq!((stats.loose_objects, stats.packs), (0, 1));

    let reopened = Repo::open(fs.clone(), None, "alice").unwrap();
    for (id, raw) in &before {
        assert_eq!(&reopened.store().get_raw(id).unwrap(), raw, "{}", id.short());
        assert!(reopened.store().has(id));
    }
    assert_eq!(read_at(&repo, &wc, "secret/.env.plan"), b"the plan\n");
    assert!(repo.store().verify_packs().unwrap().is_empty());
    assert_eq!(reopened.store().atag(&annotation).unwrap().target, ours);
    assert_history_intact(&reopened, &retained);
}

#[test]
fn pack_builder_stores_incompressible_and_sealed_objects_raw() {
    let fs = MemoryBackend::new();
    let dir = p("objects/pack");
    let noise = (0..128u32).flat_map(|i| ObjectId::hash(&i.to_le_bytes()).0).collect();
    let blob = Object::Blob(noise).encode();
    // Compressible dummy ciphertext makes skipping the sealed-object check observable.
    let sealed = Object::Sealed(Envelope {
        scope: "team".into(),
        suite: Suite::XChaCha20Poly1305 { nonce: [0; 24] },
        ciphertext: vec![0; 4096],
    }).encode();
    for raw in [&blob, &sealed] {
        let id = ObjectId::hash(raw);
        let mut pb = PackBuilder::new(3).unwrap();
        pb.add(id, raw, None).unwrap();
        let (name, stats) = pb.finish(&fs, &dir).unwrap().unwrap();
        assert_eq!((stats.stored, stats.compressed, stats.deltas), (1, 0, 0));
        let pack = Pack::open(&fs, &dir, &name).unwrap();
        assert_eq!(fs.read_range(pack.path(), 12, 1).unwrap(), [PackKind::Stored as u8]);
        assert_eq!(&pack.get(&fs, &id, &LruCache::new(1 << 20)).unwrap().unwrap(), raw);
    }
    let wrong = ObjectId([1; 32]);
    let err = PackBuilder::new(3).unwrap().add(wrong, &blob, None).unwrap_err();
    assert!(matches!(&err, VeilError::Corrupt(id, why) if id == &wrong.hex() && why.contains("hash mismatch while packing")), "{err}");
    assert!(PackBuilder::new(3).unwrap().finish(&fs, &dir).unwrap().is_none());
}

#[test]
fn mixed_loose_and_packed_store() {
    let (mut repo, fs, _) = new_repo("alice");
    history(&mut repo, &fs, 8, 4);
    gc(&mut repo, &now_gc()).unwrap();
    let packed_wc = repo.workspace_wc(WS).unwrap();

    fs.write(&p("src/new.txt"), b"fresh\n").unwrap();
    let wc = snap(&mut repo, &*fs);
    let stats = repo.store().stats().unwrap();
    assert!(stats.loose_objects > 0 && stats.packs == 1);
    assert_eq!(read_at(&repo, &wc, "src/new.txt"), b"fresh\n");
    assert!(
        read_at(&repo, &wc, "src/m0/f0.txt").starts_with(b"file 0 line 0 rev 1\n"),
        "packed content still reads"
    );
    assert!(repo.store().has(&packed_wc));

    let raw = repo.store().get_raw(&packed_wc).unwrap();
    fs.write(
        &p(&format!(
            ".veil/objects/{}/{}",
            &packed_wc.hex()[..2],
            &packed_wc.hex()[2..]
        )),
        &raw,
    )
    .unwrap();
    let ids = repo.store().list_objects().unwrap();
    assert_eq!(ids.iter().filter(|i| **i == packed_wc).count(), 1);

    let before = all_raw(&repo);
    let old_packs = fs.list_dir(&p(".veil/objects/pack")).unwrap();
    let r = gc(&mut repo, &now_gc()).unwrap();
    assert_eq!(r.packs_before, 1);
    let stats = repo.store().stats().unwrap();
    assert_eq!((stats.loose_objects, stats.packs), (0, 2));
    let pack_files = fs.list_dir(&p(".veil/objects/pack")).unwrap();
    assert!(old_packs.iter().all(|f| pack_files.contains(f)), "old pack kept: {pack_files:?}");
    for (id, raw) in &before {
        assert_eq!(&repo.store().get_raw(id).unwrap(), raw);
    }
}

#[test]
fn other_process_survives_a_repack() {
    let (mut repo, fs, id) = new_repo("alice");
    history(&mut repo, &fs, 6, 4);
    gc(&mut repo, &now_gc()).unwrap();
    let wc = repo.workspace_wc(WS).unwrap();
    let cold = file_entry(&repo, &wc, "src/m2/f2.txt").unwrap().id;
    let expected = repo.store().get_raw(&cold).unwrap();
    let other = Repo::open(fs.clone(), Some(id), "alice").unwrap();
    assert!(read_at(&other, &wc, "src/m1/f1.txt").starts_with(b"file 1 line 0 rev 0\n"));
    let packs = other.store().packs().unwrap();
    assert_eq!(packs.len(), 1);
    let old = &packs[0];
    assert!(old.contains(&cold));

    // A similarly sized second pack forces a geometric merge.
    let data: Vec<u8> = (0..old.disk_size().div_ceil(32)).flat_map(|i| ObjectId::hash(&i.to_le_bytes()).0).collect();
    fs.write(&p("src/later.bin"), &data).unwrap();
    let new_wc = snap(&mut repo, &*fs);
    assert_ne!(new_wc, wc);
    let report = gc(&mut repo, &now_gc()).unwrap();
    assert_eq!(report.merged, 2, "{report:?}");
    assert!(!fs.exists(old.path()).unwrap() && !fs.exists(old.index_path()).unwrap());

    // A lookup of a new object could refresh the reader before it hits the missing pack.
    assert_eq!(other.store().get_raw(&cold).unwrap(), expected);
    let refreshed = other.store().packs().unwrap();
    assert!(refreshed.iter().any(|p| p.name() != old.name() && p.contains(&cold)));
    assert_eq!(read_at(&other, &new_wc, "src/later.bin"), data);
}
