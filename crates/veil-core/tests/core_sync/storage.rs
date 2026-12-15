
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};

use veil_core::{
    cache::LruCache,
    gc::{gc, GcOptions},
    object::Object,
    pack::{Pack, PackBuilder},
    tree::lookup, EntryKind, Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath,
};

const WS: &str = "default";
fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

fn new_repo() -> (Repo, Arc<MemoryBackend>, Identity) {
    let fs = Arc::new(MemoryBackend::new());
    let id = Identity::generate("alice");
    let repo = Repo::init(fs.clone(), Some(id.clone()), "alice").unwrap();
    (repo, fs, id)
}

fn snap(repo: &mut Repo, fs: &MemoryBackend) -> ObjectId {
    repo.snapshot_workspace(WS, fs).unwrap().snapshot
}

fn now_gc() -> GcOptions {
    GcOptions {
        grace: Duration::ZERO,
        ..GcOptions::default()
    }
}

fn read_file(repo: &Repo, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    let tree = repo.snapshot(rev).unwrap().tree;
    let e = lookup(repo.store(), &tree, &p(path)).unwrap()?;
    Some(repo.store().read_entry(&e).unwrap())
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

fn assert_history_intact(repo: &Repo) {
    let store = repo.store();
    let mut seen = HashSet::new();
    let mut snaps: Vec<ObjectId> = Vec::new();
    for (_, op) in repo.op_log(usize::MAX).unwrap() {
        snaps.extend(op.view.refs());
    }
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
    let (mut repo, fs, _) = new_repo();
    history(&mut repo, &fs, 12, 6);
    fs.write(&p(".veilpolicy"), b"secret/ cloak team\n").unwrap();
    fs.write(&p("secret/.env.plan"), b"the plan\n").unwrap();
    let wc = snap(&mut repo, &fs);
    let before = all_raw(&repo);
    assert!(before.values().any(|r| Object::sealed_scope(r).is_some()));

    let r = gc(&mut repo, &now_gc()).unwrap();
    assert_eq!(r.deleted, 0, "nothing is garbage while every op is retained");
    assert!(r.pack_stats.deltas > 0, "successive versions are delta-compressed");
    assert!(r.pack_stats.stored > 0, "sealed objects are stored uncompressed");
    let stats = repo.store().stats().unwrap();
    assert_eq!((stats.loose_objects, stats.packs), (0, 1));

    let reopened = Repo::open(fs.clone(), None, "alice").unwrap();
    for (id, raw) in &before {
        assert_eq!(&reopened.store().get_raw(id).unwrap(), raw, "{}", id.short());
        assert!(reopened.store().has(id));
    }
    assert_eq!(read_file(&repo, &wc, "secret/.env.plan").unwrap(), b"the plan\n");
    assert!(repo.store().verify_packs().unwrap().is_empty());
    assert_history_intact(&repo);
}

#[test]
fn pack_builder_stores_incompressible_and_sealed_objects_raw() {
    let fs = MemoryBackend::new();
    let dir = p("objects/pack");
    let noise: Vec<u8> = (0..4096u32)
        .map(|i| (i.wrapping_mul(2_654_435_761) >> 13) as u8)
        .collect();
    let blob = Object::Blob(noise).encode();
    let id = ObjectId::hash(&blob);
    let mut pb = PackBuilder::new(3).unwrap();
    pb.add(id, &blob, None).unwrap();
    assert!(pb.add(ObjectId([1; 32]), &blob, None).is_err(), "ids are verified");
    let (name, stats) = pb.finish(&fs, &dir).unwrap().unwrap();
    assert_eq!(stats.stored + stats.compressed, 1);
    let pack = Pack::open(&fs, &dir, &name).unwrap();
    assert_eq!(pack.get(&fs, &id, &LruCache::new(1 << 20)).unwrap().unwrap(), blob);
    assert!(PackBuilder::new(3).unwrap().finish(&fs, &dir).unwrap().is_none());
}

#[test]
fn mixed_loose_and_packed_store() {
    let (mut repo, fs, _) = new_repo();
    history(&mut repo, &fs, 8, 4);
    gc(&mut repo, &now_gc()).unwrap();
    let packed_wc = repo.workspace_wc(WS).unwrap();

    fs.write(&p("src/new.txt"), b"fresh\n").unwrap();
    let wc = snap(&mut repo, &fs);
    let stats = repo.store().stats().unwrap();
    assert!(stats.loose_objects > 0 && stats.packs == 1);
    assert_eq!(read_file(&repo, &wc, "src/new.txt").unwrap(), b"fresh\n");
    assert!(
        read_file(&repo, &wc, "src/m0/f0.txt").is_some(),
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
    let (mut repo, fs, id) = new_repo();
    history(&mut repo, &fs, 6, 4);
    gc(&mut repo, &now_gc()).unwrap();
    let other = Repo::open(fs.clone(), Some(id), "alice").unwrap();
    let wc = other.workspace_wc(WS).unwrap();
    assert!(read_file(&other, &wc, "src/m1/f1.txt").is_some());
    fs.write(&p("src/later.txt"), b"later\n").unwrap();
    snap(&mut repo, &fs);
    gc(&mut repo, &now_gc()).unwrap();
    other.snapshot(&repo.workspace_wc(WS).unwrap()).unwrap();
    assert!(
        read_file(&other, &wc, "src/m2/f2.txt").is_some(),
        "re-scans packs after they vanish"
    );
}
