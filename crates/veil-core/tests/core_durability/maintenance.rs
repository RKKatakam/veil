
use crate::adversarial_support;
fn assert_fsck_clean(fs: Arc<dyn StorageBackend>, id: &Identity, what: &str) {
    let r = veil_core::fsck::fsck(fs, Some(id.clone())).unwrap();
    let bad: Vec<String> = r
        .findings
        .iter()
        .filter(|f| matches!(f.severity, veil_core::fsck::Severity::Corrupt | veil_core::fsck::Severity::Warning))
        .map(|f| f.to_string())
        .collect();
    assert!(bad.is_empty(), "{what}: {bad:#?}");
}

use std::{
    collections::BTreeSet,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use adversarial_support::*;
use veil_core::{
    gc::{gc, GcOptions},
    maintenance::geometric_split,
    vfs::{DirEntry, Metadata},
    DiskBackend, Identity, MemoryBackend, ObjectId, Repo, Result, StorageBackend, VPath,
};

fn pack_names(fs: &dyn StorageBackend) -> BTreeSet<String> {
    fs.list_dir(&p(".veil/objects/pack"))
        .unwrap()
        .into_iter()
        .filter(|e| e.name.ends_with(".idx"))
        .map(|e| e.name)
        .collect()
}

fn loose_count(fs: &dyn StorageBackend) -> usize {
    let mut n = 0;
    for d in fs.list_dir(&p(".veil/objects")).unwrap() {
        if d.name.len() == 2 && d.name.bytes().all(|b| b.is_ascii_hexdigit()) {
            n += fs.list_dir(&p(&format!(".veil/objects/{}", d.name))).unwrap().len();
        }
    }
    n
}

fn ids(repo: &Repo) -> Vec<ObjectId> {
    repo.store().list_objects().unwrap()
}

#[test]
fn geometric_split_merges_only_what_breaks_the_progression() {
    assert_eq!(geometric_split(&[]), 0);
    assert_eq!(geometric_split(&[100]), 0);
    assert_eq!(geometric_split(&[10, 1000]), 0);
    assert_eq!(geometric_split(&[1, 2, 4, 8, 16]), 0);
    assert_eq!(geometric_split(&[10, 15, 1000]), 2);
    assert_eq!(geometric_split(&[10, 15, 40, 1000]), 3);
    assert_eq!(geometric_split(&[600, 1000]), 2);
    let mut many = vec![1u64; 60];
    many.push(1 << 20);
    assert_eq!(geometric_split(&many), 60);
}

#[test]
fn gc_never_rewrites_the_big_old_pack() {
    let (mut repo, fs, id) = new_repo("alice");
    let files: Vec<(String, String)> = (0..1500)
        .map(|i: u32| (format!("src/f{i}.txt"), (0..16).map(|k: u32| ObjectId::hash(&(i * 16 + k).to_le_bytes()).hex()).collect()))
        .collect();
    let refs: Vec<(&str, &str)> = files.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
    commit_files(&mut repo, &*fs, &refs, "big");
    gc(&mut repo, &GcOptions::default()).unwrap();
    let big = pack_names(&*fs);
    assert_eq!(big.len(), 1);
    for round in 0..12 {
        commit_files(&mut repo, &*fs, &[(&format!("small{round}.txt"), &format!("small {round}\n"))], "small");
        let r = gc(&mut repo, &GcOptions::default()).unwrap();
        assert!(big.is_subset(&pack_names(&*fs)), "round {round}: the big pack was rewritten ({r:?})");
        assert_eq!(loose_count(&*fs), 0);
    }
    assert!(pack_names(&*fs).len() <= 6, "{:?}", pack_names(&*fs));
    assert_fsck_clean(fs.clone(), &id, "after rounds of gc");
}

// Read the entry bytes directly from the documented VEILIDX1 offsets and lengths.
// Normal pack reads decode the entry and would hide a rewrite as a full object.
fn stored_entry(repo: &Repo, id: &ObjectId) -> Vec<u8> {
    let packs = repo.store().packs().unwrap();
    let pack = packs.iter().find(|p| p.contains(id)).unwrap();
    let index = pack.index();
    let i = index.find(id).unwrap();
    let bytes = index.encode();
    let offsets = 12 + 256 * 4 + 32 * index.len();
    let field = |n| {
        let at = offsets + 8 * n;
        u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap())
    };
    repo.backend().read_range(pack.path(), field(i), field(index.len() + i) as usize).unwrap()
}

#[test]
fn merging_copies_deltas_as_stored() {
    let (mut repo, fs, id) = new_repo("alice");
    let body: String = (0..400).map(|l| format!("line {l} of a long file\n")).collect();
    let mut snaps = Vec::new();
    let mut original = None;
    for round in 0..3 {
        for v in 0..4 {
            let text = format!("{body}round {round} version {v}\n");
            let snap = commit_files(&mut repo, &*fs, &[("long.txt", &text)], "edit");
            snaps.push((snap, text));
        }
        let r = gc(&mut repo, &GcOptions::default()).unwrap();
        if !cfg!(feature = "zstd") {
            assert!(r.pack_stats.stored > 0);
            assert_eq!(r.pack_stats.stored, r.pack_stats.objects);
        } else if round == 0 {
            assert!(r.pack_stats.deltas > 0, "{r:?}");
            let delta = snaps.iter()
                .map(|(snap, _)| {
                    let id = file_entry(&repo, snap, "long.txt").unwrap().id;
                    (id, stored_entry(&repo, &id))
                })
                .find(|(_, bytes)| bytes[0] == veil_core::pack::EntryKind::Delta as u8)
                .expect("no delta for long.txt");
            original = Some((delta, pack_names(&*fs)));
        } else if round == 1 {
            let ((oid, bytes), names) = original.take().unwrap();
            assert!(r.merged >= 2 && !names.is_empty() && names.is_disjoint(&pack_names(&*fs)), "{r:?}");
            assert_eq!(stored_entry(&repo, &oid), bytes, "merge rewrote an eligible delta");
        } else {
            assert!(r.pack_stats.deltas > 0 || r.merged > 0, "round {round}: {r:?}");
        }
    }
    let r = gc(&mut repo, &GcOptions::default()).unwrap();
    let stats = repo.store().stats().unwrap();
    assert!(stats.packs <= 2, "{stats:?} {r:?}");
    for (s, text) in &snaps {
        assert_eq!(read_at(&repo, s, "long.txt"), text.as_bytes());
    }
    assert!(repo.store().verify_packs().unwrap().is_empty());
    assert_fsck_clean(fs.clone(), &id, "after merging");
}

#[derive(Debug)]
struct Recorder {
    inner: Arc<MemoryBackend>,
    log: Mutex<Vec<String>>,
}

impl StorageBackend for Recorder {
    fn kind(&self) -> &'static str {
        "recorder"
    }
    fn read(&self, path: &VPath) -> Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn write(&self, path: &VPath, data: &[u8]) -> Result<()> {
        self.log.lock().unwrap().push(format!("write {path}"));
        self.inner.write(path, data)
    }
    fn create_new(&self, path: &VPath, data: &[u8]) -> Result<bool> {
        self.inner.create_new(path, data)
    }
    fn remove_file(&self, path: &VPath) -> Result<()> {
        self.log.lock().unwrap().push(format!("remove {path}"));
        self.inner.remove_file(path)
    }
    fn remove_dir_all(&self, path: &VPath) -> Result<()> {
        self.inner.remove_dir_all(path)
    }
    fn create_dir_all(&self, path: &VPath) -> Result<()> {
        self.inner.create_dir_all(path)
    }
    fn list_dir(&self, path: &VPath) -> Result<Vec<DirEntry>> {
        self.inner.list_dir(path)
    }
    fn metadata(&self, path: &VPath) -> Result<Option<Metadata>> {
        self.inner.metadata(path)
    }
    fn set_executable(&self, path: &VPath, x: bool) -> Result<()> {
        self.inner.set_executable(path, x)
    }
}

#[test]
fn consolidation_removes_a_loose_copy_only_after_its_pack_and_index() {
    let rec = Arc::new(Recorder {
        inner: Arc::new(MemoryBackend::new()),
        log: Mutex::new(Vec::new()),
    });
    let fs: Arc<dyn StorageBackend> = rec.clone();
    let id = Identity::generate("alice");
    let mut repo = Repo::init(fs.clone(), Some(id.clone()), "alice").unwrap();
    for i in 0..5 {
        commit_files(&mut repo, &*fs, &[(&format!("f{i}.txt"), &format!("{i}\n"))], "c");
    }
    rec.log.lock().unwrap().clear();
    gc(&mut repo, &GcOptions::default()).unwrap();
    let log = rec.log.lock().unwrap().clone();
    let first_loose_removal = log
        .iter()
        .position(|l| l.starts_with("remove .veil/objects/") && l.split('/').nth(2).is_some_and(|d| d.len() == 2 && d != "gc"))
        .expect("loose objects were removed");
    let pack = log.iter().position(|l| l.starts_with("write .veil/objects/pack/") && l.ends_with(".pack")).expect("a pack was written");
    let idx = log.iter().position(|l| l.starts_with("write .veil/objects/pack/") && l.ends_with(".idx")).expect("an index was written");
    assert!(pack < idx && idx < first_loose_removal, "{log:#?}");
    assert_fsck_clean(fs, &id, "after consolidation");
}

#[test]
fn readers_never_take_an_object_for_missing_during_maintenance() {
    let tmp = tempfile::tempdir().unwrap();
    let fs: Arc<dyn StorageBackend> = Arc::new(DiskBackend::new(tmp.path()));
    let id = Identity::generate("alice");
    let mut repo = Repo::init(fs.clone(), Some(id.clone()), "alice").unwrap();
    for i in 0..20 {
        commit_files(&mut repo, &*fs, &[(&format!("d{}/f{i}.txt", i % 4), &format!("version {i}\n").repeat(50))], "c");
        if i % 5 == 4 {
            gc(&mut repo, &GcOptions::default()).unwrap();
        }
    }
    let wanted: Arc<Vec<ObjectId>> = Arc::new(ids(&repo));
    let stop = Arc::new(AtomicBool::new(false));
    let reads = Arc::new(AtomicUsize::new(0));
    let mut readers = Vec::new();
    for t in 0..8u64 {
        let (fs, id, wanted, stop, reads) = (fs.clone(), id.clone(), wanted.clone(), stop.clone(), reads.clone());
        readers.push(std::thread::spawn(move || {
            let r = Repo::open(fs, Some(id), "alice").unwrap();
            let mut x = t.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
            while !stop.load(Ordering::SeqCst) {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                let want = wanted[(x % wanted.len() as u64) as usize];
                match r.store().get_raw(&want) {
                    Ok(raw) => assert_eq!(ObjectId::hash(&raw), want),
                    Err(e) => panic!("reader {t}: {} read as {e:?}", want.short()),
                }
                assert!(r.store().has(&want), "reader {t}: has({}) said no", want.short());
                reads.fetch_add(1, Ordering::Relaxed);
            }
        }));
    }
    for i in 0..30 {
        commit_files(&mut repo, &*fs, &[(&format!("e/g{i}.txt"), &format!("more {i}\n"))], "more");
        gc(&mut repo, &GcOptions::default()).unwrap();
    }
    stop.store(true, Ordering::SeqCst);
    for r in readers {
        r.join().unwrap();
    }
    assert!(reads.load(Ordering::Relaxed) > 1000, "too few reads to mean anything");
    assert_fsck_clean(fs, &id, "after reading through maintenance");
}
