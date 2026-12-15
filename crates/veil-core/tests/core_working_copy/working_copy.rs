
use std::sync::{
    atomic::{AtomicI64, Ordering},
    Arc,
};

use veil_core::{
    object::Visibility,
    statcache::StatCache,
    tree::lookup,
    vfs::{DirEntry, Metadata, StatClock},
    Identity, MemoryBackend, ObjectId, Repo, StorageBackend, TreeEntry, VPath,
};

const WS: &str = "default";

fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

fn repo_with<B: StorageBackend + 'static>(wc: B) -> (Repo, Arc<B>) {
    let repo = Repo::init(
        Arc::new(MemoryBackend::new()),
        Some(Identity::generate("alice")),
        "alice",
    )
    .unwrap();
    (repo, Arc::new(wc))
}

fn entry(repo: &Repo, tree: &ObjectId, path: &str) -> Option<TreeEntry> {
    lookup(repo.store(), tree, &p(path)).unwrap()
}

fn wc_tree(repo: &Repo) -> ObjectId {
    repo.snapshot(&repo.workspace_wc(WS).unwrap()).unwrap().tree
}

fn snap(repo: &mut Repo, fs: &dyn StorageBackend, cache: &mut StatCache) -> veil_core::builder::BuildReport {
    repo.snapshot_workspace_cached(WS, fs, Some(cache)).unwrap().report
}

#[derive(Debug, Default)]
struct CoarseStamps {
    inner: MemoryBackend,
    tick: AtomicI64,
    now: AtomicI64,
}

const SEC: i64 = 1_000_000_000;

impl CoarseStamps {
    fn at(&self, tick_s: i64, now_ns: i64) {
        self.tick.store(tick_s * SEC, Ordering::SeqCst);
        self.now.store(now_ns, Ordering::SeqCst);
    }
}

impl StorageBackend for CoarseStamps {
    fn kind(&self) -> &'static str {
        "coarse"
    }
    fn read(&self, path: &VPath) -> veil_core::Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn write(&self, path: &VPath, data: &[u8]) -> veil_core::Result<()> {
        self.inner.write(path, data)
    }
    fn create_new(&self, path: &VPath, data: &[u8]) -> veil_core::Result<bool> {
        self.inner.create_new(path, data)
    }
    fn remove_file(&self, path: &VPath) -> veil_core::Result<()> {
        self.inner.remove_file(path)
    }
    fn remove_dir_all(&self, path: &VPath) -> veil_core::Result<()> {
        self.inner.remove_dir_all(path)
    }
    fn create_dir_all(&self, path: &VPath) -> veil_core::Result<()> {
        self.inner.create_dir_all(path)
    }
    fn list_dir(&self, path: &VPath) -> veil_core::Result<Vec<DirEntry>> {
        self.inner.list_dir(path)
    }
    fn metadata(&self, path: &VPath) -> veil_core::Result<Option<Metadata>> {
        Ok(self.inner.metadata(path)?.map(|m| Metadata {
            mtime: Some(self.tick.load(Ordering::SeqCst)),
            ctime: None,
            inode: None,
            ..m
        }))
    }
    fn set_executable(&self, path: &VPath, executable: bool) -> veil_core::Result<()> {
        self.inner.set_executable(path, executable)
    }
    fn stat_clock(&self) -> Option<StatClock> {
        Some(StatClock {
            now: self.now.load(Ordering::SeqCst),
            exact: false,
        })
    }
}

#[test]
fn stat_cache_skips_unchanged_files_and_matches_uncached_builds() {
    let (mut repo, fs) = repo_with(MemoryBackend::new());
    fs.write(&p(".veilpolicy"), b"vault/ cloak team\n").unwrap();
    for i in 0..20 {
        fs.write(&p(&format!("src/f{i}.rs")), format!("fn f{i}() {{}}\n").as_bytes())
            .unwrap();
    }
    fs.write(&p("vault/.env.plan"), b"secret plans\n").unwrap();
    let mut cache = StatCache::new();

    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!((r.hashed, r.cache_hits), (22, 0), "cold cache reads everything");
    assert_eq!(cache.len(), 22);
    assert!(cache.get(&p("vault/.env.plan")).unwrap().sealed.is_some());
    let first = repo.workspace_wc(WS).unwrap();
    cache.save(&*fs, &veil_core::statcache::cache_path(WS)).unwrap();

    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!((r.hashed, r.cache_hits), (0, 22), "warm cache reads nothing");
    assert_eq!(repo.workspace_wc(WS).unwrap(), first, "no spurious snapshot");
    assert!(!cache.is_dirty(), "an all-hit run does not rewrite the cache");

    fs.write(&p("src/f3.rs"), b"fn f3() { changed() }\n").unwrap();
    fs.write(&p("vault/.env.plan"), b"new secret plans\n").unwrap();
    fs.remove_file(&p("src/f7.rs")).unwrap();
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!((r.hashed, r.cache_hits), (2, 19));
    assert!(cache.get(&p("src/f7.rs")).is_none(), "deleted files leave the cache");

    let tree = wc_tree(&repo);
    let (uncached, _) = repo.build_from(&*fs, Some(tree)).unwrap();
    assert_eq!(uncached, tree);
    let e = entry(&repo, &tree, "vault/.env.plan").unwrap();
    assert_eq!(e.visibility, Visibility::Cloaked { scope: "team".into() });
    assert_eq!(repo.store().read_entry(&e).unwrap(), b"new secret plans\n");

    fs.set_executable(&p("src/f1.rs"), true).unwrap();
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!(r.hashed, 1);
    assert!(entry(&repo, &wc_tree(&repo), "src/f1.rs").unwrap().executable);
}

#[test]
fn stat_cache_round_trips_through_the_backend() {
    let (mut repo, fs) = repo_with(MemoryBackend::new());
    fs.write(&p("a.txt"), b"a\n").unwrap();
    fs.write(&p("b/c.txt"), b"c\n").unwrap();
    let path = veil_core::statcache::cache_path(WS);
    let mut cache = StatCache::load(&*fs, &path);
    snap(&mut repo, &*fs, &mut cache);
    cache.save(&*fs, &path).unwrap();
    assert!(fs.exists(&p(".veil/local/statcache/default.cache")).unwrap());

    let mut reloaded = StatCache::load(&*fs, &path);
    assert_eq!(reloaded.len(), 2);
    let r = snap(&mut repo, &*fs, &mut reloaded);
    assert_eq!((r.hashed, r.cache_hits), (0, 2));

    let mut raw = fs.read(&path).unwrap();
    let mid = raw.len() / 2;
    raw[mid] ^= 0xff;
    fs.write(&path, &raw).unwrap();
    assert!(StatCache::load(&*fs, &path).is_empty());
}

#[test]
fn racy_mtime_is_treated_as_dirty() {
    let (mut repo, fs) = repo_with(CoarseStamps::default());
    let mut cache = StatCache::new();
    let base = 1_800_000_000;

    fs.at(base, base * SEC + SEC / 2);
    fs.write(&p("a.txt"), b"v1\n").unwrap();
    fs.write(&p("old.txt"), b"old\n").unwrap();
    snap(&mut repo, &*fs, &mut cache);

    fs.write(&p("a.txt"), b"v2\n").unwrap();
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!(
        r.cache_hits, 0,
        "records verified inside the stamp's tick are not trusted"
    );
    let e = entry(&repo, &wc_tree(&repo), "a.txt").unwrap();
    assert_eq!(repo.store().read_entry(&e).unwrap(), b"v2\n");

    fs.at(base, base * SEC + SEC + SEC / 2);
    assert_eq!(snap(&mut repo, &*fs, &mut cache).cache_hits, 0);
    fs.at(base, (base + 3) * SEC);
    assert_eq!(snap(&mut repo, &*fs, &mut cache).hashed, 2, "re-verified now");
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!((r.hashed, r.cache_hits), (0, 2));
}

#[test]
fn racy_files_on_disk_are_reread_until_they_age() {
    let dir = tempfile::tempdir().unwrap();
    let disk = veil_core::DiskBackend::new(dir.path());
    let (mut repo, fs) = repo_with(disk);
    let mut cache = StatCache::new();
    fs.write(&p("aged.txt"), b"aged\n").unwrap();
    fs.write(&p("future.txt"), b"from the future\n").unwrap();
    let f = std::fs::File::options()
        .write(true)
        .open(dir.path().join("future.txt"))
        .unwrap();
    f.set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(3600))
        .unwrap();
    drop(f);
    std::thread::sleep(std::time::Duration::from_millis(250));
    snap(&mut repo, &*fs, &mut cache);
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!(
        (r.hashed, r.cache_hits),
        (1, 1),
        "aged file hits, future-stamped file is re-read"
    );

    fs.write(&p("aged.txt"), b"AGED\n").unwrap();
    snap(&mut repo, &*fs, &mut cache);
    let e = entry(&repo, &wc_tree(&repo), "aged.txt").unwrap();
    assert_eq!(repo.store().read_entry(&e).unwrap(), b"AGED\n");
}

#[test]
fn a_record_that_can_never_vouch_does_not_rewrite_the_cache() {
    let dir = tempfile::tempdir().unwrap();
    let (mut repo, fs) = repo_with(veil_core::DiskBackend::new(dir.path()));
    let age = |name: &str| {
        let f = std::fs::File::options().write(true).open(dir.path().join(name)).unwrap();
        f.set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(3600)).unwrap();
    };
    let mut cache = StatCache::new();
    for name in ["a.txt", "b.txt"] {
        fs.write(&p(name), name.as_bytes()).unwrap();
        age(name);
    }
    std::thread::sleep(std::time::Duration::from_millis(250));
    snap(&mut repo, &*fs, &mut cache);
    assert!(cache.is_dirty(), "new records are written");
    cache.save(&*fs, &veil_core::statcache::cache_path(WS)).unwrap();

    fs.write(&p("a.txt"), b"edited").unwrap();
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!((r.hashed, r.cache_hits), (1, 1));
    let e = entry(&repo, &wc_tree(&repo), "a.txt").unwrap();
    assert_eq!(repo.store().read_entry(&e).unwrap(), b"edited", "the edit is recorded");
    assert!(!cache.is_dirty(), "a racy record alone does not rewrite the cache");

    std::thread::sleep(std::time::Duration::from_millis(250));
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!((r.hashed, r.cache_hits), (1, 1), "the racy record never vouched: read again");
    assert!(cache.is_dirty(), "the record learnt now can vouch: written");
    cache.save(&*fs, &veil_core::statcache::cache_path(WS)).unwrap();
    let r = snap(&mut repo, &*fs, &mut cache);
    assert_eq!((r.hashed, r.cache_hits), (0, 2));
}
