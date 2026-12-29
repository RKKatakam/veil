//! A regional cache's objects on disk: immutable objects by `(project, id)`, bounded in bytes and in number, least recently used out first.

use std::{
    collections::{BTreeMap, HashMap},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use veil_core::ObjectId;

type Key = [u8; 32];

/// What the store holds in memory per object (its index entry and its place in the recency order), for its bound on entries.
pub const ENTRY_BYTES: u64 = 128;

/// The store's key of object `id` of project `project`.
pub(crate) fn key(project: &str, id: &ObjectId) -> Key {
    let mut h = blake3::Hasher::new_derive_key("veil regional cache 2026-11-07 object key");
    h.update(&(project.len() as u64).to_le_bytes());
    h.update(project.as_bytes());
    h.update(&id.0);
    *h.finalize().as_bytes()
}

struct Entry {
    size: u64,
    // Stable across touches so a failed read cannot discard a later publication.
    published: u64,
    touched: u64,
}

#[derive(Default)]
struct Index {
    map: HashMap<Key, Entry>,
    order: BTreeMap<u64, Key>,
    tick: u64,
    bytes: u64,
}

impl Index {
    fn touch(&mut self, k: &Key) -> Option<(u64, u64)> {
        let e = self.map.get_mut(k)?;
        self.order.remove(&e.touched);
        self.tick += 1;
        e.touched = self.tick;
        self.order.insert(self.tick, *k);
        Some((e.size, e.published))
    }

    fn remove(&mut self, k: &Key) {
        let Some(e) = self.map.remove(k) else { return };
        self.order.remove(&e.touched);
        self.bytes -= e.size;
    }
}

/// An object of the store being read in pieces ([`Store::open_object`]).
pub struct Reading {
    k: Key,
    published: u64,
    id: ObjectId,
    file: std::fs::File,
    /// Its length as recorded, and bytes read so far.
    pub size: u64,
    read: u64,
    hash: blake3::Hasher,
}

pub struct Store {
    dir: PathBuf,
    index: Mutex<Index>,
    /// Most bytes of objects, and most objects.
    max_bytes: u64,
    max_entries: usize,
    /// Largest object kept (larger ones pass through, not kept).
    pub max_object: u64,
}

impl Store {
    /// The store in `dir` (made if missing), holding at most `max_bytes` of objects and `max_entries` of them. What an earlier run left there is kept, up to the bounds; anything else in it is removed.
    pub fn open(dir: &Path, max_bytes: u64, max_entries: usize, max_object: u64) -> std::io::Result<Store> {
        let objects = dir.join("objects");
        let tmp = dir.join("tmp");
        std::fs::create_dir_all(&objects)?;
        if !objects.symlink_metadata()?.is_dir() {
            return Err(std::io::Error::other("cache objects must be a directory, not a link"));
        }
        match std::fs::remove_dir_all(&tmp) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e),
            _ => {}
        }
        std::fs::create_dir(&tmp)?;
        let s = Store {
            dir: dir.to_path_buf(),
            index: Mutex::new(Index::default()),
            max_bytes,
            max_entries,
            max_object,
        };
        let mut stale = Vec::new();
        for sub in std::fs::read_dir(&objects)?.flatten() {
            if !sub.file_type()?.is_dir() {
                stale.push(sub.path());
                continue;
            }
            let Ok(files) = std::fs::read_dir(sub.path()) else {
                stale.push(sub.path());
                continue;
            };
            for f in files.flatten() {
                let k: Option<Key> = f.file_name().to_str().and_then(|n| hex::decode(n).ok()).and_then(|b| b.try_into().ok());
                match (k, f.metadata()) {
                    (Some(k), Ok(m)) if m.is_file() && s.fits(m.len()) && s.path(&k) == f.path() => {
                        s.insert(&mut s.index.lock().unwrap(), k, m.len());
                    }
                    _ => stale.push(f.path()),
                }
            }
        }
        for p in stale {
            let _ = std::fs::remove_file(&p).or_else(|_| std::fs::remove_dir_all(&p));
        }
        Ok(s)
    }

    fn path(&self, k: &Key) -> PathBuf {
        let h = hex::encode(k);
        self.dir.join("objects").join(&h[..2]).join(h)
    }

    fn fits(&self, size: u64) -> bool {
        self.max_entries > 0 && size <= self.max_object.min(self.max_bytes)
    }

    // Publication, retirement and unlink all hold the index lock. Copying the bytes does not.
    fn insert(&self, ix: &mut Index, k: Key, size: u64) {
        while ix.bytes > self.max_bytes - size || ix.map.len() >= self.max_entries {
            let oldest = *ix.order.first_key_value().expect("an entry to evict").1;
            ix.remove(&oldest);
            let _ = std::fs::remove_file(self.path(&oldest));
        }
        ix.tick += 1;
        let t = ix.tick;
        ix.map.insert(k, Entry { size, published: t, touched: t });
        ix.order.insert(t, k);
        ix.bytes += size;
    }

    /// The size of object `id` of `project` if the store holds it (it may still turn out unreadable: [`Store::get`]).
    pub fn has(&self, project: &str, id: &ObjectId) -> Option<u64> {
        self.index.lock().unwrap().map.get(&key(project, id)).map(|e| e.size)
    }

    /// Object `id` of `project`, checked against its id; `None` if not held, or if its file does not match (then it is removed).
    pub fn get(&self, project: &str, id: &ObjectId) -> Option<Vec<u8>> {
        let k = key(project, id);
        let (_, published) = self.index.lock().unwrap().touch(&k)?;
        let raw = std::fs::read(self.path(&k)).ok();
        match raw {
            Some(raw) if ObjectId::hash(&raw) == *id => Some(raw),
            other => {
                if other.is_some() {
                    eprintln!("veil-server cache: an object in the store does not match its id; removed");
                }
                self.discard(&k, published);
                None
            }
        }
    }

    /// Object `id` of `project`, opened to be read in pieces ([`Store::read_some`]); `None` if not held or not openable (then it is removed).
    pub fn open_object(&self, project: &str, id: &ObjectId) -> Option<Reading> {
        let k = key(project, id);
        let (size, published) = self.index.lock().unwrap().touch(&k)?;
        match std::fs::File::open(self.path(&k)) {
            Ok(file) => Some(Reading { k, published, id: *id, file, size, read: 0, hash: blake3::Hasher::new() }),
            Err(_) => {
                self.discard(&k, published);
                None
            }
        }
    }

    /// The next bytes of `r`, at most `n`, hashed as they are read. **The last of them come back only once the whole object matched its id** (its recorded length, then nothing more, then its hash): otherwise it is removed and this is an error, so an answer sending it in pieces ends unfinished, never with wrong bytes whole (BUG-1186).
    pub fn read_some(&self, r: &mut Reading, n: usize) -> std::io::Result<Vec<u8>> {
        let want = (n as u64).min(r.size - r.read) as usize;
        let mut buf = vec![0u8; want];
        let mut checked = r.file.read_exact(&mut buf);
        if checked.is_ok() {
            r.hash.update(&buf);
            r.read += want as u64;
            if r.read == r.size {
                let mut more = [0u8; 1];
                let whole = matches!(r.file.read(&mut more), Ok(0)) && ObjectId(*r.hash.finalize().as_bytes()) == r.id;
                if !whole {
                    checked = Err(std::io::Error::other("an object in the store does not match its id"));
                }
            }
        }
        if let Err(e) = checked {
            eprintln!("veil-server cache: an object in the store does not match its id; removed");
            self.discard(&r.k, r.published);
            return Err(e);
        }
        Ok(buf)
    }

    fn discard(&self, k: &Key, published: u64) {
        let mut ix = self.index.lock().unwrap();
        if ix.map.get(k).is_some_and(|e| e.published == published) {
            ix.remove(k);
            let _ = std::fs::remove_file(self.path(k));
        }
    }

    /// Keep `raw` as object `id` of `project` if it is that object and fits the store's limits; `true` if kept. Written whole to a temporary file, then renamed into place.
    pub fn put(&self, project: &str, id: &ObjectId, raw: &[u8]) -> bool {
        if !self.fits(raw.len() as u64) || ObjectId::hash(raw) != *id {
            return false;
        }
        let k = key(project, id);
        if self.index.lock().unwrap().map.contains_key(&k) {
            return true;
        }
        let path = self.path(&k);
        let written = (|| {
            std::fs::create_dir_all(path.parent().expect("a parent"))?;
            let mut f = tempfile::NamedTempFile::new_in(self.dir.join("tmp"))?;
            f.write_all(raw)?;
            let mut ix = self.index.lock().unwrap();
            if !ix.map.contains_key(&k) {
                f.persist(&path).map_err(|e| e.error)?;
                self.insert(&mut ix, k, raw.len() as u64);
            }
            std::io::Result::Ok(())
        })();
        if let Err(e) = written {
            eprintln!("veil-server cache: writing an object: {e}");
            return false;
        }
        true
    }

    /// Objects held and their bytes.
    pub fn usage(&self) -> (usize, u64) {
        let ix = self.index.lock().unwrap();
        (ix.map.len(), ix.bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_object_read_in_pieces_is_checked_before_its_last_piece() {
        let dir = tempfile::tempdir().unwrap();
        let s = Store::open(dir.path(), 1 << 30, 1000, 1 << 20).unwrap();
        let (id, raw) = obj(1, 200_000);
        assert!(s.put("p", &id, &raw));
        let mut r = s.open_object("p", &id).unwrap();
        let mut got = Vec::new();
        for _ in 0..4 {
            got.extend(s.read_some(&mut r, 65_536).unwrap());
        }
        assert_eq!(got, raw);
        for damage in 0..3 {
            let path = s.path(&key("p", &id));
            let mut b = raw.clone();
            match damage {
                0 => b[150_000] ^= 1,
                1 => b.push(b'x'),
                _ => b.truncate(199_000),
            }
            std::fs::write(&path, &b).unwrap();
            let mut r = s.open_object("p", &id).unwrap();
            for _ in 0..3 {
                assert_eq!(s.read_some(&mut r, 65_536).unwrap().len(), 65_536, "damage {damage}");
            }
            assert!(s.read_some(&mut r, 65_536).is_err(), "damage {damage} read as whole");
            assert_eq!(s.has("p", &id), None, "damage {damage}: removed");
            assert!(!path.exists());
            assert!(s.put("p", &id, &raw));
        }
    }

    #[cfg(unix)]
    #[test]
    fn startup_does_not_clean_through_links() {
        use std::os::unix::fs::symlink;
        let (d, outside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let sentinel = outside.path().join("keep");
        std::fs::write(&sentinel, b"keep").unwrap();
        let objects = d.path().join("objects");
        symlink(outside.path(), &objects).unwrap();
        assert!(Store::open(d.path(), 100, 10, 100).is_err());
        std::fs::remove_file(&objects).unwrap();
        std::fs::create_dir(&objects).unwrap();
        symlink(outside.path(), objects.join("ab")).unwrap();
        let s = Store::open(d.path(), 100, 10, 100).unwrap();
        assert_eq!(s.usage(), (0, 0));
        assert!(!objects.join("ab").exists());
        assert_eq!(std::fs::read(sentinel).unwrap(), b"keep");
    }

    #[test]
    fn a_failed_read_does_not_discard_a_new_copy() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path(), 1000, 1, 2000).unwrap();
        let (id, raw) = obj(1, 500);
        let (other, bytes) = obj(2, 500);
        assert!(s.put("p", &id, &raw));
        std::fs::write(s.path(&key("p", &id)), b"short").unwrap();
        let mut stale = s.open_object("p", &id).unwrap();
        assert!(s.put("p", &other, &bytes));
        assert!(s.put("p", &id, &raw));
        assert!(s.read_some(&mut stale, 500).is_err());
        assert_eq!(s.get("p", &id).unwrap(), raw);
        let (big, bytes) = obj(3, 1001);
        assert!(!s.put("p", &big, &bytes));
        assert_eq!(s.get("p", &id).unwrap(), raw);
        drop(stale);
        drop(s);
        let s = Store::open(d.path(), 1000, 0, 2000).unwrap();
        assert!(!s.put("p", &id, &raw));
        assert_eq!(s.usage(), (0, 0));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn startup_counts_large_sparse_objects_at_full_size() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path(), 1 << 32, 1, 1 << 32).unwrap();
        let (id, raw) = obj(1, 100);
        assert!(s.put("p", &id, &raw));
        std::fs::File::create(s.path(&key("p", &id))).unwrap().set_len(1 << 32).unwrap();
        drop(s);
        let s = Store::open(d.path(), 1 << 32, 1, 1 << 32).unwrap();
        assert_eq!(s.usage(), (1, 1 << 32));
        assert_eq!(s.has("p", &id), Some(1 << 32));
    }

    fn obj(n: usize, len: usize) -> (ObjectId, Vec<u8>) {
        let mut raw = format!("veil:blob\n{n}:").into_bytes();
        raw.resize(len, b'x');
        (ObjectId::hash(&raw), raw)
    }

    fn files(dir: &Path) -> (usize, u64) {
        let (mut n, mut bytes) = (0, 0);
        for sub in std::fs::read_dir(dir.join("objects")).unwrap().flatten() {
            for f in std::fs::read_dir(sub.path()).unwrap().flatten() {
                n += 1;
                bytes += f.metadata().unwrap().len();
            }
        }
        (n, bytes)
    }

    #[test]
    fn the_store_keeps_its_bounds_and_evicts_the_least_recently_used() {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path(), 10_000, 1000, 2000).unwrap();
        let objs: Vec<_> = (0..30).map(|i| obj(i, 1000)).collect();
        for (i, (id, raw)) in objs.iter().enumerate() {
            assert!(s.put("p", id, raw));
            assert!(s.get("p", &objs[0].0).is_some(), "after {i}");
            assert!(s.usage().1 <= 10_000 && files(d.path()).1 <= 10_000);
        }
        assert_eq!(s.usage(), (10, 10_000));
        assert_eq!(files(d.path()), (10, 10_000));
        assert!(s.get("p", &objs[1].0).is_none(), "evicted");
        assert_eq!(s.get("p", &objs[29].0).as_deref(), Some(&objs[29].1[..]));
        assert!(!s.put("p", &objs[3].0, &objs[4].1));
        let big = obj(99, 2001);
        assert!(!s.put("p", &big.0, &big.1));
        assert!(s.get("q", &objs[29].0).is_none());
        let d2 = tempfile::tempdir().unwrap();
        let s2 = Store::open(d2.path(), u64::MAX, 3, 2000).unwrap();
        for (id, raw) in &objs[..8] {
            s2.put("p", id, raw);
        }
        assert_eq!(s2.usage().0, 3);
        assert_eq!(files(d2.path()).0, 3);
    }

    #[test]
    fn a_damaged_object_is_never_served_and_a_reopened_store_keeps_its_objects() {
        let d = tempfile::tempdir().unwrap();
        let (id, raw) = obj(1, 500);
        let (id2, raw2) = obj(2, 500);
        {
            let s = Store::open(d.path(), 1 << 20, 100, 1 << 20).unwrap();
            assert!(s.put("p", &id, &raw) && s.put("p", &id2, &raw2));
            let path = s.path(&key("p", &id));
            let mut b = std::fs::read(&path).unwrap();
            b[100] ^= 1;
            std::fs::write(&path, b).unwrap();
            assert!(s.get("p", &id).is_none(), "flipped byte");
            assert!(!path.exists(), "removed");
            assert!(s.has("p", &id).is_none());
            assert!(s.put("p", &id, &raw), "written again");
            assert_eq!(s.get("p", &id).unwrap(), raw);
            std::fs::remove_file(s.path(&key("p", &id2))).unwrap();
            assert!(s.get("p", &id2).is_none() && s.has("p", &id2).is_none());
        }
        std::fs::write(d.path().join("objects").join("zz"), b"junk").unwrap();
        std::fs::create_dir_all(d.path().join("objects/ab")).unwrap();
        std::fs::write(d.path().join("objects/ab/not-a-key"), b"junk").unwrap();
        let s = Store::open(d.path(), 1 << 20, 100, 1 << 20).unwrap();
        assert_eq!(s.get("p", &id).unwrap(), raw);
        assert_eq!(s.usage(), (1, 500));
        assert!(!d.path().join("objects/zz").exists() && !d.path().join("objects/ab/not-a-key").exists());
    }
}
