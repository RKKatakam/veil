
use std::sync::{Arc, Mutex};

use veil_core::{
    repo::REPO_FORMAT, remote,
    vfs::{DirEntry, Metadata},
    DiskBackend, Identity, MemoryBackend, Repo, Result, StorageBackend, VPath,
};

fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Call {
    Unsynced(String),
    Write(String),
    Barrier,
    Rename(String),
    CreateNew(String),
    Staged(String),
    Published(String),
}

fn is_op(c: &Call) -> bool {
    matches!(c, Call::Write(p) | Call::Published(p) if p.starts_with(".veil/ops/"))
}

fn is_head(c: &Call) -> bool {
    matches!(c, Call::CreateNew(p) | Call::Published(p) if p.starts_with(".veil/op_heads/"))
}

#[derive(Debug)]
struct Recorder {
    inner: Arc<dyn StorageBackend>,
    calls: Mutex<Vec<Call>>,
}

impl Recorder {
    fn take(&self) -> Vec<Call> {
        std::mem::take(&mut *self.calls.lock().unwrap())
    }
}

impl StorageBackend for Recorder {
    fn kind(&self) -> &'static str {
        "recorder"
    }
    fn read(&self, path: &VPath) -> Result<Vec<u8>> {
        self.inner.read(path)
    }
    fn write(&self, path: &VPath, data: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(Call::Write(path.to_string()));
        self.inner.write(path, data)
    }
    fn write_unsynced(&self, path: &VPath, data: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(Call::Unsynced(path.to_string()));
        self.inner.write_unsynced(path, data)
    }
    fn sync_barrier(&self) -> Result<()> {
        self.calls.lock().unwrap().push(Call::Barrier);
        self.inner.sync_barrier()
    }
    fn create_new(&self, path: &VPath, data: &[u8]) -> Result<bool> {
        self.calls.lock().unwrap().push(Call::CreateNew(path.to_string()));
        self.inner.create_new(path, data)
    }
    fn rename_unsynced(&self, from: &VPath, to: &VPath) -> Result<()> {
        self.calls.lock().unwrap().push(Call::Rename(to.to_string()));
        self.inner.rename_unsynced(from, to)
    }
    fn stage_unsynced(&self, path: &VPath, data: &[u8]) -> Result<()> {
        self.calls.lock().unwrap().push(Call::Staged(path.to_string()));
        self.inner.stage_unsynced(path, data)
    }
    fn publish_unsynced(&self, from: &VPath, to: &VPath) -> Result<()> {
        self.calls.lock().unwrap().push(Call::Published(to.to_string()));
        self.inner.publish_unsynced(from, to)
    }
    fn remove_file(&self, path: &VPath) -> Result<()> {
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
    fn set_executable(&self, path: &VPath, executable: bool) -> Result<()> {
        self.inner.set_executable(path, executable)
    }
    fn stat_clock(&self) -> Option<veil_core::vfs::StatClock> {
        self.inner.stat_clock()
    }
    fn create_stream<'a>(&'a self, dir: &VPath, durable: bool) -> Result<Box<dyn veil_core::vfs::StreamWriter + 'a>> {
        self.inner.create_stream(dir, durable)
    }
}

fn assert_ordered(calls: &[Call], what: &str, format: u32) {
    if format >= 6 {
        return assert_ordered_staged(calls, what);
    }
    let pos = |pred: &dyn Fn(&Call) -> bool| calls.iter().position(pred);
    let op = pos(&|c| matches!(c, Call::Write(p) if p.starts_with(".veil/ops/")))
        .unwrap_or_else(|| panic!("{what}: no op written: {calls:?}"));
    let head = pos(&|c| matches!(c, Call::Write(p) if p == ".veil/op_head")).expect("head written");
    let barrier = calls[..op]
        .iter()
        .rposition(|c| *c == Call::Barrier)
        .unwrap_or_else(|| panic!("{what}: no barrier before the op: {calls:?}"));
    let unsynced: Vec<usize> = (0..calls.len()).filter(|i| matches!(calls[*i], Call::Unsynced(_))).collect();
    assert!(!unsynced.is_empty(), "{what}: objects were written durably one by one");
    assert!(barrier < op && op < head, "{what}: order is objects, barrier, op, head: {calls:?}");
    assert!(unsynced.iter().all(|i| *i < barrier), "{what}: unsynced write after the barrier: {calls:?}");
    for c in calls {
        if let Call::Unsynced(p) = c {
            assert!(p.starts_with(".veil/objects/"), "{what}: only objects are written unsynced ({p})");
        }
    }
}

fn assert_ordered_staged(calls: &[Call], what: &str) {
    let pos = |pred: &dyn Fn(&Call) -> bool| calls.iter().position(pred).unwrap_or_else(|| panic!("{what}: {calls:?}"));
    let barrier_after = |i: usize| i + 1 + calls[i + 1..].iter().position(|c| *c == Call::Barrier).unwrap_or_else(|| panic!("{what}: no barrier after call {i}: {calls:?}"));
    let op = pos(&is_op);
    let head = pos(&is_head);
    let staged: Vec<(usize, &String)> = calls.iter().enumerate().filter_map(|(i, c)| match c {
        Call::Staged(p) => Some((i, p)),
        _ => None,
    }).collect();
    assert!(staged.len() > 2, "{what}: objects were written durably one by one: {calls:?}");
    assert!(staged.iter().all(|(_, p)| p.starts_with(".veil/objects/incoming/tx-")), "{what}: staged outside the transaction's directory: {calls:?}");
    assert!(staged.iter().any(|(_, p)| p.ends_with("/operation")) && staged.iter().any(|(_, p)| p.ends_with("/head")), "{what}: the operation and its head are staged: {calls:?}");
    let first = barrier_after(staged.last().unwrap().0);
    assert!(calls[..first].iter().all(|c| !matches!(c, Call::Published(_) | Call::Rename(_))), "{what}: a name before the first barrier: {calls:?}");
    let objects: Vec<usize> = (0..calls.len()).filter(|i| matches!(&calls[*i], Call::Published(p) if p.starts_with(".veil/objects/"))).collect();
    assert!(!objects.is_empty(), "{what}: no object published: {calls:?}");
    assert!(objects.iter().all(|i| *i > first), "{what}: {calls:?}");
    let second = barrier_after(*objects.last().unwrap());
    assert!(op > second, "{what}: the operation is named after its objects are durable: {calls:?}");
    let third = barrier_after(op);
    assert!(head > third, "{what}: the head is named after its operation is durable: {calls:?}");
    barrier_after(head);
    assert!(calls.iter().all(|c| !matches!(c, Call::Unsynced(p) | Call::Write(p) if p.starts_with(".veil/objects/") || p.starts_with(".veil/ops/"))), "{what}: {calls:?}");
}

#[test]
fn transactions_sync_objects_once_before_the_operation() {
    let tmp = tempfile::tempdir().unwrap();
    for (n, (format, inner)) in [
        (REPO_FORMAT, Arc::new(MemoryBackend::new()) as Arc<dyn StorageBackend>),
        (REPO_FORMAT, Arc::new(DiskBackend::new(tmp.path().join("8"))) as Arc<dyn StorageBackend>),
    ]
    .into_iter()
    .enumerate()
    {
        let _ = n;
        let rec = Arc::new(Recorder {
            inner: inner.clone(),
            calls: Mutex::default(),
        });
        let id = Identity::generate("alice");
        let mut repo = Repo::init_for_clone_at(rec.clone(), Some(id.clone()), "alice", format).unwrap();
        for i in 0..50 {
            inner.write(&p(&format!("src/d{}/f{i}.txt", i % 5)), format!("{i}\n").as_bytes()).unwrap();
        }
        rec.take();
        repo.snapshot_workspace("default", &*inner).unwrap();
        assert_ordered(&rec.take(), "snapshot", format);
        let (c, _) = repo.commit_working_copy("default", "c").unwrap();
        repo.set_tag("main", c, false).unwrap();

        let clone_fs = Arc::new(Recorder {
            inner: Arc::new(MemoryBackend::new()),
            calls: Mutex::default(),
        });
        let mut clone = Repo::init_for_clone_at(clone_fs.clone(), Some(id.clone()), "alice", format).unwrap();
        clone_fs.take();
        remote::pull(&mut clone, "origin", rec.clone()).unwrap();
        assert_ordered(&clone_fs.take(), "pull", format);
        assert_eq!(clone.view().tags["main"].target, c);
    }
}

#[test]
fn disk_unsynced_writes_are_visible_and_complete() {
    let tmp = tempfile::tempdir().unwrap();
    let fs = DiskBackend::new(tmp.path());
    for i in 0..200 {
        fs.write_unsynced(&p(&format!("a/b{}/f{i}", i % 7)), format!("data {i}").as_bytes()).unwrap();
    }
    assert_eq!(fs.read(&p("a/b3/f10")).unwrap(), b"data 10");
    fs.write(&p("x"), b"1").unwrap();
    fs.set_executable(&p("x"), true).unwrap();
    fs.write_unsynced(&p("x"), b"2").unwrap();
    assert!(fs.metadata(&p("x")).unwrap().unwrap().executable || cfg!(not(unix)));
    fs.remove_file(&p("a/b0/f0")).unwrap();
    fs.sync_barrier().unwrap();
    fs.sync_barrier().unwrap(); // nothing left: a no-op
    let leftovers = walkdir(tmp.path()).into_iter().filter(|n| n.contains(".vltmp")).count();
    assert_eq!(leftovers, 0);
    let threads: Vec<_> = (0..4)
        .map(|t| {
            let fs = fs.clone();
            std::thread::spawn(move || {
                for i in 0..50 {
                    fs.write_unsynced(&p(&format!("c/{t}/{i}")), b"z").unwrap();
                    if i % 10 == 0 {
                        fs.sync_barrier().unwrap();
                    }
                }
                fs.sync_barrier().unwrap();
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(fs.read(&p("c/3/49")).unwrap(), b"z");
}

fn walkdir(dir: &std::path::Path) -> Vec<String> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            out.extend(walkdir(&e.path()));
        } else {
            out.push(e.file_name().to_string_lossy().into_owned());
        }
    }
    out
}

