
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
};

use veil_core::{MemoryBackend, ObjectId, Repo, StorageBackend, VPath};

fn change_on(repo: &mut Repo, base: ObjectId, file: &str) -> ObjectId {
    let ws = repo.ephemeral_workspace(base).unwrap();
    ws.write(file, format!("{file}\n")).unwrap();
    repo.commit_ephemeral(&ws, file).unwrap().0
}

fn heads(repo: &Repo) -> HashSet<ObjectId> {
    let wc = repo.workspace_wc("default").unwrap();
    repo.view().heads.iter().copied().filter(|h| *h != wc).collect()
}

#[derive(Debug, Default)]
struct Counting {
    inner: MemoryBackend,
    objects_read: AtomicUsize,
}

impl StorageBackend for Counting {
    fn kind(&self) -> &'static str {
        "memory"
    }
    fn read(&self, path: &VPath) -> veil_core::Result<Vec<u8>> {
        if path.as_str().starts_with(".veil/objects/") {
            self.objects_read.fetch_add(1, Ordering::SeqCst);
        }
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
    fn list_dir(&self, path: &VPath) -> veil_core::Result<Vec<veil_core::vfs::DirEntry>> {
        self.inner.list_dir(path)
    }
    fn metadata(&self, path: &VPath) -> veil_core::Result<Option<veil_core::vfs::Metadata>> {
        self.inner.metadata(path)
    }
    fn set_executable(&self, path: &VPath, executable: bool) -> veil_core::Result<()> {
        self.inner.set_executable(path, executable)
    }
}

#[test]
fn a_rewrite_beside_an_old_head_does_not_read_the_history_between() {
    const LINE: usize = 300;
    let backend = Arc::new(Counting::default());
    let mut repo = Repo::init(backend.clone(), None, "t").unwrap();
    let root = repo.root_id();
    let old = change_on(&mut repo, root, "old.txt");
    let mut tip = root;
    for i in 0..LINE {
        tip = change_on(&mut repo, tip, &format!("f{i}.txt"));
    }
    assert_eq!(heads(&repo), HashSet::from([old, tip]));
    tip = repo.describe(tip, "first").unwrap();
    assert_eq!(heads(&repo), HashSet::from([old, tip]));

    drop(repo);
    let mut repo = Repo::open(backend.clone(), None, "t").unwrap();
    backend.objects_read.store(0, Ordering::SeqCst);
    let tip = repo.describe(tip, "second").unwrap();
    let read = backend.objects_read.load(Ordering::SeqCst);
    assert_eq!(heads(&repo), HashSet::from([old, tip]));
    assert_eq!(repo.snapshot(&tip).unwrap().description, veil_core::object::Text::Plain("second".into()));
    assert!(read < LINE / 4, "the rewrite read {read} objects: the line of {LINE} snapshots between the old head and the tip");
}

#[test]
fn an_old_head_under_a_new_one_is_dropped_whatever_the_operation_before_was() {
    for settled in [false, true] {
        let backend: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
        let mut repo = Repo::init(backend, None, "t").unwrap();
        let root = repo.root_id();
        let old = change_on(&mut repo, root, "old.txt");
        let mut other = change_on(&mut repo, root, "other.txt");
        if settled {
            other = repo.describe(other, "other, described").unwrap();
        }
        assert_eq!(heads(&repo), HashSet::from([old, other]), "settled: {settled}");
        let mut tx = repo.transaction("arrive and rewrite").unwrap();
        let tree = tx.repo().store().empty_tree().unwrap();
        let mut parent = old;
        for i in 0..2i64 {
            parent = tx
                .repo()
                .store()
                .put_snapshot(&veil_core::Snapshot {
                    parents: vec![parent],
                    change_id: veil_core::ChangeId::random(),
                    tree,
                    description: veil_core::object::Text::default(),
                    author: "t".into(),
                    timestamp: veil_core::now_millis() + i,
                    predecessors: vec![],
                    conflicts: vec![],
                    embargo: None,
                    agent: None,
                    abandoned: None,
                    attempts: vec![],
                    signature: None,
                })
                .unwrap();
        }
        tx.add_head(parent).unwrap();
        let mut described = (*tx.repo().snapshot(&other).unwrap()).clone();
        described.description = veil_core::object::Text::Plain("other, again".into());
        let other = tx.rewrite(other, described).unwrap();
        tx.commit().unwrap();
        assert_eq!(heads(&repo), HashSet::from([parent, other]), "settled: {settled}: the old head is under the new one");
        assert!(repo.held().visible().unwrap().contains(&old));
    }
}

#[test]
fn a_parent_left_by_a_rebase_is_a_head_only_without_other_descendants() {
    let backend: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
    let mut repo = Repo::init(backend, None, "t").unwrap();
    let root = repo.root_id();
    let a = change_on(&mut repo, root, "a.txt");
    let b = change_on(&mut repo, a, "b.txt");
    let mut line = a;
    for i in 0..3 {
        line = change_on(&mut repo, line, &format!("line{i}.txt"));
    }
    let c = change_on(&mut repo, root, "c.txt");
    let c = repo.describe(c, "c, described").unwrap();
    assert_eq!(heads(&repo), HashSet::from([b, line, c]));

    let b = repo.rebase(b, vec![c]).unwrap();
    assert_eq!(repo.snapshot(&b).unwrap().parents, vec![c]);
    assert_eq!(heads(&repo), HashSet::from([b, line]), "A is under the line's head");
    assert!(repo.held().visible().unwrap().contains(&a));

    let under = repo.snapshot(&line).unwrap().parents[0];
    let line = repo.rebase(line, vec![b]).unwrap();
    assert_eq!(repo.snapshot(&line).unwrap().parents, vec![b]);
    assert_eq!(heads(&repo), HashSet::from([line, under]));
    assert!(repo.held().visible().unwrap().contains(&a));
}

#[test]
fn a_head_left_under_another_by_an_operation_without_rewrites_is_dropped_by_the_next_rewrite() {
    let backend: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
    let mut repo = Repo::init(backend, None, "t").unwrap();
    let root = repo.root_id();
    let old = change_on(&mut repo, root, "old.txt");
    let other = change_on(&mut repo, root, "other.txt");
    let mut tx = repo.transaction("arrive").unwrap();
    let tree = tx.repo().store().empty_tree().unwrap();
    let mut parent = old;
    for i in 0..2i64 {
        parent = tx
            .repo()
            .store()
            .put_snapshot(&veil_core::Snapshot {
                parents: vec![parent],
                change_id: veil_core::ChangeId::random(),
                tree,
                description: veil_core::object::Text::default(),
                author: "t".into(),
                timestamp: veil_core::now_millis() + i,
                predecessors: vec![],
                conflicts: vec![],
                embargo: None,
                agent: None,
                abandoned: None,
                attempts: vec![],
                signature: None,
            })
            .unwrap();
    }
    tx.add_head(parent).unwrap();
    tx.commit().unwrap();
    assert_eq!(heads(&repo), HashSet::from([old, other, parent]), "nothing was rewritten: the old head stays");

    let other = repo.describe(other, "other, described").unwrap();
    assert_eq!(heads(&repo), HashSet::from([other, parent]));
    let other = repo.describe(other, "other, again").unwrap();
    assert_eq!(heads(&repo), HashSet::from([other, parent]));
}
