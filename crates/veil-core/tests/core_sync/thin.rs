
use std::{
    collections::HashSet,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
};

use veil_core::{
    object::{EntryKind, Object},
    promisor::{Located, Promisor},
    repo::{PartialConfig, PARTIAL_FORMAT, REPO_FORMAT},
    store::ObjectStore,
    tree::lookup,
    upgrade::{upgrade, UpgradeOptions},
    Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath, VeilError,
};

use crate::adversarial_support::{commit_files, p, read_at};

struct Server {
    store: Arc<ObjectStore>,
    tips: Vec<ObjectId>,
    down: AtomicBool,
    asked: Mutex<Vec<Located>>,
}

impl Server {
    fn there(&self, w: &Located) -> bool {
        let Ok(Object::Snapshot(s)) = self.store.get(&w.snapshot) else { return false };
        if w.path.is_empty() {
            return s.tree == w.id;
        }
        match lookup(&self.store, &s.tree, &VPath::new(&w.path).unwrap()) {
            Ok(Some(e)) if e.id == w.id => true,
            Ok(Some(e)) if e.kind == EntryKind::Conflict => {
                self.store.conflict(&e.id).is_ok_and(|c| c.referenced_ids().contains(&w.id))
            }
            _ => false,
        }
    }

    fn chain_reaches(&self, w: &Located, chain: &[ObjectId]) -> bool {
        struct Src<'a>(&'a ObjectStore);
        impl veil_core::hub::grant::ChainSource for Src<'_> {
            fn tree(&self, id: &ObjectId) -> veil_core::Result<Option<Arc<veil_core::object::Tree>>> {
                Ok(match self.0.get(id) {
                    Ok(Object::Tree(t)) => Some(Arc::new(t)),
                    _ => None,
                })
            }
            fn conflict_terms(&self, id: &ObjectId) -> veil_core::Result<Option<Vec<(ObjectId, u64)>>> {
                Ok(self.0.conflict(id).ok().map(|c| c.referenced_ids().into_iter().map(|t| (t, 0)).collect()))
            }
        }
        let Ok(Object::Snapshot(s)) = self.store.get(&w.snapshot) else { return false };
        veil_core::hub::grant::Chains::new(&Src(&self.store), s.tree).allows(chain, &w.id).unwrap()
    }
}

impl Promisor for Server {
    fn fetch(&self, wants: &[Located]) -> veil_core::Result<Vec<Option<Vec<u8>>>> {
        if self.down.load(Ordering::SeqCst) {
            return Err(VeilError::Unavailable("test server: connection refused".into()));
        }
        self.asked.lock().unwrap().extend(wants.iter().cloned());
        for w in wants {
            if let Some(chain) = &w.chain {
                assert_eq!(self.chain_reaches(w, chain), self.there(w), "chain {chain:?} and path {:?} of {}", w.path, w.id.short());
            }
        }
        Ok(wants
            .iter()
            .map(|w| {
                if !self.there(w) {
                    return None;
                }
                Some(self.store.get_raw(&w.id).unwrap())
            })
            .collect())
    }

    fn history(&self, tips: &[ObjectId], limit: usize) -> veil_core::Result<Vec<(ObjectId, Vec<u8>)>> {
        if self.down.load(Ordering::SeqCst) {
            return Err(VeilError::Unavailable("test server: connection refused".into()));
        }
        let mut out = Vec::new();
        let mut seen = HashSet::new();
        let mut queue: std::collections::VecDeque<ObjectId> = tips.iter().copied().collect();
        while let Some(id) = queue.pop_front() {
            if out.len() >= limit.max(tips.len()) || !seen.insert(id) {
                continue;
            }
            let Ok(raw) = self.store.get_raw(&id) else { continue };
            let Ok(Object::Snapshot(s)) = Object::decode(&raw) else { continue };
            queue.extend(s.parents.iter().copied());
            out.push((id, raw));
        }
        Ok(out)
    }

    fn server_tips(&self) -> Vec<ObjectId> {
        self.tips.clone()
    }

    fn generations(&self, snapshots: &[ObjectId]) -> veil_core::Result<Option<Vec<Option<u64>>>> {
        if self.down.load(Ordering::SeqCst) {
            return Err(VeilError::Unavailable("test server: connection refused".into()));
        }
        fn generation(store: &ObjectStore, id: &ObjectId, memo: &mut std::collections::HashMap<ObjectId, u64>) -> Option<u64> {
            if let Some(g) = memo.get(id) {
                return Some(*g);
            }
            let Ok(Object::Snapshot(s)) = store.get(id) else { return None };
            let mut parents = Vec::new();
            for p in &s.parents {
                parents.push(generation(store, p, memo)?);
            }
            let g = veil_core::graph_index::generation(s.timestamp, parents);
            memo.insert(*id, g);
            Some(g)
        }
        let mut memo = std::collections::HashMap::new();
        Ok(Some(snapshots.iter().map(|id| generation(&self.store, id, &mut memo)).collect()))
    }
}

struct Project {
    server: Arc<Server>,
    tip: ObjectId,
    id: Identity,
}

fn project() -> Project {
    let id = Identity::generate("alice");
    let fs = Arc::new(MemoryBackend::new());
    let mut repo = Repo::init(fs.clone(), Some(id.clone()), "alice").unwrap();
    commit_files(&mut repo, &*fs, &[("src/a.txt", "a one\n"), ("src/b.txt", "b one\n"), ("doc/r.md", "readme\n")], "one");
    let mut tip = commit_files(&mut repo, &*fs, &[("src/a.txt", "a two\n"), ("lib/x.rs", "fn x() {}\n")], "two");
    for i in 0..8 {
        tip = commit_files(&mut repo, &*fs, &[(&format!("gen/f{i}.txt"), &format!("generated {i} {}\n", "x".repeat(400)))], "gen");
    }
    let server = Arc::new(Server {
        store: repo.store().clone(),
        tips: vec![tip],
        down: AtomicBool::new(false),
        asked: Mutex::new(Vec::new()),
    });
    Project { server, tip, id }
}

fn thin(pr: &Project, limit: u64) -> (Repo, Arc<MemoryBackend>) {
    let fs = Arc::new(MemoryBackend::new());
    let repo = thin_unconnected(pr, &fs, limit);
    repo.store().set_promisor(pr.server.clone());
    (repo, fs)
}

fn thin_unconnected(pr: &Project, fs: &Arc<MemoryBackend>, limit: u64) -> Repo {
    let mut repo = Repo::init_for_clone_at(fs.clone(), Some(pr.id.clone()), "alice", 8).unwrap();
    repo.update_config(|c| {
        c.format = PARTIAL_FORMAT;
        c.min_vl = Some(veil_core::repo::min_vl_for_format(PARTIAL_FORMAT).into());
        c.partial = Some(PartialConfig { remote: "origin".into(), cache_limit: limit });
        Ok(())
    })
    .unwrap();
    let raw = pr.server.store.get_raw(&pr.tip).unwrap();
    repo.store().put_raw(&pr.tip, &raw).unwrap();
    let mut tx = repo.transaction("clone").unwrap();
    tx.view.remote_tags.insert("origin/main".into(), pr.tip);
    tx.commit().unwrap();
    repo
}

fn entry(repo: &Repo, rev: &ObjectId, path: &str) -> veil_core::TreeEntry {
    let tree = repo.snapshot(rev).unwrap().tree;
    lookup(repo.store(), &tree, &p(path)).unwrap().unwrap()
}

#[test]
fn a_read_fetches_from_the_server_at_the_path_where_it_was_met() {
    let pr = project();
    let (repo, _fs) = thin(&pr, 1 << 30);
    assert_eq!(read_at(&repo, &pr.tip, "src/a.txt"), b"a two\n");
    let e = entry(&repo, &pr.tip, "src/a.txt");
    let store = repo.store();
    assert!(store.has(&e.id) && !store.has_main(&e.id), "fetched objects go to the cache area only");
    assert!(store.cache().unwrap().has(&e.id));
    let asked = pr.server.asked.lock().unwrap().clone();
    let root = repo.snapshot(&pr.tip).unwrap().tree;
    let src = entry(&repo, &pr.tip, "src").id;
    assert_eq!(asked.len(), 3, "{asked:?}");
    for (id, path, chain) in [(root, "", vec![]), (src, "src", vec![root]), (e.id, "src/a.txt", vec![root, src])] {
        let want = asked.iter().find(|w| w.id == id).unwrap_or_else(|| panic!("{path}: {asked:?}"));
        assert_eq!((want.path.as_str(), want.snapshot), (path, pr.tip));
        assert_eq!(want.chain.as_ref(), Some(&chain), "{path}");
    }
}

#[test]
fn upgrading_format_9_keeps_the_marker_cache_and_on_demand_fetches() {
    let pr = project();
    let (repo, fs) = thin(&pr, 1 << 28);
    assert_eq!(repo.format(), PARTIAL_FORMAT);
    assert_eq!(read_at(&repo, &pr.tip, "src/a.txt"), b"a two\n");
    let cached = entry(&repo, &pr.tip, "src/a.txt").id;
    let fresh = entry(&repo, &pr.tip, "src/b.txt").id;
    let marker = repo.config().partial.clone().unwrap();
    assert!(repo.store().cache().unwrap().has(&cached));
    assert!(!repo.store().has(&fresh));
    drop(repo);

    let report = upgrade(fs.clone(), Some(pr.id.clone()), &UpgradeOptions::default()).unwrap();
    assert_eq!((report.from, report.to), (PARTIAL_FORMAT, REPO_FORMAT));
    let repo = Repo::open(fs, Some(pr.id), "alice").unwrap();
    assert_eq!(repo.format(), REPO_FORMAT);
    assert_eq!(repo.config().partial.as_ref(), Some(&marker));
    assert!(repo.store().cache().unwrap().has(&cached));
    assert_eq!(read_at(&repo, &pr.tip, "src/a.txt"), b"a two\n");
    assert!(!repo.store().has(&fresh));
    pr.server.asked.lock().unwrap().clear();
    repo.store().set_promisor(pr.server.clone());
    assert_eq!(read_at(&repo, &pr.tip, "src/b.txt"), b"b one\n");
    assert!(pr.server.asked.lock().unwrap().iter().any(|w| w.id == fresh && w.path == "src/b.txt"));
    assert!(repo.store().cache().unwrap().has(&fresh));
}

#[test]
fn an_unreachable_server_is_unavailable_never_hidden() {
    let pr = project();
    let (repo, _fs) = thin(&pr, 1 << 30);
    pr.server.down.store(true, Ordering::SeqCst);
    let tree = repo.snapshot(&pr.tip).unwrap().tree;
    let err = repo.store().tree(&tree).unwrap_err();
    assert!(matches!(err, VeilError::Unavailable(_)), "{err:?}");
    assert!(!err.is_unreadable());
    let wc = MemoryBackend::new();
    let err = repo.check_out_new(&wc, "default", pr.tip, None).unwrap_err();
    assert!(matches!(err, VeilError::Unavailable(_)), "{err:?}");
    assert!(!wc.exists(&p("src/a.txt")).unwrap());
    assert!(!err.to_string().contains(&tree.hex()[..12]), "{err}");
}

#[test]
fn a_command_without_a_connection_fails_instead_of_hiding() {
    let pr = project();
    let fs = Arc::new(MemoryBackend::new());
    let repo = thin_unconnected(&pr, &fs, 1 << 30);
    let tree = repo.snapshot(&pr.tip).unwrap().tree;
    let err = repo.store().tree(&tree).unwrap_err();
    assert!(matches!(err, VeilError::Unavailable(_)), "{err:?}");
}
