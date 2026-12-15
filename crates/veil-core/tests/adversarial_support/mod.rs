
#![allow(dead_code)]

use std::sync::Arc;

use veil_core::{
    id::ChangeId,
    object::{EntryKind, Object, Snapshot, Text, Tree, TreeEntry, Visibility},
    oplog::Tag,
    tree::lookup,
    Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath,
};

pub const WS: &str = "default";

pub fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

pub fn new_repo(name: &str) -> (Repo, Arc<MemoryBackend>, Identity) {
    let fs = Arc::new(MemoryBackend::new());
    let id = Identity::generate(name);
    let repo = Repo::init(fs.clone(), Some(id.clone()), name).unwrap();
    (repo, fs, id)
}

pub fn repo_for(name: &str, id: &Identity) -> (Repo, Arc<MemoryBackend>) {
    let fs = Arc::new(MemoryBackend::new());
    let repo = Repo::init(fs.clone(), Some(id.clone()), name).unwrap();
    (repo, fs)
}

pub fn snap(repo: &mut Repo, fs: &dyn StorageBackend) -> ObjectId {
    repo.snapshot_workspace(WS, fs).unwrap().snapshot
}

pub fn file_entry(repo: &Repo, rev: &ObjectId, path: &str) -> Option<TreeEntry> {
    let tree = repo.snapshot(rev).unwrap().tree;
    lookup(repo.store(), &tree, &p(path)).unwrap()
}

pub fn read_at(repo: &Repo, rev: &ObjectId, path: &str) -> Vec<u8> {
    let e = file_entry(repo, rev, path).unwrap_or_else(|| panic!("{path} missing"));
    veil_core::conflict::read_file_like(repo.store(), &e).unwrap()
}

pub fn seen(repo: &Repo, e: &TreeEntry) -> (Visibility, Vec<u8>) {
    match e.kind {
        EntryKind::Conflict => {
            let m = veil_core::conflict::materialize_entry(repo.store(), e, veil_core::conflict::Audience::Reader).unwrap();
            (m.visibility, m.content)
        }
        _ => (e.visibility.clone(), repo.store().read_entry(e).unwrap()),
    }
}

pub fn versions(repo: &Repo, e: &TreeEntry) -> Vec<(Visibility, Option<Vec<u8>>)> {
    let terms: Vec<TreeEntry> = match e.kind {
        EntryKind::Conflict => repo
            .store()
            .conflict(&e.id)
            .unwrap()
            .interleaved()
            .flatten()
            .map(|t| t.entry(&e.name))
            .collect(),
        _ => vec![e.clone()],
    };
    terms
        .into_iter()
        .map(|t| {
            let real = match repo.store().get_raw(&t.id) {
                Ok(raw) => veil_core::builder::object_visibility(&raw).unwrap_or(t.visibility.clone()),
                Err(_) => t.visibility.clone(),
            };
            (real, repo.store().read_blob(&t.id).ok())
        })
        .collect()
}

pub fn commit_files(repo: &mut Repo, fs: &dyn StorageBackend, files: &[(&str, &str)], msg: &str) -> ObjectId {
    for (path, data) in files {
        fs.write(&p(path), data.as_bytes()).unwrap();
    }
    snap(repo, fs);
    repo.commit_working_copy(WS, msg).unwrap().0
}

pub fn all_objects(backend: &dyn StorageBackend) -> Vec<(String, Vec<u8>)> {
    let root = p(".veil/objects");
    let mut out = Vec::new();
    if !backend.exists(&root).unwrap() {
        return out;
    }
    for d in backend.list_dir(&root).unwrap() {
        let dir = root.join(&d.name);
        for f in backend.list_dir(&dir).unwrap() {
            let data = backend.read(&dir.join(&f.name)).unwrap();
            out.push((format!("{}{}", d.name, f.name), data));
        }
    }
    out
}

pub fn backend_contains(backend: &dyn StorageBackend, needle: &[u8]) -> Vec<String> {
    let has = |data: &[u8]| data.windows(needle.len()).any(|w| w == needle);
    let files = veil_core::vfs::walk_files(backend, &VPath::root(), &|_| false).unwrap();
    let mut hits: Vec<String> = files
        .iter()
        .filter(|f| has(&backend.read(f).unwrap()))
        .map(|f| f.to_string())
        .collect();
    for (label, raw) in packed_objects(backend) {
        if has(&raw) {
            hits.push(label);
        }
    }
    hits
}

pub fn packed_objects(backend: &dyn StorageBackend) -> Vec<(String, Vec<u8>)> {
    use veil_core::{cache::LruCache, pack};
    let mut dirs = vec![VPath::new(".veil/objects/pack").unwrap()];
    let incoming = VPath::new(".veil/objects/incoming").unwrap();
    if let Ok(staged) = backend.list_dir(&incoming) {
        dirs.extend(staged.into_iter().filter(|e| e.kind == veil_core::vfs::NodeKind::Dir).map(|e| incoming.join(&e.name)));
    }
    let bases = LruCache::new(64 << 20);
    let mut out = Vec::new();
    for dir in dirs {
        let Ok(entries) = backend.list_dir(&dir) else { continue };
        for e in entries {
            let Some(name) = pack::name_from_index_file(&e.name) else { continue };
            let p = pack::Pack::open(backend, &dir, name).unwrap();
            for id in p.index().ids() {
                let raw = p.get(backend, id, &bases).unwrap().expect("indexed object is in its pack");
                out.push((format!("{}#{}", dir.join(&e.name), id.short()), raw));
            }
        }
    }
    out
}

pub fn file(name: &str, id: ObjectId) -> TreeEntry {
    TreeEntry {
        name: name.to_string(),
        kind: EntryKind::File,
        id,
        size: 0,
        executable: false,
        visibility: Visibility::Public,
    }
}

pub fn dir(name: &str, id: ObjectId) -> TreeEntry {
    TreeEntry::dir(name, id)
}

pub fn raw_tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
    repo.store().put(&Object::Tree(Tree { entries })).unwrap()
}

pub fn blob(repo: &Repo, data: &[u8]) -> ObjectId {
    repo.store().put(&Object::Blob(data.to_vec())).unwrap()
}

pub fn raw_snapshot(repo: &Repo, parents: Vec<ObjectId>, tree: ObjectId, desc: &str) -> ObjectId {
    repo.store()
        .put_snapshot(&Snapshot {
            parents,
            change_id: ChangeId::random(),
            tree,
            description: Text::Plain(desc.to_string()),
            author: "mallory".into(),
            timestamp: 1,
            predecessors: vec![],
            conflicts: vec![],
            signature: None,
            embargo: None,
            agent: None,
            abandoned: None,
            attempts: vec![],
        })
        .unwrap()
}

pub fn evil_remote(build: impl FnOnce(&Repo) -> ObjectId) -> (Arc<MemoryBackend>, ObjectId) {
    let backend = Arc::new(MemoryBackend::new());
    let mut remote = Repo::init_bare(backend.clone()).unwrap();
    let tree = build(&remote);
    let root = remote.root_id();
    let s = raw_snapshot(&remote, vec![root], tree, "totally normal commit");
    set_remote_tag(&mut remote, "main", s);
    (backend, s)
}

pub fn set_remote_tag(remote: &mut Repo, name: &str, target: ObjectId) {
    let mut tx = remote.transaction("evil").unwrap();
    tx.view.tags.insert(name.to_string(), Tag::new(target));
    tx.view.heads.insert(target);
    tx.commit().unwrap();
}

pub fn plant_raw_object(backend: &dyn StorageBackend, id: &ObjectId, raw: &[u8]) {
    let h = id.hex();
    backend
        .write(&p(&format!(".veil/objects/{}/{}", &h[..2], &h[2..])), raw)
        .unwrap();
}

pub fn pull_and_checkout(victim: &mut Repo, wc: &dyn StorageBackend, remote: Arc<dyn StorageBackend>) -> veil_core::Result<()> {
    veil_core::remote::pull(victim, "origin", remote)?;
    let main = victim.view().tags["main"].target;
    let old = victim.snapshot(&victim.workspace_wc(WS)?)?.tree;
    let wc_id = victim.new_change(WS, vec![main], "")?;
    let to = victim.snapshot(&wc_id)?.tree;
    victim.checkout_tree(wc, Some(&old), &to)?;
    Ok(())
}
