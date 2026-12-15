
use crate::adversarial_support;

use std::sync::Arc;

use adversarial_support::*;
use veil_core::{
    conflict::Pick,
    object::Visibility, EntryKind, MemoryBackend, ObjectId, Repo, StorageBackend, TreeEntry,
};

fn team() -> Visibility {
    Visibility::Cloaked { scope: "team".into() }
}

fn wc_tree(repo: &Repo) -> ObjectId {
    repo.snapshot(&repo.workspace_wc(WS).unwrap()).unwrap().tree
}

fn sync(repo: &Repo, fs: &dyn StorageBackend, from: ObjectId) {
    repo.checkout_tree(fs, Some(&from), &wc_tree(repo)).unwrap();
}

fn entry(repo: &Repo, path: &str) -> TreeEntry {
    let wc = repo.workspace_wc(WS).unwrap();
    file_entry(repo, &wc, path).unwrap_or_else(|| panic!("{path} missing"))
}

fn conflicts(repo: &Repo) -> Vec<String> {
    repo.snapshot(&repo.workspace_wc(WS).unwrap()).unwrap().conflicts.clone()
}

struct World {
    repo: Repo,
    fs: Arc<MemoryBackend>,
    _base: ObjectId,
    ours: ObjectId,
    theirs: ObjectId,
}

fn world(theirs_sealed: bool) -> World {
    let (mut repo, fs, _) = new_repo("alice");
    let base = commit_files(&mut repo, &*fs, &[("f.txt", "a\nb\nc\n"), ("other.txt", "x\n")], "base");
    let ours = commit_files(&mut repo, &*fs, &[("f.txt", "a\nOURS\nc\n")], "ours");
    let theirs = if theirs_sealed {
        let store = repo.store();
        let mut root = (*store.tree(&repo.snapshot(&base).unwrap().tree).unwrap()).clone();
        let mut e = root.get("f.txt").unwrap().clone();
        e.id = store.store_file(b"a\nTHEIRS\nc\n", &team()).unwrap();
        e.size = "a\nTHEIRS\nc\n".len() as u64;
        e.visibility = team();
        root.insert(e);
        raw_snapshot(&repo, vec![base], store.put_tree(&root).unwrap(), "theirs")
    } else {
        repo.create_workspace("t", vec![base]).unwrap();
        let o = repo.workspace_overlay("t").unwrap();
        o.write(&p("f.txt"), b"a\nTHEIRS\nc\n").unwrap();
        repo.snapshot_workspace("t", &o).unwrap().snapshot
    };
    World { repo, fs, _base: base, ours, theirs }
}

impl World {
    fn merge(&mut self) -> ObjectId {
        let before = wc_tree(&self.repo);
        let m = self.repo.merge(WS, self.ours, vec![self.theirs], "merge", None).unwrap();
        assert_eq!(m.conflicts, vec!["f.txt".to_string()]);
        sync(&self.repo, &*self.fs, before);
        m.snapshot
    }

    fn disk(&self, path: &str) -> String {
        String::from_utf8(self.fs.read(&p(path)).unwrap()).unwrap()
    }

    fn snap(&mut self) -> veil_core::builder::BuildReport {
        self.repo.snapshot_workspace(WS, &*self.fs).unwrap().report
    }
}

#[test]
fn a_merge_records_a_conflict_entry_rendered_only_on_checkout() {
    let mut w = world(false);
    let m = w.merge();
    let e = file_entry(&w.repo, &m, "f.txt").unwrap();
    assert_eq!(e.kind, EntryKind::Conflict);
    assert!(e.visibility.is_public() && !e.executable && e.size == 0);
    let c = w.repo.store().conflict(&e.id).unwrap();
    assert_eq!((c.adds.len(), c.removes.len()), (2, 1));
    for id in w.repo.store().list_objects().unwrap() {
        if let Ok(b) = w.repo.store().read_blob(&id) {
            assert!(!String::from_utf8_lossy(&b).contains("<<<<<<<"), "a marker file was stored");
        }
    }
    let text = w.disk("f.txt");
    assert_eq!(text, "a\n<<<<<<< ours\nOURS\n||||||| original\nb\n=======\nTHEIRS\n>>>>>>> theirs\nc\n");
    assert_eq!(w.repo.snapshot(&m).unwrap().conflicts, vec!["f.txt"]);
    w.snap();
    assert_eq!(conflicts(&w.repo), vec!["f.txt"]);
    assert_eq!(entry(&w.repo, "f.txt").kind, EntryKind::Conflict);
}

#[test]
fn removing_the_markers_resolves_the_conflict() {
    let mut w = world(false);
    w.merge();
    w.fs.write(&p("f.txt"), b"a\nBOTH\nc\n").unwrap();
    w.snap();
    let e = entry(&w.repo, "f.txt");
    assert_eq!(e.kind, EntryKind::File);
    assert_eq!(read_at(&w.repo, &w.repo.workspace_wc(WS).unwrap(), "f.txt"), b"a\nBOTH\nc\n");
    assert!(conflicts(&w.repo).is_empty());
}

#[test]
fn deleting_the_file_resolves_the_conflict_as_a_deletion() {
    let mut w = world(false);
    w.merge();
    w.fs.remove_file(&p("f.txt")).unwrap();
    w.snap();
    assert!(file_entry(&w.repo, &w.repo.workspace_wc(WS).unwrap(), "f.txt").is_none());
    assert!(conflicts(&w.repo).is_empty());
}

#[test]
fn a_partly_edited_copy_stays_a_conflict_with_its_sides_parsed_back() {
    let mut w = world(false);
    w.merge();
    let text = w.disk("f.txt").replace("a\n", "A-EDITED\n").replace("THEIRS\n", "THEIRS-2\n");
    w.fs.write(&p("f.txt"), text.as_bytes()).unwrap();
    w.snap();
    let e = entry(&w.repo, "f.txt");
    assert_eq!(e.kind, EntryKind::Conflict, "markers left: still a conflict");
    assert_eq!(conflicts(&w.repo), vec!["f.txt"]);
    let c = w.repo.store().conflict(&e.id).unwrap();
    let read = |t: &Option<veil_core::ConflictTerm>| String::from_utf8(w.repo.store().read_blob(&t.as_ref().unwrap().id).unwrap()).unwrap();
    assert_eq!(read(&c.adds[0]), "A-EDITED\nOURS\nc\n");
    assert_eq!(read(&c.adds[1]), "A-EDITED\nTHEIRS-2\nc\n");
    assert_eq!(read(&c.removes[0]), "A-EDITED\nb\nc\n");
    let id = w.repo.workspace_wc(WS).unwrap();
    w.snap();
    assert_eq!(w.repo.workspace_wc(WS).unwrap(), id);
    w.repo.resolve_conflicts(WS, &[p("f.txt")], Pick::Theirs).unwrap();
    assert_eq!(read_at(&w.repo, &w.repo.workspace_wc(WS).unwrap(), "f.txt"), b"A-EDITED\nTHEIRS-2\nc\n");
}
