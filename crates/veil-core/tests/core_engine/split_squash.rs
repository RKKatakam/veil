
use crate::adversarial_support;


use adversarial_support::*;
use veil_core::{
    commands::ChangeParts,
    selection::{self, HunkRef, Selection, Spec}, ObjectId, Repo, StorageBackend,
};

fn wc(repo: &Repo) -> ObjectId {
    repo.workspace_wc(WS).unwrap()
}

fn tree_of(repo: &Repo, id: &ObjectId) -> ObjectId {
    repo.snapshot(id).unwrap().tree
}

const OLD: &str = "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\n";
const NEW: &str = "1\nTWO\n3\n4\n5\nSIX\n7\n8\n9\n10\n11\n12\n13\n14\n15\n16\n17\n18\n19\n20\nextra\n";

fn world() -> (Repo, std::sync::Arc<veil_core::MemoryBackend>, ObjectId) {
    let (mut repo, fs, _) = new_repo("alice");
    let base = commit_files(&mut repo, &*fs, &[("a.txt", OLD), ("b.txt", "b\n")], "base");
    fs.write(&p("a.txt"), NEW.as_bytes()).unwrap();
    fs.write(&p("b.txt"), b"B\n").unwrap();
    fs.write(&p("c.txt"), b"c\n").unwrap();
    snap(&mut repo, &*fs);
    (repo, fs, base)
}

fn spec(path: &str, hunks: &[&str]) -> Spec {
    Spec { path: p(path), hunks: (!hunks.is_empty()).then(|| hunks.iter().map(|h| HunkRef::parse(h).unwrap()).collect()) }
}

fn parts_of(repo: &Repo, id: &ObjectId) -> ChangeParts {
    repo.change_parts(id, true).unwrap()
}

#[test]
fn split_by_hunk_keeps_the_change_id_on_the_rest() {
    let (mut repo, _fs, base) = world();
    let c = wc(&repo);
    let orig = repo.snapshot(&c).unwrap();
    repo.describe(c, "the work").unwrap();
    let c = wc(&repo);
    let parts = parts_of(&repo, &c);
    let sel = selection::select(&parts.units, &[spec("a.txt", &["1.2", "2"]), spec("c.txt", &[])]).unwrap();
    let before_op = repo.op_id();
    let view_before = repo.view().clone();
    let r = repo.split(&parts, &sel, Some("first")).unwrap();

    let first = repo.snapshot(&r.first).unwrap();
    let second = repo.snapshot(&r.second).unwrap();
    assert_eq!(first.parents, vec![base]);
    assert_eq!(second.parents, vec![r.first]);
    assert_eq!(second.change_id, orig.change_id, "the rest keeps the change id");
    assert_ne!(first.change_id, orig.change_id);
    assert_eq!(repo.description(&second), "the work");
    assert_eq!(repo.description(&first), "first");
    assert_eq!(second.tree, tree_of(&repo, &c), "the rest is the original tree");
    assert_eq!(wc(&repo), r.second, "the working copy follows the change");
    assert_eq!(read_at(&repo, &r.first, "a.txt"), format!("{}extra\n", OLD.replacen("\n6\n", "\nSIX\n", 1)).as_bytes());
    assert_eq!(read_at(&repo, &r.first, "b.txt"), b"b\n");
    assert_eq!(read_at(&repo, &r.first, "c.txt"), b"c\n");

    assert_ne!(repo.op_id(), before_op);
    repo.undo().unwrap();
    assert_eq!(repo.view(), &view_before);
}

#[test]
fn empty_halves_are_refused() {
    let (mut repo, _fs, _) = world();
    let c = wc(&repo);
    let parts = parts_of(&repo, &c);
    let op = repo.op_id();
    let e = repo.split(&parts, &Selection::new(), None).unwrap_err().to_string();
    assert!(e.contains("nothing chosen"), "{e}");
    let all = selection::select(&parts.units, &[spec("", &[])]).unwrap();
    let e = repo.split(&parts, &all, None).unwrap_err().to_string();
    assert!(e.contains("everything chosen"), "{e}");
    let each = selection::select(&parts.units, &[spec("a.txt", &["1", "2"]), spec("b.txt", &["1"]), spec("c.txt", &["1"])]).unwrap();
    assert!(repo.split(&parts, &each, None).unwrap_err().to_string().contains("everything chosen"));
    assert_eq!(repo.op_id(), op, "nothing was recorded");
    let e = repo.squash_into(c, None, Some((&parts, &Selection::new()))).unwrap_err().to_string();
    assert!(e.contains("nothing chosen"), "{e}");
}

#[test]
fn specs_that_name_nothing_are_errors() {
    let (repo, _fs, _) = world();
    let parts = parts_of(&repo, &wc(&repo));
    for (s, want) in [
        (spec("nope.txt", &[]), "changes at nope.txt"),
        (spec("a.txt", &["3"]), "has no hunk 3"),
        (spec("a.txt", &["1.3"]), "has no block 3"),
        (spec("a.txt", &["mode"]), "executable bit does not change"),
        (spec("nope.txt", &["1"]), "a changed file nope.txt"),
    ] {
        let e = selection::select(&parts.units, &[s]).unwrap_err().to_string();
        assert!(e.contains(want), "{e}");
    }
}

#[test]
fn a_stale_reading_is_refused() {
    let (mut repo, _fs, _) = world();
    let c = wc(&repo);
    let parts = parts_of(&repo, &c);
    let sel = selection::select(&parts.units, &[spec("b.txt", &[])]).unwrap();
    repo.describe(c, "rewritten meanwhile").unwrap();
    let e = repo.split(&parts, &sel, None).unwrap_err().to_string();
    assert!(e.contains("no longer in the history"), "{e}");
    let e = repo.squash_into(c, None, Some((&parts, &sel))).unwrap_err().to_string();
    assert!(e.contains("no longer in the history"), "{e}");
}
