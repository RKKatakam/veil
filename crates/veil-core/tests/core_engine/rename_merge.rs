
use crate::adversarial_support;

use std::collections::BTreeMap;

use adversarial_support::*;
use veil_core::{
    conflict::Merge,
    merge::{merge_trees, RenameMerge, RenameSide},
    object::{EntryKind, Tree, TreeEntry, Visibility},
    ObjectId, Repo,
};

fn repo() -> Repo {
    let (r, _, _) = new_repo("alice");
    r.keys().create_scope("ops").unwrap();
    r
}

fn fe(r: &Repo, data: &str, vis: &Visibility) -> TreeEntry {
    let id = r.store().store_file(data.as_bytes(), vis).unwrap();
    TreeEntry { size: data.len() as u64, visibility: vis.clone(), ..file("x", id) }
}

fn tree(r: &Repo, files: &[(&str, TreeEntry)]) -> ObjectId {
    fn build(r: &Repo, files: &BTreeMap<Vec<String>, TreeEntry>, prefix: &[String]) -> ObjectId {
        let mut t = Tree::default();
        let mut subdirs: BTreeMap<String, ()> = BTreeMap::new();
        for (path, e) in files {
            if path.len() <= prefix.len() || path[..prefix.len()] != *prefix {
                continue;
            }
            let rest = &path[prefix.len()..];
            if rest.len() == 1 {
                t.insert(TreeEntry { name: rest[0].clone(), ..e.clone() });
            } else {
                subdirs.insert(rest[0].clone(), ());
            }
        }
        for d in subdirs.keys() {
            let mut p = prefix.to_vec();
            p.push(d.clone());
            t.insert(TreeEntry::dir(d, build(r, files, &p)));
        }
        r.store().put_tree(&t).unwrap()
    }
    let map: BTreeMap<Vec<String>, TreeEntry> = files.iter().map(|(p, e)| (p.split('/').map(str::to_string).collect(), e.clone())).collect();
    build(r, &map, &[])
}

fn at(r: &Repo, t: &ObjectId, path: &str) -> Option<TreeEntry> {
    veil_core::tree::lookup(r.store(), t, &p(path)).unwrap()
}

fn content(r: &Repo, t: &ObjectId, path: &str) -> String {
    let e = at(r, t, path).unwrap_or_else(|| panic!("{path} missing"));
    assert_eq!(e.kind, EntryKind::File, "{path} is a file");
    String::from_utf8(r.store().read_blob(&e.id).unwrap()).unwrap()
}

fn lines(prefix: &str, n: usize) -> String {
    (0..n).map(|i| format!("{prefix} line {i}\n")).collect()
}

fn edit_line(text: &str, i: usize, with: &str) -> String {
    text.lines().enumerate().map(|(j, l)| if j == i { format!("{with}\n") } else { format!("{l}\n") }).collect()
}

#[test]
fn an_edit_follows_a_rename_made_on_the_other_side() {
    let r = repo();
    let body = lines("a", 10);
    let base = tree(&r, &[("a.txt", fe(&r, &body, &Visibility::Public))]);
    let renamed = tree(&r, &[("dir/b.txt", fe(&r, &body, &Visibility::Public))]);
    let edited_body = edit_line(&body, 7, "EDITED");
    let edited = tree(&r, &[("a.txt", fe(&r, &edited_body, &Visibility::Public))]);
    for (ours, theirs, side) in [(renamed, edited, RenameSide::Ours), (edited, renamed, RenameSide::Theirs)] {
        let m = merge_trees(r.store(), Some(base), ours, theirs).unwrap();
        assert!(m.conflicts.is_empty(), "{:?}", m.conflicts);
        assert!(at(&r, &m.tree, "a.txt").is_none(), "nothing left at the old name");
        assert_eq!(content(&r, &m.tree, "dir/b.txt"), edited_body);
        assert_eq!(m.renames.len(), 1);
        let f = &m.renames[0];
        assert_eq!((f.from.as_str(), f.to.as_str(), f.side, &f.how, f.score), ("a.txt", "dir/b.txt", side, &RenameMerge::Followed, 100));
        assert!(f.sealed.is_none());
    }
}

#[test]
fn a_renamed_and_edited_file_merges_with_an_edit_of_the_old_name() {
    let r = repo();
    let body = lines("a", 12);
    let base = tree(&r, &[("a.txt", fe(&r, &body, &Visibility::Public))]);
    let ours_body = edit_line(&body, 1, "OURS");
    let theirs_body = edit_line(&body, 10, "THEIRS");
    let ours = tree(&r, &[("b.txt", fe(&r, &ours_body, &Visibility::Public))]);
    let theirs = tree(&r, &[("a.txt", fe(&r, &theirs_body, &Visibility::Public))]);
    let m = merge_trees(r.store(), Some(base), ours, theirs).unwrap();
    assert!(m.conflicts.is_empty(), "{:?}", m.conflicts);
    assert_eq!(content(&r, &m.tree, "b.txt"), edit_line(&ours_body, 10, "THEIRS"));
    assert!(m.renames[0].score < 100);
    let clash = tree(&r, &[("a.txt", fe(&r, &edit_line(&body, 1, "CLASH"), &Visibility::Public))]);
    let m = merge_trees(r.store(), Some(base), ours, clash).unwrap();
    assert_eq!(m.conflicts, vec![p("b.txt")]);
    assert_eq!(at(&r, &m.tree, "b.txt").unwrap().kind, EntryKind::Conflict);
    assert!(at(&r, &m.tree, "a.txt").is_none());
}

#[test]
fn both_sides_renaming_the_same_way_merge_their_edits_there() {
    let r = repo();
    let body = lines("a", 12);
    let base = tree(&r, &[("a.txt", fe(&r, &body, &Visibility::Public))]);
    let ours = tree(&r, &[("b.txt", fe(&r, &edit_line(&body, 1, "OURS"), &Visibility::Public))]);
    let theirs = tree(&r, &[("b.txt", fe(&r, &edit_line(&body, 10, "THEIRS"), &Visibility::Public))]);
    let m = merge_trees(r.store(), Some(base), ours, theirs).unwrap();
    assert!(m.conflicts.is_empty(), "an add/add would conflict: {:?}", m.conflicts);
    assert_eq!(content(&r, &m.tree, "b.txt"), edit_line(&edit_line(&body, 1, "OURS"), 10, "THEIRS"));
    assert_eq!(m.renames[0].how, RenameMerge::Both);
}

fn shape(r: &Repo, t: &ObjectId, path: &str) -> (Vec<bool>, Vec<bool>) {
    let e = at(r, t, path).unwrap();
    assert_eq!(e.kind, EntryKind::Conflict, "{path} is a conflict");
    let m = Merge::of_conflict(r.store().conflict(&e.id).unwrap());
    (m.adds.iter().map(Option::is_some).collect(), m.removes.iter().map(Option::is_some).collect())
}

#[test]
fn rename_delete_is_a_conflict_at_the_new_name() {
    let r = repo();
    let body = lines("a", 10);
    let base = tree(&r, &[("a.txt", fe(&r, &body, &Visibility::Public)), ("keep", fe(&r, "k\n", &Visibility::Public))]);
    let renamed = tree(&r, &[("b.txt", fe(&r, &body, &Visibility::Public)), ("keep", fe(&r, "k\n", &Visibility::Public))]);
    let deleted = tree(&r, &[("keep", fe(&r, "k\n", &Visibility::Public))]);
    let m = merge_trees(r.store(), Some(base), renamed, deleted).unwrap();
    assert_eq!(m.conflicts, vec![p("b.txt")]);
    assert_eq!(shape(&r, &m.tree, "b.txt"), (vec![true, false], vec![true]), "ours renamed, theirs deleted");
    assert_eq!(m.renames[0].how, RenameMerge::RenameDelete);
    let m = merge_trees(r.store(), Some(base), deleted, renamed).unwrap();
    assert_eq!(shape(&r, &m.tree, "b.txt"), (vec![false, true], vec![true]), "ours deleted, theirs renamed");
}
