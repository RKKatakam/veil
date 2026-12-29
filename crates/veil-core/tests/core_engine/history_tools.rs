
use crate::adversarial_support;

use std::time::{Duration, Instant};

use adversarial_support::*;
use veil_core::{
    blame::{blame, BlameOptions, Origin, Stop, Unattributed},
    vfs::OverlayBackend, ObjectId, Repo, StorageBackend,
};

fn record_in(repo: &mut Repo, ws: &str, files: &[(&str, &str)]) -> ObjectId {
    let overlay: OverlayBackend = repo.workspace_overlay(ws).unwrap();
    for (path, data) in files {
        overlay.write(&p(path), data.as_bytes()).unwrap();
    }
    repo.snapshot_workspace(ws, &overlay).unwrap().snapshot
}

fn commit_in(repo: &mut Repo, ws: &str, files: &[(&str, &str)], msg: &str) -> ObjectId {
    record_in(repo, ws, files);
    repo.commit(ws, msg, true).unwrap().committed
}

fn origins(r: &Repo, rev: &ObjectId, path: &str, o: &BlameOptions) -> Vec<Option<ObjectId>> {
    blame(r, rev, &p(path), o)
        .unwrap()
        .lines
        .iter()
        .map(|l| match &l.origin {
            Origin::Snapshot { id, .. } => Some(*id),
            Origin::Unattributed(_) => None,
        })
        .collect()
}

#[test]
fn blame_attributes_each_line_to_the_change_that_introduced_it() {
    let (mut r, fs, _) = new_repo("alice");
    let c1 = commit_files(&mut r, &*fs, &[("f", "a\nb\nc\n")], "one");
    let c2 = commit_files(&mut r, &*fs, &[("f", "a\nB\nc\nd\n")], "two");
    let c3 = commit_files(&mut r, &*fs, &[("f", "z\na\nB\nc\nd\n"), ("other", "x\n")], "three");
    assert_eq!(origins(&r, &c3, "f", &BlameOptions::default()), [Some(c3), Some(c1), Some(c2), Some(c1), Some(c2)]);
    let o = BlameOptions { lines: Some((2, 3)), ..BlameOptions::default() };
    let b = blame(&r, &c3, &p("f"), &o).unwrap();
    assert_eq!(b.lines.iter().map(|l| l.number).collect::<Vec<_>>(), [2, 3]);
    assert_eq!(b.lines[0].text, b"a\n");
    assert_eq!(origins(&r, &c3, "other", &BlameOptions::default()), [Some(c3)]);
}

#[test]
fn blame_follows_a_rename_only_when_asked() {
    let (mut r, fs, _) = new_repo("alice");
    let c1 = commit_files(&mut r, &*fs, &[("old.rs", "one\ntwo\nthree\nfour\n")], "one");
    fs.remove_file(&p("old.rs")).unwrap();
    let c2 = commit_files(&mut r, &*fs, &[("new.rs", "one\ntwo\nthree\nfour\nfive\n")], "moved");
    assert_eq!(origins(&r, &c2, "new.rs", &BlameOptions::default()), vec![Some(c2); 5]);
    let follow = BlameOptions { follow: true, ..BlameOptions::default() };
    let b = blame(&r, &c2, &p("new.rs"), &follow).unwrap();
    assert!(matches!(&b.lines[0].origin, Origin::Snapshot { id, path } if *id == c1 && path.as_str() == "old.rs"));
    assert!(matches!(&b.lines[4].origin, Origin::Snapshot { id, .. } if *id == c2));
}

#[test]
fn blame_through_a_merge_takes_the_first_parent_holding_a_line() {
    let (mut r, fs, _) = new_repo("alice");
    let base = commit_files(&mut r, &*fs, &[("f", "1\n2\n3\n")], "base");
    r.set_tag("main", base, false).unwrap();
    r.create_workspace("side", vec![base]).unwrap();
    let s1 = commit_in(&mut r, "side", &[("f", "1\nshared\n2\n3\nside\n")], "side");
    let ours = commit_files(&mut r, &*fs, &[("f", "top\n1\nshared\n2\n3\n")], "ours");
    let m = r.merge(WS, ours, vec![s1], "merge", None).unwrap().snapshot;
    let got = origins(&r, &m, "f", &BlameOptions::default());
    // Both sides independently inserted "shared", so only the first parent's ID is correct.
    assert_eq!(got, [Some(ours), Some(base), Some(ours), Some(base), Some(base), Some(s1)]);
}

#[test]
fn a_diff_past_its_limit_is_coarse_not_wrong() {
    let (mut r, fs, _) = new_repo("alice");
    let body = |tag: &str| -> String { (0..20_000).map(|i| format!("{tag} {i}\n")).collect() };
    let c1 = commit_files(&mut r, &*fs, &[("f", &format!("head\n{}tail\n", body("a")))], "one");
    let c2 = commit_files(&mut r, &*fs, &[("f", &format!("head\n{}tail\n", body("b")))], "two");
    let b = blame(&r, &c2, &p("f"), &BlameOptions::default()).unwrap();
    assert!(b.coarse);
    assert!(matches!(&b.lines[0].origin, Origin::Snapshot { id, .. } if *id == c1));
    assert!(matches!(&b.lines.last().unwrap().origin, Origin::Snapshot { id, .. } if *id == c1));
    assert!(matches!(&b.lines[1].origin, Origin::Snapshot { id, .. } if *id == c2));
}

fn raw_chain(r: &Repo, n: usize, content: impl Fn(usize) -> String) -> ObjectId {
    let mut parent = r.root_id();
    for i in 0..n {
        let tree = raw_tree(r, vec![file("f", blob(r, content(i).as_bytes()))]);
        parent = raw_snapshot(r, vec![parent], tree, "x");
    }
    parent
}

#[test]
fn hostile_histories_are_bounded_by_the_budget() {
    let (r, _, _) = new_repo("alice");
    let n_lines = 2_000;
    let rewrite = raw_chain(&r, 300, |i| (0..n_lines).map(|l| format!("v{i} line {l}\n")).collect());
    let t = Instant::now();
    let b = blame(&r, &rewrite, &p("f"), &BlameOptions::default()).unwrap();
    assert_eq!(b.visited, 1, "everything is attributed at the first step");
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
    let keep_one = raw_chain(&r, 300, |i| {
        let mut s: String = (0..n_lines).map(|l| format!("v{i} line {l}\n")).collect();
        s.push_str("the one old line\n");
        s
    });
    let o = BlameOptions { work_budget: 50_000_000, ..BlameOptions::default() };
    let t = Instant::now();
    let b = blame(&r, &keep_one, &p("f"), &o).unwrap();
    let took = t.elapsed();
    eprintln!("measured: blame of a hostile 300-snapshot, 2 000-line history (budget 5e7): {took:?}, {} visits", b.visited);
    assert!(b.visited < 300);
    assert_eq!(b.stopped, Some(Stop::Budget));
    assert_eq!(b.lines.last().unwrap().origin, Origin::Unattributed(Unattributed::Budget));
    assert!(took < Duration::from_secs(if cfg!(debug_assertions) { 30 } else { 2 }), "{took:?}");
    if !cfg!(debug_assertions) {
        let t = Instant::now();
        let b = blame(&r, &keep_one, &p("f"), &BlameOptions::default()).unwrap();
        eprintln!("measured: the same with the default budget: {:?}, {} visits", t.elapsed(), b.visited);
        assert_eq!(b.stopped, Some(Stop::Budget));
        assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    }
    let o = BlameOptions { max_changes: 3, ..BlameOptions::default() };
    let b = blame(&r, &keep_one, &p("f"), &o).unwrap();
    assert_eq!((b.visited, b.stopped), (3, Some(Stop::MaxChanges)));
    assert_eq!(b.unattributed(), 1);
}
