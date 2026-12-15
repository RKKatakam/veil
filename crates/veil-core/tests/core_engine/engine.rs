
use std::sync::Arc;

use veil_core::{
    revset::resolve,
    tree::{lookup, walk_files},
    Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath,
};

const WS: &str = "default";

fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

fn new_repo(name: &str) -> (Repo, Arc<MemoryBackend>, Identity) {
    let fs = Arc::new(MemoryBackend::new());
    let id = Identity::generate(name);
    let repo = Repo::init(fs.clone(), Some(id.clone()), name).unwrap();
    (repo, fs, id)
}

fn snap(repo: &mut Repo, fs: &MemoryBackend) -> ObjectId {
    repo.snapshot_workspace(WS, fs).unwrap().snapshot
}

fn file_entry(repo: &Repo, rev: &ObjectId, path: &str) -> Option<veil_core::TreeEntry> {
    let tree = repo.snapshot(rev).unwrap().tree;
    lookup(repo.store(), &tree, &p(path)).unwrap()
}

#[test]
fn automatic_snapshots_and_stable_change_ids() {
    let (mut repo, fs, _) = new_repo("alice");
    let wc0 = repo.workspace_wc(WS).unwrap();
    let change = repo.snapshot(&wc0).unwrap().change_id;

    fs.write(&p("src/main.rs"), b"fn main() {}\n").unwrap();
    let wc1 = snap(&mut repo, &fs);
    assert_ne!(wc0, wc1, "editing a file records a new snapshot");
    assert_eq!(repo.snapshot(&wc1).unwrap().change_id, change, "same logical change");
    assert_eq!(repo.snapshot(&wc1).unwrap().predecessors, vec![wc0]);

    let op = repo.op_id();
    assert_eq!(snap(&mut repo, &fs), wc1);
    assert_eq!(repo.op_id(), op);

    let (committed, wc2) = repo.commit_working_copy(WS, "initial").unwrap();
    assert_eq!(repo.description(&repo.snapshot(&committed).unwrap()), "initial");
    assert_eq!(repo.snapshot(&wc2).unwrap().parents, vec![committed]);
    assert!(repo.is_empty_change(&wc2).unwrap());
}

#[test]
fn rewriting_a_parent_rebases_descendants() {
    let (mut repo, fs, _) = new_repo("alice");
    fs.write(&p("a.txt"), b"one\n").unwrap();
    snap(&mut repo, &fs);
    let (first, _) = repo.commit_working_copy(WS, "first").unwrap();
    fs.write(&p("b.txt"), b"two\n").unwrap();
    snap(&mut repo, &fs);
    let (second, _) = repo.commit_working_copy(WS, "second").unwrap();

    let new_first = repo.describe(first, "first, reworded").unwrap();
    let second_now = resolve(&repo, "@-", WS).unwrap();
    assert_ne!(second_now, second, "child was rebased");
    let s = repo.snapshot(&second_now).unwrap();
    assert_eq!(s.parents, vec![new_first]);
    assert_eq!(repo.description(&s), "second");
    assert!(file_entry(&repo, &second_now, "b.txt").is_some());
}

#[test]
fn undo_restores_previous_view() {
    let (mut repo, fs, _) = new_repo("alice");
    fs.write(&p("a.txt"), b"x").unwrap();
    snap(&mut repo, &fs);
    let before = repo.view().clone();
    repo.commit_working_copy(WS, "msg").unwrap();
    assert_ne!(repo.view(), &before);
    repo.undo().unwrap();
    assert_eq!(repo.view(), &before);
    assert!(repo.op_log(10).unwrap()[0].1.description.starts_with("undo"));
}

#[test]
fn secrets_never_enter_the_graph() {
    let (mut repo, fs, _) = new_repo("alice");
    fs.write(&p(".env"), b"DATABASE_URL=postgres://u:pw@db/prod\n").unwrap();
    fs.write(&p("svc/.env.production"), b"X=1").unwrap();
    fs.write(&p(".env.example"), b"DATABASE_URL=\n").unwrap();
    fs.write(&p("config.js"), b"const key = 'AKIAIOSFODNN7EXAMPLE';\n").unwrap();
    fs.write(&p("main.rs"), b"fn main() {}\n").unwrap();
    let out = repo.snapshot_workspace(WS, &*fs).unwrap();

    let files: Vec<String> = walk_files(repo.store(), &repo.snapshot(&out.snapshot).unwrap().tree)
        .unwrap()
        .into_iter()
        .map(|(p, _)| p.to_string())
        .collect();
    assert_eq!(files, vec![".env.example", "main.rs"]);
    assert_eq!(out.report.isolated, vec![p(".env"), p("svc/.env.production")]);
    assert_eq!(out.report.quarantined[0].0, p("config.js"));
    assert_eq!(out.report.quarantined[0].1[0].rule, "aws-access-key-id");

    repo.capture_local_files(&*fs, &out.report).unwrap();
    let vault = repo.vault_load().unwrap();
    assert!(vault.files.contains_key(".env"));
    assert!(vault.files.contains_key("config.js"));
}
