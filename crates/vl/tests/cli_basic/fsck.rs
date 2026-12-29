
use std::path::{Path, PathBuf};

use crate::{adversarial_support::text, snapshot_dir, vl};

fn ok(home: &Path, cwd: &Path, args: &[&str]) -> String {
    let o = vl(home, cwd, args);
    assert!(o.status.success(), "vl {args:?} failed:\n{}", text(&o));
    text(&o)
}

fn objects(repo: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for d in std::fs::read_dir(repo.join(".veil/objects")).unwrap() {
        let d = d.unwrap();
        if d.file_type().unwrap().is_dir() {
            for f in std::fs::read_dir(d.path()).unwrap() {
                out.push(f.unwrap().path());
            }
        }
    }
    out.sort();
    out
}

fn setup() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let repo = tmp.path().join("repo");
    std::fs::create_dir_all(repo.join("secrets")).unwrap();
    std::fs::write(repo.join("a.txt"), "hello\n").unwrap();
    std::fs::write(repo.join("secrets/.env.prod"), "password: hunter2\n").unwrap();
    ok(&home, &repo, &["init"]);
    ok(&home, &repo, &["cloak", "secrets/.env.prod"]);
    ok(&home, &repo, &["commit", "-m", "one"]);
    std::fs::write(repo.join("a.txt"), "hello again\n").unwrap();
    ok(&home, &repo, &["commit", "-m", "two"]);
    (tmp, home, repo)
}

#[test]
fn fsck_passes_on_a_healthy_repository_and_writes_nothing() {
    let (_tmp, home, repo) = setup();
    std::fs::write(repo.join("a.txt"), "unsnapshotted edit\n").unwrap();
    let mut before = Vec::new();
    snapshot_dir(&repo, &mut before);
    let out = ok(&home, &repo, &["fsck"]);
    assert!(out.contains("No corruption found"), "{out}");
    let mut after = Vec::new();
    snapshot_dir(&repo, &mut after);
    assert!(before == after, "fsck changed the dirty working tree or repository data");
}

#[test]
fn fsck_fails_on_a_damaged_object() {
    let (_tmp, home, repo) = setup();
    for f in objects(&repo) {
        let mut raw = std::fs::read(&f).unwrap();
        raw.push(b'!');
        std::fs::write(&f, raw).unwrap();
    }
    let o = vl(&home, &repo, &["fsck"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    assert!(text(&o).contains("does not match its hash"), "{}", text(&o));
}

#[test]
fn fsck_reports_the_missing_public_blob_and_its_path() {
    let (_tmp, home, repo) = setup();
    let id = veil_core::object::Object::blob_id(b"hello again\n").hex();
    std::fs::remove_file(repo.join(".veil/objects").join(&id[..2]).join(&id[2..])).unwrap();
    let out = vl(&home, &repo, &["fsck", "--verbose"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(text(&out).contains(&format!("/a.txt: content {id} is missing")), "{}", text(&out));
}

#[test]
fn fsck_reports_a_broken_op_head() {
    let (_tmp, home, repo) = setup();
    std::fs::write(repo.join(".veil/op_head"), "garbage").unwrap();
    assert!(!vl(&home, &repo, &["status"]).status.success());
    let o = vl(&home, &repo, &["fsck", "--verbose"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
    let t = text(&o);
    assert!(t.contains("op_head"), "{t}");
}
