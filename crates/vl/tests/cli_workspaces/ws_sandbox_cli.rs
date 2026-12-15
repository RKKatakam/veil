
use crate::adversarial_support;

use std::{
    io::Write as _,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::Stdio,
};

use adversarial_support::*;

fn files_dir(proj: &Path, ws: &str) -> PathBuf {
    proj.join(".veil/local/sandboxes").join(ws).join("files")
}

fn project(env: &Env) -> PathBuf {
    let proj = env.project("alice", "proj", &[("a.txt", "a\n"), ("src/lib.rs", "pub fn f() {}\n"), ("gone.txt", "g\n")]);
    write(&proj, ".netrc", "API_TOKEN=super-secret-isolated-value\n");
    env.ok("alice", &proj, &["commit", "-m", "env"]);
    env.ok("alice", &proj, &["ws", "new", "agent", "-r", "@-"]);
    proj
}

fn exec(env: &Env, proj: &Path, args: &[&str]) -> String {
    let mut all = vec!["ws", "exec", "agent"];
    all.extend_from_slice(args);
    env.ok("alice", proj, &all)
}

fn ws_write(env: &Env, proj: &Path, ws: &str, path: &str, data: &str) {
    let mut c = env
        .cmd("alice", proj, &["ws", "write", ws, path])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(data.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
}

fn paths(env: &Env, proj: &Path, rev: &str) -> Vec<String> {
    env.stdout("alice", proj, &["files", "-r", rev])
        .lines()
        .filter_map(|l| l.split_whitespace().rfind(|t| *t != "*").map(str::to_string))
        .collect()
}

fn ino(p: &Path) -> u64 {
    std::fs::metadata(p).unwrap().ino()
}

#[test]
fn the_sandbox_persists_and_keeps_unrecorded_build_output() {
    let env = Env::new();
    let proj = project(&env);
    let out = exec(&env, &proj, &["--", "sh", "-c", "pwd; mkdir -p target && echo obj > target/out.o"]);
    let dir = files_dir(&proj, "agent");
    assert!(out.contains(dir.to_str().unwrap()), "{out}");
    assert_eq!(read(&dir, "target/out.o"), "obj\n");
    let before = ino(&dir.join("src/lib.rs"));
    let out = exec(&env, &proj, &["--", "sh", "-c", "cat target/out.o"]);
    assert!(out.contains("obj"), "{out}");
    assert!(!out.contains("synced sandbox"), "nothing changed, nothing written: {out}");
    assert_eq!(ino(&dir.join("src/lib.rs")), before, "an unchanged file was rewritten");
    assert!(!paths(&env, &proj, "agent@").iter().any(|p| p.starts_with("target")));
    for d in [proj.join(".veil/local/sandboxes"), proj.join(".veil/local/sandboxes/agent"), dir.clone()] {
        assert_eq!(std::fs::metadata(&d).unwrap().mode() & 0o077, 0, "{}", d.display());
    }
    assert!(tree_listing(&env.root.join("tmp")).is_empty());
}

#[test]
fn a_run_rewrites_only_what_the_workspace_changed() {
    let env = Env::new();
    let proj = project(&env);
    exec(&env, &proj, &["--", "true"]);
    let dir = files_dir(&proj, "agent");
    let untouched = ino(&dir.join("src/lib.rs"));
    ws_write(&env, &proj, "agent", "a.txt", "changed elsewhere\n");
    ws_write(&env, &proj, "agent", "new/n.txt", "n\n");
    let out = exec(&env, &proj, &["--", "sh", "-c", "cat a.txt new/n.txt"]);
    assert!(out.contains("changed elsewhere\nn\n"), "{out}");
    assert!(out.contains("synced sandbox: 2 files written, 0 removed"), "{out}");
    assert_eq!(ino(&dir.join("src/lib.rs")), untouched);
}

#[test]
fn edits_creations_and_deletions_are_recorded_exactly() {
    let env = Env::new();
    let proj = project(&env);
    exec(&env, &proj, &["--", "true"]);
    exec(
        &env,
        &proj,
        &["-m", "agent work", "--", "sh", "-c", "echo b >> a.txt; mkdir -p d && echo n > d/new.txt; rm gone.txt; chmod +x src/lib.rs"],
    );
    let p = paths(&env, &proj, "agent@");
    assert_eq!(p, vec![".veilpolicy", "a.txt", "d/new.txt", "src/lib.rs"], "{p:?}");
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "a\nb\n");
    exec(&env, &proj, &["--", "sh", "-c", "printf 'a\\nb\\n' > .ref; touch -r a.txt .ref; printf 'x\\ny\\n' > a.txt; touch -r .ref a.txt; rm .ref"]);
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "x\ny\n");
    exec(&env, &proj, &["--", "true"]);
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "x\ny\n");
    assert_eq!(read(&files_dir(&proj, "agent"), "a.txt"), "x\ny\n");
}
