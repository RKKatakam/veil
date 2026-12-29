
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use super::{exec, ino, paths};
use crate::adversarial_support::*;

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
    write_stdin(&env, "alice", &proj, &["ws", "write", "agent", "a.txt"], b"changed elsewhere\n");
    write_stdin(&env, "alice", &proj, &["ws", "write", "agent", "new/n.txt"], b"n\n");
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
    let ls = json_ok(&env, "alice", &proj, &["ls", "-r", "agent@", "--json"]);
    let lib = ls["entries"].as_array().unwrap().iter().find(|e| e["path"] == "src/lib.rs").unwrap();
    assert_eq!(lib["executable"], true, "{lib}");
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "d/new.txt"]), "n\n");
    let p = paths(&env, &proj, "agent@");
    assert_eq!(p, vec![".veilpolicy", "a.txt", "d/new.txt", "src/lib.rs"], "{p:?}");
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "a\nb\n");
    exec(&env, &proj, &["--", "sh", "-c", "printf 'a\\nb\\n' > .ref; touch -r a.txt .ref; printf 'x\\ny\\n' > a.txt; touch -r .ref a.txt; rm .ref"]);
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "x\ny\n");
    exec(&env, &proj, &["--", "true"]);
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "x\ny\n");
    assert_eq!(read(&files_dir(&proj, "agent"), "a.txt"), "x\ny\n");
}
