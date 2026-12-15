
use crate::adversarial_support;

use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

use adversarial_support::*;

fn files_dir(proj: &Path) -> PathBuf {
    proj.join(".veil/local/sandboxes/agent/files")
}

fn project(env: &Env) -> PathBuf {
    let proj = env.project(
        "alice",
        "proj",
        &[
            ("README.md", "readme\n"),
            ("src/lib.rs", "pub fn f() {}\n"),
            ("src/util/mod.rs", "pub fn u() {}\n"),
            ("tests/t.rs", "#[test] fn t() {}\n"),
            ("docs/guide.md", "guide\n"),
            ("secret/.env.plan", "the plan\n"),
        ],
    );
    let policy = std::fs::read_to_string(proj.join(".veilpolicy")).unwrap();
    write(&proj, ".veilpolicy", &format!("{policy}secret/.env.plan cloak team\n"));
    write(&proj, ".netrc", "API_TOKEN=super-secret-isolated-value\n");
    env.ok("alice", &proj, &["commit", "-m", "base"]);
    env.ok("alice", &proj, &["ws", "new", "agent", "-r", "@-"]);
    proj
}

fn exec(env: &Env, proj: &Path, args: &[&str]) -> String {
    let mut all = vec!["ws", "exec", "agent"];
    all.extend_from_slice(args);
    env.ok("alice", proj, &all)
}

fn files(env: &Env, proj: &Path, rev: &str) -> Vec<(String, String)> {
    env.stdout("alice", proj, &["files", "-r", rev])
        .lines()
        .filter_map(|l| {
            let t: Vec<&str> = l.split_whitespace().collect();
            Some((t.first()?.to_string(), t.last()?.to_string()))
        })
        .collect()
}

fn paths(env: &Env, proj: &Path, rev: &str) -> Vec<String> {
    files(env, proj, rev).into_iter().map(|(_, p)| p).collect()
}

fn on_disk(dir: &Path) -> Vec<String> {
    let mut out: Vec<String> = walk(dir).iter().map(|p| p.strip_prefix(dir).unwrap().to_str().unwrap().to_string()).collect();
    out.sort();
    out
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if e.file_type().unwrap().is_dir() {
            out.extend(walk(&p));
        } else {
            out.push(p);
        }
    }
    out
}

fn ino(p: &Path) -> u64 {
    std::fs::metadata(p).unwrap().ino()
}

#[test]
fn a_sparse_sandbox_holds_only_its_paths_and_records_only_edits_inside_them() {
    let env = Env::new();
    let proj = project(&env);
    let all_before = files(&env, &proj, "agent@");
    let out = exec(
        &env,
        &proj,
        &[
            "--only",
            "src/",
            "tests/t.rs",
            "-m",
            "sparse work",
            "--",
            "sh",
            "-c",
            "find . -type f | LC_ALL=C sort; echo 'pub fn g() {}' >> src/lib.rs; echo n > src/new.rs; rm src/util/mod.rs; rm tests/t.rs; \
             echo hacked > README.md; mkdir -p docs && echo x > docs/extra.md; echo n > notes.txt; mkdir -p target && echo o > target/out.o",
        ],
    );
    let listed: Vec<&str> = out.lines().filter(|l| l.starts_with("./")).collect();
    assert_eq!(listed, ["./.veilpolicy", "./src/lib.rs", "./src/util/mod.rs", "./tests/t.rs"], "{out}");
    assert!(out.contains("sparse: sandbox holds src, tests/t.rs"), "{out}");
    assert!(
        out.contains("not recorded: 3 file(s) written outside --only src, tests/t.rs (removed from the sandbox): README.md, docs/extra.md, notes.txt"),
        "{out}"
    );
    let now = files(&env, &proj, "agent@");
    let mut want: Vec<(String, String)> = all_before
        .iter()
        .filter(|(_, p)| p != "src/util/mod.rs" && p != "tests/t.rs")
        .cloned()
        .collect();
    want.push(("public".into(), "src/new.rs".into()));
    want.sort_by(|a, b| a.1.cmp(&b.1));
    assert_eq!(now, want);
    assert!(now.contains(&("cloaked:team".into(), "secret/.env.plan".into())), "{now:?}");
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "README.md"]), "readme\n");
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "src/lib.rs"]), "pub fn f() {}\npub fn g() {}\n");
    assert_eq!(on_disk(&files_dir(&proj)), [".veilpolicy", "src/lib.rs", "src/new.rs", "target/out.o"]);
    let log = env.stdout("alice", &proj, &["log", "-n", "5"]);
    assert!(log.contains("sparse work"), "{log}");
}

#[test]
fn a_different_set_changes_the_sandbox_incrementally() {
    let env = Env::new();
    let proj = project(&env);
    let dir = files_dir(&proj);
    exec(&env, &proj, &["--only", "src", "--", "sh", "-c", "mkdir -p target && echo o > target/o"]);
    let lib = ino(&dir.join("src/lib.rs"));
    let out = exec(&env, &proj, &["--only", "src", "tests", "--", "true"]);
    assert!(out.contains("synced sandbox: 1 files written, 0 removed"), "{out}");
    assert_eq!(ino(&dir.join("src/lib.rs")), lib);
    let out = exec(&env, &proj, &["--only", "tests", "src/", "--", "true"]);
    assert!(!out.contains("synced") && !out.contains("sparse:"), "{out}");
    let out = exec(&env, &proj, &["--", "true"]);
    assert!(out.contains("sparse: sandbox holds the whole tree"), "{out}");
    assert!(dir.join("docs/guide.md").exists() && dir.join("secret/.env.plan").exists());
    assert_eq!(ino(&dir.join("src/lib.rs")), lib);
    let out = exec(&env, &proj, &["--only", "docs/guide.md", "--", "true"]);
    assert!(out.contains("0 files written, 5 removed"), "{out}");
    assert_eq!(on_disk(&dir), [".veilpolicy", "docs/guide.md", "target/o"]);
    assert_eq!(paths(&env, &proj, "agent@"), paths(&env, &proj, "@-"));
}

#[test]
fn only_paths_follow_the_cli_path_rules() {
    let env = Env::new();
    let proj = project(&env);
    let err = |args: &[&str], cwd: &Path| {
        let mut all = vec!["ws", "exec", "agent", "--only"];
        all.extend_from_slice(args);
        all.extend_from_slice(&["--", "true"]);
        let o = env.vl("alice", cwd, &all);
        assert!(!o.status.success(), "{args:?} was accepted: {}", text(&o));
        text(&o)
    };
    assert!(err(&["nope"], &proj).contains("there is no file or directory nope in workspace 'agent'"));
    assert!(err(&["src", "../elsewhere"], &proj).contains("escapes the repository"));
    assert!(err(&["/etc"], &proj).contains("escapes the repository"));
    let nested = proj.join("vendor/inner");
    std::fs::create_dir_all(&nested).unwrap();
    env.ok("alice", &nested, &["init"]);
    write(&nested, "x.txt", "x\n");
    env.ok("alice", &proj, &["status"]);
    assert!(err(&["vendor/inner"], &proj).contains("no file or directory vendor/inner"));
    assert!(!proj.join(".veil/local/sandboxes/agent/manifest.json").exists());
    let sub = proj.join("src");
    let abs = proj.join("tests");
    let out = env.ok(
        "alice",
        &sub,
        &["ws", "exec", "agent", "--only", "util", ".", abs.to_str().unwrap(), "lib.rs", "--", "sh", "-c", "find . -type f | LC_ALL=C sort"],
    );
    assert!(out.contains("sparse: sandbox holds src, tests"), "{out}");
    let out = env.ok("alice", &sub, &["ws", "exec", "agent", "--only", "..", "--", "true"]);
    assert!(out.contains("sandbox holds the whole tree"), "{out}");
}

#[test]
fn a_policy_edit_in_a_sparse_run_reclassifies_files_outside_it() {
    let env = Env::new();
    let proj = project(&env);
    exec(&env, &proj, &["--only", "src", "--", "sh", "-c", "echo 'docs/ isolate' >> .veilpolicy"]);
    let now = files(&env, &proj, "agent@");
    assert!(!now.iter().any(|(_, p)| p == "docs/guide.md"), "{now:?}");
    assert!(now.contains(&("cloaked:team".into(), "secret/.env.plan".into())), "{now:?}");
    assert_eq!(now.len(), 6, "{now:?}");
}
