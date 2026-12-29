
use std::path::Path;

use crate::adversarial_support::*;

#[test]
fn init_isolates_secrets_and_commits_without_staging() {
    let env = Env::new();
    let proj = env.dir("proj");
    write(&proj, "src/lib.rs", "pub fn f() {}\n");
    write(&proj, ".netrc", "SECRET=1\n");
    write(&proj, "leak.txt", "aws = AKIAIOSFODNN7EXAMPLE\n");
    let out = env.ok("alice", &proj, &["init"]);
    assert!(out.contains("local-only .netrc, leak.txt"), "{out}");
    let st = env.ok("alice", &proj, &["status"]);
    assert!(st.contains("A src/lib.rs"));
    assert!(st.contains("L .netrc"));
    assert!(st.contains("Q leak.txt"));
    let out = env.vl("alice", &proj, &["commit", "-m", "first"]);
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(String::from_utf8_lossy(&out.stderr).contains("  leak.txt (aws-access-key-id at line 1; never recorded)"));
    let files = env.stdout("alice", &proj, &["files", "-r", "@-"]);
    let paths: Vec<&str> = files.lines().filter_map(|l| l.split_whitespace().last()).collect();
    assert_eq!(paths, vec![".veilpolicy", "src/lib.rs"], "{files}");
    assert!(env.ok("alice", &proj, &["log"]).contains("first"));
}

#[test]
fn undo_restores_files_on_disk() {
    let env = Env::new();
    let proj = env.dir("proj");
    env.ok("alice", &proj, &["init"]);
    write(&proj, "a.txt", "one\n");
    env.ok("alice", &proj, &["commit", "-m", "a"]);
    env.ok("alice", &proj, &["new", "root"]);
    assert!(!proj.join("a.txt").exists(), "checking out root removes a.txt");
    env.ok("alice", &proj, &["undo"]);
    assert_eq!(std::fs::read_to_string(proj.join("a.txt")).unwrap(), "one\n");
}

#[test]
fn virtual_workspaces_never_touch_the_project_directory() {
    let env = Env::new();
    let proj = env.dir("proj");
    write(&proj, "main.rs", "fn main() {}\n");
    env.ok("alice", &proj, &["init"]);
    env.ok("alice", &proj, &["commit", "-m", "base"]);
    env.ok("alice", &proj, &["ws", "new", "agent"]);
    env.ok("alice", &proj, &["ws", "exec", "agent", "-m", "agent work", "--", "sh", "-c", "echo hi > agent.txt"]);
    assert!(!proj.join("agent.txt").exists());
    assert_eq!(env.ok("alice", &proj, &["ws", "cat", "agent", "agent.txt"]), "hi\n");
    let list = env.ok("alice", &proj, &["ws", "list"]);
    assert!(list.contains("agent: ") && list.contains("agent work"), "{list}");
    env.ok("alice", &proj, &["ws", "switch", "agent"]);
    assert!(proj.join("agent.txt").exists(), "switching materialises the workspace");
    env.ok("alice", &proj, &["ws", "switch", "default"]);
    assert!(!proj.join("agent.txt").exists());
}

#[test]
fn cloaked_content_and_public_mirrors() {
    let env = Env::new();
    let proj = env.dir("proj");
    write(&proj, "README.md", "hello\n");
    write(&proj, "internal/.env.plan", "the secret plan\n");
    env.ok("alice", &proj, &["init"]);
    env.ok("alice", &proj, &["cloak", "internal/.env.plan"]);
    env.ok("alice", &proj, &["commit", "-m", "v1"]);
    env.ok("alice", &proj, &["tag", "set", "main", "-r", "@-"]);
    let mirror = env.root.join("mirror");
    let team = env.root.join("team");
    env.ok("alice", &proj, &["remote", "add", "public", mirror.to_str().unwrap(), "--public"]);
    env.ok("alice", &proj, &["remote", "add", "origin", team.to_str().unwrap()]);
    assert!(env.ok("alice", &proj, &["push", "public"]).contains("withheld"));

    let out = env.ok("bob", &env.root, &["clone", "mirror", "bob-public"]);
    assert!(out.contains("1 cloaked file(s)"), "{out}");
    assert!(env.root.join("bob-public/README.md").exists());
    assert!(!env.root.join("bob-public/internal/.env.plan").exists());
    assert!(files_containing(&mirror, b"secret plan").is_empty(), "plaintext leaked into the public mirror");
    let mut repo = veil_core::Repo::open_remote(std::sync::Arc::new(veil_core::DiskBackend::new(&mirror))).unwrap();
    veil_core::gc::gc(&mut repo, &Default::default()).unwrap();
    assert!(!packed_contains(&mirror, b"hello\n").is_empty(), "the public README must be in a pack");
    assert!(packed_contains(&mirror, b"secret plan").is_empty(), "plaintext leaked into a pack on the public mirror");

    let bob_key = env.public_key("bob");
    env.ok("alice", &proj, &["scope", "grant", "team", &bob_key, "--name", "bob"]);
    env.ok("alice", &proj, &["push"]);
    env.ok("bob", &env.root, &["clone", "team", "bob-team"]);
    assert_eq!(
        std::fs::read_to_string(env.root.join("bob-team/internal/.env.plan")).unwrap(),
        "the secret plan\n"
    );
}

#[test]
fn scan_fails_on_public_secrets() {
    let env = Env::new();
    let proj = env.dir("proj");
    env.ok("alice", &proj, &["init"]);
    write(&proj, "cfg.py", "token = 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789'\n");
    let out = env.vl("alice", &proj, &["scan"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    let scan = String::from_utf8(out.stdout).unwrap();
    assert!(scan.lines().any(|l| l.starts_with("PUBLIC ") && l.contains("cfg.py:1  github-token")), "{scan}");
    env.ok("alice", &proj, &["isolate", "cfg.py"]);
    let scan = env.stdout("alice", &proj, &["scan"]);
    assert!(scan.lines().any(|l| l.starts_with("isolated ") && l.contains("cfg.py:1  github-token")), "{scan}");
}

#[test]
fn vault_secrets_are_injected_by_run() {
    let env = Env::new();
    let proj = env.dir("proj");
    env.ok("alice", &proj, &["init"]);
    env.ok("alice", &proj, &["secret", "set", "API_TOKEN", "vault-canary-abc123"]);
    let out = env.ok("alice", &proj, &["run", "--", "sh", "-c", "echo token=$API_TOKEN"]);
    assert!(out.contains("token=vault-canary-abc123"));
    assert!(files_containing(&proj.join(".veil"), b"vault-canary-abc123").is_empty(), "vault must be encrypted at rest");
}

fn packed_contains(repo: &Path, needle: &[u8]) -> Vec<String> {
    use veil_core::{cache::LruCache, pack, DiskBackend, StorageBackend, VPath};
    let fs = DiskBackend::new(repo);
    let dir = VPath::new(".veil/objects/pack").unwrap();
    let entries = fs.list_dir(&dir).unwrap();
    let bases = LruCache::new(64 << 20);
    let mut hits = Vec::new();
    for e in entries {
        let Some(name) = pack::name_from_index_file(&e.name) else { continue };
        let p = pack::Pack::open(&fs, &dir, name).unwrap();
        for id in p.index().ids() {
            let raw = p.get(&fs, id, &bases).unwrap().expect("indexed object is in its pack");
            if raw.windows(needle.len()).any(|w| w == needle) {
                hits.push(format!("{}#{}", e.name, id.short()));
            }
        }
    }
    hits
}
