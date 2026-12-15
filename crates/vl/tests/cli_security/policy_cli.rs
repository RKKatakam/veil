
use crate::adversarial_support;

use std::path::Path;

use adversarial_support::*;

fn recorded(env: &Env, proj: &Path) -> Vec<(String, String)> {
    env.stdout("alice", proj, &["files", "-r", "@-"])
        .lines()
        .filter_map(|l| {
            let mut it = l.split_whitespace();
            let tier = it.next()?.to_string();
            let path = l.rsplit("  ").next()?.trim().to_string();
            Some((path, tier))
        })
        .collect()
}

fn tier_of<'a>(files: &'a [(String, String)], path: &str) -> Option<&'a str> {
    files.iter().find(|(p, _)| p.ends_with(path)).map(|(_, t)| t.as_str())
}

#[test]
fn explicit_globs_still_match_as_globs() {
    let env = Env::new();
    let proj = env.dir("proj");
    env.ok("alice", &proj, &["init"]);
    write(&proj, "config/a.pem", "a\n");
    write(&proj, "config/b.pem", "b\n");
    write(&proj, "config/c.txt", "c\n");
    write(&proj, "logs/x1.log", "x\n");
    let out = env.ok("alice", &proj, &["cloak", "config/*.pem"]);
    assert!(!out.contains("literal path"), "{out}");
    env.ok("alice", &proj, &["isolate", "logs/x[0-9].log"]);
    env.ok("alice", &proj, &["commit", "-m", "c"]);
    let files = recorded(&env, &proj);
    assert!(tier_of(&files, "config/a.pem").unwrap().starts_with("cloaked"), "{files:?}");
    assert!(tier_of(&files, "config/b.pem").unwrap().starts_with("cloaked"), "{files:?}");
    assert_eq!(tier_of(&files, "config/c.txt"), Some("public"), "{files:?}");
    assert_eq!(tier_of(&files, "logs/x1.log"), None, "{files:?}");
}

#[test]
fn literal_directories_and_names_with_spaces_or_hashes() {
    let env = Env::new();
    let proj = env.dir("proj");
    env.ok("alice", &proj, &["init"]);
    write(&proj, "app/[id]/deploy.pem", "p\n");
    write(&proj, "app/i/deploy.pem", "should stay local\n");
    write(&proj, "app/i/page.tsx", "should stay public\n");
    write(&proj, "my notes.txt", "private\n");
    write(&proj, "issue#12.md", "private\n");
    let out = env.ok("alice", &proj, &["cloak", "app/[id]/deploy.pem"]);
    assert!(out.contains("literal path"), "{out}");
    env.ok("alice", &proj, &["isolate", "my notes.txt", "issue#12.md"]);
    let policy = env.stdout("alice", &proj, &["policy", "show"]);
    let all = env.ok("alice", &proj, &["policy", "show"]);
    assert!(!all.contains("warning"), "the written rules must parse cleanly:\n{all}");
    assert!(policy.contains(r"app/\[id\]/deploy.pem"), "{policy}");
    env.ok("alice", &proj, &["commit", "-m", "c"]);
    let files = recorded(&env, &proj);
    assert!(tier_of(&files, "app/[id]/deploy.pem").unwrap().starts_with("cloaked"), "{files:?}");
    assert_eq!(tier_of(&files, "app/i/deploy.pem"), None, "a glob `[id]` would have cloaked it: {files:?}");
    assert_eq!(tier_of(&files, "app/i/page.tsx"), Some("public"), "{files:?}");
    assert_eq!(tier_of(&files, "my notes.txt"), None, "{files:?}");
    assert_eq!(tier_of(&files, "issue#12.md"), None, "{files:?}");
}

#[test]
fn a_missing_name_with_brackets_is_a_glob_and_says_so() {
    let env = Env::new();
    let proj = env.dir("proj");
    env.ok("alice", &proj, &["init"]);
    let out = env.ok("alice", &proj, &["isolate", "notes{1,2}.txt"]);
    assert!(out.contains("glob pattern") && out.contains(r"notes\{1,2\}.txt"), "{out}");
    write(&proj, "notes1.txt", "x\n");
    env.ok("alice", &proj, &["commit", "-m", "c"]);
    assert_eq!(tier_of(&recorded(&env, &proj), "notes1.txt"), None);
}
