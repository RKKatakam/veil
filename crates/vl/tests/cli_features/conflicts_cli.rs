
use crate::adversarial_support::*;

fn conflicted(env: &Env) -> std::path::PathBuf {
    let proj = env.project("alice", "proj", &[("a.txt", "one\ntwo\nthree\n"), ("b.txt", "b\n")]);
    env.ok("alice", &proj, &["ws", "new", "other", "-r", "main"]);
    write_stdin(env, "alice", &proj, &["ws", "write", "other", "a.txt"], b"one\nTHEIRS\nthree\n");
    write(&proj, "a.txt", "one\nOURS\nthree\n");
    env.ok("alice", &proj, &["commit", "-m", "ours"]);
    let out = env.ok("alice", &proj, &["merge", "other@", "-m", "merge"]);
    assert!(out.contains("conflicts in: a.txt"), "{out}");
    proj
}

#[test]
fn a_conflict_is_listed_everywhere_and_resolved_by_editing() {
    let env = Env::new();
    let proj = conflicted(&env);
    let file = read(&proj, "a.txt");
    assert!(file.contains("<<<<<<< ours\nOURS\n||||||| original\ntwo\n=======\nTHEIRS\n>>>>>>> theirs"), "{file}");

    let st = env.stdout("alice", &proj, &["status"]);
    assert!(st.contains("Unresolved conflicts:") && st.contains("C a.txt"), "{st}");
    assert!(st.contains("vl resolve"), "{st}");
    let log = env.stdout("alice", &proj, &["log"]);
    assert!(log.contains("(conflict)"), "{log}");
    let ls = env.stdout("alice", &proj, &["ls"]);
    assert!(ls.lines().any(|l| l.contains("a.txt") && l.contains("conflict: 2 sides")), "{ls}");
    let files = env.stdout("alice", &proj, &["files"]);
    assert!(files.lines().any(|l| l.contains("a.txt") && l.contains("(conflict)")), "{files}");
    let list = env.stdout("alice", &proj, &["resolve", "--list"]);
    assert!(list.contains("C a.txt") && list.contains("ours") && list.contains("theirs") && list.contains("base"), "{list}");
    let show = env.stdout("alice", &proj, &["show", "@-"]);
    assert!(show.contains("Conflicts : a.txt"), "{show}");
    let diff = env.stdout("alice", &proj, &["diff", "--from", "root()", "--to", "@"]);
    assert!(diff.contains("unresolved conflict (2 sides)") && diff.contains("+<<<<<<< ours"), "{diff}");
    let cat = env.stdout("alice", &proj, &["cat", "a.txt"]);
    assert_eq!(cat, file);

    write(&proj, "a.txt", &file.replace("one\n", "ONE\n"));
    let st = env.stdout("alice", &proj, &["status"]);
    assert!(st.contains("C a.txt"), "{st}");
    write(&proj, "a.txt", "ONE\nBOTH\nthree\n");
    let st = env.stdout("alice", &proj, &["status"]);
    assert!(!st.contains("Unresolved conflicts"), "{st}");
    let diff = env.stdout("alice", &proj, &["diff"]);
    assert!(diff.contains("conflict resolved"), "{diff}");
    assert!(env.stdout("alice", &proj, &["resolve", "--list"]).contains("no conflicts"));
}

#[test]
fn resolve_keeps_a_side_and_undo_brings_the_conflict_back() {
    let env = Env::new();
    let proj = conflicted(&env);
    let out = env.vl("alice", &proj, &["resolve", "--ours"]);
    assert!(!out.status.success() && text(&out).contains("name the conflicted files"), "{}", text(&out));
    let out = env.vl("alice", &proj, &["resolve", "b.txt", "--ours"]);
    assert!(!out.status.success() && text(&out).contains("no conflict at b.txt"), "{}", text(&out));
    let out = env.vl("alice", &proj, &["resolve", "a.txt", "--ours", "--theirs"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("--ours") && err.contains("--theirs") && err.contains("cannot be used with"), "{err}");

    let out = env.ok("alice", &proj, &["resolve", "a.txt", "--theirs"]);
    assert!(out.contains("Resolved a.txt"), "{out}");
    assert_eq!(read(&proj, "a.txt"), "one\nTHEIRS\nthree\n");
    assert!(!env.stdout("alice", &proj, &["status"]).contains("Unresolved"));
    env.ok("alice", &proj, &["undo"]);
    assert!(read(&proj, "a.txt").contains("<<<<<<<"));
    assert!(env.stdout("alice", &proj, &["status"]).contains("C a.txt"));
    env.ok("alice", &proj, &["resolve", ".", "--base"]);
    assert_eq!(read(&proj, "a.txt"), "one\ntwo\nthree\n");
    let out = env.vl("alice", &proj, &["resolve", "a.txt", "--side", "1"]);
    assert!(!out.status.success() && text(&out).contains("no conflict"), "{}", text(&out));
}

#[test]
fn an_outsider_cannot_edit_away_a_sealed_conflict_and_selecting_the_sealed_side_keeps_it_private() {
    let env = Env::new();
    let proj = env.project("alice", "proj", &[("README", "hi\n")]);
    write(&proj, ".env.app", "one\ntwo\nthree\n");
    env.ok("alice", &proj, &["cloak", ".env.app"]);
    env.ok("alice", &proj, &["commit", "-m", "sealed"]);
    env.ok("alice", &proj, &["ws", "new", "secret", "-r", "main"]);
    write_stdin(&env, "alice", &proj, &["ws", "write", "secret", ".env.app"], b"one\nSEALED-SIDE-0042\nthree\n");
    env.ok("alice", &proj, &["expose", "--force", ".env.app"]);
    write(&proj, ".env.app", "one\nPUBLIC\nthree\n");
    env.ok("alice", &proj, &["commit", "-m", "public"]);
    env.ok("alice", &proj, &["new", "@-", "secret@", "-m", "conflicted"]);
    env.ok("alice", &proj, &["tag", "set", "conflicted", "-r", "@"]);
    let team = env.root.join("team");
    env.ok("alice", &proj, &["remote", "add", "origin", team.to_str().unwrap()]);
    env.ok("alice", &proj, &["push"]);
    env.ok("bob", &env.root, &["clone", "team", "bob"]);
    let bob = env.root.join("bob");
    env.ok("bob", &bob, &["new", "conflicted"]);
    let shown = read(&bob, ".env.app");
    assert!(shown.contains("PUBLIC") && !shown.contains("SEALED-SIDE-0042") && shown.contains("not shown"), "{shown}");
    let list = env.stdout("bob", &bob, &["resolve", "--list"]);
    assert!(list.contains("not readable here"), "{list}");
    write(&bob, ".env.app", "one\nBOB\nthree\n");
    let st = env.ok("bob", &bob, &["status"]);
    assert!(st.contains("C .env.app"), "{st}");

    let out = env.ok("bob", &bob, &["resolve", ".env.app", "--theirs"]);
    assert!(out.contains("Resolved .env.app") && !out.contains("SEALED-SIDE-0042"), "{out}");
    let ls = json_ok(&env, "bob", &bob, &["--no-snapshot", "ls", "-r", "@", "--json"]);
    let e = ls["entries"].as_array().unwrap().iter().find(|e| e["path"] == ".env.app").unwrap();
    assert!(e["conflict"].is_null(), "{e}");
    assert_eq!(e["visibility"]["kind"], "cloaked", "{e}");
    assert_eq!(e["visibility"]["scope"], "team", "{e}");
    assert_eq!(e["tier"], "redacted", "{e}");
    assert_eq!(e["redaction"]["reason"], "no_key", "{e}");
    let cat = env.vl("bob", &bob, &["--no-snapshot", "cat", "-r", "@", ".env.app"]);
    assert_eq!(cat.status.code(), Some(1), "{}", text(&cat));
    assert!(text(&cat).contains("you hold no key") && !text(&cat).contains("SEALED-SIDE-0042"));
}
