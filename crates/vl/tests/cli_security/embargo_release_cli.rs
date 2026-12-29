
use std::path::{Path, PathBuf};

use crate::adversarial_support::{json_ok, op_ids, text, write, write_stdin, Env};

const U: &str = "alice";

fn embargoed(env: &Env) -> (PathBuf, PathBuf, String) {
    let proj = env.dir("proj");
    env.ok(U, &proj, &["init"]);
    write(&proj, "auth.rs", "fn check() { true }\n");
    env.ok(U, &proj, &["commit", "-m", "v1"]);
    env.ok(U, &proj, &["tag", "set", "main", "-r", "@-"]);
    let mirror = env.dir("mirror");
    env.ok(U, &proj, &["remote", "add", "mirror", mirror.to_str().unwrap(), "--public"]);
    env.ok(U, &proj, &["push", "mirror"]);
    env.ok(U, &proj, &["ws", "new", "fix", "-r", "main"]);
    write_stdin(env, U, &proj, &["ws", "write", "fix", "auth.rs"], b"fn check() { verify_signature_secretfix() }\n");
    env.ok(U, &proj, &["merge", "fix@", "--into", "main", "--embargo", "-m", "Fix CVE"]);
    let id = env.stdout(U, &proj, &["embargo", "list"]).split_whitespace().next().unwrap().to_string();
    (proj, mirror, id)
}

fn released(env: &Env, proj: &Path) -> bool {
    env.stdout(U, proj, &["embargo", "list"]).contains("released")
}

#[test]
fn release_shows_what_becomes_public_and_needs_yes_off_a_terminal() {
    let env = Env::new();
    let (proj, _, id) = embargoed(&env);
    let out = env.vl(U, &proj, &["embargo", "release", &id]);
    let t = text(&out);
    assert!(!out.status.success(), "released without confirmation:\n{t}");
    assert!(t.contains("Fix CVE") && t.contains("main") && t.contains("mirror (public)"), "no preview:\n{t}");
    assert!(t.contains("--yes"), "{t}");
    assert!(!released(&env, &proj), "a refused release released the embargo");

    let out = env.ok(U, &proj, &["embargo", "release", &id, "--yes"]);
    assert!(out.contains("`vl undo` takes it back"), "{out}");
    let list = env.stdout(U, &proj, &["embargo", "list"]);
    assert!(list.contains("released") && list.contains("not pushed yet"), "{list}");
}

#[test]
fn undo_refuses_a_pushed_release_and_changes_nothing() {
    let env = Env::new();
    let (proj, _, id) = embargoed(&env);
    env.ok(U, &proj, &["embargo", "release", &id, "--yes"]);
    let push = env.ok(U, &proj, &["push", "mirror"]);
    assert!(push.contains(&format!("published embargo {id}")), "{push}");
    let out = env.ok(U, &proj, &["undo"]);
    assert!(out.contains("Undid: push to mirror") && out.contains("remote still has"), "{out}");
    assert!(!out.contains("unreleased"), "{out}");
    let ops_before = op_ids(&env, U, &proj);
    let out = env.vl(U, &proj, &["undo"]);
    let t = text(&out);
    assert!(!out.status.success(), "undo claimed to undo a published release:\n{t}");
    assert!(t.contains("cannot undo") && t.contains("published"), "{t}");
    assert!(!t.contains("Undid"), "{t}");
    let list = env.stdout(U, &proj, &["embargo", "list"]);
    assert!(list.contains("released") && !list.contains("not pushed yet"), "{list}");
    assert_eq!(op_ids(&env, U, &proj), ops_before);
    let show = json_ok(&env, U, &proj, &["show", "main", "--json"]);
    assert_eq!(show["embargo"]["id"], id);
    assert_eq!(show["embargo"]["state"], "released");
}

#[test]
fn a_release_the_op_log_took_back_is_never_shown_as_publishing_and_releases_again() {
    for release_again in [false, true] {
        let env = Env::new();
        let (proj, _, id) = embargoed(&env);
        let log = env.stdout(U, &proj, &["op", "log"]);
        let before = log.lines().find(|l| l.contains("merge")).unwrap().split_whitespace().next().unwrap().to_string();
        env.ok(U, &proj, &["embargo", "release", &id, "--yes"]);
        let out = env.ok(U, &proj, &["op", "restore", &before]);
        assert!(out.contains("release taken back"), "{out}");
        assert!(!released(&env, &proj), "the release survived the restore");
        std::fs::write(proj.join(".veil/local/releases").join(format!("{id}.json")), b"{\"released_at\": 1}").unwrap();
        let list = env.stdout(U, &proj, &["embargo", "list"]);
        assert!(list.contains("not released") && list.contains("does not publish") && !list.contains("not pushed yet"), "{list}");
        let show: serde_json::Value = serde_json::from_str(&env.stdout(U, &proj, &["show", "main", "--json"])).unwrap();
        assert_eq!(show["embargo"]["id"], id.as_str(), "{show}");
        assert_eq!(show["embargo"]["state"], "pending", "{show}");
        if release_again {
            let out = env.ok(U, &proj, &["embargo", "release", &id, "--yes"]);
            assert!(out.contains("`vl undo` takes it back"), "{out}");
            let list = env.stdout(U, &proj, &["embargo", "list"]);
            assert!(list.contains("not pushed yet") && !list.contains("not released"), "{list}");
            let push = env.ok(U, &proj, &["push", "mirror"]);
            assert!(push.contains(&format!("published embargo {id}")), "{push}");
        } else {
            let push = env.ok(U, &proj, &["push", "mirror"]);
            assert!(!push.contains("published embargo"), "{push}");
            assert!(push.contains(&format!("embargo {id} was not published")) && push.contains(&format!("vl embargo release {id}")), "{push}");
            assert!(!released(&env, &proj), "taken back");
        }
    }
}
