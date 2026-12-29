
use std::path::{Path, PathBuf};

use crate::adversarial_support::*;

fn snapshot(env: &Env, user: &str, dir: &Path, rev: &str) -> String {
    let v = json_ok(env, user, dir, &["show", rev, "--stat", "--json"]);
    v["snapshot_id"].as_str().unwrap().to_string()
}

const CLOAKED_TEXT: &str = "CLOAKED-PLAN-4417";
const CLOAKED_LINE: &str = "CLOAKED-LINE-2290";
const PLAN: &str = "internal/.env.plan";
const ISOLATED_TEXT: &str = "ISOLATED-VALUE-6623";
const VAULT_VALUE: &str = "VAULT-VALUE-1187";
const TOKEN: &str = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
const EMBARGO_TEXT: &str = "EMBARGOED-FIX-3359";
const EMBARGO_NAME: &str = "renamed_by_fix";

struct World {
    env: Env,
    alice: PathBuf,
    bob: PathBuf,
    carol: PathBuf,
}

fn world() -> World {
    let env = Env::new();
    let alice = env.dir("alice");
    write(&alice, "README.md", "hello\nworld\n");
    write(&alice, PLAN, &format!("{CLOAKED_TEXT}\n"));
    write(&alice, "src/vuln.c", "int check(int x) {\n  return 1;\n}\n");
    write(&alice, "src/old.c", "int old(void) {\n  return 0;\n}\n/* padding so the rename is inexact */\n");
    write(&alice, ".netrc", &format!("KEY={ISOLATED_TEXT}\n"));
    env.ok("alice", &alice, &["init"]);
    env.ok("alice", &alice, &["cloak", PLAN]);
    env.ok("alice", &alice, &["commit", "-m", "initial"]);
    env.ok("alice", &alice, &["tag", "set", "main", "-r", "@-"]);
    env.ok("alice", &alice, &["secret", "set", "API_TOKEN", VAULT_VALUE]);
    write(&alice, "leak.txt", &format!("token = {TOKEN}\n"));

    env.ok("alice", &alice, &["ws", "new", "plan", "-r", "main"]);
    write_stdin(&env, "alice", &alice, &["ws", "write", "plan", PLAN], format!("{CLOAKED_TEXT} v2\n{CLOAKED_LINE}\nKEY step\n").as_bytes());
    env.ok("alice", &alice, &["describe", "-r", "plan@", "-m", "plan"]);
    env.ok("alice", &alice, &["tag", "set", "plan-tag", "-r", "plan@"]);

    env.ok("alice", &alice, &["ws", "new", "fix", "-r", "main"]);
    write_stdin(&env, "alice", &alice, &["ws", "write", "fix", "src/vuln.c"], format!("int check(int x) {{\n  return x < 10; /* {EMBARGO_TEXT} */\n}}\n").as_bytes());
    let rename = format!("mv src/old.c src/{EMBARGO_NAME}.c && echo '/* more */' >> src/{EMBARGO_NAME}.c");
    env.ok("alice", &alice, &["ws", "exec", "fix", "-m", "fix", "--", "sh", "-c", &rename]);
    env.ok("alice", &alice, &["describe", "-r", "fix@", "-m", "fix"]);
    env.ok("alice", &alice, &["merge", "fix@", "--into", "main", "--embargo", "-m", "embargoed merge"]);
    env.ok("alice", &alice, &["tag", "set", "base", "-r", "plan@-"]);

    let team = env.root.join("team");
    let mirror = env.root.join("mirror");
    env.ok("alice", &alice, &["remote", "add", "origin", team.to_str().unwrap()]);
    env.ok("alice", &alice, &["remote", "add", "mirror", mirror.to_str().unwrap(), "--public"]);
    env.quarantined("alice", &alice, &["push"]);
    env.quarantined("alice", &alice, &["push", "mirror"]);
    env.ok("bob", &env.root, &["clone", "team", "bob"]);
    env.ok("carol", &env.root, &["clone", "mirror", "carol"]);
    World { bob: env.root.join("bob"), carol: env.root.join("carol"), env, alice }
}

fn all_output(env: &Env, user: &str, dir: &Path) -> String {
    let base = snapshot(env, user, dir, "base");
    let mut out = String::new();
    let mut run = |args: Vec<String>| {
        let a: Vec<&str> = args.iter().map(String::as_str).collect();
        let o = env.vl(user, dir, &a);
        assert!(!text(&o).contains("panicked"), "vl {a:?}: {}", text(&o));
        match a.as_slice() {
            ["grep", _, "-r", id, flags @ ..] => {
                assert!(!String::from_utf8_lossy(&o.stderr).contains("error:"), "vl {a:?}: {}", text(&o));
                if flags.contains(&"--json") {
                    let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
                    assert_eq!(doc["schema"], "veil.grep/2");
                    assert_eq!(doc["rev"]["snapshot_id"], *id);
                    let empty = doc["files"].as_array().unwrap().is_empty();
                    assert_eq!(o.status.code(), Some(i32::from(empty)), "{doc}");
                } else {
                    assert!(matches!(o.status.code(), Some(0 | 1)), "vl {a:?}: {}", text(&o));
                }
            }
            ["serve", "--call", "grep", ..] => {
                assert!(o.status.success(), "vl {a:?}: {}", text(&o));
                let doc: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
                assert_eq!(doc["schema"], "veil.grep/2");
                assert!(doc["matches"].is_array() && doc["files"].is_array(), "{doc}");
            }
            // A missing or sealed path may make blame fail. Check the public
            // control for both transports independently below.
            ["blame", ..] | ["serve", "--call", "blame", ..] => {
                assert!(matches!(o.status.code(), Some(0 | 1)), "vl {a:?}: {}", text(&o));
            }
            _ => assert!(o.status.success(), "vl {a:?}: {}", text(&o)),
        }
        out.push_str(&text(&o));
        out.push('\n');
    };
    let log = json_ok(env, user, dir, &["log", "--json"]);
    let ids: Vec<String> = log["entries"].as_array().unwrap().iter().map(|e| e["snapshot_id"].as_str().unwrap().to_string()).collect();
    assert!(ids.contains(&base), "{user}: missing the known base snapshot in {log}");
    let secrets = [CLOAKED_TEXT, CLOAKED_LINE, EMBARGO_TEXT, ISOLATED_TEXT, VAULT_VALUE, TOKEN, EMBARGO_NAME, "KEY", "."];
    let files = ["README.md", PLAN, "src/vuln.c", "src/old.c", ".netrc", "leak.txt"];
    for id in &ids {
        for f in files {
            for extra in [&[][..], &["--json"], &["--public"], &["--follow", "--json"]] {
                let mut a: Vec<String> = ["blame", f, "-r", id].iter().map(|s| s.to_string()).collect();
                a.extend(extra.iter().map(|s| s.to_string()));
                run(a);
            }
        }
        for s in secrets {
            for extra in [&["-n"][..], &["--json"], &["-c"], &["-l"], &["-i", "-a", "--json"]] {
                let mut a: Vec<String> = ["grep", s, "-r", id].iter().map(|s| s.to_string()).collect();
                a.extend(extra.iter().map(|s| s.to_string()));
                run(a);
            }
        }
        for extra in [&["--stat"][..], &["-C"], &["-C", "--json"], &["--stat", "-C", "--json"], &["-M=10", "--json"]] {
            let mut a: Vec<String> = ["show", id].iter().map(|s| s.to_string()).collect();
            a.extend(extra.iter().map(|s| s.to_string()));
            run(a);
            let mut a: Vec<String> = ["diff", "-r", id].iter().map(|s| s.to_string()).collect();
            a.extend(extra.iter().map(|s| s.to_string()));
            run(a);
        }
    }
    for s in secrets {
        for extra in [&["-S", s][..], &["-G", s], &["-S", s, "--show-skipped", "--json"], &["-G", s, "-i", "--pickaxe-all", "--json"], &["--author", s]] {
            let mut a = vec!["log".to_string()];
            a.extend(extra.iter().map(|s| s.to_string()));
            run(a);
        }
    }
    for f in files {
        run(vec!["log".into(), "--json".into(), "--".into(), f.into()]);
        run(vec!["log".into(), "--follow".into(), "--show-skipped".into(), f.into()]);
    }
    run(vec!["status".into(), "--json".into()]);
    run(vec!["status".into()]);
    let server = Server::start(env, user, dir);
    for id in &ids {
        for f in files {
            run(vec!["serve".into(), "--call".into(), "blame".into(), format!("{{\"path\":\"{f}\",\"rev\":\"{id}\"}}")]);
        }
        for s in secrets {
            run(vec!["serve".into(), "--call".into(), "grep".into(), format!("{{\"pattern\":\"{s}\",\"rev\":\"{id}\",\"ignore_case\":true}}")]);
        }
    }
    for (method, arg, field, schema, items) in [
        ("blame", "README.md", "path", "veil.blame/2", "lines"),
        ("grep", "hello", "pattern", "veil.grep/2", "matches"),
    ] {
        let params = serde_json::json!({(field): arg, "rev": base}).to_string();
        for args in [
            &[method, arg, "-r", &base, "--json"][..],
            &["serve", "--call", method, &params],
        ] {
            let doc = json_ok(env, user, dir, args);
            assert_eq!(doc["schema"], schema);
            assert_eq!(doc["rev"]["snapshot_id"], base);
            assert!(doc[items].as_array().unwrap().iter().any(|l| l["text"] == "hello"), "{user}: {args:?}: {doc}");
            out.push_str(&doc.to_string());
        }
    }
    drop(server);
    out
}

fn assert_absent(haystack: &str, needles: &[&str], who: &str) {
    for n in needles {
        assert!(!haystack.contains(n), "{who}: {n:?} appears in the output");
    }
}

#[test]
fn history_tools_never_reveal_confidential_content() {
    let w = world();
    let bob = all_output(&w.env, "bob", &w.bob);
    assert_absent(&bob, &[CLOAKED_TEXT, CLOAKED_LINE, EMBARGO_TEXT, EMBARGO_NAME, ISOLATED_TEXT, VAULT_VALUE, TOKEN], "bob");
    assert!(bob.contains("hello"), "bob reads public content");
    let carol = all_output(&w.env, "carol", &w.carol);
    assert_absent(&carol, &[CLOAKED_TEXT, CLOAKED_LINE, EMBARGO_TEXT, EMBARGO_NAME, ISOLATED_TEXT, VAULT_VALUE, TOKEN], "carol");
    let alice = all_output(&w.env, "alice", &w.alice);
    assert_absent(&alice, &[ISOLATED_TEXT, VAULT_VALUE, TOKEN], "alice");
    assert!(alice.contains(CLOAKED_TEXT) && alice.contains(CLOAKED_LINE) && alice.contains(EMBARGO_TEXT), "alice reads her own work");
}

#[test]
fn grep_never_searches_or_counts_local_only_files() {
    let w = world();
    let (v, code) = json_doc(&w.env, "alice", &w.alice, &["grep", "KEY|token", "-r", "@", "--json"]);
    assert_eq!(code, Some(1), "{v}");
    assert_eq!(v["schema"], "veil.grep/2");
    assert_eq!(v["files"], serde_json::json!([]));
    assert_eq!(v["matches"], serde_json::json!([]));
    let s = v.to_string();
    assert!(!s.contains(".netrc") && !s.contains("leak.txt") && !s.contains(ISOLATED_TEXT) && !s.contains(TOKEN), "{s}");
    assert_eq!(v["skipped"]["sealed"], 0);
    let ls = json_ok(&w.env, "alice", &w.alice, &["ls", "--json"]);
    let recorded = ls["entries"].as_array().unwrap().iter().filter(|e| !matches!(e["tier"].as_str(), Some("isolated" | "quarantined" | "ignored"))).count();
    assert_eq!(v["searched"].as_u64().unwrap() as usize, recorded, "{ls}");
    let out = w.env.vl("alice", &w.alice, &["grep", ISOLATED_TEXT]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out));
    assert!(out.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&out.stderr).contains("error:"), "{}", text(&out));
}

#[test]
fn sealed_files_are_skipped_for_readers_without_the_key() {
    let w = world();
    let plan = snapshot(&w.env, "alice", &w.alice, "plan@");
    let v = json_ok(&w.env, "bob", &w.bob, &["grep", "hello", "-r", &plan, "--json"]);
    assert_eq!(v["matches"][0]["path"], "README.md");
    assert_eq!(v["matches"][0]["tier"], "public", "{v}");
    assert_eq!(v["skipped"]["sealed"], 1, "{PLAN}: {v}");
    let (v, code) = json_doc(&w.env, "bob", &w.bob, &["grep", CLOAKED_TEXT, "-r", &plan, "--json"]);
    assert_eq!(code, Some(1), "{v}");
    assert!(v["matches"].as_array().unwrap().is_empty(), "{v}");
    let v = json_ok(&w.env, "alice", &w.alice, &["grep", CLOAKED_TEXT, "-r", "plan@", "--json"]);
    assert_eq!(v["matches"][0]["tier"], "cloaked");
}
