
use std::{
    io::Write,
    path::{Path, PathBuf},
    process::Stdio,
};

use crate::adversarial_support::Env;

impl Env {
    fn ok2(&self, user: &str, cwd: &Path, args: &[&str]) -> (String, String) {
        let out = self.vl(user, cwd, args);
        let (o, e) = (String::from_utf8_lossy(&out.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned());
        assert!(out.status.success(), "vl {args:?} failed:\n{o}{e}");
        (o, e)
    }

    fn fails(&self, user: &str, cwd: &Path, args: &[&str]) -> String {
        let out = self.vl(user, cwd, args);
        assert!(!out.status.success(), "vl {args:?} succeeded");
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
}

fn setup(env: &Env) -> (PathBuf, PathBuf, String) {
    let proj = env.root.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    std::fs::write(proj.join("README"), "hi\n").unwrap();
    env.ok("alice", &proj, &["init"]);
    env.ok("alice", &proj, &["commit", "-m", "v1"]);
    env.ok("alice", &proj, &["tag", "set", "main", "-r", "@-"]);
    let team = env.root.join("team");
    env.ok("alice", &proj, &["remote", "add", "origin", team.to_str().unwrap()]);
    let bob = env.public_key("bob");
    env.ok("alice", &proj, &["scope", "grant", "team", &bob, "--name", "bob"]);
    env.ok("alice", &proj, &["push"]);
    env.ok("bob", &env.root, &["clone", "team", "bob"]);
    (proj, env.root.join("bob"), bob)
}

#[test]
fn team_secrets_round_trip_and_reach_teammates() {
    let env = Env::new();
    let (proj, bob_dir, _) = setup(&env);
    let mut child = env
        .cmd("alice", &proj, &["secret", "set", "--scope", "team", "STRIPE_LIVE_KEY"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"sk_live_cli_canary\n").unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    let (list, err) = env.ok2("alice", &proj, &["secret", "list", "--scope", "team"]);
    assert!(list.starts_with("STRIPE_LIVE_KEY"), "{list}");
    assert!(!list.contains("sk_live") && !err.contains("sk_live"), "list printed a value");
    let local = env.ok("alice", &proj, &["secret", "list"]);
    assert!(!local.contains("STRIPE") && !local.contains("sk_live"));
    assert_eq!(
        env.ok2("alice", &proj, &["secret", "get", "--scope", "team", "STRIPE_LIVE_KEY"]).0,
        "sk_live_cli_canary\n"
    );
    let undo = env.fails("alice", &proj, &["undo"]);
    assert!(undo.contains("vl secret rm --scope team STRIPE_LIVE_KEY"), "{undo}");
    env.ok("alice", &proj, &["push"]);
    env.ok("bob", &bob_dir, &["pull"]);
    assert_eq!(
        env.ok2("bob", &bob_dir, &["secret", "get", "--scope", "team", "STRIPE_LIVE_KEY"]).0,
        "sk_live_cli_canary\n"
    );
    env.ok("bob", &bob_dir, &["secret", "rm", "--scope", "team", "STRIPE_LIVE_KEY"]);
    env.ok("bob", &bob_dir, &["push"]);
    env.ok("alice", &proj, &["pull"]);
    let err = env.fails("alice", &proj, &["secret", "get", "--scope", "team", "STRIPE_LIVE_KEY"]);
    assert!(err.contains("no secret named"), "{err}");
    let err = env.fails("alice", &proj, &["secret", "set", "--scope", "nope", "A", "b"]);
    assert!(err.contains("no scope 'nope'"), "{err}");
}

#[test]
fn team_secret_list_has_a_json_form() {
    let env = Env::new();
    let (proj, _, bob) = setup(&env);
    env.ok("alice", &proj, &["secret", "set", "--scope", "team", "STRIPE_KEY", "sk_json_canary"]);
    let (out, err) = env.ok2("alice", &proj, &["secret", "list", "--scope", "team", "--json"]);
    assert!(!out.contains("sk_json_canary") && !err.contains("sk_json_canary"), "list printed a value");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["schema"], "veil.secret.list/1");
    assert_eq!(v["scope"], "team");
    let item = &v["secrets"][0];
    assert_eq!(item["name"], "STRIPE_KEY");
    assert_eq!(item["set_by"], "alice");
    assert_eq!(item["generation"], 0);
    assert_eq!(item["stale_generation"], false);
    assert!(item["timestamp"].as_str().unwrap().ends_with('Z') && item["timestamp_ms"].is_i64(), "{item}");
    assert!(item["set_by_id"].as_str().unwrap().starts_with("veil1"), "{item}");
    let (out, err) = env.ok2("alice", &proj, &["secret", "list", "--scope", "team", "--exposed-to", &bob, "--json"]);
    assert!(!out.contains("sk_json_canary") && !err.contains("sk_json_canary"), "list printed a value");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!((v["exposed_to"]["name"].as_str(), v["exposed_to"]["current"].as_bool()), (Some("bob"), Some(true)));
    assert_eq!(v["secrets"].as_array().unwrap().len(), 1);
    let (out, err) = env.ok2("alice", &proj, &["secret", "list", "--json"]);
    assert!(!out.contains("sk_json_canary") && !err.contains("sk_json_canary"), "list printed a value");
    assert_eq!(out.trim(), r#"{"schema":"veil.secret.list/1","secrets":[]}"#);
}
