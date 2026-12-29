
use crate::adversarial_support::*;

#[test]
fn revoke_rotates_and_survives_push_and_pull() {
    let env = Env::new();
    let proj = env.root.join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    write(&proj, "internal/.env.plan", "v1 plan\n");
    env.ok("alice", &proj, &["init"]);
    env.ok("alice", &proj, &["cloak", "internal/.env.plan"]);
    env.ok("alice", &proj, &["commit", "-m", "v1"]);
    env.ok("alice", &proj, &["tag", "set", "main", "-r", "@-"]);
    let team = env.root.join("team");
    env.ok("alice", &proj, &["remote", "add", "origin", team.to_str().unwrap()]);
    let bob = env.public_key("bob");
    assert_eq!(bob.len(), 5 + 256, "full public identity: {bob}");
    env.ok("alice", &proj, &["scope", "grant", "team", &bob, "--name", "bob"]);
    env.ok("alice", &proj, &["push"]);
    env.ok("bob", &env.root, &["clone", "team", "bob"]);
    let bob_dir = env.root.join("bob");

    let carol = env.public_key("carol");
    let out = env.vl("bob", &bob_dir, &["scope", "grant", "team", &carol, "--name", "carol"]);
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("only an admin"));

    let out = env.ok("alice", &proj, &["scope", "revoke", "team", &bob]);
    assert!(out.contains("generation 1"), "{out}");
    env.ok("alice", &proj, &["pull"]);
    let list = env.ok("alice", &proj, &["scope", "list"]);
    assert!(!list.contains("bob"), "pull resurrected the revoked member:\n{list}");
    write(&proj, "internal/.env.plan", "v2 plan\n");
    env.ok("alice", &proj, &["commit", "-m", "v2"]);
    env.ok("alice", &proj, &["tag", "set", "main", "-r", "@-"]);
    env.ok("alice", &proj, &["push"]);

    env.ok("bob", &bob_dir, &["pull"]);
    let list = env.ok("bob", &bob_dir, &["scope", "list"]);
    assert!(list.contains("revoked (history only)") && !list.contains("bob "), "{list}");
    assert_eq!(env.ok("bob", &bob_dir, &["cat", "internal/.env.plan", "-r", "main-"]), "v1 plan\n");
    let ls = json_ok(&env, "bob", &bob_dir, &["ls", "-r", "main", "--json"]);
    let plan = ls["entries"].as_array().unwrap().iter().find(|e| e["path"] == "internal/.env.plan").unwrap();
    assert_eq!(plan["recorded"], true);
    assert_eq!(plan["tier"], "redacted");
    assert_eq!(plan["redaction"]["reason"], "no_key");
    let denied = env.vl("bob", &bob_dir, &["cat", "internal/.env.plan", "-r", "main"]);
    assert_eq!(denied.status.code(), Some(1), "{}", text(&denied));
    assert!(String::from_utf8_lossy(&denied.stderr).contains("internal/.env.plan is cloaked under scope 'team' and you hold no key"));
    assert!(!text(&denied).contains("v2 plan"));

    let log = env.ok("alice", &proj, &["scope", "log", "team"]);
    assert!(log.contains("grant bob") && log.contains("revoke bob → generation 1"), "{log}");

    let show = env.ok("bob", &bob_dir, &["show", "main"]);
    assert!(show.contains("Signature : good, signed by alice"), "{show}");
    let vlog = env.ok("alice", &proj, &["log"]);
    assert!(vlog.contains("alice ✓"), "{vlog}");
}

#[test]
fn access_separates_the_path_from_grantees_when_adding_and_replacing_rules() {
    use veil_core::hub::access::AccessPolicy;

    let env = Env::new();
    let proj = env.project("alice", "proj", &[("README", "hi\n")]);
    for len in [22, 23, 24, 48] {
        let path = "z".repeat(len);
        let folder = format!("{path}/");
        env.ok("alice", &proj, &["access", &folder, "public"]);
        let added = AccessPolicy::parse(&read(&proj, ".veilpolicy"));
        let rule = &added.rules[added.deciding(&path).expect("the new rule covers its folder")];
        assert_eq!(rule.path, path);
        assert!(rule.public && rule.names.is_empty(), "{rule:?}");

        env.ok("alice", &proj, &["access", &folder, "finance", "carol"]);
        let updated = AccessPolicy::parse(&read(&proj, ".veilpolicy"));
        assert_eq!(updated.rules.len(), added.rules.len(), "the old rule was replaced");
        let current = &updated.rules[updated.deciding(&format!("{folder}file")).unwrap()];
        assert_eq!(current.line, rule.line);
        assert_eq!(current.path, path);
        assert!(!current.public);
        assert_eq!(current.names, ["finance", "carol"]);
    }
}
