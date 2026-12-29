
use crate::adversarial_support::*;

fn project_with_vault(env: &Env, name: &str) -> std::path::PathBuf {
    let proj = env.project("alice", name, &[("a.txt", "a\n")]);
    write(&proj, ".env", "X=1\n");
    env.ok("alice", &proj, &["status"]);
    env.ok("alice", &proj, &["secret", "set", "TOKEN", &format!("t-{name}")]);
    proj
}

#[test]
fn replacing_the_identity_keeps_vaults_recoverable() {
    let env = Env::new();
    let here = project_with_vault(&env, "here");
    let other = project_with_vault(&env, "other");

    let out = env.ok("alice", &here, &["identity", "new", "--force"]);
    assert!(out.contains("Re-keyed the local vault"), "{out}");
    assert_eq!(env.stdout("alice", &here, &["secret", "get", "TOKEN"]).trim(), "t-here");

    let retired: Vec<_> = std::fs::read_dir(env.root.join("home-alice/retired"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(retired.len(), 1);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&retired[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "retired identity is private ({mode:o})");
    }

    env.ok("alice", &other, &["status"]);
    env.ok("alice", &other, &["log"]);
    let out = env.vl("alice", &other, &["secret", "get", "TOKEN"]);
    assert!(!out.status.success() && text(&out).contains("recover-vault"), "{}", text(&out));
    write(&other, ".env", "X=2\n");
    env.ok("alice", &other, &["status"]);
    let denied = env.vl("alice", &other, &["secret", "set", "NEW", "v"]);
    assert_eq!(denied.status.code(), Some(1), "{}", text(&denied));
    assert!(text(&denied).contains("it was sealed by") && text(&denied).contains("recover-vault"), "{}", text(&denied));

    let out = env.ok("alice", &other, &["identity", "recover-vault"]);
    assert!(out.contains("Re-keyed"), "{out}");
    assert_eq!(env.stdout("alice", &other, &["secret", "get", "TOKEN"]).trim(), "t-other");
    let list = json_ok(&env, "alice", &other, &["secret", "list", "--json"]);
    assert_eq!(list["secrets"], serde_json::json!([{"name": "TOKEN"}]));
    env.ok("alice", &other, &["status"]);
    let out = env.ok("alice", &other, &["identity", "recover-vault"]);
    assert!(out.contains("nothing to do"), "{out}");
}

#[test]
fn a_vault_without_its_identity_never_bricks_the_repository() {
    let env = Env::new();
    let proj = project_with_vault(&env, "proj");
    env.ok("alice", &proj, &["identity", "new", "--force"]);
    env.ok("alice", &env.root, &["identity", "new", "--force"]);
    std::fs::remove_dir_all(env.root.join("home-alice/retired")).unwrap();

    for args in [&["status"][..], &["log"], &["commit", "-m", "still works"], &["files"]] {
        env.ok("alice", &proj, args);
    }
    let out = env.vl("alice", &proj, &["identity", "recover-vault"]);
    assert!(!out.status.success() && text(&out).contains("none of 0"), "{}", text(&out));
    let out = env.vl("alice", &proj, &["secret", "list"]);
    assert!(!out.status.success() && text(&out).contains("sealed by"), "{}", text(&out));
    std::fs::remove_file(proj.join(".veil/local/vault.sealed")).unwrap();
    env.ok("alice", &proj, &["secret", "set", "K", "v"]);
    assert_eq!(env.stdout("alice", &proj, &["secret", "get", "K"]).trim(), "v");
}
