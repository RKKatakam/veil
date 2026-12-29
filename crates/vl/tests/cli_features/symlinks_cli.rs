
use crate::adversarial_support::*;

#[test]
fn links_are_listed_diffed_and_catted_as_links() {
    let env = Env::new();
    let proj = env.project("alice", "proj", &[("lib/tool.sh", "echo\n"), ("config.yml", "port: 80\n")]);
    std::os::unix::fs::symlink("../lib/tool.sh", {
        std::fs::create_dir_all(proj.join("bin")).unwrap();
        proj.join("bin/tool")
    })
    .unwrap();
    std::fs::remove_file(proj.join("config.yml")).unwrap();
    std::os::unix::fs::symlink("config.d/default.yml", proj.join("config.yml")).unwrap();
    let st = env.stdout("alice", &proj, &["status"]);
    assert!(st.contains("A bin/tool"), "{st}");
    assert!(st.contains("T config.yml (file → symlink)"), "{st}");
    let diff = env.stdout("alice", &proj, &["diff"]);
    assert!(diff.contains("symlink bin/tool -> ../lib/tool.sh"), "{diff}");
    assert!(diff.contains("new file mode 120000"), "{diff}");
    assert!(diff.contains("old mode 100644") && diff.contains("new mode 120000"), "{diff}");
    let ls = env.stdout("alice", &proj, &["ls"]);
    assert!(ls.lines().any(|l| l.contains("bin/tool -> ../lib/tool.sh")), "{ls}");
    let v = json_ok(&env, "alice", &proj, &["ls", "--json"]);
    let e = v["entries"].as_array().unwrap().iter().find(|e| e["path"] == "bin/tool").unwrap();
    assert_eq!((e["kind"].as_str(), e["target"].as_str(), e["size"].as_u64()), (Some("symlink"), Some("../lib/tool.sh"), Some(14)));
    let v = json_ok(&env, "alice", &proj, &["status", "--json"]);
    let c = v["changes"].as_array().unwrap().iter().find(|c| c["path"] == "config.yml").unwrap();
    assert_eq!((c["kind"].as_str(), c["old_kind"].as_str()), (Some("symlink"), Some("file")));
    env.ok("alice", &proj, &["commit", "-m", "links"]);
    assert_eq!(env.stdout("alice", &proj, &["cat", "-r", "@-", "bin/tool"]), "../lib/tool.sh");
    let show = env.stdout("alice", &proj, &["show", "@-"]);
    assert!(show.contains("symlink config.yml -> config.d/default.yml"), "{show}");
    let v = json_ok(&env, "alice", &proj, &["diff", "-r", "@-", "--json"]);
    let f = v["files"].as_array().unwrap().iter().find(|f| f["path"] == "config.yml").unwrap();
    assert_eq!((f["old"]["mode"].as_str(), f["new"]["mode"].as_str(), f["new"]["target"].as_str()), (Some("100644"), Some("120000"), Some("config.d/default.yml")));
}

#[test]
fn link_targets_are_escaped_for_terminals() {
    let env = Env::new();
    let proj = env.project("alice", "proj", &[("a.txt", "a\n")]);
    const EVIL: &str = "\x1b]8;;https://evil.example/\x07click\x1b]8;;\x07";
    std::os::unix::fs::symlink(EVIL, proj.join("link")).unwrap();
    for args in [&["status"][..], &["diff"], &["ls"]] {
        let out = env.vl("alice", &proj, args);
        let all = text(&out);
        assert!(out.status.success(), "{args:?}: {all}");
        assert!(!all.contains('\x1b') && !all.contains('\x07'), "{args:?}: raw control characters: {all:?}");
    }
    assert!(env.stdout("alice", &proj, &["ls"]).contains("link -> \\x1b]8;;https://evil.example/"));
    let v = json_ok(&env, "alice", &proj, &["ls", "--json"]);
    let e = v["entries"].as_array().unwrap().iter().find(|e| e["path"] == "link").unwrap();
    assert_eq!(e["target"].as_str(), Some(EVIL));
}

#[test]
fn a_cloaked_links_target_is_never_shown_without_the_key() {
    let env = Env::new();
    const TARGET: &str = "/srv/acme-secret-merger/build";
    let dir = env.dir("alice");
    write(&dir, "README", "public link control\n");
    std::fs::create_dir_all(dir.join("private")).unwrap();
    std::os::unix::fs::symlink(TARGET, dir.join("private/.env.current")).unwrap();
    env.ok("alice", &dir, &["init"]);
    env.ok("alice", &dir, &["cloak", "private/.env.current"]);
    env.ok("alice", &dir, &["commit", "-m", "one"]);
    env.ok("alice", &dir, &["tag", "set", "main", "-r", "@-"]);
    let ls = env.stdout("alice", &dir, &["ls", "private"]);
    assert!(ls.contains(TARGET) && ls.contains("cloaked:team"), "{ls}");
    let team = env.root.join("team");
    let mirror = env.root.join("mirror");
    env.ok("alice", &dir, &["remote", "add", "origin", team.to_str().unwrap()]);
    env.ok("alice", &dir, &["remote", "add", "mirror", mirror.to_str().unwrap(), "--public"]);
    env.ok("alice", &dir, &["push"]);
    env.ok("alice", &dir, &["push", "mirror"]);
    env.ok("bob", &env.root, &["clone", "team", "bob"]);
    let bob = env.root.join("bob");
    let out = env.vl("bob", &bob, &["ls", "private"]);
    let all = text(&out);
    assert!(out.status.success() && all.contains("redacted") && !all.contains(TARGET), "{all}");
    let v = json_ok(&env, "bob", &bob, &["ls", "--json"]);
    let e = v["entries"].as_array().unwrap().iter().find(|e| e["path"] == "private/.env.current").unwrap();
    assert_eq!((e["kind"].as_str(), e["target"].as_str(), e["tier"].as_str()), (Some("symlink"), None, Some("redacted")));
    assert_eq!(std::fs::symlink_metadata(bob.join("private/.env.current")).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    let out = env.vl("bob", &bob, &["diff", "-r", "main"]);
    assert!(out.status.success(), "{}", text(&out));
    assert!(!text(&out).contains(TARGET), "{}", text(&out));
    let st = env.vl("bob", &bob, &["status"]);
    assert!(st.status.success(), "{}", text(&st));
    assert!(!text(&st).contains(TARGET));
    assert!(!files_containing(&mirror, b"public link control").is_empty());
    assert!(files_containing(&mirror, TARGET.as_bytes()).is_empty());
}

#[test]
fn ws_exec_never_hands_its_command_a_link_out_of_the_sandbox() {
    let env = Env::new();
    let proj = env.project("alice", "proj", &[("a.txt", "a\n")]);
    write(&proj, ".env", "API_TOKEN=super-secret-isolated-value\n");
    env.ok("alice", &proj, &["isolate", ".env"]);
    std::os::unix::fs::symlink("../../../../../.env", proj.join("x")).unwrap();
    std::os::unix::fs::symlink(proj.join(".env"), proj.join("abs")).unwrap();
    std::os::unix::fs::symlink("a.txt", proj.join("fine")).unwrap();
    env.ok("alice", &proj, &["commit", "-m", "links"]);
    env.ok("alice", &proj, &["ws", "new", "agent", "-r", "@-"]);
    let entries = json_ok(&env, "alice", &proj, &["ls", "-r", "agent@", "--json"]);
    assert!(!entries["entries"].as_array().unwrap().iter().any(|e| e["path"] == ".env"));
    for (link, extra) in [("x", &[][..]), ("abs", &[]), ("x", &["--ephemeral"]), ("x", &["--only", "x"])] {
        let mut args = vec!["ws", "exec", "agent"];
        args.extend_from_slice(extra);
        args.extend([
            "--", "sh", "-c",
            r#"echo child-started; test ! -e .env && test ! -L .env || exit 10
               test ! -e "$1" && test ! -L "$1" || exit 11
               echo "absent: $1"; cat "$1""#,
            "probe", link,
        ]);
        let out = env.vl("alice", &proj, &args);
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!out.status.success(), "{extra:?}: {}", text(&out));
        assert_eq!(stdout, format!("child-started\nabsent: {link}\n"), "{extra:?}: {}", text(&out));
        assert!(String::from_utf8_lossy(&out.stderr).contains(link));
        assert!(!text(&out).contains("super-secret-isolated-value"), "{extra:?}: {}", text(&out));
    }
    assert_eq!(env.stdout("alice", &proj, &["ws", "exec", "agent", "--", "cat", "fine"]), "a\n");
    assert_eq!(env.stdout("alice", &proj, &["cat", "-r", "agent@", "x"]), "../../../../../.env");
    env.ok("alice", &proj, &["ws", "exec", "agent", "--", "ln", "-s", "a.txt", "made"]);
    assert_eq!(env.stdout("alice", &proj, &["cat", "-r", "agent@", "made"]), "a.txt");
    let ls = env.stdout("alice", &proj, &["ls", "-r", "agent@"]);
    assert!(ls.contains("made -> a.txt") && ls.contains("x -> ../../../../../.env"), "{ls}");
}
