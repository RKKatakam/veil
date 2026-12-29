
use std::{path::Path, process::{Command, Output}};

use crate::adversarial_support::Env;

fn stderr_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Alice Dev")
        .env("GIT_AUTHOR_EMAIL", "alice@example.com")
        .env("GIT_COMMITTER_NAME", "Alice Dev")
        .env("GIT_COMMITTER_EMAIL", "alice@example.com")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Alice Dev"]);
    git(dir, &["config", "user.email", "alice@example.com"]);
}

#[test]
fn cli_import_fresh_checks_out_translates_gitignore_and_passes_fsck() {
    let env = Env::new();
    let work = env.dir("work");
    let src = work.join("my-project");
    init_git(&src);

    std::fs::write(
        src.join(".gitignore"),
        "# Build artifacts\nbuild/\n*.log\n!keep.log\n.env\ntracked.log\n",
    )
    .unwrap();
    std::fs::write(src.join("README.md"), "hello from git\n").unwrap();
    std::fs::write(src.join("tracked.log"), "kept\n").unwrap();
    std::fs::write(src.join(".env"), "API_KEY=from-git\n").unwrap();
    git(&src, &["add", "-f", ".gitignore", "README.md", "tracked.log", ".env"]);
    git(&src, &["commit", "-m", "initial import test"]);
    git(&src, &["tag", "-a", "v1.0", "-m", "first release"]);

    let out_parent = env.dir("out");
    let stdout = env.stdout("alice", &out_parent, &["import", "git", src.to_str().unwrap()]);
    assert!(stdout.contains("1 commit(s)"), "{stdout}");
    assert!(stdout.contains("1 branch(es)"), "{stdout}");
    assert!(stdout.contains("1 tag(s)"), "{stdout}");
    assert!(stdout.contains("cloaked:"), "{stdout}");
    assert!(stdout.contains("translated"), "{stdout}");

    let dst = out_parent.join("my-project");
    assert!(dst.join(".veil").is_dir());
    assert_eq!(std::fs::read_to_string(dst.join("README.md")).unwrap(), "hello from git\n");
    assert_eq!(std::fs::read_to_string(dst.join("tracked.log")).unwrap(), "kept\n");
    assert_eq!(std::fs::read_to_string(dst.join(".env")).unwrap(), "API_KEY=from-git\n");

    let policy = std::fs::read_to_string(dst.join(".veilpolicy")).unwrap();
    assert!(policy.contains("build/ ignore"), "policy was:\n{policy}");
    assert!(!policy.contains("*.log ignore"), "must not ignore tracked.log:\n{policy}");
    assert!(!policy.contains("tracked.log ignore"), "must not ignore tracked.log:\n{policy}");
    assert!(policy.contains(".env                     cloak rule"), "policy was:\n{policy}");

    std::fs::create_dir_all(dst.join("build")).unwrap();
    std::fs::write(dst.join("build/out.bin"), "ignored").unwrap();
    let st_out = env.stdout("alice", &dst, &["status"]);
    assert!(!st_out.contains("build/out.bin"), "build/out.bin should be ignored:\n{st_out}");
    assert!(!st_out.contains("D tracked.log"), "tracked.log must not look deleted:\n{st_out}");

    assert!(env.stdout("alice", &dst, &["log"]).contains("initial import test"));
    let tags = env.stdout("alice", &dst, &["tag", "list"]);
    assert!(tags.contains("main") && tags.contains("v1.0"), "{tags}");
    env.ok("alice", &dst, &["fsck"]);
    env.ok("alice", &dst, &["gc"]);
    env.ok("alice", &dst, &["fsck"]);
}

#[test]
fn cli_repeatable_pull_undo_and_no_args_rerun() {
    let env = Env::new();
    let src = env.root.join("repo-git");
    let dst = env.root.join("repo-veil");
    init_git(&src);

    std::fs::write(src.join("f.txt"), "one\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "commit one"]);

    env.ok("alice", &env.root, &["import", "git", src.to_str().unwrap(), dst.to_str().unwrap()]);
    let noop = env.stdout("alice", &dst, &["import", "git"]);
    assert!(noop.contains("Already up to date"), "{noop}");

    std::fs::write(dst.join("local-work.txt"), "wip\n").unwrap();

    std::fs::write(src.join("f.txt"), "two\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "commit two"]);
    git(&src, &["checkout", "-b", "release-a"]);
    std::fs::write(src.join("rel.txt"), "r\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "release commit"]);
    git(&src, &["checkout", "main"]);

    let s2 = env.stdout("alice", &dst, &["import", "git"]);
    assert!(s2.contains("2 new commit(s)"), "{s2}");
    assert!(s2.contains("main"), "{s2}");
    assert!(s2.contains("release-a"), "{s2}");

    assert_eq!(std::fs::read_to_string(dst.join("local-work.txt")).unwrap(), "wip\n");

    assert_eq!(env.stdout("alice", &dst, &["cat", "-r", "main", "f.txt"]), "two\n");
    assert_eq!(env.stdout("alice", &dst, &["cat", "-r", "release-a", "rel.txt"]), "r\n");
    env.ok("alice", &dst, &["undo"]);
    assert!(!env.stdout("alice", &dst, &["tag", "list"]).contains("release-a"));
    assert_eq!(env.stdout("alice", &dst, &["cat", "-r", "main", "f.txt"]), "one\n");
    env.ok("alice", &dst, &["import", "git"]);
    assert!(env.stdout("alice", &dst, &["tag", "list"]).contains("release-a"));
    env.ok("alice", &dst, &["fsck"]);
}

#[test]
fn cli_branch_filter_no_tags_bundle_and_push_flag() {
    let env = Env::new();
    let src = env.root.join("src-git");
    init_git(&src);

    std::fs::write(src.join("base.txt"), "base\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "base commit"]);
    git(&src, &["tag", "v0.1"]);

    git(&src, &["checkout", "-b", "other-branch"]);
    std::fs::write(src.join("other.txt"), "other\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "other commit"]);
    git(&src, &["checkout", "main"]);

    let bundle = env.root.join("export.bundle");
    git(&src, &["bundle", "create", bundle.to_str().unwrap(), "--all"]);

    let remote_dir = env.root.join("remote-veil");
    veil_core::Repo::init_bare(std::sync::Arc::new(veil_core::DiskBackend::new(&remote_dir))).unwrap();

    let dst = env.root.join("from-bundle");
    env.ok(
        "alice",
        &env.root,
        &[
            "import",
            "git",
            bundle.to_str().unwrap(),
            dst.to_str().unwrap(),
            "--branch",
            "main",
            "--no-tags",
            "--push",
            remote_dir.to_str().unwrap(),
        ],
    );

    let tags_out = env.stdout("alice", &dst, &["tag", "list"]);
    assert!(tags_out.contains("main"), "{tags_out}");
    assert!(!tags_out.contains("other-branch"), "{tags_out}");
    assert!(!tags_out.contains("v0.1"), "{tags_out}");

    let cloned = env.root.join("cloned-veil");
    env.ok("alice", &env.root, &["clone", remote_dir.to_str().unwrap(), cloned.to_str().unwrap()]);
    assert_eq!(std::fs::read_to_string(cloned.join("base.txt")).unwrap(), "base\n");
}

#[test]
fn cli_refuses_unsafe_sources_non_empty_dest_and_bad_push_url() {
    let env = Env::new();

    let ext = env.vl("alice", &env.root, &["import", "git", "ext::sh -c evil", "out-ext"]);
    assert!(!ext.status.success());
    assert!(stderr_of(&ext).contains("unsafe Git remote helper"), "{}", stderr_of(&ext));

    let dash = env.vl("alice", &env.root, &["import", "git", "--", "--upload-pack=evil", "out-dash"]);
    assert_eq!(dash.status.code(), Some(1), "{}", stderr_of(&dash));
    assert!(stderr_of(&dash).contains("invalid Git source"), "{}", stderr_of(&dash));

    let src = env.root.join("ok-git");
    init_git(&src);
    std::fs::write(src.join("x.txt"), "x\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "x"]);

    let nonempty = env.dir("nonempty");
    std::fs::write(nonempty.join("keep.txt"), "do not clobber").unwrap();
    let ne = env.vl("alice", &env.root, &["import", "git", src.to_str().unwrap(), nonempty.to_str().unwrap()]);
    assert!(!ne.status.success());
    assert!(stderr_of(&ne).contains("not an empty directory"), "{}", stderr_of(&ne));
    assert_eq!(std::fs::read_to_string(nonempty.join("keep.txt")).unwrap(), "do not clobber");

    let mut cmd = env.cmd(
        "alice",
        &env.root,
        &["import", "git", src.to_str().unwrap(), "out-badpush", "--push", "not-a-url"],
    );
    cmd.env_remove("VEIL_TEST_PATH_REMOTES");
    let badpush = cmd.output().unwrap();
    assert!(!badpush.status.success());
    assert!(stderr_of(&badpush).contains("not a Veil server project"), "{}", stderr_of(&badpush));
    assert!(!env.root.join("out-badpush").exists());
}
