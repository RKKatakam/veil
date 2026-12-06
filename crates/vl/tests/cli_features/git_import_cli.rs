//! End-to-end CLI tests for `vl import git` (one-shot migration, repeatable
//! one-way pulls, `.gitignore` translation, `--branch`, `--no-tags`, `--push`,
//! URL/bundle sources, and security refusals).

use std::{path::Path, process::{Command, Output}};

use crate::adversarial_support::Env;

fn stdout_of(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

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
    // Force-add a file matched by `.gitignore` (`tracked.log`) to confirm
    // `.veilpolicy` translation never hides an already-tracked file.
    std::fs::write(src.join("tracked.log"), "kept\n").unwrap();
    std::fs::write(src.join(".env"), "API_KEY=from-git\n").unwrap();
    git(&src, &["add", "-f", ".gitignore", "README.md", "tracked.log", ".env"]);
    git(&src, &["commit", "-m", "initial import test"]);
    git(&src, &["tag", "-a", "v1.0", "-m", "first release"]);

    // Import without explicit DEST: derives `my-project` in `out_parent`.
    let out_parent = env.dir("out");
    let out = env.vl("alice", &out_parent, &["import", "git", src.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "vl import git failed:\nstdout: {}\nstderr: {}",
        stdout_of(&out),
        stderr_of(&out)
    );
    let stdout = stdout_of(&out);
    assert!(stdout.contains("1 commit(s)"), "{stdout}");
    assert!(stdout.contains("1 branch(es)"), "{stdout}");
    assert!(stdout.contains("1 tag(s)"), "{stdout}");
    assert!(stdout.contains("cloaked:"), "{stdout}");
    assert!(stdout.contains("translated"), "{stdout}");

    let dst = out_parent.join("my-project");
    assert!(dst.join(".veil").is_dir());
    assert_eq!(std::fs::read_to_string(dst.join("README.md")).unwrap(), "hello from git\n");
    assert_eq!(std::fs::read_to_string(dst.join("tracked.log")).unwrap(), "kept\n");
    // Shared secret `.env` was decrypted on checkout for the team admin.
    assert_eq!(std::fs::read_to_string(dst.join(".env")).unwrap(), "API_KEY=from-git\n");

    // Verify generated `.veilpolicy` ignores `build/` and `*.log`? Wait: `*.log`
    // matches `tracked.log` so `*.log` is safely skipped, while `build/` is added!
    let policy = std::fs::read_to_string(dst.join(".veilpolicy")).unwrap();
    assert!(policy.contains("build/ ignore"), "policy was:\n{policy}");
    assert!(!policy.contains("*.log ignore"), "must not ignore tracked.log:\n{policy}");
    assert!(!policy.contains("tracked.log ignore"), "must not ignore tracked.log:\n{policy}");
    assert!(policy.contains(".env                     cloak rule"), "policy was:\n{policy}");

    // Untracked file under `build/` is ignored by `vl status`.
    std::fs::create_dir_all(dst.join("build")).unwrap();
    std::fs::write(dst.join("build/out.bin"), "ignored").unwrap();
    let st = env.vl("alice", &dst, &["status"]);
    assert!(st.status.success(), "status failed: {}", stderr_of(&st));
    let st_out = stdout_of(&st);
    assert!(!st_out.contains("build/out.bin"), "build/out.bin should be ignored:\n{st_out}");
    assert!(!st_out.contains("D tracked.log"), "tracked.log must not look deleted:\n{st_out}");

    // `vl log`, `vl tag list`, `vl fsck`, and `vl gc` all succeed cleanly.
    let log = env.vl("alice", &dst, &["log"]);
    assert!(log.status.success(), "log failed: {}", stderr_of(&log));
    assert!(stdout_of(&log).contains("initial import test"));

    let tags = env.vl("alice", &dst, &["tag", "list"]);
    assert!(tags.status.success(), "tag list failed: {}", stderr_of(&tags));
    assert!(stdout_of(&tags).contains("main"));
    assert!(stdout_of(&tags).contains("v1.0"));

    let fsck = env.vl("alice", &dst, &["fsck"]);
    assert!(fsck.status.success(), "fsck failed: {}", stderr_of(&fsck));

    let gc = env.vl("alice", &dst, &["gc"]);
    assert!(gc.status.success(), "gc failed: {}", stderr_of(&gc));
    let fsck2 = env.vl("alice", &dst, &["fsck"]);
    assert!(fsck2.status.success(), "fsck after gc failed: {}", stderr_of(&fsck2));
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

    let out1 = env.vl("alice", &env.root, &["import", "git", src.to_str().unwrap(), dst.to_str().unwrap()]);
    assert!(out1.status.success(), "first import failed: {}", stderr_of(&out1));

    // Re-run with NO arguments inside the Veil repo: up to date.
    let noop = env.vl("alice", &dst, &["import", "git"]);
    assert!(noop.status.success(), "noop import failed: {}", stderr_of(&noop));
    assert!(stdout_of(&noop).contains("Already up to date"), "{}", stdout_of(&noop));

    // Add a local edit in Veil working copy to prove repeatable import leaves it alone.
    std::fs::write(dst.join("local-work.txt"), "wip\n").unwrap();

    // Add new commit and branch in Git.
    std::fs::write(src.join("f.txt"), "two\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "commit two"]);
    git(&src, &["checkout", "-b", "release-a"]);
    std::fs::write(src.join("rel.txt"), "r\n").unwrap();
    git(&src, &["add", "."]);
    git(&src, &["commit", "-m", "release commit"]);
    git(&src, &["checkout", "main"]);

    // Re-run with NO arguments inside `dst`: pulls only the 2 new commits!
    let out2 = env.vl("alice", &dst, &["import", "git"]);
    assert!(out2.status.success(), "incremental import failed: {}", stderr_of(&out2));
    let s2 = stdout_of(&out2);
    assert!(s2.contains("2 new commit(s)"), "{s2}");
    assert!(s2.contains("main"), "{s2}");
    assert!(s2.contains("release-a"), "{s2}");

    // Local Veil working copy file was untouched.
    assert_eq!(std::fs::read_to_string(dst.join("local-work.txt")).unwrap(), "wip\n");

    // `vl cat -r main f.txt` shows the updated Git tip content.
    let cat = env.vl("alice", &dst, &["cat", "-r", "main", "f.txt"]);
    assert!(cat.status.success(), "cat failed: {}", stderr_of(&cat));
    assert_eq!(stdout_of(&cat), "two\n");

    // `vl undo` reverts the incremental import atomically; re-running `vl import git` restores it!
    let undo = env.vl("alice", &dst, &["undo"]);
    assert!(undo.status.success(), "undo failed: {}", stderr_of(&undo));
    let tags_after_undo = env.vl("alice", &dst, &["tag", "list"]);
    assert!(tags_after_undo.status.success());
    assert!(!stdout_of(&tags_after_undo).contains("release-a"));

    let out3 = env.vl("alice", &dst, &["import", "git"]);
    assert!(out3.status.success(), "re-import after undo failed: {}", stderr_of(&out3));
    let tags_after_reimport = env.vl("alice", &dst, &["tag", "list"]);
    assert!(tags_after_reimport.status.success());
    assert!(stdout_of(&tags_after_reimport).contains("release-a"));

    let fsck = env.vl("alice", &dst, &["fsck"]);
    assert!(fsck.status.success(), "fsck failed: {}", stderr_of(&fsck));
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

    // Create a Git bundle and import from the bundle with `--branch main --no-tags`.
    let bundle = env.root.join("export.bundle");
    git(&src, &["bundle", "create", bundle.to_str().unwrap(), "--all"]);

    // Prepare a test path remote (active via VEIL_TEST_PATH_REMOTES=1 in Env) to test `--push`.
    let remote_dir = env.root.join("remote-veil");
    veil_core::Repo::init_bare(std::sync::Arc::new(veil_core::DiskBackend::new(&remote_dir))).unwrap();

    let dst = env.root.join("from-bundle");
    let out = env.vl(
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
    assert!(
        out.status.success(),
        "bundle import + --push failed:\nstdout: {}\nstderr: {}",
        stdout_of(&out),
        stderr_of(&out)
    );

    let tags = env.vl("alice", &dst, &["tag", "list"]);
    assert!(tags.status.success());
    let tags_out = stdout_of(&tags);
    assert!(tags_out.contains("main"), "{tags_out}");
    assert!(!tags_out.contains("other-branch"), "{tags_out}");
    assert!(!tags_out.contains("v0.1"), "{tags_out}");

    // Clone the pushed remote into a fresh Veil repo to verify end-to-end transfer!
    let cloned = env.root.join("cloned-veil");
    let cl = env.vl(
        "alice",
        &env.root,
        &["clone", remote_dir.to_str().unwrap(), cloned.to_str().unwrap()],
    );
    assert!(cl.status.success(), "clone after --push failed: {}", stderr_of(&cl));
    assert_eq!(std::fs::read_to_string(cloned.join("base.txt")).unwrap(), "base\n");
}

#[test]
fn cli_refuses_unsafe_sources_non_empty_dest_and_bad_push_url() {
    let env = Env::new();

    // Refuse `ext::` remote helper injection.
    let ext = env.vl("alice", &env.root, &["import", "git", "ext::sh -c evil", "out-ext"]);
    assert!(!ext.status.success());
    assert!(stderr_of(&ext).contains("unsafe Git remote helper"), "{}", stderr_of(&ext));

    // Refuse leading `-` source that could be mistaken for a git option.
    let dash = env.vl("alice", &env.root, &["import", "git", "--upload-pack=evil", "out-dash"]);
    assert!(!dash.status.success());

    // Refuse non-empty destination directory that is not a Veil repository.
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

    // Refuse invalid `--push` URL (without VEIL_TEST_PATH_REMOTES).
    let mut cmd = env.cmd(
        "alice",
        &env.root,
        &["import", "git", src.to_str().unwrap(), "out-badpush", "--push", "not-a-url"],
    );
    cmd.env_remove("VEIL_TEST_PATH_REMOTES");
    let badpush = cmd.output().unwrap();
    assert!(!badpush.status.success());
    assert!(stderr_of(&badpush).contains("not a Veil server project"), "{}", stderr_of(&badpush));
    // Destination directory must not be created when `--push` validation fails.
    assert!(!env.root.join("out-badpush").exists());
}
