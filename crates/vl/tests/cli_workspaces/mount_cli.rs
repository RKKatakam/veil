
use crate::adversarial_support;

use std::{
    io::Write as _,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::Duration,
};

use adversarial_support::*;

fn fuse_available() -> bool {
    let dev = std::fs::OpenOptions::new().read(true).write(true).open("/dev/fuse").is_ok();
    let tool = ["fusermount3", "fusermount"]
        .iter()
        .any(|b| Command::new(b).arg("-V").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok());
    if !(dev && tool && cfg!(target_os = "linux") && cfg!(feature = "fuse")) {
        eprintln!("skipping: FUSE is not available here (/dev/fuse, fusermount3 and a vl built with the `fuse` feature are needed)");
        return false;
    }
    true
}

struct Mounted(PathBuf);

impl Drop for Mounted {
    fn drop(&mut self) {
        for b in ["fusermount3", "fusermount"] {
            if Command::new(b).args(["-u", "-z", "-q"]).arg(&self.0).stderr(Stdio::null()).status().is_ok() {
                break;
            }
        }
    }
}

fn is_mounted(dir: &Path) -> bool {
    let info = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    info.lines().any(|l| l.split(' ').nth(4) == Some(dir.to_str().unwrap()))
}

fn mount(env: &Env, user: &str, proj: &Path, ws: &str) -> (PathBuf, Mounted) {
    let mnt = env.root.join(format!("mnt-{user}-{ws}"));
    let out = env.ok(user, proj, &["ws", "mount", ws, mnt.to_str().unwrap()]);
    assert!(out.contains("Mounted workspace"), "{out}");
    assert!(is_mounted(&mnt), "not mounted: {out}");
    (mnt.clone(), Mounted(mnt))
}

fn ws_write(env: &Env, user: &str, proj: &Path, args: &[&str], data: &str) -> String {
    let mut c = env.cmd(user, proj, args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    c.stdin.take().unwrap().write_all(data.as_bytes()).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", text(&o));
    text(&o)
}

fn files(env: &Env, user: &str, proj: &Path, rev: &str) -> Vec<String> {
    env.stdout(user, proj, &["files", "-r", rev])
        .lines()
        .filter_map(|l| l.split_whitespace().rfind(|t| *t != "*").map(str::to_string))
        .collect()
}

fn project(env: &Env) -> PathBuf {
    let proj = env.project("alice", "proj", &[("a.txt", "a\n"), ("src/lib.rs", "pub fn f() {}\n"), ("gone.txt", "g\n")]);
    env.ok("alice", &proj, &["ws", "new", "agent", "-r", "main"]);
    proj
}

#[test]
fn reads_writes_and_unmount_records_through_the_policy() {
    if !fuse_available() {
        return;
    }
    let env = Env::new();
    let proj = project(&env);
    let (mnt, _guard) = mount(&env, "alice", &proj, "agent");

    assert_eq!(read(&mnt, "a.txt"), "a\n");
    assert_eq!(read(&mnt, "src/lib.rs"), "pub fn f() {}\n");
    std::fs::write(mnt.join("a.txt"), "edited\n").unwrap();
    std::fs::write(mnt.join("new.txt"), "new\n").unwrap();
    std::fs::remove_file(mnt.join("gone.txt")).unwrap();
    std::fs::rename(mnt.join("src"), mnt.join("lib")).unwrap();
    std::fs::create_dir_all(mnt.join("deep/er")).unwrap();
    std::fs::write(mnt.join("deep/er/x.txt"), "x\n").unwrap();
    std::fs::write(mnt.join("run.sh"), "#!/bin/sh\necho ran-in-mount\n").unwrap();
    std::fs::set_permissions(mnt.join("run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    let out = Command::new(mnt.join("run.sh")).output().unwrap();
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "ran-in-mount\n");
    let f = std::fs::OpenOptions::new().write(true).open(mnt.join("new.txt")).unwrap();
    f.set_len(2).unwrap();
    drop(f);
    std::fs::write(mnt.join(".netrc"), "API_TOKEN=isolated-value-9f8e7d6c\n").unwrap();
    std::fs::write(mnt.join("leak.txt"), "aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n").unwrap();
    assert_eq!(std::fs::metadata(&mnt).unwrap().permissions().mode() & 0o077, 0);
    assert_eq!(std::fs::metadata(mnt.join("a.txt")).unwrap().permissions().mode() & 0o777, 0o600);
    assert!(std::fs::create_dir(mnt.join(".veil")).is_err());
    std::os::unix::fs::symlink("a.txt", mnt.join("link")).unwrap();
    assert_eq!(std::fs::read_link(mnt.join("link")).unwrap(), std::path::PathBuf::from("a.txt"));

    let diff = env.ok("alice", &proj, &["diff", "-r", "agent@", "--stat"]);
    assert!(diff.contains("a.txt") && diff.contains("lib/lib.rs") && diff.contains("gone.txt"), "{diff}");
    assert!(diff.contains(".netrc is isolated") && diff.contains("leak.txt quarantined"), "{diff}");

    let out = env.ok("alice", &proj, &["ws", "unmount", "agent"]);
    assert!(out.contains("Unmounted workspace agent"), "{out}");
    assert!(!is_mounted(&mnt));
    let recorded = files(&env, "alice", &proj, "agent@");
    for p in ["a.txt", "new.txt", "lib/lib.rs", "deep/er/x.txt", "run.sh"] {
        assert!(recorded.contains(&p.to_string()), "{p} missing from {recorded:?}");
    }
    for p in ["gone.txt", "src/lib.rs", ".netrc", "leak.txt"] {
        assert!(!recorded.contains(&p.to_string()), "{p} in {recorded:?}");
    }
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "edited\n");
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "new.txt"]), "ne");
    assert!(env.stdout("alice", &proj, &["files", "-r", "agent@"]).lines().any(|l| l.ends_with("run.sh *")), "exec bit lost");
    assert!(out.contains("kept 2 file(s)"), "{out}");
    let (mnt, _guard2) = mount(&env, "alice", &proj, "agent");
    assert_eq!(read(&mnt, ".netrc"), "API_TOKEN=isolated-value-9f8e7d6c\n");
    assert!(mnt.join("leak.txt").exists());
    assert!(!proj.join(".netrc").exists() && !proj.join("leak.txt").exists());
    env.ok("alice", &proj, &["ws", "unmount", "agent"]);
    let o = env.vl("alice", &proj, &["ws", "rm", "agent"]);
    assert!(!o.status.success() && text(&o).contains("--force"), "{}", text(&o));
    env.ok("alice", &proj, &["ws", "rm", "--force", "agent"]);
    assert!(!proj.join(".veil/local/mounts/agent").exists());
}

#[test]
fn the_mount_follows_the_workspace_and_keeps_conflicting_edits() {
    if !fuse_available() {
        return;
    }
    let env = Env::new();
    let proj = project(&env);
    let (mnt, _guard) = mount(&env, "alice", &proj, "agent");
    ws_write(&env, "alice", &proj, &["ws", "write", "agent", "other.txt"], "from ws write\n");
    assert!(wait_for(Duration::from_secs(10), || std::fs::read_to_string(mnt.join("other.txt")).is_ok_and(|s| s == "from ws write\n")));

    std::fs::write(mnt.join("a.txt"), "mount side\n").unwrap();
    std::fs::write(mnt.join("untouched.txt"), "kept\n").unwrap();
    ws_write(&env, "alice", &proj, &["--no-snapshot", "ws", "write", "agent", "a.txt"], "other side\n");
    assert!(wait_for(Duration::from_secs(10), || read(&mnt, "a.txt") == "other side\n"), "{}", read(&mnt, "a.txt"));
    assert_eq!(read(&mnt, "untouched.txt"), "kept\n", "edits elsewhere stay");
    let log_path = proj.join(".veil/local/mounts/agent/log");
    assert!(wait_for(Duration::from_secs(10), || std::fs::read_to_string(&log_path).unwrap().contains("saved as change")));
    let log = std::fs::read_to_string(&log_path).unwrap();
    let change = log
        .split("saved as change ")
        .nth(1)
        .and_then(|s| s.split_whitespace().next())
        .unwrap_or_else(|| panic!("no saved change in the log:\n{log}"));
    assert_eq!(env.stdout("alice", &proj, &["cat", "a.txt", "-r", change]), "mount side\n");

    env.ok("alice", &proj, &["describe", "-r", "agent@", "-m", "agent work"]);
    std::fs::write(mnt.join("later.txt"), "later\n").unwrap();
    env.ok("alice", &proj, &["ws", "unmount", "agent"]);
    let recorded = files(&env, "alice", &proj, "agent@");
    assert!(recorded.contains(&"later.txt".into()) && recorded.contains(&"untouched.txt".into()), "{recorded:?}");
    assert_eq!(env.stdout("alice", &proj, &["ws", "cat", "agent", "a.txt"]), "other side\n");
}
