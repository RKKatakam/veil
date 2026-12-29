
use std::{
    path::{Path, PathBuf},
    process::Output,
};

use crate::adversarial_support::{read, text, write};

struct Env {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Env {
    fn new() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().to_path_buf();
        Env { _tmp: tmp, root }
    }

    fn dir(&self, name: &str) -> PathBuf {
        let d = self.root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn vl(&self, cwd: &Path, args: &[&str]) -> Output {
        crate::vl(&self.root.join("home"), cwd, args)
    }

    fn ok(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.vl(cwd, args);
        let text = text(&out);
        assert!(out.status.success(), "vl {args:?} failed:\n{text}");
        text
    }

    fn stdout(&self, cwd: &Path, args: &[&str]) -> String {
        let out = self.vl(cwd, args);
        assert!(
            out.status.success(),
            "vl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

fn files(env: &Env, proj: &Path, rev: &str) -> Vec<String> {
    env.stdout(proj, &["files", "-r", rev])
        .lines()
        .filter_map(|l| l.split_whitespace().last().map(String::from))
        .collect()
}

const CLEAN: &str = "const key = process.env.KEY;\n";
const LEAKY: &str = "const key = 'AKIAIOSFODNN7EXAMPLE';\n";

#[test]
fn quarantined_edits_keep_history_and_survive_checkouts() {
    let env = Env::new();
    let proj = env.dir("proj");
    write(&proj, "cfg.js", CLEAN);
    write(&proj, "main.rs", "fn main() {}\n");
    env.ok(&proj, &["init"]);
    env.ok(&proj, &["commit", "-m", "v1"]);

    write(&proj, "cfg.js", LEAKY);
    write(&proj, "leak.js", LEAKY);
    let st = env.ok(&proj, &["status"]);
    assert!(
        st.contains("The working copy has no changes."),
        "no deletion recorded:\n{st}"
    );
    assert!(
        st.contains("Q cfg.js [quarantined]  (aws-access-key-id; edit held back; history keeps the previous version)"),
        "{st}"
    );
    assert!(st.contains("Q leak.js [quarantined]  (aws-access-key-id; never recorded)"), "{st}");
    assert_eq!(files(&env, &proj, "@"), vec![".veilpolicy", "cfg.js", "main.rs"]);
    assert_eq!(env.stdout(&proj, &["cat", "cfg.js", "-r", "@"]), CLEAN);

    let out = env.vl(&proj, &["new", "root"]);
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    let out = text(&out);
    assert!(out.contains("kept cfg.js"), "{out}");
    assert_eq!(read(&proj, "cfg.js"), LEAKY);
    assert!(!proj.join("main.rs").exists(), "everything else is checked out");
    let out = env.ok(&proj, &["undo"]);
    assert!(out.contains("kept cfg.js"), "{out}");
    assert_eq!(read(&proj, "cfg.js"), LEAKY);
    assert_eq!(read(&proj, "main.rs"), "fn main() {}\n");
    let st = env.ok(&proj, &["status"]);
    assert!(st.contains("history keeps the previous version"), "{st}");
    assert_eq!(files(&env, &proj, "@"), vec![".veilpolicy", "cfg.js", "main.rs"]);

    env.ok(&proj, &["restore", "cfg.js"]);
    assert_eq!(read(&proj, "cfg.js"), CLEAN);
    let st = env.ok(&proj, &["status"]);
    assert!(!st.contains("Q cfg.js"), "{st}");
    assert!(st.contains("Q leak.js"), "{st}");
}

#[test]
fn same_size_edits_are_seen_with_a_warm_cache() {
    let env = Env::new();
    let proj = env.dir("proj");
    write(&proj, "a.txt", "v0\n");
    write(&proj, "b/c.txt", "c\n");
    env.ok(&proj, &["init"]);
    env.ok(&proj, &["commit", "-m", "base"]);
    env.ok(&proj, &["status"]);
    assert!(proj.join(".veil/local/statcache/default.cache").is_file());
    for i in 1..=5 {
        write(&proj, "a.txt", &format!("v{i}\n"));
        let st = env.ok(&proj, &["status"]);
        assert!(st.contains("M a.txt"), "edit {i} missed:\n{st}");
        assert_eq!(env.stdout(&proj, &["cat", "a.txt", "-r", "@"]), format!("v{i}\n"));
    }
    env.ok(&proj, &["ws", "new", "other", "-r", "@-"]);
    env.ok(&proj, &["ws", "switch", "other"]);
    assert_eq!(read(&proj, "a.txt"), "v0\n");
    write(&proj, "a.txt", "w1\n");
    assert!(env.ok(&proj, &["status"]).contains("M a.txt"));
    env.ok(&proj, &["ws", "switch", "default"]);
    assert_eq!(read(&proj, "a.txt"), "v5\n");
    assert!(proj.join(".veil/local/statcache/other.cache").is_file());
}

#[test]
fn restoring_a_cloaked_file_into_a_deleted_directory_works() {
    let env = Env::new();
    let proj = env.dir("proj");
    env.ok(&proj, &["init"]);
    write(&proj, "secrets/deep/.env.db", "password: hunter2\n");
    write(&proj, "plain/f.txt", "plain\n");
    env.ok(&proj, &["commit", "-m", "v1"]);
    std::fs::remove_dir_all(proj.join("secrets")).unwrap();
    std::fs::remove_dir_all(proj.join("plain")).unwrap();
    let out = env.ok(&proj, &["restore", "secrets/deep/.env.db"]);
    assert!(out.contains("Restored 1 path(s)"), "{out}");
    assert_eq!(read(&proj, "secrets/deep/.env.db"), "password: hunter2\n");
    env.ok(&proj, &["restore", "plain/f.txt"]);
    assert_eq!(read(&proj, "plain/f.txt"), "plain\n");
    let st = env.ok(&proj, &["status"]);
    assert!(st.contains("no changes"), "{st}");
    let ls = env.stdout(&proj, &["ls", "-r", "@"]);
    assert!(ls.lines().any(|l| l.starts_with("cloaked") && l.ends_with("secrets/deep/.env.db")), "{ls}");
}

#[cfg(unix)]
impl Drop for Env {
    fn drop(&mut self) {
        if self.root.join("home/daemon").exists() {
            let _ = self.vl(&self.root, &["daemon", "stop"]);
        }
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
#[test]
fn unsupported_watcher_falls_back_to_scanning() {
    let env = Env::new();
    let proj = env.dir("proj");
    write(&proj, "a.txt", "original\n");
    env.ok(&proj, &["init"]);
    env.ok(&proj, &["commit", "-m", "base"]);
    write(&proj, "a.txt", "changed\n");
    assert!(env.ok(&proj, &["status"]).contains("M a.txt"));
    assert!(checkout_token(&proj).is_none());
    assert_eq!(env.stdout(&proj, &["cat", "a.txt", "-r", "@"]), "changed\n");
}

#[cfg(unix)]
fn checkout_token(proj: &Path) -> Option<String> {
    let raw = std::fs::read(proj.join(".veil/local/checkout.json")).unwrap();
    let state: veil_core::working_copy::CheckoutState = serde_json::from_slice(&raw).unwrap();
    state.watch.map(|watch| watch.token)
}

#[cfg(target_os = "linux")]
mod s7_watcher {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    impl Env {
        fn vl_env(&self, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
            let mut cmd = crate::alice_command(&self.root.join("home"), cwd, args);
            for &(k, v) in extra_env {
                cmd.env(k, v);
            }
            cmd.output().unwrap()
        }

        fn ok_env(&self, cwd: &Path, args: &[&str], extra_env: &[(&str, &str)]) -> String {
            let out = self.vl_env(cwd, args, extra_env);
            let text = text(&out);
            assert!(out.status.success(), "vl {args:?} failed:\n{text}");
            text
        }
    }

    fn daemon_request(env: &Env, req: serde_json::Value) -> serde_json::Value {
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let sock = env.root.join("home/daemon/sock");
        let mut s = UnixStream::connect(&sock).expect("connect to daemon sock");
        s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
        let mut body = vec![1u8]; // PROTOCOL = 1
        body.extend_from_slice(&serde_json::to_vec(&req).unwrap());
        let mut msg = vec![b'Q'];
        msg.extend_from_slice(&(body.len() as u32).to_be_bytes());
        msg.extend_from_slice(&body);
        s.write_all(&msg).unwrap();
        loop {
            let mut head = [0u8; 5];
            s.read_exact(&mut head).unwrap();
            let len = u32::from_be_bytes(head[1..].try_into().unwrap()) as usize;
            let mut payload = vec![0u8; len];
            s.read_exact(&mut payload).unwrap();
            if head[0] == b'E' {
                let end: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                return end["body"].clone();
            }
        }
    }

    // A full scan has to enumerate docs. An incremental snapshot of an edit in
    // src can reuse the unchanged docs tree without reading that directory.
    fn directory_access(dir: &Path) -> impl FnMut() -> bool {
        use std::{ffi::CString, io::Read, os::fd::{AsRawFd, FromRawFd}};

        let path = CString::new(dir.as_os_str().as_encoded_bytes()).unwrap();
        // SAFETY: inotify_init1 returns a new descriptor on success.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        assert!(fd >= 0, "{}", std::io::Error::last_os_error());
        // SAFETY: fd is valid and its ownership moves to this File exactly once.
        let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
        // SAFETY: file and the NUL-terminated path are live throughout the call.
        let watch = unsafe { libc::inotify_add_watch(file.as_raw_fd(), path.as_ptr(), libc::IN_ACCESS | libc::IN_ONLYDIR) };
        assert!(watch >= 0, "{}", std::io::Error::last_os_error());
        move || match file.read(&mut [0; 4096]) {
            Ok(n) => n > 0,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(e) => panic!("reading directory watch: {e}"),
        }
    }

    fn assert_same_as_scan(env: &Env, watched: &Path, scanned: &Path) {
        let st_w = env.stdout(watched, &["status", "--json"]);
        let st_s = env.stdout(scanned, &["status", "--json"]);
        let vw: serde_json::Value = serde_json::from_str(&st_w).unwrap();
        let vs: serde_json::Value = serde_json::from_str(&st_s).unwrap();
        for key in ["changes", "quarantined", "isolated", "redacted", "nested", "conflicts", "policy_held_back"] {
            assert_eq!(vw[key].as_array().unwrap(), vs[key].as_array().unwrap(), "{key} differs:\n{st_w}\n{st_s}");
        }
        let ls_w: serde_json::Value = serde_json::from_str(&env.stdout(watched, &["ls", "--json", "-r", "@"])).unwrap();
        let ls_s: serde_json::Value = serde_json::from_str(&env.stdout(scanned, &["ls", "--json", "-r", "@"])).unwrap();
        assert_eq!(ls_w["entries"], ls_s["entries"], "tracked tree entries differ:\nwatched: {ls_w}\nscanned: {ls_s}");
        let entries = ls_w["entries"].as_array().unwrap();
        let mut compared = Vec::new();
        for item in entries {
            let path = item["path"].as_str().unwrap();
            assert_eq!(item["recorded"], true, "{item}");
            if item["kind"].as_str().unwrap() == "file" {
                compared.push(path);
                assert_eq!(
                    env.stdout(watched, &["cat", path, "-r", "@"]),
                    env.stdout(scanned, &["cat", path, "-r", "@"]),
                    "content of {path} differs between watched and scanned"
                );
            }
        }
        assert!(compared.contains(&".veilpolicy"), "{compared:?}");
        for control in ["src/lib.rs", "a.txt", "d2/f.txt", "src/app.rs"] {
            if scanned.join(control).try_exists().unwrap() {
                assert!(compared.contains(&control), "{control} not compared: {compared:?}");
            }
        }
    }

    #[test]
    fn s7_g1_status_and_commit_with_watcher_match_full_scan_across_all_changes_and_restarts() {
        let env = Env::new();
        let w = env.dir("watched");
        let s = env.dir("scanned");

        let both = |op: &dyn Fn(&Path)| {
            op(&w);
            op(&s);
        };

        both(&|p| {
            write(p, "src/lib.rs", "pub fn a() -> u32 { 1 }\n");
            write(p, "src/sub/mod.rs", "pub mod inner;\n");
            write(p, "src/sub/inner.rs", "pub fn x() {}\n");
            write(p, "docs/readme.md", "# hello\n");
            write(p, "scripts/run.sh", "#!/bin/sh\necho hi\n");
        });
        env.ok(&w, &["init"]);
        env.ok(&s, &["init"]);
        write(&s, ".veil/local/config.toml", "watch = false\n");

        env.ok(&w, &["commit", "-m", "initial"]);
        env.ok(&s, &["commit", "-m", "initial"]);

        assert_same_as_scan(&env, &w, &s);
        checkout_token(&w).expect("watcher recorded a token in watched repo");
        assert!(checkout_token(&s).is_none(), "watch = false must not record a watch token");

        assert_same_as_scan(&env, &w, &s);
        assert!(checkout_token(&w).is_some());

        let dst = env.ok(&w, &["daemon", "status"]);
        assert!(dst.contains("watching  1 working cop(ies)"), "daemon status shows watched wc:\n{dst}");

        let token = checkout_token(&w).unwrap();
        both(&|p| write(p, "src/lib.rs", "pub fn a() -> u32 { 2 }\n"));
        let reply = daemon_request(&env, serde_json::json!({"op": "watch", "root": w, "token": token}));
        assert_eq!(reply["known"], true, "{reply}");
        assert!(reply["dirty_dirs"].as_array().unwrap().iter().any(|p| p == "src"), "{reply}");
        let mut watched_docs = directory_access(&w.join("docs"));
        let mut scanned_docs = directory_access(&s.join("docs"));
        assert!(env.ok(&w, &["status"]).contains("M src/lib.rs"));
        assert!(env.ok(&s, &["status"]).contains("M src/lib.rs"));
        assert!(scanned_docs(), "the full scan must enumerate docs");
        assert!(!watched_docs(), "the CLI ignored the incremental watch plan");
        assert_same_as_scan(&env, &w, &s);

        both(&|p| {
            write(p, "src/added.rs", "pub const NEW: usize = 1;\n");
            write(p, "src/new_dir/deep/leaf.rs", "pub fn deep() {}\n");
        });
        assert_same_as_scan(&env, &w, &s);

        both(&|p| {
            std::fs::remove_file(p.join("docs/readme.md")).unwrap();
            std::fs::remove_dir_all(p.join("src/sub")).unwrap();
        });
        assert_same_as_scan(&env, &w, &s);

        both(&|p| {
            std::fs::rename(p.join("src/added.rs"), p.join("src/renamed.rs")).unwrap();
            std::fs::rename(p.join("src/new_dir"), p.join("src/moved_dir")).unwrap();
        });
        assert_same_as_scan(&env, &w, &s);

        both(&|p| {
            let sh = p.join("scripts/run.sh");
            std::fs::set_permissions(&sh, std::fs::Permissions::from_mode(0o755)).unwrap();
        });
        assert_same_as_scan(&env, &w, &s);

        env.ok(&w, &["commit", "-m", "batch 1"]);
        env.ok(&s, &["commit", "-m", "batch 1"]);
        assert_same_as_scan(&env, &w, &s);

        both(&|p| write(p, "src/moved_dir/deep/leaf.rs", "pub fn deep() { /* edited */ }\n"));
        env.ok(&w, &["commit", "-m", "racy commit"]);
        env.ok(&s, &["commit", "-m", "racy commit"]);
        assert_same_as_scan(&env, &w, &s);

        let co_path = w.join(".veil/local/checkout.json");
        let mut co: serde_json::Value = serde_json::from_slice(&std::fs::read(&co_path).unwrap()).unwrap();
        co["watch"]["token"] = serde_json::json!("deadbeef:99999999");
        std::fs::write(&co_path, serde_json::to_vec(&co).unwrap()).unwrap();
        both(&|p| write(p, "src/lib.rs", "pub fn a() -> u32 { 3 }\n"));
        assert_same_as_scan(&env, &w, &s);
        let tok_after_tamper = checkout_token(&w).expect("fresh token issued after rescan");
        assert_ne!(tok_after_tamper, "deadbeef:99999999");

        env.ok(&w, &["daemon", "stop"]);
        both(&|p| {
            write(p, "src/while_down.rs", "pub fn down() {}\n");
            std::fs::remove_file(p.join("src/renamed.rs")).unwrap();
        });
        assert_same_as_scan(&env, &w, &s);
        env.ok(&w, &["daemon", "start"]);
        both(&|p| write(p, "src/after_restart.rs", "pub fn restart() {}\n"));
        assert_same_as_scan(&env, &w, &s);
        env.ok(&w, &["commit", "-m", "after restart"]);
        env.ok(&s, &["commit", "-m", "after restart"]);
        assert_same_as_scan(&env, &w, &s);

        both(&|p| {
            write(p, "build/out.bin", "artifact\n");
        });
        assert_same_as_scan(&env, &w, &s);
        both(&|p| {
            let mut pol = read(p, ".veilpolicy");
            pol.push_str("\nbuild/ ignore\n");
            write(p, ".veilpolicy", &pol);
        });
        assert_same_as_scan(&env, &w, &s);
        let ls_w = env.stdout(&w, &["ls", "--all"]);
        let ls_s = env.stdout(&s, &["ls", "--all"]);
        assert_eq!(ls_w, ls_s, "`vl ls --all` with watcher matches full scan");
    }

    fn assert_outside_links(env: &Env, repo: &Path, outside: &Path, swapped: bool) {
        let doc: serde_json::Value = serde_json::from_str(&env.stdout(repo, &["ls", "--json", "-r", "@"])).unwrap();
        let entries = doc["entries"].as_array().unwrap();
        let mut links = vec![("escape_dir", outside.to_owned()), ("escape_file", outside.join("secret.txt"))];
        if swapped {
            links.push(("real_sub", outside.to_owned()));
        }
        for (name, target) in links {
            let entry = entries.iter().find(|e| e["path"] == name).unwrap();
            assert_eq!(entry["kind"], "symlink");
            assert_eq!(entry["target"], target.to_str().unwrap());
            assert!(!entries.iter().any(|e| e["path"].as_str().unwrap().starts_with(&format!("{name}/"))));
        }
        for e in entries {
            let data = env.stdout(repo, &["cat", "-r", "@", e["path"].as_str().unwrap()]);
            for outside in ["TOP_SECRET_OUTSIDE_REPO", "MODIFIED_OUTSIDE", "INNER_OUTSIDE", "NEW_OUTSIDE", "SWAP\n"] {
                assert!(!data.contains(outside), "recorded outside data at {e}");
            }
        }
    }

    #[test]
    fn s7_g2_watcher_never_follows_symlinks_or_escapes_working_copy() {
        let env = Env::new();
        let outside = env.dir("outside_secret");
        write(&outside, "secret.txt", "TOP_SECRET_OUTSIDE_REPO\n");
        write(&outside, "sub/inner.txt", "INNER_OUTSIDE\n");

        let w = env.dir("watched");
        let s = env.dir("scanned");
        write(&w, "a.txt", "hello\n");
        write(&s, "a.txt", "hello\n");
        env.ok(&w, &["init"]);
        env.ok(&s, &["init"]);
        write(&s, ".veil/local/config.toml", "watch = false\n");
        env.ok(&w, &["commit", "-m", "base"]);
        env.ok(&s, &["commit", "-m", "base"]);
        assert_same_as_scan(&env, &w, &s);
        assert!(checkout_token(&w).is_some());

        for p in [&w, &s] {
            std::os::unix::fs::symlink(&outside, p.join("escape_dir")).unwrap();
            std::os::unix::fs::symlink(outside.join("secret.txt"), p.join("escape_file")).unwrap();
        }
        assert_same_as_scan(&env, &w, &s);

        write(&outside, "secret.txt", "MODIFIED_OUTSIDE\n");
        write(&outside, "new_outside.txt", "NEW_OUTSIDE\n");
        assert_same_as_scan(&env, &w, &s);

        assert_outside_links(&env, &w, &outside, false);

        for p in [&w, &s] {
            write(p, "real_sub/f.txt", "inside\n");
        }
        assert_same_as_scan(&env, &w, &s);
        for p in [&w, &s] {
            std::fs::remove_dir_all(p.join("real_sub")).unwrap();
            std::os::unix::fs::symlink(&outside, p.join("real_sub")).unwrap();
        }
        write(&outside, "after_swap.txt", "SWAP\n");
        assert_same_as_scan(&env, &w, &s);

        assert_outside_links(&env, &w, &outside, true);

        let nested_w = w.join("nested_repo");
        let nested_s = s.join("nested_repo");
        std::fs::create_dir_all(&nested_w).unwrap();
        std::fs::create_dir_all(&nested_s).unwrap();
        write(&nested_w, "inside_nested.txt", "nested\n");
        write(&nested_s, "inside_nested.txt", "nested\n");
        env.ok(&nested_w, &["init"]);
        env.ok(&nested_s, &["init"]);
        assert_same_as_scan(&env, &w, &s);
        let status: serde_json::Value = serde_json::from_str(&env.stdout(&w, &["status", "--json"])).unwrap();
        assert_eq!(status["nested"], serde_json::json!(["nested_repo"]));
    }

    #[test]
    fn s7_g3_watcher_bounds_fall_back_to_scanning_and_warn() {
        let env = Env::new();
        let w = env.dir("watched");
        let s = env.dir("scanned");
        for i in 0..6 {
            write(&w, &format!("d{i}/f.txt"), &format!("v{i}\n"));
            write(&s, &format!("d{i}/f.txt"), &format!("v{i}\n"));
        }
        env.ok(&w, &["init"]);
        env.ok(&s, &["init"]);
        write(&s, ".veil/local/config.toml", "watch = false\n");
        env.ok(&w, &["commit", "-m", "base"]);
        env.ok(&s, &["commit", "-m", "base"]);

        let out = env.ok_env(&w, &["status"], &[("VEIL_WATCH_MAX_DIRS", "3")]);
        assert!(
            out.contains("directory bound (3 directories) was reached") && out.contains("falling back to a full scan"),
            "expected directory-bound fallback warning:\n{out}"
        );
        assert!(checkout_token(&w).is_none(), "no token when directory bound is exceeded");

        write(&w, "d2/f.txt", "changed under dir bound\n");
        write(&s, "d2/f.txt", "changed under dir bound\n");
        let out2 = env.ok_env(&w, &["status"], &[("VEIL_WATCH_MAX_DIRS", "3")]);
        assert!(out2.contains("M d2/f.txt"), "{out2}");
        assert_same_as_scan(&env, &w, &s);

        write(&w, ".veil/local/config.toml", "[watch]\nmax_dirs = 100\nmax_dirty_paths = 2\n");
        let out_arm = env.ok(&w, &["status"]);
        assert!( !out_arm.contains("falling back"), "{out_arm}");
        assert!(checkout_token(&w).is_some(), "armed with max_dirs = 100");

        for i in 0..4 {
            write(&w, &format!("d{i}/f.txt"), &format!("burst {i}\n"));
            write(&s, &format!("d{i}/f.txt"), &format!("burst {i}\n"));
        }
        let out_dirty = env.ok(&w, &["status"]);
        assert!(
            out_dirty.contains("dirty-path bound (2 paths") && out_dirty.contains("falling back to a full scan"),
            "expected dirty-path bound fallback warning:\n{out_dirty}"
        );
        assert!(checkout_token(&w).is_none(), "overflow clears token");
        assert_same_as_scan(&env, &w, &s);
    }

    #[test]
    fn s7_g4_watcher_is_off_when_daemon_stopped_or_disabled_in_config() {
        let env = Env::new();
        let proj = env.dir("proj");
        write(&proj, "a.txt", "v0\n");
        env.ok(&proj, &["init"]);
        env.ok(&proj, &["commit", "-m", "v0"]);

        let stop = env.ok(&proj, &["daemon", "stop"]);
        assert!(stop.contains("the Veil daemon is stopped and stays off"), "{stop}");

        write(&proj, "a.txt", "v1\n");
        let st = env.ok(&proj, &["status"]);
        assert!(st.contains("M a.txt"), "{st}");
        assert!(checkout_token(&proj).is_none(), "no watch token when daemon is off");

        let dst = env.ok(&proj, &["daemon", "status"]);
        assert!(dst.contains("Veil daemon: off"), "daemon stayed off:\n{dst}");

        let doc = env.ok(&proj, &["doctor"]);
        assert!(doc.contains("Veil daemon is off"), "doctor reports daemon is off:\n{doc}");

        env.ok(&proj, &["commit", "-m", "v1"]);
        assert_eq!(env.stdout(&proj, &["cat", "a.txt", "-r", "@"]), "v1\n");

        env.ok(&proj, &["daemon", "start"]);
        env.ok(&proj, &["status"]);
        assert!(checkout_token(&proj).is_some(), "watch token recorded after daemon start");
        let doc_on = env.ok(&proj, &["doctor"]);
        assert!(doc_on.contains("Veil daemon running") && doc_on.contains("watching 1 working cop(ies)"), "{doc_on}");
    }

    #[test]
    fn s7_g5_secrets_are_sealed_and_leaks_quarantined_with_watcher() {
        let env = Env::new();
        let w = env.dir("watched");
        let s = env.dir("scanned");

        for p in [&w, &s] {
            write(p, "src/app.rs", "pub fn app() {}\n");
            write(p, "config/.env.prod", "DB_PASS=super_secret_value_1\n");
        }
        env.ok(&w, &["init"]);
        env.ok(&s, &["init"]);
        write(&s, ".veil/local/config.toml", "watch = false\n");
        env.ok(&w, &["commit", "-m", "v1"]);
        env.ok(&s, &["commit", "-m", "v1"]);

        assert_same_as_scan(&env, &w, &s);
        assert!(checkout_token(&w).is_some());

        for p in [&w, &s] {
            write(p, "config/.env.prod", "DB_PASS=rotated_secret_value_2\n");
            write(p, "config/.env.staging", "STAGE_TOKEN=stage_secret_3\n");
            write(p, "src/app.rs", LEAKY);
        }

        assert_same_as_scan(&env, &w, &s);
        let st = env.ok(&w, &["status"]);
        assert!(st.contains("Q src/app.rs [quarantined]"), "leaky edit quarantined:\n{st}");

        for p in [&w, &s] {
            let out = env.vl(p, &["commit", "-m", "rotate secrets"]);
            assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
            assert!(String::from_utf8_lossy(&out.stderr).contains("  src/app.rs (aws-access-key-id at line 1; edit held back)"));
        }
        assert_same_as_scan(&env, &w, &s);

        let ls = env.stdout(&w, &["ls", "-r", "@-"]);
        assert!(ls.lines().any(|l| l.starts_with("cloaked") && l.ends_with("config/.env.prod")), "sealed .env.prod:\n{ls}");
        assert!(ls.lines().any(|l| l.starts_with("cloaked") && l.ends_with("config/.env.staging")), "sealed .env.staging:\n{ls}");
        assert_eq!(env.stdout(&w, &["cat", "config/.env.prod", "-r", "@-"]), "DB_PASS=rotated_secret_value_2\n");
        assert_eq!(env.stdout(&w, &["cat", "src/app.rs", "-r", "@-"]), "pub fn app() {}\n");

        use crate::adversarial_support::files_containing;
        let objects = w.join(".veil/objects");
        assert!(!files_containing(&objects, b"pub fn app()").is_empty());
        for needle in ["rotated_secret_value_2", "stage_secret_3", "AKIAIOSFODNN7EXAMPLE"] {
            assert!(files_containing(&objects, needle.as_bytes()).is_empty(), "plaintext in objects");
        }
    }

    #[test]
    fn s7_hostile_watch_inputs_never_escape_or_crash_daemon() {
        let env = Env::new();
        let proj = env.dir("proj");
        write(&proj, "a.txt", "ok\n");
        env.ok(&proj, &["init"]);
        env.ok(&proj, &["commit", "-m", "v0"]);
        env.ok(&proj, &["status"]);
        assert!(checkout_token(&proj).is_some());

        let ask_watch = |req| daemon_request(&env, req);
        let r = ask_watch(serde_json::json!({ "op": "watch", "root": "relative/path" }));
        assert_eq!(r["known"], false);
        assert!(r["token"].is_null());

        let r = ask_watch(serde_json::json!({ "op": "watch", "root": "/etc" }));
        assert_eq!(r["known"], false);
        assert!(r["token"].is_null());

        let plain_dir = env.dir("not_a_repo");
        let r = ask_watch(serde_json::json!({ "op": "watch", "root": plain_dir }));
        assert_eq!(r["known"], false);
        assert!(r["token"].is_null());

        let fake_repo = env.dir("fake_repo");
        std::os::unix::fs::symlink(proj.join(".veil"), fake_repo.join(".veil")).unwrap();
        let r = ask_watch(serde_json::json!({ "op": "watch", "root": fake_repo }));
        assert_eq!(r["known"], false);
        assert!(r["token"].is_null(), "symlinked .veil must be refused by O_NOFOLLOW");

        let token = checkout_token(&proj).unwrap();
        let pid = || ask_watch(serde_json::json!({"op": "status"}))["pid"].as_u64().unwrap();
        let before = pid();
        let valid = || {
            let reply = ask_watch(serde_json::json!({"op": "watch", "root": proj, "token": token}));
            assert_eq!(reply["known"], true, "{reply}");
        };
        valid();
        for bad_tok in ["", ":", "nothex:123", "123:notnum", "123:-1", &"a".repeat(8192)] {
            let r = ask_watch(serde_json::json!({
                "op": "watch",
                "root": proj,
                "token": bad_tok,
            }));
            assert_eq!(r["known"], false, "bad token {bad_tok:?} must not be trusted");
            valid();
        }
        assert_eq!(pid(), before, "a malformed token restarted the daemon");

        write(&proj, "a.txt", "still works\n");
        let st = env.ok(&proj, &["status"]);
        assert!(st.contains("M a.txt"), "{st}");
    }
}

