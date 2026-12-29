
use crate::adversarial_support::*;

#[cfg(debug_assertions)]
#[test]
fn a_failed_path_clone_cleans_up_only_its_own_destination() {
    let env = Env::new();
    write(&env.dir("not-a-repo"), "file.txt", "x\n");
    let src = env.project("alice", "source", &[("a.txt", "a\n")]);
    // A valid repository config lets clone create its metadata before pull fails.
    write(&src, ".veil/op_head", "garbage");
    let existing = env.dir("existing");
    for (source, reason) in [("not-a-repo", "not found: Veil repository"), ("source", "does not contain an operation id")] {
        for dest in ["new", "existing"] {
            let out = env.vl("bob", &env.root, &["clone", source, dest]);
            assert_eq!(out.status.code(), Some(1), "{}", text(&out));
            assert!(text(&out).contains(reason), "{}", text(&out));
        }
        assert!(!env.root.join("new").try_exists().unwrap());
        assert!(std::fs::read_dir(&existing).unwrap().next().is_none());
    }
}

#[test]
fn a_failed_fetch_preserves_unrelated_files_created_during_clone() {
    use std::{net::TcpListener, process::Stdio, time::Duration};

    for existing in [false, true] {
        let env = Env::new();
        let dest = env.root.join("dest");
        if existing {
            std::fs::create_dir(&dest).unwrap();
        }
        // Hold the TLS connection open until after another writer has saved a file.
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let url = format!("veil://{address}/project");
        let mut cmd = env.cmd("bob", &env.root, &["clone", &url, "dest"]);
        if existing {
            cmd.arg("--full");
        }
        let mut child = cmd
            .env_remove("VEIL_HUB_CA")
            .env("NO_PROXY", "*")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut connection = None;
        let ready = wait_for(Duration::from_secs(20), || {
            connection = listener.accept().ok();
            connection.is_some() || child.try_wait().unwrap().is_some()
        });
        if !ready {
            let _ = child.kill();
        }
        if connection.is_some() {
            assert!(dest.join(".veil/local/clone-incomplete").is_file());
            write(&dest, "notes/keep.txt", "saved during fetch\n");
        }
        drop(listener);
        drop(connection);
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", text(&out));
        assert!(text(&out).contains(&format!("connecting to the Veil server at {address}")), "{}", text(&out));
        assert_eq!(read(&dest, "notes/keep.txt"), "saved during fetch\n");
        assert!(!dest.join(".veil").try_exists().unwrap());
    }
}

#[test]
fn concurrent_remote_adds_are_all_kept() {
    let env = Env::new();
    let proj = env.project("alice", "proj", &[("a.txt", "a\n")]);
    const N: usize = 8;
    let children: Vec<_> = (0..N)
        .map(|i| {
            let url = env.root.join(format!("remote-{i}"));
            env.spawn("alice", &proj, &["--no-snapshot", "remote", "add", &format!("r{i}"), url.to_str().unwrap()])
        })
        .collect();
    for c in children {
        let out = c.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", text(&out));
    }
    let list = env.stdout("alice", &proj, &["remote", "list"]);
    for i in 0..N {
        assert!(list.contains(&format!("r{i} ")), "remote r{i} was lost:\n{list}");
    }
}

#[cfg(unix)]
#[test]
fn working_copy_warnings_escape_file_names() {
    use std::os::unix::fs::PermissionsExt;
    let env = Env::new();
    let evil = "a\x1b]0;pwned\x07.txt";
    let locked = "b\x1b[2J.txt";
    let proj = env.project("alice", "proj", &[(evil, "x\n"), (locked, "y\n")]);
    std::fs::remove_file(proj.join(evil)).unwrap();
    std::os::unix::fs::symlink("/etc/hostname", proj.join(evil)).unwrap();
    std::fs::set_permissions(proj.join(locked), std::fs::Permissions::from_mode(0o000)).unwrap();
    let unreadable = std::fs::read(proj.join(locked)).is_err(); // false when run as root
    let out = env.vl("alice", &proj, &["status"]);
    std::fs::set_permissions(proj.join(locked), std::fs::Permissions::from_mode(0o644)).unwrap();
    let all = text(&out);
    assert!(out.status.success(), "{all}");
    assert!(!all.contains('\x1b') && !all.contains('\x07'), "raw control characters in the output: {all:?}");
    assert!(all.contains("T a\\x1b]0;pwned\\x07.txt (file → symlink)"), "{all}");
    assert!(all.contains("symlink a\\x1b]0;pwned\\x07.txt points outside the repository (/etc/hostname)"), "{all}");
    if unreadable {
        assert!(all.contains("skipped b\\x1b[2J.txt: cannot read it"), "{all}");
    }
}
