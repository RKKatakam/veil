
use crate::adversarial_support;

use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use adversarial_support::*;

const SSH_KEY: &str = "PLANTED-SSH-PRIVATE-KEY-5e1f0c9a";
const GPG_KEY: &str = "PLANTED-GPG-SECRET-KEY-77c2b1de";
const OTHER: &str = "ANOTHER-PROJECTS-SECRET-a90b33f1";
const CARGO_TOKEN: &str = "PLANTED-CRATES-IO-TOKEN-4d2e8b6c";
const ISOLATED: &str = "API_TOKEN=super-secret-isolated-value-0b7d";

struct T {
    env: Env,
    proj: PathBuf,
    home: PathBuf,
}

impl T {
    fn new() -> T {
        let env = Env::new();
        let proj = env.project("alice", "proj", &[("a.txt", "a\n"), ("src/lib.rs", "pub fn f() {}\n")]);
        write(&proj, ".netrc", &format!("{ISOLATED}\n"));
        env.ok("alice", &proj, &["commit", "-m", "env"]);
        env.ok("alice", &proj, &["ws", "new", "agent", "-r", "@-"]);
        let home = env.dir("fakehome");
        write(&home, ".ssh/id_test", SSH_KEY);
        write(&home, ".gnupg/private-keys-v1.d/k.key", GPG_KEY);
        write(&home, "src/other-project/secret.txt", OTHER);
        write(&home, ".cargo/bin/tool", "#!/bin/sh\necho tool-ran\n");
        std::fs::set_permissions(home.join(".cargo/bin/tool"), std::fs::Permissions::from_mode(0o755)).unwrap();
        write(&home, ".cargo/credentials.toml", CARGO_TOKEN);
        T { env, proj, home }
    }

    fn files(&self, ws: &str) -> PathBuf {
        self.proj.join(".veil/local/sandboxes").join(ws).join("files")
    }

    fn cmd(&self, cwd: &Path, args: &[&str]) -> Command {
        let mut c = self.env.cmd("alice", cwd, args);
        c.env("HOME", &self.home);
        c
    }

    fn exec_in(&self, cwd: &Path, args: &[&str]) -> Output {
        let mut all = vec!["ws", "exec"];
        all.extend_from_slice(args);
        self.cmd(cwd, &all).stdin(Stdio::null()).output().unwrap()
    }

    fn exec(&self, args: &[&str]) -> Output {
        self.exec_in(&self.proj, args)
    }

    fn sh(&self, script: &str) -> String {
        let o = self.exec(&["agent", "--", "sh", "-c", script]);
        assert!(o.status.success(), "{}", text(&o));
        text(&o)
    }

    fn cat(&self, path: &str) -> Option<String> {
        let o = self.env.vl("alice", &self.proj, &["ws", "cat", "agent", path]);
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    }
}

#[test]
fn the_sandbox_appears_at_the_projects_path_in_the_same_sub_folder() {
    let t = T::new();
    let o = t.exec_in(&t.proj.join("src"), &["agent", "--", "sh", "-c", "pwd; echo \"PWD=$PWD\"; cat lib.rs; echo edited > lib.rs"]);
    let out = text(&o);
    assert!(o.status.success(), "{out}");
    let src = t.proj.join("src");
    assert!(out.contains(&format!("{}\nPWD={}\n", src.display(), src.display())), "{out}");
    assert!(out.contains("pub fn f() {}"), "{out}");
    assert_eq!(t.cat("src/lib.rs").as_deref(), Some("edited\n"));
    assert_eq!(std::fs::read_to_string(src.join("lib.rs")).unwrap(), "pub fn f() {}\n");
    assert_eq!(std::fs::read_to_string(t.files("agent").join("src/lib.rs")).unwrap(), "edited\n");
    let out = t.sh(&format!("cat {}", t.proj.join("src/lib.rs").display()));
    assert!(out.contains("edited"), "{out}");
}

#[test]
fn planted_keys_in_home_and_other_projects_are_not_visible() {
    let t = T::new();
    let h = t.home.display();
    let script = format!(
        "echo \"HOME=$HOME\"; ls -A ~; cat {h}/.ssh/id_test; cat ~/.gnupg/private-keys-v1.d/k.key; cat {h}/src/other-project/secret.txt; \
         ls {h}/.ssh; find \"$HOME\" /tmp /var/tmp /run /home -name id_test 2>/dev/null; cat /tmp/*/fakehome/.ssh/id_test 2>&1; echo end"
    );
    let o = t.exec(&["agent", "--", "sh", "-c", &script]);
    assert!(o.status.success(), "{}", text(&o));
    let out = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr).lines().filter(|l| !l.starts_with("running ")).collect::<Vec<_>>().join("\n"));
    assert!(out.contains(&format!("HOME={h}\n")), "{out}");
    for planted in [SSH_KEY, GPG_KEY, OTHER] {
        assert!(!out.contains(planted), "{planted} was visible:\n{out}");
    }
    assert!(out.contains("No such file or directory"), "{out}");
    assert!(String::from_utf8_lossy(&o.stdout).trim_end().ends_with("end"), "{out}");
}

#[test]
fn the_veil_identity_keys_and_the_real_repository_are_not_visible() {
    let t = T::new();
    let veil_home = t.env.root.join("home-alice");
    let identity = std::fs::read_to_string(veil_home.join("identity.json")).unwrap();
    assert!(identity.len() > 40);
    let script = format!(
        "ls -A {vh}; cat {vh}/identity.json; ls -A {p}/.veil; cat {p}/.veil/local/sandboxes/agent/manifest.json; echo end",
        vh = veil_home.display(),
        p = t.proj.display()
    );
    let o = t.exec(&["agent", "--", "sh", "-c", &script]);
    assert!(o.status.success(), "{}", text(&o));
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(!out.contains(identity.trim()) && !out.contains("\"secret\"") && !out.contains("identity.json\n"), "{out}");
    assert!(!out.contains("\"pending\""), "the real .veil is visible: {out}");
    let all = t.env.root.display().to_string();
    let o = t.exec(&["agent", "--allow", &all, "--", "sh", "-c", &script]);
    assert!(!o.status.success() && text(&o).contains("holds the Veil home"), "{}", text(&o));
    assert!(!String::from_utf8_lossy(&o.stdout).contains("end"), "the command ran: {}", text(&o));
}
