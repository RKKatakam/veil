
use crate::adversarial_support;

use std::{
    collections::BTreeMap,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

use adversarial_support::*;

struct T {
    env: Env,
    proj: PathBuf,
    home: PathBuf,
    runtime: tempfile::TempDir,
}

impl T {
    fn new() -> T {
        let env = Env::new();
        let proj = env.project("alice", "proj", &[("a.txt", "a\n"), ("src/lib.rs", "pub fn f() {}\n"), ("docs/x.md", "x\n")]);
        env.ok("alice", &proj, &["ws", "new", "agent", "-r", "@-"]);
        env.ok("alice", &proj, &["ws", "new", "other", "-r", "@-"]);
        let home = env.dir("fakehome");
        let short = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|d| d.is_dir()).unwrap_or_else(|| PathBuf::from("/tmp"));
        let runtime = tempfile::Builder::new().prefix("vt-").tempdir_in(short).unwrap();
        std::fs::set_permissions(runtime.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        T { env, proj, home, runtime }
    }

    fn cmd(&self, args: &[&str]) -> Command {
        let mut c = self.env.cmd("alice", &self.proj, args);
        c.env("HOME", &self.home).env("XDG_RUNTIME_DIR", self.runtime()).stdin(Stdio::null());
        c
    }

    fn runtime(&self) -> PathBuf {
        self.runtime.path().to_path_buf()
    }

    fn exec(&self, flags: &[&str], script: &str) -> Output {
        let mut a = vec!["ws", "exec", "agent"];
        a.extend_from_slice(flags);
        a.extend(["--", "bash", "-c", script]);
        self.cmd(&a).output().unwrap()
    }

    fn ok(&self, flags: &[&str], script: &str) -> String {
        let o = self.exec(flags, script);
        assert!(o.status.success(), "{}", text(&o));
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    fn wc(&self, ws: &str) -> String {
        let o = self.env.ok("alice", &self.proj, &["log", "-n", "1", "-r", &format!("{ws}@"), "--json"]);
        let v: serde_json::Value = serde_json::from_str(o.lines().find(|l| l.starts_with('{')).unwrap()).unwrap();
        v["entries"][0]["snapshot_id"].as_str().unwrap().to_string()
    }

    fn cat(&self, ws: &str, path: &str) -> Option<String> {
        let o = self.env.vl("alice", &self.proj, &["ws", "cat", ws, path]);
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
    }
}

fn files(dir: &Path) -> BTreeMap<PathBuf, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            let rel = p.strip_prefix(dir).unwrap().to_path_buf();
            if rel.starts_with(".veil") {
                continue;
            }
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                stack.push(p.clone());
                out.insert(rel, format!("dir {:o}", m.permissions().mode()));
            } else {
                out.insert(rel, format!("{:o} {}", m.permissions().mode(), blake3::hash(&std::fs::read(&p).unwrap()).to_hex()));
            }
        }
    }
    out
}

#[test]
fn the_sandboxs_vl_runs_workspace_commands_on_its_own_workspace() {
    let t = T::new();
    let project = files(&t.proj);
    let other = t.wc("other");
    let default = t.wc("default");
    for (i, flags) in [&[][..], &["--mount"], &["--unconfined"]].iter().enumerate() {
        let out = t.ok(
            flags,
            &format!(
                "echo new > made{i}.txt && echo changed{i} > a.txt && vl status && vl diff --stat && vl commit -m 'inside commit {i}' && \
                 vl describe -m 'next change {i}' && vl new && vl log -n 3 && vl show @-- --stat && vl blame a.txt"
            ),
        );
        assert!(out.contains(&format!("A made{i}.txt")) && out.contains("M a.txt"), "{flags:?}: status shows the command's edits: {out}");
        assert!(out.contains("Committed") && out.contains(&format!("inside commit {i}")) && out.contains(&format!("next change {i}")), "{flags:?}: {out}");
        assert!(out.contains(&format!("changed{i}")), "{flags:?}: blame: {out}");
        assert_eq!(t.cat("agent", &format!("made{i}.txt")).as_deref(), Some("new\n"));
        let log = t.env.ok("alice", &t.proj, &["log", "-n", "4", "-r", "::agent@"]);
        assert!(log.contains(&format!("inside commit {i}")) && log.contains(&format!("next change {i}")), "{flags:?}: {log}");
        assert_eq!(files(&t.proj), project, "{flags:?}: the project directory changed");
        assert_eq!(t.wc("other"), other, "{flags:?}");
        assert_eq!(t.wc("default"), default, "{flags:?}");
    }
}

#[test]
fn every_other_command_is_refused_before_anything_is_opened() {
    let t = T::new();
    let other_change = t.wc("other");
    let before_ops = t.env.ok("alice", &t.proj, &["op", "log", "-n", "1000"]).lines().count();
    let refused: Vec<String> = [
        "access a.txt public",
        "group create g",
        "group add g bob",
        "identity show",
        "invite bob --to g",
        "ws new x",
        "ws rm other",
        "ws switch other",
        "ws exec other -- true",
        "ws write other a.txt",
        "ws mount other /tmp/m",
        "push",
        "pull",
        "undo",
        "op restore @",
        "tag set main -r @",
        "merge other@",
        "rebase -s @ -d other@",
        "abandon other@",
        "edit other@",
        "restore a.txt",
        "secret list",
        "hooks trust",
        "gc",
        "upgrade",
        "serve --local",
        "init /tmp/x",
        "clone veil://localhost/p",
        "login veil://localhost",
        "remote add origin veil://localhost/p",
        "partial status",
        "-R / status",
        "-R .. status",
        &format!("describe -r {other_change} -m stolen"),
        "describe -r other@ -m stolen",
        "new other@",
        "new @ other@",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    let script: String = refused
        .iter()
        .map(|c| {
            format!(
                "out=$(vl {c} 2>&1) && echo \"RAN: {c}\"; case \"$out\" in *'not available inside a sandbox'*|*'inside a sandbox, `vl'*) ;; \
                 *) echo \"NOT REFUSED: {c}: $out\";; esac; "
            )
        })
        .collect();
    let out = t.ok(&["--mount"], &format!("{script} echo done"));
    assert!(!out.contains("RAN:") && !out.contains("NOT REFUSED"), "commands ran through the socket: {out}");
    assert!(out.contains("done"));
    let o = t.exec(&[], "vl access a.txt public");
    assert!(!o.status.success() && text(&o).contains("not available inside a sandbox"), "{}", text(&o));
    assert_eq!(t.wc("other"), other_change, "another workspace was changed");
    let after_ops = t.env.ok("alice", &t.proj, &["op", "log", "-n", "1000"]).lines().count();
    assert_eq!(after_ops, before_ops, "a refused command recorded an operation");
}
