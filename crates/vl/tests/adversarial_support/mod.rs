
#![allow(dead_code)]

use std::{
    io::Write,
    path::{Path, PathBuf},
    process::{Child, Command, Output, Stdio},
    time::{Duration, Instant},
};

use serde_json::Value;

pub struct Env {
    pub tmp: tempfile::TempDir,
    pub root: PathBuf,
}

pub fn command(home: &Path, user: &str, cwd: &Path, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_vl"));
    cmd.env("VEIL_TEST_PATH_REMOTES", "1")
        .env_remove("VEIL_AGENT")
        .env_remove("VEIL_AGENT_TASK")
        .env_remove("VEIL_AGENT_PROMPT_REF")
        .env_remove("VEIL_AGENT_RUN")
        .env_remove("VEIL_WATCH_MAX_DIRS")
        .env_remove("VEIL_WATCH_MAX_DIRTY")
        .args(args)
        .current_dir(cwd)
        .env("VEIL_HOME", home)
        .env("VEIL_USER", user)
        .env("NO_COLOR", "1");
    cmd
}

impl Env {
    pub fn new() -> Env {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().canonicalize().unwrap();
        Env { tmp, root }
    }

    pub fn dir(&self, name: &str) -> PathBuf {
        let d = self.root.join(name);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    pub fn cmd(&self, user: &str, cwd: &Path, args: &[&str]) -> Command {
        let mut cmd = command(&self.root.join(format!("home-{user}")), user, cwd, args);
        cmd.env("TMPDIR", self.dir("tmp"));
        cmd
    }

    pub fn vl(&self, user: &str, cwd: &Path, args: &[&str]) -> Output {
        self.cmd(user, cwd, args).output().unwrap()
    }

    pub fn spawn(&self, user: &str, cwd: &Path, args: &[&str]) -> Child {
        self.cmd(user, cwd, args)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
    }

    pub fn ok(&self, user: &str, cwd: &Path, args: &[&str]) -> String {
        let out = self.vl(user, cwd, args);
        let text = text(&out);
        assert!(out.status.success(), "vl {args:?} failed:\n{text}");
        text
    }

    pub fn quarantined(&self, user: &str, cwd: &Path, args: &[&str]) -> String {
        let out = self.vl(user, cwd, args);
        let text = text(&out);
        assert_eq!(out.status.code(), Some(3), "vl {args:?}: expected exit 3 (quarantined):\n{text}");
        assert!(text.contains("quarantined file"), "vl {args:?}:\n{text}");
        text
    }

    pub fn stdout(&self, user: &str, cwd: &Path, args: &[&str]) -> String {
        let out = self.vl(user, cwd, args);
        assert!(out.status.success(), "vl {args:?} failed: {}", text(&out));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    pub fn public_key(&self, user: &str) -> String {
        let out = self.ok(user, &self.root, &["identity", "show"]);
        out.lines()
            .find(|l| l.starts_with("public key"))
            .unwrap()
            .split_whitespace()
            .last()
            .unwrap()
            .to_string()
    }

    pub fn project(&self, user: &str, name: &str, files: &[(&str, &str)]) -> PathBuf {
        let proj = self.dir(name);
        self.ok(user, &proj, &["init"]);
        for (p, c) in files {
            write(&proj, p, c);
        }
        self.ok(user, &proj, &["commit", "-m", "initial"]);
        self.ok(user, &proj, &["tag", "set", "main", "-r", "@-"]);
        proj
    }
}

pub fn json_doc(env: &Env, user: &str, dir: &Path, args: &[&str]) -> (Value, Option<i32>) {
    let out = env.vl(user, dir, args);
    let stdout = std::str::from_utf8(&out.stdout).expect("JSON output is UTF-8");
    assert!(stdout.ends_with('\n'), "vl {args:?}: the document ends with a newline: {stdout:?}\n{}", text(&out));
    assert_eq!(stdout.lines().count(), 1, "vl {args:?}: exactly one line on stdout:\n{stdout}\n{}", text(&out));
    let v: Value = serde_json::from_str(stdout).unwrap_or_else(|e| panic!("vl {args:?}: not JSON ({e}):\n{stdout}"));
    (v, out.status.code())
}

pub fn json_ok(env: &Env, user: &str, dir: &Path, args: &[&str]) -> Value {
    let (v, code) = json_doc(env, user, dir, args);
    assert_eq!(code, Some(0), "vl {args:?} failed: {v}");
    v
}

pub fn op_ids(env: &Env, user: &str, dir: &Path) -> Vec<String> {
    let doc = json_ok(env, user, dir, &["op", "log", "-n", "1000", "--json"]);
    let ops = doc["operations"].as_array().unwrap();
    assert!(!ops.is_empty(), "{doc}");
    ops.iter().map(|op| op["op_id"].as_str().unwrap().to_owned()).collect()
}

pub fn piped(env: &Env, user: &str, dir: &Path, args: &[&str], input: &[u8]) -> Output {
    let mut c = env.cmd(user, dir, args);
    c.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    child.wait_with_output().unwrap()
}

pub fn write_stdin(env: &Env, user: &str, dir: &Path, args: &[&str], input: &[u8]) {
    let out = piped(env, user, dir, args, input);
    assert!(out.status.success(), "vl {args:?}: {}", text(&out));
}

#[cfg(unix)]
pub struct Server {
    child: Option<Child>,
    pub sock: PathBuf,
}

#[cfg(unix)]
impl Server {
    pub fn start(env: &Env, user: &str, dir: &Path) -> Server {
        use std::os::unix::net::UnixStream;

        let mut server = Server {
            child: Some(env.spawn(user, dir, &["serve", "--local"])),
            sock: dir.join(".veil/local/sock"),
        };
        let up = wait_for(Duration::from_secs(20), || {
            server.child.as_mut().unwrap().try_wait().unwrap().is_some() || UnixStream::connect(&server.sock).is_ok()
        });
        if server.child.as_mut().unwrap().try_wait().unwrap().is_some() {
            let out = server.child.take().unwrap().wait_with_output().unwrap();
            panic!("vl serve exited early:\n{}", text(&out));
        }
        assert!(up, "vl serve did not start listening on {}", server.sock.display());
        server
    }
}

#[cfg(unix)]
impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn text(out: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr))
}

pub fn write(dir: &Path, rel: &str, content: &str) {
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, content).unwrap();
}

pub fn read(dir: &Path, rel: &str) -> String {
    std::fs::read_to_string(dir.join(rel)).unwrap()
}

pub fn wait_for(timeout: Duration, mut f: impl FnMut() -> bool) -> bool {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if f() {
            return true;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    false
}

/// Read every regular file, including binary data. A missing root or
/// unreadable entry must never turn a leak check into a passing test.
pub fn files_containing(root: &Path, needle: &[u8]) -> Vec<PathBuf> {
    fn visit(dir: &Path, needle: &[u8], hits: &mut Vec<PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let kind = e.file_type().unwrap();
            if kind.is_dir() {
                visit(&e.path(), needle, hits);
            } else {
                assert!(kind.is_file(), "unexpected entry {}", e.path().display());
                if std::fs::read(e.path()).unwrap().windows(needle.len()).any(|w| w == needle) {
                    hits.push(e.path());
                }
            }
        }
    }
    let mut hits = Vec::new();
    visit(root, needle, &mut hits);
    hits
}

pub fn tree_listing(dir: &Path) -> Vec<String> {
    fn go(base: &Path, d: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(d).unwrap() {
            let e = e.unwrap();
            let p = e.path();
            out.push(p.strip_prefix(base).unwrap().to_string_lossy().into_owned());
            if e.file_type().unwrap().is_dir() {
                go(base, &p, out);
            }
        }
    }
    let mut out = Vec::new();
    if dir.try_exists().unwrap() {
        go(dir, dir, &mut out);
    }
    out.sort();
    out
}
