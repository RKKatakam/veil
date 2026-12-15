
use crate::adversarial_support;

use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    process::Child,
    time::Duration,
};

use adversarial_support::*;
use serde_json::{json, Value};

struct Server {
    child: Option<Child>,
    sock: PathBuf,
}

fn sock_of(dir: &Path) -> PathBuf {
    dir.join(".veil/local/sock")
}

impl Server {
    fn start(env: &Env, user: &str, dir: &Path) -> Server {
        Server::start_with(env, user, dir, &["serve", "--local"])
    }

    fn start_with(env: &Env, user: &str, dir: &Path, args: &[&str]) -> Server {
        let mut child = env.spawn(user, dir, args);
        let sock = sock_of(dir);
        let up = wait_for(Duration::from_secs(20), || {
            if let Ok(Some(_)) = child.try_wait() {
                return true;
            }
            UnixStream::connect(&sock).is_ok()
        });
        if let Ok(Some(_)) = child.try_wait() {
            let out = child.wait_with_output().unwrap();
            panic!("vl serve exited early:\n{}", text(&out));
        }
        assert!(up, "vl serve did not start listening on {}", sock.display());
        Server { child: Some(child), sock }
    }

    fn conn(&self) -> Conn {
        Conn::open(&self.sock)
    }

}

impl Drop for Server {
    fn drop(&mut self) {
        if let Some(mut c) = self.child.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

struct Conn {
    r: BufReader<UnixStream>,
    w: UnixStream,
    next_id: u64,
}

impl Conn {
    fn open(sock: &Path) -> Conn {
        let s = UnixStream::connect(sock).unwrap_or_else(|e| panic!("connect {}: {e}", sock.display()));
        s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
        Conn { w: s.try_clone().unwrap(), r: BufReader::new(s), next_id: 1 }
    }

    fn send(&mut self, line: &str) {
        self.w.write_all(line.as_bytes()).unwrap();
        self.w.write_all(b"\n").unwrap();
    }

    fn recv_line(&mut self) -> Option<String> {
        let mut l = String::new();
        match self.r.read_line(&mut l) {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(l),
        }
    }

    fn recv(&mut self) -> Value {
        let l = self.recv_line().expect("a response");
        assert!(l.ends_with('\n'));
        serde_json::from_str(&l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}"))
    }

    fn call(&mut self, method: &str, params: Value) -> Value {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}).to_string());
        let v = self.recv();
        assert_eq!(v["jsonrpc"], "2.0", "{v}");
        assert_eq!(v["id"], id, "{v}");
        v
    }

    fn ok(&mut self, method: &str, params: Value) -> Value {
        let v = self.call(method, params.clone());
        assert!(v.get("error").is_none(), "{method}({params}) failed: {v}");
        v["result"].clone()
    }

}

fn cli_json(env: &Env, user: &str, dir: &Path, args: &[&str]) -> Value {
    let out = env.vl(user, dir, args);
    assert!(out.status.success(), "vl {args:?}: {}", text(&out));
    let s = String::from_utf8(out.stdout.clone()).unwrap();
    assert_eq!(s.lines().count(), 1, "vl {args:?}: {}", text(&out));
    serde_json::from_str(&s).unwrap()
}

fn write_stdin(env: &Env, user: &str, dir: &Path, args: &[&str], input: &[u8]) {
    let mut c = env.cmd(user, dir, args);
    c.stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
    let mut child = c.spawn().unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "vl {args:?}: {}", text(&out));
}

const CLOAKED_TEXT: &str = "CLOAKED-PLAN-4417";
const PLAN: &str = "internal/.env.plan";
const ISOLATED_TEXT: &str = "ISOLATED-VALUE-6623";
const VAULT_VALUE: &str = "VAULT-VALUE-1187";

fn world() -> (Env, PathBuf, PathBuf) {
    let env = Env::new();
    let alice = env.dir("alice");
    write(&alice, "README.md", "hello\n");
    write(&alice, PLAN, &format!("{CLOAKED_TEXT}\n"));
    write(&alice, ".netrc", &format!("API={ISOLATED_TEXT}\n"));
    write(&alice, "policy.txt", "");
    env.ok("alice", &alice, &["init"]);
    env.ok("alice", &alice, &["cloak", PLAN]);
    env.ok("alice", &alice, &["commit", "-m", "initial"]);
    env.ok("alice", &alice, &["tag", "set", "main", "-r", "@-"]);
    env.ok("alice", &alice, &["secret", "set", "API_TOKEN", VAULT_VALUE]);
    env.ok("alice", &alice, &["secret", "set", "--scope", "team", "TEAM_TOKEN", VAULT_VALUE]);
    env.ok("alice", &alice, &["ws", "new", "plan", "-r", "main"]);
    write_stdin(&env, "alice", &alice, &["ws", "write", "plan", PLAN], format!("{CLOAKED_TEXT} v2\n").as_bytes());
    env.ok("alice", &alice, &["describe", "-r", "plan@", "-m", "plan"]);
    env.ok("alice", &alice, &["tag", "set", "plan-tag", "-r", "plan@"]);
    write(&alice, "README.md", "hello\nworld\n");
    let team = env.root.join("team");
    env.ok("alice", &alice, &["remote", "add", "origin", team.to_str().unwrap()]);
    env.ok("alice", &alice, &["push"]);
    env.ok("bob", &env.root, &["clone", "team", "bob"]);
    let bob = env.root.join("bob");
    (env, alice, bob)
}

fn read_pairs(env: &Env, user: &str, dir: &Path) -> Vec<(Vec<String>, &'static str, Value)> {
    let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>();
    let mut pairs = vec![
        (s(&["status"]), "status", json!({})),
        (s(&["log"]), "log", json!({})),
        (s(&["log", "-n", "2"]), "log", json!({"limit": 2})),
        (s(&["diff"]), "diff", json!({})),
        (s(&["diff", "--from", "root()", "--to", "@"]), "diff", json!({"from": "root()", "to": "@"})),
        (s(&["diff", "--from", "root()", "--stat"]), "diff", json!({"from": "root()", "stat": true})),
        (s(&["show"]), "show", json!({})),
        (s(&["show", "main"]), "show", json!({"rev": "main"})),
        (s(&["show", "@-", "--stat"]), "show", json!({"rev": "@-", "stat": true})),
        (s(&["ws", "list"]), "ws.list", json!({})),
        (s(&["workspace", "list"]), "workspace.list", json!({})),
        (s(&["tag", "list"]), "tag.list", json!({})),
        (s(&["op", "log"]), "op.log", json!({})),
        (s(&["op", "log", "-n", "3"]), "op.log", json!({"limit": 3})),
        (s(&["scan"]), "scan", json!({})),
        (s(&["secret", "list"]), "secret.list", json!({})),
    ];
    if user == "alice" {
        pairs.push((s(&["secret", "list", "--scope", "team"]), "secret.list", json!({"scope": "team"})));
        pairs.push((
            s(&["secret", "list", "--scope", "team", "--exposed-to", "alice"]),
            "secret.list",
            json!({"scope": "team", "exposed_to": "alice"}),
        ));
    }
    let log = cli_json(env, user, dir, &["--no-snapshot", "log", "--json"]);
    for e in log["entries"].as_array().unwrap() {
        let id = e["snapshot_id"].as_str().unwrap().to_string();
        pairs.push((vec!["show".into(), id.clone()], "show", json!({"rev": id})));
        pairs.push((vec!["diff".into(), "-r".into(), id.clone()], "diff", json!({"rev": id})));
    }
    pairs
}

fn compare_all(env: &Env, user: &str, dir: &Path) -> String {
    env.ok(user, dir, &["status"]);
    let server = Server::start(env, user, dir);
    let mut c = server.conn();
    let mut all = String::new();
    for (args, method, params) in read_pairs(env, user, dir) {
        let mut cli: Vec<&str> = vec!["--no-snapshot"];
        cli.extend(args.iter().map(String::as_str));
        cli.push("--json");
        let want = cli_json(env, user, dir, &cli);
        let mut p = params.clone();
        p["snapshot"] = json!(false);
        let got = c.ok(method, p);
        assert_eq!(got, want, "{user}: {method}({params}) differs from vl {args:?} --json");
        let mut cli: Vec<&str> = args.iter().map(String::as_str).collect();
        cli.push("--json");
        let want = cli_json(env, user, dir, &cli);
        let got = c.ok(method, params.clone());
        assert_eq!(got, want, "{user}: {method}({params}) with a snapshot differs from vl {args:?} --json");
        all.push_str(&got.to_string());
    }
    all
}

#[test]
fn every_read_method_returns_the_clis_json_document() {
    let (env, alice, bob) = world();
    let a = compare_all(&env, "alice", &alice);
    assert!(a.contains(CLOAKED_TEXT), "alice is a member and reads it");
    for secret in [ISOLATED_TEXT, VAULT_VALUE] {
        assert!(!a.contains(secret), "{secret} reached a document");
    }
    let b = compare_all(&env, "bob", &bob);
    for secret in [CLOAKED_TEXT, ISOLATED_TEXT, VAULT_VALUE] {
        assert!(!b.contains(secret), "{secret} reached bob");
    }
    assert!(b.contains("no_key"));
}

#[test]
fn the_byte_for_byte_result_is_the_clis_line() {
    let (env, alice, _) = world();
    env.ok("alice", &alice, &["status"]);
    let server = Server::start(&env, "alice", &alice);
    let mut c = server.conn();
    c.send(r#"{"jsonrpc":"2.0","id":"x","method":"log","params":{"snapshot":false}}"#);
    let line = c.recv_line().unwrap();
    let cli = env.stdout("alice", &alice, &["--no-snapshot", "log", "--json"]);
    assert_eq!(line, format!("{{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{}}}\n", cli.trim_end()));
    let call = env.stdout("alice", &alice, &["serve", "--call", "log", r#"{"snapshot": false}"#]);
    assert_eq!(call, cli);
}
