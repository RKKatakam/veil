
use std::path::PathBuf;

use crate::adversarial_support::*;
use serde_json::{json, Value};

fn check(at: &str, v: &Value, spec: &Value) {
    match spec {
        Value::String(types) => {
            let t = match v {
                Value::String(_) => "string",
                Value::Number(_) => "number",
                Value::Bool(_) => "bool",
                Value::Null => "null",
                Value::Array(_) => "array",
                Value::Object(_) => "object",
            };
            assert!(types.split('|').any(|x| x == t), "{at}: expected {types}, found {t}: {v}");
        }
        Value::Object(fields) => {
            if v.is_null() && fields.get("?") == Some(&Value::Bool(true)) {
                return;
            }
            let obj = v.as_object().unwrap_or_else(|| panic!("{at}: expected an object, found {v}"));
            // "?" allows a null object. A trailing '?' on a field makes
            // that field optional, but still type-checked when present.
            let mut want = Vec::new();
            for (key, spec) in fields {
                if key == "?" {
                    continue;
                }
                let name = key.strip_suffix('?').unwrap_or(key);
                if key.ends_with('?') && !obj.contains_key(name) {
                    continue;
                }
                want.push(name);
                check(&format!("{at}.{name}"), &obj[name], spec);
            }
            let mut have: Vec<_> = obj.keys().map(String::as_str).collect();
            want.sort_unstable();
            have.sort_unstable();
            assert_eq!(have, want, "{at}: keys differ in {v}");
        }
        Value::Array(elem) => {
            let arr = v.as_array().unwrap_or_else(|| panic!("{at}: expected an array, found {v}"));
            for (i, x) in arr.iter().enumerate() {
                check(&format!("{at}[{i}]"), x, &elem[0]);
            }
        }
        _ => unreachable!("bad spec"),
    }
}

fn nullable(mut spec: Value) -> Value {
    spec.as_object_mut().unwrap().insert("?".into(), Value::Bool(true));
    spec
}

fn vis() -> Value {
    json!({"kind": "string", "scope": "string|null"})
}

fn redaction() -> Value {
    json!({"reason": "string", "message": "string"})
}

fn snapshot_ref() -> Value {
    json!({
        "snapshot_id": "string", "snapshot_short": "string",
        "change_id": "string|null", "change_short": "string|null",
        "available": "bool", "empty": "bool",
        "description": "string|null",
    })
}

fn sig() -> Value {
    nullable(json!({"status": "string", "signer": "string|null", "key": "string|null", "key_short": "string|null"}))
}

fn conflict_info() -> Value {
    let version = json!({"role": "string", "number": "number", "visibility": nullable(vis()), "readable": "bool"});
    nullable(json!({"sides": "number", "bases": "number", "versions": [version], "redacted": "bool", "unreadable_side": "bool"}))
}

fn change() -> Value {
    json!({"path": "string", "status": "string", "visibility": vis(), "redacted": "bool", "tier": "string", "conflict": conflict_info(), "kind": "string", "old_kind": "string|null"})
}

fn diff_files() -> Value {
    let entry = nullable(json!({"visibility": vis(), "executable": "bool", "mode": "string", "readable": "bool", "conflict": conflict_info(), "kind": "string", "target": "string|null"}));
    let line = json!({"kind": "string", "text": "string", "newline": "bool"});
    let hunk = json!({"old_start": "number", "old_lines": "number", "new_start": "number", "new_lines": "number", "lines": [line]});
    json!([{
        "path": "string", "status": "string", "tier": "string", "old": entry, "new": entry,
        "content": nullable(json!({"binary": "bool", "hidden": nullable(redaction()), "hunks": [hunk]})),
    }])
}

fn specs() -> Vec<(&'static str, Value)> {
    let taken = json!([{"path": "string", "whole": "bool", "hunks": ["string"]}]);
    let tag_label = json!({"name": "string"});
    let parent = json!({"snapshot_id": "string", "snapshot_short": "string", "change_short": "string|null", "withheld": "bool"});
    let log_entry = json!({
        "snapshot_id": "string", "snapshot_short": "string", "change_id": "string", "change_short": "string",
        "root": "bool", "current": "bool", "author": "string|null", "timestamp": "string|null", "signature": sig(),
        "workspaces": ["string"], "tags": [tag_label], "remote_tags": ["string"], "empty": "bool",
        "conflicts": ["string"],
        "embargo": nullable(json!({"id": "string", "released": "bool"})),
        "description": "string|null", "parents": [parent],
    });
    let scan_file = json!({
        "path": "string", "tier": "string", "scope": "string|null", "protected": "bool",
        "findings": [{"line": "number", "rule": "string", "excerpt": "string"}], "error": "string|null",
    });
    vec![
        ("veil.status/2", json!({
            "schema": "string",
            "workspace": {"name": "string"},
            "working_copy": snapshot_ref(),
            "parents": [snapshot_ref()],
            "changes": [change()],
            "isolated": ["string"],
            "quarantined": [{"path": "string", "rule": "string", "line": "number", "state": "string", "tier": "string"}],
            "policy_held_back": [{
                "path": "string", "dir": "bool", "accepted": "string", "wanted": "string",
                "tier": "string", "scope": "string|null",
            }],
            "nested": ["string"],
            "redacted": [{"path": "string", "redaction": redaction(), "tier": "string"}],
            "conflicts": [{"path": "string", "recorded_on": "string|null", "conflict": conflict_info()}],
        })),
        ("veil.log/2", json!({"schema": "string", "entries": [log_entry], "truncated": "bool"})),
        ("veil.diff/2", json!({"schema": "string", "stat": "bool", "files": diff_files()})),
        ("veil.show/2", json!({
            "schema": "string", "snapshot_id": "string", "snapshot_short": "string",
            "change_id": "string", "change_short": "string", "root": "bool", "author": "string",
            "timestamp": "string|null", "signature": sig(), "parents": [snapshot_ref()], "tags": ["string"],
            "embargo": nullable(json!({"id": "string", "state": "string", "until": "string|null"})),
            "conflicts": ["string"], "description": "string|null",
            "diff": {"stat": "bool", "files": diff_files()},
        })),
        ("veil.workspace.list/2", json!({
            "schema": "string",
            "workspaces": [{"name": "string", "current": "bool", "working_copy": snapshot_ref()}],
        })),
        ("veil.tag.list/2", {
            let annotation = json!({
                "?": true, "id": "string", "kind": "string", "tagger": "string", "timestamp": "string|null",
                "message": "string|null", "signer": "string|null", "verified": "bool", "status": "string",
            });
            json!({
                "schema": "string",
                "tags": [{"name": "string", "target": snapshot_ref(), "kind": "string", "annotation": annotation}],
                "remote_tags": [{"name": "string", "target": snapshot_ref()}],
            })
        }),
        ("veil.op.log/1", json!({
            "schema": "string",
            "operations": [{"op_id": "string", "op_short": "string", "timestamp": "string|null", "user": "string",
                "description": "string", "workspace?": "string", "merges?": ["string"]}],
        })),
        ("veil.scan/1", json!({
            "schema": "string", "mode": "string", "policy_from": "string|null", "nested": ["string"],
            "files": [scan_file], "exposed": "number", "protected": "number", "clean": "bool",
        })),
        ("veil.secret.list/1", json!({"schema": "string", "secrets": [{"name": "string"}]})),
        (
            "veil.secret.shares/1",
            json!({"schema": "string", "shares": [{
                "path": "string", "sharer": "string", "recipient": "string", "version": "number", "created_at": "number",
                "updated_at": "number", "unshared_at": "number|null", "active": "bool", "paused": "string|null",
            }]}),
        ),
        (
            "veil.secret.share/1",
            json!({"schema": "string", "action": "string", "path": "string", "recipient": "string", "version": "number",
                "devices": ["string"], "unconfirmed": ["string"]}),
        ),
        ("veil.ls/2", json!({
            "schema": "string", "snapshot": snapshot_ref(), "working_copy": "bool", "all": "bool",
            "entries": [{
                "path": "string", "dir": "bool", "tier": "string", "scope": "string|null",
                "recorded": "bool", "visibility": nullable(vis()), "size": "number|null", "executable": "bool",
                "readable": "bool", "redaction": nullable(redaction()),
                "quarantine": nullable(json!({"rule": "string", "line": "number", "state": "string"})),
                "conflict": conflict_info(), "kind": "string", "target": "string|null",
            }],
        })),
        ("veil.resolve.list/2", json!({
            "schema": "string", "snapshot": snapshot_ref(),
            "conflicts": [{"path": "string", "conflict": conflict_info()}],
        })),
        ("veil.error/1", json!({"schema": "string", "error": {"message": "string", "hint": "string|null"}})),
        ("veil.split/2", json!({
            "schema": "string", "first": snapshot_ref(), "second": snapshot_ref(), "chosen": taken,
            "operation": {"op_id": "string", "op_short": "string"},
        })),
        ("veil.squash/2", json!({
            "schema": "string", "destination": snapshot_ref(), "source": nullable(snapshot_ref()),
            "source_abandoned": "bool", "moved": taken, "operation": {"op_id": "string", "op_short": "string"},
        })),
    ]
}

fn spec(schema: &str) -> Value {
    specs().into_iter().find(|(s, _)| *s == schema).unwrap_or_else(|| panic!("no spec for {schema}")).1
}

fn check_doc(v: &Value, schema: &str) {
    assert_eq!(v["schema"], schema, "{v}");
    check(schema, v, &spec(schema));
    conventions(schema, v);
}

fn conventions(at: &str, v: &Value) {
    match v {
        Value::Object(o) => {
            for (k, x) in o {
                let here = format!("{at}.{k}");
                if let Some(s) = x.as_str() {
                    match k.as_str() {
                        "snapshot_id" | "op_id" => {
                            assert!(s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()), "{here}: {s}")
                        }
                        "change_id" => assert!(s.len() == 32 && s.bytes().all(|b| (b'k'..=b'z').contains(&b)), "{here}: {s}"),
                        "snapshot_short" | "op_short" | "change_short" => assert_eq!(s.len(), 8, "{here}: {s}"),
                        "timestamp" | "until" => {
                            let time = chrono::DateTime::parse_from_rfc3339(s).unwrap_or_else(|e| panic!("{here}: {s}: {e}"));
                            assert_eq!(time.to_utc().to_rfc3339_opts(chrono::SecondsFormat::Millis, true), s, "{here}");
                        }
                        "path" => assert!(!s.starts_with('/') && !s.contains('\\'), "{here}: {s}"),
                        "mode" if at == "veil.scan/1" => assert!(matches!(s, "gate" | "working_copy"), "{here}: {s}"),
                        "mode" => assert!(matches!(s, "100644" | "100755" | "120000"), "{here}: {s}"),
                        "kind" | "status" | "reason" | "state" | "tier" => {
                            assert!(!s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{here}: enum not lower-case: {s}")
                        }
                        _ => {}
                    }
                }
                assert!(k.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{here}: key not snake_case");
                conventions(&here, x);
            }
        }
        Value::Array(a) => {
            for (i, x) in a.iter().enumerate() {
                conventions(&format!("{at}[{i}]"), x);
            }
        }
        _ => {}
    }
}

fn nonempty<'a>(v: &'a Value, key: &str) -> &'a Vec<Value> {
    let a = v[key].as_array().unwrap_or_else(|| panic!("{key} is not an array: {v}"));
    assert!(!a.is_empty(), "{key} should not be empty here: {v}");
    a
}

const CLOAKED_TEXT: &str = "CLOAKED-PLAN-4417";
const PLAN: &str = "internal/.env.plan";
const PLAN_DESC: &str = "plan-description";
const ISOLATED_TEXT: &str = "ISOLATED-VALUE-6623";
const VAULT_VALUE: &str = "VAULT-VALUE-1187";
const TOKEN: &str = "ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789";
const EMBARGO_TEXT: &str = "EMBARGOED-FIX-3359";

struct World {
    env: Env,
    alice: PathBuf,
    bob: PathBuf,
}

fn world() -> World {
    let env = Env::new();
    let alice = env.dir("alice");
    write(&alice, "README.md", "hello\n");
    write(&alice, PLAN, &format!("{CLOAKED_TEXT}\n"));
    write(&alice, ".netrc", &format!("API={ISOLATED_TEXT}\n"));
    write(&alice, "run.sh", "echo hi\n");
    env.ok("alice", &alice, &["init"]);
    env.ok("alice", &alice, &["cloak", PLAN]);
    std::fs::write(alice.join("logo.bin"), b"\x00\x01\x02binary").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(alice.join("run.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    env.ok("alice", &alice, &["commit", "-m", "initial"]);
    env.ok("alice", &alice, &["tag", "set", "main", "-r", "@-"]);
    env.ok("alice", &alice, &["secret", "set", "API_TOKEN", VAULT_VALUE]);

    env.ok("alice", &alice, &["ws", "new", "plan", "-r", "main"]);
    write_stdin(&env, "alice", &alice, &["ws", "write", "plan", PLAN], format!("{CLOAKED_TEXT} v2\n").as_bytes());
    env.ok("alice", &alice, &["describe", "-r", "plan@", "-m", PLAN_DESC]);
    env.ok("alice", &alice, &["tag", "set", "plan-tag", "-r", "plan@"]);

    env.ok("alice", &alice, &["ws", "new", "fix", "-r", "main"]);
    write_stdin(&env, "alice", &alice, &["ws", "write", "fix", "README.md"], format!("hello\n{EMBARGO_TEXT}\n").as_bytes());
    env.ok("alice", &alice, &["describe", "-r", "fix@", "-m", "fix"]);
    env.ok("alice", &alice, &["merge", "fix@", "--into", "main", "--embargo", "-m", "embargoed merge"]);
    env.ok("alice", &alice, &["tag", "set", "base", "-r", "plan@-"]);

    let team = env.root.join("team");
    let mirror = env.root.join("mirror");
    env.ok("alice", &alice, &["remote", "add", "origin", team.to_str().unwrap()]);
    env.ok("alice", &alice, &["remote", "add", "mirror", mirror.to_str().unwrap(), "--public"]);
    env.ok("alice", &alice, &["push"]);
    env.ok("alice", &alice, &["push", "mirror"]);
    env.ok("bob", &env.root, &["clone", "team", "bob"]);
    env.ok("carol", &env.root, &["clone", "mirror", "carol"]);
    let bob = env.root.join("bob");
    World { env, alice, bob }
}

fn read_commands() -> Vec<(Vec<&'static str>, &'static str)> {
    vec![
        (vec!["status", "--json"], "veil.status/2"),
        (vec!["st", "--json"], "veil.status/2"),
        (vec!["log", "--json"], "veil.log/2"),
        (vec!["log", "-n", "1", "--json"], "veil.log/2"),
        (vec!["diff", "--json"], "veil.diff/2"),
        (vec!["diff", "--from", "root()", "--to", "@", "--json"], "veil.diff/2"),
        (vec!["diff", "--from", "root()", "--to", "@", "--stat", "--json"], "veil.diff/2"),
        (vec!["show", "--json"], "veil.show/2"),
        (vec!["show", "main", "--json"], "veil.show/2"),
        (vec!["show", "@-", "--stat", "--json"], "veil.show/2"),
        (vec!["workspace", "list", "--json"], "veil.workspace.list/2"),
        (vec!["ws", "list", "--json"], "veil.workspace.list/2"),
        (vec!["tag", "list", "--json"], "veil.tag.list/2"),
        (vec!["op", "log", "--json"], "veil.op.log/1"),
        (vec!["scan", "--json"], "veil.scan/1"),
        (vec!["secret", "list", "--json"], "veil.secret.list/1"),
        (vec!["ls", "--json"], "veil.ls/2"),
        (vec!["ls", "--all", "--json"], "veil.ls/2"),
        (vec!["resolve", "--list", "--json"], "veil.resolve.list/2"),
        (vec!["resolve", "--json"], "veil.resolve.list/2"),
    ]
}

fn assert_absent(haystack: &str, needles: &[&str], who: &str) {
    for n in needles {
        assert!(!haystack.contains(n), "{who}: {n:?} appears in JSON output:\n{haystack}");
    }
}

#[test]
fn every_read_command_accepts_json_and_prints_one_document() {
    let w = world();
    for (args, schema) in read_commands() {
        check_doc(&json_ok(&w.env, "alice", &w.alice, &args), schema);
    }
    let policy = w.env.root.join("base.veilpolicy");
    std::fs::write(&policy, "").unwrap();
    let ci = w.env.dir("checkout");
    write(&ci, "ok.txt", "nothing here\n");
    let v = json_ok(&w.env, "alice", &ci, &["scan", "--policy-from", policy.to_str().unwrap(), "--json"]);
    check_doc(&v, "veil.scan/1");
    assert_eq!(v["mode"], "gate");
    assert_eq!(v["clean"], true);
    write(&ci, "cfg.py", &format!("heading\ntoken = '{TOKEN}'\n"));
    let (v, code) = json_doc(&w.env, "alice", &ci, &["scan", "--policy-from", policy.to_str().unwrap(), "--json"]);
    assert_eq!(code, Some(1), "{v}");
    check_doc(&v, "veil.scan/1");
    assert_eq!(v["mode"], "gate");
    assert_eq!(v["clean"], false);
    assert_eq!(v["exposed"], 1);
    let file = &nonempty(&v, "files")[0];
    assert_eq!(file["path"], "cfg.py");
    let hit = nonempty(file, "findings").iter().find(|hit| hit["rule"] == "github-token").unwrap();
    assert_eq!(hit["line"], 2);
    assert_eq!(hit["excerpt"], format!("ghp_…({} chars)", TOKEN.len()));
    assert_absent(&v.to_string(), &[TOKEN], "scan gate");

    let team = w.env.root.join("team");
    for (args, schema) in [
        (&["log", "--json"][..], "veil.log/2"),
        (&["show", "base", "--json"], "veil.show/2"),
        (&["tag", "list", "--json"], "veil.tag.list/2"),
        (&["op", "log", "--json"], "veil.op.log/1"),
    ] {
        let mut a = vec!["-R", team.to_str().unwrap()];
        a.extend_from_slice(args);
        check_doc(&json_ok(&w.env, "alice", &w.env.root, &a), schema);
    }
}

#[test]
fn status_shape() {
    let w = world();
    let (env, alice) = (&w.env, &w.alice);
    write(alice, "cfg.py", &format!("token = '{TOKEN}'\n"));
    write(alice, "README.md", "hello again\n");
    let nested = env.dir("alice/vendor/lib");
    env.ok("alice", &nested, &["init"]);
    let v = json_ok(env, "alice", alice, &["status", "--json"]);
    check_doc(&v, "veil.status/2");
    assert_eq!(v["workspace"]["name"], "default");
    assert_eq!(v["isolated"], json!([".netrc"]));
    let q = nonempty(&v, "quarantined");
    assert_eq!(q[0]["path"], "cfg.py");
    assert_eq!(q[0]["state"], "never_recorded");
    assert_eq!(v["nested"], json!(["vendor/lib"]));
    let c = nonempty(&v, "changes");
    assert!(c.iter().any(|c| c["path"] == "README.md" && c["status"] == "modified"), "{v}");
    nonempty(&v, "parents");
    assert_absent(&v.to_string(), &[TOKEN, ISOLATED_TEXT], "alice's status");

    let v = json_ok(env, "bob", &w.bob, &["status", "--json"]);
    check_doc(&v, "veil.status/2");
    let r = nonempty(&v, "redacted");
    assert_eq!(r[0]["path"], PLAN);
    assert_eq!(r[0]["redaction"]["reason"], "no_key");
}

#[test]
fn runtime_failures_outside_a_repository_print_one_json_error() {
    let env = Env::new();
    // TMPDIR can itself be inside a Veil project.
    let outside = env.root.ancestors().last().unwrap();
    for args in [
        &["op", "heads", "--json"][..],
        &["pr", "land", "1", "--json"],
        &["secret", "share", "sample", "--with", "someone", "--json"],
        &["secret", "unshare", "sample", "--from", "someone", "--json"],
        &["secret", "shares", "--json"],
    ] {
        let (doc, code) = json_doc(&env, "alice", outside, args);
        assert_eq!(code, Some(1), "vl {args:?}: {doc}");
        check_doc(&doc, "veil.error/1");
        assert!(doc["error"]["message"].as_str().unwrap().contains("no Veil repository found"), "vl {args:?}: {doc}");
    }
}

#[test]
fn split_and_squash_report_the_paths_moved() {
    let env = Env::new();
    let proj = env.project("alice", "proj", &[("README", "hi\n")]);
    for path in ["a", "b", "c"] {
        write(&proj, path, "new\n");
    }
    for (cmd, path, key, schema) in [
        ("split", "a", "chosen", "veil.split/2"),
        ("squash", "b", "moved", "veil.squash/2"),
    ] {
        let doc = json_ok(&env, "alice", &proj, &[cmd, path, "--json"]);
        check_doc(&doc, schema);
        assert_eq!(doc[key], json!([{"path": path, "whole": true, "hunks": []}]));
    }
}

#[test]
fn json_reference_lists_the_top_level_fields_of_each_tested_schema() {
    let reference = include_str!("../../../../docs/reference/json.md");
    for (schema, spec) in specs() {
        let heading = format!("## `{schema}`\n");
        let section = reference.split_once(&heading).unwrap_or_else(|| panic!("missing {schema}")).1;
        let section = section.split("\n## ").next().unwrap();
        for field in spec.as_object().unwrap().keys() {
            let name = format!("`{field}`");
            assert!(
                section.lines().filter_map(|l| l.strip_prefix("| ")).any(|row| row.split('|').next().unwrap().contains(&name)),
                "{schema}: missing field {field} in the reference"
            );
        }
    }
}

// Run only against a disposable Hub. The client tests have no database or
// server dependency, so the caller supplies the loopback port and test CA.
#[test]
#[ignore = "requires a disposable Hub on VEIL_TEST_HUB_PORT and its VEIL_HUB_CA"]
fn signed_in_secret_share_documents() {
    let port: u16 = std::env::var("VEIL_TEST_HUB_PORT").unwrap().parse().unwrap();
    let server = format!("veil://127.0.0.1:{port}");
    let ca = std::env::var("VEIL_HUB_CA").unwrap();
    let suffix = u64::from_le_bytes(veil_core::crypto::random_bytes());
    let env = Env::new();
    let owner = format!("owner{suffix:x}");
    let reader = format!("reader{suffix:x}");
    for user in [&owner, &reader] {
        env.ok(user, &env.root, &["login", &server, "--name", user, "--ca", &ca]);
    }
    let id = env.stdout(&reader, &env.root, &["identity", "show"]);
    let fingerprint = id.lines().find(|l| l.starts_with("device ")).unwrap().split_whitespace().nth(1).unwrap();
    let proj = env.project(&owner, "project", &[("README", "public\n"), (".env", VAULT_VALUE)]);
    env.ok(&owner, &proj, &["remote", "add", "origin", &format!("{server}/shares{suffix:x}")]);
    env.ok(&owner, &proj, &["push"]);
    env.ok(&owner, &proj, &["group", "create", "readers"]);
    env.ok(&owner, &proj, &["group", "add", "readers", &reader, "--confirm", fingerprint]);

    for (args, action) in [
        (&["secret", "share", ".env", "--with", &reader, "--confirm", fingerprint, "--json"][..], "shared"),
        (&["secret", "unshare", ".env", "--from", &reader, "--json"], "unshared"),
    ] {
        let change = json_ok(&env, &owner, &proj, args);
        check_doc(&change, "veil.secret.share/1");
        assert_eq!(change["action"], action);
        assert_eq!(change["recipient"], reader);
        assert_eq!(change["path"], ".env");
        let list = json_ok(&env, &owner, &proj, &["secret", "shares", "--json"]);
        check_doc(&list, "veil.secret.shares/1");
        let item = &nonempty(&list, "shares")[0];
        assert_eq!(item["sharer"], owner);
        assert_eq!(item["recipient"], reader);
        assert_eq!(item["active"], action == "shared");
        assert_eq!(item["version"], change["version"]);
        for doc in [change, list] {
            assert_absent(&doc.to_string(), &[VAULT_VALUE], "secret shares");
        }
    }
}
