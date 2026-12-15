
use serde_json::{json, Value};
use veil_core::{object::Object as O, ObjectId};

use crate::support::*;

fn tip_for(hub: &TestHub, token: &str, project: &str) -> ObjectId {
    hub.api().tips(Some(token), project).unwrap().branches["main"]
}

fn change(hub: &TestHub, token: &str, project: &str, body: &Value) -> Reply {
    hub.api().post_json(Some(token), &format!("/v1/projects/{project}/changes"), body)
}

fn put(path: &str, text: &str) -> Value {
    json!({"path": path, "put": {"text": text}})
}

fn project_id(hub: &TestHub, name: &str) -> i64 {
    let h = hub.hub();
    hub.rt
        .block_on(sqlx::query_scalar::<_, i64>("SELECT id FROM projects WHERE name = $1").bind(name).fetch_one(&h.db))
        .unwrap()
}

fn stored(hub: &TestHub, project: i64, id: &ObjectId) -> bool {
    let h = hub.hub();
    hub.rt.block_on(h.objects.get(project, id)).unwrap().is_some()
}

fn change_refs(hub: &TestHub, project: i64) -> i64 {
    let h = hub.hub();
    hub.rt
        .block_on(sqlx::query_scalar::<_, i64>("SELECT count(*) FROM change_refs WHERE project_id = $1").bind(project).fetch_one(&h.db))
        .unwrap()
}

fn walk_count(dir: &std::path::Path) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    rd.flatten()
        .map(|e| if e.file_type().unwrap().is_dir() { walk_count(&e.path()) } else { 1 })
        .sum()
}

fn blob_id(text: &str) -> ObjectId {
    ObjectId::hash(&O::Blob(text.as_bytes().to_vec()).encode())
}

#[test]
fn an_api_commit_lands_and_verifies_like_a_push_for_every_viewer() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let token = p.dev.token();
    let base = tip_for(&hub, &token, &p.name);
    let mark = "MARKER-API-COMMIT-5d7e21b0";
    let objects = hub._dir.path().join("objects");
    let count = || walk_count(&objects);
    let before = count();
    let t0 = std::time::Instant::now();
    let r = change(
        &hub,
        &token,
        &p.name,
        &json!({"base": base.hex(), "description": "through the API", "edits": [put("src/api/new.rs", mark)],
                "onto": {"branch": "main", "expected": base.hex()}}),
    );
    let took = t0.elapsed();
    let new = count() - before;
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let v = r.json();
    assert_eq!(v["branch"]["status"], "ok", "{v}");
    let mine: ObjectId = serde_json::from_value(v["snapshot"].clone()).unwrap();
    assert_eq!(tip_for(&hub, &token, &p.name), mine, "the caller sees the change they made as main");
    eprintln!("api commit of one file: {took:?} (request, as the client sees it)");
    if std::env::var_os("VEIL_TEST_S3_ENDPOINT").is_none() {
        eprintln!("api commit of one file by a non-admin: {new} new objects stored");
        assert!(new <= 6, "{new} objects stored for one file");
    }
    p.admin.ok(&p.dir, &["pull"]);
    let real = real_paths(&p.dir);
    for want in ["src/api/new.rs", ROOT_FILE, &format!("{BILL_DIR}/acme/invoice.txt") as &str, &format!("src/{NESTED_DIR}/key.txt"), &format!("{BILL_DIR}/.env")] {
        assert!(real.iter().any(|(path, _)| path == want), "{want} missing after the API commit");
    }
    let log = p.admin.ok(&p.dir, &["log", "-r", "main", "-n", "1"]);
    assert!(log.contains("through the API") && log.contains(&p.dev.name), "{log}");
    for who in [&p.dev, &p.fin, &p.sec, &p.carol] {
        let d = who.dir(&unique("after"));
        who.ok(who.home.path(), &["clone", &hub.url(&p.name), d.to_str().unwrap()]);
        assert_eq!(std::fs::read_to_string(d.join("src/api/new.rs")).unwrap(), mark, "{}", who.name);
        let mut seen = everything_in(&d);
        let h = hub.api().post_json(Some(&who.token()), &format!("/v1/projects/{}/history", p.name), &json!({"tips": [tip_for(&hub, &who.token(), &p.name).hex()]}));
        seen.push(("history".into(), h.body));
        let hidden: Vec<&str> = match who.name == p.fin.name {
            true => vec![ROOT_MARK, NESTED_MARK, PERSON_MARK],
            false if who.name == p.sec.name => vec![ROOT_MARK, BILL_MARK, PERSON_MARK, ENV_MARK],
            false if who.name == p.carol.name => vec![ROOT_MARK, BILL_MARK, NESTED_MARK, ENV_MARK],
            false => restricted_markers(),
        };
        assert_no_marker(&seen, &hidden, &who.name);
    }
    let d = p.dev.dir("c");
    p.dev.ok(p.dev.home.path(), &["clone", &hub.url(&p.name), d.to_str().unwrap()]);
    write_files(&d, &[("src/api/more.rs", "fn more() {}")]);
    p.dev.commit_main(&d, "on top");
    p.dev.ok(&d, &["push"]);
}

#[test]
fn an_api_commit_is_refused_whatever_a_push_refuses_and_stores_nothing() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let pid = project_id(&hub, &p.name);
    let token = p.dev.token();
    let base = tip_for(&hub, &token, &p.name);
    let policy = std::fs::read_to_string(p.dir.join(".veilpolicy")).unwrap();
    let hidden = real_paths(&p.dir).into_iter().find(|(path, _)| path.ends_with("acme/invoice.txt")).unwrap().1;
    let token_secret = "AKIAQ7W3EXAMPLEZ4K2M";
    let secret_line = format!("aws_access_key_id = {token_secret}\n");
    let cases: Vec<(&str, Value, u16, &str)> = vec![
        ("a folder they cannot see", put(&format!("{BILL_DIR}/x.txt"), "x"), 403, "access"),
        ("the private root", put("NEW-AT-ROOT.txt", "x"), 403, "access"),
        ("a nested folder they cannot see", put(&format!("src/{NESTED_DIR}/x.txt"), "x"), 403, "access"),
        ("an access line", put(".veilpolicy", &format!("{policy}{BILL_DIR}/ devs\n")), 403, "access"),
        ("a personal key", put("src/id_ed25519", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n"), 403, "personal"),
        ("a plain-text shared secret", put("src/.env", "KEY=value\n"), 403, "secret"),
        ("a secret in an ordinary file", put("src/config.rs", &secret_line), 403, "secret"),
        ("a hidden object", json!({"path": "src/copy.txt", "put": {"object": hidden.hex()}}), 400, "missing object"),
        ("an object never uploaded", json!({"path": "src/copy.txt", "put": {"object": ObjectId::hash(b"nothing").hex()}}), 400, "missing object"),
        ("a hidden file deleted", json!({"path": format!("{BILL_DIR}/acme/invoice.txt"), "delete": true}), 400, "nothing at"),
    ];
    for (what, edit, status, expect) in &cases {
        for onto in [json!(null), json!({"branch": "main", "expected": "rebase"})] {
            let r = change(&hub, &token, &p.name, &json!({"base": base.hex(), "edits": [edit], "onto": onto}));
            let body = String::from_utf8_lossy(&r.body).to_string();
            assert_eq!(r.status, *status, "{what}: {} {body}", r.status);
            assert!(body.to_lowercase().contains(expect), "{what}: {body}");
            assert!(!body.contains(token_secret) && !body.contains("KEY=value"), "{what}: the answer echoes the secret: {body}");
        }
    }
    let a = change(&hub, &token, &p.name, &json!({"base": base.hex(), "edits": [cases[7].1]}));
    let b = change(&hub, &token, &p.name, &json!({"base": base.hex(), "edits": [cases[8].1]}));
    assert_eq!(
        a.json()["message"].as_str().unwrap().replace(&hidden.short(), "X"),
        b.json()["message"].as_str().unwrap().replace(&ObjectId::hash(b"nothing").short(), "X")
    );
    let r = change(&hub, &p.fin.token(), &p.name, &json!({"base": tip_for(&hub, &p.fin.token(), &p.name).hex(), "edits": [put("src/lib.rs", "x")]}));
    assert_eq!(r.status, 403);
    assert!(String::from_utf8_lossy(&r.body).contains("may not write 'src/lib.rs'"));
    assert_eq!(hub.api().post_json(None, &format!("/v1/projects/{}/changes", p.name), &json!({"base": base.hex(), "edits": [put("src/a", "a")]})).status, 401);
    let real_tip = tip_for(&hub, &p.admin.token(), &p.name);
    assert_ne!(real_tip, base);
    let r = change(&hub, &token, &p.name, &json!({"base": real_tip.hex(), "edits": [put("src/a", "a")]}));
    assert_eq!(r.status, 404, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(tip_for(&hub, &token, &p.name), base);
    assert_eq!(change_refs(&hub, pid), 0);
    assert!(!stored(&hub, pid, &blob_id(&secret_line)), "a refused secret reached the object store");
    assert!(!stored(&hub, pid, &blob_id("KEY=value\n")), "a refused secret reached the object store");
    let r = change(&hub, &token, &p.name, &json!({"base": base.hex(), "edits": [put("src/ok.rs", "fn ok() {}")], "onto": {"branch": "main", "expected": "rebase"}}));
    assert_eq!(r.json()["branch"]["status"], "ok", "{}", String::from_utf8_lossy(&r.body));
    let atok = p.admin.token();
    let abase = tip_for(&hub, &atok, &p.name);
    let r = change(&hub, &atok, &p.name, &json!({"base": abase.hex(), "edits": [put(".veilpolicy", &format!("{policy}docs/ public\n"))],
        "onto": {"branch": "main", "expected": abase.hex()}}));
    let v = r.json();
    assert_eq!(v["branch"]["status"], "ok", "{v}");
    assert!(v["warnings"].as_array().unwrap().iter().any(|w| w.as_str().unwrap().contains("docs/ → everyone on Earth")), "{v}");
}

#[test]
fn the_secret_scan_is_off_only_where_the_accepted_policy_says_public_bang() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let fixture = "aws_access_key_id = AKIAZ3K7EXAMPLEQ9W2N\n";
    let atok = p.admin.token();
    let commit = |token: &str, edits: Value| {
        let base = tip_for(&hub, token, &p.name);
        change(&hub, token, &p.name, &json!({"base": base.hex(), "edits": edits, "onto": {"branch": "main", "expected": "rebase"}}))
    };
    let r = commit(&atok, json!([put("src/fixtures/aws.txt", fixture)]));
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    let r = commit(&p.dev.token(), json!([put("src/aws.txt", fixture)]));
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    assert!(!String::from_utf8_lossy(&r.body).contains("AKIAZ3K7EXAMPLEQ9W2N"));
    let policy = std::fs::read_to_string(p.dir.join(".veilpolicy")).unwrap();
    let r = commit(&atok, json!([put(".veilpolicy", &format!("{policy}src/fixtures/ public!\n")), put("src/fixtures/aws.txt", fixture)]));
    assert_eq!(r.json()["branch"]["status"], "ok", "{}", String::from_utf8_lossy(&r.body));
    let r = commit(&atok, json!([put("src/fixtures/aws2.txt", fixture)]));
    assert_eq!(r.json()["branch"]["status"], "ok", "{}", String::from_utf8_lossy(&r.body));
    let r = commit(&atok, json!([put("src/aws.txt", fixture)]));
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
}

#[test]
fn hostile_edit_lists_are_refused() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let token = p.dev.token();
    let base = tip_for(&hub, &token, &p.name);
    let deep = vec!["d"; 1100].join("/");
    let many: Vec<Value> = (0..10_001).map(|i| put(&format!("src/m/{i}"), "x")).collect();
    let decomposed = "src/cafe\u{301}.txt";
    let bodies: Vec<(&str, u16, Value)> = vec![
        ("dot-dot", 400, json!({"base": base.hex(), "edits": [put("src/../x", "x")]})),
        ("leading slash", 400, json!({"base": base.hex(), "edits": [put("/src/x", "x")]})),
        ("trailing slash", 400, json!({"base": base.hex(), "edits": [put("src/x/", "x")]})),
        ("empty component", 400, json!({"base": base.hex(), "edits": [put("src//x", "x")]})),
        ("dot", 400, json!({"base": base.hex(), "edits": [put("src/./x", "x")]})),
        (".veil", 400, json!({"base": base.hex(), "edits": [put("src/.veil/x", "x")]})),
        (".VEIL", 400, json!({"base": base.hex(), "edits": [put("src/.VEIL", "x")]})),
        (".v\u{200C}eil", 400, json!({"base": base.hex(), "edits": [put("src/.v\u{200C}eil/x", "x")]})),
        ("NUL", 400, json!({"base": base.hex(), "edits": [put("src/a\u{0}b", "x")]})),
        ("not NFC", 400, json!({"base": base.hex(), "edits": [put(decomposed, "x")]})),
        ("too deep", 400, json!({"base": base.hex(), "edits": [put(&format!("src/{deep}"), "x")]})),
        ("too many", 400, json!({"base": base.hex(), "edits": many})),
        ("none", 400, json!({"base": base.hex(), "edits": []})),
        ("twice", 400, json!({"base": base.hex(), "edits": [put("src/a", "1"), put("src/a", "2")]})),
        ("a file and below it", 400, json!({"base": base.hex(), "edits": [put("src/a", "1"), put("src/a/b", "2")]})),
        ("put and delete", 400, json!({"base": base.hex(), "edits": [{"path": "src/a", "put": {"text": "x"}, "delete": true}]})),
        ("neither", 400, json!({"base": base.hex(), "edits": [{"path": "src/a"}]})),
        ("object and text", 400, json!({"base": base.hex(), "edits": [{"path": "src/a", "put": {"text": "x", "object": base.hex()}}]})),
        ("unknown field", 422, json!({"base": base.hex(), "edits": [{"path": "src/a", "put": {"text": "x", "mode": 777}}]})),
        ("a file as a folder", 400, json!({"base": base.hex(), "edits": [put("src/lib.rs/x", "x")]})),
        ("a folder as a file", 400, json!({"base": base.hex(), "edits": [put("src", "x")]})),
        ("a snapshot as a file", 400, json!({"base": base.hex(), "edits": [{"path": "src/s", "put": {"object": base.hex()}}]})),
        ("bad branch", 400, json!({"base": base.hex(), "edits": [put("src/a", "x")], "onto": {"branch": "../main", "expected": "rebase"}})),
        ("no such branch", 400, json!({"base": base.hex(), "edits": [put("src/a", "x")], "onto": {"branch": "nope", "expected": "rebase"}})),
        ("bad expected", 422, json!({"base": base.hex(), "edits": [put("src/a", "x")], "onto": {"branch": "main", "expected": "soon"}})),
        ("someone else's change id", 404, json!({"base": base.hex(), "change_id": veil_core::ChangeId::random().to_string(), "edits": [put("src/a", "x")]})),
    ];
    for (what, status, body) in &bodies {
        let r = change(&hub, &token, &p.name, body);
        assert_eq!(r.status, *status, "{what}: {} {}", r.status, String::from_utf8_lossy(&r.body));
    }
    let big = "x".repeat((64 << 20) + 1);
    let r = change(&hub, &token, &p.name, &json!({"base": base.hex(), "edits": [put("src/big", &big)]}));
    assert_eq!(r.status, 413, "{}", r.status);
    assert_eq!(tip_for(&hub, &token, &p.name), base, "nothing landed");
    assert_eq!(change_refs(&hub, project_id(&hub, &p.name)), 0);
}
