//! Landing and automatic revert regressions with a real queue and check results.

use std::{future::poll_fn, pin::Pin, time::{Duration, Instant}};

use axum::body::Body;
use hyper::body::Body as _;
use serde_json::{json, Value};
use veil_core::{crypto::domains::SIG_CONTEXT_HUB_PR_REVIEW, hub::pr::review_message, ObjectId};
use veil_server::{auth, bisect, events, landing};

use crate::{changes::{put, tip_for}, support::*};

#[track_caller]
fn ok(reply: Reply) -> Value {
    assert_eq!(reply.status, 200, "{}", String::from_utf8_lossy(&reply.body));
    reply.json()
}

fn land(hub: &TestHub, p: &Project, token: &str, path: &str, text: &str, wait: bool) -> Value {
    let base = tip_for(hub, token, &p.name);
    let v = ok(hub.api().post_json(Some(token), &format!("/v1/projects/{}/land", p.name), &json!({
        "base": base, "onto": "main", "edits": [put(path, text)], "description": path, "wait": wait
    })));
    assert_eq!(v["state"], if wait { "landed" } else { "queued" }, "{v}");
    v
}

fn edit(hub: &TestHub, p: &Project, path: &str, text: &str) -> ObjectId {
    let v = land(hub, p, &p.admin.token(), path, text, true);
    serde_json::from_value(v["landed"][0].clone()).unwrap()
}

fn hold(hub: &TestHub, pid: i64) {
    hub.rt.block_on(sqlx::query(
        "INSERT INTO landing_leases (project_id, branch, holder, epoch, expires_at) VALUES ($1, 'main', 'fixture', 1, $2) \
         ON CONFLICT (project_id, branch) DO UPDATE SET holder = 'fixture', epoch = landing_leases.epoch + 1, expires_at = $2",
    ).bind(pid).bind(veil_core::now_millis() + 120_000).execute(&hub.hub().db)).unwrap();
}

fn release(hub: &TestHub, pid: i64) {
    hub.rt.block_on(async {
        let h = hub.hub();
        sqlx::query("UPDATE landing_leases SET expires_at = 0 WHERE project_id = $1 AND holder = 'fixture'")
            .bind(pid).execute(&h.db).await.unwrap();
        landing::ensure(&h, pid, "main");
    });
}

fn queued(hub: &TestHub, pid: i64, expected: i64) {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let n: i64 = hub.rt.block_on(sqlx::query_scalar("SELECT count(*) FROM landing_queue WHERE project_id = $1 AND state = 'queued'")
            .bind(pid).fetch_one(&hub.hub().db)).unwrap();
        if n == expected {
            return;
        }
        assert!(Instant::now() < deadline, "expected {expected} queued tickets, found {n}");
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[test]
fn expired_first_submitter_does_not_bypass_a_withdrawn_review() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let pid = project_id(&hub, &p.name);
    let api = hub.api();
    let dev = p.dev.token();
    let start = edit(&hub, &p, ".veilrules", "[branches.main]\nprotected = true\n[review]\nchecks_only = [\"src/first.rs\"]\n");
    let change = ok(api.post_json(Some(&dev), &format!("/v1/projects/{}/changes", p.name), &json!({
        "base": tip_for(&hub, &dev, &p.name), "description": "reviewed change", "edits": [put("src/second.rs", "second\n")]
    })));
    let prs = format!("/v1/projects/{}/prs", p.name);
    let pr = ok(api.post_json(Some(&dev), &prs, &json!({"head": change["snapshot"], "title": "Second ticket"})));
    let id = pr["id"].as_str().unwrap();
    let patch = pr["patch"].as_str().unwrap();
    let review = |verdict: &str| {
        let signature = p.admin.identity().sign(SIG_CONTEXT_HUB_PR_REVIEW, &review_message(&p.name, id, patch, verdict));
        ok(api.post_json(Some(&p.admin.token()), &format!("{prs}/{id}/reviews"), &json!({
            "patch": patch, "verdict": verdict, "signature": signature
        })));
    };
    review("approve");
    let grant = ok(api.post_json(Some(&dev), "/v1/sessions/agent", &json!({"project": p.name, "attribution": {"agent": "fixture"}})));
    let agent = grant["token"].as_str().unwrap();
    hold(&hub, pid);
    let first = land(&hub, &p, agent, "src/first.rs", "first\n", false);
    std::thread::scope(|scope| {
        let pending = scope.spawn(|| hub.api().post_json(Some(&dev), &format!("{prs}/{id}/land"), &json!({})));
        queued(&hub, pid, 2);
        hub.rt.block_on(sqlx::query("UPDATE sessions SET expires_at = 0 WHERE token_hash = $1")
            .bind(auth::session_hash(agent)).execute(&hub.hub().db)).unwrap();
        review("request-changes");
        let [serial, parallel] = hub.rt.block_on(landing::build_both_ways(&hub.hub(), pid, "main", 4)).unwrap();
        assert_eq!(serial, parallel);
        let refusals: Vec<_> = serial.iter().filter(|line| line.contains(" rejected: ")).collect();
        assert_eq!(refusals.len(), 2, "{serial:?}");
        assert!(refusals[0].starts_with(first["ticket"].as_str().unwrap()) && refusals[0].contains("expired"));
        assert!(refusals[1].contains("asked for changes"), "{refusals:?}");
        release(&hub, pid);
        let reply = pending.join().unwrap();
        assert_eq!(reply.status, 409, "{reply:?}");
        assert_eq!(reply.json()["code"], "not_ready", "{reply:?}");
    });
    assert_eq!(tip_for(&hub, &p.admin.token(), &p.name), start);
    assert_eq!(ok(api.get(Some(&dev), &format!("{prs}/{id}")))["state"], "open");
}

#[test]
fn parallel_reports_match_and_the_next_batch_reuses_a_landing() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let pid = project_id(&hub, &p.name);
    let admin = p.admin.token();
    hold(&hub, pid);
    let first = land(&hub, &p, &admin, "src/overlap", "one\n", false);
    let conflict = land(&hub, &p, &admin, "src/overlap", "two\n", false);
    let ticket = first["ticket"].as_str().unwrap();
    // Fill this batch and the next with tickets for precisely the same submitted snapshot.
    hub.rt.block_on(sqlx::query(
        "INSERT INTO landing_queue (project_id, branch, ticket, person_id, person_name, device_key, stack, lineage, \
         person_epoch, project_epoch, state, created_at) \
         SELECT project_id, branch, ticket || '-' || i::text, person_id, person_name, device_key, stack, lineage, \
         person_epoch, project_epoch, 'queued', created_at + 10000000 + i \
         FROM landing_queue CROSS JOIN generate_series(1, $2::integer) AS i WHERE ticket = $1",
    ).bind(ticket).bind(landing::MAX_BATCH as i32).execute(&hub.hub().db)).unwrap();
    let [serial, parallel] = hub.rt.block_on(landing::build_both_ways(&hub.hub(), pid, "main", 4)).unwrap();
    assert_eq!(serial, parallel);
    assert!(serial.iter().any(|line| line.starts_with(&format!("{ticket} landed as "))));
    assert!(serial.iter().any(|line| line.starts_with(&format!("{} conflict ", conflict["ticket"].as_str().unwrap()))));
    release(&hub, pid);
    queued(&hub, pid, 0);
    let landed: Vec<String> = hub.rt.block_on(sqlx::query_scalar(
        "SELECT result FROM landing_queue WHERE project_id = $1 AND state = 'landed'",
    ).bind(pid).fetch_all(&hub.hub().db)).unwrap();
    assert_eq!(landed.len(), landing::MAX_BATCH + 1);
    let tip = tip_for(&hub, &admin, &p.name);
    for text in landed {
        let result: veil_core::hub::land::LandResult = serde_json::from_str(&text).unwrap();
        assert_eq!(result.landed, [tip]);
    }
}

const RULES: &str = "[branches.main]\nprotected = true\nrequired_checks = [\"build\"]\n\
                     [checks.build]\npaths = [\"src/\"]\n\
                     [review]\nlow = { approvals = 0 }\nnormal = { approvals = 0 }\nhigh = { approvals = 0 }\n";

fn report(hub: &TestHub, p: &Project, snapshot: ObjectId, state: &str) {
    ok(hub.api().post_json(Some(&p.admin.token()), &format!("/v1/projects/{}/checks", p.name),
        &json!({"name": "build", "snapshot": snapshot, "state": state})));
}

fn status(hub: &TestHub, p: &Project) -> Value {
    ok(hub.api().get(Some(&p.admin.token()), &format!("/v1/projects/{}/bisect/main", p.name)))
}

fn admin_caller(hub: &TestHub, p: &Project, pid: i64) -> auth::Caller {
    hub.rt.block_on(async {
        let h = hub.hub();
        let id: i64 = sqlx::query_scalar("SELECT id FROM people WHERE name = $1").bind(&p.admin.name).fetch_one(&h.db).await.unwrap();
        auth::Caller {
            person: Some(auth::Person { id, name: p.admin.name.clone(), device_key: p.admin.identity().verifying_hex(), agent: None }),
            epochs: veil_server::caches::read_epochs(&h.db, id, Some(pid)).await.unwrap(),
        }
    })
}

fn subscribe(hub: &TestHub, p: &Project, pid: i64) -> Body {
    let caller = admin_caller(hub, p, pid);
    let query = events::EventsQuery { types: Some("check.requested,reverted".into()), ..Default::default() };
    hub.rt.block_on(events::open(&hub.hub(), &caller, None, &p.name, query)).unwrap().into_body()
}

fn next_event(hub: &TestHub, body: &mut Body) -> Value {
    hub.rt.block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let data = poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await.unwrap().unwrap().into_data().unwrap();
                let frame = std::str::from_utf8(&data).unwrap();
                if let Some(line) = frame.lines().find_map(|line| line.strip_prefix("data: ")) {
                    return serde_json::from_str(line).unwrap();
                }
            }
        }).await.expect("expected a bisect event")
    })
}

#[test]
fn filtered_confirmation_requests_two_runs_and_resumes_once_after_restart() {
    let hub = TestHub::start_own();
    let p = setup_project(&hub);
    let pid = project_id(&hub, &p.name);
    let good = edit(&hub, &p, ".veilrules", RULES);
    report(&hub, &p, good, "pass");
    let culprit = edit(&hub, &p, "src/bad", "bad\n");
    let bad = edit(&hub, &p, "docs/unrelated", "docs\n");
    let mut stream = subscribe(&hub, &p, pid);
    for snapshot in [bad, culprit] {
        report(&hub, &p, snapshot, "fail");
        let request = next_event(&hub, &mut stream);
        assert_eq!(request["event"], "check.requested");
        assert_eq!(request["reason"], "confirm");
        assert_eq!(request["snapshot"], culprit.hex());
        let current = status(&hub, &p);
        assert_eq!(current["phase"], "confirming", "{current}");
        assert_eq!(current["candidates"], json!([culprit]));
        assert_eq!(hub.hub().events.held_bytes(), 0, "unchanged reconciliation requested extra runs");
    }
    drop(stream);
    let hub = hub.restart(|_| {});
    let mut stream = subscribe(&hub, &p, pid);
    // TestHub disables global catch-up. Exercise the startup entry point on this isolated database.
    hub.rt.block_on(bisect::resume(hub.hub()));
    assert_eq!(status(&hub, &p)["phase"], "confirming");
    assert_eq!(hub.hub().events.held_bytes(), 0);
    // Cancel the check request after enqueue. The landing callback cannot
    // take the live lease, so a review settles the ticket before the next check.
    hold(&hub, pid);
    let caller = admin_caller(&hub, &p, pid);
    let h = hub.hub();
    hub.rt.block_on(async {
        let req = serde_json::from_value(json!({"snapshot": culprit, "name": "build", "state": "fail"})).unwrap();
        let post = veil_server::ci::post_check_route(
            axum::extract::State(h.clone()), caller, axum::extract::Path(p.name.clone()), axum::Json(req),
        );
        tokio::select! {
            result = post => panic!("request finished before cancellation: {result:?}"),
            _ = tokio::time::sleep(Duration::from_secs(10)) => panic!("revert was not queued"),
            _ = async {
                loop {
                    let queued: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM landing_queue WHERE project_id = $1 AND priority = 1 AND state = 'queued')")
                        .bind(pid).fetch_one(&h.db).await.unwrap();
                    if queued {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            } => {}
        }
        sqlx::query("UPDATE bisect_leases SET expires_at = $2 WHERE project_id = $1")
            .bind(pid).bind(veil_core::now_millis() + 120_000).execute(&h.db).await.unwrap();
    });
    release(&hub, pid);
    queued(&hub, pid, 0);
    hub.rt.block_on(bisect::settle_queued_reverts(&h, pid)).unwrap();
    let event = next_event(&hub, &mut stream);
    assert_eq!(event["event"], "reverted");
    assert_eq!(event["culprit"], culprit.hex());
    assert_eq!(event["check"], "build");
    hub.rt.block_on(sqlx::query("UPDATE bisect_leases SET expires_at = 0 WHERE project_id = $1")
        .bind(pid).execute(&h.db)).unwrap();
    report(&hub, &p, good, "pass");
    let phase: String = hub.rt.block_on(sqlx::query_scalar("SELECT phase FROM bisects WHERE project_id = $1 AND branch = 'main'")
        .bind(pid).fetch_one(&h.db)).unwrap();
    assert_eq!(phase, "reverted", "a check arriving after cancellation should settle the old ticket");
    let current = status(&hub, &p);
    assert_eq!(current["phase"], "reverted", "{current}");
    assert_eq!(current["revert"], event["revert"]);
    hub.rt.block_on(bisect::settle_queued_reverts(&hub.hub(), pid)).unwrap();
    assert_eq!(hub.hub().events.held_bytes(), 0, "repeated settlement re-emitted the event");
    let n: i64 = hub.rt.block_on(sqlx::query_scalar(
        "SELECT count(*) FROM landing_queue WHERE project_id = $1 AND priority = 1",
    ).bind(pid).fetch_one(&hub.hub().db)).unwrap();
    assert_eq!(n, 1);
}

#[test]
fn flaky_obsolete_and_no_longer_required_searches_cannot_revert() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let pid = project_id(&hub, &p.name);
    let good = edit(&hub, &p, ".veilrules", RULES);
    report(&hub, &p, good, "pass");
    let flake = edit(&hub, &p, "src/flake", "one\n");
    report(&hub, &p, flake, "fail");
    report(&hub, &p, flake, "pass");
    assert_eq!(status(&hub, &p)["phase"], "flaky");

    let broken = edit(&hub, &p, "src/broken", "two\n");
    report(&hub, &p, broken, "fail");
    let fixed = edit(&hub, &p, "src/fixed", "three\n");
    report(&hub, &p, fixed, "pass");
    report(&hub, &p, broken, "fail");
    assert_eq!(status(&hub, &p)["phase"], "unconfirmed");

    let obsolete = edit(&hub, &p, "src/obsolete", "four\n");
    report(&hub, &p, obsolete, "fail");
    assert_eq!(status(&hub, &p)["phase"], "confirming");
    // The previous pass can disappear during retention. A saved count cannot
    // substitute for a currently authoritative result on the parent.
    let removed = hub.rt.block_on(sqlx::query("DELETE FROM checks WHERE project_id = $1 AND snapshot = $2 AND name = 'build'")
        .bind(pid).bind(fixed.hex()).execute(&hub.hub().db)).unwrap();
    assert_eq!(removed.rows_affected(), 1);
    report(&hub, &p, obsolete, "fail");
    let waiting = status(&hub, &p);
    assert_eq!(waiting["phase"], "confirming", "{waiting}");
    assert_eq!(waiting["probes"], json!([fixed]));
    edit(&hub, &p, ".veilrules", &RULES.replace("required_checks = [\"build\"]", "required_checks = []"));
    report(&hub, &p, fixed, "pass");
    let current = status(&hub, &p);
    assert_eq!(current["phase"], "unconfirmed", "{current}");
    assert!(current["probes"].is_null());
    let n: i64 = hub.rt.block_on(sqlx::query_scalar(
        "SELECT count(*) FROM bisect_reverts WHERE project_id = $1",
    ).bind(pid).fetch_one(&hub.hub().db)).unwrap();
    assert_eq!(n, 0);
}
