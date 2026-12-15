
use std::{
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};

use serde_json::json;

use crate::support::*;

fn reads_billing(api: &Api, token: &str, project: &str) -> bool {
    let access = api.get(Some(token), &format!("/v1/projects/{project}/access?path={BILL_DIR}"));
    let tips = api.get(Some(token), &format!("/v1/projects/{project}/tips"));
    let history = (tips.status == 200).then(|| {
        let tip = tips.json()["branches"]["main"].as_str().unwrap().to_string();
        api.post_json(Some(token), &format!("/v1/projects/{project}/history"), &json!({"tips": [tip]}))
    });
    let sees = history.as_ref().is_some_and(|h| h.status == 200 && has_marker(&[("history".into(), h.body.clone())], DESC_MARK));
    assert!(
        matches!(access.status, 200 | 404 | 401 | 403),
        "unexpected answer {}: {}",
        access.status,
        String::from_utf8_lossy(&access.body)
    );
    assert_eq!(access.status == 200, sees, "the access route and projected history disagree");
    sees
}

fn both(apis: &[&Api; 2], token: &str, project: &str) -> [bool; 2] {
    let mut out = [false; 2];
    for (i, api) in apis.iter().enumerate() {
        let first = reads_billing(api, token, project);
        for _ in 0..3 {
            assert_eq!(reads_billing(api, token, project), first, "answers changed with nothing changing");
        }
        out[i] = first;
    }
    out
}

fn sql(hub: &TestHub, q: &str) -> u64 {
    let h = hub.hub();
    for _ in 0..50 {
        match hub.rt.block_on(sqlx::query(q).execute(&h.db)) {
            Ok(r) => return r.rows_affected(),
            Err(sqlx::Error::Database(e)) if e.code().as_deref() == Some("40001") => std::thread::sleep(Duration::from_millis(50)),
            Err(e) => panic!("{q}: {e}"),
        }
    }
    panic!("{q}: kept conflicting")
}

fn member(api: &Api, admin: &str, project: &str, group: &str, who: &str, add: bool) {
    let path = format!("/v1/projects/{project}/groups/{group}/members{}", if add { "" } else { "/remove" });
    let r = api.post_json(Some(admin), &path, &json!({"people": [who]}));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
}

#[test]
fn every_access_change_reaches_every_server_at_the_next_request() {
    let a = TestHub::start();
    let b = TestHub::beside(&a);
    let p = setup_project(&a);
    let (api_a, api_b) = (a.api(), b.api());
    let apis = [&api_a, &api_b];
    let admin = p.admin.token();
    let fin_id = p.fin.identity();
    let mut fin = p.fin.token();
    let fin_person: i64 = a.rt.block_on(sqlx::query_scalar("SELECT id FROM people WHERE name = $1").bind(&p.fin.name).fetch_one(&a.hub().db)).unwrap();
    let pid: i64 = a.rt.block_on(sqlx::query_scalar("SELECT id FROM projects WHERE name = $1").bind(&p.name).fetch_one(&a.hub().db)).unwrap();
    assert_eq!(both(&apis, &fin, &p.name), [true, true], "finance reads billing on both servers");
    assert_eq!(both(&apis, &p.dev.token(), &p.name), [false, false], "devs never do");

    member(&api_a, &admin, &p.name, "finance", &p.fin.name, false);
    assert_eq!(both(&apis, &fin, &p.name), [false, false], "removal from finance");
    member(&api_b, &admin, &p.name, "finance", &p.fin.name, true);
    assert_eq!(both(&apis, &fin, &p.name), [true, true], "added back through the other server");

    p.admin.ok(&p.dir, &["access", &format!("{BILL_DIR}/"), &p.carol.name]);
    p.admin.commit_main(&p.dir, "billing to carol only");
    p.admin.ok(&p.dir, &["push"]);
    assert_eq!(both(&apis, &fin, &p.name), [false, false], "policy change");
    p.admin.ok(&p.dir, &["access", &format!("{BILL_DIR}/"), "finance"]);
    p.admin.commit_main(&p.dir, "billing back to finance");
    p.admin.ok(&p.dir, &["push"]);
    assert_eq!(both(&apis, &fin, &p.name), [true, true], "policy restored");

    let r = api_a.agent_delete(&admin, &format!("/v1/projects/{}/groups/finance", p.name));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    assert_eq!(both(&apis, &fin, &p.name), [false, false], "group deleted");
    assert_eq!(api_b.post_json(Some(&admin), &format!("/v1/projects/{}/groups/finance", p.name), &json!({})).status, 200);
    assert_eq!(both(&apis, &fin, &p.name), [false, false], "a new, empty group gives nobody anything");
    member(&api_b, &admin, &p.name, "finance", &p.fin.name, true);
    assert_eq!(both(&apis, &fin, &p.name), [true, true], "group made again");

    let r = api_a.post_json(Some(&admin), "/v1/devices/remove", &json!({"device": fin_id.public_id(), "project": p.name}));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    for api in apis {
        let r = api.get(Some(&fin), &format!("/v1/projects/{}/tips", p.name));
        assert_eq!(r.status, 403, "a barred device: {}", String::from_utf8_lossy(&r.body));
    }
    assert_eq!(sql(&a, &format!("DELETE FROM device_bars WHERE project_id = {pid}")), 1);
    assert_eq!(both(&apis, &fin, &p.name), [true, true], "the bar lifted (straight in the database)");

    sql(&a, &format!("DELETE FROM group_members WHERE person_id = {fin_person}"));
    assert_eq!(both(&apis, &fin, &p.name), [false, false], "membership deleted in the database");
    member(&api_a, &admin, &p.name, "finance", &p.fin.name, true);
    sql(&a, &format!("UPDATE projects SET policy_bindings = '{{}}' WHERE id = {pid}"));
    assert_eq!(both(&apis, &fin, &p.name), [false, false], "bindings changed in the database");

    let admin_person: i64 = a.rt.block_on(sqlx::query_scalar("SELECT person_id FROM project_admins WHERE project_id = $1").bind(pid).fetch_one(&a.hub().db)).unwrap();
    for api in apis {
        assert!(api.tips(Some(&admin), &p.name).unwrap().admin);
    }
    sql(&a, &format!("DELETE FROM project_admins WHERE project_id = {pid}"));
    for api in apis {
        assert!(api.tips(Some(&admin), &p.name).is_none_or(|t| !t.admin), "no longer an admin");
        let r = api.post_json(Some(&admin), &format!("/v1/projects/{}/groups/ops", p.name), &json!({}));
        assert_eq!(r.status, 403, "creating a group needs an admin");
    }
    sql(&a, &format!("INSERT INTO project_admins (project_id, person_id) VALUES ({pid}, {admin_person})"));

    for api in apis {
        assert_eq!(api.get(Some(&fin), &format!("/v1/projects/{}/tips", p.name)).status, 200);
    }
    sql(&a, &format!("DELETE FROM sessions WHERE person_id = {fin_person}"));
    for api in apis {
        assert_eq!(api.get(Some(&fin), &format!("/v1/projects/{}/tips", p.name)).status, 401, "signed out");
    }
    fin = api_b.login(&fin_id, None).expect("signs in again");
    for api in apis {
        assert_eq!(api.get(Some(&fin), &format!("/v1/projects/{}/tips", p.name)).status, 200);
    }
    sql(&a, &format!("UPDATE devices SET removed_at = 1 WHERE person_id = {fin_person}"));
    for api in apis {
        assert_eq!(api.get(Some(&fin), &format!("/v1/projects/{}/tips", p.name)).status, 401, "device removed");
        assert_eq!(api.get(Some(&fin), &format!("/v1/people/{}/devices", p.fin.name)).status, 401, "on every route");
    }
}

#[test]
fn revocation_under_load_refuses_every_later_request() {
    let a = TestHub::start();
    let b = TestHub::beside(&a);
    let p = setup_project(&a);
    let admin = p.admin.token();
    let fin = p.fin.token();
    let stop = Arc::new(AtomicBool::new(false));
    let seen: Arc<Mutex<Vec<(usize, Instant, bool)>>> = Arc::default();
    let mut threads = Vec::new();
    for (i, hub) in [&a, &b].into_iter().enumerate() {
        for _ in 0..4 {
            let (api, stop, seen, fin, name) = (hub.api(), stop.clone(), seen.clone(), fin.clone(), p.name.clone());
            threads.push(std::thread::spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let at = Instant::now();
                    let r = api.get(Some(&fin), &format!("/v1/projects/{name}/access?path={BILL_DIR}"));
                    seen.lock().unwrap().push((i, at, r.status == 200));
                }
            }));
        }
    }
    std::thread::sleep(Duration::from_millis(1500));
    member(&a.api(), &admin, &p.name, "finance", &p.fin.name, false);
    let revoked = Instant::now();
    std::thread::sleep(Duration::from_millis(1500));
    stop.store(true, Ordering::SeqCst);
    for t in threads {
        t.join().unwrap();
    }
    let seen = seen.lock().unwrap();
    let late: Vec<_> = seen.iter().filter(|(_, at, ok)| *at > revoked && *ok).collect();
    assert!(late.is_empty(), "{} requests started after the removal were answered: {:?}", late.len(), &late[..late.len().min(5)]);
    for server in 0..2 {
        assert!(seen.iter().any(|(s, at, ok)| *s == server && *at < revoked && *ok), "server {server} answered before the removal");
        let after = seen.iter().filter(|(s, at, _)| *s == server && *at > revoked).count();
        assert!(after > 10, "server {server} was asked {after} times after the removal");
    }
    eprintln!("revocation under load: {} requests, {} after the removal, all refused", seen.len(), seen.iter().filter(|s| s.1 > revoked).count());
}

#[test]
fn bug_2459_a_push_notifies_every_server_after_its_commit() {
    let a = TestHub::start();
    let h = a.hub();
    let version: String = a.rt.block_on(sqlx::query_scalar("SELECT version()").fetch_one(&h.db)).unwrap();
    if version.contains("-YB-") {
        eprintln!("YugabyteDB: notices are not delivered by default; nothing to hear");
        return;
    }
    let t = Instant::now();
    while !h.caches.notices.load(Ordering::SeqCst) && t.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(h.caches.notices.load(Ordering::SeqCst), "PostgreSQL delivers notices, and the server found it does");
    let p = setup_project(&a);
    let pid: i64 = a.rt.block_on(sqlx::query_scalar("SELECT id FROM projects WHERE name = $1").bind(&p.name).fetch_one(&h.db)).unwrap();
    let mut listener = a
        .rt
        .block_on(async {
            let mut l = sqlx::postgres::PgListener::connect_with(&h.db).await?;
            l.listen(veil_server::caches::TIPS_CHANNEL).await?;
            Ok::<_, sqlx::Error>(l)
        })
        .unwrap();
    write_files(&p.dir, &[("src/notice.txt", "heard")]);
    p.admin.commit_main(&p.dir, "a push to hear");
    p.admin.ok(&p.dir, &["push"]);
    let heard = a.rt.block_on(async move {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(deadline, listener.recv()).await {
                Ok(Ok(n)) if n.payload() == pid.to_string() => return true,
                Ok(Ok(_)) => continue,
                _ => return false,
            }
        }
    });
    assert!(heard, "no notice for project {pid} after its push");
}
