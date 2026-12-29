//! Cross-request invariants that need a live Hub or a private database.

use std::sync::{atomic::{AtomicUsize, Ordering}, Arc};

use serde_json::json;
use veil_core::{hub::ci::{MAX_LOG_BYTES, MAX_RUNNER_LOG_BYTES, MAX_TIP_LOG_BYTES}, object::Object, ObjectId};
use veil_server::db;

use crate::support::*;

#[track_caller]
fn success(reply: Reply) -> serde_json::Value {
    assert_eq!(reply.status, 200, "{}", String::from_utf8_lossy(&reply.body));
    reply.json()
}

#[test]
fn tested_follows_a_fast_forward_to_a_snapshot_that_already_passed() {
    let hub = TestHub::start();
    let api = hub.api();
    let admin = hub.person("ci");
    let token = admin.token();
    let project = unique("tested");
    let long_branch = "x".repeat(256);
    let rules = format!("[branches.main]\nrequired_checks = ['build']\n[branches.{long_branch}]\nrequired_checks = ['build']\n");
    admin.push_project(&hub, &project, ".veilrules", &rules, "require build");
    let root = format!("/v1/projects/{project}");
    let mut craft = Craft::new(&api, &admin, &project, "main");
    let main = craft.tip;
    craft.file("result", "ready");
    let (feature, pushed) = craft.push_to(&long_branch, None, "feature");
    assert_eq!(success(pushed)["results"][0]["ok"], true);
    let session = success(api.post_json(Some(&token), "/v1/sessions/ci", &json!({"project":project, "check":"build"})));
    assert_eq!(session["runner"], true);
    success(api.post_json(Some(session["token"].as_str().unwrap()), &format!("{root}/checks"),
        &json!({"name":"build", "state":"pass", "snapshot":feature})));
    assert_eq!(api.get(Some(&token), &format!("{root}/tested/main")).status, 404);
    for rev in [long_branch.clone(), format!("{long_branch}@tested")] {
        let answer = success(api.get(Some(&token), &format!("{root}/checks?rev={rev}")));
        assert_eq!(answer["snapshot"], feature.hex());
        assert_eq!(answer["checks"][0]["state"], "pass");
    }
    let pushed = success(api.post_json(Some(&token), &format!("{root}/push"),
        &json!({"updates":[{"branch":"main","expected":main,"new":feature}]})));
    assert_eq!(pushed["results"][0]["ok"], true, "{pushed}");
    assert_eq!(api.tips(Some(&token), &project).unwrap().tested["main"], feature);
    // A refresh interrupted between the push commit and the derived upsert
    // is repaired by the explicit read without another check submission.
    hub.rt.block_on(sqlx::query("DELETE FROM tested WHERE project_id = $1 AND branch = 'main'")
        .bind(project_id(&hub, &project)).execute(&hub.hub().db)).unwrap();
    assert_eq!(success(api.get(Some(&token), &format!("{root}/tested/main")))["snapshot"], feature.hex());
}

#[test]
fn a_pass_more_than_a_thousand_first_parents_back_advances_tested() {
    let hub = TestHub::start();
    let api = hub.api();
    let admin = hub.person("ci");
    let token = admin.token();
    let project = unique("late");
    admin.push_project(&hub, &project, ".veilrules", "[branches.main]\nrequired_checks = ['build']\n", "require build");
    let mut craft = Craft::new(&api, &admin, &project, "main");
    let start = craft.tip;
    let (_, mut snapshot) = api.history(&token, &project, &[start]).snapshot_frames().into_iter().find(|(id, _)| *id == start).unwrap();
    for _ in 0..1023 {
        snapshot.parents = vec![craft.tip];
        snapshot.change_id = veil_core::ChangeId::random();
        snapshot.sign(&craft.identity);
        craft.tip = craft.put(Object::Snapshot(snapshot.clone()));
    }
    let (_, pushed) = craft.push_to("main", Some(start), "1024 commits later");
    assert_eq!(success(pushed)["results"][0]["ok"], true);
    success(api.post_json(Some(&token), &format!("/v1/projects/{project}/checks"),
        &json!({"name":"build", "state":"pass", "snapshot":start})));
    assert_eq!(api.tips(Some(&token), &project).unwrap().tested["main"], start);
}

#[test]
fn ci_trims_multibyte_logs_by_bytes_for_both_snapshot_and_runner() {
    let hub = TestHub::start();
    let api = hub.api();
    let admin = hub.person("ci");
    let token = admin.token();
    let project = unique("logs");
    admin.push_project(&hub, &project, "seed", "a", "seed");
    let log = "é".repeat(MAX_LOG_BYTES / 2);
    let path = format!("/v1/projects/{project}/checks");
    let mut tips = Vec::new();
    for i in 0..5 {
        let mut c = Craft::new(&api, &admin, &project, "main");
        c.file("output", &i.to_string());
        let (id, r) = c.push_to(&format!("job{i}"), None, "job");
        assert_eq!(success(r)["results"][0]["ok"], true);
        tips.push(id);
        for j in 0..5 {
            success(api.post_json(Some(&token), &path, &json!({
                "name":format!("job{j}"), "state":"pending", "log":log, "snapshot":id
            })));
        }
        let rows = success(api.get(Some(&token), &format!("{path}?rev={id}")));
        let checks = rows["checks"].as_array().unwrap();
        assert_eq!(checks.len(), 5);
        assert_eq!(checks.iter().filter_map(|c| c["log"].as_str()).map(str::len).sum::<usize>(), MAX_TIP_LOG_BYTES);
    }
    let mut total = 0;
    for tip in tips {
        let rows = success(api.get(Some(&token), &format!("{path}?rev={tip}")));
        total += rows["checks"].as_array().unwrap().iter().filter_map(|c| c["log"].as_str()).map(str::len).sum::<usize>();
    }
    assert_eq!(total, MAX_RUNNER_LOG_BYTES);
}

#[test]
fn bug_2447_crossed_branch_deletions_keep_one_original_tip() {
    let hub = TestHub::start_own();
    let admin = hub.person("crossed");
    let project = unique("crossed");
    admin.push_project(&hub, &project, "seed", "a", "seed");
    let pid = project_id(&hub, &project);
    let h = hub.hub();
    hub.rt.block_on(async {
        let (hex, actor): (String, i64) = sqlx::query_as(
            "SELECT b.target, p.created_by FROM branches b JOIN projects p ON p.id = b.project_id WHERE p.id = $1 AND b.name = 'main'",
        ).bind(pid).fetch_one(&h.db).await.unwrap();
        let tip = ObjectId::from_hex(&hex).unwrap();
        // Keep each successful delete open so the other transaction has time
        // to observe its destination and attempt the crossed delete.
        sqlx::raw_sql(
            "CREATE FUNCTION hold_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.5); RETURN NULL; END $$; \
             CREATE TRIGGER hold_delete AFTER DELETE ON branches FOR EACH ROW EXECUTE PROCEDURE hold_delete();",
        ).execute(&h.db).await.unwrap();
        let insert = |name: &'static str| sqlx::query_scalar::<_, i64>(
            "INSERT INTO branches (project_id, name, target) VALUES ($1, $2, $3) RETURNING lineage",
        ).bind(pid).bind(name).bind(hex.clone()).fetch_one(&h.db);
        let (a, b) = (insert("a").await.unwrap(), insert("b").await.unwrap());
        let (x, y) = tokio::join!(
            veil_server::branches::delete_held(&h, pid, "a", tip, "b", b, actor, "a into b".into()),
            veil_server::branches::delete_held(&h, pid, "b", tip, "a", a, actor, "b into a".into()),
        );
        assert_ne!(x.unwrap(), y.unwrap());
        let survivors: Vec<String> = sqlx::query_scalar(
            "SELECT target FROM branches WHERE project_id = $1 AND name IN ('a','b')",
        ).bind(pid).fetch_all(&h.db).await.unwrap();
        assert_eq!(survivors, vec![hex]);
    });
}

#[test]
fn enabling_a_storage_quota_on_another_hub_takes_effect_immediately() {
    let hub = TestHub::start_own();
    let other = TestHub::beside(&hub);
    let admin = hub.person("owner");
    let token = admin.token();
    let slug = unique("tenant");
    let project = unique("quota");
    success(hub.api().post_json(Some(&token), "/v1/tenants", &json!({"slug":slug})));
    success(hub.api().post(Some(&token), &format!("/v1/projects/{project}?tenant={slug}"), b"", false));
    let api = other.api();
    api.tips(Some(&token), &project).unwrap();
    let pid = project_id(&hub, &project);
    assert!(matches!(other.hub().caches.project_tenant_storage_limit(pid), Some((_, None))));
    success(hub.api().put_json(Some(&token), &format!("/v1/tenants/{slug}/quotas"), &json!({"max_storage_bytes":0})));
    let blob = Object::Blob(b"quota".to_vec()).encode();
    let reply = api.upload(&token, &project, &[(ObjectId::hash(&blob), blob)]);
    assert_eq!(reply.status, 413);
    assert_eq!(reply.json()["code"], "quota_exceeded");
}

#[test]
fn bug_2571_only_a_complete_online_index_records_the_migration() {
    let url = own_database("veil_index_");
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let pool = db::connect(&url, 2).await.unwrap();
        let version: String = sqlx::query_scalar("SELECT version()").fetch_one(&pool).await.unwrap();
        let yb = db::is_yugabyte(&version);
        for permanent in [false, true] {
            sqlx::raw_sql("DROP INDEX packs_listed; DELETE FROM schema_migrations WHERE version = 41")
                .execute(&pool).await.unwrap();
            let builds = Arc::new(AtomicUsize::new(0));
            let hook_pool = pool.clone();
            let counted = builds.clone();
            let hook: Box<db::AfterBuild> = Box::new(move |index| {
                let pool = hook_pool.clone();
                let attempt = counted.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    assert_eq!(index, "packs_listed");
                    let recorded: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 41)")
                        .fetch_one(&pool).await.unwrap();
                    assert!(!recorded, "recorded before verifying the completed build");
                    if !permanent && attempt > 0 {
                        return;
                    }
                    // In this disposable database simulate a successful online
                    // build that lost its final catalog update (BUG-2571).
                    let mut c = pool.acquire().await.unwrap();
                    if yb {
                        sqlx::query("SET yb_non_ddl_txn_for_sys_tables_allowed = on").execute(&mut *c).await.unwrap();
                    }
                    let changed = sqlx::query("UPDATE pg_index SET indisvalid = FALSE WHERE indexrelid = to_regclass('packs_listed')")
                        .execute(&mut *c).await.unwrap();
                    assert_eq!(changed.rows_affected(), 1);
                    if yb {
                        sqlx::query("RESET yb_non_ddl_txn_for_sys_tables_allowed").execute(&mut *c).await.unwrap();
                    }
                })
            });
            let migrated = db::migrate_with(&pool, Some(&*hook)).await;
            if permanent {
                assert!(migrated.unwrap_err().to_string().contains("index packs_listed is not built whole"));
                assert_eq!(builds.load(Ordering::SeqCst), 5);
                let recorded: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = 41)")
                    .fetch_one(&pool).await.unwrap();
                assert!(!recorded);
                db::migrate(&pool).await.unwrap();
            } else {
                migrated.unwrap();
                assert_eq!(builds.load(Ordering::SeqCst), 2);
            }
            let valid: bool = sqlx::query_scalar(
                "SELECT indislive AND indisready AND indisvalid FROM pg_index WHERE indexrelid = to_regclass('packs_listed')",
            ).fetch_one(&pool).await.unwrap();
            assert!(valid);
            let applied: Vec<i64> = sqlx::query_scalar("SELECT version FROM schema_migrations ORDER BY version")
                .fetch_all(&pool).await.unwrap();
            assert_eq!(applied, db::MIGRATIONS.iter().map(|m| m.0).collect::<Vec<_>>());
        }
        pool.close().await;
    });
}

#[test]
fn a_manager_without_read_access_can_change_only_other_peoples_membership() {
    let hub = TestHub::start();
    let owner = hub.person("owner");
    let manager = hub.person("manager");
    let member = hub.person("member");
    let api = hub.api();
    let project = unique("private");
    let root = format!("/v1/projects/{project}");
    let group = format!("{root}/groups/team");
    let token = owner.token();
    let theirs = manager.token();
    success(api.post(Some(&token), &root, b"", false));
    success(api.post(Some(&token), &group, b"", false));
    success(api.post_json(Some(&token), &format!("{group}/managers"), &json!({"people":[manager.name]})));
    assert_eq!(api.get(Some(&theirs), &format!("{root}/tips")).status, 404);
    assert_eq!(success(api.get(Some(&theirs), &format!("{root}/groups")))[0]["name"], "team");
    success(api.post_json(Some(&theirs), &format!("{group}/members"), &json!({"people":[member.name]})));
    let me = json!({"people":[manager.name]});
    assert_eq!(api.post_json(Some(&theirs), &format!("{group}/members"), &me).status, 403);
    success(api.post_json(Some(&token), &format!("{group}/members"), &me));
    assert_eq!(api.post_json(Some(&theirs), &format!("{group}/members/remove"), &me).status, 403);
}

#[test]
fn an_expired_pending_device_must_renew_and_a_removed_one_cannot_register_again() {
    use veil_core::{crypto::domains::SIG_CONTEXT_HUB_DEVICE, hub::wire::vouch_message};
    let hub = TestHub::start();
    let api = hub.api();
    let owner = hub.person("devices");
    let token = owner.token();
    let device = veil_core::Identity::generate("pending");
    let identity = device.public_id();
    let public = veil_core::identity::parse_public_identity(&identity).unwrap();
    let signature = owner.identity().sign(SIG_CONTEXT_HUB_DEVICE, &vouch_message(&public).unwrap());
    let vouch = || api.post_json(Some(&token), "/v1/devices/vouch", &json!({"device":identity, "signature":signature}));
    let listed = || success(api.get(Some(&token), &format!("/v1/people/{}/devices", owner.name)))["pending"].clone();
    let login = || api.login(&device, Some(&owner.name)).unwrap_err().status;
    assert_eq!(login(), 409);
    assert_eq!(listed(), json!([identity]));
    let expire = || hub.rt.block_on(sqlx::query("UPDATE devices SET created_at = 0 WHERE signing_key = $1")
        .bind(device.verifying_hex()).execute(&hub.hub().db)).unwrap();
    expire();
    assert_eq!(listed(), json!([]));
    assert_eq!(vouch().status, 404);
    assert_eq!(login(), 409);
    success(vouch());
    expire();
    success(vouch());
    success(api.post_json(Some(&token), "/v1/devices/remove", &json!({"device":identity})));
    assert_eq!(login(), 401);
}

#[test]
fn device_changes_reach_direct_policy_participants_but_skip_public_readers() {
    let hub = TestHub::start();
    let admin = hub.person("admin");
    let reader = hub.person("reader");
    let participant = hub.person("direct");
    let project = unique("binding");
    let dir = admin.push_project(&hub, &project, "src/file", "visible", "initial");
    admin.ok(&dir, &["access", "src/", "public", &participant.name]);
    admin.commit_main(&dir, "direct access");
    admin.ok(&dir, &["push"]);
    let api = hub.api();
    let token = admin.token();
    let new = hub.new_device_of(&participant);
    let identity = new.identity().public_id();
    let public = veil_core::identity::parse_public_identity(&identity).unwrap();
    let signature = participant.identity().sign(
        veil_core::crypto::domains::SIG_CONTEXT_HUB_DEVICE,
        &veil_core::hub::wire::vouch_message(&public).unwrap(),
    );
    success(api.post_json(Some(&participant.token()), "/v1/devices/vouch", &json!({"device":identity, "signature":signature})));
    let waiting = success(api.get(Some(&token), &format!("/v1/projects/{project}/keys/pending")));
    assert!(waiting.as_array().unwrap().iter().any(|d| d["person"] == participant.name));
    let bar = |person: &Person| api.post_json(Some(&token), "/v1/devices/remove",
        &json!({"device":person.identity().public_id(), "project":project}));
    assert_eq!(bar(&reader).status, 404);
    success(bar(&participant));
}

#[test]
fn concurrent_group_creators_cannot_both_claim_the_last_slot() {
    let hub = TestHub::start_own();
    let owner = hub.person("admin");
    let token = owner.token();
    let api = hub.api();
    let project = unique("groups");
    let path = format!("/v1/projects/{project}");
    success(api.post(Some(&token), &path, b"", false));
    let db = hub.hub().db.clone();
    let pid = project_id(&hub, &project);
    hub.rt.block_on(async {
        sqlx::query("INSERT INTO groups (project_id, name) SELECT $1, 'g' || i FROM generate_series(1, $2::bigint) AS i")
            .bind(pid).bind(veil_server::perm::MAX_GROUPS - 1).execute(&db).await.unwrap();
        sqlx::raw_sql(
            "CREATE FUNCTION slow_group() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$; \
             CREATE TRIGGER slow_group BEFORE INSERT ON groups FOR EACH ROW EXECUTE PROCEDURE slow_group();",
        ).execute(&db).await.unwrap();
    });
    let barrier = std::sync::Barrier::new(2);
    let create = |name: &str| {
        barrier.wait();
        api.post(Some(&token), &format!("{path}/groups/{name}"), b"", false).status
    };
    let mut statuses = std::thread::scope(|s| {
        let other = s.spawn(|| create("first"));
        [create("second"), other.join().unwrap()]
    });
    statuses.sort_unstable();
    assert_eq!(statuses, [200, 400]);
    let count: i64 = hub.rt.block_on(sqlx::query_scalar("SELECT count(*) FROM groups WHERE project_id = $1")
        .bind(pid).fetch_one(&db)).unwrap();
    assert_eq!(count, veil_server::perm::MAX_GROUPS);
}

#[test]
fn ci_serializes_competing_check_names_and_charges_an_ownership_change() {
    let hub = TestHub::start_own();
    let api = hub.api();
    let owner = hub.person("owner");
    let other = hub.person("other");
    let project = unique("checks");
    owner.push_project(&hub, &project, "seed", "a", "seed");
    let pid = project_id(&hub, &project);
    let token = owner.token();
    let tip = api.tips(Some(&token), &project).unwrap().branches["main"];
    let path = format!("/v1/projects/{project}");
    success(api.post_json(Some(&token), &format!("{path}/admins"), &json!({"people":[other.name]})));
    let check = |token: &str, name: &str| api.post_json(Some(token), &format!("{path}/checks"),
        &json!({"snapshot":tip, "name":name, "state":"pending"}));
    success(check(&other.token(), "other"));
    let db = hub.hub().db.clone();
    hub.rt.block_on(async {
        sqlx::query(
            "INSERT INTO checks (project_id, snapshot, name, state, runner_id, runner_name, admin_only, updated_at) \
             SELECT $1, $2, 'job' || i, 'pending', p.id, p.name, TRUE, 0 FROM people p, generate_series(1, 31) AS i WHERE p.name = $3",
        ).bind(pid).bind(tip.hex()).bind(&owner.name).execute(&db).await.unwrap();
        sqlx::raw_sql(
            "CREATE FUNCTION slow_check() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN PERFORM pg_sleep(0.3); RETURN NEW; END $$; \
             CREATE TRIGGER slow_check BEFORE INSERT ON checks FOR EACH ROW EXECUTE PROCEDURE slow_check();",
        ).execute(&db).await.unwrap();
    });
    let barrier = std::sync::Barrier::new(2);
    let create = |name: &str| {
        barrier.wait();
        check(&token, name).status
    };
    let mut results = std::thread::scope(|s| {
        let other = s.spawn(|| create("first"));
        [create("second"), other.join().unwrap()]
    });
    results.sort_unstable();
    assert_eq!(results, [200, 400]);
    assert_eq!(check(&token, "other").status, 400);
    success(check(&token, "job1"));
}
