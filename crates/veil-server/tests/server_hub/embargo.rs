
use std::time::Duration;

use serde_json::{json, Value};
use veil_core::ObjectId;

use crate::support::*;

fn assert_no_str(text: &str, markers: &[&str], where_: &str) {
    for m in markers {
        assert!(!text.contains(m), "found forbidden marker {m:?} in {where_}: {text}");
    }
}

fn parse_embargo_id(out: &str) -> String {
    for word in out.split_whitespace() {
        let clean = word.trim_end_matches(':');
        if clean.len() == 10 && clean.bytes().all(|b| b.is_ascii_hexdigit()) {
            return clean.to_string();
        }
    }
    panic!("no embargo id in output: {out}");
}

fn iso_utc(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

fn catch_up(hub: &TestHub, project: &str) {
    let h = hub.hub();
    let pid: i64 = hub
        .rt
        .block_on(sqlx::query_scalar("SELECT id FROM projects WHERE name = $1").bind(project).fetch_one(&h.db))
        .unwrap();
    hub.rt.block_on(veil_server::derive::catch_up_project(&h, pid)).unwrap();
    hub.rt.block_on(veil_server::search::index::catch_up_project(&h, pid)).unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        let active: i64 = hub
            .rt
            .block_on(sqlx::query_scalar("SELECT COUNT(*) FROM view_fills WHERE project_id = $1").bind(pid).fetch_one(&h.db))
            .unwrap();
        if active == 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn wait_released(hub: &TestHub, project: &str, embargo_id: &str, timeout: Duration) -> bool {
    let h = hub.hub();
    let pid: i64 = hub
        .rt
        .block_on(sqlx::query_scalar("SELECT id FROM projects WHERE name = $1").bind(project).fetch_one(&h.db))
        .unwrap();
    let deadline = std::time::Instant::now() + timeout;
    while std::time::Instant::now() < deadline {
        let _ = hub.rt.block_on(veil_server::embargo::release_due(&h));
        let released: Option<i64> = hub
            .rt
            .block_on(
                sqlx::query_scalar("SELECT released_at FROM embargo_lines WHERE project_id = $1 AND embargo_id = $2")
                    .bind(pid)
                    .bind(embargo_id)
                    .fetch_optional(&h.db),
            )
            .unwrap()
            .flatten();
        if released.is_some() {
            catch_up(hub, project);
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn guarantee_1_embargoed_content_is_invisible_outside_the_embargo_by_every_route() {
    const FIX_MARK: &str = "EMBARGO-SECRET-FIX-9911";
    const MSG_MARK: &str = "EMBARGO-COMMIT-MSG-8822";
    let hub = TestHub::start();
    let p = setup_project(&hub);
    p.admin.ok(&p.dir, &["group", "add", "devs", &p.sec.name]);

    let sec_dir = p.sec.dir("work");
    p.sec.ok(p.sec.home.path(), &["clone", &hub.url(&p.name), sec_dir.to_str().unwrap()]);
    write_files(
        &sec_dir,
        &[
            ("src/lib.rs", &format!("{PUBLIC_MARK}\n{FIX_MARK}\n")),
            ("src/embargo_fix.rs", &format!("pub const FIX: &str = \"{FIX_MARK}\";\n")),
        ],
    );
    p.sec.ok(&sec_dir, &["commit", "--no-advance", "-m", MSG_MARK]);
    let fix_hex = p.sec.ok(&sec_dir, &["log", "-r", "@-", "-n", "1", "--json"]);
    let fix_id = ObjectId::from_hex(
        serde_json::from_str::<Value>(&fix_hex).unwrap()["entries"][0]["snapshot_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    let until = iso_utc(veil_core::now_millis() + 3_600_000);
    let merge_out = p.sec.ok(
        &sec_dir,
        &["merge", "@-", "--into", "main", "--embargo-for", "security", "--until", &until, "-m", MSG_MARK],
    );
    let eid = parse_embargo_id(&merge_out);
    let merge_hex = p.sec.ok(&sec_dir, &["log", "-r", "main", "-n", "1", "--json"]);
    let merge_id = ObjectId::from_hex(
        serde_json::from_str::<Value>(&merge_hex).unwrap()["entries"][0]["snapshot_id"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    p.sec.ok(&sec_dir, &["push"]);

    catch_up(&hub, &p.name);
    let api = hub.api();
    let dev_tok = p.dev.token();
    let fin_tok = p.fin.token();
    let sec_tok = p.sec.token();
    let embargo_branch = format!("embargo/{eid}");

    let sec_tips = api.tips(Some(&sec_tok), &p.name).unwrap();
    assert!(sec_tips.branches.contains_key(&embargo_branch), "security member must see {embargo_branch}");
    assert!(sec_tips.embargoes.iter().any(|e| e.id == eid), "security member must receive embargo record");

    for (who, tok) in [("dev", Some(dev_tok.as_str())), ("fin", Some(fin_tok.as_str())), ("anon", None)] {
        let t = api.tips(tok, &p.name).unwrap();
        assert!(!t.branches.contains_key(&embargo_branch), "{who} saw {embargo_branch}");
        assert!(t.embargoes.is_empty(), "{who} saw embargoes: {:?}", t.embargoes);

        for id in [fix_id, merge_id] {
            let h = api.post_json(tok, &format!("/v1/projects/{}/history", p.name), &json!({"tips": [id.hex()], "stop": []}));
            assert_eq!(h.status, 404, "{who} history for {id}: {}", String::from_utf8_lossy(&h.body));
            assert_no_str(&String::from_utf8_lossy(&h.body), &[FIX_MARK, MSG_MARK, &eid], who);

            let f = api.post_json(
                tok,
                &format!("/v1/projects/{}/fetch", p.name),
                &json!({"snapshot": id.hex(), "objects": [{"path": "src/embargo_fix.rs", "id": id.hex()}]}),
            );
            assert_eq!(f.status, 404, "{who} fetch for {id}: {}", String::from_utf8_lossy(&f.body));
            assert_no_str(&String::from_utf8_lossy(&f.body), &[FIX_MARK, MSG_MARK, &eid], who);
        }

        let gen = api.post_json(
            tok,
            &format!("/v1/projects/{}/q/generations", p.name),
            &json!({"snapshots": [fix_id.hex(), merge_id.hex()]}),
        );
        assert_eq!(gen.status, 200, "{who} q/generations: {}", String::from_utf8_lossy(&gen.body));
        assert_eq!(gen.json()["generations"], json!([null, null]), "{who} generations leaked embargo");
        for route in [
            "log?rev=main".to_string(),
            "log?rev=main&path=src/lib.rs".to_string(),
            "log?rev=main&path=src/embargo_fix.rs".to_string(),
            "tree?rev=main&path=src".to_string(),
            "file?rev=main&path=src/lib.rs".to_string(),
            format!("resolve?prefix={}", &merge_id.hex()[..8]),
            format!("resolve?prefix={}", &fix_id.hex()[..8]),
        ] {
            let r = api.get(tok, &format!("/v1/projects/{}/q/{route}", p.name));
            assert_eq!(r.status, 200, "{who} q/{route}: {}", String::from_utf8_lossy(&r.body));
            assert_no_str(&String::from_utf8_lossy(&r.body), &[FIX_MARK, MSG_MARK, "embargo_fix.rs", &eid], who);
        }
        let log_embargo_file = api.get(tok, &format!("/v1/projects/{}/q/log?rev=main&path=src/embargo_fix.rs", p.name));
        assert_eq!(log_embargo_file.status, 200);
        assert_no_str(&String::from_utf8_lossy(&log_embargo_file.body), &[FIX_MARK, MSG_MARK, "embargo_fix.rs", &eid], who);
        for rev in [&embargo_branch, &merge_id.hex(), &fix_id.hex()] {
            for kind in ["log", "show", "tree"] {
                let r = api.get(tok, &format!("/v1/projects/{}/q/{kind}?rev={rev}", p.name));
                assert_eq!(r.status, 404, "{who} q/{kind}?rev={rev}: {}", String::from_utf8_lossy(&r.body));
                assert_no_str(&String::from_utf8_lossy(&r.body), &[FIX_MARK, MSG_MARK], who);
            }
            let rf = api.get(tok, &format!("/v1/projects/{}/q/file?rev={rev}&path=src/lib.rs", p.name));
            assert_eq!(rf.status, 404, "{who} q/file?rev={rev}: {}", String::from_utf8_lossy(&rf.body));
            assert_no_str(&String::from_utf8_lossy(&rf.body), &[FIX_MARK, MSG_MARK], who);
            let rd = api.get(tok, &format!("/v1/projects/{}/q/diff?from=main&to={rev}", p.name));
            assert_eq!(rd.status, 404, "{who} q/diff?to={rev}: {}", String::from_utf8_lossy(&rd.body));
            assert_no_str(&String::from_utf8_lossy(&rd.body), &[FIX_MARK, MSG_MARK], who);
            let ra = api.post_json(tok, &format!("/v1/projects/{}/q/ancestry", p.name), &json!({"pairs": [["main", rev]]}));
            assert_eq!(ra.status, 404, "{who} q/ancestry {rev}: {}", String::from_utf8_lossy(&ra.body));
            assert_no_str(&String::from_utf8_lossy(&ra.body), &[FIX_MARK, MSG_MARK], who);
        }

        for q in ["EMBARGO-SECRET", "EMBARGO-COMMIT", "embargo_fix"] {
            for kind in ["code", "path"] {
                let s = api.get(tok, &format!("/v1/projects/{}/q/search?q={q}&kind={kind}", p.name));
                assert_eq!(s.status, 200, "{who} search {q} ({kind}): {}", String::from_utf8_lossy(&s.body));
                assert_eq!(s.json()["results"].as_array().unwrap().len(), 0, "{who} search results for {q} ({kind})");
                assert_no_str(&String::from_utf8_lossy(&s.body), &[FIX_MARK, MSG_MARK], who);
            }

            let g = api.get(tok, &format!("/v1/projects/{}/q/grep?pattern={q}", p.name));
            assert_eq!(g.status, 200, "{who} grep {q}: {}", String::from_utf8_lossy(&g.body));
            assert_eq!(g.json()["files"].as_array().unwrap().len(), 0, "{who} grep files for {q}");
            assert_no_str(&String::from_utf8_lossy(&g.body), &[FIX_MARK, MSG_MARK], who);
        }

        let rel = api.post_json(tok, &format!("/v1/projects/{}/embargoes/{eid}/release", p.name), &json!({}));
        assert!(rel.status == 401 || rel.status == 404, "{who} release status: {}", rel.status);
        assert_no_str(&String::from_utf8_lossy(&rel.body), &[FIX_MARK, MSG_MARK], who);
    }

    let dev_full = p.dev.dir("full");
    p.dev.ok(p.dev.home.path(), &["clone", "--full", &hub.url(&p.name), dev_full.to_str().unwrap()]);
    let blame_full = p.dev.ok(&dev_full, &["blame", "src/lib.rs"]);
    assert_no_str(&blame_full, &[FIX_MARK, MSG_MARK, &eid, &p.sec.name], "dev full blame");
    let fhist_full = p.dev.ok(&dev_full, &["log", "src/lib.rs"]);
    assert_no_str(&fhist_full, &[FIX_MARK, MSG_MARK, &eid, &p.sec.name], "dev full file history");
    assert_no_marker(&everything_in(&dev_full), &[FIX_MARK, MSG_MARK, &eid], "dev full clone");

    let dev_thin = p.dev.dir("thin");
    p.dev.ok(p.dev.home.path(), &["clone", &hub.url(&p.name), dev_thin.to_str().unwrap()]);
    let blame_thin = p.dev.ok(&dev_thin, &["blame", "src/lib.rs"]);
    assert_no_str(&blame_thin, &[FIX_MARK, MSG_MARK, &eid, &p.sec.name], "dev thin blame");
    let fhist_thin = p.dev.ok(&dev_thin, &["log", "src/lib.rs"]);
    assert_no_str(&fhist_thin, &[FIX_MARK, MSG_MARK, &eid, &p.sec.name], "dev thin file history");
    assert_no_marker(&everything_in(&dev_thin), &[FIX_MARK, MSG_MARK, &eid], "dev thin clone");

    let bad_onto = api.post_json(
        Some(&dev_tok),
        &format!("/v1/projects/{}/land", p.name),
        &json!({"onto": &embargo_branch, "base": t_main(&api, &dev_tok, &p.name), "edits": [{"path": "src/x.rs", "put": {"text": "x"}}], "description": "probe", "wait": true}),
    );
    assert_eq!(bad_onto.status, 200, "{}", String::from_utf8_lossy(&bad_onto.body));
    assert_eq!(bad_onto.json()["state"], "rejected");
    assert!(
        bad_onto.json()["message"].as_str().unwrap_or_default().contains("there is no branch"),
        "expected missing branch message, got: {}",
        String::from_utf8_lossy(&bad_onto.body)
    );
    assert_no_str(&String::from_utf8_lossy(&bad_onto.body), &[FIX_MARK, MSG_MARK], "bad_onto");

    let bad_base = api.post_json(
        Some(&dev_tok),
        &format!("/v1/projects/{}/land", p.name),
        &json!({"onto": "main", "base": merge_id.hex(), "edits": [{"path": "src/x.rs", "put": {"text": "x"}}], "description": "probe", "wait": true}),
    );
    assert_eq!(bad_base.status, 404, "{}", String::from_utf8_lossy(&bad_base.body));

    let good_land = api.post_json(
        Some(&dev_tok),
        &format!("/v1/projects/{}/land", p.name),
        &json!({"onto": "main", "base": t_main(&api, &dev_tok, &p.name), "edits": [{"path": "src/dev_ok.rs", "put": {"text": "ok\n"}}], "description": "dev land", "wait": true}),
    );
    assert_eq!(good_land.status, 200, "{}", String::from_utf8_lossy(&good_land.body));
    assert_eq!(good_land.json()["state"], "landed");
    assert_no_str(&String::from_utf8_lossy(&good_land.body), &[FIX_MARK, MSG_MARK, &eid], "dev land");
}

fn t_main(api: &Api, token: &str, project: &str) -> String {
    api.tips(Some(token), project).unwrap().branches["main"].hex()
}

#[test]
fn guarantee_2_release_happens_at_the_deadline_and_never_before() {
    const TIMED_FIX: &str = "TIMED-EMBARGO-FIX-2201";
    const MANUAL_FIX: &str = "MANUAL-EMBARGO-FIX-2202";
    let mut hub = TestHub::start();
    let p = setup_project(&hub);

    write_files(&p.dir, &[("src/manual.rs", MANUAL_FIX)]);
    p.admin.ok(&p.dir, &["commit", "--no-advance", "-m", "manual fix"]);
    let out_m = p.admin.ok(&p.dir, &["merge", "@-", "--into", "main", "--embargo-for", "devs", "-m", "merge manual"]);
    let _eid_manual = parse_embargo_id(&out_m);
    p.admin.ok(&p.dir, &["push"]);

    p.admin.ok(&p.dir, &["new", "main"]);
    let until = iso_utc(veil_core::now_millis() + 300_000);
    write_files(&p.dir, &[("src/timed.rs", TIMED_FIX)]);
    p.admin.ok(&p.dir, &["commit", "--no-advance", "-m", "timed fix"]);
    let out_t = p.admin.ok(
        &p.dir,
        &["merge", "@-", "--into", "main", "--embargo-for", "devs", "--until", &until, "-m", "merge timed"],
    );
    let eid_timed = parse_embargo_id(&out_t);
    p.admin.ok(&p.dir, &["push"]);

    hub.hub().embargo.set_clock_offset_ms(3_600_000);
    hub.rt.block_on(veil_server::embargo::release_due(&hub.hub())).unwrap();
    let anon_dir = hub.anyone().dir("before");
    hub.anyone().ok(hub.anyone().home.path(), &["clone", &hub.url(&p.name), anon_dir.to_str().unwrap()]);
    assert!(!anon_dir.join("src/timed.rs").exists(), "skewed clock released embargo before deadline!");
    assert!(!anon_dir.join("src/manual.rs").exists(), "manual embargo released automatically!");

    catch_up(&hub, &p.name);
    let pid = hub
        .rt
        .block_on(sqlx::query_scalar::<_, i64>("SELECT id FROM projects WHERE name = $1").bind(&p.name).fetch_one(&hub.hub().db))
        .unwrap();
    hub = hub.restart(|url| {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        rt.block_on(async {
            let db = veil_server::db::connect(url, 1).await.unwrap();
            let _ = sqlx::query("DELETE FROM view_fills WHERE project_id = $1").bind(pid).execute(&db).await;
            db.close().await;
        });
    });
    hub.rt.block_on(veil_server::embargo::release_due(&hub.hub())).unwrap();
    let anon_dir2 = hub.anyone().dir("after-restart-before-deadline");
    hub.anyone().ok(hub.anyone().home.path(), &["clone", &hub.url(&p.name), anon_dir2.to_str().unwrap()]);
    assert!(!anon_dir2.join("src/timed.rs").exists(), "released before deadline after restart!");
    assert!(!anon_dir2.join("src/manual.rs").exists(), "manual embargo released after restart!");

    hub.hub().embargo.set_clock_offset_ms(-3_600_000);
    hub.hub().embargo.fail_next_releases(2);
    hub.rt.block_on(async {
        sqlx::query(
            "UPDATE embargo_lines \
             SET until_ms = (extract(epoch FROM clock_timestamp()) * 1000)::BIGINT - 10 \
             WHERE embargo_id = $1",
        )
        .bind(&eid_timed)
        .execute(&hub.hub().db)
        .await
        .unwrap();
    });

    let r1 = hub.rt.block_on(veil_server::embargo::release_due(&hub.hub()));
    assert!(r1.is_err(), "injected release failure 1 must return Err");
    let r2 = hub.rt.block_on(veil_server::embargo::release_due(&hub.hub()));
    assert!(r2.is_err(), "injected release failure 2 must return Err");
    assert!(hub.hub().embargo.retried_failures() >= 2, "expected at least 2 failed attempts before retry succeeded");

    let hub2 = TestHub::beside(&hub);
    let hub3 = TestHub::beside(&hub);
    let _ = hub.rt.block_on(veil_server::embargo::release_due(&hub.hub()));
    let _ = hub2.rt.block_on(veil_server::embargo::release_due(&hub2.hub()));
    let _ = hub3.rt.block_on(veil_server::embargo::release_due(&hub3.hub()));
    assert!(
        wait_released(&hub, &p.name, &eid_timed, Duration::from_secs(10)),
        "timed embargo did not release after deadline and retries"
    );

    let anon_after = hub.anyone().dir("after-deadline");
    hub.anyone().ok(hub.anyone().home.path(), &["clone", &hub.url(&p.name), anon_after.to_str().unwrap()]);
    assert_eq!(std::fs::read_to_string(anon_after.join("src/timed.rs")).unwrap(), TIMED_FIX);
    assert!(!anon_after.join("src/manual.rs").exists(), "manual embargo must remain unreleased");
}
