


use crate::support::*;

#[test]
fn clone_one_directory_fetches_only_that_subtree() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let d = p.fin.dir("only");
    p.fin.ok(p.fin.home.path(), &["clone", &hub.url(&p.name), d.to_str().unwrap(), "--only", BILL_DIR]);
    assert!(d.join(BILL_DIR).join("acme/invoice.txt").exists());
    assert!(!d.join("src/lib.rs").exists(), "a file outside --only was written");
    let objects = everything_in(&d);
    assert!(!has_marker(&objects, PUBLIC_MARK), "an object outside --only was fetched");
    write_files(&d, &[(&format!("{BILL_DIR}/acme/invoice.txt") as &str, "from a partial clone")]);
    p.fin.commit_main(&d, "partial edit");
    p.fin.ok(&d, &["push"]);
    p.admin.ok(&p.dir, &["pull"]);
    p.admin.ok(&p.dir, &["new", "main"]);
    assert_eq!(std::fs::read_to_string(p.dir.join("src/lib.rs")).unwrap(), PUBLIC_MARK);
    assert_eq!(std::fs::read_to_string(p.dir.join(BILL_DIR).join("acme/invoice.txt")).unwrap(), "from a partial clone");
}

#[test]
fn a_one_directory_clone_killed_during_its_checkout_is_finished() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let files: Vec<String> = (0..3000).map(|i| format!("{BILL_DIR}/bulk/d{:02}/f{i:04}.txt", i / 100)).collect();
    let pairs: Vec<(&str, &str)> = files.iter().map(|f| (f.as_str(), f.as_str())).collect();
    write_files(&p.dir, &pairs);
    p.admin.commit_main(&p.dir, "bulk");
    p.admin.ok(&p.dir, &["push"]);
    let mut interrupted = 0;
    for attempt in 0..8 {
        let d = p.fin.dir(&format!("only{attempt}"));
        let mut child = p
            .fin
            .command(p.fin.home.path(), &["clone", &hub.url(&p.name), d.to_str().unwrap(), "--only", &format!("{BILL_DIR}/bulk")])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(120);
        let started = |d: &std::path::Path| std::fs::read_dir(d).is_ok_and(|r| r.flatten().any(|e| e.file_name() != ".veil"));
        while child.try_wait().unwrap().is_none() && !started(&d) {
            assert!(std::time::Instant::now() < deadline, "the clone neither started its checkout nor ended");
        }
        let _ = child.kill();
        if child.wait().unwrap().success() {
            continue;
        }
        interrupted += 1;
        let status = p.fin.ok(&d, &["status"]);
        assert!(!status.lines().any(|l| l.trim_start().starts_with("D ")), "attempt {attempt}: recorded as deleted:\n{status}");
        for f in &files {
            assert_eq!(std::fs::read_to_string(d.join(f)).ok().as_deref(), Some(f.as_str()), "attempt {attempt}: {f}");
        }
        assert!(!d.join("src/lib.rs").exists() && !d.join(BILL_DIR).join("acme").exists(), "a file outside --only was written");
        assert!(!has_marker(&everything_in(&d), PUBLIC_MARK), "an object outside --only was fetched");
        write_files(&d, &[(files[0].as_str(), "after the crash")]);
        p.fin.commit_main(&d, "edit after a crash");
        p.fin.ok(&d, &["push"]);
        p.admin.ok(&p.dir, &["pull"]);
        p.admin.ok(&p.dir, &["new", "main"]);
        assert_eq!(std::fs::read_to_string(p.dir.join("src/lib.rs")).unwrap(), PUBLIC_MARK);
        assert_eq!(std::fs::read_to_string(p.dir.join(&files[0])).unwrap(), "after the crash");
        assert!(p.dir.join(&files[1]).exists() && p.dir.join(BILL_DIR).join(".env").exists());
        break;
    }
    assert!(interrupted > 0, "no clone was interrupted during its checkout (each finished first)");
}

#[test]
fn bug_1913_a_pull_waits_out_a_warming_server() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let api = hub.api();
    let token = p.admin.token();
    let was = api.tips(Some(&token), &p.name).unwrap().branches["main"];
    let other = p.admin.dir("other-1913");
    p.admin.ok(p.admin.home.path(), &["clone", &hub.url(&p.name), other.to_str().unwrap()]);
    write_files(&other, &[("src/later-1913.rs", "pub fn later() {}\n")]);
    p.admin.commit_main(&other, "a later change");
    p.admin.ok(&other, &["push"]);

    let db = hub.hub().db.clone();
    let rt = hub.rt.handle().clone();
    let pid: i64 = rt.block_on(sqlx::query_scalar("SELECT id FROM projects WHERE name = $1").bind(&p.name).fetch_one(&db)).unwrap();
    let until = Instant::now() + Duration::from_secs(60);
    while rt.block_on(sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM view_fills WHERE project_id = $1").bind(pid).fetch_one(&db)).unwrap() > 0 {
        assert!(Instant::now() < until, "the fills the push started did not end");
        std::thread::sleep(Duration::from_millis(20));
    }
    rt.block_on(async {
        sqlx::query(
            "INSERT INTO view_fills (project_id, view_key, holder, expires_at) VALUES ($1, 'admin', 'other-server', $2) \
             ON CONFLICT (project_id, view_key) DO UPDATE SET holder = EXCLUDED.holder, expires_at = EXCLUDED.expires_at",
        )
        .bind(pid)
        .bind(veil_core::now_millis() + 600_000)
        .execute(&db)
        .await
        .unwrap();
        sqlx::query("DELETE FROM view_graph WHERE project_id = $1").bind(pid).execute(&db).await.unwrap();
    });
    let busy = rt.block_on(hub.hub().query.hold_row_fills());
    hub.hub().query.rows.clear();
    let (auth, format) = (format!("Bearer {token}"), veil_core::repo::REPO_FORMAT.to_string());
    let r = api.post_with(
        &format!("/v1/projects/{}/history", p.name),
        &serde_json::to_vec(&serde_json::json!({"tips": [was.hex()], "stop": [], "limit": 1})).unwrap(),
        &[("authorization", &auth), (veil_core::hub::wire::FORMAT_HEADER, &format)],
    );
    assert_eq!((r.status, r.json()["code"].as_str()), (503, Some("warming")), "{}", String::from_utf8_lossy(&r.body));

    let released = AtomicBool::new(false);
    let out = std::thread::scope(|s| {
        s.spawn(|| {
            std::thread::sleep(Duration::from_secs(8));
            rt.block_on(sqlx::query("DELETE FROM view_fills WHERE project_id = $1 AND holder = 'other-server'").bind(pid).execute(&db)).unwrap();
            drop(busy);
            released.store(true, Ordering::SeqCst);
        });
        let out = p.admin.run(&p.dir, &["pull"]);
        assert!(released.load(Ordering::SeqCst), "the pull ended while the graph fill was held");
        out
    });
    assert!(
        out.status.success(),
        "a pull that met `warming` did not wait it out:\n{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("waiting for the server: this history is being prepared"), "{stderr}");
    p.admin.ok(&p.dir, &["new", "main"]);
    assert_eq!(std::fs::read_to_string(p.dir.join("src/later-1913.rs")).unwrap(), "pub fn later() {}\n");
}

#[test]
fn bug_832_a_one_directory_clone_keeps_the_folders_secrets() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    for (n, (who, only)) in [(&p.fin, true), (&p.fin, false), (&p.admin, true)].into_iter().enumerate() {
        let d = who.dir(&format!("c{n}"));
        let url = hub.url(&p.name);
        let mut args = vec!["clone", &url, d.to_str().unwrap()];
        if only {
            args.extend(["--only", BILL_DIR]);
        }
        who.ok(who.home.path(), &args);
        assert!(std::fs::read_to_string(d.join(BILL_DIR).join(".env")).unwrap().contains(ENV_MARK));
        let st = who.ok(&d, &["status"]);
        assert!(!st.contains("D ") && !st.contains("[isolated]"), "clone {n}: {st}");
        write_files(&d, &[(&format!("{BILL_DIR}/.env") as &str, &format!("KEY={ENV_MARK}\nEDIT={n}\n"))]);
        write_files(&d, &[(&format!("{BILL_DIR}/acme/invoice.txt") as &str, &format!("from clone {n}"))]);
        let st = who.ok(&d, &["status"]);
        assert!(st.contains("kept as recorded") && !st.contains("D "), "clone {n}: {st}");
        who.commit_main(&d, "partial edit");
        who.ok(&d, &["push"]);
        p.admin.ok(&p.dir, &["pull"]);
        p.admin.ok(&p.dir, &["new", "main"]);
        let env = std::fs::read_to_string(p.dir.join(BILL_DIR).join(".env")).unwrap_or_default();
        assert!(env.contains(ENV_MARK) && !env.contains("EDIT="), "clone {n}: the push deleted or changed the folder's secret: {env:?}");
        assert_eq!(std::fs::read_to_string(p.dir.join(BILL_DIR).join("acme/invoice.txt")).unwrap(), format!("from clone {n}"));
    }
}
