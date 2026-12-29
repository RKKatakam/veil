
use serde_json::json;
use veil_core::{hub::wire::Tips, ObjectId};

use crate::support::*;

fn crawl(api: &Api, token: Option<&str>, project: &str, real: &[(String, ObjectId)], snaps: &[ObjectId]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut keep = |what: String, r: Reply| {
        out.push((what, r.body));
    };
    let tips = api.get(token, &format!("/v1/projects/{project}/tips"));
    assert_eq!(tips.status, 200, "{tips:?}");
    let parsed: Tips = serde_json::from_slice(&tips.body).unwrap();
    let main = parsed.branches["main"];
    keep("tips".into(), tips);
    let tip_ids: Vec<_> = parsed.branches.values().copied().collect();
    let h = api.post_json(token, &format!("/v1/projects/{project}/history"), &json!({"tips": tip_ids, "stop": []}));
    let frames = h.snapshot_frames();
    assert!(frames.iter().any(|(id, _)| *id == main), "missing projected main");
    let mut viewer_snaps = Vec::new();
    for (id, snapshot) in frames {
        viewer_snaps.extend([id, snapshot.tree]);
    }
    keep("history of my tips".into(), h);
    let (path, id) = real.iter().find(|(p, _)| p == "src/lib.rs").unwrap();
    let public = api.post_json(token, &format!("/v1/projects/{project}/fetch"),
        &json!({"snapshot": main.hex(), "objects": [{"path": path, "id": id.hex()}]}));
    assert_eq!(public.frames(), vec![(*id, veil_core::object::Object::Blob(PUBLIC_MARK.as_bytes().to_vec()).encode())]);
    keep("public file under my tip".into(), public);
    for s in snaps {
        let r = api.post_json(token, &format!("/v1/projects/{project}/history"), &json!({"tips": [s.hex()], "stop": []}));
        keep(format!("history of real {}", s.short()), r);
    }
    let mut under: Vec<ObjectId> = snaps.to_vec();
    under.extend(viewer_snaps.iter().copied());
    for snap in &under {
        for (path, id) in real {
            for p in [path.as_str(), ""] {
                let r = api.post_json(
                    token,
                    &format!("/v1/projects/{project}/fetch"),
                    &json!({"snapshot": snap.hex(), "objects": [{"path": p, "id": id.hex()}]}),
                );
                keep(format!("fetch {p:?} {} under {}", id.short(), snap.short()), r);
            }
        }
    }
    for (path, _) in real {
        let r = api.get(token, &format!("/v1/projects/{project}/access?path={path}"));
        keep(format!("access {path}"), r);
    }
    keep("groups".into(), api.get(token, &format!("/v1/projects/{project}/groups")));
    keep("rings".into(), api.get(token, &format!("/v1/projects/{project}/rings")));
    out
}

fn through_vl(hub: &TestHub, who: &Person, project: &str, allowed: &[&str]) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let dir = who.dir("clone");
    who.ok(who.home.path(), &["clone", &hub.url(project), dir.to_str().unwrap()]);
    for args in [&["log"][..], &["files", "-r", "main"], &["show", "main"], &["status"], &["ls", "-r", "main"]] {
        let o = who.run(&dir, args);
        assert!(o.status.success(), "vl {args:?}: {}", String::from_utf8_lossy(&o.stderr));
        out.push((format!("vl {args:?}"), [o.stdout, o.stderr].concat()));
    }
    out.extend(everything_in(&dir));
    let nested = format!("src/{NESTED_DIR}");
    for (i, (folder, file, marker)) in [
        (BILL_DIR, "acme/invoice.txt", BILL_MARK),
        (PERSON_DIR, "notes.txt", PERSON_MARK),
        (nested.as_str(), "key.txt", NESTED_MARK),
    ].into_iter().enumerate() {
        let d = who.dir(&format!("only{i}"));
        let url = hub.url(project);
        let args = ["clone", &url, d.to_str().unwrap(), "--only", folder];
        let said = if allowed.contains(&marker) {
            let said = who.ok(who.home.path(), &args);
            let contents = std::fs::read_to_string(d.join(folder).join(file)).unwrap();
            assert!(contents.contains(marker), "{} lacks {file}", who.name);
            out.extend(everything_in(&d));
            said
        } else {
            let said = who.fails(who.home.path(), &args);
            assert!(said.contains(&format!("no directory '{folder}' that you can see")), "{said}");
            assert!(!d.try_exists().unwrap(), "refused clone left a destination");
            said
        };
        out.push((format!("clone --only {folder}"), said.replace(folder, "<asked>").into_bytes()));
    }
    out
}

#[test]
fn no_viewer_receives_bytes_or_names_of_a_folder_they_cannot_see() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let real = real_paths(&p.dir);
    let snaps = real_snapshots(&p.dir);
    let api = hub.api();
    let anyone = hub.anyone();
    let cases: Vec<(&Person, Option<String>, Vec<&str>)> = vec![
        (&anyone, None, vec![]),
        (&p.dev, Some(p.dev.token()), vec![]),
        (&p.fin, Some(p.fin.token()), vec![BILL_DIR, BILL_MARK, ENV_MARK, DESC_MARK]),
        (&p.carol, Some(p.carol.token()), vec![PERSON_DIR, PERSON_MARK]),
        (&p.sec, Some(p.sec.token()), vec![NESTED_DIR, NESTED_MARK]),
    ];
    for (who, token, allowed) in &cases {
        let forbidden: Vec<&str> = restricted_markers().into_iter().filter(|m| !allowed.contains(m)).collect();
        let mut got = through_vl(&hub, who, &p.name, allowed);
        got.extend(crawl(&api, token.as_deref(), &p.name, &real, &snaps));
        assert_no_marker(&got, &forbidden, &who.name);
        let clone = everything_in(&who.dir("clone"));
        assert!(has_marker(&clone, PUBLIC_MARK), "{} lacks the public folder", who.name);
        for m in allowed.iter().filter(|m| **m != ENV_MARK && **m != DESC_MARK) {
            assert!(has_marker(&clone, m), "{} lacks {m}", who.name);
        }
    }
    let env = std::fs::read_to_string(p.fin.dir("clone").join(BILL_DIR).join(".env")).unwrap();
    assert!(env.contains(ENV_MARK), "{env}");
    let hubref = hub.hub();
    let project_id = project_id(&hub, &p.name);
    let admin_objects = everything_in(&p.dir);
    let repo = veil_core::Repo::open(std::sync::Arc::new(veil_core::DiskBackend::new(&p.dir)), None, "test").unwrap();
    let mut on_server = Vec::new();
    for id in repo.store().list_objects().unwrap() {
        if let Some(b) = hub.rt.block_on(hubref.objects.get(project_id, &id)).unwrap() {
            on_server.push((format!("server object {}", id.short()), b.to_vec()));
        }
    }
    assert!(on_server.len() > 5, "the server holds the project's objects");
    assert_no_marker(&on_server, &[ENV_MARK], "the server");
    assert!(has_marker(&admin_objects, BILL_MARK), "the admin's own store is complete");
}

#[test]
fn anyone_on_earth_sees_public_folders_only_and_private_projects_not_at_all() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let anyone = hub.anyone();
    let dir = anyone.dir("c");
    anyone.ok(anyone.home.path(), &["clone", &hub.url(&p.name), dir.to_str().unwrap()]);
    let mut files: Vec<String> = Vec::new();
    let mut stack = vec![dir.clone()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            if e.file_name() == ".veil" {
                continue;
            }
            if e.file_type().unwrap().is_dir() {
                stack.push(e.path());
            } else {
                files.push(e.path().strip_prefix(&dir).unwrap().to_string_lossy().into_owned());
            }
        }
    }
    assert_eq!(files, ["src/lib.rs"]);
    let api = hub.api();
    assert_eq!(api.upload_anon(&p.name).status, 401);
    let r = api.post_json(None, &format!("/v1/projects/{}/push", p.name), &json!({"updates": []}));
    assert_eq!(r.status, 401);
    assert_eq!(api.get(None, &format!("/v1/projects/{}/rings", p.name)).status, 401);
    assert_eq!(api.post_json(None, &format!("/v1/projects/{}/groups/x", p.name), &json!({})).status, 401);
    let admin = hub.person("solo");
    let name = unique("private");
    admin.push_project(&hub, &name, "plan.txt", ROOT_MARK, "x");
    let stranger = hub.person("stranger");
    for token in [None, Some(stranger.token())] {
        let r = api.get(token.as_deref(), &format!("/v1/projects/{name}/tips"));
        assert_eq!(r.status, 404, "{r:?}");
        assert_eq!(r.json()["code"], "not_found");
        assert_no_marker(&[("private project tips".into(), r.body)], &[ROOT_MARK], "outsider");
    }
    let out = anyone.fails(anyone.home.path(), &["clone", &hub.url(&name), anyone.dir("p").to_str().unwrap()]);
    assert!(out.contains(&format!("no project '{name}' that you can see")), "{out}");
    assert!(!out.contains(ROOT_MARK), "{out}");
}

#[test]
fn removing_someone_from_a_group_stops_serving_at_once() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let api = hub.api();
    let token = p.fin.token();
    let real = real_paths(&p.dir);
    let (path, id) = real.iter().find(|(p, _)| p.ends_with("invoice.txt")).unwrap().clone();
    let tip = api.tips(Some(&token), &p.name).unwrap().branches["main"];
    let fetch = |t: &str| {
        api.post_json(
            Some(t),
            &format!("/v1/projects/{}/fetch", p.name),
            &json!({"snapshot": tip.hex(), "objects": [{"path": path, "id": id.hex()}]}),
        )
    };
    assert_eq!(fetch(&token).frames(), vec![(id, veil_core::object::Object::Blob(format!("{BILL_MARK}\nsecond").into_bytes()).encode())]);
    p.admin.ok(&p.dir, &["group", "remove", "finance", &p.fin.name]);
    let r = fetch(&token);
    assert_eq!(r.status, 404, "the next request is refused");
    assert_no_marker(&[("after removal".into(), r.body)], &[BILL_MARK], &p.fin.name);
}

#[test]
fn fetch_across_snapshots_checks_each_want_in_its_own_snapshot() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let api = hub.api();
    let token = p.dev.token();
    let tips = api.tips(Some(&token), &p.name).unwrap();
    assert_eq!(tips.revision, veil_core::hub::wire::REVISION);
    let before = tips.branches["main"];
    let mut c = Craft::new(&api, &p.dev, &p.name, "main");
    c.file("src/across.txt", "across snapshots");
    let r = c.push("main", "a new file");
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let after = veil_core::ObjectId::from_hex(r.json()["results"][0]["tip"].as_str().unwrap()).unwrap();
    let id = veil_core::ObjectId::hash(&veil_core::object::Object::Blob(b"across snapshots".to_vec()).encode());
    let fetch = |wants: serde_json::Value| api.post_json(Some(&token), &format!("/v1/projects/{}/fetch", p.name), &json!({"snapshot": before.hex(), "objects": wants}));
    let got = fetch(json!([{"path": "src/across.txt", "id": id.hex(), "snapshot": after.hex()}]));
    assert_eq!(got.status, 200, "{}", String::from_utf8_lossy(&got.body));
    assert_eq!(got.frames()[0].0, id);
    assert_eq!(fetch(json!([{"path": "src/across.txt", "id": id.hex()}])).status, 404);
    let real = real_paths(&p.dir);
    let admin_tip = api.tips(Some(&p.admin.token()), &p.name).unwrap().branches["main"];
    assert!(real.iter().any(|(path, _)| path == ROOT_FILE));
    assert!(real.iter().any(|(path, _)| path == BILL_DIR));
    for (path, oid) in real.iter().filter(|(q, _)| q.starts_with(BILL_DIR) || q.starts_with(ROOT_FILE)) {
        for snap in [before, after, admin_tip] {
            let r = fetch(json!([{"path": "src/across.txt", "id": id.hex(), "snapshot": after.hex()}, {"path": path, "id": oid.hex(), "snapshot": snap.hex()}]));
            assert_eq!(r.status, 404, "{path} in {}", snap.short());
            assert_no_marker(&[("fetch".into(), r.body)], &restricted_markers(), &p.dev.name);
        }
    }
}
