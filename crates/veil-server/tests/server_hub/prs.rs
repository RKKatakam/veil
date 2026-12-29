
use std::collections::BTreeSet;

use serde_json::Value;
use veil_core::ObjectId;
use veil_server::{
    auth::{Caller, Person as AuthPerson},
    error::Error,
    perm::Viewer,
    prs::{self, threads::AnchorRequest, CreatePr, ListParams, NewThread, PrDiffParams, RevisionRequest},
    query::Ask,
    sync::root_snapshot_id,
};

use crate::{
    derived::{again, copy_for, path_in as join, policy, projections, random_history, text, viewers, Files, Hist, Rng},
    query::{ask as ask_as, seeds},
    support::*,
};

fn person_row(th: &TestHub, prefix: &str) -> (i64, String) {
    let hub = th.hub();
    let name = unique(prefix);
    let id = th.rt.block_on(again(|| sqlx::query_scalar("INSERT INTO people (name, created_at) VALUES ($1, 0) RETURNING id").bind(&name).fetch_one(&hub.db)));
    (id, name)
}

fn caller(id: i64, name: &str) -> Caller {
    Caller {
        person: Some(AuthPerson {
            id,
            name: name.to_string(),
            device_key: "00".repeat(32),
            agent: None,
        }),
        epochs: Default::default(),
    }
}

fn admin_of(person: i64) -> Viewer {
    Viewer {
        person: Some(person),
        admin: true,
        ..Viewer::default()
    }
}

fn strip(v: &mut Value) {
    match v {
        Value::Object(m) => {
            for k in ["id", "pr", "created_at", "updated_at", "at", "policy_version", "next", "comments_next"] {
                m.remove(k);
            }
            m.values_mut().for_each(strip);
        }
        Value::Array(a) => a.iter_mut().for_each(strip),
        _ => {}
    }
}

fn missing_pr(e: Error) -> String {
    match e {
        Error::Api { status, code: "not_found", message } if status.as_u16() == 404 && message == "no such PR that you can see" => {
            format!("error {status} not_found {message}")
        }
        e => panic!("expected missing PR: {e:?}"),
    }
}

fn norm(r: veil_server::error::Result<Value>, visible: bool) -> String {
    match r {
        Ok(mut v) => {
            assert!(visible, "unexpectedly visible PR: {v}");
            strip(&mut v);
            v.to_string()
        }
        Err(e) if !visible => missing_pr(e),
        Err(e) => panic!("visible PR request failed: {e:?}"),
    }
}

struct Made {
    title: String,
    heads: Vec<ObjectId>,
    anchors: Vec<AnchorRequest>,
    touched: BTreeSet<String>,
}

fn differ(a: &Files, b: &Files) -> BTreeSet<String> {
    a.keys()
        .chain(b.keys())
        .filter(|k| a.get(*k) != b.get(*k))
        .map(|k| k.trim_end_matches('/').to_string())
        .collect()
}

const PR_DIRS: &[&str] = &["pub", "pub", "pub", "pub/sec", "fin", "carol-d", "", "pub/deep"];

#[derive(Clone)]
enum Op {
    Append(String, String),
    Put(String, Vec<u8>),
}

fn random_ops(rng: &mut Rng, files: &Files, tag: &str, i: usize) -> Vec<Op> {
    let mut ops = Vec::new();
    for j in 0..1 + rng.below(2) {
        let d = PR_DIRS[rng.below(PR_DIRS.len())];
        match rng.below(6) {
            0 => {
                let mine: Vec<String> = files.keys().filter(|k| !k.ends_with('/') && k.starts_with(d)).cloned().collect();
                if let Some(p) = mine.get(rng.below(mine.len().max(1))) {
                    ops.push(Op::Append(p.clone(), format!("edited by {tag} {i}\n")));
                }
            }
            1 => ops.push(Op::Put(format!("{}/", join(d, &format!("empty-{tag}-{i}-{j}"))), Vec::new())),
            2 => ops.push(Op::Put(join(d, "Cargo.toml"), format!("[package] # {tag} {i}\n").into_bytes())),
            _ => {
                let p = join(d, &format!("pr-{tag}-{i}-{j}.rs"));
                let n = 4 + rng.below(8);
                ops.push(Op::Put(p.clone(), text(rng, &p, n)));
            }
        }
    }
    ops
}

fn apply(files: &mut Files, ops: &[Op]) {
    for op in ops {
        match op {
            Op::Append(p, l) => {
                if let Some(t) = files.get_mut(p) {
                    t.extend(l.bytes());
                }
            }
            Op::Put(p, c) => {
                files.insert(p.clone(), c.clone());
            }
        }
    }
}

fn stack(th: &TestHub, h: &mut Hist, base: ObjectId, changes: &[[u8; 16]], ops: &[Vec<Op>], times: &[i64], touched: &mut BTreeSet<String>) -> ObjectId {
    let mut x = base;
    for ((c, ops), t) in changes.iter().zip(ops).zip(times) {
        let before = h.files[&x].clone();
        let mut files = before.clone();
        apply(&mut files, ops);
        touched.extend(differ(&before, &files));
        x = h.commit(th, &[x], files, *c, *t, None);
    }
    x
}

fn main_line(h: &Hist) -> Vec<ObjectId> {
    let mut out = vec![h.branches["main"]];
    while let Some(p) = h.parents[out.last().unwrap()].first() {
        out.push(*p);
    }
    out
}

fn changed_text(h: &Hist, head: ObjectId) -> Vec<String> {
    let (now, before) = (&h.files[&head], &h.files[&h.parents[&head][0]]);
    now.keys().filter(|k| !k.ends_with('/') && before.get(*k) != now.get(*k)).cloned().collect()
}

fn make_prs(th: &TestHub, h: &mut Hist, rng: &mut Rng, n: usize) -> Vec<Made> {
    let line = main_line(h);
    let mut ts = 1_900_000_000_000i64;
    let mut out = Vec::new();
    for k in 0..n {
        let len = 1 + rng.below(3);
        let changes: Vec<[u8; 16]> = (0..len).map(|i| {
            let mut c = [0u8; 16];
            c[..8].copy_from_slice(&(rng.next()).to_le_bytes());
            c[8] = k as u8;
            c[9] = i as u8;
            c
        }).collect();
        let mut touched = BTreeSet::new();
        let mut heads = Vec::new();
        let revs = 1 + rng.below(3);
        let mut ops: Vec<Vec<Op>> = Vec::new();
        let mut times: Vec<i64> = Vec::new();
        let mut at = rng.below(line.len().min(6));
        for r in 0..revs {
            let rebase = r > 0 && rng.chance(40) && at > 0;
            at = if rebase { at - 1 } else { rng.below(line.len().min(6)) };
            let base = line[at];
            let mut cs = changes.clone();
            if !rebase {
                if r > 0 && rng.chance(30) && cs.len() > 1 {
                    cs.pop();
                }
                ops = cs.iter().enumerate().map(|(i, _)| random_ops(rng, &h.files[&base], &format!("{k}r{r}"), i)).collect();
                times = cs.iter().map(|_| {
                    ts += 1000;
                    ts
                }).collect();
            }
            let cs = &cs[..ops.len().min(cs.len())];
            heads.push(stack(th, h, base, cs, &ops, &times, &mut touched));
        }
        let anchors = changed_text(h, heads[0])
            .into_iter()
            .take(1)
            .map(|path| AnchorRequest { change: None, path, side: Some("new".into()), start: 1, end: Some(1) })
            .collect();
        out.push(Made { title: format!("PR {k} token{k:04x}{:04x}", rng.next() % 0xffff), heads, anchors, touched });
    }
    out
}

fn replay(th: &TestHub, h: &Hist, who: &Caller, viewer: &Viewer, m: &Made, head_ids: &[ObjectId]) -> String {
    let a = ask_as(th, h, viewer);
    let hub = h.hub.clone();
    th.rt.block_on(async {
        let v = prs::create(&hub, &a, who, CreatePr { head: head_ids[0].hex(), onto: Some("main".into()), title: m.title.clone(), body: Some(format!("body of {}", m.title)) })
            .await
            .unwrap_or_else(|e| panic!("create {}: {e:?}", m.title));
        let id = v["id"].as_str().unwrap().to_string();
        prs::new_thread(&hub, &a, who, &id, NewThread { body: "on the whole PR".into(), anchor: None }).await.unwrap();
        for an in &m.anchors {
            prs::new_thread(&hub, &a, who, &id, NewThread { body: format!("about {}", an.path), anchor: Some(an.clone()) })
                .await
                .unwrap_or_else(|e| panic!("anchor {an:?}: {e:?}"));
        }
        for head in &head_ids[1..] {
            match prs::add_revision(&hub, &a, who, &id, RevisionRequest { head: head.hex() }).await {
                Ok(_) => {}
                Err(Error::Api { code: "bad_request", message, .. }) if message.contains("already") => {}
                Err(e) => panic!("revision of {}: {e:?}", m.title),
            }
        }
        id
    })
}

fn answers(th: &TestHub, h: &Hist, a: &Ask, id: &str, visible: bool) -> Vec<String> {
    let hub = h.hub.clone();
    th.rt.block_on(async {
        let show = prs::show(&hub, a, id).await;
        let revisions = show.as_ref().ok().map(|v| v["revisions"].as_array().unwrap().clone()).unwrap_or_default();
        let mut out = vec![
            norm(show, visible),
            norm(prs::threads_json(&hub, a, id, None).await, visible),
            norm(prs::diff(&hub, a, id, PrDiffParams::default()).await, visible),
            norm(prs::diff(&hub, a, id, PrDiffParams { stat: Some(true), revision: Some(1), ..Default::default() }).await, visible),
        ];
        for r in revisions {
            for c in r["changes"].as_array().unwrap() {
                let p = PrDiffParams {
                    revision: Some(r["n"].as_i64().unwrap() as i32),
                    change: Some(c["change_id"].as_str().unwrap().to_string()),
                    stat: None,
                };
                out.push(norm(prs::diff(&hub, a, id, p).await, true));
            }
        }
        out
    })
}

fn listed(th: &TestHub, h: &Hist, a: &Ask, q: ListParams) -> (Vec<String>, i64) {
    let v = th.rt.block_on(prs::list(&h.hub, a, q)).unwrap();
    (v["prs"].as_array().unwrap().iter().map(|p| p["title"].as_str().unwrap().to_string()).collect(), v["count"].as_i64().unwrap())
}

#[test]
fn pr_projection_equivalence() {
    let th = TestHub::start();
    let mut collapsed = 0;
    for seed in seeds("VEIL_PR_SEED", &[301, 302, 303]) {
        let carol = 720_000 + seed as i64;
        let (policy_text, bindings) = policy(carol);
        let mut h = Hist::new(&th, &policy_text, &bindings);
        let mut rng = Rng::new(seed);
        random_history(&th, &mut h, &mut rng, 30);
        let (author, author_name) = person_row(&th, "author");
        let me = caller(author, &author_name);
        let made = make_prs(&th, &mut h, &mut rng, 16);
        let project = h.project(&th);
        let ids: Vec<String> = made.iter().map(|m| replay(&th, &h, &me, &admin_of(author), m, &m.heads)).collect();
        let never = "pr-0badc0de";
        let (mut compared, mut shown_somewhere, mut hidden_somewhere) = (0, 0, 0);
        for (who, viewer) in viewers(carol) {
            let view = project.view(&viewer);
            let a = ask_as(&th, &h, &viewer);
            let sees: Vec<bool> = made.iter().map(|m| m.touched.iter().all(|p| view.read(p))).collect();
            let (mut titles, count) = listed(&th, &h, &a, ListParams { state: Some("all".into()), n: Some(200), ..Default::default() });
            titles.sort();
            let mut want: Vec<String> = made.iter().zip(&sees).filter(|(_, s)| **s).map(|(m, _)| m.title.clone()).collect();
            want.sort();
            assert_eq!(titles, want, "seed {seed}, {who}: listed");
            assert_eq!(count, want.len() as i64, "seed {seed}, {who}: count");
            for (m, s) in made.iter().zip(&sees) {
                let token = m.title.rsplit(' ').next().unwrap();
                let (found, n) = listed(&th, &h, &a, ListParams { state: Some("all".into()), q: Some(token.into()), ..Default::default() });
                let expected = if *s { vec![m.title.clone()] } else { vec![] };
                assert_eq!(n, expected.len() as i64, "seed {seed}, {who}: count {token}");
                assert_eq!(found, expected, "seed {seed}, {who}: search {token}");
            }
            let mut paged = Vec::new();
            let mut after = None;
            let mut cursors = BTreeSet::new();
            loop {
                assert!(cursors.insert(after.clone()) && cursors.len() <= made.len() + 1, "PR list did not finish at {after:?}");
                let v = th.rt.block_on(prs::list(&h.hub, &a, ListParams { state: Some("all".into()), n: Some(1), after: after.clone(), ..Default::default() })).unwrap();
                paged.extend(v["prs"].as_array().unwrap().iter().map(|p| p["title"].as_str().unwrap().to_string()));
                after = v["next"].as_str().map(str::to_string);
                if after.is_none() {
                    break;
                }
            }
            paged.sort();
            assert_eq!(paged, want, "seed {seed}, {who}: paged");
            let p = projections(&th, &h, &project, &viewer);
            let copy = copy_for(&th, &h, &project, &viewer, &p);
            let copy_me = admin_of(author);
            let hidden_real: Vec<ObjectId> = h.order.iter().copied().filter(|s| p[s] != *s).collect();
            let hidden_paths: Vec<String> = made.iter().flat_map(|m| m.touched.iter().cloned()).filter(|k| !view.read(k)).collect();
            let missing = answers(&th, &h, &a, never, false);
            for ((m, s), id) in made.iter().zip(&sees).zip(&ids) {
                let real = answers(&th, &h, &a, id, *s);
                if *s {
                    shown_somewhere += 1;
                    let pheads: Vec<ObjectId> = m.heads.iter().map(|x| p[x]).collect();
                    let cid = replay(&th, &copy, &me, &copy_me, m, &pheads);
                    let theirs = answers(&th, &copy, &ask_as(&th, &copy, &copy_me), &cid, true);
                    assert_eq!(real, theirs, "seed {seed}, {who}: {}", m.title);
                    compared += real.len();
                    let v = th.rt.block_on(prs::show(&h.hub, &a, id)).unwrap();
                    if (v["revisions"].as_array().unwrap().len()) < m.heads.len() {
                        collapsed += 1;
                    }
                } else {
                    hidden_somewhere += 1;
                    assert_eq!(real, missing, "seed {seed}, {who}: hidden {}", m.title);
                }
                for ans in &real {
                    for s in &hidden_real {
                        assert!(!ans.contains(&s.hex()), "seed {seed}, {who}: real id {} in {ans}", s.short());
                    }
                    for k in &hidden_paths {
                        assert!(!ans.contains(&format!("\"{k}\"")), "seed {seed}, {who}: hidden path {k} in {ans}");
                    }
                    if !*s {
                        assert!(!ans.contains(&m.title), "seed {seed}, {who}: hidden title in {ans}");
                    }
                }
            }
        }
        assert!(shown_somewhere > 0 && hidden_somewhere > 0, "seed {seed}: the harness must exercise both");
        println!("seed {seed}: {} PRs, {compared} answers compared", made.len());
    }
    println!("{collapsed} times a viewer saw fewer revisions than were made");
    assert!(collapsed > 0, "the harness must exercise revisions that differ only in hidden content");
}

#[test]
fn prs_follow_revisions_and_access_lines() {
    let th = TestHub::start();
    let (policy_text, bindings) = policy(1);
    let mut h = Hist::new(&th, &policy_text, &bindings);
    let root = root_snapshot_id();
    let mut base = Files::new();
    base.insert("pub/a.rs".into(), b"fn a() {}\n".to_vec());
    base.insert("fin/ledger.txt".into(), b"ledger\n".to_vec());
    let b = h.commit(&th, &[root], base.clone(), [1; 16], 1_000, None);
    h.set_branch(&th, "main", b);
    let (author, name) = person_row(&th, "author");
    let me = caller(author, &name);
    let admin = ask_as(&th, &h, &admin_of(author));
    let dev = Viewer { person: Some(800_001), groups: [900_001].into_iter().collect(), ..Viewer::default() };
    let mut f1 = base.clone();
    f1.insert("pub/b.rs".into(), b"fn b() {}\n".to_vec());
    let r1 = h.commit(&th, &[b], f1.clone(), [2; 16], 2_000, None);
    let mut f2 = f1.clone();
    f2.insert("fin/ledger.txt".into(), b"ledger, edited\n".to_vec());
    let r2 = h.commit(&th, &[b], f2, [2; 16], 3_000, None);
    let mut f3 = f1;
    f3.insert("pub/b.rs".into(), b"fn b() { 1 }\n".to_vec());
    let r3 = h.commit(&th, &[b], f3, [2; 16], 4_000, None);
    let hub = h.hub.clone();
    let id = th.rt.block_on(prs::create(&hub, &admin, &me, CreatePr { head: r1.hex(), title: "union".into(), ..Default::default() })).unwrap()["id"].as_str().unwrap().to_string();
    let sees = |v: &Viewer| match th.rt.block_on(prs::show(&hub, &ask_as(&th, &h, v), &id)) {
        Ok(_) => true,
        Err(e) => {
            missing_pr(e);
            false
        }
    };
    assert!(sees(&dev), "revision 1 touches pub/ only");
    th.rt.block_on(prs::add_revision(&hub, &admin, &me, &id, RevisionRequest { head: r2.hex() })).unwrap();
    assert!(!sees(&dev), "revision 2 touched fin/");
    th.rt.block_on(prs::add_revision(&hub, &admin, &me, &id, RevisionRequest { head: r3.hex() })).unwrap();
    assert!(!sees(&dev), "the union over every revision decides");
    assert!(sees(&Viewer { person: Some(800_005), groups: [900_001, 900_003].into_iter().collect(), ..Viewer::default() }));

    let id2 = th.rt.block_on(prs::create(&hub, &admin, &me, CreatePr { head: r3.hex(), title: "pub only".into(), ..Default::default() })).unwrap()["id"].as_str().unwrap().to_string();
    let count = |v: &Viewer| th.rt.block_on(prs::list(&hub, &ask_as(&th, &h, v), ListParams::default())).unwrap()["count"].as_i64().unwrap();
    assert_eq!(count(&dev), 1);
    assert_eq!(count(&Viewer::default()), 1, "public folders: anyone on Earth");
    let set = |t: &str| {
        th.rt.block_on(again(|| sqlx::query("UPDATE projects SET policy_text = $1, policy_version = policy_version + 1 WHERE id = $2").bind(t).bind(h.id).execute(&hub.db)));
    };
    set(&format!("{policy_text}pub/b.rs security\n"));
    assert_eq!(count(&dev), 0, "pub/b.rs is security's now");
    assert_eq!(count(&Viewer::default()), 0);
    missing_pr(th.rt.block_on(prs::show(&hub, &ask_as(&th, &h, &dev), &id2)).unwrap_err());
    let sec = Viewer { person: Some(800_002), groups: [900_001, 900_002].into_iter().collect(), ..Viewer::default() };
    assert_eq!(count(&sec), 1);
    set(&policy_text);
    assert_eq!(count(&dev), 1, "the line is gone again");
}
