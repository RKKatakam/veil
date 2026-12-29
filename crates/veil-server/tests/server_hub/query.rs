
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    time::{Duration, Instant},
};

use serde_json::{json, Value};
use veil_core::ObjectId;
use veil_server::{
    error::Error,
    perm::Viewer,
    query::{self, Ask, BlameParams, DiffParams, FileParams, HistoryParams, Limits, LogParams, ShowParams, TreeParams},
    sync::root_snapshot_id,
};

use crate::{
    derived::{again, copy_for, policy, projections, random_history, text, viewers, Files, Hist, Rng},
    support::*,
};

pub(crate) fn seeds(variable: &str, default: &[u64]) -> Vec<u64> {
    match std::env::var(variable).ok().and_then(|s| s.parse::<u64>().ok()) {
        Some(s) => (0..default.len()).map(|i| s.wrapping_add(i as u64)).collect(),
        None => default.to_vec(),
    }
}

pub(crate) fn ask(th: &TestHub, h: &Hist, viewer: &Viewer) -> Ask {
    Ask {
        project: h.project(th),
        viewer: viewer.clone(),
        policy_version: 1,
    }
}

pub(crate) fn warm_up(th: &TestHub, h: &Hist, viewer: &Viewer) {
    let tips: Vec<ObjectId> = h.branches.values().copied().collect();
    th.rt.block_on(query::graph::ensure_files(&h.hub, &h.project(th), viewer, &tips, None)).unwrap();
}

pub(crate) fn admin() -> Viewer {
    Viewer {
        admin: true,
        ..Viewer::default()
    }
}

pub(crate) fn norm(r: veil_server::error::Result<Value>) -> String {
    match r {
        Ok(mut v) => {
            v.as_object_mut().unwrap().remove("policy_version");
            v.to_string()
        }
        Err(Error::Api { status, code, message }) => format!("error {status} {code} {message}"),
        Err(e) => panic!("internal error: {e:?}"),
    }
}

#[derive(Clone, Debug)]
pub(crate) enum Q {
    Log(LogParams, Limits),
    Show(ShowParams),
    Tree(TreeParams),
    File(FileParams),
    Diff(DiffParams),
    Ancestry(Vec<(String, String)>),
    Blame(BlameParams, Limits),
    History(HistoryParams, Limits),
}

pub(crate) fn forget_blames(th: &TestHub, h: &Hist) {
    th.rt.block_on(async {
        again(|| sqlx::query("DELETE FROM blame_memo WHERE project_id = $1").bind(h.id).execute(&h.hub.db)).await;
        again(|| sqlx::query("DELETE FROM blame_ends WHERE project_id = $1").bind(h.id).execute(&h.hub.db)).await;
    });
}

async fn settled<T, F, Fut>(mut f: F) -> veil_server::error::Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = veil_server::error::Result<T>>,
{
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        match f().await {
            Err(Error::Api { code: "warming" | "deadline", .. }) if Instant::now() < end => tokio::time::sleep(Duration::from_millis(100)).await,
            r => return r,
        }
    }
}

pub(crate) fn run(th: &TestHub, h: &Hist, a: &Ask, q: &Q) -> Vec<String> {
    let hub = h.hub.clone();
    th.rt.block_on(async {
        match q {
            Q::Log(p, limits) => {
                let mut out = Vec::new();
                let mut p = p.clone();
                for _ in 0..60 {
                    let r = settled(|| query::log(&hub, a, p.clone(), *limits)).await;
                    let next = r.as_ref().ok().and_then(|v| v["next"].as_str().map(str::to_string));
                    out.push(norm(r));
                    match next {
                        Some(n) => p.after = Some(n),
                        None => return out,
                    }
                }
                panic!("pagination did not finish for {q:?}, last cursor {:?}", p.after)
            }
            Q::Show(p) => vec![norm(settled(|| query::show(&hub, a, p.clone(), Limits::default())).await)],
            Q::Tree(p) => vec![norm(settled(|| query::tree(&hub, a, p.clone(), Limits::default())).await)],
            Q::File(p) => vec![norm(settled(|| query::file(&hub, a, p.clone(), Limits::default())).await.map(|(mut m, bytes)| {
                m["bytes"] = json!(hex::encode(bytes));
                m
            }))],
            Q::Diff(p) => vec![norm(settled(|| query::diff(&hub, a, p.clone(), Limits::default())).await)],
            Q::Ancestry(pairs) => vec![norm(settled(|| query::ancestry(&hub, a, query::AncestryRequest { pairs: pairs.clone() }, Limits::default())).await)],
            Q::Blame(p, limits) => {
                let limits = Limits { deadline: Duration::from_secs(120), ..*limits };
                let mut out = Vec::new();
                let mut p = p.clone();
                for _ in 0..60 {
                    let r = settled(|| query::blame(&hub, a, p.clone(), limits)).await;
                    let partial = matches!(&r, Err(Error::Api { code: "partial", .. }));
                    let next = r.as_ref().ok().and_then(|v| v["next"].as_u64());
                    out.push(norm(r));
                    match next {
                        Some(n) => p.after = Some(n as usize),
                        None if partial => {}
                        None => return out,
                    }
                }
                panic!("pagination did not finish for {q:?}, last cursor {:?}", p.after)
            }
            Q::History(p, limits) => {
                let limits = Limits { deadline: Duration::from_secs(120), ..*limits };
                let mut out = Vec::new();
                let mut p = p.clone();
                for _ in 0..60 {
                    let r = settled(|| query::history(&hub, a, p.clone(), limits)).await;
                    let next = r.as_ref().ok().and_then(|v| v["next"].as_str().map(str::to_string));
                    out.push(norm(r));
                    match next {
                        Some(n) => p.after = Some(n),
                        None => return out,
                    }
                }
                panic!("pagination did not finish for {q:?}, last cursor {:?}", p.after)
            }
        }
    })
}

pub(crate) fn all_paths(h: &Hist) -> BTreeSet<String> {
    h.files.values().flat_map(|f| f.keys().map(|k| k.trim_end_matches('/').to_string())).collect()
}

pub(crate) fn queries(rng: &mut Rng, revs: &[String], paths: &[String]) -> Vec<Q> {
    let pick = |rng: &mut Rng, v: &[String]| v[rng.below(v.len())].clone();
    let small = Limits {
        work: 12,
        ..Limits::default()
    };
    let mut out = Vec::new();
    for rev in revs {
        let n = [1, 3, 7, 50][rng.below(4)];
        out.push(Q::Log(LogParams { rev: Some(rev.clone()), n: Some(n), ..Default::default() }, Limits::default()));
        out.push(Q::Show(ShowParams { rev: Some(rev.clone()), stat: Some(rng.chance(30)), ..Default::default() }));
    }
    for _ in 0..12 {
        let rev = pick(rng, revs);
        let path = pick(rng, paths);
        let limits = if rng.chance(50) { small } else { Limits::default() };
        out.push(Q::Log(LogParams { rev: Some(rev.clone()), n: Some([2, 5, 50][rng.below(3)]), path: Some(path.clone()), ..Default::default() }, limits));
        out.push(Q::Show(ShowParams { rev: Some(rev.clone()), path: Some(path.clone()), stat: Some(false) }));
        out.push(Q::Tree(TreeParams { rev: Some(rev.clone()), path: Some(path.clone()), ..Default::default() }));
        out.push(Q::File(FileParams { rev: Some(rev.clone()), path: path.clone() }));
    }
    for dir in ["", "pub", "fin", "pub/sec", "carol-d", "pub/deep"] {
        out.push(Q::Tree(TreeParams { rev: Some(pick(rng, revs)), path: Some(dir.into()), ..Default::default() }));
    }
    for _ in 0..10 {
        let (from, to) = (pick(rng, revs), pick(rng, revs));
        let base = if rng.chance(30) { Some("from".to_string()) } else { None };
        let path = rng.chance(25).then(|| pick(rng, paths));
        out.push(Q::Diff(DiffParams { from, to: Some(to), base, path, stat: Some(rng.chance(30)) }));
    }
    let pairs: Vec<(String, String)> = (0..8).map(|_| (pick(rng, revs), pick(rng, revs))).collect();
    out.push(Q::Ancestry(pairs));
    let tiny = Limits {
        blame: query::files::BlameLimits { lines: 3, ..Default::default() },
        work: 6,
        ..Limits::default()
    };
    for _ in 0..14 {
        let rev = pick(rng, revs);
        let path = pick(rng, paths);
        let follow = Some(rng.chance(50));
        let limits = if rng.chance(40) { tiny } else { Limits::default() };
        out.push(Q::Blame(BlameParams { rev: Some(rev.clone()), path: path.clone(), follow, n: rng.chance(30).then_some(4), ..Default::default() }, limits));
        let n = Some([1, 2, 50][rng.below(3)]);
        out.push(Q::History(HistoryParams { rev: Some(rev), path: Some(path), follow, n, ..Default::default() }, limits));
    }
    out
}

// Always exercise each operation on an existing public file. Random probes
// intentionally include missing paths and revisions and may return errors.
fn compare_readable(th: &TestHub, left: (&Hist, &Ask), right: (&Hist, &Ask), rev: String, path: &str) {
    let root = root_snapshot_id().hex();
    let at = Some(rev.clone());
    let file = Some(path.to_string());
    for q in [
        Q::Log(LogParams { rev: at.clone(), ..Default::default() }, Limits::default()),
        Q::Show(ShowParams { rev: at.clone(), ..Default::default() }),
        Q::Tree(TreeParams { rev: at.clone(), path: Some("pub".into()), ..Default::default() }),
        Q::File(FileParams { rev: at.clone(), path: path.into() }),
        Q::Diff(DiffParams { from: root.clone(), to: at.clone(), ..Default::default() }),
        Q::Ancestry(vec![(root, rev)]),
        Q::Blame(BlameParams { rev: at.clone(), path: path.into(), ..Default::default() }, Limits::default()),
        Q::History(HistoryParams { rev: at, path: file, ..Default::default() }, Limits::default()),
    ] {
        let pages = run(th, left.0, left.1, &q);
        assert_eq!(pages, run(th, right.0, right.1, &q), "{q:?}");
        assert!(!pages.is_empty() && pages.iter().all(|page| !page.starts_with("error ")), "{q:?}: {pages:?}");
    }
}

#[test]
fn query_projection_equivalence() {
    let th = TestHub::start();
    for seed in seeds("VEIL_QUERY_SEED", &[101, 102, 103]) {
        let carol = 710_000 + seed as i64;
        let (policy_text, bindings) = policy(carol);
        let mut h = Hist::new(&th, &policy_text, &bindings);
        let mut rng = Rng::new(seed);
        random_history(&th, &mut h, &mut rng, 40);
        let project = h.project(&th);
        let mut paths: Vec<String> = all_paths(&h).into_iter().collect();
        paths.extend(["pub", "fin", "pub/sec", "", "missing-9f2c.txt", "fin/missing-77ab.txt", "pub/missing"].map(String::from));
        let mut compared = 0usize;
        for (who, viewer) in viewers(carol) {
            let p = projections(&th, &h, &project, &viewer);
            let copy = copy_for(&th, &h, &project, &viewer, &p);
            let view = project.view(&viewer);
            let mine: Vec<ObjectId> = p.values().copied().collect::<BTreeSet<_>>().into_iter().collect();
            let mut revs: Vec<String> = vec!["main".into(), "side".into(), "no-such-branch".into()];
            for _ in 0..6 {
                revs.push(mine[rng.below(mine.len())].hex());
            }
            revs.push(root_snapshot_id().hex());
            let hidden_real: Vec<ObjectId> = h.order.iter().copied().filter(|s| p[s] != *s).collect();
            if let Some(s) = hidden_real.first() {
                revs.push(s.hex());
            }
            let (mine_ask, copy_ask) = (ask(&th, &h, &viewer), ask(&th, &copy, &admin()));
            forget_blames(&th, &h);
            warm_up(&th, &h, &viewer);
            warm_up(&th, &copy, &admin());
            // random_history creates this file in its fourth snapshot.
            compare_readable(&th, (&h, &mine_ask), (&copy, &copy_ask), p[&h.order[3]].hex(), "pub/moved-in.txt");
            for branch in ["main", "side"] {
                let pages = |hh: &Hist, a: &Ask| -> (Vec<String>, Vec<Option<String>>) {
                    let (mut ids, mut cursors, mut after) = (Vec::new(), Vec::new(), None);
                    loop {
                        let p = LogParams { rev: Some(branch.into()), n: Some(3), after: after.clone(), ..Default::default() };
                        let v = th.rt.block_on(query::log(&hh.hub, a, p, Limits::default())).unwrap();
                        ids.extend(v["entries"].as_array().unwrap().iter().map(|e| e["snapshot_id"].as_str().unwrap().to_string()));
                        after = v["next"].as_str().map(str::to_string);
                        cursors.push(after.clone());
                        assert!(cursors.len() <= hh.order.len() + 1, "log did not finish at {after:?}");
                        if after.is_none() {
                            return (ids, cursors);
                        }
                    }
                };
                let (mine, mine_cursors) = pages(&h, &mine_ask);
                let (theirs, theirs_cursors) = pages(&copy, &copy_ask);
                assert_eq!(mine, theirs, "seed {seed}, {who}: log order of {branch}");
                assert_eq!(mine_cursors, theirs_cursors, "seed {seed}, {who}: log cursors of {branch}");
                assert_eq!(mine, model_log(&th, &copy, copy.branches[branch]), "seed {seed}, {who}: log order of {branch} against the projected graph");
            }
            let hidden_paths: Vec<String> = all_paths(&h).into_iter().filter(|k| !view.read(k) && !k.is_empty()).collect();
            for q in queries(&mut rng, &revs, &paths) {
                let (real, theirs) = (run(&th, &h, &mine_ask, &q), run(&th, &copy, &copy_ask, &q));
                assert_eq!(real, theirs, "seed {seed}, {who}: {q:?}");
                compared += real.len();
                for a in &real {
                    for k in &hidden_paths {
                        if !paths.iter().any(|r| view.read(r) && r.starts_with(k.as_str())) {
                            assert!(!a.contains(&format!("\"{k}\"")), "seed {seed}, {who}: hidden path {k} in {a}");
                        }
                    }
                    for s in &hidden_real {
                        assert!(!a.contains(&s.hex()), "seed {seed}, {who}: real id {} in {a}", s.short());
                    }
                }
            }
        }
        println!("seed {seed}: {} changes, {compared} answers compared", h.order.len());
    }
}

#[test]
fn query_graph_matches_direct_walks() {
    let th = TestHub::start();
    for seed in seeds("VEIL_QUERY_SEED", &[201, 202]) {
        let (policy_text, bindings) = policy(1);
        let mut h = Hist::new(&th, &policy_text, &bindings);
        let mut rng = Rng::new(seed);
        let root = root_snapshot_id();
        let mut tips: Vec<ObjectId> = vec![root];
        let mut stamps: HashMap<ObjectId, i64> = HashMap::from([(root, 0)]);
        let mut ts = 1_700_000_000_000i64;
        for i in 0..700usize {
            let b = if rng.chance(85) { 0 } else { rng.below(tips.len()) };
            if tips.len() < 4 && rng.chance(3) {
                tips.push(tips[rng.below(tips.len())]);
            }
            let mut parents = vec![tips[b]];
            if rng.chance(4) {
                let o = tips[rng.below(tips.len())];
                if !parents.contains(&o) {
                    parents.push(o);
                }
            }
            ts += 1000;
            let stamp = match rng.below(100) {
                0..=3 => 9_000_000_000_000 + i as i64,
                4..=6 => 1_000 + i as i64,
                _ => ts,
            };
            let mut files = h.files[&parents[0]].clone();
            files.insert(format!("pub/f{}.txt", rng.below(20)), format!("{i}\n").into_bytes());
            let mut change = [0u8; 16];
            change[..8].copy_from_slice(&rng.next().to_le_bytes());
            let id = h.commit(&th, &parents, files, change, stamp, None);
            stamps.insert(id, stamp);
            tips[b] = id;
        }
        for (i, t) in tips.iter().enumerate() {
            h.set_branch(&th, if i == 0 { "main" } else { ["s1", "s2", "s3"][i - 1] }, *t);
        }
        let project = h.project(&th);
        th.rt.block_on(query::graph::extend(&h.hub, &project, &admin(), &tips)).unwrap();
        let anc = |x: ObjectId| -> HashSet<ObjectId> {
            let mut seen = HashSet::new();
            let mut stack = vec![x];
            while let Some(y) = stack.pop() {
                if seen.insert(y) {
                    stack.extend(h.parents[&y].iter().copied());
                }
            }
            seen
        };
        let all: Vec<ObjectId> = h.order.clone();
        let mut pairs: Vec<(ObjectId, ObjectId)> = (0..80).map(|_| (all[rng.below(all.len())], all[rng.below(all.len())])).collect();
        for a in &tips {
            for b in &tips {
                pairs.push((*a, *b));
            }
        }
        let mut want = Vec::new();
        for (a, b) in &pairs {
            let (aa, ab) = (anc(*a), anc(*b));
            let common: Vec<ObjectId> = aa.intersection(&ab).copied().collect();
            let mut best: Vec<ObjectId> = common.iter().copied().filter(|c| !common.iter().any(|d| d != c && anc(*d).contains(c))).collect();
            best.sort();
            want.push((ab.contains(a), best));
        }
        let (hub, pid, pairs2) = (h.hub.clone(), h.id, pairs.clone());
        let (got, work) = th
            .rt
            .block_on(query::graph::blocking(&hub, pid, move |cx| {
                let g = query::graph::G::new(cx, "admin", None);
                let mut out = Vec::new();
                for (a, b) in &pairs2 {
                    out.push((g.is_ancestor(*a, *b)?, g.merge_bases(*a, *b)?));
                }
                Ok((out, g.work()))
            }))
            .unwrap();
        for ((pair, w), g) in pairs.iter().zip(&want).zip(&got) {
            assert_eq!(w, g, "seed {seed}: {} {}", pair.0.short(), pair.1.short());
        }
        let reach = anc(tips[0]);
        let mut gens: HashMap<ObjectId, i64> = HashMap::from([(root, 0)]);
        for x in &h.order {
            let g = h.parents[x].iter().map(|p| gens[p] + 1).max().unwrap_or(0).max(stamps[x].clamp(0, i64::MAX / 4));
            gens.insert(*x, g);
        }
        let mut sorted: Vec<(i64, ObjectId)> = reach.iter().map(|x| (gens[x], *x)).collect();
        sorted.sort_by(|a, b| b.cmp(a));
        let order: Vec<String> = sorted.iter().map(|(_, x)| x.hex()).collect();
        let at: HashMap<&str, usize> = order.iter().enumerate().map(|(i, x)| (x.as_str(), i)).collect();
        for x in &reach {
            for p in &h.parents[x] {
                assert!(at[x.hex().as_str()] < at[p.hex().as_str()], "seed {seed}: a parent before its child");
            }
        }
        let a = ask(&th, &h, &admin());
        let mut logged = Vec::new();
        let mut after = None;
        loop {
            let v = th.rt.block_on(query::log(&h.hub, &a, LogParams { n: Some(97), after: after.clone(), ..Default::default() }, Limits::default())).unwrap();
            logged.extend(v["entries"].as_array().unwrap().iter().map(|e| e["snapshot_id"].as_str().unwrap().to_string()));
            match v["next"].as_str() {
                Some(n) => after = Some(n.to_string()),
                None => break,
            }
        }
        assert_eq!(logged, order, "seed {seed}: log order");
        println!("seed {seed}: {} snapshots, {} pairs, {work} rows read", h.order.len(), pairs.len());
    }
}

pub(crate) fn model_log(th: &TestHub, copy: &Hist, tip: ObjectId) -> Vec<String> {
    let (hub, id) = (copy.hub.clone(), copy.id);
    th.rt
        .block_on(veil_server::sync::blocking(&hub, id, move |src| {
            let mut snaps: HashMap<ObjectId, (i64, Vec<ObjectId>)> = HashMap::new();
            let mut stack = vec![tip];
            while let Some(x) = stack.pop() {
                if snaps.contains_key(&x) {
                    continue;
                }
                let s = src.snapshot(&x)?;
                stack.extend(s.parents.iter().copied());
                snaps.insert(x, (s.timestamp, s.parents.clone()));
            }
            let mut gens: HashMap<ObjectId, i64> = HashMap::new();
            let mut order: Vec<ObjectId> = snaps.keys().copied().collect();
            while gens.len() < snaps.len() {
                for x in &order {
                    if gens.contains_key(x) {
                        continue;
                    }
                    let (ts, ps) = &snaps[x];
                    if ps.iter().all(|p| gens.contains_key(p)) {
                        let g = ps.iter().map(|p| gens[p] + 1).max().unwrap_or(0).max((*ts).clamp(0, i64::MAX / 4));
                        gens.insert(*x, g);
                    }
                }
            }
            order.sort_by(|a, b| (gens[b], *b).cmp(&(gens[a], *a)));
            Ok(order.iter().map(|x| x.hex()).collect())
        }))
        .unwrap()
}

#[test]
fn query_work_ignores_hidden_content() {
    let th = TestHub::start();
    let (policy_text, bindings) = policy(1);
    let mut rng = Rng::new(7);
    let mut a = Hist::new(&th, &policy_text, &bindings);
    let mut b = Hist::new(&th, &policy_text, &bindings);
    let root = root_snapshot_id();
    let (mut ta, mut tb) = (root, root);
    let mut files = Files::new();
    let mut hidden = Files::new();
    for i in 0..30u8 {
        for j in 0..(i % 4) {
            hidden.insert(format!("fin/extra-{i}-{j}.txt"), text(&mut rng, "extra", 40));
            let mut fb = files.clone();
            fb.extend(hidden.clone());
            tb = b.commit(&th, &[tb], fb, [200 + j; 16], 9_000_000_000_000 + i64::from(i), None);
        }
        files.insert(format!("pub/f{}.txt", i % 7), text_lines(&mut rng, i));
        files.insert("fin/base.txt".into(), b"hidden in both\n".to_vec());
        let ts = 1_700_000_000_000 + i64::from(i) * 1000;
        ta = a.commit(&th, &[ta], files.clone(), [i; 16], ts, None);
        let mut fb = files.clone();
        fb.extend(hidden.clone());
        tb = b.commit(&th, &[tb], fb, [i; 16], ts, None);
    }
    a.set_branch(&th, "main", ta);
    b.set_branch(&th, "main", tb);
    for (who, viewer) in [("anyone on Earth", Viewer::default()), ("a dev", viewers(1)[1].1.clone())] {
        let (aa, ab) = (ask(&th, &a, &viewer), ask(&th, &b, &viewer));
        warm_up(&th, &a, &viewer);
        warm_up(&th, &b, &viewer);
        let tip = th.rt.block_on(query::resolve(&a.hub, &aa, "main", Instant::now() + Duration::from_secs(60))).unwrap();
        assert_eq!(tip, th.rt.block_on(query::resolve(&b.hub, &ab, "main", Instant::now() + Duration::from_secs(60))).unwrap());
        compare_readable(&th, (&a, &aa), (&b, &ab), "main".into(), "pub/f1.txt");
        let revs = vec!["main".to_string(), tip.hex()];
        let paths: Vec<String> = ["pub/f1.txt", "pub", "fin", "fin/extra-3-0.txt", ""].map(String::from).to_vec();
        for q in queries(&mut rng, &revs, &paths) {
            let (x, y) = (run(&th, &a, &aa, &q), run(&th, &b, &ab, &q));
            assert_eq!(x, y, "{who}: {q:?}");
        }
    }
}

fn text_lines(rng: &mut Rng, i: u8) -> Vec<u8> {
    format!("version {i}\n{}", String::from_utf8(text(rng, "body", 5)).unwrap()).into_bytes()
}
