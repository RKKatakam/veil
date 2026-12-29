
use std::collections::{BTreeSet, HashMap};

use serde_json::Value;
use veil_core::{blame::map_lines, hub::access::View, ObjectId};
use veil_server::{
    error::Error,
    perm::Viewer,
    query::{self, Ask, BlameParams, HistoryParams, Limits},
    sync::root_snapshot_id,
};

use crate::{
    derived::{copy_for, policy, projections, random_history, viewers, Files, Hist, Rng},
    query::{admin, ask, model_log, seeds, warm_up},
    support::*,
};

struct Model {
    parents: HashMap<ObjectId, Vec<ObjectId>>,
    files: HashMap<ObjectId, Files>,
}

fn model(h: &Hist, p: &HashMap<ObjectId, ObjectId>, view: &View) -> Model {
    let root = root_snapshot_id();
    let mut m = Model {
        parents: HashMap::from([(root, Vec::new())]),
        files: HashMap::from([(root, Files::new())]),
    };
    for s in &h.order {
        let ps = &h.parents[s];
        if ps.first().is_some_and(|p0| p[p0] == p[s]) {
            continue; // collapsed into its first parent
        }
        let mut parents = Vec::new();
        for q in ps {
            if !parents.contains(&p[q]) {
                parents.push(p[q]);
            }
        }
        let files: Files = h.files[s].iter().filter(|(k, _)| !k.ends_with('/') && view.read(k)).map(|(k, v)| (k.clone(), v.clone())).collect();
        m.parents.insert(p[s], parents);
        m.files.insert(p[s], files);
    }
    m
}

type Origins = Vec<(String, String, u32)>;

fn model_blame(m: &Model, x: ObjectId, path: &str, memo: &mut HashMap<(ObjectId, String), Origins>) -> Origins {
    if let Some(o) = memo.get(&(x, path.to_string())) {
        return o.clone();
    }
    let v = &m.files[&x][path];
    let n = veil_core::blame::line_ranges(v).len();
    let mut out: Vec<Option<(String, String, u32)>> = vec![None; n];
    for q in &m.parents[&x] {
        let Some(vq) = m.files[q].get(path) else { continue };
        let map: Vec<Option<u32>> = if vq == v { (0..n as u32).map(Some).collect() } else { map_lines(vq, v, n).0 };
        let above = model_blame(m, *q, path, memo);
        for i in 0..n {
            if out[i].is_none() {
                if let Some(j) = map[i] {
                    out[i] = Some(above[j as usize].clone());
                }
            }
        }
    }
    let o: Origins = out.into_iter().enumerate().map(|(i, o)| o.unwrap_or_else(|| (x.hex(), path.to_string(), i as u32 + 1))).collect();
    memo.insert((x, path.to_string()), o.clone());
    o
}

fn model_history(m: &Model, x: ObjectId, path: &str) -> BTreeSet<ObjectId> {
    let intro = |mut x: ObjectId| loop {
        let ps = &m.parents[&x];
        match ps.first() {
            None => return m.files[&x].contains_key(path).then_some(x),
            Some(p0) if m.files[&x].get(path) != m.files[p0].get(path) => return Some(x),
            Some(p0) => x = *p0,
        }
    };
    let mut out = BTreeSet::new();
    let mut stack: Vec<ObjectId> = intro(x).into_iter().collect();
    while let Some(v) = stack.pop() {
        if out.insert(v) {
            stack.extend(m.parents[&v].iter().filter_map(|q| intro(*q)));
        }
    }
    out
}

fn blame_all(th: &TestHub, h: &Hist, a: &Ask, rev: &str, path: &str, follow: bool, limits: Limits) -> Result<(Origins, Vec<Value>), String> {
    let mut out = Vec::new();
    let mut pages = Vec::new();
    let mut after = None;
    for _ in 0..1000 {
        let q = BlameParams { rev: Some(rev.into()), path: path.into(), follow: Some(follow), after, ..Default::default() };
        match th.rt.block_on(query::blame(&h.hub, a, q, limits)) {
            Ok(v) => {
                for l in v["lines"].as_array().unwrap() {
                    out.push((l["snapshot"].as_str().unwrap().to_string(), l["path"].as_str().unwrap().to_string(), l["origin_line"].as_u64().unwrap() as u32));
                }
                after = v["next"].as_u64().map(|n| n as usize);
                pages.push(v);
                if after.is_none() {
                    return Ok((out, pages));
                }
            }
            Err(Error::Api { code: "partial" | "deadline" | "warming", .. }) => continue,
            Err(Error::Api { status, code, message }) => return Err(format!("{status} {code} {message}")),
            Err(e) => panic!("internal error: {e:?}"),
        }
    }
    panic!("a blame that never finished");
}

fn history_all(th: &TestHub, h: &Hist, a: &Ask, rev: &str, path: &str, follow: bool, n: usize) -> Result<Vec<(String, String, String)>, String> {
    let mut out = Vec::new();
    let mut after = None;
    for _ in 0..1000 {
        let q = HistoryParams { rev: Some(rev.into()), path: Some(path.into()), follow: Some(follow), n: Some(n), after: after.clone() };
        match th.rt.block_on(query::history(&h.hub, a, q, Limits::default())) {
            Err(Error::Api { code: "deadline" | "warming", .. }) => continue,
            Ok(v) => {
                for e in v["entries"].as_array().unwrap() {
                    out.push((e["snapshot_id"].as_str().unwrap().to_string(), e["path"].as_str().unwrap().to_string(), e["status"].as_str().unwrap().to_string()));
                }
                after = v["next"].as_str().map(str::to_string);
                if after.is_none() {
                    return Ok(out);
                }
            }
            Err(Error::Api { status, code, message }) => return Err(format!("{status} {code} {message}")),
            Err(e) => panic!("internal error: {e:?}"),
        }
    }
    panic!("a history that never ended");
}

#[test]
fn blame_and_history_match_the_projected_files() {
    let th = TestHub::start();
    for seed in seeds("VEIL_QUERY_SEED", &[301, 302, 303]) {
        let carol = 720_000 + seed as i64;
        let (policy_text, bindings) = policy(carol);
        let mut h = Hist::new(&th, &policy_text, &bindings);
        let mut rng = Rng::new(seed);
        random_history(&th, &mut h, &mut rng, 50);
        let project = h.project(&th);
        let all: BTreeSet<String> = h.files.values().flat_map(|f| f.keys().filter(|k| !k.ends_with('/')).cloned()).collect();
        let (mut blamed, mut listed) = (0usize, 0usize);
        for (who, viewer) in viewers(carol).into_iter().chain([("admin", admin())]) {
            let p = projections(&th, &h, &project, &viewer);
            let view = project.view(&viewer);
            let m = model(&h, &p, &view);
            let copy = copy_for(&th, &h, &project, &viewer, &p);
            let a = ask(&th, &h, &viewer);
            warm_up(&th, &h, &viewer);
            let mut revs: Vec<(String, ObjectId)> = h.branches.iter().map(|(b, t)| (b.clone(), p[t])).collect();
            let mine: Vec<ObjectId> = m.parents.keys().copied().filter(|x| *x != root_snapshot_id()).collect::<BTreeSet<_>>().into_iter().collect();
            for _ in 0..3 {
                let x = mine[rng.below(mine.len())];
                revs.push((x.hex(), x));
            }
            let missing = blame_all(&th, &h, &a, "main", "pub/no-such-file-6f1.txt", false, Limits::default()).unwrap_err();
            let missing_h = history_all(&th, &h, &a, "main", "pub/no-such-file-6f1.txt", false, 5).unwrap_err();
            for (rev, x) in &revs {
                let order: Vec<ObjectId> = model_log(&th, &copy, *x).iter().map(|s| ObjectId::from_hex(s).unwrap()).collect();
                let mut memo = HashMap::new();
                for path in &all {
                    let readable = view.read(path);
                    let got = blame_all(&th, &h, &a, rev, path, false, Limits::default());
                    match m.files[x].get(path) {
                        Some(_) if readable => {
                            let (lines, _) = got.unwrap_or_else(|e| panic!("seed {seed}, {who}: blame {path}@{rev}: {e}"));
                            assert_eq!(lines, model_blame(&m, *x, path, &mut memo), "seed {seed}, {who}: blame {path}@{rev}");
                            blamed += 1;
                        }
                        _ => assert_eq!(got.unwrap_err(), missing, "seed {seed}, {who}: hidden or absent {path}@{rev}"),
                    }
                    let got = history_all(&th, &h, &a, rev, path, false, 2);
                    let want = model_history(&m, *x, path);
                    if want.is_empty() {
                        assert_eq!(got.unwrap_err(), missing_h, "seed {seed}, {who}: history of {path}@{rev}");
                        continue;
                    }
                    let got = got.unwrap_or_else(|e| panic!("seed {seed}, {who}: history {path}@{rev}: {e}"));
                    let want: Vec<String> = order.iter().filter(|s| want.contains(s)).map(|s| s.hex()).collect();
                    assert_eq!(got.iter().map(|e| e.0.clone()).collect::<Vec<_>>(), want, "seed {seed}, {who}: history {path}@{rev}");
                    for (s, p, status) in &got {
                        assert_eq!(p, path);
                        let s = ObjectId::from_hex(s).unwrap();
                        let before = m.parents[&s].first().and_then(|p0| m.files[p0].get(path));
                        let want = match (before, m.files[&s].get(path)) {
                            (None, _) => "added",
                            (_, None) => "deleted",
                            _ => "modified",
                        };
                        assert_eq!(status, want, "seed {seed}, {who}: {path}@{}", s.short());
                    }
                    listed += got.len();
                }
            }
        }
        assert!(blamed > 100 && listed > 300, "seed {seed}: only {blamed} blames and {listed} history entries checked");
        println!("seed {seed}: {blamed} blames and {listed} history entries checked against the model");
    }
}

fn lines(tag: &str, n: usize) -> Vec<u8> {
    (0..n).map(|i| format!("{tag} {i}\n")).collect::<String>().into_bytes()
}

#[test]
fn blame_and_history_cut_at_the_boundary() {
    let th = TestHub::start();
    let (policy_text, bindings) = policy(1);
    let mut h = Hist::new(&th, &policy_text, &bindings);
    let mut f = Files::new();
    let mut ts = 1_700_000_000_000i64;
    let mut commit = |h: &mut Hist, f: &Files, parents: &[ObjectId], n: u8| {
        ts += 1000;
        h.commit(&th, parents, f.clone(), [n; 16], ts, None)
    };
    f.insert("fin/core.txt".into(), lines("core", 8));
    f.insert("pub/old.txt".into(), lines("old", 4));
    let c1 = commit(&mut h, &f, &[root_snapshot_id()], 1);
    let mut core = lines("core", 8);
    core.extend(b"core edit\n");
    f.insert("fin/core.txt".into(), core.clone());
    let c2 = commit(&mut h, &f, &[c1], 2);
    f.remove("fin/core.txt");
    core.extend(b"moved out\n");
    f.insert("pub/pay.txt".into(), core.clone());
    let c3 = commit(&mut h, &f, &[c2], 3);
    let mut pay = core.clone();
    pay.extend(b"pay edit\n");
    f.insert("pub/pay.txt".into(), pay);
    let c4 = commit(&mut h, &f, &[c3], 4);
    let old = f.remove("pub/old.txt").unwrap();
    f.insert("fin/old.txt".into(), old);
    let c5 = commit(&mut h, &f, &[c4], 5);
    h.set_branch(&th, "main", c5);
    let project = h.project(&th);
    let finance = viewers(1)[3].1.clone();
    for (who, viewer, reads_fin) in [("anyone on Earth", Viewer::default(), false), ("finance", finance, true), ("admin", admin(), true)] {
        let p = projections(&th, &h, &project, &viewer);
        let a = ask(&th, &h, &viewer);
        warm_up(&th, &h, &viewer);
        let (c1, c2, c3, c4, c5) = (p[&c1].hex(), p[&c2].hex(), p[&c3].hex(), p[&c4].hex(), p[&c5].hex());
        let (blame, pages) = blame_all(&th, &h, &a, "main", "pub/pay.txt", true, Limits::default()).unwrap();
        let history = history_all(&th, &h, &a, "main", "pub/pay.txt", true, 50).unwrap();
        let moved_in = history_all(&th, &h, &a, &c5, "pub/old.txt", true, 50).unwrap();
        if reads_fin {
            assert_eq!(blame[0], (c1.clone(), "fin/core.txt".into(), 1), "{who}");
            assert_eq!(blame[8], (c2.clone(), "fin/core.txt".into(), 9), "{who}");
            assert_eq!(blame[9], (c3.clone(), "pub/pay.txt".into(), 10), "{who}");
            assert_eq!(blame[10], (c4.clone(), "pub/pay.txt".into(), 11), "{who}");
            let want: Vec<(String, String, String)> = vec![
                (c4.clone(), "pub/pay.txt".into(), "modified".into()),
                (c3.clone(), "pub/pay.txt".into(), "renamed".into()),
                (c2.clone(), "fin/core.txt".into(), "modified".into()),
                (c1.clone(), "fin/core.txt".into(), "added".into()),
            ];
            assert_eq!(history, want, "{who}");
            let into = history_all(&th, &h, &a, "main", "fin/old.txt", true, 50).unwrap();
            assert_eq!(into, vec![(c5.clone(), "fin/old.txt".into(), "renamed".into()), (c1.clone(), "pub/old.txt".into(), "added".into())], "{who}");
        } else {
            for (i, line) in blame[..10].iter().enumerate() {
                assert_eq!(*line, (c3.clone(), "pub/pay.txt".into(), i as u32 + 1), "{who}: {blame:?}");
            }
            assert_eq!(blame[10], (c4.clone(), "pub/pay.txt".into(), 11));
            assert_eq!(history, vec![(c4.clone(), "pub/pay.txt".into(), "modified".into()), (c3.clone(), "pub/pay.txt".into(), "added".into())], "{who}");
            assert_eq!(c1, c2);
            let text: String = pages.iter().map(|v| v.to_string()).collect::<String>() + &format!("{history:?}{moved_in:?}");
            assert!(!text.contains("fin/"), "{who}: a hidden path in {text}");
            assert!(!text.contains(&h.order[1].hex()), "{who}: a hidden change in {text}");
        }
        assert_eq!(moved_in[0], (c5.clone(), "pub/old.txt".into(), "deleted".into()), "{who}");
        assert_eq!(moved_in[1], (c1.clone(), "pub/old.txt".into(), "added".into()), "{who}");
    }
}
