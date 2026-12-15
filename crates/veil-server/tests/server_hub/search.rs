
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

use serde_json::Value;
use veil_core::ObjectId;
use veil_server::{
    error::Error,
    perm::Viewer,
    query::{self, Ask},
    search::{self, index, GrepParams, Limits, SearchParams},
    sync::root_snapshot_id,
};

use crate::{
    derived::{copy_for, policy, projections, random_history, text, viewers, Files, Hist, Rng},
    support::*,
};

fn seeds(default: &[u64]) -> Vec<u64> {
    match std::env::var("VEIL_SEARCH_SEED").ok().and_then(|s| s.parse::<u64>().ok()) {
        Some(s) => (s..s + default.len() as u64).collect(),
        None => default.to_vec(),
    }
}

fn admin() -> Viewer {
    Viewer {
        admin: true,
        ..Viewer::default()
    }
}

fn ask(th: &TestHub, h: &Hist, viewer: &Viewer) -> Ask {
    Ask {
        project: h.project(th),
        viewer: viewer.clone(),
        policy_version: 1,
    }
}

fn warm_up(th: &TestHub, h: &Hist, viewer: &Viewer) {
    let tips: Vec<ObjectId> = h.branches.values().copied().collect();
    th.rt.block_on(query::graph::ensure(&h.hub, &h.project(th), viewer, &tips, None)).unwrap();
}

fn index(th: &TestHub, h: &Hist) -> index::Stats {
    h.derive(th);
    th.rt.block_on(index::update(&h.hub, h.id, None)).unwrap()
}

fn norm(r: veil_server::error::Result<Value>) -> String {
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
enum S {
    Search(SearchParams, Limits),
    Grep(GrepParams, Limits),
}

fn run(th: &TestHub, h: &Hist, a: &Ask, q: &S) -> Vec<String> {
    let hub = h.hub.clone();
    th.rt.block_on(async {
        let mut out = Vec::new();
        let mut q = q.clone();
        for _ in 0..40 {
            let r = match &q {
                S::Search(p, l) => search::search(&hub, a, p.clone(), *l).await,
                S::Grep(p, l) => search::grep(&hub, a, p.clone(), *l).await,
            };
            let next = r.as_ref().ok().and_then(|v| v["next"].as_str().map(str::to_string));
            out.push(norm(r));
            match (next, &mut q) {
                (Some(n), S::Search(p, _)) => p.after = Some(n),
                (Some(n), S::Grep(p, _)) => p.after = Some(n),
                (None, _) => break,
            }
        }
        out
    })
}

fn vocabulary(h: &Hist) -> Vec<String> {
    let mut out = BTreeSet::new();
    for files in h.files.values() {
        for (p, c) in files {
            out.extend(p.split('/').filter(|s| !s.is_empty()).map(str::to_string));
            for w in String::from_utf8_lossy(c).split_whitespace() {
                out.insert(w.to_string());
                out.extend(w.split('/').filter(|s| s.len() > 1).map(str::to_string));
            }
        }
    }
    out.into_iter().collect()
}

fn small() -> Limits {
    Limits {
        confirm_files: 3,
        confirm_bytes: 600,
        names: 4,
        grep_files: 2,
        grep_bytes: 500,
        grep_lines: 2,
        lines: 1,
        ..Limits::default()
    }
}

fn queries(rng: &mut Rng, words: &[String], revs: &[String], ids: &[String]) -> Vec<S> {
    let pick = |rng: &mut Rng, v: &[String]| v[rng.below(v.len())].clone();
    let dirs = ["", "pub", "fin", "pub/sec", "carol-d", "pub/deep", "missing-dir"];
    let mut out = Vec::new();
    for i in 0..36 {
        let mut q = pick(rng, words);
        if rng.chance(35) {
            q = format!("{q} {}", pick(rng, words));
        }
        if rng.chance(10) {
            q = ["line", "edit", "e", "li", "txt"][rng.below(5)].to_string();
        }
        let p = SearchParams {
            q: Some(q),
            rev: Some(if rng.chance(80) { pick(rng, revs) } else { pick(rng, ids) }),
            kind: if i % 3 == 0 { Some("path".into()) } else { None },
            path: rng.chance(30).then(|| dirs[rng.below(dirs.len())].to_string()),
            lang: rng.chance(5).then(|| "markdown".to_string()),
            n: Some([1, 2, 5, 20][rng.below(4)]),
            after: None,
        };
        out.push(S::Search(p, if rng.chance(40) { small() } else { Limits::default() }));
    }
    let patterns = ["line [0-9]+ 7", "edit", "(?i)MOVED", "twin|shared", "f[0-9]+-", "one more", "^pub", "source edited$"];
    for _ in 0..20 {
        let pattern = if rng.chance(40) { regex::escape(&pick(rng, words)) } else { patterns[rng.below(patterns.len())].to_string() };
        let rev = if rng.chance(60) { pick(rng, revs) } else { pick(rng, ids) };
        let p = GrepParams {
            pattern,
            rev: Some(rev),
            i: Some(rng.chance(30)),
            path: rng.chance(30).then(|| dirs[rng.below(dirs.len())].to_string()),
            n: Some([1, 2, 100][rng.below(3)]),
            after: None,
        };
        out.push(S::Grep(p, if rng.chance(40) { small() } else { Limits::default() }));
    }
    out
}

fn without_echo(a: &str) -> String {
    match serde_json::from_str::<Value>(a) {
        Ok(mut v) => {
            v.as_object_mut().unwrap().remove("query");
            v.as_object_mut().unwrap().remove("pattern");
            v.to_string()
        }
        Err(_) => a.to_string(),
    }
}

fn all_paths(h: &Hist) -> BTreeSet<String> {
    h.files.values().flat_map(|f| f.keys().map(|k| k.trim_end_matches('/').to_string())).collect()
}

#[test]
fn search_projection_equivalence() {
    let th = TestHub::start();
    for seed in seeds(&[301, 302, 303]) {
        let carol = 730_000 + seed as i64;
        let (policy_text, bindings) = policy(carol);
        let mut h = Hist::new(&th, &policy_text, &bindings);
        let mut rng = Rng::new(seed);
        random_history(&th, &mut h, &mut rng, 40);
        index(&th, &h);
        let project = h.project(&th);
        let words = vocabulary(&h);
        let mut compared = 0usize;
        let mut found = 0usize;
        for (who, viewer) in viewers(carol) {
            let p = projections(&th, &h, &project, &viewer);
            let copy = copy_for(&th, &h, &project, &viewer, &p);
            index(&th, &copy);
            warm_up(&th, &h, &viewer);
            warm_up(&th, &copy, &admin());
            let view = project.view(&viewer);
            let mine: Vec<String> = p.values().map(|i| i.hex()).collect::<BTreeSet<_>>().into_iter().collect();
            let mut ids: Vec<String> = (0..4).map(|_| mine[rng.below(mine.len())].clone()).collect();
            ids.push(root_snapshot_id().hex());
            if let Some(s) = h.order.iter().find(|s| p[*s] != **s) {
                ids.push(s.hex());
            }
            let revs: Vec<String> = ["main", "side", "main", "side", "no-such-branch"].map(String::from).to_vec();
            let (mine_ask, copy_ask) = (ask(&th, &h, &viewer), ask(&th, &copy, &admin()));
            let hidden: Vec<String> = all_paths(&h).into_iter().filter(|k| !k.is_empty() && !view.read(k)).collect();
            let readable: Vec<String> = all_paths(&h).into_iter().filter(|k| view.read(k)).collect();
            for q in queries(&mut rng, &words, &revs, &ids) {
                let (real, theirs) = (run(&th, &h, &mine_ask, &q), run(&th, &copy, &copy_ask, &q));
                assert_eq!(real, theirs, "seed {seed}, {who}: {q:?}");
                compared += real.len();
                found += real.iter().filter(|a| a.contains("\"path\":")).count();
                for a in &real {
                    let a = &without_echo(a);
                    for k in &hidden {
                        if !readable.iter().any(|r| r.starts_with(k.as_str())) {
                            assert!(!a.contains(&format!("\"{k}\"")), "seed {seed}, {who}: hidden path {k} in {a}");
                        }
                    }
                }
            }
        }
        println!("seed {seed}: {} changes, {compared} answers compared, {found} with hits", h.order.len());
        assert!(found > 50, "the harness finds things");
    }
}

#[test]
fn search_work_ignores_hidden_content() {
    let th = TestHub::start();
    let (policy_text, bindings) = policy(1);
    let mut rng = Rng::new(9);
    let mut a = Hist::new(&th, &policy_text, &bindings);
    let mut b = Hist::new(&th, &policy_text, &bindings);
    let root = root_snapshot_id();
    let (mut ta, mut tb) = (root, root);
    let mut files = Files::new();
    let mut hidden = Files::new();
    let words = ["alpha", "beta", "gamma", "delta", "handler", "pub", "fin"];
    for i in 0..24u8 {
        for j in 0..(i % 3) {
            let flood: String = (0..200).map(|k| format!("{} {} pub/f{k}.txt\n", words[k % words.len()], words[(k + j as usize) % words.len()])).collect();
            hidden.insert(format!("fin/flood-{i}-{j}.txt"), flood.into_bytes());
            hidden.insert(format!("fin/handler-{i}-{j}.rs"), b"alpha handler\n".to_vec());
            let mut fb = files.clone();
            fb.extend(hidden.clone());
            tb = b.commit(&th, &[tb], fb, [100 + j; 16], 9_000_000_000_000 + i64::from(i), None);
        }
        let w = words[i as usize % words.len()];
        files.insert(format!("pub/f{}.txt", i % 5), format!("{w} line {i}\n{}", String::from_utf8(text(&mut rng, w, 4)).unwrap()).into_bytes());
        files.insert("fin/base.txt".into(), b"alpha hidden in both\n".to_vec());
        let ts = 1_700_000_000_000 + i64::from(i) * 1000;
        ta = a.commit(&th, &[ta], files.clone(), [i; 16], ts, None);
        let mut fb = files.clone();
        fb.extend(hidden.clone());
        tb = b.commit(&th, &[tb], fb, [i; 16], ts, None);
    }
    a.set_branch(&th, "main", ta);
    b.set_branch(&th, "main", tb);
    index(&th, &a);
    index(&th, &b);
    for (who, viewer) in [("anyone on Earth", Viewer::default()), ("a dev", viewers(1)[1].1.clone())] {
        let (aa, ab) = (ask(&th, &a, &viewer), ask(&th, &b, &viewer));
        warm_up(&th, &a, &viewer);
        warm_up(&th, &b, &viewer);
        let tip = th.rt.block_on(query::resolve(&a.hub, &aa, "main", Instant::now() + Duration::from_secs(60))).unwrap();
        let vocab: Vec<String> = words.iter().map(|w| w.to_string()).collect();
        let mut n = 0;
        for q in queries(&mut rng, &vocab, &["main".to_string()], &[tip.hex()]) {
            let (x, y) = (run(&th, &a, &aa, &q), run(&th, &b, &ab, &q));
            assert_eq!(x, y, "{who}: {q:?}");
            n += x.iter().filter(|r| r.contains("\"path\":")).count();
        }
        assert!(n > 5, "{who}: some hits");
    }
}

