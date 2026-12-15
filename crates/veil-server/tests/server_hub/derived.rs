
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    sync::Arc,
    time::{Duration, Instant},
};

use veil_core::{
    hub::{access::View, project::Projector},
    object::{EntryKind, Object, Snapshot, Text, Tree, TreeEntry},
    ChangeId, ObjectId,
};
use veil_server::{
    derive::{self, changes::Changed, view::Reader},
    perm::{Binding, Project as PermProject, Viewer},
    sync::{self, root_snapshot_id},
    Hub,
};

use crate::support::*;

pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1)
    }
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
}

fn seeds(default: &[u64]) -> Vec<u64> {
    match std::env::var("VEIL_DERIVE_SEED").ok().and_then(|s| s.parse::<u64>().ok()) {
        Some(s) => vec![s],
        None => default.to_vec(),
    }
}

pub async fn again<T, F, Fut>(f: F) -> T
where
    F: Fn() -> Fut,
    Fut: std::future::Future<Output = Result<T, sqlx::Error>>,
{
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match f().await {
            Ok(v) => return v,
            Err(e) => {
                let e = veil_server::error::Error::from(e);
                assert!(e.is_retryable() && Instant::now() < deadline, "{e:?}");
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

pub type Files = BTreeMap<String, Vec<u8>>;

pub struct Hist {
    pub hub: Arc<Hub>,
    pub id: i64,
    pub name: String,
    pub files: HashMap<ObjectId, Files>,
    pub parents: HashMap<ObjectId, Vec<ObjectId>>,
    pub order: Vec<ObjectId>,
    pub branches: BTreeMap<String, ObjectId>,
    pub stored: HashSet<ObjectId>,
}

pub(crate) fn build_tree(files: &Files, out: &mut Vec<(ObjectId, Vec<u8>)>) -> ObjectId {
    let mut here: BTreeMap<String, TreeEntry> = BTreeMap::new();
    let mut sub: BTreeMap<String, Files> = BTreeMap::new();
    for (p, c) in files {
        if p.is_empty() {
            continue;
        }
        match p.split_once('/') {
            Some((d, rest)) => {
                sub.entry(d.to_string()).or_default().insert(rest.to_string(), c.clone());
            }
            None => {
                let raw = Object::Blob(c.clone()).encode();
                let id = ObjectId::hash(&raw);
                out.push((id, raw));
                here.insert(p.clone(), entry(p, EntryKind::File, id, c.len() as u64));
            }
        }
    }
    for (d, m) in sub {
        let id = build_tree(&m, out);
        here.insert(d.clone(), entry(&d, EntryKind::Dir, id, 0));
    }
    let raw = Object::Tree(Tree {
        entries: here.into_values().collect(),
    })
    .encode();
    let id = ObjectId::hash(&raw);
    out.push((id, raw));
    id
}

fn entry(name: &str, kind: EntryKind, id: ObjectId, size: u64) -> TreeEntry {
    TreeEntry {
        name: name.to_string(),
        kind,
        id,
        size,
        executable: false,
        visibility: Default::default(),
    }
}

impl Hist {
    pub fn new(th: &TestHub, policy: &str, bindings: &BTreeMap<String, Binding>) -> Hist {
        let hub = th.hub();
        let name = unique("derived");
        let id = th.rt.block_on(async {
            let person: i64 = again(|| sqlx::query_scalar("INSERT INTO people (name, created_at) VALUES ($1, 0) RETURNING id")
                .bind(unique("gen"))
                .fetch_one(&hub.db)).await;
            again(|| sqlx::query_scalar(
                "INSERT INTO projects (name, created_by, created_at, default_branch, policy_text, policy_bindings, policy_version) \
                 VALUES ($1, $2, 0, 'main', $3, $4, 1) RETURNING id",
            )
            .bind(&name)
            .bind(person)
            .bind(policy)
            .bind(serde_json::to_string(bindings).unwrap())
            .fetch_one(&hub.db)).await
        });
        let root = root_snapshot_id();
        Hist {
            hub,
            id,
            name,
            files: HashMap::from([(root, Files::new())]),
            parents: HashMap::from([(root, Vec::new())]),
            order: Vec::new(),
            branches: BTreeMap::new(),
            stored: HashSet::new(),
        }
    }

    pub fn project(&self, th: &TestHub) -> PermProject {
        th.rt.block_on(async {
            let mut c = self.hub.db.acquire().await.unwrap();
            veil_server::perm::load_project(&mut c, &self.name).await.unwrap().unwrap()
        })
    }

    pub fn commit(&mut self, th: &TestHub, parents: &[ObjectId], files: Files, change: [u8; 16], timestamp: i64, embargo: Option<&str>) -> ObjectId {
        let mut objects = Vec::new();
        let tree = build_tree(&files, &mut objects);
        let s = Snapshot {
            parents: parents.to_vec(),
            change_id: ChangeId(change),
            tree,
            description: Text::Plain(format!("change at {timestamp}")),
            author: "gen".into(),
            timestamp,
            predecessors: vec![],
            conflicts: vec![],
            embargo: embargo.map(str::to_string),
            agent: None,
            abandoned: None,
            attempts: vec![],
            signature: None,
        };
        let raw = Object::Snapshot(s).encode();
        let id = ObjectId::hash(&raw);
        objects.push((id, raw));
        self.put(th, objects);
        th.rt.block_on(async {
            again(|| sqlx::query("INSERT INTO snapshots (project_id, id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                .bind(self.id)
                .bind(id.hex())
                .execute(&self.hub.db)).await;
        });
        self.files.insert(id, files);
        self.parents.insert(id, parents.to_vec());
        self.order.push(id);
        id
    }

    pub fn put(&mut self, th: &TestHub, mut objects: Vec<(ObjectId, Vec<u8>)>) {
        objects.retain(|o| self.stored.insert(o.0));
        let (hub, project) = (self.hub.clone(), self.id);
        th.rt.block_on(async move {
            let mut set = tokio::task::JoinSet::new();
            let mut it = objects.into_iter();
            loop {
                while set.len() < 32 {
                    let Some((id, raw)) = it.next() else { break };
                    let h = hub.clone();
                    set.spawn(async move { h.objects.put(project, &id, raw.into()).await.unwrap() });
                }
                match set.join_next().await {
                    None => break,
                    Some(written) => written.expect("an object write of the setup"),
                }
            }
        });
    }

    pub fn set_branch(&mut self, th: &TestHub, name: &str, tip: ObjectId) {
        th.rt.block_on(async {
            again(|| sqlx::query(
                "INSERT INTO branches (project_id, name, target) VALUES ($1, $2, $3) \
                 ON CONFLICT (project_id, name) DO UPDATE SET target = EXCLUDED.target",
            )
            .bind(self.id)
            .bind(name)
            .bind(tip.hex())
            .execute(&self.hub.db)).await;
        });
        self.branches.insert(name.to_string(), tip);
    }

    pub fn derive(&self, th: &TestHub) -> derive::Stats {
        th.rt.block_on(derive::catch_up(&self.hub, self.id, derive::Scope::All)).unwrap()
    }

}

const DIRS: &[&str] = &["pub", "pub/sec", "pub/deep", "fin", "carol-d", ""];
const GROUP_DEVS: i64 = 900_001;
const GROUP_SEC: i64 = 900_002;
const GROUP_FIN: i64 = 900_003;

pub fn policy(carol: i64) -> (String, BTreeMap<String, Binding>) {
    policy_of([GROUP_DEVS, GROUP_SEC, GROUP_FIN], carol)
}

pub fn policy_of([devs, security, finance]: [i64; 3], carol: i64) -> (String, BTreeMap<String, Binding>) {
    let text = "pub/ public devs\npub/sec/ security\nfin/ finance\ncarol-d/ carol\n".to_string();
    let b = BTreeMap::from([
        ("devs".to_string(), Binding::Group(devs)),
        ("security".to_string(), Binding::Group(security)),
        ("finance".to_string(), Binding::Group(finance)),
        ("carol".to_string(), Binding::Person(carol)),
    ]);
    (text, b)
}

pub fn viewers(carol: i64) -> Vec<(&'static str, Viewer)> {
    viewers_of([GROUP_DEVS, GROUP_SEC, GROUP_FIN], [800_001, 800_002, 800_003, 800_004], carol)
}

pub fn viewers_of([devs, security, finance]: [i64; 3], [dev, sec, fin, both]: [i64; 4], carol: i64) -> Vec<(&'static str, Viewer)> {
    let v = |person: i64, groups: &[i64]| Viewer {
        person: Some(person),
        admin: false,
        groups: groups.iter().copied().collect(),
        only: None,
        agent: false,
    };
    vec![
        ("anyone on Earth", Viewer::default()),
        ("a dev", v(dev, &[devs])),
        ("security", v(sec, &[security])),
        ("finance", v(fin, &[finance])),
        ("carol", v(carol, &[])),
        ("finance and security", v(both, &[finance, security])),
    ]
}

pub fn text(rng: &mut Rng, tag: &str, n: usize) -> Vec<u8> {
    let mut out = String::new();
    for i in 0..n {
        out.push_str(&format!("{tag} line {i} {}\n", rng.next() % 1000));
    }
    out.into_bytes()
}

fn path_in(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{dir}/{name}")
    }
}

pub fn random_history(th: &TestHub, h: &mut Hist, rng: &mut Rng, n: usize) {
    let root = root_snapshot_id();
    let mut counter = 0usize;
    let mut fresh = |rng: &mut Rng, dir: &str| {
        counter += 1;
        path_in(dir, &format!("f{counter}-{}.txt", rng.next() % 100))
    };
    let mut tips: BTreeMap<&str, ObjectId> = BTreeMap::from([("main", root)]);
    let mut ts = 1_700_000_000_000i64;
    for i in 0..n {
        let on_side = tips.contains_key("side") && rng.chance(40);
        let branch = if on_side { "side" } else { "main" };
        let tip = tips[branch];
        let mut files = h.files[&tip].clone();
        let mut parents = vec![tip];
        let other = if on_side { "main" } else { "side" };
        let merging = tips.contains_key(other) && tips[other] != tip && rng.chance(18);
        if merging {
            let o = tips[other];
            parents.push(o);
            if !rng.chance(30) {
                for (p, c) in h.files[&o].clone() {
                    if files.get(&p) != Some(&c) && rng.chance(70) {
                        files.insert(p, c);
                    }
                }
            }
        } else if i == 3 {
            let shared = text(rng, "shared", 8);
            for (p, c) in [
                ("fin/moved-out.txt", text(rng, "moved", 8)),
                ("pub/moved-in.txt", text(rng, "in", 8)),
                ("fin/a-twin.txt", shared.clone()),
                ("pub/b-twin.txt", shared.clone()),
            ] {
                files.insert(p.into(), c);
            }
        } else if i == 4 {
            let out = files.remove("fin/moved-out.txt").unwrap();
            files.insert("pub/moved-out.txt".into(), out);
            let into = files.remove("pub/moved-in.txt").unwrap();
            files.insert("fin/moved-in.txt".into(), into);
            let twin = files.remove("fin/a-twin.txt").unwrap();
            files.remove("pub/b-twin.txt");
            files.insert("pub/c-twin.txt".into(), twin);
        } else {
            let ops = 1 + rng.below(3);
            for _ in 0..ops {
                let paths: Vec<String> = files.keys().cloned().collect();
                let pick = |rng: &mut Rng| paths.get(rng.below(paths.len())).cloned();
                let pick_file = |rng: &mut Rng| pick(rng).filter(|p| !p.ends_with('/'));
                match rng.below(10) {
                    0 | 1 => {
                        if let Some(p) = pick_file(rng) {
                            let mut c = files[&p].clone();
                            c.extend(format!("edit {}\n", rng.next() % 1000).bytes());
                            files.insert(p, c);
                        }
                    }
                    2 | 3 => {
                        let d = DIRS[rng.below(DIRS.len())];
                        let p = fresh(rng, d);
                        let n = 6 + rng.below(6);
                        files.insert(p.clone(), text(rng, &p, n));
                    }
                    4 => {
                        if let Some(p) = pick(rng) {
                            files.remove(&p);
                        }
                    }
                    5 => {
                        if let Some(p) = pick(rng) {
                            let c = files.remove(&p).unwrap();
                            let d = DIRS[rng.below(DIRS.len())];
                            files.insert(fresh(rng, d), c);
                        }
                    }
                    6 => {
                        if let Some(p) = pick_file(rng) {
                            let mut c = files.remove(&p).unwrap();
                            c.extend(b"one more line\n");
                            let d = DIRS[rng.below(DIRS.len())];
                            files.insert(fresh(rng, d), c);
                        }
                    }
                    7 => {
                        if let Some(p) = pick_file(rng) {
                            let c = files[&p].clone();
                            let d = DIRS[rng.below(DIRS.len())];
                            files.insert(fresh(rng, d), c.clone());
                            let mut e = c;
                            e.extend(b"source edited\n");
                            files.insert(p, e);
                        }
                    }
                    8 => {
                        let d = DIRS[rng.below(DIRS.len())];
                        let p = fresh(rng, d);
                        files.insert(format!("{p}/"), Vec::new());
                    }
                    _ => {
                        let p = fresh(rng, "fin");
                        files.insert(p.clone(), text(rng, &p, 5));
                    }
                }
            }
            if rng.chance(5) {
                files = h.files[&tip].clone();
            }
        }
        ts += 1000 + rng.below(5000) as i64;
        let stamp = if rng.chance(8) { 9_000_000_000_000 + rng.below(1000) as i64 } else { ts };
        let mut change = [0u8; 16];
        change[..8].copy_from_slice(&rng.next().to_le_bytes());
        change[8..].copy_from_slice(&rng.next().to_le_bytes());
        let id = h.commit(th, &parents, files, change, stamp, None);
        tips.insert(branch, id);
        if i == 6 && !tips.contains_key("side") {
            tips.insert("side", id);
        }
    }
    for (b, t) in tips {
        h.set_branch(th, b, t);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct PathAnswer {
    path: String,
    old: Option<String>,
    new: Option<String>,
    prev: Vec<(ObjectId, Option<ObjectId>)>,
    from: Vec<(String, u32)>,
    capped: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Answers {
    listed: BTreeSet<ObjectId>,
    changes: BTreeMap<ObjectId, Option<Vec<PathAnswer>>>,
    ancestry: BTreeMap<(ObjectId, ObjectId), bool>,
    merge_bases: BTreeMap<(ObjectId, ObjectId), Vec<ObjectId>>,
    last_change: BTreeMap<(ObjectId, String), Option<ObjectId>>,
}

#[allow(clippy::too_many_arguments)]
fn answers(
    th: &TestHub,
    hub: &Arc<Hub>,
    project: PermProject,
    viewer: Option<Viewer>,
    snaps: Vec<ObjectId>,
    pairs: Vec<(ObjectId, ObjectId)>,
    at_paths: Vec<(ObjectId, String)>,
    map: HashMap<ObjectId, ObjectId>,
) -> Answers {
    th.rt
        .block_on(derive::read(hub, project.id, move |g| {
            let lines = g.cx.lines()?;
            let view = match &viewer {
                Some(v) => project.view(v),
                None => View::admin(&project.policy),
            };
            let r = Reader::new(g, &lines, &view);
            let m = |id: &ObjectId| *map.get(id).unwrap_or(id);
            let mut a = Answers {
                listed: r.listed_all()?.iter().map(m).collect(),
                ..Answers::default()
            };
            for s in &snaps {
                let row = g.get(s)?;
                let ch = r.changes(s)?.map(|paths| {
                    let mut out: Vec<PathAnswer> = paths
                        .into_iter()
                        .map(|p| {
                            let mut prev: Vec<(ObjectId, Option<ObjectId>)> = Vec::new();
                            for (parent, pv) in row.parents.iter().zip(&p.prev) {
                                let pp = m(parent);
                                if !prev.iter().any(|(x, _)| *x == pp) {
                                    prev.push((pp, pv.as_ref().map(m)));
                                }
                            }
                            PathAnswer {
                                path: p.path,
                                old: p.old.map(|e| format!("{e:?}")),
                                new: p.new.map(|e| format!("{e:?}")),
                                prev,
                                from: p.from.into_iter().map(|f| (f.path, f.score)).collect(),
                                capped: p.capped,
                            }
                        })
                        .collect();
                    out.sort();
                    out
                });
                a.changes.insert(m(s), ch);
            }
            for (x, y) in &pairs {
                a.ancestry.insert((m(x), m(y)), g.is_ancestor(*x, *y)?);
                a.merge_bases.insert((m(x), m(y)), r.merge_bases(*x, *y)?.iter().map(m).collect());
            }
            for (at, path) in &at_paths {
                a.last_change.insert((m(at), path.clone()), derive::last_change(g.cx, path, *at)?.as_ref().map(m));
            }
            Ok(a)
        }))
        .unwrap()
}

pub fn projections(th: &TestHub, h: &Hist, project: &PermProject, viewer: &Viewer) -> HashMap<ObjectId, ObjectId> {
    let mut p = HashMap::from([(root_snapshot_id(), root_snapshot_id())]);
    for s in &h.order {
        let q = th.rt.block_on(sync::projected(&h.hub, project, viewer, *s)).unwrap();
        p.insert(*s, q);
    }
    p
}

pub fn copy_for(th: &TestHub, h: &Hist, project: &PermProject, viewer: &Viewer, p: &HashMap<ObjectId, ObjectId>) -> Hist {
    let mut copy = Hist::new(th, "", &BTreeMap::new());
    let reals: Vec<ObjectId> = h.order.clone();
    let wanted: BTreeSet<ObjectId> = p.values().copied().filter(|q| *q != root_snapshot_id()).collect();
    let (hub, real_id, project2, viewer2) = (h.hub.clone(), h.id, project.clone(), viewer.clone());
    let objects: Vec<(ObjectId, Vec<u8>)> = th
        .rt
        .block_on(sync::blocking(&hub, real_id, move |src| {
            let view = project2.view(&viewer2);
            let mut pr = Projector::new(src, &view);
            for s in &reals {
                pr.root(src.snapshot(s)?.tree)?;
            }
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for q in &wanted {
                out.push((*q, src.raw(q)?.to_vec()));
                let mut stack = vec![src.snapshot(q)?.tree];
                while let Some(id) = stack.pop() {
                    if !seen.insert(id) {
                        continue;
                    }
                    let raw = match pr.created_raw(&id) {
                        Some(r) => r.to_vec(),
                        None => src.raw(&id)?.to_vec(),
                    };
                    if let Ok(Object::Tree(t)) = Object::decode(&raw) {
                        stack.extend(t.entries.iter().map(|e| e.id));
                    }
                    out.push((id, raw));
                }
            }
            Ok(out)
        }))
        .unwrap();
    let ids: BTreeSet<ObjectId> = objects.iter().filter_map(|(id, raw)| matches!(Object::decode(raw), Ok(Object::Snapshot(_))).then_some(*id)).collect();
    copy.put(th, objects);
    th.rt.block_on(async {
        for q in &ids {
            again(|| sqlx::query("INSERT INTO snapshots (project_id, id) VALUES ($1, $2) ON CONFLICT DO NOTHING")
                .bind(copy.id)
                .bind(q.hex())
                .execute(&copy.hub.db)).await;
        }
    });
    copy.order = ids.into_iter().collect();
    for (b, t) in h.branches.clone() {
        copy.set_branch(th, &b, p[&t]);
    }
    copy
}

fn in_projected_history(h: &Hist, p: &HashMap<ObjectId, ObjectId>, id: &ObjectId) -> bool {
    match h.parents[id].first() {
        None => true,
        Some(p0) => p[id] != p[p0],
    }
}

fn merges(h: &Hist) -> usize {
    h.order.iter().filter(|s| h.parents[s].len() > 1).count()
}

#[test]
fn projection_equivalence() {
    let th = TestHub::start();
    for seed in seeds(&[1, 2, 3]) {
        let carol = 700_000 + seed as i64;
        let (text, bindings) = policy(carol);
        let mut h = Hist::new(&th, &text, &bindings);
        let mut rng = Rng::new(seed);
        random_history(&th, &mut h, &mut rng, 40);
        h.derive(&th);
        let project = h.project(&th);
        let (mut hidden_somewhere, mut sourced) = (0, 0);
        let folders_only = h
            .order
            .iter()
            .filter(|s| {
                let (now, before) = (&h.files[*s], &h.files[&h.parents[*s][0]]);
                now != before && now.keys().chain(before.keys()).filter(|k| now.get(*k) != before.get(*k)).all(|k| k.ends_with('/'))
            })
            .count();
        for (who, viewer) in viewers(carol) {
            let p = projections(&th, &h, &project, &viewer);
            let copy = copy_for(&th, &h, &project, &viewer, &p);
            copy.derive(&th);
            let view = project.view(&viewer);
            let visible_real: Vec<ObjectId> = th
                .rt
                .block_on(derive::read(&h.hub, h.id, {
                    let (project, viewer, order) = (project.clone(), viewer.clone(), h.order.clone());
                    move |g| {
                        let lines = g.cx.lines()?;
                        let view = project.view(&viewer);
                        let r = Reader::new(g, &lines, &view);
                        let mut out = Vec::new();
                        for s in &order {
                            if r.visible(s)? {
                                out.push(*s);
                            }
                        }
                        Ok(out)
                    }
                }))
                .unwrap();
            hidden_somewhere += h.order.len() - visible_real.len();
            for s in &h.order {
                assert_eq!(
                    visible_real.contains(s),
                    in_projected_history(&h, &p, s),
                    "seed {seed}, {who}: derived visibility of {} differs from the projection",
                    s.short()
                );
            }
            let mut pairs = Vec::new();
            for _ in 0..25 {
                let a = visible_real[rng.below(visible_real.len())];
                let b = visible_real[rng.below(visible_real.len())];
                pairs.push((a, b));
            }
            let mut at_paths = Vec::new();
            for s in &visible_real {
                let readable: Vec<&String> = h.files[s].keys().filter(|k| view.read(k)).collect();
                for _ in 0..3 {
                    if let Some(k) = readable.get(rng.below(readable.len().max(1))) {
                        at_paths.push((*s, (*k).clone()));
                    }
                }
            }
            let real = answers(&th, &h.hub, project.clone(), Some(viewer.clone()), visible_real.clone(), pairs.clone(), at_paths.clone(), p.clone());
            let copy_project = copy.project(&th);
            let copy_snaps: Vec<ObjectId> = visible_real.iter().map(|s| p[s]).collect();
            let copy_pairs = pairs.iter().map(|(a, b)| (p[a], p[b])).collect();
            let copy_paths = at_paths.iter().map(|(s, k)| (p[s], k.clone())).collect();
            let theirs = answers(&th, &h.hub, copy_project, None, copy_snaps, copy_pairs, copy_paths, HashMap::new());
            sourced += real.changes.values().flatten().flatten().filter(|p| !p.from.is_empty()).count();
            assert_eq!(real.listed.len(), theirs.listed.len(), "seed {seed}, {who}: list sizes differ");
            assert_eq!(real.listed, theirs.listed, "seed {seed}, {who}: lists differ");
            for (k, v) in &real.changes {
                assert_eq!(Some(v), theirs.changes.get(k), "seed {seed}, {who}: changes of {} differ", k.short());
            }
            assert_eq!(real.changes.len(), theirs.changes.len());
            assert_eq!(real.ancestry, theirs.ancestry, "seed {seed}, {who}: ancestry differs");
            assert_eq!(real.merge_bases, theirs.merge_bases, "seed {seed}, {who}: merge bases differ");
            assert_eq!(real.last_change, theirs.last_change, "seed {seed}, {who}: file history differs");
            for paths in real.changes.values().flatten() {
                for pa in paths {
                    assert!(view.read(&pa.path), "seed {seed}, {who}: hidden path {} answered", pa.path);
                    for (f, _) in &pa.from {
                        assert!(view.read(f), "seed {seed}, {who}: hidden source {f} answered for {}", pa.path);
                    }
                }
            }
        }
        assert!(hidden_somewhere > 0 && merges(&h) > 0 && sourced > 0, "seed {seed}: {hidden_somewhere} {} {sourced}", merges(&h));
        println!("seed {seed}: {} changes, {} merges, {folders_only} changing empty folders only", h.order.len(), merges(&h));
        let c4 = h.order[4];
        let all: Changed = th
            .rt
            .block_on(derive::read(&h.hub, h.id, move |g| Ok(g.cx.changed(g.get(&c4)?.changed.as_deref().unwrap())?.unwrap())))
            .unwrap();
        let twin = all.paths.iter().find(|p| p.path == "pub/c-twin.txt").unwrap();
        let from: Vec<&str> = twin.from.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(from, ["fin/a-twin.txt", "pub/b-twin.txt"], "seed {seed}");
    }
}

