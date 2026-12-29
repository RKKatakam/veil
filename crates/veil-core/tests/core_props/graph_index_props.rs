
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
};

use proptest::prelude::*;
use veil_core::{object::Text, ChangeId, MemoryBackend, ObjectId, Repo, Snapshot, StorageBackend, VPath};

fn cfg(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        failure_persistence: None,
        max_shrink_iters: 2000,
        ..ProptestConfig::default()
    }
}

#[derive(Clone, Debug)]
struct Dag {
    parents: Vec<Vec<Option<usize>>>,
    times: Vec<i64>,
    late: Vec<bool>,
}

fn dag() -> impl Strategy<Value = Dag> {
    (2usize..28).prop_flat_map(|n| {
        let parents = (0..n)
            .map(|i| {
                let earlier = proptest::option::weighted(0.9, 0..i.max(1));
                proptest::collection::vec(earlier, if i == 0 { 0..1 } else { 1..4 })
            })
            .collect::<Vec<_>>();
        let times = proptest::collection::vec(prop_oneof![0i64..4, 0i64..40], n);
        (parents, times, proptest::collection::vec(proptest::bool::weighted(0.15), n))
    })
    .prop_map(|(parents, times, late)| Dag { parents, times, late })
}

fn snap(parents: Vec<ObjectId>, i: usize, ts: i64, tree: ObjectId) -> Snapshot {
    let mut change = [0u8; 16];
    change[..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
    Snapshot {
        parents,
        change_id: ChangeId(change),
        tree,
        description: Text::default(),
        author: "t".into(),
        timestamp: ts,
        predecessors: vec![],
        conflicts: vec![],
        embargo: None,
        agent: None,
        abandoned: None,
        attempts: vec![],
        signature: None,
    }
}

fn build(dag: &Dag, tree: ObjectId) -> (Vec<ObjectId>, Vec<Snapshot>) {
    let (_, scratch) = repo();
    let mut ids: Vec<ObjectId> = Vec::new();
    let mut snaps = Vec::new();
    for (i, ps) in dag.parents.iter().enumerate() {
        let mut parents: Vec<ObjectId> = Vec::new();
        for (k, p) in ps.iter().enumerate() {
            let id = match p {
                Some(j) => ids[*j],
                None => ObjectId::hash(format!("absent {i} {k}").as_bytes()),
            };
            if !parents.contains(&id) {
                parents.push(id);
            }
        }
        let s = snap(parents, i, dag.times[i], tree);
        ids.push(scratch.store().put_snapshot(&s).unwrap());
        snaps.push(s);
    }
    (ids, snaps)
}

fn repo() -> (Arc<dyn StorageBackend>, Repo) {
    let backend: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
    let repo = Repo::init(backend.clone(), None, "t").unwrap();
    (backend, repo)
}

fn naive_generation(repo: &Repo, id: &ObjectId, memo: &mut HashMap<ObjectId, Option<u64>>) -> Option<u64> {
    if let Some(g) = memo.get(id) {
        return *g;
    }
    let g = repo.exact().snapshot(id).unwrap().map(|s| {
        let mut g = 0;
        for p in &s.parents {
            if let Some(pg) = naive_generation(repo, p, memo) {
                g = g.max(pg + 1);
            }
        }
        g.max(s.timestamp.clamp(0, i64::MAX / 4) as u64)
    });
    memo.insert(*id, g);
    g
}

fn reachable(repo: &Repo, roots: &[ObjectId]) -> HashSet<ObjectId> {
    let mut stack = roots.to_vec();
    let mut held = HashSet::new();
    while let Some(id) = stack.pop() {
        if let Some(s) = repo.held().snapshot(&id).unwrap() {
            if held.insert(id) {
                stack.extend(s.parents.iter().copied());
            }
        }
    }
    held
}

fn check_all(repo: &Repo, nodes: &[ObjectId], pick: &[usize]) {
    let pick: Vec<ObjectId> = pick.iter().map(|i| nodes[i % nodes.len()]).collect();
    let roots: Vec<ObjectId> = pick.iter().take(3).copied().collect();
    let g = repo.held().index();
    let mut memo = HashMap::new();
    for tips in [roots.as_slice(), nodes] {
        let mut expected: Vec<_> = reachable(repo, tips).into_iter().collect();
        expected.sort_by_key(|id| std::cmp::Reverse((naive_generation(repo, id, &mut memo).unwrap(), *id)));
        let actual: Vec<_> = repo.held().topo_iter(tips.iter().copied()).map(Result::unwrap).collect();
        assert_eq!(actual, expected, "topo order from {tips:?}");
        assert_eq!(repo.exact().topo_children_first(tips.iter().copied()).unwrap(), expected, "exact topo order");
    }
    for id in nodes {
        let generation = g.generation(repo, id).unwrap();
        assert_eq!(generation, naive_generation(repo, id, &mut memo), "generation of {id}");
        if let Some(gen) = generation {
            let s = repo.held().snapshot(id).unwrap().unwrap();
            for p in &s.parents {
                if let Some(pg) = g.generation(repo, p).unwrap() {
                    assert!(pg < gen, "generation of a parent below its child's");
                }
            }
        }
    }
    for a in &pick {
        for b in &pick {
            let naive = a == b || repo.held().ancestors(b).unwrap().contains(a);
            assert_eq!(repo.is_ancestor(a, b).unwrap(), naive, "is_ancestor");
            assert_eq!(repo.merge_bases(&[*a], &[*b]).unwrap(), repo.held().merge_bases_naive(&[*a], &[*b]).unwrap(), "merge bases");
        }
    }
    let (inc, exc) = pick.split_at(pick.len() / 2);
    let naive_range: HashSet<ObjectId> = &reachable(repo, inc) - &reachable(repo, exc);
    assert_eq!(g.range(repo, inc, exc).unwrap(), naive_range, "range");
    let candidates: HashSet<ObjectId> = nodes.iter().copied().step_by(2).collect();
    let from_roots = reachable(repo, &roots);
    let naive_among: HashSet<ObjectId> = candidates.iter().copied().filter(|c| from_roots.contains(c)).collect();
    assert_eq!(g.reachable_among(repo, roots.iter().copied(), &candidates).unwrap(), naive_among, "reachable_among");
    for floor in [1, 3, 6] {
        let naive: HashSet<ObjectId> =
            from_roots.iter().copied().filter(|id| naive_generation(repo, id, &mut memo).is_some_and(|x| x >= floor)).collect();
        let got: HashSet<ObjectId> = g.down_to(repo, roots.iter().copied(), floor).unwrap().into_keys().collect();
        assert_eq!(got, naive, "down_to {floor}");
    }
}

fn index_files(backend: &dyn StorageBackend) -> Vec<(String, Vec<u8>)> {
    let dir = VPath::new(".veil/index/graph").unwrap();
    let mut out: Vec<(String, Vec<u8>)> = backend
        .list_dir(&dir)
        .unwrap()
        .into_iter()
        .map(|e| {
            let data = backend.read(&dir.join(&e.name)).unwrap();
            (e.name, data)
        })
        .collect();
    out.sort();
    assert!(out.iter().any(|(name, bytes)| name.starts_with("L-") && !bytes.is_empty()), "no graph layer persisted");
    out
}

proptest! {
    #![proptest_config(cfg(64))]

    #[test]
    fn index_queries_equal_full_walks(dag in dag(), pick in proptest::collection::vec(0usize..64, 2..7), damage in 0usize..4096) {
        let (backend, repo) = repo();
        let tree = repo.store().empty_tree().unwrap();
        let (ids, snaps) = build(&dag, tree);
        for (i, s) in snaps.iter().enumerate() {
            if !dag.late[i] {
                repo.store().put_snapshot(s).unwrap();
            }
        }
        check_all(&repo, &ids, &pick);
        repo.held().index().persist(&repo);
        let reopened = Repo::open(backend.clone(), None, "t").unwrap();
        check_all(&reopened, &ids, &pick);
        for (i, s) in snaps.iter().enumerate() {
            if dag.late[i] {
                repo.store().put_snapshot(s).unwrap();
            }
        }
        let later = Repo::open(backend.clone(), None, "t").unwrap();
        check_all(&later, &ids, &pick);
        later.held().index().persist(&later);
        reopened.held().index().revalidate(&reopened);
        check_all(&reopened, &ids, &pick);
        // Revalidation can discard the previous epoch, including layers written by the other handle.
        reopened.held().index().persist(&reopened);
        let (name, mut data) = index_files(&*backend).into_iter().find(|(n, _)| n.starts_with("L-")).unwrap();
        assert!(!data.is_empty());
        match damage % 2 {
            0 => { let at = damage % data.len(); data[at] ^= 1; }
            _ => data.truncate(damage % data.len()),
        }
        backend.write(&VPath::new(".veil/index/graph").unwrap().join(&name), &data).unwrap();
        let damaged = Repo::open(backend.clone(), None, "t").unwrap();
        check_all(&damaged, &ids, &pick);
    }

    #[test]
    fn index_bytes_do_not_depend_on_who_built_them(dag in dag()) {
        let (backend, repo) = repo();
        let tree = repo.store().empty_tree().unwrap();
        let (ids, snaps) = build(&dag, tree);
        for s in &snaps {
            repo.store().put_snapshot(s).unwrap();
        }
        let dir = VPath::new(".veil/index/graph").unwrap();
        let build_with = |identity: Option<veil_core::Identity>| {
            backend.remove_dir_all(&dir).unwrap();
            assert!(!backend.exists(&dir).unwrap());
            let r = Repo::open(backend.clone(), identity, "t").unwrap();
            for id in &ids {
                r.held().index().generation(&r, id).unwrap();
            }
            r.held().index().persist(&r);
            index_files(&*backend).into_iter().map(|(_, d)| d).collect::<Vec<_>>()
        };
        let without = build_with(None);
        let with = build_with(Some(veil_core::Identity::generate("t")));
        prop_assert_eq!(without, with);
    }
}
