
use std::sync::Arc;

use proptest::prelude::*;
use veil_core::{oplog::View, tree::lookup, Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath, VeilError};

const WS: &str = "default";

#[derive(Clone, Debug)]
enum Step {
    Describe(u8),
    Commit(u8),
    NewChange,
    SetTag(u8),
    Undo,
    Redo,
    Edit,
}

fn step(edits: bool) -> impl Strategy<Value = Step> {
    prop_oneof![
        2 => (0..4u8).prop_map(Step::Describe),
        2 => (0..4u8).prop_map(Step::Commit),
        1 => Just(Step::NewChange),
        2 => (0..3u8).prop_map(Step::SetTag),
        4 => Just(Step::Undo),
        3 => Just(Step::Redo),
        (if edits { 3 } else { 0 }) => Just(Step::Edit),
    ]
}

fn wc(repo: &Repo) -> ObjectId {
    repo.workspace_wc(WS).unwrap()
}

fn wc_tree(repo: &Repo) -> ObjectId {
    repo.snapshot(&wc(repo)).unwrap().tree
}

fn command(repo: &mut Repo, s: &Step, i: usize) -> bool {
    let before = repo.op_id();
    match s {
        Step::Describe(m) => {
            repo.describe(wc(repo), &format!("message {m}")).unwrap();
        }
        Step::Commit(m) => {
            repo.commit_working_copy(WS, &format!("commit {m} at {i}")).unwrap();
        }
        Step::NewChange => {
            repo.new_change(WS, vec![wc(repo)], "").unwrap();
        }
        Step::SetTag(t) => {
            let target = repo.snapshot(&wc(repo)).unwrap().parents[0];
            repo.set_tag(&format!("t{t}"), target, true).unwrap();
        }
        _ => unreachable!(),
    }
    repo.op_id() != before
}

fn advance<T>(
    repo: &mut Repo,
    s: &Step,
    i: usize,
    history: &mut Vec<T>,
    redo: &mut Vec<T>,
    project: impl FnOnce(&Repo) -> T,
    fs: Option<&MemoryBackend>,
) -> Result<(), TestCaseError> {
    if !matches!(s, Step::Undo | Step::Redo) {
        if command(repo, s, i) {
            history.push(project(repo));
            redo.clear();
        }
        return Ok(());
    }
    let disk = fs.map(|fs| (fs, wc_tree(repo)));
    let undo = matches!(s, Step::Undo);
    let result = if undo { repo.undo_keeping_edits(WS) } else { repo.redo_keeping_edits(WS) };
    if (undo && history.len() == 1) || (!undo && redo.is_empty()) {
        let expected = match &result {
            Err(VeilError::Repo(m)) if undo => m == "nothing to undo",
            Err(VeilError::Repo(m)) => matches!(m.as_str(), "nothing to redo" | "nothing to redo: the last command was not an undo"),
            _ => false,
        };
        prop_assert!(expected, "step {i} {s:?} at empty stack: {result:?}");
        return Ok(());
    }
    prop_assert!(result.is_ok(), "step {i} {s:?}: {result:?}");
    if undo {
        redo.push(history.pop().unwrap());
    } else {
        history.push(redo.pop().unwrap());
    }
    if let Some((fs, from)) = disk {
        repo.checkout_tree(fs, Some(&from), &wc_tree(repo)).unwrap();
    }
    Ok(())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn undo_and_redo_follow_the_jj_model(steps in prop::collection::vec(step(false), 1..24)) {
        let mut repo = Repo::init(Arc::new(MemoryBackend::new()), Some(Identity::generate("alice")), "alice").unwrap();
        let mut history: Vec<View> = vec![repo.view().clone()];
        let mut redo: Vec<View> = Vec::new();
        for (i, s) in steps.iter().enumerate() {
            advance(&mut repo, s, i, &mut history, &mut redo, |r| r.view().clone(), None)?;
            prop_assert_eq!(repo.view(), history.last().unwrap(), "after step {} ({:?}) of {:?}", i, s, steps);
        }
    }

    #[test]
    fn undo_and_redo_keep_every_unrecorded_edit(steps in prop::collection::vec(step(true), 1..24)) {
        let mut repo = Repo::init(Arc::new(MemoryBackend::new()), Some(Identity::generate("alice")), "alice").unwrap();
        let fs = MemoryBackend::new();
        let mut history = vec![repo.view().tags.clone()];
        let mut redo = Vec::new();
        let mut edits = Vec::new();
        for (i, s) in steps.iter().enumerate() {
            if matches!(s, Step::Edit) {
                let (path, content) = (format!("e{i}.txt"), format!("edit {i}\n"));
                fs.write(&VPath::new(&path).unwrap(), content.as_bytes()).unwrap();
                repo.snapshot_workspace(WS, &fs).unwrap();
                edits.push((path, content));
            } else {
                advance(&mut repo, s, i, &mut history, &mut redo, |r| r.view().tags.clone(), Some(&fs))?;
            }
            let names = |t: &std::collections::BTreeMap<String, _>| t.keys().cloned().collect::<Vec<_>>();
            prop_assert_eq!(names(&repo.view().tags), names(history.last().unwrap()), "after step {} of {:?}", i, steps);
        }
        let tree = wc_tree(&repo);
        for (path, content) in &edits {
            let e = lookup(repo.store(), &tree, &VPath::new(path).unwrap()).unwrap();
            prop_assert!(e.is_some(), "{} was lost after {:?}", path, steps);
            prop_assert_eq!(repo.store().read_entry(&e.unwrap()).unwrap(), content.as_bytes());
            prop_assert_eq!(fs.read(&VPath::new(path).unwrap()).unwrap(), content.as_bytes().to_vec());
        }
    }
}

fn actor1_state(repo: &Repo) -> (ObjectId, std::collections::BTreeMap<String, ObjectId>) {
    (wc(repo), repo.view().tags.iter().map(|(n, t)| (n.clone(), t.target)).collect())
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 64, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn two_actor_undo_keeps_other_work(steps in prop::collection::vec((step(false), any::<bool>()), 1..20)) {
        let mut repo = Repo::init(Arc::new(MemoryBackend::new()), Some(Identity::generate("alice")), "alice").unwrap();
        let root = repo.root_id();
        repo.set_command_workspace(Some("agent".into()));
        repo.create_workspace("agent", vec![root]).unwrap();
        repo.set_command_workspace(Some(WS.into()));
        let mut history = vec![actor1_state(&repo)];
        let mut redo = Vec::new();
        let mut agent_files: Vec<String> = Vec::new();
        for (i, (s, agent_works)) in steps.iter().enumerate() {
            if *agent_works {
                repo.set_command_workspace(Some("agent".into()));
                let ov = repo.workspace_overlay("agent").unwrap();
                let name = format!("agent-{i}.txt");
                ov.write(&VPath::new(&name).unwrap(), b"agent\n").unwrap();
                repo.snapshot_workspace("agent", &ov).unwrap();
                agent_files.push(name);
                repo.set_command_workspace(Some(WS.into()));
            }
            advance(&mut repo, s, i, &mut history, &mut redo, actor1_state, None)?;
            prop_assert_eq!(&actor1_state(&repo), history.last().unwrap(), "actor 1 after step {} ({:?}) of {:?}", i, s, steps);
            let agent_tree = repo.snapshot(&repo.workspace_wc("agent").unwrap()).unwrap().tree;
            for f in &agent_files {
                let e = lookup(repo.store(), &agent_tree, &VPath::new(f).unwrap()).unwrap();
                prop_assert!(e.is_some(), "actor 2's {} was undone at step {} of {:?}", f, i, steps);
                prop_assert_eq!(repo.store().read_entry(&e.unwrap()).unwrap(), b"agent\n");
            }
        }
    }
}
