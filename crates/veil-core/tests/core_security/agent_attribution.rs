
use crate::adversarial_support;

use std::sync::Arc;

use adversarial_support::*;
use veil_core::{
    object::{Attribution, Object, Snapshot}, MemoryBackend, ObjectId, Repo,
};

fn claude(task: &str) -> Attribution {
    Attribution {
        agent: "claude-code/2.3 opus-5.5".into(),
        task: Some(task.into()),
        prompt: Some("transcript:7f3a".into()),
        run: Some("run-41".into()),
    }
}

fn agent_change(task: &str) -> (Repo, Arc<MemoryBackend>, ObjectId, ObjectId) {
    let (mut r, fs, _) = new_repo("alice");
    let main = commit_files(&mut r, &*fs, &[("README", "v1\n")], "v1");
    r.set_tag("main", main, false).unwrap();
    r.set_attribution(Some(claude(task)));
    let c = commit_files(&mut r, &*fs, &[("src/api.rs", "fn handler() {}\n")], "api handler");
    r.set_attribution(None);
    (r, fs, main, c)
}

#[test]
fn the_process_stamps_what_it_creates_and_rebases_and_duplicates_keep_each_changes_own() {
    let (mut r, fs, main, c) = agent_change("task 1");
    assert_eq!(r.snapshot(&c).unwrap().agent, Some(claude("task 1")), "the commit carries the process's attribution");
    assert_eq!(r.snapshot(&main).unwrap().agent, None, "a person's commit carries none");
    let wc = r.workspace_wc(WS).unwrap();
    assert_eq!(r.snapshot(&wc).unwrap().agent, None, "the empty change the agent's commit started is stamped");
    r.new_change(WS, vec![main], "").unwrap();
    let other = commit_files(&mut r, &*fs, &[("b.txt", "b\n")], "person's work");
    assert_eq!(r.snapshot(&other).unwrap().agent, None);
    r.set_attribution(Some(Attribution { agent: "other-agent".into(), task: None, prompt: None, run: None }));
    let moved = r.rebase(c, vec![other]).unwrap();
    assert_eq!(r.snapshot(&moved).unwrap().agent, Some(claude("task 1")), "a rebase re-stamped the change");
    let copies = r.duplicate(&[moved], &[main], &Default::default()).unwrap();
    assert_eq!(copies.len(), 1);
    assert_eq!(r.snapshot(&copies[0].duplicate).unwrap().agent, Some(claude("task 1")), "a duplicate re-stamped the copy");
    let d = r.describe(moved, "api handler, described").unwrap();
    assert_eq!(r.snapshot(&d).unwrap().agent.as_ref().unwrap().agent, "other-agent");
}

#[test]
fn attribution_is_covered_by_the_signature_and_the_id() {
    let (r, _fs, _main, c) = agent_change("task 1");
    let s = r.snapshot(&c).unwrap();
    assert_eq!(s.signature_valid(), Some(true));
    for forge in [
        |s: &mut Snapshot| s.agent.as_mut().unwrap().agent = "a-person".into(),
        |s: &mut Snapshot| s.agent.as_mut().unwrap().task = Some("another task".into()),
        |s: &mut Snapshot| s.agent = None,
        |s: &mut Snapshot| s.attempts.push(ObjectId([7; 32])),
    ] {
        let mut f = (*s).clone();
        forge(&mut f);
        let id = ObjectId::hash(&Object::Snapshot(f.clone()).encode());
        assert_ne!(id, c, "a changed attribution kept the id");
        assert_eq!(f.signature_valid(), Some(false), "the signature still verifies over a changed attribution");
    }
}

