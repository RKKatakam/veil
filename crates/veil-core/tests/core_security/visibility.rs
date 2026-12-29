
use crate::adversarial_support;

use std::sync::Arc;

use adversarial_support::*;
use veil_core::{
    commands::EmbargoSpec,
    remote,
    Identity, MemoryBackend, ObjectId, Repo,
};

fn team_embargo() -> Option<EmbargoSpec> {
    Some(EmbargoSpec {
        scope: "team".into(),
        until: None,
    })
}

fn anon(backend: Arc<MemoryBackend>) -> Repo {
    Repo::open(backend, Some(Identity::generate("anon")), "anon").unwrap()
}

struct Embargoed {
    alice: Repo,
    main: ObjectId,
    fix: ObjectId,
    merge: ObjectId,
    embargo: String,
}

fn embargoed_fix() -> Embargoed {
    let (mut alice, fs, _) = new_repo("alice");
    let main = commit_files(
        &mut alice,
        &*fs,
        &[("auth.rs", "fn check() -> bool { true }\n"), ("README", "hello\n")],
        "v1",
    );
    alice.set_tag("main", main, false).unwrap();
    let ws = alice.ephemeral_workspace(main).unwrap();
    ws.write("auth.rs", "fn check() -> bool { verify_signature() }\n").unwrap();
    ws.write("CVE-2026-0001.md", "details\n").unwrap();
    let (fix, _) = alice.commit_ephemeral(&ws, "fix").unwrap();
    let res = alice.merge(WS, main, vec![fix], "merge fix", team_embargo()).unwrap();
    let wc = alice.workspace_wc(WS).unwrap();
    let to = alice.snapshot(&wc).unwrap().tree;
    alice.checkout_tree(&*fs, Some(&alice.snapshot(&main).unwrap().tree), &to).unwrap();
    Embargoed {
        alice,
        main,
        fix,
        merge: res.snapshot,
        embargo: res.embargo.unwrap(),
    }
}

#[test]
fn a_tag_on_the_embargoed_fix_is_not_pushed_until_release() {
    let mut e = embargoed_fix();
    e.alice.set_tag("fix", e.fix, false).unwrap();
    let mirror = Arc::new(MemoryBackend::new());
    let r = remote::push(&mut e.alice, mirror.clone(), true, &[], false).unwrap();
    assert!(r.tags_skipped.iter().any(|(t, _)| t == "fix"), "{:?}", r.tags_skipped);
    assert!(r.tags_skipped.iter().any(|(t, _)| t == "main"), "{:?}", r.tags_skipped);
    assert!(backend_contains(&*mirror, b"verify_signature").is_empty());
    let before = anon(mirror.clone());
    assert!(!before.view().tags.contains_key("fix"));
    assert!(!before.view().tags.contains_key("main"));
    assert!(before.exact().snapshot(&e.fix).unwrap().is_none());

    e.alice.release_embargo(&e.embargo).unwrap();
    let r = remote::push(&mut e.alice, mirror.clone(), true, &[], false).unwrap();
    assert!(r.tags_skipped.is_empty(), "{:?}", r.tags_skipped);
    let pubrepo = anon(mirror);
    assert_eq!(pubrepo.view().tags["fix"].target, e.fix);
    assert_eq!(pubrepo.view().tags["main"].target, e.merge);
    assert!(pubrepo.exact().snapshot(&e.fix).unwrap().is_some(), "the fix's history follows the release");
    assert!(String::from_utf8(read_at(&pubrepo, &e.fix, "auth.rs")).unwrap().contains("verify_signature"));
}

#[test]
fn a_snapshot_building_on_the_embargoed_fix_is_not_pushed() {
    let mut e = embargoed_fix();
    let ws = e.alice.ephemeral_workspace(e.fix).unwrap();
    ws.write("auth_test.rs", "assert!(verify_signature_rejects_unsigned())\n").unwrap();
    let (f2, _) = e.alice.commit_ephemeral(&ws, "test for the fix").unwrap();
    e.alice.set_tag("fix-tests", f2, false).unwrap();
    let mirror = Arc::new(MemoryBackend::new());
    let r = remote::push(&mut e.alice, mirror.clone(), true, &[], false).unwrap();
    assert!(r.tags_skipped.iter().any(|(t, _)| t == "fix-tests"), "{:?}", r.tags_skipped);
    assert!(backend_contains(&*mirror, b"verify_signature").is_empty());
}

#[test]
fn a_team_remote_does_not_get_a_plaintext_fix_before_release() {
    let mut e = embargoed_fix();
    let team = Arc::new(MemoryBackend::new());
    remote::push(&mut e.alice, team.clone(), false, &[], false).unwrap();
    assert!(backend_contains(&*team, b"verify_signature").is_empty());
    let bob = anon(team.clone());
    assert!(bob.exact().snapshot(&e.fix).unwrap().is_none());
    assert!(bob.exact().snapshot(&e.merge).unwrap().is_none());
    assert!(bob.view().tags.get("main").is_none_or(|t| t.target == e.main));
    e.alice.release_embargo(&e.embargo).unwrap();
    remote::push(&mut e.alice, team.clone(), false, &[], false).unwrap();
    let bob = anon(team);
    assert_eq!(bob.view().tags["main"].target, e.merge);
    assert!(bob.exact().snapshot(&e.fix).unwrap().is_some());
}
