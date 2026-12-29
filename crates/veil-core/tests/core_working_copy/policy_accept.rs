
use crate::adversarial_support;

use std::sync::Arc;

use adversarial_support::*;
use veil_core::{
    object::Object,
    policy::{load_accepted, HeldBack}, MemoryBackend, ObjectId, Repo, StorageBackend,
};

const ENV: &[u8] = b"DB_PASSWORD=prod-hunter2-Xk9mQ2vL7pR4\n";

fn incoming(repo: &mut Repo, base: ObjectId, files: &[(&str, &str)]) -> ObjectId {
    let ws = repo.ephemeral_workspace(base).unwrap();
    for (p, d) in files {
        ws.write(p, d).unwrap();
    }
    repo.commit_ephemeral(&ws, "incoming").unwrap().0
}

fn move_to(repo: &mut Repo, fs: &dyn StorageBackend, to: ObjectId) -> veil_core::builder::BuildReport {
    let old = repo.snapshot(&repo.workspace_wc(WS).unwrap()).unwrap().tree;
    let wc = repo.new_change(WS, vec![to], "").unwrap();
    let new = repo.snapshot(&wc).unwrap().tree;
    repo.checkout_tree(fs, Some(&old), &new).unwrap();
    repo.snapshot_workspace(WS, fs).unwrap().report
}

fn setup() -> (Repo, Arc<MemoryBackend>, ObjectId) {
    let (mut repo, fs, _) = new_repo("alice");
    fs.write(&p(".env"), ENV).unwrap();
    let main = commit_files(&mut repo, &*fs, &[("README", "hi\n")], "v1");
    (repo, fs, main)
}

fn assert_public_env(repo: &Repo, snap: &ObjectId) {
    let e = file_entry(repo, snap, ".env").unwrap();
    assert!(e.visibility.is_public());
    assert_eq!(repo.store().get(&e.id).unwrap(), Object::Blob(ENV.to_vec()));
}

#[test]
fn an_incoming_weakening_is_held_back_reported_and_applied_only_once_accepted() {
    let (mut repo, fs, main) = setup();
    let pr = incoming(&mut repo, main, &[(".veilpolicy", ".env public!\n")]);
    let report = move_to(&mut repo, &*fs, pr);
    let wc = snap(&mut repo, &*fs);
    assert!(file_entry(&repo, &wc, ".env").is_none());
    let want = HeldBack {
        path: p(".env"),
        accepted: "isolate".into(),
        wanted: "public!".into(),
        dir: false,
    };
    assert_eq!(report.policy_held_back, vec![want]);
    assert!(report.isolated.contains(&p(".env")), "still local-only (and backed up)");
    let held = repo.policy_held_back(&*fs).unwrap();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].path, p(".env"));

    let accepted = repo.accept_policy(&*fs).unwrap();
    assert_eq!(accepted, held);
    let out = repo.snapshot_workspace(WS, &*fs).unwrap();
    assert!(out.report.policy_held_back.is_empty());
    assert_public_env(&repo, &out.snapshot);
}

#[test]
fn the_members_own_edit_of_the_policy_applies_at_once() {
    let (mut repo, fs, _) = setup();
    fs.write(&p(".veilpolicy"), b".env public!\n").unwrap();
    let out = repo.snapshot_workspace(WS, &*fs).unwrap();
    assert!(out.report.policy_held_back.is_empty());
    assert_public_env(&repo, &out.snapshot);
    assert_eq!(load_accepted(&*fs).unwrap().unwrap(), b".env public!\n");
}
