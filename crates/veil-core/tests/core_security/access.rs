
use crate::adversarial_support::{new_repo, p, WS};
use std::sync::Arc;

use serde_json::Value;
use veil_core::{
    remote,
    revset::resolve,
    tree::lookup,
    Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VeilError,
};

const RING: &str = ".veil/meta/keyrings/team.json";

struct Peer {
    repo: Repo,
    fs: Arc<MemoryBackend>,
    id: Identity,
}

fn peer(name: &str) -> Peer {
    let (repo, fs, id) = new_repo(name);
    Peer { repo, fs, id }
}

fn clone_of(name: &str, remote: &Arc<MemoryBackend>) -> Peer {
    let fs = Arc::new(MemoryBackend::new());
    let id = Identity::generate(name);
    let mut repo = Repo::init_for_clone(fs.clone(), Some(id.clone()), name).unwrap();
    remote::pull(&mut repo, "origin", remote.clone()).unwrap();
    Peer { repo, fs, id }
}

fn clone_as(id: &Identity, remote: &Arc<MemoryBackend>) -> Repo {
    let fs = Arc::new(MemoryBackend::new());
    let mut repo = Repo::init_for_clone(fs, Some(id.clone()), &id.name).unwrap();
    remote::pull(&mut repo, "origin", remote.clone()).unwrap();
    repo
}

fn read_json(fs: &dyn StorageBackend, path: &str) -> Value {
    serde_json::from_slice(&fs.read(&p(path)).unwrap()).unwrap()
}

fn write_json(fs: &dyn StorageBackend, path: &str, v: &Value) {
    fs.write(&p(path), &serde_json::to_vec_pretty(v).unwrap()).unwrap();
}

fn members(repo: &Repo) -> Vec<String> {
    let st = repo.keys().ring_state("team").unwrap().unwrap().unwrap();
    let mut names: Vec<String> = st.members.values().map(|m| m.name.clone()).collect();
    names.sort();
    names
}

fn commit_cloaked(peer: &mut Peer, path: &str, content: &str, msg: &str) -> ObjectId {
    peer.fs.write(&p(".veilpolicy"), b"secret/ cloak team\n").unwrap();
    peer.fs.write(&p(path), content.as_bytes()).unwrap();
    peer.repo.snapshot_workspace(WS, &*peer.fs).unwrap();
    let (c, _) = peer.repo.commit_working_copy(WS, msg).unwrap();
    peer.repo.set_tag("main", c, true).unwrap();
    c
}

fn read(repo: &Repo, rev: &ObjectId, path: &str) -> veil_core::Result<Vec<u8>> {
    let tree = repo.snapshot(rev).unwrap().tree;
    let e = lookup(repo.store(), &tree, &p(path)).unwrap().unwrap();
    assert!(repo.store().has(&e.id), "missing {path}");
    repo.store().read_entry(&e)
}

fn team_with_bob() -> (Peer, Identity, Arc<MemoryBackend>) {
    let mut alice = peer("alice");
    let bob = Identity::generate("bob");
    alice.repo.keys().grant("team", &bob.public_id(), "bob").unwrap();
    commit_cloaked(&mut alice, "secret/.env.plan", "v1 plan\n", "v1");
    let remote = Arc::new(MemoryBackend::new());
    remote::push(&mut alice.repo, remote.clone(), false, &[], false).unwrap();
    (alice, bob, remote)
}

#[test]
fn revoke_then_pull_from_a_remote_that_still_lists_the_member() {
    let (mut alice, bob, remote) = team_with_bob();
    assert!(alice.repo.keys().revoke("team", &bob.public_id()).unwrap());
    let rep = remote::pull(&mut alice.repo, "origin", remote.clone()).unwrap();
    assert_eq!(members(&alice.repo), vec!["alice"], "{:?}", rep.warnings);
    remote::push(&mut alice.repo, remote.clone(), false, &[], false).unwrap();
    remote::pull(&mut alice.repo, "origin", remote.clone()).unwrap();
    assert_eq!(members(&alice.repo), vec!["alice"]);
    let on_remote = Repo::open(remote.clone(), None, "remote").unwrap();
    assert_eq!(members(&on_remote), vec!["alice"]);
}

#[test]
fn revoke_push_and_a_stale_replica_cannot_undo_it() {
    let (mut alice, bob, remote) = team_with_bob();
    let mut carol = clone_of("carol", &remote);
    assert_eq!(members(&carol.repo), vec!["alice", "bob"]);

    alice.repo.keys().revoke("team", &bob.public_id()).unwrap();
    remote::push(&mut alice.repo, remote.clone(), false, &[], false).unwrap();

    let rep = remote::push(&mut carol.repo, remote.clone(), false, &[], false).unwrap();
    let on_remote = Repo::open(remote.clone(), None, "remote").unwrap();
    assert_eq!(members(&on_remote), vec!["alice"], "stale push ignored: {:?}", rep.warnings);

    remote::pull(&mut carol.repo, "origin", remote.clone()).unwrap();
    assert_eq!(members(&carol.repo), vec!["alice"]);

    remote::pull(&mut alice.repo, "carol", carol.fs.clone()).unwrap();
    assert_eq!(members(&alice.repo), vec!["alice"]);
}

#[test]
fn revoked_member_reads_history_but_not_new_content() {
    let (mut alice, bob, remote) = team_with_bob();
    let v1 = resolve(&alice.repo, "main", WS).unwrap();
    alice.repo.keys().revoke("team", &bob.public_id()).unwrap();
    let v2 = commit_cloaked(&mut alice, "secret/.env.plan", "v2 plan: after revocation\n", "v2");
    commit_cloaked(&mut alice, "secret/.env.new", "brand new\n", "v3");
    let v3 = resolve(&alice.repo, "main", WS).unwrap();
    remote::push(&mut alice.repo, remote.clone(), false, &[], false).unwrap();

    let bob_repo = clone_as(&bob, &remote);
    assert_eq!(read(&bob_repo, &v1, "secret/.env.plan").unwrap(), b"v1 plan\n", "history stays readable");
    assert!(matches!(read(&bob_repo, &v2, "secret/.env.plan"), Err(VeilError::Redacted { .. })));
    assert!(matches!(read(&bob_repo, &v3, "secret/.env.new"), Err(VeilError::Redacted { .. })));
    assert!(!bob_repo.keys().is_member("team"));

    let mut v = read_json(&**bob_repo.backend(), RING);
    let log = v["log"].as_array_mut().unwrap();
    log.truncate(2); // drop the revocation
    write_json(&**bob_repo.backend(), RING, &v);
    let bob_repo = Repo::open(bob_repo.backend().clone(), Some(bob.clone()), "bob").unwrap();
    assert_eq!(members(&bob_repo), ["alice", "bob"]);
    assert!(bob_repo.keys().is_member("team"));
    assert_eq!(read(&bob_repo, &v1, "secret/.env.plan").unwrap(), b"v1 plan\n");
    assert!(matches!(read(&bob_repo, &v2, "secret/.env.plan"), Err(VeilError::Redacted { .. })));

    let alice_clone = clone_as(&alice.id, &remote);
    assert_eq!(read(&alice_clone, &v1, "secret/.env.plan").unwrap(), b"v1 plan\n");
    assert_eq!(read(&alice_clone, &v2, "secret/.env.plan").unwrap(), b"v2 plan: after revocation\n");
    assert_eq!(read(&alice_clone, &v3, "secret/.env.new").unwrap(), b"brand new\n");
}

#[test]
fn members_granted_after_a_rotation_read_all_generations() {
    let (mut alice, bob, remote) = team_with_bob();
    let v1 = resolve(&alice.repo, "main", WS).unwrap();
    alice.repo.keys().revoke("team", &bob.public_id()).unwrap();
    let v2 = commit_cloaked(&mut alice, "secret/.env.plan", "v2\n", "v2");
    let dave = Identity::generate("dave");
    alice.repo.keys().grant("team", &dave.public_id(), "dave").unwrap();
    remote::push(&mut alice.repo, remote.clone(), false, &[], false).unwrap();
    let dave_repo = clone_as(&dave, &remote);
    assert_eq!(read(&dave_repo, &v1, "secret/.env.plan").unwrap(), b"v1 plan\n");
    assert_eq!(read(&dave_repo, &v2, "secret/.env.plan").unwrap(), b"v2\n");
}
