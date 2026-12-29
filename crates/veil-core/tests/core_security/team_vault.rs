
use crate::adversarial_support;

use std::sync::Arc;

use adversarial_support::{backend_contains, new_repo, p};
use veil_core::{
    fsck, remote,
    team_vault::TEAM_VAULT_DIR,
    Identity, MemoryBackend, Repo, StorageBackend, VeilError,
};

struct Peer {
    repo: Repo,
    fs: Arc<MemoryBackend>,
}

fn peer(name: &str) -> Peer {
    let (repo, fs, _) = new_repo(name);
    Peer { repo, fs }
}

fn clone_as(id: Identity, fs: Arc<MemoryBackend>, remote: &Arc<MemoryBackend>) -> Peer {
    let name = id.name.clone();
    let mut repo = Repo::init_for_clone(fs.clone(), Some(id), &name).unwrap();
    remote::pull(&mut repo, "origin", remote.clone()).unwrap();
    Peer { repo, fs }
}

fn push(p: &mut Peer, remote: &Arc<MemoryBackend>) -> remote::SyncReport {
    remote::push(&mut p.repo, remote.clone(), false, &[], false).unwrap()
}

fn pull(p: &mut Peer, remote: &Arc<MemoryBackend>) -> remote::SyncReport {
    remote::pull(&mut p.repo, "origin", remote.clone()).unwrap()
}

fn set(p: &Peer, name: &str, value: &str) {
    p.repo.keys().team_secret_write("team", name, Some(value)).unwrap();
}

fn get(p: &Peer, name: &str) -> Option<String> {
    p.repo.keys().team_vault("team").unwrap().get(name).and_then(|e| e.value.clone())
}

fn record_files(fs: &dyn StorageBackend, scope: &str) -> Vec<String> {
    let dir = p(&format!("{TEAM_VAULT_DIR}/{scope}"));
    if !fs.exists(&dir).unwrap() {
        return vec![];
    }
    fs.list_dir(&dir).unwrap().into_iter().map(|e| e.name).collect()
}

fn team() -> (Peer, Peer, Arc<MemoryBackend>) {
    let mut alice = peer("alice");
    let remote = Arc::new(MemoryBackend::new());
    let bob_id = Identity::generate("bob");
    alice.repo.keys().grant("team", &bob_id.public_id(), "bob").unwrap();
    push(&mut alice, &remote);
    let bob = clone_as(bob_id, Arc::new(MemoryBackend::new()), &remote);
    (alice, bob, remote)
}

#[test]
fn set_get_list_rm_round_trip_and_names_are_sealed() {
    let alice = peer("alice");
    set(&alice, "STRIPE_LIVE_KEY", "sk_live_round_trip_value");
    set(&alice, "DATABASE_URL", "postgres://u:p@h/db");
    assert_eq!(get(&alice, "STRIPE_LIVE_KEY").as_deref(), Some("sk_live_round_trip_value"));
    let v = alice.repo.keys().team_vault("team").unwrap();
    let names: Vec<&str> = v.live().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["DATABASE_URL", "STRIPE_LIVE_KEY"]);
    assert_eq!(v.get("STRIPE_LIVE_KEY").unwrap().signer_name, "alice");
    for needle in ["STRIPE_LIVE_KEY", "sk_live_round_trip_value", "DATABASE_URL", "postgres://"] {
        assert!(backend_contains(&*alice.fs, needle.as_bytes()).is_empty(), "{needle} in plaintext");
    }
    alice.repo.keys().team_secret_write("team", "DATABASE_URL", None).unwrap();
    assert_eq!(get(&alice, "DATABASE_URL"), None);
    assert!(alice
        .repo
        .keys()
        .team_secret_write("team", "DATABASE_URL", None)
        .unwrap_err()
        .is_not_found());
    for i in 0..5 {
        set(&alice, "STRIPE_LIVE_KEY", &format!("v{i}"));
    }
    assert_eq!(get(&alice, "STRIPE_LIVE_KEY").as_deref(), Some("v4"));
    assert_eq!(record_files(&*alice.fs, "team").len(), 2);
    let report = fsck::fsck_repo(&alice.repo).unwrap();
    assert!(report.findings.is_empty(), "{:?}", report.findings);
    alice
        .fs
        .write(&p(&format!("{TEAM_VAULT_DIR}/team/{}.json", "b".repeat(64))), b"{}")
        .unwrap();
    let report = fsck::fsck_repo(&alice.repo).unwrap();
    assert!(report.is_ok());
    assert_eq!(report.count(fsck::Severity::Warning), 1, "{:?}", report.findings);
}

#[test]
fn names_and_values_are_validated() {
    let alice = peer("alice");
    let k = alice.repo.keys();
    for bad in ["", "1ABC", "A=B", "A B", "\u{1b}[31m", "Ä", &"A".repeat(200)] {
        let err = k.team_secret_write("team", bad, Some("v")).unwrap_err();
        assert!(matches!(&err, VeilError::Repo(m) if m.contains("invalid secret name")), "{bad:?}: {err}");
    }
    for (value, reason) in [("nul\0byte", "NUL byte"), (&"x".repeat(70_000), "at most")] {
        let err = k.team_secret_write("team", "A", Some(value)).unwrap_err();
        assert!(matches!(&err, VeilError::Repo(m) if m.contains(reason)), "{err}");
    }
    let absent = k.team_secret_write("nosuchscope", "A", Some("v")).unwrap_err();
    assert!(matches!(&absent, VeilError::NotFound(m) if m.contains("nosuchscope")), "{absent}");
    let invalid = k.team_secret_write("../x", "A", Some("v")).unwrap_err();
    assert!(matches!(&invalid, VeilError::Policy(m) if m.contains("invalid scope name")), "{invalid}");
    set(&alice, "A", "v");
    assert_eq!(get(&alice, "A").as_deref(), Some("v"));
}

#[test]
fn padding_hides_value_length() {
    let alice = peer("alice");
    set(&alice, "A", "x");
    set(&alice, "B", &"y".repeat(60));
    let sizes: Vec<u64> = record_files(&*alice.fs, "team")
        .iter()
        .map(|f| alice.fs.read(&p(&format!("{TEAM_VAULT_DIR}/team/{f}"))).unwrap().len() as u64)
        .collect();
    assert_eq!(sizes[0], sizes[1], "a 1-byte and a 60-byte secret give different record sizes");
}

#[test]
fn entries_sync_through_a_team_remote_both_ways() {
    let (mut alice, mut bob, remote) = team();
    set(&alice, "API_TOKEN", "tok-from-alice");
    push(&mut alice, &remote);
    pull(&mut bob, &remote);
    assert_eq!(get(&bob, "API_TOKEN").as_deref(), Some("tok-from-alice"));
    set(&bob, "API_TOKEN", "tok-from-bob");
    set(&bob, "OTHER", "o");
    push(&mut bob, &remote);
    pull(&mut alice, &remote);
    assert_eq!(get(&alice, "OTHER").as_deref(), Some("o"));
    let deletion = bob.repo.keys().team_secret_write("team", "OTHER", None).unwrap();
    push(&mut bob, &remote);
    pull(&mut alice, &remote);
    assert_eq!(get(&alice, "API_TOKEN").as_deref(), Some("tok-from-bob"));
    assert_eq!(get(&alice, "OTHER"), None);
    let received = alice.repo.keys().team_vault("team").unwrap();
    assert_eq!(received.entries["OTHER"].record, deletion.record);
    assert!(received.entries["OTHER"].value.is_none());
    for needle in ["API_TOKEN", "tok-from-alice", "tok-from-bob", "OTHER"] {
        assert!(backend_contains(&*remote, needle.as_bytes()).is_empty(), "{needle} on the team remote");
    }
}

#[test]
fn concurrent_writes_converge_on_one_winner() {
    let (mut alice, mut bob, remote) = team();
    set(&alice, "K", "alice-value");
    set(&bob, "K", "bob-value");
    push(&mut alice, &remote);
    push(&mut bob, &remote);
    pull(&mut alice, &remote);
    pull(&mut bob, &remote);
    let a = alice.repo.keys().team_vault("team").unwrap().get("K").unwrap().clone();
    let b = bob.repo.keys().team_vault("team").unwrap().get("K").unwrap().clone();
    assert_eq!(a.record, b.record);
    assert_eq!(a.value, b.value);
    set(&alice, "K", "after-seeing-both");
    let w = alice.repo.keys().team_vault("team").unwrap().get("K").unwrap().clone();
    assert!(w.timestamp > a.timestamp);
    push(&mut alice, &remote);
    pull(&mut bob, &remote);
    assert_eq!(get(&bob, "K").as_deref(), Some("after-seeing-both"));
}
