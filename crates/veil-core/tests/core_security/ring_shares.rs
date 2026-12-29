
use std::sync::Arc;

use veil_core::{
    crypto::domains::{SIG_CONTEXT_HUB_DEVICE, SIG_CONTEXT_HUB_INVITE, SIG_CONTEXT_RING_CHANGE},
    hub::wire::{join_message, vouch_message, InviteKey},
    identity::{parse_public_identity, PublicIdentity},
    keychain::{KeyRing, Keychain, MemberGrant, RingChange, RingOp, Role, ShareProof, RING_FORMAT_SHARES},
    Identity, MemoryBackend, Repo,
};

const SCOPE: &str = "rule-abc";

fn pid(i: &Identity) -> PublicIdentity {
    parse_public_identity(&i.public_id()).unwrap()
}

fn device(id: &Identity, ring: Option<&KeyRing>) -> Repo {
    let fs = Arc::new(MemoryBackend::new());
    let repo = Repo::init_for_clone(fs, Some(id.clone()), &id.name).unwrap();
    if let Some(r) = ring {
        repo.keys().save_ring(r).unwrap();
    }
    repo
}

fn ring(keys: &Keychain) -> KeyRing {
    keys.load_ring(SCOPE).unwrap().unwrap()
}

fn vouch(by: &Identity, device: &Identity) -> ShareProof {
    ShareProof::Vouch {
        by: by.verifying_hex(),
        signature: by.sign(SIG_CONTEXT_HUB_DEVICE, &vouch_message(&pid(device)).unwrap()),
    }
}

fn joined(key: &InviteKey, person: &str, device: &Identity) -> ShareProof {
    ShareProof::Invite {
        key: key.public_hex(),
        signature: key.sign_join(person, &pid(device)).unwrap(),
    }
}

fn appended(r: &KeyRing, signer: &Identity, op: RingOp) -> KeyRing {
    let mut r = r.clone();
    let mut c = RingChange {
        seq: r.log.len() as u64,
        prev: r.log.last().map(|c| c.hash(&r.scope)).unwrap_or_default(),
        timestamp: veil_core::now_millis(),
        signer: signer.public_hex(),
        signing_key: signer.verifying_hex(),
        op,
        signature: String::new(),
    };
    c.signature = signer.sign(SIG_CONTEXT_RING_CHANGE, &c.signing_body(&r.scope));
    r.log.push(c);
    r.format = RING_FORMAT_SHARES;
    r
}

fn member(id: &Identity, name: &str, generation: u32, role: Role) -> MemberGrant {
    let p = pid(id);
    MemberGrant {
        id: p.member_id(),
        name: name.into(),
        signing_key: p.signing_hex(),
        binding: p.binding_hex(),
        role,
        generation,
        wrapped: veil_core::identity::wrap_key(&p.x25519, &[9; 32], SCOPE).unwrap(),
    }
}

fn start() -> (Identity, Identity, Repo) {
    let admin = Identity::generate("admin");
    let alice = Identity::generate("alice");
    let a = device(&admin, None);
    a.keys().create_scope(SCOPE).unwrap();
    a.keys().grant(SCOPE, &alice.public_id(), "alice").unwrap();
    (admin, alice, a)
}

#[test]
fn a_person_shares_with_their_new_device_which_then_opens_the_key() {
    let (_admin, alice, a) = start();
    let laptop = Identity::generate("alice");
    let al = device(&alice, Some(&ring(a.keys())));
    al.keys().share(SCOPE, &laptop.public_id(), "alice", vouch(&alice, &laptop)).unwrap();
    let r = ring(al.keys());
    assert_eq!(r.format, RING_FORMAT_SHARES);
    let lp = device(&laptop, Some(&r));
    assert_eq!(lp.keys().sealing_key(SCOPE).unwrap().1, al.keys().sealing_key(SCOPE).unwrap().1, "the shared device holds the key");
    assert_eq!(a.keys().merge_ring(&r).unwrap(), veil_core::keychain::RingMerge::Updated);
}

#[test]
fn shares_without_a_proof_from_outside_the_server_are_refused() {
    let (admin, alice, a) = start();
    let r = ring(a.keys());
    let st = r.verify().unwrap();
    let g = st.generation;
    let mal = Identity::generate("alice");
    let bob = Identity::generate("bob");
    let other = Identity::generate("alice");
    let grant = || member(&mal, "alice", g, Role::Member);
    let valid = appended(&r, &alice, RingOp::Share { member: grant(), proof: vouch(&alice, &mal) });
    assert!(valid.verify().unwrap().members.contains_key(&mal.public_hex()));

    let wrong_person = "vouch is not by a current device of the same person";
    let no_invite = "invite is not in this ring";
    let cases = [
        ("its own vouch", &alice, grant(), vouch(&mal, &mal), wrong_person),
        ("alice's vouch moved from another device", &alice, grant(), vouch(&alice, &other), "vouch does not verify"),
        ("a vouch by someone not in the ring", &alice, grant(), vouch(&bob, &mal), wrong_person),
        ("a vouch by the admin", &alice, grant(), vouch(&admin, &mal), wrong_person),
        ("wrong name", &alice, member(&mal, "bob", g, Role::Member), vouch(&alice, &mal), wrong_person),
        ("signed by an outsider", &mal, grant(), vouch(&alice, &mal), "signer is not a member"),
        ("as an admin", &alice, member(&mal, "alice", g, Role::Admin), vouch(&alice, &mal), "never an admin"),
        ("future generation", &alice, member(&mal, "alice", g + 1, Role::Member), vouch(&alice, &mal), "wrong generation"),
        ("a join under no invite", &alice, grant(), joined(&InviteKey::generate(), "alice", &mal), no_invite),
        ("the device signs its join itself", &alice, grant(), ShareProof::Invite {
            key: mal.verifying_hex(),
            signature: mal.sign(SIG_CONTEXT_HUB_INVITE, &join_message("alice", &pid(&mal)).unwrap()),
        }, no_invite),
    ];
    for (what, signer, m, proof, reason) in cases {
        let bad = appended(&r, signer, RingOp::Share { member: m, proof });
        let err = bad.verify().unwrap_err();
        assert!(err.contains(reason), "{what}: {err}");
        assert!(matches!(a.keys().merge_ring(&bad).unwrap(), veil_core::keychain::RingMerge::Rejected(_)), "{what}");
    }
    let mut unbound = member(&mal, "alice", g, Role::Member);
    unbound.binding = None;
    let bad = appended(&r, &alice, RingOp::Share { member: unbound, proof: vouch(&alice, &mal) });
    let err = bad.verify().unwrap_err();
    assert!(err.contains("signing key and binding"), "{err}");
}
