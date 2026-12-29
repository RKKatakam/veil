
use serde_json::json;
use veil_core::{crypto::domains::SIG_CONTEXT_HUB_LOGIN, hub::wire::login_message, Identity};

use crate::support::*;

fn challenge(api: &Api, id: &Identity) -> String {
    let r = api.post_json(None, "/v1/auth/challenge", &json!({"key": id.verifying_hex()}));
    assert_eq!(r.status, 200);
    r.json()["challenge"].as_str().unwrap().to_string()
}

fn login_body(id: &Identity, signer: &Identity, challenge: &str, hub: &str, name: Option<&str>) -> serde_json::Value {
    json!({
        "key": id.verifying_hex(),
        "challenge": challenge,
        "hub": hub,
        "signature": signer.sign(SIG_CONTEXT_HUB_LOGIN, &login_message(hub, challenge)),
        "identity": id.public_id(),
        "name": name,
    })
}

#[test]
fn a_login_cannot_be_replayed_forged_or_relayed() {
    let hub = TestHub::start();
    let api = hub.api();
    let alice = Identity::generate("alice");
    let name = unique("alice");
    let ch = challenge(&api, &alice);
    let body = login_body(&alice, &alice, &ch, &api.authority, Some(&name));
    assert_eq!(api.post_json(None, "/v1/auth/login", &body).status, 200);
    let r = api.post_json(None, "/v1/auth/login", &body);
    assert_eq!(r.status, 401, "{}", String::from_utf8_lossy(&r.body));
    let mallory = Identity::generate("mallory");
    let ch = challenge(&api, &alice);
    let r = api.post_json(None, "/v1/auth/login", &login_body(&alice, &mallory, &ch, &api.authority, None));
    assert_eq!(r.status, 401);
    let ch = challenge(&api, &alice);
    let r = api.post_json(None, "/v1/auth/login", &login_body(&alice, &alice, &ch, "evil.example:443", None));
    assert_eq!(r.status, 401);
    let ch = challenge(&api, &alice);
    let r = api.post_json(None, "/v1/auth/login", &login_body(&mallory, &mallory, &ch, &api.authority, Some("m")));
    assert_eq!(r.status, 401);
    let ch = challenge(&api, &mallory);
    let mut b = login_body(&mallory, &mallory, &ch, &api.authority, Some(&unique("m")));
    b["identity"] = json!(alice.public_id());
    assert_eq!(api.post_json(None, "/v1/auth/login", &b).status, 400);
    for _ in 0..2 {
        let ch = challenge(&api, &mallory);
        let r = api.post_json(None, "/v1/auth/login", &login_body(&mallory, &mallory, &ch, &api.authority, Some(&name)));
        assert_eq!(r.status, 409);
        assert_eq!(r.json()["code"], "device_pending", "{}", String::from_utf8_lossy(&r.body));
        assert!(r.json().get("token").is_none());
    }
    let ch = challenge(&api, &mallory);
    let r = api.post_json(None, "/v1/auth/login", &login_body(&mallory, &mallory, &ch, &api.authority, None));
    assert_eq!(r.status, 409);
    let stranger = Identity::generate("stranger");
    let ch = challenge(&api, &stranger);
    let r = api.post_json(None, "/v1/auth/login", &login_body(&stranger, &stranger, &ch, &api.authority, None));
    assert_eq!(r.status, 401);
}

#[test]
fn expired_and_unknown_tokens_are_refused_never_downgraded() {
    let hub = TestHub::start_with_ttl(std::time::Duration::from_secs(2));
    let p = hub.person("ttl");
    let name = unique("ttl");
    let d = p.push_project(&hub, &name, "a.txt", "a", "a");
    let api = hub.api();
    p.ok(p.home.path(), &["login", &format!("veil://{}", hub.authority())]);
    let token = p.token();
    assert!(api.tips(Some(&token), &name).is_some());
    std::thread::sleep(std::time::Duration::from_secs(3));
    let r = api.get(Some(&token), &format!("/v1/projects/{name}/tips"));
    assert_eq!(r.status, 401, "an expired token is refused");
    let r = api.get(Some("not-a-token"), &format!("/v1/projects/{name}/tips"));
    assert_eq!(r.status, 401, "an unknown token is refused, not served as anyone");
    write_files(&d, &[("b.txt", "b")]);
    p.commit_main(&d, "b");
    p.ok(&d, &["push"]);
    assert_ne!(p.token(), token);
}
