
use std::{path::Path, time::Duration};

use veil_core::{
    identity::{parse_public_identity, PublicIdentity},
    keychain::{KeyRing, RingState},
    policy::{rule_scope_of, DEFAULT_SCOPE},
    Identity,
};

use crate::support::*;

pub(crate) fn pid(i: &Identity) -> PublicIdentity {
    parse_public_identity(&i.public_id()).unwrap()
}

pub(crate) fn sql(hub: &TestHub, q: &str, binds: &[&str]) {
    let db = hub.hub().db.clone();
    for attempt in 0.. {
        let mut query = sqlx::query(q);
        for b in binds {
            query = query.bind(*b);
        }
        match hub.rt.block_on(query.execute(&db)) {
            Ok(r) => {
                assert_eq!(r.rows_affected(), 1, "{q}");
                return;
            }
            Err(e) if attempt < 100 && lost_race(&e) => std::thread::sleep(Duration::from_millis(20 + attempt * 10)),
            Err(e) => panic!("{q}: {e:?}"),
        }
    }
}

pub(crate) fn lost_race(e: &sqlx::Error) -> bool {
    matches!(e.as_database_error().and_then(|d| d.code()).as_deref(), Some("40001" | "40P01"))
}

pub(crate) fn bill_scope() -> String {
    rule_scope_of(BILL_DIR)
}

pub(crate) fn ring(hub: &TestHub, p: &Project, scope: &str) -> (KeyRing, RingState) {
    let r = hub.api().get(Some(&p.admin.token()), &format!("/v1/projects/{}/rings/{scope}", p.name));
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let ring: KeyRing = serde_json::from_slice(&r.body).unwrap();
    let st = ring.verify().unwrap();
    (ring, st)
}

pub(crate) fn member_of(st: &RingState, who: &Identity) -> bool {
    st.members.contains_key(&who.public_hex())
}

pub(crate) fn link_in(out: &str) -> String {
    out.lines().map(str::trim).find(|l| l.starts_with("veil://") && l.contains("#invite=")).unwrap_or_else(|| panic!("no link in:\n{out}")).to_string()
}

pub(crate) fn clone(hub: &TestHub, p: &Project, who: &Person, name: &str) -> std::path::PathBuf {
    let d = who.dir(name);
    who.clone_trusting(&hub.url(&p.name), &d, &p.fp);
    d
}

pub(crate) fn invited(hub: &TestHub, p: &Project, prefix: &str) -> (Person, String) {
    let who = hub.newcomer(prefix);
    let out = p.admin.ok(&p.dir, &["invite", &who.name, "--to", "finance"]);
    let link = link_in(&out);
    let out = who.ok(who.home.path(), &["join", &link]);
    assert!(out.contains("Joined"), "{out}");
    (who, link)
}

#[test]
fn an_invite_confirms_a_device_and_a_member_shares_the_key() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let f = clone(&hub, &p, &p.fin, "f");
    let (newbie, link) = invited(&hub, &p, "newbie");
    let (url, fragment) = link.split_once("#invite=").unwrap();
    assert_eq!(url, hub.url(&p.name));
    let fields: Vec<_> = fragment.split(':').collect();
    let [person, secret, fp] = fields[..] else { panic!("invalid invite fields") };
    assert_eq!(person, newbie.name);
    assert_eq!(fp, p.fp.replace('-', ""));
    let key = veil_core::hub::wire::InviteKey::from_hex(secret).expect("invite secret").public_hex();
    let (_, before) = ring(&hub, &p, &bill_scope());
    let invite = &before.invites[&key];
    assert_eq!(invite.person, newbie.name);
    assert!(!invite.used);
    let d = clone(&hub, &p, &newbie, "early");
    assert!(d.join(BILL_DIR).join("acme/invoice.txt").exists());
    assert!(!d.join(BILL_DIR).join(".env").exists());
    let out = p.fin.ok(&f, &["share-keys"]);
    assert!(out.contains("shared with a confirmed device of"), "{out}");
    let (_, st) = ring(&hub, &p, &bill_scope());
    assert!(member_of(&st, &newbie.identity()), "the invited device has no key");
    let used = &st.invites[&key];
    assert_eq!(used.person, newbie.name);
    assert!(used.used, "the invite is used up");
    let (_, team) = ring(&hub, &p, DEFAULT_SCOPE);
    assert!(!member_of(&team, &newbie.identity()), "a finance member was given the admins' key");
    let d = clone(&hub, &p, &newbie, "c");
    assert!(std::fs::read_to_string(d.join(BILL_DIR).join(".env")).unwrap().contains(ENV_MARK));
    let tables = ["invites", "devices", "device_vouches", "rings", "audit_log", "key_requests", "people", "sessions"];
    for t in tables {
        let rows: Vec<String> = hub.rt.block_on(sqlx::query_scalar(&format!("SELECT CAST(t AS TEXT) FROM {t} t")).fetch_all(&hub.hub().db)).unwrap();
        assert!(!rows.iter().any(|r| r.contains(secret)), "the invite's secret is in the server's table {t}");
    }
    let local = everything_in(hub._dir.path());
    assert_no_marker(&local, &[secret], "server files");
    let pid = project_id(&hub, &p.name);
    let h = hub.hub();
    let mut objects = Vec::new();
    for key in project_keys(&hub, pid) {
        let raw = hub.rt.block_on(h.objects.blob_store().get(&key)).unwrap().expect("listed object");
        let decoded = stored_bytes(Path::new(&key), &raw);
        objects.push((key, decoded));
    }
    assert!(has_marker(&objects, PUBLIC_MARK), "the project store includes the public fixture");
    assert_no_marker(&objects, &[secret], "project objects");
}
