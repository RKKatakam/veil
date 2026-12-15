
use std::sync::Arc;

use veil_core::{
    keychain::{Keychain, KeyRing, Role},
    policy::rule_scope_of,
    Identity, MemoryBackend, StorageBackend,
};

use crate::{secrets2::*, support::*};

fn server_ring(scope: &str, srv: &Identity, members: &[(&str, &str, Role)]) -> KeyRing {
    let kc = Keychain::new(Arc::new(MemoryBackend::new()) as Arc<dyn StorageBackend>, Some(srv.clone()), "server".into());
    kc.set_format(7);
    kc.create_scope(scope).unwrap();
    for (id, name, role) in members {
        kc.grant_role(scope, id, name, *role).unwrap();
    }
    kc.load_ring(scope).unwrap().unwrap()
}

fn plant_ring(hub: &TestHub, p: &Project, ring: &KeyRing) {
    let body = serde_json::to_string(ring).unwrap();
    sql(
        hub,
        "INSERT INTO rings (project_id, scope, body) SELECT id, $1, $2 FROM projects WHERE name = $3 \
         ON CONFLICT (project_id, scope) DO UPDATE SET body = EXCLUDED.body",
        &[&ring.scope, &body, &p.name],
    );
}

fn list_device(hub: &TestHub, person: &str, dev: &Identity) {
    let fp = veil_core::hub::wire::device_fingerprint(&pid(dev)).unwrap();
    sql(
        hub,
        "INSERT INTO devices (person_id, signing_key, public_identity, created_at, fingerprint) SELECT id, $1, $2, 0, $3 FROM people WHERE name = $4",
        &[&dev.verifying_hex(), &dev.public_id(), &fp, &person.to_string()],
    );
}

#[test]
fn bug_840_a_ring_the_server_made_never_confirms_a_device() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let newbie = hub.person("newbie");
    let srv = Identity::generate("srv");
    let mal = Identity::generate(&newbie.name);
    list_device(&hub, &newbie.name, &mal);
    plant_ring(&hub, &p, &server_ring("decoy", &srv, &[(&mal.public_id(), &newbie.name, Role::Member)]));
    p.admin.ok(&p.dir, &["pull"]);
    let out = p.admin.ok(&p.dir, &["group", "add", "finance", &newbie.name]);
    let (_, st) = ring(&hub, &p, &bill_scope());
    assert!(!member_of(&st, &mal), "billing/'s key was wrapped for the server's device:\n{out}");
}

#[test]
fn bug_841_a_ring_the_server_made_never_seals_a_secret() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let srv = Identity::generate(&p.admin.name);
    let scope = rule_scope_of("infra");
    let admin = p.admin.identity();
    plant_ring(&hub, &p, &server_ring(&scope, &srv, &[(&admin.public_id(), &p.admin.name, Role::Admin)]));
    p.admin.ok(&p.dir, &["group", "create", "ops"]);
    let err = p.admin.fails(&p.dir, &["access", "infra/", "ops"]);
    assert!(err.contains("the server refused the key ring"), "{err}");
    write_files(&p.dir, &[("infra/.env", "TOKEN=MARKER-INFRA-SECRET-5d1e0c77\n")]);
    p.admin.commit_main(&p.dir, "infra secrets");
    p.admin.ok(&p.dir, &["push"]);
    let repo = veil_core::Repo::open(Arc::new(veil_core::DiskBackend::new(&p.dir)), Some(srv), "test").unwrap();
    let tip = repo.view().tags["main"].target;
    let tree = repo.snapshot(&tip).unwrap().tree;
    let e = veil_core::tree::lookup(repo.store(), &tree, &veil_core::VPath::new("infra/.env").unwrap()).unwrap();
    assert!(e.is_none(), "infra/.env was recorded under a ring the server made: {e:?}");
}

#[test]
fn bug_842_removing_an_invited_person_cancels_their_invite() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let alice = hub.person("alice");
    let out = p.admin.ok(&p.dir, &["invite", &alice.name, "--to", "finance"]);
    let link = link_in(&out);
    p.admin.ok(&p.dir, &["group", "remove", "finance", &alice.name]);
    let err = alice.fails(alice.home.path(), &["join", &link]);
    assert!(err.contains("no such invite"), "{err}");
    let groups = p.admin.ok(&p.dir, &["group", "list"]);
    let finance = groups.lines().find(|l| l.starts_with("finance")).unwrap_or_default().to_string();
    assert!(!finance.contains(&alice.name), "the removed person joined finance anyway: {finance}");
    let newbie = hub.newcomer("newbie");
    let link = link_in(&p.admin.ok(&p.dir, &["invite", &newbie.name, "--to", "finance"]));
    let out = p.admin.run(&p.dir, &["group", "remove", "finance", &newbie.name]);
    assert!(out.status.success(), "an invite to someone who has not joined cannot be taken back: {}", String::from_utf8_lossy(&out.stderr));
    newbie.fails(newbie.home.path(), &["join", &link]);
}

#[test]
fn bug_843_an_admin_removes_a_device_only_for_their_own_project() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let f = clone(&hub, &p, &p.fin, "f");
    let evil = hub.person("evil");
    let name = unique("evil");
    let dir = evil.dir("proj");
    std::fs::create_dir_all(&dir).unwrap();
    evil.ok(&dir, &["init"]);
    write_files(&dir, &[("a.txt", "a")]);
    evil.ok(&dir, &["remote", "add", "origin", &hub.url(&name)]);
    evil.commit_main(&dir, "x");
    evil.ok(&dir, &["push"]);
    evil.ok(&dir, &["group", "create", "g"]);
    evil.ok(&dir, &["group", "add", "g", &p.fin.name]);
    let r = hub.api().post_json(
        Some(&evil.token()),
        "/v1/devices/remove",
        &serde_json::json!({"device": p.fin.identity().public_id(), "project": name}),
    );
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let out = p.fin.run(&f, &["pull"]);
    assert!(out.status.success(), "an outsider's project removed fin's device from fin's own project: {}", String::from_utf8_lossy(&out.stderr));
    let r = hub.api().get(Some(&p.fin.token()), &format!("/v1/projects/{name}/tips"));
    assert_eq!(r.status, 403, "{}", String::from_utf8_lossy(&r.body));
    let pending = hub.api().get(Some(&p.admin.token()), &format!("/v1/projects/{}/keys/pending", p.name)).json();
    for d in pending.as_array().unwrap() {
        assert!(d["removed"].as_array().unwrap().is_empty(), "fin's own project lists the device as removed: {pending}");
    }
    let devices = hub.api().get(Some(&p.admin.token()), &format!("/v1/people/{}/devices", p.fin.name)).json();
    assert!(devices["removed"].as_array().unwrap().is_empty(), "{devices}");
    p.admin.ok(&p.dir, &["share-keys"]);
    assert!(member_of(&ring(&hub, &p, &bill_scope()).1, &p.fin.identity()), "fin's own project rotated fin's device away");
}

#[test]
fn bug_844_an_interrupted_rule_keys_move_is_finished_by_a_rerun() {
    let hub = TestHub::start();
    let admin = hub.person("admin");
    let dev = hub.person("dev");
    let name = unique("old");
    let dir = admin.dir("proj");
    std::fs::create_dir_all(&dir).unwrap();
    admin.ok(&dir, &["init"]);
    let s2 = std::fs::read_to_string(dir.join(".veilpolicy")).unwrap();
    std::fs::write(dir.join(".veilpolicy"), s2.replace("cloak rule", "cloak team")).unwrap();
    write_files(&dir, &[("src/lib.rs", "fn main() {}")]);
    admin.ok(&dir, &["remote", "add", "origin", &hub.url(&name)]);
    admin.commit_main(&dir, "s1");
    admin.ok(&dir, &["push"]);
    admin.ok(&dir, &["group", "create", "devs"]);
    admin.ok(&dir, &["group", "add", "devs", &dev.name, "--confirm", &dev.fingerprint()]);
    admin.ok(&dir, &["access", "src/", "devs"]);
    admin.commit_main(&dir, "access");
    admin.ok(&dir, &["push"]);
    let text = std::fs::read_to_string(dir.join(".veilpolicy")).unwrap();
    let rewritten: Vec<String> = text
        .lines()
        .map(|l| {
            let f = veil_core::policy::split_fields(l);
            if f.len() == 3 && f[1] == "cloak" && f[2] == "team" { format!("{:<25}cloak rule", f[0]) } else { l.to_string() }
        })
        .collect();
    std::fs::write(dir.join(".veilpolicy"), rewritten.join("\n") + "\n").unwrap();
    let out = admin.ok(&dir, &["upgrade", "--rule-keys"]);
    let repo = veil_core::Repo::open(Arc::new(veil_core::DiskBackend::new(&dir)), None, "test").unwrap();
    let team = repo.keys().ring_state(veil_core::policy::DEFAULT_SCOPE).unwrap().unwrap().unwrap();
    assert!(!member_of(&team, &dev.identity()), "the move was reported done and team still holds a non-admin:\n{out}");
}

pub(crate) fn second_project(hub: &TestHub, p: &Project) -> (String, std::path::PathBuf) {
    let b = unique("bee");
    let bdir = p.admin.dir(&unique("b"));
    std::fs::create_dir_all(&bdir).unwrap();
    p.admin.ok(&bdir, &["init"]);
    write_files(&bdir, &[("README.md", "b")]);
    p.admin.ok(&bdir, &["remote", "add", "origin", &hub.url(&b)]);
    p.admin.commit_main(&bdir, "b");
    p.admin.ok(&bdir, &["push"]);
    p.admin.ok(&bdir, &["group", "create", "finance"]);
    p.admin.ok(&bdir, &["group", "add", "finance", &p.sec.name, "--confirm", &p.sec.fingerprint()]);
    p.admin.ok(&bdir, &["access", &format!("{BILL_DIR}/"), "finance"]);
    p.admin.commit_main(&bdir, "access");
    p.admin.ok(&bdir, &["push"]);
    (b, bdir)
}

pub(crate) fn plant_in(hub: &TestHub, project: &str, ring: &KeyRing) {
    let body = serde_json::to_string(ring).unwrap();
    sql(
        hub,
        "INSERT INTO rings (project_id, scope, body) SELECT id, $1, $2 FROM projects WHERE name = $3 \
         ON CONFLICT (project_id, scope) DO UPDATE SET body = EXCLUDED.body",
        &[&ring.scope, &body, &project.to_string()],
    );
}

pub(crate) fn a_finance_opens(hub: &TestHub, p: &Project, dir: &std::path::Path, path: &str) -> bool {
    let repo = veil_core::Repo::open(Arc::new(veil_core::DiskBackend::new(dir)), None, "test").unwrap();
    let tip = repo.view().tags["main"].target;
    let tree = repo.snapshot(&tip).unwrap().tree;
    let Some(e) = veil_core::tree::lookup(repo.store(), &tree, &veil_core::VPath::new(path).unwrap()).unwrap() else { return false };
    let raw = (e.id, repo.store().get_raw(&e.id).unwrap());
    let f = clone(hub, p, &p.fin, &unique("f"));
    opens(&p.fin, &f, &raw)
}

#[test]
fn bug_845_a_ring_of_another_project_never_seals_a_secret() {
    let hub = TestHub::start();
    let p = setup_project(&hub);
    let (b, bdir) = second_project(&hub, &p);
    let laptop = hub.new_device_of(&p.admin);
    p.admin.ok(&p.dir, &["identity", "confirm", &laptop.fingerprint()]);
    laptop.ok(laptop.home.path(), &["login", &format!("veil://{}", hub.authority()), "--ca", hub.ca.to_str().unwrap()]);
    assert!(member_of(&ring(&hub, &p, &bill_scope()).1, &laptop.identity()), "the laptop holds project A's billing/ key");
    let (a_ring, _) = ring(&hub, &p, &bill_scope());
    plant_in(&hub, &b, &a_ring);
    let bl = laptop.dir("b");
    laptop.clone_trusting(&hub.url(&b), &bl, &p.admin.project_fingerprint(&bdir));
    let out = laptop.ok(&bl, &["pull"]);
    assert!(out.contains("another project"), "{out}");
    write_files(&bl, &[(&format!("{BILL_DIR}/.env") as &str, "B=MARKER-PROJECT-B-SECRET-2b9c\n")]);
    laptop.commit_main(&bl, "b secrets");
    assert!(!a_finance_opens(&hub, &p, &bl, &format!("{BILL_DIR}/.env")), "project A's finance member opens project B's billing/.env");
}

#[test]
fn bug_846_an_access_line_gets_its_ring_with_nobody_else_in_it() {
    let hub = TestHub::start();
    let admin = hub.person("admin");
    let name = unique("solo");
    let dir = admin.dir("proj");
    std::fs::create_dir_all(&dir).unwrap();
    admin.ok(&dir, &["init"]);
    write_files(&dir, &[("README.md", "x")]);
    admin.ok(&dir, &["remote", "add", "origin", &hub.url(&name)]);
    admin.commit_main(&dir, "x");
    admin.ok(&dir, &["push"]);
    admin.ok(&dir, &["group", "create", "finance"]);
    admin.ok(&dir, &["access", "billing/", "finance"]);
    write_files(&dir, &[("billing/.env", "K=v\n")]);
    let out = admin.ok(&dir, &["commit", "-m", "secret"]);
    assert!(!out.contains("kept local-only"), "{out}");
}
