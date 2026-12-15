
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
};

fn vl(home: &Path, cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_vl"))
        .env("VEIL_TEST_PATH_REMOTES", "1")
        .args(args)
        .current_dir(cwd)
        .env("VEIL_HOME", home)
        .env("VEIL_USER", "alice")
        .env("NO_COLOR", "1")
        .output()
        .unwrap()
}

fn ok(o: &Output) -> String {
    assert!(
        o.status.success(),
        "failed: {}\n{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn format_of(repo: &Path) -> u64 {
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(repo.join(".veil/repo.json")).unwrap()).unwrap();
    v["format"].as_u64().unwrap()
}

fn err(o: &Output) -> String {
    assert!(!o.status.success(), "unexpectedly succeeded: {}", String::from_utf8_lossy(&o.stdout));
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn snapshot_dir(dir: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
    for e in std::fs::read_dir(dir).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            snapshot_dir(&e.path(), out);
        } else {
            out.push((e.path(), std::fs::read(e.path()).unwrap()));
        }
    }
    out.sort();
}

#[test]
fn upgrade_from_the_cli() {
    let tmp = tempfile::tempdir().unwrap();
    let (home, alice) = (tmp.path().join("home-alice"), tmp.path().join("alice"));
    std::fs::create_dir_all(&alice).unwrap();
    std::fs::write(alice.join("README.md"), "hello upgrade\n").unwrap();
    ok(&vl(&home, &alice, &["init"]));
    ok(&vl(&home, &alice, &["commit", "-m", "initial"]));
    ok(&vl(&home, &alice, &["tag", "set", "main", "-r", "@-"]));
    let repo_json = alice.join(".veil/repo.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&repo_json).unwrap()).unwrap();
    v["format"] = serde_json::json!(7);
    std::fs::write(&repo_json, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    let mut before = Vec::new();
    snapshot_dir(&alice, &mut before);

    let e = err(&vl(&home, &alice, &["cat", "README.md", "-r", "main"]));
    assert!(e.contains("format 7") && e.contains("vl upgrade"), "{e}");
    let dry = ok(&vl(&home, &alice, &["upgrade", "--dry-run"]));
    assert!(dry.contains(&format!("Would upgrade this repository from format 7 to format {}", veil_core::repo::REPO_FORMAT)), "{dry}");
    let mut after_dry = Vec::new();
    snapshot_dir(&alice, &mut after_dry);
    assert!(before == after_dry, "dry-run upgrade changed files");
    let out = ok(&vl(&home, &alice, &["upgrade"]));
    assert!(out.contains("Upgraded") || out.contains("format"), "{out}");
    assert_eq!(format_of(&alice), veil_core::repo::REPO_FORMAT as u64);
    assert_eq!(ok(&vl(&home, &alice, &["cat", "README.md", "-r", "main"])), "hello upgrade\n");
}

#[test]
fn upgrade_refused_on_legacy_cloaked_file_leaves_repo_unchanged() {
    use std::sync::Arc;
    use veil_core::{
        object::{EntryKind, Snapshot, Text, Tree, TreeEntry, Visibility},
        ChangeId, DiskBackend, Identity, Repo,
    };

    let tmp = tempfile::tempdir().unwrap();
    let (home, alice) = (tmp.path().join("home-alice"), tmp.path().join("alice"));
    std::fs::create_dir_all(&alice).unwrap();
    ok(&vl(&home, &alice, &["init"]));

    // Synthesize a legacy format-7 snapshot holding a cloaked non-secret file.
    let id = Identity::from_json(&std::fs::read_to_string(home.join("identity.json")).unwrap()).unwrap();
    let fs = Arc::new(DiskBackend::new(&alice));
    let mut repo = Repo::open(fs, Some(id), "alice").unwrap();
    let vis = Visibility::Cloaked { scope: "team".into() };
    let blob_id = repo.store().store_file(b"private design notes\n", &vis).unwrap();
    let mut sub = Tree::default();
    sub.insert(TreeEntry {
        name: "notes.txt".into(),
        kind: EntryKind::File,
        id: blob_id,
        size: 21,
        executable: false,
        visibility: vis,
    });
    let sub_id = repo.store().put_tree(&sub).unwrap();
    let mut root = Tree::default();
    root.insert(TreeEntry {
        name: "docs".into(),
        kind: EntryKind::Dir,
        id: sub_id,
        size: 0,
        executable: false,
        visibility: Visibility::Public,
    });
    let root_id = repo.store().put_tree(&root).unwrap();
    let snap = Snapshot {
        parents: vec![repo.root_id()],
        change_id: ChangeId::random(),
        tree: root_id,
        description: Text::Plain("legacy cloaked non-secret".into()),
        author: "alice".into(),
        timestamp: 1_700_000_000_000,
        predecessors: vec![],
        conflicts: vec![],
        embargo: None,
        agent: None,
        abandoned: None,
        attempts: vec![],
        signature: None,
    };
    let sid = repo.store().put_snapshot(&snap).unwrap();
    let mut tx = repo.transaction("legacy fixture").unwrap();
    tx.add_head(sid).unwrap();
    tx.set_workspace_wc("default", sid).unwrap();
    tx.commit().unwrap();
    drop(repo);

    let repo_json = alice.join(".veil/repo.json");
    let mut v: serde_json::Value = serde_json::from_slice(&std::fs::read(&repo_json).unwrap()).unwrap();
    v["format"] = serde_json::json!(7);
    std::fs::write(&repo_json, serde_json::to_vec_pretty(&v).unwrap()).unwrap();
    let mut before = Vec::new();
    snapshot_dir(&alice, &mut before);

    let dry_out = vl(&home, &alice, &["upgrade", "--dry-run"]);
    let dry = String::from_utf8_lossy(&dry_out.stdout).into_owned();
    assert!(!dry_out.status.success(), "dry-run succeeded:\n{dry}\n{}", String::from_utf8_lossy(&dry_out.stderr));
    assert!(dry.contains("The upgrade would be refused"), "{dry}");
    let e = err(&vl(&home, &alice, &["upgrade"]));
    assert!(e.contains("upgrade refused") && e.contains("Nothing was changed"), "{e}");
    assert!(e.contains("docs/notes.txt"), "{e}");
    assert_eq!(format_of(&alice), 7);
    let mut after = Vec::new();
    snapshot_dir(&alice, &mut after);
    assert!(before == after, "a refused upgrade changed files");
}

#[test]
fn new_identities_have_independent_keys() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let out = ok(&vl(&home, tmp.path(), &["identity", "new", "--name", "zoe"]));
    assert!(out.contains("Created identity zoe"), "{out}");
    let show = ok(&vl(&home, tmp.path(), &["identity", "show"]));
    assert!(!show.contains("legacy"), "{show}");
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(home.join("identity.json")).unwrap()).unwrap();
    assert_eq!(v["format"], 2);
    assert!(v.get("secret").is_none() && v.get("signing_secret").is_some());
}
