
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use veil_core::{
    crypto::{Envelope, Suite},
    fsck::{fsck, Severity},
    id::ChangeId,
    object::{EntryKind, Object, Snapshot, Text, Tree, TreeEncoding, TreeEntry, Visibility},
    repo::{read_config, MIN_REPO_FORMAT, REPO_FORMAT},
    tree::lookup,
    upgrade::{upgrade, UpgradeOptions},
    DiskBackend, Identity, MemoryBackend, ObjectId, Repo, StorageBackend, VPath, VeilError,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let dst = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &dst);
        } else {
            std::fs::copy(e.path(), &dst).unwrap();
        }
    }
}

struct Fixture {
    _tmp: tempfile::TempDir,
    root: PathBuf,
}

impl Fixture {
    fn new(format: u32) -> Fixture {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join(format!("format-{format}"));
        copy_dir(&fixtures().join(format!("format-{format}")), &root);
        Fixture { _tmp: tmp, root }
    }

    fn backend(&self, name: &str) -> Arc<DiskBackend> {
        Arc::new(DiskBackend::new(self.root.join(name)))
    }

    fn identity(&self, who: &str) -> Identity {
        let s = std::fs::read_to_string(self.root.join(format!("home-{who}/identity.json"))).unwrap();
        Identity::from_json(&s).unwrap()
    }

    fn open(&self, name: &str, who: Option<&str>) -> Repo {
        let id = who.map(|w| self.identity(w));
        Repo::open(self.backend(name), id, who.unwrap_or("remote")).unwrap()
    }
}

fn p(s: &str) -> VPath {
    VPath::new(s).unwrap()
}

fn tag(repo: &Repo, name: &str) -> ObjectId {
    repo.view()
        .tags
        .get(name)
        .unwrap_or_else(|| panic!("tag {name} missing"))
        .target
}

fn read(repo: &Repo, rev: &ObjectId, path: &str) -> Option<Vec<u8>> {
    let tree = repo.snapshot(rev).unwrap().tree;
    let e = lookup(repo.store(), &tree, &p(path)).unwrap()?;
    repo.store().read_entry(&e).ok()
}

fn read_str(repo: &Repo, rev: &ObjectId, path: &str) -> Option<String> {
    read(repo, rev, path).map(|b| String::from_utf8(b).unwrap())
}

fn assert_fsck_clean(backend: Arc<dyn StorageBackend>, identity: Option<Identity>) {
    let r = fsck(backend, identity).unwrap();
    let bad: Vec<String> = r
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Corrupt | Severity::Warning))
        .map(|f| f.to_string())
        .collect();
    assert!(bad.is_empty(), "fsck: {bad:#?}");
}

fn veil_files(root: &Path) -> Vec<(PathBuf, Vec<u8>)> {
    fn walk(d: &Path, out: &mut Vec<(PathBuf, Vec<u8>)>) {
        for e in std::fs::read_dir(d).unwrap() {
            let e = e.unwrap();
            if e.file_type().unwrap().is_dir() {
                walk(&e.path(), out);
            } else {
                out.push((e.path(), std::fs::read(e.path()).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(&root.join(".veil"), &mut out);
    out.sort();
    out
}

const UNIVERSAL_ROOT: &str = "72edc798";

#[test]
fn every_repository_format_has_a_fixture_set() {
    for f in [REPO_FORMAT] {
        let dir = fixtures().join(format!("format-{f}"));
        if f == veil_core::repo::PARTIAL_FORMAT && !dir.exists() {
            continue;
        }
        let cfg = read_config(&DiskBackend::new(dir.join("alice")))
            .unwrap_or_else(|e| panic!("format {f} has no fixture set at {} ({e}); run tests/fixtures/generate.sh with the release that introduces it", dir.display()));
        assert_eq!(
            cfg.format, f,
            "fixture format-{f} holds a format-{} repository",
            cfg.format
        );
        for part in ["alice", "home-alice"] {
            assert!(dir.join(part).exists(), "fixture format-{f} lacks {part}");
        }
    }
    assert!(
        !fixtures().join(format!("format-{}", REPO_FORMAT + 1)).exists(),
        "a fixture set for a format this build does not know"
    );
}

fn sample_tree() -> Tree {
    let id = |b: u8| ObjectId([b; 32]);
    let mut t = Tree::default();
    t.insert(TreeEntry {
        name: "bin".into(),
        kind: EntryKind::Dir,
        id: id(1),
        size: 0,
        executable: false,
        visibility: Visibility::Public,
    });
    t.insert(TreeEntry {
        name: "run.sh".into(),
        kind: EntryKind::File,
        id: id(2),
        size: 300,
        executable: true,
        visibility: Visibility::Public,
    });
    t.insert(TreeEntry {
        name: ".env".into(),
        kind: EntryKind::File,
        id: id(3),
        size: 5,
        executable: false,
        visibility: Visibility::Cloaked { scope: "team".into() },
    });
    t.insert(TreeEntry {
        name: "fix.rs".into(),
        kind: EntryKind::File,
        id: id(4),
        size: 1 << 40,
        executable: false,
        visibility: Visibility::Public,
    });
    t.insert(TreeEntry {
        name: "é \"q\"\n".into(),
        kind: EntryKind::File,
        id: id(6),
        size: 0,
        executable: false,
        visibility: Visibility::Public,
    });
    t
}

fn sample_snapshot() -> Snapshot {
    let identity = Identity::from_json(
        r#"{"name":"golden","public":"veil1d0b0f3eacb2e8ab6c7b4b0d8f1b05f0a4c8a7d6e1c0e2f9b3a2a1c4d5e6f7081","secret":"0101010101010101010101010101010101010101010101010101010101010101"}"#,
    );
    let mut s = Snapshot {
        parents: vec![ObjectId([7; 32])],
        change_id: ChangeId([9; 16]),
        tree: ObjectId([8; 32]),
        description: Text::Plain("Fix the bounds check\n\nA plain description.".into()),
        author: "golden".into(),
        timestamp: 1_790_000_000_000,
        predecessors: vec![ObjectId([6; 32])],
        conflicts: vec!["a.txt".into()],
        embargo: Some("0123456789".into()),
        agent: None,
        abandoned: None,
        attempts: vec![],
        signature: None,
    };
    s.sign(&identity.unwrap());
    s
}

fn golden_attributed(abandoned: bool) -> Snapshot {
    let identity = Identity::from_json(
        r#"{"name":"golden","public":"veil1d0b0f3eacb2e8ab6c7b4b0d8f1b05f0a4c8a7d6e1c0e2f9b3a2a1c4d5e6f7081","secret":"0101010101010101010101010101010101010101010101010101010101010101"}"#,
    )
    .unwrap();
    let mut s = sample_snapshot();
    s.embargo = None;
    s.agent = Some(veil_core::object::Attribution {
        agent: "claude-code/2.3 opus-5.5".into(),
        task: Some("fix the bounds check".into()),
        prompt: Some("transcript:7f3a".into()),
        run: Some("run-41".into()),
    });
    match abandoned {
        true => s.abandoned = Some("deadlocks holding the lease across memo_tips".into()),
        false => s.attempts = vec![ObjectId([5; 32])],
    }
    s.sign(&identity);
    s
}

const RETIRED: &[&str] = &[
    "tree-v1-json",
    "tree-v2-binary",
    "snapshot-full",
    "conflict",
    "tree-v2-binary-symlink",
    "atag-sealed",
    "operation-format-6",
    "operation-merge",
];

fn golden_encodings() -> Vec<(String, Vec<u8>)> {
    let tree = Object::Tree(sample_tree());
    vec![
        ("blob".into(), Object::Blob(b"hello\n".to_vec()).encode()),
        (
            "tree-empty".into(),
            Object::Tree(Tree::default()).encode_with(TreeEncoding::Binary),
        ),
        (
            "snapshot-root".into(),
            Object::Snapshot(Snapshot::root(ObjectId::hash(&Object::Tree(Tree::default()).encode()))).encode(),
        ),
        (
            "sealed".into(),
            Object::Sealed(Envelope {
                scope: "embargo/0123456789".into(),
                suite: Suite::XChaCha20Poly1305 { nonce: [4; 24] },
                ciphertext: vec![9; 20],
            })
            .encode(),
        ),
        (
            "sealed-aes-siv".into(),
            Object::Sealed(
                Envelope::seal_deterministic(&[0x42; 32], "team#0011223344556677", &Object::Blob(b"hello\n".to_vec()).encode())
                    .unwrap(),
            )
            .encode(),
        ),
        (
            "tree-v2-binary-conflict".into(),
            Object::Tree(Tree {
                entries: vec![
                    TreeEntry::conflict("both.txt", ObjectId([0x0c; 32])),
                    TreeEntry {
                        name: "plain.txt".into(),
                        kind: EntryKind::File,
                        id: ObjectId([0x0d; 32]),
                        size: 3,
                        executable: false,
                        visibility: Visibility::Public,
                    },
                ],
            })
            .encode_with(TreeEncoding::Binary),
        ),
        ("conflict-symlink-term".into(), Object::Conflict(golden_link_conflict()).encode()),
        ("atag".into(), Object::Atag(golden_atag()).encode()),
        ("tree-v1-json-8".into(), tree.encode_with(TreeEncoding::Json)),
        ("tree-v2-binary-8".into(), tree.encode_with(TreeEncoding::Binary)),
        ("snapshot-full-8".into(), Object::Snapshot(sample_snapshot()).encode()),
        ("conflict-8".into(), Object::Conflict(golden_conflict()).encode()),
        ("tree-v2-binary-symlink-8".into(), Object::Tree(golden_special_tree(EntryKind::Symlink)).encode_with(TreeEncoding::Binary)),
        ("snapshot-agent-attempts-10".into(), Object::Snapshot(golden_attributed(false)).encode()),
        ("snapshot-abandoned-10".into(), Object::Snapshot(golden_attributed(true)).encode()),
        ("operation-format-6-8".into(), serde_json::to_vec(&golden_operation()).unwrap()),
        (
            "operation-merge-8".into(),
            serde_json::to_vec(&veil_core::oplog::Operation {
                parents: vec![ObjectId([0x61; 32]), ObjectId([0x62; 32])],
                user: "veil".into(),
                description: "merge 2 concurrent operations".into(),
                workspace: None,
                ..golden_operation()
            })
            .unwrap(),
        ),
    ]
}

fn golden_operation() -> veil_core::oplog::Operation {
    let mut view = veil_core::oplog::View::default();
    view.heads.insert(ObjectId([0x51; 32]));
    view.workspaces.insert("agent-1".into(), veil_core::oplog::WorkspaceState { wc: ObjectId([0x52; 32]), id: None });
    view.tags.insert("main".into(), veil_core::oplog::Tag::new(ObjectId([0x53; 32])));
    view.remote_tags.insert("origin/main".into(), ObjectId([0x53; 32]));
    let mut rewritten = std::collections::BTreeMap::new();
    rewritten.insert(ObjectId([0x54; 32]), vec![ObjectId([0x55; 32])]);
    rewritten.insert(ObjectId([0x56; 32]), vec![]);
    veil_core::oplog::Operation {
        parents: vec![ObjectId([0x60; 32])],
        timestamp: 1_790_000_000_000,
        user: "golden".into(),
        description: "commit".into(),
        view,
        manual_undo: None,
        undo_of: Some(ObjectId([0x57; 32])),
        redo_of: None,
        workspace: Some("agent-1".into()),
        rewritten,
        restore_of: None,
    }
}

fn golden_special_tree(kind: EntryKind) -> Tree {
    let e = |name: &str, n: u8| TreeEntry {
        name: name.into(),
        kind,
        id: ObjectId([n; 32]),
        size: 12,
        executable: false,
        visibility: Visibility::Public,
    };
    Tree {
        entries: vec![
            TreeEntry {
                visibility: Visibility::Cloaked { scope: "team".into() },
                ..e(".env.private", 0x33)
            },
            e("current", 0x31),
            TreeEntry {
                name: "file.txt".into(),
                kind: EntryKind::File,
                id: ObjectId([0x32; 32]),
                size: 3,
                executable: false,
                visibility: Visibility::Public,
            },
        ],
    }
}

fn golden_link_conflict() -> veil_core::Conflict {
    use veil_core::{object::TermKind, ConflictTerm};
    let t = |kind: TermKind, n: u8| ConflictTerm {
        kind,
        id: ObjectId([n; 32]),
        size: 7,
        executable: false,
        visibility: Visibility::Public,
    };
    veil_core::Conflict {
        adds: vec![
            Some(t(TermKind::Symlink, 0x41)),
            Some(ConflictTerm { executable: true, ..t(TermKind::File, 0x42) }),
        ],
        removes: vec![Some(ConflictTerm {
            visibility: Visibility::Cloaked { scope: "team".into() },
            ..t(TermKind::Symlink, 0x43)
        })],
    }
}

fn golden_atag() -> veil_core::tag_object::Atag {
    veil_core::tag_object::Atag {
        name: "v1.0".into(),
        target: ObjectId([0x51; 32]),
        kind: veil_core::tag_object::AtagKind::Annotated,
        message: Text::Plain("Release 1.0\n".into()),
        tagger: "alice".into(),
        timestamp: 1_767_225_600_000,
        signature: Some(veil_core::identity::Signature {
            signer: "ab".repeat(32),
            key: "cd".repeat(32),
            sig: "ef".repeat(64),
        }),
    }
}

fn golden_conflict() -> veil_core::Conflict {
    use veil_core::ConflictTerm;
    let t = |n: u8| ConflictTerm {
        kind: veil_core::object::TermKind::File,
        id: ObjectId([n; 32]),
        size: 0,
        executable: false,
        visibility: Visibility::Public,
    };
    veil_core::Conflict {
        adds: vec![
            Some(ConflictTerm { executable: true, size: 300, ..t(0x21) }),
            Some(ConflictTerm {
                visibility: Visibility::Cloaked { scope: "team".into() },
                ..t(0x22)
            }),
            None,
        ],
        removes: vec![Some(t(0x24)), Some(ConflictTerm { visibility: Visibility::Cloaked { scope: "ops".into() }, ..t(0x25) })],
    }
}

#[test]
fn encodings_match_the_golden_file() {
    let path = fixtures().join("encodings.txt");
    let actual = golden_encodings();
    let file = std::fs::read_to_string(&path).expect("tests/fixtures/encodings.txt");
    if std::env::var_os("VEIL_BLESS_ENCODINGS").is_some() {
        let mut text = file.clone();
        for (n, b) in &actual {
            if !file.lines().any(|l| l.split(' ').next() == Some(n.as_str())) {
                text.push_str(&format!("{n} {}\n", hex::encode(b)));
            }
        }
        std::fs::write(&path, &text).unwrap();
    }
    let expected = std::fs::read_to_string(&path).unwrap();
    let lines: Vec<(&str, &str)> = expected.lines().map(|l| l.split_once(' ').expect("`name hex`")).collect();
    for (name, bytes) in &actual {
        let line = lines.iter().find(|(n, _)| n == name).unwrap_or_else(|| panic!("no golden line {name}"));
        assert_eq!(
            line.1,
            hex::encode(bytes),
            "the encoding {name} changed. That is a format change: it needs a new repository format \
             (repo::REPO_FORMAT), read support for the old encoding, a fixture set written by the \
             new release (tests/fixtures/generate.sh) and docs/FORMAT.md. Only then re-bless with \
             VEIL_BLESS_ENCODINGS=1, which only appends lines."
        );
    }
    for (name, hexed) in &lines {
        let known = actual.iter().any(|(n, _)| n == name);
        assert!(known || RETIRED.contains(name), "golden line {name} is neither written nor retired");
        if RETIRED.contains(name) {
            assert!(!known, "{name} is retired but still written");
            if !name.starts_with("operation") {
                let raw = hex::decode(hexed).unwrap();
                assert!(Object::decode(&raw).is_err(), "{name} still decodes");
            }
        }
    }
    for (name, raw) in actual {
        if name.starts_with("operation") {
            let op: veil_core::oplog::Operation = serde_json::from_slice(&raw).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(serde_json::to_vec(&op).unwrap(), raw, "{name} does not re-encode to itself");
            continue;
        }
        let obj = Object::decode(&raw).unwrap_or_else(|e| panic!("{name}: {e}"));
        let enc = Object::tree_encoding(&raw).unwrap_or(TreeEncoding::Json);
        assert_eq!(obj.encode_with(enc), raw, "{name} does not re-encode to itself");
    }
}

#[test]
fn universal_root_id_never_changes() {
    for enc in [TreeEncoding::Json, TreeEncoding::Binary] {
        let empty = ObjectId::hash(&Object::Tree(Tree::default()).encode_with(enc));
        let root = ObjectId::hash(&Object::Snapshot(Snapshot::root(empty)).encode());
        assert!(root.hex().starts_with(UNIVERSAL_ROOT), "{enc:?}: {root}");
    }
    for f in MIN_REPO_FORMAT..=REPO_FORMAT {
        let repo = Repo::init_bare_at(Arc::new(MemoryBackend::new()), f).unwrap();
        assert!(repo.root_id().hex().starts_with(UNIVERSAL_ROOT), "format {f}");
    }
}

#[test]
fn a_clean_format_6_or_7_repository_upgrades_keeping_every_id() {
    for from in [6, 7] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("p");
        std::fs::create_dir_all(&root).unwrap();
        let alice = Identity::generate("alice");
        let fs = Arc::new(DiskBackend::new(&root));
        let mut repo = Repo::init(fs.clone(), Some(alice.clone()), "alice").unwrap();
        std::fs::write(root.join(".veilpolicy"), ".env cloak team\n").unwrap();
        std::fs::write(root.join(".env"), "TOKEN=fixture-not-a-secret-9911\n").unwrap();
        std::fs::write(root.join("README.md"), "hello\n").unwrap();
        repo.snapshot_workspace("default", &*fs).unwrap();
        let (c, _) = repo.commit_working_copy("default", "first").unwrap();
        repo.set_tag("main", c, false).unwrap();
        drop(repo);
        let mut cfg = read_config(&*fs).unwrap();
        cfg.format = from;
        cfg.min_vl = Some(veil_core::repo::min_vl_for_format(from).into());
        fs.write(&p(".veil/repo.json"), &serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
        assert!(Repo::open(fs.clone(), Some(alice.clone()), "alice").is_err(), "format {from} opened");
        let objects = |r: &Path| veil_files(r).into_iter().filter(|(p, _)| p.to_string_lossy().contains("/objects/")).collect::<Vec<_>>();
        let before = objects(&root);
        let r = upgrade(fs.clone(), Some(alice.clone()), &UpgradeOptions::default()).unwrap();
        assert!(r.removed.is_empty(), "{:?}", r.removed);
        assert_eq!((r.from, r.to), (from, REPO_FORMAT));
        assert_eq!(objects(&root), before, "the upgrade rewrote objects");
        let repo = Repo::open(fs.clone(), Some(alice), "alice").unwrap();
        assert_eq!(repo.format(), REPO_FORMAT);
        assert_eq!(tag(&repo, "main"), c);
        let tree = repo.snapshot(&c).unwrap().tree;
        let e = lookup(repo.store(), &tree, &p(".env")).unwrap().unwrap();
        assert_eq!(e.visibility, Visibility::Cloaked { scope: "team".into() });
        assert!(read_str(&repo, &c, ".env").unwrap().contains("9911"));
        assert_fsck_clean(fs, None);
    }
}

fn written_then_marked(from: u32, build: impl FnOnce(&mut Repo, &Path, &Arc<DiskBackend>)) -> (tempfile::TempDir, PathBuf, Arc<DiskBackend>, Identity) {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("p");
    std::fs::create_dir_all(&root).unwrap();
    let alice = Identity::generate("alice");
    let fs = Arc::new(DiskBackend::new(&root));
    let mut repo = Repo::init(fs.clone(), Some(alice.clone()), "alice").unwrap();
    build(&mut repo, &root, &fs);
    drop(repo);
    let mut cfg = read_config(&*fs).unwrap();
    cfg.format = from;
    cfg.min_vl = Some(veil_core::repo::min_vl_for_format(from).into());
    fs.write(&p(".veil/repo.json"), &serde_json::to_vec_pretty(&cfg).unwrap()).unwrap();
    (tmp, root, fs, alice)
}

#[test]
fn a_format_8_or_9_repository_refuses_format_10_snapshots_and_upgrades_rewriting_nothing() {
    let from = 8;
    let (_tmp, root, fs, alice) = written_then_marked(from, |repo, root, fs| {
        std::fs::write(root.join("README.md"), "hello\n").unwrap();
        repo.snapshot_workspace("default", &**fs).unwrap();
        let (c, _) = repo.commit_working_copy("default", "first").unwrap();
        repo.set_tag("main", c, false).unwrap();
    });
    let mut repo = Repo::open(fs.clone(), Some(alice.clone()), "alice").unwrap();
    assert_eq!(repo.format(), from);
    repo.set_attribution(Some(veil_core::object::Attribution { agent: "claude-code".into(), task: None, prompt: None, run: None }));
    std::fs::write(root.join("README.md"), "by an agent\n").unwrap();
    let err = repo.snapshot_workspace("default", &*fs).unwrap_err();
    assert!(matches!(err, VeilError::Unsupported(_)), "format {from}: {err}");
    assert!(err.to_string().contains("vl upgrade"), "format {from}: {err}");
    repo.set_attribution(None);
    let wc = repo.snapshot_workspace("default", &*fs).unwrap().snapshot;
    let e = repo.drop_attempt(wc, "dead end").unwrap_err();
    assert!(matches!(e, VeilError::Unsupported(_)), "format {from}: an attempt was stored: {e}");
    drop(repo);
    let objects = |r: &Path| veil_files(r).into_iter().filter(|(p, _)| p.to_string_lossy().contains("/objects/")).collect::<Vec<_>>();
    let before = objects(&root);
    let r = upgrade(fs.clone(), Some(alice.clone()), &UpgradeOptions::default()).unwrap();
    assert_eq!((r.from, r.to), (from, REPO_FORMAT));
    assert!(r.removed.is_empty(), "{:?}", r.removed);
    assert!(r.notes.iter().any(|n| n.contains("agent attribution")), "{:?}", r.notes);
    assert_eq!(objects(&root), before, "format {from}: the upgrade rewrote objects");
    let mut repo = Repo::open(fs.clone(), Some(alice.clone()), "alice").unwrap();
    assert_eq!(repo.format(), REPO_FORMAT);
    repo.set_attribution(Some(veil_core::object::Attribution { agent: "claude-code".into(), task: None, prompt: None, run: None }));
    std::fs::write(root.join("README.md"), "by an agent, after the upgrade\n").unwrap();
    let wc = repo.snapshot_workspace("default", &*fs).unwrap().snapshot;
    assert_eq!(repo.snapshot(&wc).unwrap().agent.as_ref().map(|a| a.agent.as_str()), Some("claude-code"));
    let out = repo.drop_attempt(wc, "dead end").unwrap();
    assert!(repo.snapshot(&out.attempt).unwrap().abandoned.is_some());
    drop(repo);
    assert_fsck_clean(fs, None);
}

#[test]
fn the_format_10_set_holds_attribution_and_an_attempt() {
    let fx = Fixture::new(10);
    let (name, who) = ("alice", Some("alice"));
    let repo = fx.open(name, who);
    assert_eq!(repo.format(), 10, "{name}");
    let c = tag(&repo, "agent-work");
    let s = repo.snapshot(&c).unwrap();
    let a = s.agent.as_ref().unwrap_or_else(|| panic!("{name}: no attribution"));
    assert_eq!((a.agent.as_str(), a.task.as_deref(), a.run.as_deref()), ("fixture-agent/1.0", Some("lease fix"), Some("run-10")), "{name}");
    assert_eq!(s.signature_valid(), Some(true), "{name}");
    assert_eq!(s.attempts.len(), 1, "{name}");
    let at = repo.snapshot(&s.attempts[0]).unwrap();
    assert_eq!(at.abandoned.as_deref(), Some("deadlocks holding the lease across memo_tips"), "{name}");
    assert_eq!(at.change_id, s.change_id, "{name}");
    assert_eq!(at.signature_valid(), Some(true), "{name}");
    assert!(!repo.view().refs().contains(&s.attempts[0]), "{name}: the attempt is visible");
    drop(repo);
    assert_fsck_clean(fx.backend(name), who.map(|w| fx.identity(w)));
}

#[test]
fn formats_before_6_are_refused_and_left_unchanged() {
    for from in 1..=5 {
        let (_tmp, root, fs, alice) = written_then_marked(from, |repo, root, fs| {
            std::fs::write(root.join("README.md"), "hello\n").unwrap();
            repo.snapshot_workspace("default", &**fs).unwrap();
            let (c, _) = repo.commit_working_copy("default", "first").unwrap();
            repo.set_tag("main", c, false).unwrap();
        });
        let before = veil_files(&root);
        let Err(open_err) = Repo::open(fs.clone(), Some(alice.clone()), "alice") else {
            panic!("format {from}: open must fail");
        };
        assert!(matches!(open_err, VeilError::Unsupported(_)), "format {from}: {open_err}");
        let up_err = upgrade(fs.clone(), Some(alice.clone()), &UpgradeOptions::default()).unwrap_err();
        assert!(matches!(up_err, VeilError::Unsupported(_)), "format {from}: {up_err}");
        assert_eq!(veil_files(&root), before, "format {from}: refused upgrade modified files");
    }
}

