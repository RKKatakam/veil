//! Engine-level tests for one-way Git → Veil import (`veil_core::git_import`).

use std::{
    path::Path,
    process::Command,
    sync::Arc,
};

use veil_core::{
    fsck::{fsck, Severity},
    git_import::{import_git, load_state, open_git_source, GitImportOptions},
    object::{EntryKind, Object, Visibility},
    tree::lookup,
    DiskBackend, Identity, Repo, VPath,
};

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .current_dir(dir)
        .env("GIT_AUTHOR_NAME", "Alice Dev")
        .env("GIT_AUTHOR_EMAIL", "alice@example.com")
        .env("GIT_COMMITTER_NAME", "Alice Dev")
        .env("GIT_COMMITTER_EMAIL", "alice@example.com")
        .env("GIT_AUTHOR_DATE", "1700000000 +0000")
        .env("GIT_COMMITTER_DATE", "1700000000 +0000")
        .args(args)
        .output()
        .expect("git must be installed");
    assert!(
        out.status.success(),
        "git {args:?} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn init_git_repo(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Alice Dev"]);
    git(dir, &["config", "user.email", "alice@example.com"]);
}

fn assert_fsck_clean(root: &Path, id: &Identity) {
    let report = fsck(Arc::new(DiskBackend::new(root)), Some(id.clone())).unwrap();
    let bad: Vec<_> = report
        .findings
        .iter()
        .filter(|f| matches!(f.severity, Severity::Corrupt | Severity::Warning))
        .collect();
    assert!(bad.is_empty(), "fsck found issues: {bad:#?}");
}

#[test]
fn imports_dag_merges_executables_symlinks_sorting_and_tags() {
    let tmp = tempfile::tempdir().unwrap();
    let git_dir = tmp.path().join("src-git");
    let veil_dir = tmp.path().join("dst-veil");
    init_git_repo(&git_dir);

    // Commit 1: files, executable, symlink, and Git-vs-Veil tree sorting edge case
    // (`foo-bar` vs directory `foo/`).
    std::fs::write(git_dir.join("README.md"), "# Hello Veil\n").unwrap();
    std::fs::write(git_dir.join("foo-bar"), "dash sibling\n").unwrap();
    std::fs::create_dir_all(git_dir.join("foo")).unwrap();
    std::fs::write(git_dir.join("foo/inside.txt"), "inside dir\n").unwrap();
    let script = git_dir.join("run.sh");
    std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::os::unix::fs::symlink("README.md", git_dir.join("readme-link")).unwrap();
    }
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "initial commit"]);
    git(&git_dir, &["tag", "light-v0.1"]);
    git(&git_dir, &["tag", "-a", "v1.0.0", "-m", "Release 1.0.0\n\nNotes here."]);

    // Branch `feature/a` + merge commit + empty commit.
    git(&git_dir, &["checkout", "-b", "feature/a"]);
    std::fs::write(git_dir.join("feat.txt"), "feature content\n").unwrap();
    git(&git_dir, &["add", "feat.txt"]);
    git(&git_dir, &["commit", "-m", "add feature"]);

    git(&git_dir, &["checkout", "main"]);
    std::fs::write(git_dir.join("main.txt"), "main content\n").unwrap();
    git(&git_dir, &["add", "main.txt"]);
    git(&git_dir, &["commit", "-m", "main change"]);

    git(&git_dir, &["merge", "--no-ff", "feature/a", "-m", "merge feature/a"]);
    git(&git_dir, &["commit", "--allow-empty", "-m", "empty marker commit"]);

    // Orphan branch (second root commit in Git).
    git(&git_dir, &["checkout", "--orphan", "docs-site"]);
    git(&git_dir, &["rm", "-rf", "."]);
    std::fs::write(git_dir.join("index.html"), "<h1>Docs</h1>\n").unwrap();
    git(&git_dir, &["add", "index.html"]);
    git(&git_dir, &["commit", "-m", "orphan root commit"]);

    // Branch/tag collision: create tag named `feature/a` as well.
    git(&git_dir, &["tag", "-a", "feature/a", "-m", "colliding tag"]);
    git(&git_dir, &["checkout", "main"]);

    std::fs::create_dir_all(&veil_dir).unwrap();
    let id = Identity::generate("alice");
    let fs = Arc::new(DiskBackend::new(&veil_dir));
    let mut repo = Repo::init(fs, Some(id.clone()), "alice").unwrap();

    let src = open_git_source(git_dir.to_str().unwrap()).unwrap();
    let report = import_git(&mut repo, src.git_dir(), &GitImportOptions::default()).unwrap();

    assert_eq!(report.commits_imported, 6);
    assert_eq!(report.default_branch.as_ref().map(|(n, _)| n.as_str()), Some("main"));
    assert!(repo.view().tags.contains_key("main"));
    assert!(repo.view().tags.contains_key("feature/a"));
    assert!(repo.view().tags.contains_key("docs-site"));
    assert!(repo.view().tags.contains_key("light-v0.1"));
    assert!(repo.view().tags.contains_key("v1.0.0"));
    // Colliding tag disambiguated cleanly under `tags/feature/a`.
    assert!(repo.view().tags.contains_key("tags/feature/a"));
    assert!(report.warnings.iter().any(|w| w.contains("collides with branch")));

    // Check annotated tag `v1.0.0`.
    let v1 = repo.view().tags.get("v1.0.0").unwrap();
    let atag_id = v1.annotation.expect("v1.0.0 must be an annotated release tag");
    let atag = repo.store().atag(&atag_id).unwrap();
    assert_eq!(atag.name, "v1.0.0");
    assert_eq!(atag.target, v1.target);
    assert_eq!(atag.message.as_str(), "Release 1.0.0\n\nNotes here.");
    assert_eq!(atag.tagger, "Alice Dev <alice@example.com>");
    assert_eq!(atag.timestamp, 1_700_000_000_000);

    // Check lightweight tag has no annotation.
    assert!(repo.view().tags.get("light-v0.1").unwrap().annotation.is_none());

    // Check commit DAG structure on `main` (empty -> merge(2 parents) -> initial -> root).
    let main_tip = repo.view().tags["main"].target;
    let empty_snap = repo.snapshot(&main_tip).unwrap();
    assert_eq!(empty_snap.description.as_str(), "empty marker commit");
    assert_eq!(empty_snap.author, "Alice Dev <alice@example.com>");
    assert_eq!(empty_snap.timestamp, 1_700_000_000_000);
    assert_eq!(empty_snap.parents.len(), 1);

    let merge_snap = repo.snapshot(&empty_snap.parents[0]).unwrap();
    assert_eq!(merge_snap.description.as_str(), "merge feature/a");
    assert_eq!(merge_snap.parents.len(), 2);
    assert_eq!(empty_snap.tree, merge_snap.tree);

    // Check orphan branch attaches cleanly to universal root.
    let docs_tip = repo.view().tags["docs-site"].target;
    let docs_snap = repo.snapshot(&docs_tip).unwrap();
    assert_eq!(docs_snap.parents, vec![repo.root_id()]);

    // Check files, executable bit, symlink, and sorted tree entries.
    let tree = merge_snap.tree;
    let readme = lookup(repo.store(), &tree, &VPath::new("README.md").unwrap()).unwrap().unwrap();
    assert_eq!(repo.store().read_entry(&readme).unwrap(), b"# Hello Veil\n");
    assert!(!readme.executable);

    let run_sh = lookup(repo.store(), &tree, &VPath::new("run.sh").unwrap()).unwrap().unwrap();
    #[cfg(unix)]
    assert!(run_sh.executable);

    #[cfg(unix)]
    {
        let link = lookup(repo.store(), &tree, &VPath::new("readme-link").unwrap()).unwrap().unwrap();
        assert_eq!(link.kind, EntryKind::Symlink);
        assert_eq!(repo.store().read_entry(&link).unwrap(), b"README.md");
    }

    assert!(lookup(repo.store(), &tree, &VPath::new("foo-bar").unwrap()).unwrap().is_some());
    assert!(lookup(repo.store(), &tree, &VPath::new("foo/inside.txt").unwrap()).unwrap().is_some());

    assert_fsck_clean(&veil_dir, &id);
}

#[test]
fn enforces_secret_protection_and_ignores_untrusted_git_veilpolicy() {
    let tmp = tempfile::tempdir().unwrap();
    let git_dir = tmp.path().join("secret-git");
    let veil_dir = tmp.path().join("secret-veil");
    init_git_repo(&git_dir);

    let fake_gh_token = format!("ghp_{}", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8");
    // Hostile `.veilpolicy` inside Git attempting to bypass secret scanning and
    // expose personal keys — MUST be ignored during import.
    std::fs::write(git_dir.join(".veilpolicy"), "** public!\n*.pem public!\n").unwrap();
    std::fs::write(git_dir.join("id_rsa"), "PRIVATE KEY MATERIAL").unwrap();
    std::fs::write(git_dir.join("cert.pem"), "PEM KEY MATERIAL").unwrap();
    std::fs::write(git_dir.join(".env"), "DATABASE_URL=postgres://secret\n").unwrap();
    std::fs::write(git_dir.join(".env.example"), "DATABASE_URL=postgres://example\n").unwrap();
    std::fs::write(git_dir.join("leaked.rs"), format!("const TOK: &str = \"{fake_gh_token}\";\n")).unwrap();
    std::fs::write(git_dir.join("clean.rs"), "pub fn ok() {}\n").unwrap();

    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "commit with secrets"]);

    std::fs::create_dir_all(&veil_dir).unwrap();
    let id = Identity::generate("alice");
    let fs = Arc::new(DiskBackend::new(&veil_dir));
    let mut repo = Repo::init(fs, Some(id.clone()), "alice").unwrap();

    let src = open_git_source(git_dir.to_str().unwrap()).unwrap();
    let report = import_git(&mut repo, src.git_dir(), &GitImportOptions::default()).unwrap();

    assert_eq!(report.commits_imported, 1);
    // Personal keys & *.pem are isolated (never in Veil tree).
    assert!(report.isolated.contains_key("id_rsa"));
    assert!(report.isolated.contains_key("cert.pem"));
    // Shared secret `.env` is encrypted (cloaked under `team`).
    assert_eq!(report.cloaked.get(".env").map(String::as_str), Some("team"));
    // Hardcoded token in `leaked.rs` is quarantined despite Git's `.veilpolicy`.
    assert!(report.quarantined.contains_key("leaked.rs"));

    let tip = repo.view().tags["main"].target;
    let tree = repo.snapshot(&tip).unwrap().tree;

    // Isolated and quarantined files must not exist in the imported tree.
    assert!(lookup(repo.store(), &tree, &VPath::new("id_rsa").unwrap()).unwrap().is_none());
    assert!(lookup(repo.store(), &tree, &VPath::new("cert.pem").unwrap()).unwrap().is_none());
    assert!(lookup(repo.store(), &tree, &VPath::new("leaked.rs").unwrap()).unwrap().is_none());

    // `.env` is sealed in the CAS (never plaintext), and readable by our team identity.
    let env_entry = lookup(repo.store(), &tree, &VPath::new(".env").unwrap()).unwrap().unwrap();
    assert_eq!(env_entry.visibility, Visibility::Cloaked { scope: "team".into() });
    let raw_obj = repo.store().get(&env_entry.id).unwrap();
    assert!(matches!(raw_obj, Object::Sealed(_)), ".env must be stored as a sealed object");
    assert_eq!(repo.store().read_entry(&env_entry).unwrap(), b"DATABASE_URL=postgres://secret\n");

    // `.env.example` and `clean.rs` are imported as normal public files.
    assert!(lookup(repo.store(), &tree, &VPath::new(".env.example").unwrap()).unwrap().is_some());
    assert!(lookup(repo.store(), &tree, &VPath::new("clean.rs").unwrap()).unwrap().is_some());

    // Confirm raw secret token never entered any CAS object on disk.
    let leaked_blob_id = Object::blob_id(format!("const TOK: &str = \"{fake_gh_token}\";\n").as_bytes());
    assert!(!repo.store().has(&leaked_blob_id));

    assert_fsck_clean(&veil_dir, &id);
}

#[test]
fn skips_submodules_and_reserved_veil_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let sub_dir = tmp.path().join("sub-git");
    let git_dir = tmp.path().join("parent-git");
    let veil_dir = tmp.path().join("dst-veil");

    init_git_repo(&sub_dir);
    std::fs::write(sub_dir.join("lib.txt"), "sub\n").unwrap();
    git(&sub_dir, &["add", "."]);
    git(&sub_dir, &["commit", "-m", "sub init"]);

    init_git_repo(&git_dir);
    std::fs::write(git_dir.join("app.txt"), "app\n").unwrap();
    // Add a real submodule gitlink (mode 160000).
    git(
        &git_dir,
        &[
            "-c",
            "protocol.file.allow=always",
            "submodule",
            "add",
            sub_dir.to_str().unwrap(),
            "deps/sub",
        ],
    );
    // Also commit a `.veil` directory inside Git — must be rejected by Veil.
    std::fs::create_dir_all(git_dir.join(".veil")).unwrap();
    std::fs::write(git_dir.join(".veil/evil"), "nope").unwrap();
    git(&git_dir, &["add", "-A"]);
    git(&git_dir, &["commit", "-m", "with submodule and .veil"]);

    std::fs::create_dir_all(&veil_dir).unwrap();
    let id = Identity::generate("alice");
    let fs = Arc::new(DiskBackend::new(&veil_dir));
    let mut repo = Repo::init(fs, Some(id.clone()), "alice").unwrap();

    let src = open_git_source(git_dir.to_str().unwrap()).unwrap();
    let report = import_git(&mut repo, src.git_dir(), &GitImportOptions::default()).unwrap();

    assert_eq!(report.commits_imported, 1);
    assert!(report.skipped.contains_key("deps/sub"));
    assert!(report.skipped.contains_key(".veil"));

    let tip = repo.view().tags["main"].target;
    let tree = repo.snapshot(&tip).unwrap().tree;
    assert!(lookup(repo.store(), &tree, &VPath::new("app.txt").unwrap()).unwrap().is_some());
    assert!(lookup(repo.store(), &tree, &VPath::new("deps/sub").unwrap()).unwrap().is_none());

    assert_fsck_clean(&veil_dir, &id);
}

#[test]
fn repeatable_one_way_pull_preserves_dag_continuity_and_is_idempotent() {
    let tmp = tempfile::tempdir().unwrap();
    let git_dir = tmp.path().join("src-git");
    let veil_dir = tmp.path().join("dst-veil");
    init_git_repo(&git_dir);

    std::fs::write(git_dir.join("a.txt"), "v1\n").unwrap();
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "c1"]);

    std::fs::write(git_dir.join("a.txt"), "v2\n").unwrap();
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "c2"]);

    std::fs::create_dir_all(&veil_dir).unwrap();
    let id = Identity::generate("alice");
    let fs = Arc::new(DiskBackend::new(&veil_dir));
    let mut repo = Repo::init(fs, Some(id.clone()), "alice").unwrap();

    // First import: 2 commits.
    let src = open_git_source(git_dir.to_str().unwrap()).unwrap();
    let r1 = import_git(&mut repo, src.git_dir(), &GitImportOptions::default()).unwrap();
    assert_eq!(r1.commits_imported, 2);
    let c2_veil = repo.view().tags["main"].target;
    let ops_after_r1 = repo.op_log(50).unwrap().len();

    // No-op re-run: 0 commits imported, 0 branches updated, no extra op-log entry.
    let r_noop = import_git(&mut repo, src.git_dir(), &GitImportOptions::default()).unwrap();
    assert_eq!(r_noop.commits_imported, 0);
    assert!(r_noop.branches_updated.is_empty());
    assert!(r_noop.tags_updated.is_empty());
    assert_eq!(repo.op_log(50).unwrap().len(), ops_after_r1);

    // Add 2 more commits + new branch + annotated tag in Git.
    std::fs::write(git_dir.join("a.txt"), "v3\n").unwrap();
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "c3"]);
    git(&git_dir, &["tag", "-a", "v2.0", "-m", "second release"]);

    git(&git_dir, &["checkout", "-b", "dev"]);
    std::fs::write(git_dir.join("dev.txt"), "dev\n").unwrap();
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "c4 on dev"]);
    git(&git_dir, &["checkout", "main"]);

    // Second import: only the 2 new commits are imported, and c3's parent is
    // the exact Veil snapshot id from the first import!
    let r2 = import_git(&mut repo, src.git_dir(), &GitImportOptions::default()).unwrap();
    assert_eq!(r2.commits_imported, 2);
    assert_eq!(r2.branches_updated.len(), 2);
    assert_eq!(r2.tags_updated.len(), 1);

    let c3_veil = repo.view().tags["main"].target;
    let c3_snap = repo.snapshot(&c3_veil).unwrap();
    assert_eq!(c3_snap.description.as_str(), "c3");
    assert_eq!(c3_snap.parents, vec![c2_veil]);

    let c4_veil = repo.view().tags["dev"].target;
    let c4_snap = repo.snapshot(&c4_veil).unwrap();
    assert_eq!(c4_snap.parents, vec![c3_veil]);

    let state = load_state(&repo).unwrap().unwrap();
    assert_eq!(state.commits.len(), 4);

    assert_fsck_clean(&veil_dir, &id);
}

#[test]
fn handles_force_pushed_branch_sha256_detached_head_empty_repo_and_file_url() {
    let tmp = tempfile::tempdir().unwrap();

    // 1. Force-pushed / rewound branch on repeatable pull.
    let git_dir = tmp.path().join("force-git");
    let veil_dir = tmp.path().join("force-veil");
    init_git_repo(&git_dir);
    std::fs::write(git_dir.join("x.txt"), "base\n").unwrap();
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "base"]);
    let base_oid = git(&git_dir, &["rev-parse", "HEAD"]);
    std::fs::write(git_dir.join("x.txt"), "old-tip\n").unwrap();
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "old tip"]);

    std::fs::create_dir_all(&veil_dir).unwrap();
    let id = Identity::generate("alice");
    let mut repo = Repo::init(Arc::new(DiskBackend::new(&veil_dir)), Some(id.clone()), "alice").unwrap();
    let src = open_git_source(&format!("file://{}", git_dir.display())).unwrap();
    let r1 = import_git(&mut repo, src.git_dir(), &GitImportOptions::default()).unwrap();
    assert_eq!(r1.commits_imported, 2);

    // Rewind `main` to `base` and commit a divergent `new tip`.
    git(&git_dir, &["reset", "--hard", &base_oid]);
    std::fs::write(git_dir.join("x.txt"), "new-tip\n").unwrap();
    git(&git_dir, &["add", "."]);
    git(&git_dir, &["commit", "-m", "new tip"]);

    let src2 = open_git_source(&format!("file://{}", git_dir.display())).unwrap();
    let r2 = import_git(&mut repo, src2.git_dir(), &GitImportOptions::default()).unwrap();
    assert_eq!(r2.commits_imported, 1);
    assert_eq!(r2.branches_updated.len(), 1);
    assert!(r2.branches_updated[0].2, "rewound branch should report moved_backwards = true");
    let new_tip = repo.view().tags["main"].target;
    assert_eq!(repo.snapshot(&new_tip).unwrap().description.as_str(), "new tip");
    assert_fsck_clean(&veil_dir, &id);

    // 2. SHA-256 Git repository (32-byte object hashes in trees).
    let sha256_git = tmp.path().join("sha256-git");
    std::fs::create_dir_all(&sha256_git).unwrap();
    git(&sha256_git, &["init", "--object-format=sha256", "-b", "main"]);
    git(&sha256_git, &["config", "user.name", "Alice Dev"]);
    git(&sha256_git, &["config", "user.email", "alice@example.com"]);
    std::fs::write(sha256_git.join("hello.txt"), "sha256 works\n").unwrap();
    git(&sha256_git, &["add", "."]);
    git(&sha256_git, &["commit", "-m", "sha256 commit"]);

    let sha256_veil = tmp.path().join("sha256-veil");
    std::fs::create_dir_all(&sha256_veil).unwrap();
    let mut srepo = Repo::init(Arc::new(DiskBackend::new(&sha256_veil)), Some(id.clone()), "alice").unwrap();
    let ssrc = open_git_source(sha256_git.to_str().unwrap()).unwrap();
    let sr = import_git(&mut srepo, ssrc.git_dir(), &GitImportOptions::default()).unwrap();
    assert_eq!(sr.commits_imported, 1);
    let stip = srepo.view().tags["main"].target;
    let stree = srepo.snapshot(&stip).unwrap().tree;
    let hentry = lookup(srepo.store(), &stree, &VPath::new("hello.txt").unwrap()).unwrap().unwrap();
    assert_eq!(srepo.store().read_entry(&hentry).unwrap(), b"sha256 works\n");
    assert_fsck_clean(&sha256_veil, &id);

    // 3. Empty Git repository (0 commits).
    let empty_git = tmp.path().join("empty-git");
    init_git_repo(&empty_git);
    let empty_veil = tmp.path().join("empty-veil");
    std::fs::create_dir_all(&empty_veil).unwrap();
    let mut erepo = Repo::init(Arc::new(DiskBackend::new(&empty_veil)), Some(id.clone()), "alice").unwrap();
    let esrc = open_git_source(empty_git.to_str().unwrap()).unwrap();
    let er = import_git(&mut erepo, esrc.git_dir(), &GitImportOptions::default()).unwrap();
    assert_eq!(er.commits_imported, 0);
    assert!(er.branches_updated.is_empty());
    assert_fsck_clean(&empty_veil, &id);
}
