
use crate::adversarial_support;

use std::{io::ErrorKind, os::unix::fs::PermissionsExt, path::{Path, PathBuf}};

use adversarial_support::*;
use veil_core::{
    vfs::NodeKind, DiskBackend, EntryKind, MemoryBackend, ObjectId, Repo, StorageBackend, TreeEntry, VPath, VeilError,
};

struct Disk {
    _tmp: tempfile::TempDir,
    root: PathBuf,
    outside: PathBuf,
    fs: DiskBackend,
}

fn disk() -> Disk {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("wc");
    let outside = tmp.path().join("outside");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("keep"), b"outside\n").unwrap();
    let fs = DiskBackend::new(&root);
    Disk { _tmp: tmp, root, outside, fs }
}

impl Disk {
    fn assert_outside_untouched(&self) {
        let names: Vec<String> = std::fs::read_dir(&self.outside).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(names, vec!["keep".to_string()], "something was written outside the working copy");
        assert_eq!(std::fs::read(self.outside.join("keep")).unwrap(), b"outside\n");
    }

    fn link(&self, path: &str, target: impl AsRef<Path>) {
        let full = self.root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, full).unwrap();
    }

    fn write(&self, path: &str, data: &str) {
        let full = self.root.join(path);
        std::fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::fs::write(full, data).unwrap();
    }

    fn target(&self, path: &str) -> PathBuf {
        std::fs::read_link(self.root.join(path)).unwrap()
    }

    fn is_link(&self, path: &str) -> bool {
        std::fs::symlink_metadata(self.root.join(path)).is_ok_and(|m| m.file_type().is_symlink())
    }
}

#[test]
fn no_write_or_removal_goes_through_a_symlinked_directory() {
    let d = disk();
    d.link("vendor", &d.outside);
    let fs = &d.fs;
    let below = p("vendor/x");
    for (what, r) in [
        ("write", fs.write(&below, b"pwned")),
        ("write_unsynced", fs.write_unsynced(&below, b"pwned")),
        ("create_new", fs.create_new(&below, b"pwned").map(drop)),
        ("create_dir_all", fs.create_dir_all(&p("vendor/sub"))),
        ("write_link", fs.write_link(&below, b"/etc/passwd")),
        ("deep write", fs.write(&p("vendor/a/b/c"), b"pwned")),
    ] {
        let e = r.expect_err(what);
        assert!(e.to_string().contains("symbolic link"), "{what}: {e}");
    }
    fs.remove_file(&p("vendor/keep")).unwrap();
    fs.remove_dir_all(&p("vendor/keep")).unwrap();
    let mode = || std::fs::metadata(d.outside.join("keep")).unwrap().permissions().mode();
    let before = mode();
    assert!(matches!(fs.set_executable(&p("vendor/keep"), true), Err(VeilError::NotFound(_))));
    assert_eq!(mode(), before);
    assert!(fs.read(&p("vendor/keep")).unwrap_err().is_not_found());
    d.assert_outside_untouched();
    assert_eq!(fs.metadata(&p("vendor")).unwrap().unwrap().kind, NodeKind::Symlink);
    assert_eq!(fs.read_link(&p("vendor")).unwrap(), d.outside.as_os_str().as_encoded_bytes());
    assert!(fs.read(&p("vendor")).unwrap_err().is_not_found());
    let listed = fs.list_dir(&VPath::root()).unwrap();
    assert_eq!(listed.iter().map(|e| (e.name.as_str(), e.kind)).collect::<Vec<_>>(), vec![("vendor", NodeKind::Symlink)]);
    fs.remove_dir_all(&p("vendor")).unwrap();
    assert_eq!(std::fs::symlink_metadata(d.root.join("vendor")).unwrap_err().kind(), ErrorKind::NotFound);
    d.assert_outside_untouched();
}

#[test]
fn a_write_at_a_link_replaces_the_link_itself() {
    let d = disk();
    d.link("cfg", d.outside.join("keep"));
    d.fs.write(&p("cfg"), b"mine\n").unwrap();
    assert!(!d.is_link("cfg"));
    assert_eq!(std::fs::read(d.root.join("cfg")).unwrap(), b"mine\n");
    d.assert_outside_untouched();
    d.fs.write_link(&p("cfg"), b"../elsewhere").unwrap();
    assert_eq!(d.target("cfg"), PathBuf::from("../elsewhere"));
    d.write("dir/f", "x");
    assert!(matches!(d.fs.write_link(&p("dir"), b"x"), Err(VeilError::InvalidPath(_))));
    assert_eq!(std::fs::read(d.root.join("dir/f")).unwrap(), b"x");
}

#[test]
fn hostile_link_targets_are_refused_before_anything_is_written() {
    let d = disk();
    let long = vec![b'a'; 4096];
    let memory = MemoryBackend::new();
    for (target, why) in [(&b""[..], "empty"), (b"a\0b", "NUL"), (&long[..], "4096 bytes"), (b"\xff\xfe", "UTF-8")] {
        for fs in [&d.fs as &dyn StorageBackend, &memory] {
            let err = fs.write_link(&p("l"), target).unwrap_err();
            assert!(matches!(&err, VeilError::InvalidPath(m) if m.contains(why)), "{err}");
            assert!(fs.metadata(&p("l")).unwrap().is_none());
        }
        assert_eq!(std::fs::symlink_metadata(d.root.join("l")).unwrap_err().kind(), ErrorKind::NotFound);
    }
}

// The three minimized checkout cases formerly kept as orphaned proptest seeds.
fn link_tree(repo: &Repo, name: &str, target: &str) -> ObjectId {
    let e = TreeEntry {
        kind: EntryKind::Symlink,
        size: target.len() as u64,
        ..file(name, blob(repo, target.as_bytes()))
    };
    raw_tree(repo, vec![e])
}

#[test]
fn checkout_leaves_an_unrelated_outside_link_alone() {
    let d = disk();
    d.link("c", &d.outside);
    // The original generator skipped c/a/a because c is a link.
    let (repo, _, _) = new_repo("alice");
    let tree = raw_tree(&repo, vec![TreeEntry { size: 2, ..file("a", blob(&repo, b"0\n")) }]);
    repo.checkout_tree(&d.fs, None, &tree).unwrap();
    assert_eq!(d.fs.read(&p("a")).unwrap(), b"0\n");
    assert_eq!(d.target("c"), d.outside);
    d.assert_outside_untouched();
}

#[test]
fn repeating_a_checkout_preserves_the_existing_local_link() {
    let d = disk();
    d.link("c", "..");
    let (repo, _, _) = new_repo("alice");
    let tree = link_tree(&repo, "c", ".");
    for from in [None, Some(&tree)] {
        repo.checkout_tree(&d.fs, from, &tree).unwrap();
        assert_eq!(d.target("c"), Path::new(".."));
        d.assert_outside_untouched();
    }
}

#[test]
fn checkout_swaps_a_directory_and_a_self_referential_link() {
    let d = disk();
    let (repo, _, _) = new_repo("alice");
    let child = raw_tree(&repo, vec![TreeEntry { size: 2, ..file("a", blob(&repo, b"0\n")) }]);
    let dir = raw_tree(&repo, vec![TreeEntry::dir("a", child)]);
    let link = link_tree(&repo, "a", "a");
    repo.checkout_tree(&d.fs, None, &dir).unwrap();
    assert_eq!(d.fs.read(&p("a/a")).unwrap(), b"0\n");
    repo.checkout_tree(&d.fs, Some(&dir), &link).unwrap();
    assert_eq!(d.target("a"), Path::new("a"));
    d.assert_outside_untouched();
    repo.checkout_tree(&d.fs, Some(&link), &dir).unwrap();
    assert_eq!(d.fs.read(&p("a/a")).unwrap(), b"0\n");
    d.assert_outside_untouched();
}
