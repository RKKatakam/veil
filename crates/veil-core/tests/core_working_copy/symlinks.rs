
use crate::adversarial_support;

use std::path::{Path, PathBuf};

use adversarial_support::*;
use veil_core::{
    vfs::NodeKind, DiskBackend, MemoryBackend, StorageBackend, VPath,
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
    assert!(fs.set_executable(&p("vendor/keep"), true).is_err());
    assert!(fs.read(&p("vendor/keep")).unwrap_err().is_not_found());
    d.assert_outside_untouched();
    assert_eq!(fs.metadata(&p("vendor")).unwrap().unwrap().kind, NodeKind::Symlink);
    assert_eq!(fs.read_link(&p("vendor")).unwrap(), d.outside.as_os_str().as_encoded_bytes());
    assert!(fs.read(&p("vendor")).unwrap_err().is_not_found());
    let listed = fs.list_dir(&VPath::root()).unwrap();
    assert_eq!(listed.iter().map(|e| (e.name.as_str(), e.kind)).collect::<Vec<_>>(), vec![("vendor", NodeKind::Symlink)]);
    fs.remove_dir_all(&p("vendor")).unwrap();
    assert!(!d.is_link("vendor"));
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
    assert!(d.fs.write_link(&p("dir"), b"x").is_err());
    assert_eq!(std::fs::read(d.root.join("dir/f")).unwrap(), b"x");
}

#[test]
fn hostile_link_targets_are_refused_before_anything_is_written() {
    let d = disk();
    let long = vec![b'a'; 4096];
    for (target, why) in [(&b""[..], "empty"), (b"a\0b", "NUL"), (&long[..], "4096 bytes"), (b"\xff\xfe", "UTF-8")] {
        let e = d.fs.write_link(&p("l"), target).unwrap_err();
        assert!(e.to_string().contains(why), "{e}");
        let m = MemoryBackend::new();
        assert!(m.write_link(&p("l"), target).is_err());
    }
    assert!(!d.root.join("l").exists() && !d.is_link("l"));
}
