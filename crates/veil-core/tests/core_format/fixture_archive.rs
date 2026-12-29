//! Archived files supplement the loose fixture directory. Only unpack into a private copy.

use std::{
    collections::BTreeMap,
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
};

fn archive(format: u32) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/fixtures/format-{format}.json.zst"))
}

pub fn available(format: u32) -> bool {
    archive(format).is_file()
}

pub fn unpack(format: u32, dest: &Path) {
    if available(format) {
        extract(&archive(format), dest);
    }
}

fn extract(source: &Path, dest: &Path) {
    let file = fs::File::open(source).unwrap();
    #[cfg(feature = "zstd")]
    let reader = zstd::Decoder::new(file).unwrap();
    #[cfg(not(feature = "zstd"))]
    let reader = ruzstd::decoding::StreamingDecoder::new(file).unwrap();
    let files: BTreeMap<String, (bool, String)> = serde_json::from_reader(reader).unwrap();
    assert!(!files.is_empty(), "empty archive {}", source.display());
    fs::create_dir_all(dest).unwrap();
    assert!(dest.symlink_metadata().unwrap().is_dir());
    for (name, (executable, data)) in files {
        let mut file = create_file(dest, &name).unwrap_or_else(|e| panic!("{}: {name}: {e}", source.display()));
        file.write_all(&hex::decode(data).unwrap()).unwrap();
        #[cfg(unix)]
        if executable {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = executable;
    }
}

fn create_file(dest: &Path, name: &str) -> io::Result<fs::File> {
    if name.contains(['\\', ':']) || name.split('/').any(|s| matches!(s, "" | "." | "..")) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut dir = dest.to_owned();
    let path = Path::new(name);
    for component in path.parent().unwrap().iter() {
        dir.push(component);
        if let Err(e) = fs::create_dir(&dir) {
            // Refuse to follow a link in the existing loose fixture tree.
            if e.kind() != io::ErrorKind::AlreadyExists || !dir.symlink_metadata()?.is_dir() {
                return Err(e);
            }
        }
    }
    fs::File::create_new(dest.join(path))
}

#[test]
fn archive_entries_cannot_escape_or_replace_loose_files() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("repo");
    fs::create_dir(&root).unwrap();
    for name in ["", "../outside", "a/../../outside", "/absolute", "C:\\drive", "a\\..\\outside"] {
        assert_eq!(create_file(&root, name).unwrap_err().kind(), io::ErrorKind::InvalidData);
    }
    create_file(&root, "a/file").unwrap().write_all(b"original").unwrap();
    assert_eq!(create_file(&root, "a/file").unwrap_err().kind(), io::ErrorKind::AlreadyExists);
    assert_eq!(fs::read(root.join("a/file")).unwrap(), b"original");
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(tmp.path(), root.join("alias")).unwrap();
        assert!(create_file(&root, "alias/outside").is_err());
        assert!(!tmp.path().join("outside").exists());
    }
}

#[test]
#[ignore = "fixture generator: unpack a previous set into its temporary directory"]
fn unpack_predecessor() {
    let Some(source) = std::env::var_os("VEIL_FIXTURE_ARCHIVE") else { return };
    let dest = std::env::var_os("VEIL_FIXTURE_DIR").expect("VEIL_FIXTURE_DIR");
    extract(Path::new(&source), Path::new(&dest));
}
