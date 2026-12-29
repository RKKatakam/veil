
use std::process::Command;

use veil_core::repo::REPO_FORMAT_VERSION;

fn vl(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_vl")).args(args).output().unwrap();
    assert!(out.status.success(), "vl {args:?} failed");
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn long_version_names_the_package_version_and_repository_format() {
    let out = vl(&["--version"]);
    let mut lines = out.lines();
    assert_eq!(lines.next(), Some(concat!("vl ", env!("CARGO_PKG_VERSION"))), "{out}");
    assert_eq!(lines.next(), Some(concat!("commit: ", env!("VL_GIT_COMMIT"))), "{out}");
    assert_eq!(lines.next(), Some(format!("repository format: {REPO_FORMAT_VERSION}").as_str()), "{out}");
    assert_eq!(lines.next(), Some(concat!("target: ", env!("VL_TARGET"))), "{out}");
    assert_eq!(lines.next(), None, "{out}");
}

#[test]
fn short_version_names_the_repository_format() {
    let out = vl(&["-V"]);
    let version = env!("CARGO_PKG_VERSION");
    let commit = env!("VL_GIT_COMMIT");
    assert_eq!(out.trim_end(), format!("vl {version} (commit {commit}, repository format {REPO_FORMAT_VERSION})"));
}
