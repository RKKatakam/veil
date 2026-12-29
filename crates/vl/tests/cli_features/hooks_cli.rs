
use std::{
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use crate::adversarial_support::{write, Env};

const U: &str = "alice";

fn script(dir: &Path, rel: &str, body: &str) {
    write(dir, rel, &format!("#!/bin/sh\n{body}\n"));
    let p = dir.join(rel);
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn marker(env: &Env, name: &str) -> PathBuf {
    env.root.join("markers").join(name)
}

fn marked(p: &Path) -> String {
    std::fs::read_to_string(p).unwrap()
}

fn project(env: &Env) -> PathBuf {
    std::fs::create_dir_all(env.root.join("markers")).unwrap();
    let proj = env.project(U, "proj", &[("a.txt", "a\n")]);
    let m = marker(env, "lint");
    script(&proj, "scripts/lint.sh", &format!("echo ran >> '{}'", m.display()));
    write(&proj, ".veilhooks", "[pre-commit]\nrun = [\"sh\", \"scripts/lint.sh\"]\n");
    env.ok(U, &proj, &["commit", "-m", "hooks", "--no-verify"]);
    proj
}

fn trust(env: &Env, proj: &Path) {
    env.ok(U, proj, &["hooks", "trust", "--yes"]);
}

#[test]
fn untrusted_veilhooks_never_run_and_every_command_warns() {
    let env = Env::new();
    let proj = project(&env);
    let m = marker(&env, "lint");
    write(&proj, "a.txt", "b\n");
    let out = env.ok(U, &proj, &["commit", "-m", "x"]);
    assert!(out.contains("has not trusted") && out.contains("vl hooks show") && out.contains("vl hooks trust"), "{out}");
    assert_eq!(std::fs::symlink_metadata(&m).unwrap_err().kind(), std::io::ErrorKind::NotFound);
    let show = env.ok(U, &proj, &["hooks", "show"]);
    assert!(show.contains("not trusted on this device") && show.contains("scripts/lint.sh"), "{show}");
    let out = env.ok(U, &proj, &["describe", "-m", "y"]);
    assert!(out.contains("has not trusted"), "{out}");
    assert_eq!(std::fs::symlink_metadata(&m).unwrap_err().kind(), std::io::ErrorKind::NotFound);
}

#[test]
fn trusted_hooks_run_and_any_change_untrusts_them() {
    let env = Env::new();
    let proj = project(&env);
    let m = marker(&env, "lint");
    trust(&env, &proj);
    assert!(proj.join(".veil/local/hooks-trust.json").is_file());
    let mode = std::fs::metadata(proj.join(".veil/local/hooks-trust.json")).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    env.ok(U, &proj, &["commit", "-m", "one"]);
    assert_eq!(marked(&m), "ran\n");

    script(&proj, "scripts/lint.sh", &format!("echo changed >> '{}'", m.display()));
    env.ok(U, &proj, &["commit", "-m", "edit lint", "--no-verify"]);
    let out = env.ok(U, &proj, &["commit", "-m", "two"]);
    assert!(out.contains("changed since you trusted it") && out.contains("scripts/lint.sh") && out.contains("by change"), "{out}");
    assert_eq!(marked(&m), "ran\n", "a changed script ran");
    let show = env.ok(U, &proj, &["hooks", "show"]);
    assert!(show.contains("changed since you trusted them") && show.contains("changed since trusted"), "{show}");

    trust(&env, &proj);
    env.ok(U, &proj, &["commit", "-m", "three"]);
    assert_eq!(marked(&m), "ran\nchanged\n");

    write(&proj, ".veilhooks", "[pre-commit]\nrun = [\"sh\", \"scripts/lint.sh\", \"extra\"]\n");
    let out = env.ok(U, &proj, &["commit", "-m", "four"]);
    assert!(out.contains("changed since you trusted it (.veilhooks"), "{out}");
    assert_eq!(marked(&m), "ran\nchanged\n");

    trust(&env, &proj);
    write(&proj, "extra", "surprise\n");
    let out = env.ok(U, &proj, &["commit", "-m", "five"]);
    assert!(out.contains("changed since you trusted it (extra"), "{out}");
    assert_eq!(marked(&m), "ran\nchanged\n");
}
