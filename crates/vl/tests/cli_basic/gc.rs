
use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use crate::{adversarial_support::{text, wait_for}, alice_command};

fn vl(home: &Path, cwd: &Path, args: &[&str]) -> String {
    let out = crate::vl(home, cwd, args);
    let text = text(&out);
    assert!(out.status.success(), "vl {args:?} failed:\n{text}");
    text
}

fn loose_objects(proj: &Path) -> usize {
    let objects = proj.join(".veil/objects");
    std::fs::read_dir(&objects)
        .unwrap()
        .map(Result::unwrap)
        .filter(|d| d.file_name().len() == 2)
        .map(|d| std::fs::read_dir(d.path()).unwrap().count())
        .sum()
}

fn ops(proj: &Path) -> usize {
    std::fs::read_dir(proj.join(".veil/ops")).unwrap().count()
}

#[test]
fn gc_packs_prunes_and_keeps_the_repository_usable() {
    let tmp = tempfile::tempdir().unwrap();
    let home: PathBuf = tmp.path().join("home");
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    vl(&home, &proj, &["init"]);
    for i in 0..5 {
        let mut body: String = (0..200).map(|l| format!("line {l} of stable text\n")).collect();
        body.push_str(&format!("version {i}\n"));
        std::fs::write(proj.join("notes.txt"), body).unwrap();
        vl(&home, &proj, &["commit", "-m", &format!("v{i}")]);
    }
    std::fs::write(proj.join("scratch.txt"), "temporary\n").unwrap();
    vl(&home, &proj, &["status"]);
    std::fs::remove_file(proj.join("scratch.txt")).unwrap();
    assert!(loose_objects(&proj) > 10);

    let out = vl(&home, &proj, &["gc"]);
    let objects = out.lines().find(|l| l.starts_with("Objects: ")).unwrap();
    let deleted = objects.split_once(" deleted,").unwrap().0.split_whitespace().last().unwrap();
    assert_eq!(deleted, "0", "{out}");
    let packed = out.lines().find(|l| l.starts_with("Packed ")).unwrap();
    let deltas = packed.split_once(" delta,").unwrap().0.rsplit_once('(').unwrap().1;
    assert!(deltas.parse::<usize>().unwrap() > 0, "{out}");
    assert_eq!(loose_objects(&proj), 0);

    let before_ops = ops(&proj);
    let out = vl(&home, &proj, &["gc", "--keep-ops-days", "0", "--prune-now"]);
    assert!(out.contains("Operations: pruned"), "{out}");
    assert!(ops(&proj) < before_ops);
    assert!(ops(&proj) >= 2, "the current op and its parent stay");

    let log = vl(&home, &proj, &["log"]);
    assert!(log.contains("v4") && log.contains("v0"), "{log}");
    assert!(vl(&home, &proj, &["cat", "notes.txt", "-r", "@-"]).contains("version 4"));
    vl(&home, &proj, &["op", "log"]);
    vl(&home, &proj, &["evolog"]);
    std::fs::write(proj.join("after.txt"), "after gc\n").unwrap();
    vl(&home, &proj, &["commit", "-m", "after"]);
    vl(&home, &proj, &["undo"]);
    assert!(!proj.join("after.txt").exists());
    vl(&home, &proj, &["redo"]);
    assert_eq!(std::fs::read_to_string(proj.join("after.txt")).unwrap(), "after gc\n");
    let log = vl(&home, &proj, &["log"]);
    assert!(log.contains("after"), "{log}");

    let out = vl(&home, &proj, &["fsck"]);
    assert!(out.contains("No corruption found"), "{out}");
}

#[test]
fn background_maintenance_starts_only_where_allowed_and_once() {
    let tmp = tempfile::tempdir().unwrap();
    let home: PathBuf = tmp.path().join("home");
    let proj = tmp.path().join("proj");
    std::fs::create_dir_all(&proj).unwrap();
    let run = |args: &[&str], ci: bool, auto: Option<&str>| {
        let mut c = alice_command(&home, &proj, args);
        c.env_remove("CI").env_remove("VEIL_GC_AUTO");
        if ci {
            c.env("CI", "1");
        }
        if let Some(v) = auto {
            c.env("VEIL_GC_AUTO", v);
        }
        let out = c.output().unwrap();
        assert!(out.status.success(), "{args:?}: {}", String::from_utf8_lossy(&out.stderr));
    };
    run(&["init"], true, None);
    for batch in 0..40 {
        for i in 0..225 {
            std::fs::write(proj.join(format!("f{batch}-{i}.txt")), format!("file {batch} {i}\n")).unwrap();
        }
        run(&["commit", "-m", "many"], true, None);
    }
    let log = proj.join(".veil/local/maintenance.log");
    assert!(!log.exists(), "maintenance started with CI set");
    run(&["status"], false, Some("0"));
    assert!(!log.exists(), "maintenance started with VEIL_GC_AUTO=0");
    run(&["status"], false, None);
    assert!(wait_for(Duration::from_secs(60), || std::fs::read_to_string(&log).is_ok_and(|l| l.contains("packed"))), "no background run");
    run(&["status"], false, None);
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.matches("vl gc --auto").count(), 1, "{text}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&log).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
