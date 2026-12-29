
use std::sync::Arc;

use crate::adversarial_support::*;
use veil_core::{
    lock::{RepoLock, STEAL_PATH},
    MemoryBackend, StorageBackend,
};

#[cfg(unix)]
fn dead_guard() -> String {
    let mem: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
    let me = {
        let _l = RepoLock::acquire(mem.clone()).unwrap();
        RepoLock::holder(&*mem).unwrap().unwrap()
    };
    let mut child = std::process::Command::new("true").spawn().unwrap();
    let pid = child.id();
    child.wait().unwrap();
    let mut v = serde_json::to_value(me).unwrap();
    v["pid"] = pid.into();
    v["token"] = "0123456789abcdef0123456789abcdef".into();
    v["lease_ms"] = 5000.into();
    v.to_string()
}

#[cfg(unix)]
#[test]
fn doctor_removes_stale_takeover_guards() {
    let env = Env::new();
    let proj = env.project("alice", "proj", &[("a.txt", "a\n")]);
    let sub = proj.join(format!("{STEAL_PATH}.0123456789abcdef"));
    std::fs::write(&sub, dead_guard()).unwrap();
    std::fs::write(proj.join(STEAL_PATH), dead_guard()).unwrap();

    let fsck = env.ok("alice", &proj, &["fsck", "--verbose"]);
    assert!(fsck.lines().any(|l| l.contains(".veil/lock.steal.0123456789abcdef present") && l.contains("stale")), "{fsck}");

    let out = env.ok("alice", &proj, &["doctor"]);
    assert!(out.contains("removed 2 stale lock takeover guard(s)"), "{out}");
    assert!(!sub.exists() && !proj.join(STEAL_PATH).exists(), "{out}");
    assert!(!proj.join(".veil/lock").exists(), "{out}");
    let again = env.ok("alice", &proj, &["doctor"]);
    assert!(!again.contains("lock.steal"), "{again}");
}

#[test]
fn doctor_accepts_supported_formats_and_rejects_invalid_partial_markers() {
    use serde_json::json;

    let env = Env::new();
    let proj = env.project("alice", "proj", &[("a.txt", "a\n")]);
    let marker = proj.join(".veil/repo.json");
    let mut config: serde_json::Value = serde_json::from_slice(&std::fs::read(&marker).unwrap()).unwrap();
    for format in [8, 9] {
        config["format"] = json!(format);
        if format == 9 {
            config["partial"] = json!({"remote": "origin", "cache_limit": 1024});
        }
        let bytes = serde_json::to_vec(&config).unwrap();
        std::fs::write(&marker, &bytes).unwrap();
        let out = env.ok("alice", &proj, &["doctor"]);
        assert!(out.contains(&format!("opens: format {format},")), "{out}");
        assert_eq!(std::fs::read(&marker).unwrap(), bytes);
    }
    config.as_object_mut().unwrap().remove("partial");
    std::fs::write(&marker, serde_json::to_vec(&config).unwrap()).unwrap();
    let bad = env.vl("alice", &proj, &["doctor"]);
    assert_eq!(bad.status.code(), Some(1), "{}", text(&bad));
    assert!(text(&bad).contains("format 9 without its `partial` marker"), "{}", text(&bad));
}
