
#[path = "../adversarial_support/mod.rs"]
mod adversarial_support;

mod durability;
mod lock;
mod maintenance;

use std::{sync::Arc, time::Duration};

use veil_core::{
    lock::{LockClock, LockContext, LockOptions, RepoLock, SimClock},
    now_millis, StorageBackend,
};

pub fn acquire_counting_wait(fs: &Arc<dyn StorageBackend>, opts: &LockOptions) -> (veil_core::Result<RepoLock>, Duration) {
    let clock = Arc::new(SimClock::new(now_millis()));
    let ctx = LockContext { clock: clock.clone(), ..LockContext::for_backend(&**fs) };
    let start = clock.now();
    let r = RepoLock::acquire_in(fs.clone(), opts, &ctx);
    (r, clock.now() - start)
}

pub fn in_own_process(test: &str) -> bool {
    const CHILD: &str = "VEIL_TEST_IN_OWN_PROCESS";
    if std::env::var_os(CHILD).is_some() {
        return true;
    }
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD, "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{test} in its own process:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    false
}
