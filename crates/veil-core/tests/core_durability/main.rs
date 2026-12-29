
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
