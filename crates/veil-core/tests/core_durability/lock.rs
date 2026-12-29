
use std::{
    sync::Arc,
    thread,
    time::{Duration, Instant},
};

use veil_core::{
    lock::{LockClock, LockContext, LockInfo, LockOptions, RepoLock, SystemClock, LOCK_PATH},
    now_millis, DiskBackend, MemoryBackend, StorageBackend, VPath, VeilError,
};

fn lock_path() -> VPath {
    VPath::new(LOCK_PATH).unwrap()
}

fn quick(wait_ms: u64) -> LockOptions {
    LockOptions {
        lease: Duration::from_millis(200),
        renew_every: Duration::from_millis(40),
        wait: Duration::from_millis(wait_ms),
    }
}

fn foreign_lock(pid: u32, renewed_ago_ms: i64) -> LockInfo {
    let fs = MemoryBackend::new();
    let fs: Arc<dyn StorageBackend> = Arc::new(fs);
    let me = {
        let _l = RepoLock::acquire(fs.clone()).unwrap();
        RepoLock::holder(&*fs).unwrap().unwrap()
    };
    let now = now_millis();
    LockInfo {
        token: "0123456789abcdef0123456789abcdef".into(),
        pid,
        acquired: now - renewed_ago_ms,
        renewed: now - renewed_ago_ms,
        lease_ms: 200,
        ..me
    }
}

fn plant(fs: &dyn StorageBackend, info: &LockInfo) {
    fs.write(&lock_path(), &serde_json::to_vec(info).unwrap()).unwrap();
}

#[cfg(unix)]
fn dead_pid() -> u32 {
    let mut child = std::process::Command::new("true").spawn().expect("spawn `true`");
    let pid = child.id();
    child.wait().unwrap();
    pid
}

fn backends() -> Vec<(Arc<dyn StorageBackend>, Option<tempfile::TempDir>)> {
    let tmp = tempfile::tempdir().unwrap();
    vec![
        (Arc::new(MemoryBackend::new()), None),
        (Arc::new(DiskBackend::new(tmp.path())), Some(tmp)),
    ]
}

#[test]
fn acquire_and_release() {
    for (fs, _tmp) in backends() {
        let l = RepoLock::acquire(fs.clone()).unwrap();
        let holder = RepoLock::holder(&*fs).unwrap().expect("lock file written");
        assert_eq!(holder.pid, std::process::id());
        l.ensure_held().unwrap();
        drop(l);
        assert!(!fs.exists(&lock_path()).unwrap(), "released on drop ({})", fs.kind());
    }
}

#[derive(Debug)]
struct WaitClock(std::sync::mpsc::Sender<()>);

impl LockClock for WaitClock {
    fn wall_ms(&self) -> i64 {
        SystemClock.wall_ms()
    }
    fn now(&self) -> Duration {
        SystemClock.now()
    }
    fn sleep(&self, d: Duration) {
        SystemClock.sleep(d);
    }
    fn pause(&self, d: Duration, wake: &dyn Fn(Duration)) {
        let _ = self.0.send(());
        SystemClock.pause(d, wake);
    }
}

#[test]
fn contended_lock_waits_then_times_out_then_succeeds() {
    for (fs, _tmp) in backends() {
        let held = RepoLock::acquire(fs.clone()).unwrap();
        let start = Instant::now();
        let err = RepoLock::acquire_with(fs.clone(), &quick(150)).unwrap_err();
        assert!(matches!(err, VeilError::Locked(_)), "{err}");
        assert!(start.elapsed() >= Duration::from_millis(150));

        let fs2 = fs.clone();
        let (tx, rx) = std::sync::mpsc::channel();
        let ctx = LockContext { clock: Arc::new(WaitClock(tx)), ..LockContext::for_backend(&*fs) };
        let waiter = thread::spawn(move || RepoLock::acquire_in(fs2, &quick(5000), &ctx).map(|_| Instant::now()));
        rx.recv_timeout(Duration::from_secs(5)).expect("the contender never waited");
        let released = Instant::now();
        drop(held);
        let got = waiter.join().unwrap().unwrap();
        assert!(got >= released);
    }
}

#[test]
fn mutual_exclusion_under_contention() {
    for (fs, _tmp) in backends() {
        let counter = VPath::new("counter").unwrap();
        fs.write(&counter, b"0").unwrap();
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let fs = fs.clone();
                let counter = counter.clone();
                thread::spawn(move || {
                    for _ in 0..15 {
                        let _l = RepoLock::acquire_with(fs.clone(), &quick(20_000)).unwrap();
                        let n: u32 = String::from_utf8(fs.read(&counter).unwrap()).unwrap().parse().unwrap();
                        thread::yield_now();
                        fs.write(&counter, (n + 1).to_string().as_bytes()).unwrap();
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(fs.read(&counter).unwrap(), b"120", "no lost updates on {}", fs.kind());
    }
}

#[test]
fn contenders_take_turns_and_none_starves() {
    use std::sync::atomic::{AtomicU64, Ordering};
    const THREADS: u64 = 8;
    for (fs, _tmp) in backends() {
        let done = Arc::new(AtomicU64::new(0));
        let threads: Vec<_> = (0..THREADS)
            .map(|_| {
                let fs = fs.clone();
                let done = done.clone();
                thread::spawn(move || {
                    let mut spans = Vec::new();
                    for _ in 0..15 {
                        let before = done.load(Ordering::SeqCst);
                        let l = RepoLock::acquire_with(fs.clone(), &quick(20_000));
                        let l = l.expect("acquired within the wait");
                        spans.push(done.load(Ordering::SeqCst) - before);
                        thread::yield_now();
                        done.fetch_add(1, Ordering::SeqCst);
                        drop(l);
                    }
                    spans
                })
            })
            .collect();
        let spans: Vec<Vec<u64>> = threads.into_iter().map(|t| t.join().unwrap()).collect();
        assert_eq!(done.load(Ordering::SeqCst), THREADS * 15, "every acquisition succeeded on {}", fs.kind());
        let worst = spans.iter().flatten().max().copied().unwrap();
        assert!(
            worst <= 3 * (THREADS - 1),
            "on {}, a waiter saw {worst} acquisitions by others while it waited (at most {} with turns); per thread: {spans:?}",
            fs.kind(),
            THREADS - 1
        );
    }
}

#[test]
fn long_transaction_keeps_its_lock() {
    let fs: Arc<dyn StorageBackend> = Arc::new(MemoryBackend::new());
    let held = RepoLock::acquire_with(fs.clone(), &quick(0)).unwrap();
    thread::sleep(Duration::from_millis(700)); // > 3 leases
    let info = RepoLock::holder(&*fs).unwrap().unwrap();
    assert!(!info.lease_expired(now_millis()), "lease kept fresh by the heartbeat");
    let err = RepoLock::acquire_with(fs.clone(), &quick(300)).unwrap_err();
    assert!(matches!(err, VeilError::Locked(_)), "{err}");
    held.ensure_held().unwrap();
}

#[test]
#[cfg(unix)]
fn dead_holder_is_stolen_immediately() {
    for (fs, _tmp) in backends() {
        let pid = dead_pid();
        for renewed_ago in [0, 60_000] {
            plant(&*fs, &foreign_lock(pid, renewed_ago));
            let (l, waited) = crate::acquire_counting_wait(&fs, &quick(5000));
            let l = l.unwrap();
            assert_eq!(waited, Duration::ZERO, "did not wait for the lease");
            assert_eq!(RepoLock::holder(&*fs).unwrap().unwrap().pid, std::process::id());
            drop(l);
        }
    }
}
