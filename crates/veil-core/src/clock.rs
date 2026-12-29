//! The engine's wall clock, which an embedder can replace.

use std::{
    sync::{Arc, RwLock},
    time::Duration,
};

/// A source of wall-clock time.
pub trait Clock: Send + Sync {
    fn now_millis(&self) -> i64;
}

impl<F: Fn() -> i64 + Send + Sync> Clock for F {
    fn now_millis(&self) -> i64 {
        self()
    }
}

/// The system clock. Only available where the platform has one.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_millis(&self) -> i64 {
        if cfg!(all(target_family = "wasm", target_os = "unknown")) {
            return 0;
        }
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0)
    }
}

static INSTALLED: RwLock<Option<Arc<dyn Clock>>> = RwLock::new(None);

/// Install `clock` as the engine's clock for the whole process (replacing any earlier one).
pub fn set_clock(clock: Arc<dyn Clock>) {
    // A displaced clock's destructor may itself call the clock API.
    let previous = INSTALLED.write().unwrap_or_else(|e| e.into_inner()).replace(clock);
    drop(previous);
}

/// Go back to the default clock (the system clock, where there is one).
pub fn reset_clock() {
    let previous = INSTALLED.write().unwrap_or_else(|e| e.into_inner()).take();
    drop(previous);
}

/// Is a clock installed with [`set_clock`]?
pub fn clock_installed() -> bool {
    INSTALLED.read().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Current wall-clock time in milliseconds since the Unix epoch, by the installed clock, else the system clock, else 0 (see the module documentation).
pub fn now_millis() -> i64 {
    let installed = INSTALLED.read().unwrap_or_else(|e| e.into_inner()).clone();
    installed.as_deref().unwrap_or(&SystemClock).now_millis()
}

#[cfg(not(feature = "os"))]
fn monotonic_sample(last: &std::sync::atomic::AtomicI64, now: i64) -> Duration {
    let now = now.max(0);
    let seen = last.fetch_max(now, std::sync::atomic::Ordering::Relaxed).max(now);
    Duration::from_millis(seen as u64)
}

/// Monotonic time since an arbitrary origin, for timeouts and caches on this machine: `std::time::Instant` with the `os` feature. Without it (`Instant::now()` panics on `wasm32-unknown-unknown`), the wall clock is used instead, made non-decreasing.
pub fn monotonic() -> Duration {
    #[cfg(feature = "os")]
    {
        static ORIGIN: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
        ORIGIN.get_or_init(std::time::Instant::now).elapsed()
    }
    #[cfg(not(feature = "os"))]
    {
        use std::sync::atomic::AtomicI64;
        static LAST: AtomicI64 = AtomicI64::new(0);
        monotonic_sample(&LAST, now_millis())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closures_are_clocks() {
        let c = || 42i64;
        assert_eq!(Clock::now_millis(&c), 42);
    }

    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    #[test]
    fn system_clock_is_after_2020() {
        assert!(SystemClock.now_millis() > 1_577_836_800_000);
    }

    #[cfg(not(feature = "os"))]
    #[test]
    fn portable_monotonic_clamps_a_retreating_clock() {
        let last = std::sync::atomic::AtomicI64::new(0);
        let samples = [-1, 10, 20, 5].map(|n| monotonic_sample(&last, n).as_millis());
        assert_eq!(samples, [0, 10, 20, 20]);
    }

    #[cfg(feature = "os")]
    #[test]
    fn monotonic_never_goes_back() {
        let a = monotonic();
        let b = monotonic();
        assert!(b >= a);
        std::thread::sleep(Duration::from_millis(20));
        assert!(monotonic() > b);
    }
}
