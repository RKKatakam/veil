use std::sync::Arc;
use veil_core::clock;

/// Install a clock: the host's on WASM, the system clock otherwise (through
/// [`clock::set_clock`] all the same, so the injected path is what runs).
pub(super) fn install_clock() {
    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    {
        #[link(wasm_import_module = "env")]
        unsafe extern "C" {
            fn veil_now_ms() -> f64;
        }
        clock::set_clock(Arc::new(|| unsafe { veil_now_ms() } as i64));
    }
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    {
        use veil_core::clock::Clock as _;
        clock::set_clock(Arc::new(|| clock::SystemClock.now_millis().max(1_700_000_000_000)));
    }
}
