//! Randomness from the host (`crypto.getRandomValues`), for builds with
//! `--cfg getrandom_backend="custom"`.

#[cfg(all(target_family = "wasm", target_os = "unknown", getrandom_backend = "custom"))]
#[unsafe(no_mangle)]
unsafe extern "Rust" fn __getrandom_v03_custom(dest: *mut u8, len: usize) -> Result<(), getrandom::Error> {
    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        fn veil_random_fill(ptr: *mut u8, len: usize) -> i32;
    }
    match unsafe { veil_random_fill(dest, len) } {
        0 => Ok(()),
        _ => Err(getrandom::Error::UNSUPPORTED),
    }
}
