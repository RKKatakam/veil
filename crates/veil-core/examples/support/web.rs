//! Each browser artifact gets its own answer buffer and ABI helpers.

use std::sync::Mutex;

pub(super) static OUT: Mutex<Vec<u8>> = Mutex::new(Vec::new());

pub(super) fn write_out<T: serde::Serialize>(val: Result<T, veil_core::VeilError>) -> i32 {
    match val.and_then(|v| serde_json::to_vec(&v).map_err(Into::into)) {
        Ok(bytes) => {
            *OUT.lock().unwrap() = bytes;
            0
        }
        Err(e) => {
            *OUT.lock().unwrap() = e.to_string().into_bytes();
            1
        }
    }
}

pub(super) unsafe fn slice<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len) }
    }
}

pub(super) unsafe fn utf8<'a>(ptr: *const u8, len: usize) -> Result<&'a str, veil_core::VeilError> {
    std::str::from_utf8(unsafe { slice(ptr, len) }).map_err(|e| veil_core::VeilError::Corrupt("utf8".into(), e.to_string()))
}
