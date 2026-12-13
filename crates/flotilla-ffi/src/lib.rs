//! UTF-8 JSON C ABI. Each returned string must be released with flotilla_free_string.
#![deny(unsafe_op_in_unsafe_fn)]
use flotilla_protocol::private::Sessions;
use serde_json::{json, Value};
use std::{
    ffi::{c_char, CStr, CString},
    sync::{LazyLock, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

static STREAMS: LazyLock<Mutex<Sessions>> = LazyLock::new(Default::default);

fn verify(input: Value, now: u64) -> Result<Value, String> {
    Sessions::verify(&input, now).map(|_| json!({"verified":true}))
}
fn seal(input: Value, now: u64) -> Result<Value, String> {
    let mut random = zeroize::Zeroizing::new([0; 80]);
    rand::fill(&mut random[..]);
    STREAMS
        .lock()
        .map_err(|_| "stream state unavailable")?
        .seal(input, now, &random)
}
fn open(input: Value, _: u64) -> Result<Value, String> {
    STREAMS
        .lock()
        .map_err(|_| "stream state unavailable")?
        .open(input)
}

type Handler = fn(Value, u64) -> Result<Value, String>;

unsafe fn call(ptr: *const c_char, handler: Handler) -> *mut c_char {
    let result = std::panic::catch_unwind(|| -> Result<Value, String> {
        if ptr.is_null() {
            return Err("null input".into());
        }
        // SAFETY: the C entry point requires a valid C string for this call.
        let bytes = unsafe { CStr::from_ptr(ptr) }.to_bytes();
        let input = serde_json::from_slice(bytes).map_err(|_| "invalid JSON")?;
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid clock")?
            .as_secs();
        handler(input, now)
    })
    .unwrap_or_else(|_| Err("binding failure".into()))
    .unwrap_or_else(|error| json!({"error":error}));
    CString::new(result.to_string()).map_or(std::ptr::null_mut(), CString::into_raw)
}

macro_rules! export {
    ($name:ident, $handler:ident) => {
        /// Accepts one JSON document and returns JSON, with an error field on failure.
        /// # Safety
        /// The argument must be null or point to a readable NUL-terminated string for the call.
        #[no_mangle]
        pub unsafe extern "C" fn $name(ptr: *const c_char) -> *mut c_char {
            // SAFETY: call has the same pointer requirements as the exported function.
            unsafe { call(ptr, $handler) }
        }
    };
}
export!(flotilla_verify_provider_attestation, verify);
export!(flotilla_seal_request_v3, seal);
export!(flotilla_open_chunk_v3, open);

/// Release a result string.
/// # Safety
/// Pass null or an unchanged pointer returned by this library exactly once.
#[no_mangle]
pub unsafe extern "C" fn flotilla_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        // SAFETY: ownership of the original CString returns to Rust.
        drop(unsafe { CString::from_raw(ptr) });
    }
}
