//! WebAssembly JSON adapter. Caller code receives ciphertext and public job IDs only.
#![forbid(unsafe_code)]
use flotilla_protocol::private::Sessions;
use serde_json::Value;
use std::cell::RefCell;
use wasm_bindgen::prelude::*;
thread_local! {static STREAMS:RefCell<Sessions>=RefCell::default();}
fn input(text: &str) -> Result<Value, JsError> {
    serde_json::from_str(text).map_err(|_| JsError::new("invalid JSON"))
}
fn now() -> u64 {
    (js_sys::Date::now() / 1000.0) as u64
}
#[wasm_bindgen]
pub fn verify_provider_attestation_json(text: &str) -> Result<String, JsError> {
    Sessions::verify(&input(text)?, now()).map_err(|e| JsError::new(&e))?;
    Ok(r#"{"verified":true}"#.into())
}
#[wasm_bindgen]
pub fn seal_request_v3_json(text: &str) -> Result<String, JsError> {
    let mut random = zeroize::Zeroizing::new([0; 80]);
    getrandom::fill(&mut random[..]).map_err(|_| JsError::new("secure randomness unavailable"))?;
    let request = input(text)?;
    STREAMS
        .with(|streams| streams.borrow_mut().seal(request, now(), &random))
        .map(|v| v.to_string())
        .map_err(|e| JsError::new(&e))
}
#[wasm_bindgen]
pub fn open_chunk_v3_json(text: &str) -> Result<String, JsError> {
    let chunk = input(text)?;
    STREAMS
        .with(|streams| streams.borrow_mut().open(chunk))
        .map(|v| v.to_string())
        .map_err(|e| JsError::new(&e))
}
