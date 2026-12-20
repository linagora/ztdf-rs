//! What the tests of the package share: the stand-in for the KAS, and the
//! plain helpers that a caller of the package's functions would write.
//!
//! Each test file is a module of its own, with its own instance of the
//! package: what a file does not use of this one is no failing of it.

use js_sys::{ArrayBuffer, Function, Object, Promise, Reflect, Uint8Array, WebAssembly};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;

#[wasm_bindgen(module = "/tests/standin-kas.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = makeKas)]
    pub async fn make_kas(options: &JsValue) -> Result<JsValue, JsValue>;
    pub fn answering(status: u16, text: &str) -> Function;
    pub fn failing(message: &str) -> Function;
    #[wasm_bindgen(js_name = hangingFetch)]
    pub fn hanging_fetch(obeys: bool) -> JsValue;
    #[wasm_bindgen(js_name = abortedSignal)]
    pub fn aborted_signal() -> JsValue;
    #[wasm_bindgen(js_name = abortController)]
    pub fn abort_controller() -> JsValue;
    pub fn within(ms: u32, promise: Promise) -> Promise;
}

/// A JavaScript object of these fields, as a caller writes an options object.
pub fn object(fields: &[(&str, JsValue)]) -> JsValue {
    let object = Object::new();
    for (name, value) in fields {
        Reflect::set(&object, &(*name).into(), value).expect("a field is set");
    }
    object.into()
}

pub fn field(value: &JsValue, name: &str) -> JsValue {
    Reflect::get(value, &name.into()).expect("a field is read")
}

/// Bytes as a caller hands them over: a `Uint8Array`.
pub fn bytes(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

/// What a call gave: the bytes that its promise resolved to, or the error that
/// it rejected with.
pub async fn settled(promise: Promise) -> Result<Vec<u8>, JsValue> {
    JsFuture::from(promise)
        .await
        .map(|value| Uint8Array::new(&value).to_vec())
}

/// The error that a call rejected with: a `ZtdfError`, with this code.
pub fn assert_failure(error: &JsValue, code: &str) {
    assert_eq!(
        field(error, "name").as_string().as_deref(),
        Some("ZtdfError"),
        "{error:?}"
    );
    assert_eq!(
        field(error, "code").as_string().as_deref(),
        Some(code),
        "{error:?}"
    );
}

/// The requests that the stand-in was asked, as `{ url, init }`.
pub fn requests(kas: &JsValue) -> Vec<JsValue> {
    js_sys::Array::from(&field(kas, "requests")).to_vec()
}

pub fn header(request: &JsValue, name: &str) -> Option<String> {
    field(&field(&field(request, "init"), "headers"), name).as_string()
}

/// A stand-in that holds a key of its own, which unwraps the objects that
/// `encrypt` wraps for its public key.
pub async fn own_kas() -> JsValue {
    make_kas(&object(&[])).await.expect("the stand-in starts")
}

/// The public key of a stand-in, as `encrypt` takes a key from its caller.
pub fn key_of(kas: &JsValue) -> JsValue {
    object(&[
        ("pem", field(kas, "publicKeyPem")),
        ("kid", field(kas, "kid")),
    ])
}

/// The options of a call to `encrypt` with the key of this stand-in, with
/// `more` besides.
pub fn encrypt_options_with(kas: &JsValue, more: &[(&str, JsValue)]) -> JsValue {
    let mut fields = vec![
        ("kasUrl", JsValue::from("https://kas.example.test/kas")),
        ("kasPublicKey", key_of(kas)),
        ("fetch", field(kas, "fetch")),
    ];
    fields.retain(|(name, _)| !more.iter().any(|(other, _)| other == name));
    fields.extend(more.iter().map(|(name, value)| (*name, value.clone())));
    object(&fields)
}

/// The options of a call to `decrypt` through this stand-in, as a caller of a
/// relay writes them, with `more` besides.
pub fn options_with(kas: &JsValue, more: &[(&str, JsValue)]) -> JsValue {
    let mut fields = vec![
        (
            "kasEndpoint",
            JsValue::from("https://relay.example.test/api/opentdf/"),
        ),
        ("token", "secret-token".into()),
        ("fetch", field(kas, "fetch")),
    ];
    fields.retain(|(name, _)| !more.iter().any(|(other, _)| other == name));
    fields.extend(more.iter().map(|(name, value)| (*name, value.clone())));
    object(&fields)
}

pub const MIB: u32 = 1 << 20;

/// The size of the module's memory, in bytes. It never shrinks.
pub fn memory_bytes() -> u32 {
    wasm_bindgen::memory()
        .unchecked_into::<WebAssembly::Memory>()
        .buffer()
        .unchecked_into::<ArrayBuffer>()
        .byte_length()
}

pub const HELLO: &[u8] = b"hello, ztdf\n";
pub const HELLO_OBJECT: &[u8] = include_bytes!("../../../ztdf/tests/fixtures/hello.tdf");
pub const HELLO_KEY: &str = include_str!("../../../ztdf/tests/fixtures/hello.key");

/// A stand-in that holds the payload key of the fixture `hello.tdf`.
pub async fn hello_kas() -> JsValue {
    make_kas(&object(&[("contentKey", HELLO_KEY.trim().into())]))
        .await
        .expect("the stand-in starts")
}
