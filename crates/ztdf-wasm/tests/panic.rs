//! What a caller of the package sees when the module panics: every call that
//! has not settled rejects with the code `panic`. Without that, the promise of
//! a call whose work panicked would stay pending for ever, and its caller would
//! wait without an end: the host raises the trap that the panic makes from a
//! task that no caller can catch.
//!
//! The file is the only one to make the module panic, as the module is not to
//! be relied on afterwards: it has an instance of its own, like every file.
#![cfg(target_arch = "wasm32")]

use js_sys::Promise;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;
use ztdf_wasm::{decrypt, encrypt, spawn};

#[allow(dead_code)]
mod common;
use common::{HELLO, HELLO_OBJECT, bytes, field, hanging_fetch, object, settled, within};

#[wasm_bindgen(module = "/tests/traps.js")]
extern "C" {
    #[wasm_bindgen(js_name = catchTraps)]
    fn catch_traps() -> JsValue;
}

/// The time that a call has to settle: far more than it takes.
const SETTLE_WITHIN_MS: u32 = 5_000;

#[wasm_bindgen_test]
async fn rejects_every_call_that_is_pending_when_the_module_panics() {
    let traps = catch_traps();
    // Two calls that wait for a KAS, which does not answer.
    let (to_decrypt, to_encrypt) = (hanging_fetch(true), hanging_fetch(true));
    let decrypting = decrypt(
        bytes(HELLO_OBJECT),
        object(&[
            ("kasEndpoint", "https://relay.example.test/api".into()),
            ("token", "secret-token".into()),
            ("fetch", field(&to_decrypt, "fetch")),
        ]),
    );
    let encrypting = encrypt(
        bytes(HELLO),
        object(&[
            ("kasUrl", "https://kas.example.test/kas".into()),
            ("kasEndpoint", "https://relay.example.test/api".into()),
            ("fetch", field(&to_encrypt, "fetch")),
        ]),
    );
    for asked in [&to_decrypt, &to_encrypt] {
        JsFuture::from(field(asked, "called").unchecked_into::<Promise>())
            .await
            .expect("the KAS is asked");
    }

    // A call whose work panics.
    let panicking = spawn(&JsValue::UNDEFINED, async {
        panic!("the work of this call is a bug")
    });

    for (what, call) in [
        ("the call that panicked", panicking),
        ("the call to decrypt", decrypting),
        ("the call to encrypt", encrypting),
    ] {
        let error = settled(within(SETTLE_WITHIN_MS, call))
            .await
            .expect_err(what);
        common::assert_failure(&error, "panic");
        let message = field(&error, "message").as_string().unwrap_or_default();
        assert!(
            message.contains("the work of this call is a bug"),
            "{what}: the message does not say what the panic said: {message}"
        );
    }

    // The trap itself still reaches the host, as the engine raises it.
    let trap = JsFuture::from(within(
        SETTLE_WITHIN_MS,
        field(&traps, "trapped").unchecked_into::<Promise>(),
    ))
    .await
    .expect("the host reports the trap");
    assert_eq!(
        field(&trap, "name").as_string().as_deref(),
        Some("RuntimeError")
    );
    field(&traps, "stop")
        .unchecked_into::<js_sys::Function>()
        .call0(&JsValue::UNDEFINED)
        .expect("the host takes the catcher off");
}
