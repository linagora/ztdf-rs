//! What one call takes: 256 MiB of plaintext to encrypt, and the 288 MiB that
//! an object of that plaintext comes to, to decrypt. The module's memory is
//! 4 GiB at most, and a call holds its input, its output and the work between
//! them: more than the limit is refused with the code `too_large`, before any of
//! it is copied into the module. The streaming interface of
//! linagora/dcs-onlyoffice#302 is what takes the limit away.
#![cfg(target_arch = "wasm32")]

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use wasm_bindgen_test::wasm_bindgen_test;
use ztdf_wasm::{decrypt, encrypt};

#[allow(dead_code)]
mod common;
use common::{
    MIB, assert_failure, encrypt_options_with, failing, field, memory_bytes, object, options_with,
    own_kas, requests, settled,
};

const MOST_TO_ENCRYPT: u32 = 256 * MIB;
const MOST_TO_DECRYPT: u32 = 288 * MIB;

/// A `Uint8Array` of this many zeros, held by the host and not by the module.
fn zeros(len: u32) -> JsValue {
    Uint8Array::new_with_length(len).into()
}

// One test, in this order: the module's memory only grows, so what a call
// leaves it at the limit would hide whether another call made room for what it
// refused.
#[wasm_bindgen_test]
async fn takes_what_is_at_the_limit_and_refuses_more_before_it_copies_it() {
    let kas = own_kas().await;
    let before = memory_bytes();

    // Above the limit: refused, and the module made no room for it.
    let error = settled(encrypt(
        zeros(MOST_TO_ENCRYPT + 1),
        encrypt_options_with(&kas, &[]),
    ))
    .await
    .expect_err("the plaintext is too long");
    assert_failure(&error, "too_large");
    assert_eq!(
        field(&error, "limit").as_f64(),
        Some(f64::from(MOST_TO_ENCRYPT))
    );
    assert!(
        memory_bytes() - before < MIB,
        "the module made room for the plaintext, which it refused"
    );

    let error = settled(decrypt(zeros(MOST_TO_DECRYPT + 1), options_with(&kas, &[])))
        .await
        .expect_err("the object is too long");
    assert_failure(&error, "too_large");
    assert_eq!(
        field(&error, "limit").as_f64(),
        Some(f64::from(MOST_TO_DECRYPT))
    );
    assert!(
        memory_bytes() - before < MIB,
        "the module made room for the object, which it refused"
    );
    assert!(requests(&kas).is_empty(), "the KAS was asked");

    // At the limit: taken. Past the size check each call fails on what it meets
    // next: a network that fails, when the KAS is asked for its key, and bytes
    // that are no archive.
    let asks_the_kas_for_its_key = object(&[
        ("kasUrl", "https://kas.example.test/kas".into()),
        ("kasEndpoint", "https://relay.example.test/api".into()),
        ("fetch", failing("fetch failed").into()),
    ]);
    let error = settled(encrypt(zeros(MOST_TO_ENCRYPT), asks_the_kas_for_its_key))
        .await
        .expect_err("the KAS cannot be asked");
    assert_failure(&error, "kas_network");

    let error = settled(decrypt(zeros(MOST_TO_DECRYPT), options_with(&kas, &[])))
        .await
        .expect_err("the object is not an archive");
    assert_failure(&error, "archive");
}
