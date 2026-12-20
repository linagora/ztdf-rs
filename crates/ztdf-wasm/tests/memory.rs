//! The memory that a call needs, which the module takes from the host and never
//! gives back: about three times the plaintext, to encrypt it and to decrypt
//! the object that comes out. A page that holds a plaintext of the limit
//! (docs/wasm-package.md) has to be able to count on it, and the buffer of the
//! archive that doubled as it filled (five times the plaintext) was found to
//! cost more than that.
//!
//! The module's memory only ever grows: the file has an instance of its own,
//! like every file, and one test.
#![cfg(target_arch = "wasm32")]

use js_sys::Uint8Array;
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;
use ztdf_wasm::{decrypt, encrypt};

#[allow(dead_code)]
mod common;
use common::{MIB, encrypt_options_with, memory_bytes, options_with, own_kas};

const PLAINTEXT_BYTES: u32 = 16 * MIB;

#[wasm_bindgen_test]
async fn holds_the_work_within_about_three_times_the_size_of_the_plaintext() {
    let kas = own_kas().await;
    // The plaintext, the object and what comes out of them are held by the host:
    // what the module takes of memory is what the work needs.
    let plaintext: JsValue = Uint8Array::new_with_length(PLAINTEXT_BYTES).into();

    let sealed = JsFuture::from(encrypt(plaintext, encrypt_options_with(&kas, &[])))
        .await
        .expect("the object is written");
    let after_encrypt = memory_bytes();
    let opened = JsFuture::from(decrypt(sealed, options_with(&kas, &[])))
        .await
        .expect("the object decrypts");
    let after_decrypt = memory_bytes();

    assert_eq!(Uint8Array::from(opened).length(), PLAINTEXT_BYTES);
    // What a call asks the host for before it begins, three times the plaintext
    // and an eighth, with the code, the keys and the stack of the module, which
    // a browser's run adds to (in Node.js it measures 3.21 for 16 MiB and 3.17
    // for 32 MiB). The archive's buffer that doubled as it filled took five
    // times.
    let most = PLAINTEXT_BYTES / 2 * 7;
    assert!(
        after_encrypt <= most,
        "to encrypt {PLAINTEXT_BYTES} bytes the module took {after_encrypt}: more than {most}"
    );
    assert!(
        after_decrypt <= most,
        "to decrypt them the module took {after_decrypt} in all: more than {most}"
    );
}
