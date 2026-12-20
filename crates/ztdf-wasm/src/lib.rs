//! The WebAssembly package of the ztdf library, for browsers and Node.js:
//! `decrypt`, bytes in and bytes out, which asks a KAS for the key of an object
//! through the `fetch` that the caller gives, or the global one.
//!
//! docs/wasm-package.md says how to use the package, and what a page's content
//! security policy must allow for it.
#![cfg(target_arch = "wasm32")]

mod client;
mod error;
mod options;
mod transport;
mod types;

use js_sys::{Promise, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::future_to_promise;
use ztdf::Tdf;

use client::Client;

async fn decrypt_object(object: JsValue, options: JsValue) -> Result<JsValue, JsValue> {
    let options = options::object(&options)?;
    let object = options::bytes(&object, "the object")?.to_vec();
    let client = Client::from_options(options)?;

    let tdf = Tdf::parse(&object).map_err(|error| error::from_library(&error))?;
    drop(object);
    let outcome = tdf.decrypt(&client).await;
    if let Some(failure) = client.take_token_failure() {
        return Err(failure);
    }
    let plaintext = outcome.map_err(|error| error::from_library(&error))?;
    Ok(Uint8Array::from(&plaintext[..]).into())
}

/// Decrypts an object: bytes in, bytes out.
///
/// The key comes from a KAS, which is asked at `options.kasEndpoint`. Nothing
/// of the plaintext is released unless every check of the object passes. The
/// promise rejects with a `ZtdfError` when the object cannot be decrypted.
#[wasm_bindgen(unchecked_return_type = "Promise<Uint8Array>")]
pub fn decrypt(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array")] object: JsValue,
    #[wasm_bindgen(unchecked_param_type = "DecryptOptions")] options: JsValue,
) -> Promise {
    future_to_promise(decrypt_object(object, options))
}
