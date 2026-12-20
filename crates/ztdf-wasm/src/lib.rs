//! The WebAssembly package of the ztdf library, for browsers and Node.js:
//! `encrypt` and `decrypt`, bytes in and bytes out, which ask a KAS for a key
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
use ztdf::opentdf::{KasEndpoint, OpenTdfPublicKeys};
use ztdf::{EncryptOptions, Error, KeyAlgorithm, Tdf, WrappingKey};

use client::Client;
use transport::FetchTransport;

/// The key that an object is wrapped for: the caller's, or the KAS's, which is
/// asked for it. Giving both is a mistake that would leave the caller unsure of
/// which key the object is for.
async fn wrapping_key(options: &JsValue) -> Result<WrappingKey, JsValue> {
    let key = options::nested(options, "kasPublicKey")?;
    let endpoint = options::string(options, "kasEndpoint")?;
    let algorithm = options::string(options, "algorithm")?;
    match (key, endpoint) {
        (Some(key), None) if algorithm.is_none() => {
            let (Some(pem), Some(kid)) =
                (options::string(&key, "pem")?, options::string(&key, "kid")?)
            else {
                return Err(error::options(
                    "kasPublicKey needs its pem and its kid, which are strings",
                ));
            };
            let key = WrappingKey::from_pem(&pem).map_err(|error| error::from_library(&error))?;
            Ok(key.with_kid(kid))
        }
        (None, Some(endpoint)) => {
            let algorithm = algorithm
                .as_deref()
                .unwrap_or("rsa:2048")
                .parse::<KeyAlgorithm>()
                .map_err(|error| error::from_library(&Error::Encrypt(error)))?;
            let transport = FetchTransport {
                fetch: options::fetch(options)?,
            };
            let kas = OpenTdfPublicKeys::new(transport, KasEndpoint::new(endpoint));
            WrappingKey::fetch(&kas, algorithm)
                .await
                .map_err(|error| error::from_library(&error))
        }
        (None, None) => Err(error::options(
            "give kasPublicKey, or kasEndpoint to ask the KAS for its key",
        )),
        _ => Err(error::options(
            "give kasPublicKey, or kasEndpoint with its algorithm, and not both",
        )),
    }
}

async fn encrypt_plaintext(plaintext: JsValue, options: JsValue) -> Result<JsValue, JsValue> {
    let options = options::object(&options)?;
    let plaintext = options::bytes(&plaintext, "the plaintext")?.to_vec();
    let kas_url = options::required_string(options, "kasUrl")?;
    let attributes = options::strings(options, "attributes")?.unwrap_or_default();
    let mime_type = options::string(options, "mimeType")?;
    let segment_size = options::count(options, "segmentSize")?;
    let key = wrapping_key(options).await?;

    let mut encrypt_options = EncryptOptions::new(&kas_url, &key);
    encrypt_options.attributes = &attributes;
    encrypt_options.mime_type = mime_type.as_deref();
    if let Some(segment_size) = segment_size {
        encrypt_options.segment_size = segment_size;
    }
    let tdf =
        Tdf::encrypt(&plaintext, &encrypt_options).map_err(|error| error::from_library(&error))?;
    drop(plaintext);
    let object = tdf
        .to_bytes()
        .map_err(|error| error::from_library(&error))?;
    Ok(Uint8Array::from(&object[..]).into())
}

/// Encrypts a plaintext into a TDF object, wrapped for the key of a KAS:
/// bytes in, bytes out.
///
/// The KAS is not contacted for the key of the object, only for the KAS's
/// public key when the caller does not give it. The promise rejects with a
/// `ZtdfError` when no object can be written.
#[wasm_bindgen(unchecked_return_type = "Promise<Uint8Array>")]
pub fn encrypt(
    #[wasm_bindgen(unchecked_param_type = "Uint8Array")] plaintext: JsValue,
    #[wasm_bindgen(unchecked_param_type = "EncryptOptions")] options: JsValue,
) -> Promise {
    future_to_promise(encrypt_plaintext(plaintext, options))
}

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
