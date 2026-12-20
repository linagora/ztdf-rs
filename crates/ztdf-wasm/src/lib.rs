//! The WebAssembly package of the ztdf library, for browsers and Node.js:
//! `encrypt` and `decrypt`, bytes in and bytes out, which ask a KAS for a key
//! through the `fetch` that the caller gives, or the global one.
//!
//! docs/wasm-package.md says how to use the package, and what a page's content
//! security policy must allow for it.
#![cfg(target_arch = "wasm32")]

mod call;
mod client;
mod error;
mod options;
mod transport;
mod types;

use js_sys::{Promise, Uint8Array};
use wasm_bindgen::prelude::*;
use ztdf::opentdf::{KasEndpoint, OpenTdfPublicKeys};
use ztdf::{EncryptOptions, Error, KeyAlgorithm, Tdf, WrappingKey};

use client::Client;
use transport::FetchTransport;

#[doc(hidden)]
pub use call::spawn;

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
            let transport = FetchTransport::from_options(options)?;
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

/// The most plaintext that a call to `encrypt` takes, in bytes. A call holds
/// its input, the object that it makes and the work between them in the memory
/// of the module, which is 4 GiB at most: until the streaming interface takes
/// the limit away, a call that asks for more is refused.
const MOST_TO_ENCRYPT: usize = 256 << 20;

/// The most that a call to `decrypt` takes of an object, in bytes: what a
/// plaintext of the most for `encrypt` comes to once it is encrypted, with an
/// eighth more for the segments that are small.
const MOST_TO_DECRYPT: usize = MOST_TO_ENCRYPT + MOST_TO_ENCRYPT / 8;

/// The bytes that the caller hands over, copied into the memory of the module,
/// if there are no more than `limit`, and if the host gives the module the
/// memory that the call needs for them: the copy is not made otherwise.
fn take_bytes(value: &JsValue, what: &str, limit: usize) -> Result<Vec<u8>, JsValue> {
    let bytes = options::bytes(value, what)?;
    let len = bytes.length() as usize;
    if len > limit {
        return Err(error::too_large(what, limit));
    }
    make_room(len)?;
    Ok(bytes.to_vec())
}

/// Makes the module's memory grow to what a call needs for an input of `len`
/// bytes, if the host gives it: a little more than three times the input, which
/// a call takes when its segments are not small (docs/wasm-package.md). The
/// memory never shrinks, so what is handed back at once is there for the work.
///
/// An allocation that fails ends the module's work with a trap, which no hook
/// sees, and the promise of the call would never settle: the memory is asked
/// for before the work, where the lack of it is an error to give the caller.
fn make_room(len: usize) -> Result<(), JsValue> {
    let needed = len * 3 + len / 8;
    let mut room = Vec::<u8>::new();
    let given = room.try_reserve_exact(needed);
    // The compiler may leave out an allocation that nothing looks at.
    std::hint::black_box(&room);
    given.map_err(|_| error::out_of_memory(needed))
}

async fn encrypt_plaintext(plaintext: JsValue, options: JsValue) -> Result<JsValue, JsValue> {
    let options = options::object(&options)?;
    let plaintext = take_bytes(&plaintext, "the plaintext", MOST_TO_ENCRYPT)?;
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
    call::spawn(&options, encrypt_plaintext(plaintext, options.clone()))
}

async fn decrypt_object(object: JsValue, options: JsValue) -> Result<JsValue, JsValue> {
    let options = options::object(&options)?;
    let object = take_bytes(&object, "the object", MOST_TO_DECRYPT)?;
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
    call::spawn(&options, decrypt_object(object, options.clone()))
}
