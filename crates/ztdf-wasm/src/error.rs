//! How a failure reaches the caller: an `Error` that is named `ZtdfError` and
//! carries a `code`.
//!
//! The code says which of the library's failures it is, so that a caller tells
//! them apart without reading a message: a KAS that refused, a network that
//! failed, a tampered object. There are no classes: a class would need a
//! JavaScript file of its own in the package, and `error.name` identifies the
//! error as well.

use js_sys::{Error as JsError, Reflect};
use wasm_bindgen::prelude::*;
use ztdf::{EncryptError, Error, Integrity, KasError};

/// A `ZtdfError` with this code and message.
fn failure(code: &str, message: &str) -> JsValue {
    let error = JsError::new(message);
    error.set_name("ZtdfError");
    set(&error, "code", &code.into());
    error.into()
}

/// A `ZtdfError` for an option that the caller left out or got wrong.
pub(crate) fn options(message: &str) -> JsValue {
    failure("options", message)
}

/// A `ZtdfError` for a call that the caller's signal ended.
pub(crate) fn aborted() -> JsValue {
    failure("aborted", "the call was aborted: its signal says so")
}

/// A `ZtdfError` for a call that was pending when the module panicked, with the
/// panic's own message.
pub(crate) fn panicked(panic: &str) -> JsValue {
    failure(
        "panic",
        &format!("the module met a bug, and the call cannot go on: {panic}"),
    )
}

fn set(error: &JsError, name: &str, value: &JsValue) {
    // The error is a plain object that this function has just made: setting a
    // field of it cannot fail.
    let _ = Reflect::set(error, &name.into(), value);
}

/// The failure that the library reports, as the caller gets it.
///
/// Every variant of the library's errors has a code of its own, or shares one
/// with the variants that a caller treats alike. The library's errors are
/// `#[non_exhaustive]`: a variant that this version does not know is `unknown`,
/// which a caller reads as a failure of the library that it cannot tell more of.
pub(crate) fn from_library(error: &Error) -> JsValue {
    let code = match error {
        Error::Archive(_) => "archive",
        Error::Manifest(_) => "manifest",
        Error::Unsupported(_) => "unsupported",
        Error::Kas(KasError::Refused { .. }) => "kas_refused",
        Error::Kas(KasError::Network(_)) => "kas_network",
        Error::Kas(KasError::Protocol(_)) => "kas_protocol",
        Error::Kas(KasError::InsecureEndpoint { .. } | KasError::InsecureKeyEndpoint { .. }) => {
            "kas_insecure_endpoint"
        }
        Error::Integrity(_) => "integrity",
        Error::Encrypt(EncryptError::TooLarge { .. }) => "too_large",
        Error::Encrypt(_) => "encrypt",
        _ => "unknown",
    };
    let value = failure(code, &error.to_string());
    if let Error::Integrity(check) = error {
        let kind = match check {
            Integrity::SegmentSizes => "segmentSizes",
            Integrity::SegmentHash { .. } => "segmentHash",
            Integrity::PolicyBinding => "policyBinding",
            Integrity::RootSignature => "rootSignature",
            Integrity::Segment { .. } => "segment",
            Integrity::AssertionBinding { .. } => "assertionBinding",
            _ => "other",
        };
        let _ = Reflect::set(&value, &"kind".into(), &kind.into());
    }
    value
}
