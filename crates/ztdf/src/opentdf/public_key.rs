//! The message of the call for the KAS's public key, as the platform's
//! `kas.proto` defines it and docs/interop-notes.md (K12) records how the
//! platform answers.

use serde::Deserialize;
use serde_json::json;

use super::HttpResponse;
use super::rewrap::failed_status;
use crate::{KasError, KeyAlgorithm, PublicKeyAnswer};

/// The body of the request: the algorithm of the key that is asked for, as the
/// KAS names the algorithms of its keys. `fmt` and `v` are left out: the
/// platform ignores them, and `fmt` set to `jwk` gives a key that is not a PEM.
pub(super) fn request_body(algorithm: KeyAlgorithm) -> Vec<u8> {
    json!({ "algorithm": algorithm.to_string() })
        .to_string()
        .into_bytes()
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyResponse {
    public_key: Option<String>,
    kid: Option<String>,
}

/// The key that the KAS's answer gives, or why it gives none.
pub(super) fn read_response(response: &HttpResponse) -> Result<PublicKeyAnswer, KasError> {
    if !(200..300).contains(&response.status) {
        return Err(failed_status(response));
    }
    let answer: KeyResponse = serde_json::from_slice(&response.body).map_err(|error| {
        KasError::protocol(format!("the answer is not a public key response: {error}"))
    })?;
    match answer.public_key {
        Some(pem) if !pem.trim().is_empty() => Ok(PublicKeyAnswer::new(
            pem,
            answer.kid.filter(|kid| !kid.is_empty()),
        )),
        _ => Err(KasError::protocol("the answer holds no public key")),
    }
}
