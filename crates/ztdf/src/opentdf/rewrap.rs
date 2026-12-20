//! The messages of the rewrap, as the platform's `kas.proto` defines them and
//! docs/interop-notes.md records how the platform answers.

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use serde::Deserialize;
use serde_json::json;
use sha1::Sha1;
use sha2::Sha256;

use super::HttpResponse;
use crate::{KasError, UnwrapRequest, UnwrappedKey};

/// How long a signed request token is good for, in seconds.
const TOKEN_LIFETIME: u64 = 60;
/// The identifiers that tie the one key access object of a request to its
/// answer.
const POLICY_ID: &str = "policy";
const KEY_ACCESS_ID: &str = "kao-0";

/// The key pair that a KAS wraps the keys it releases for.
pub(super) struct SessionKey {
    private: rsa::PrivateKey,
    public_pem: String,
}

impl SessionKey {
    /// A new 2048 bit RSA key pair: the size the platform's KAS expects of a
    /// client.
    pub(super) fn generate() -> Result<Self, String> {
        let private = rsa::PrivateKey::new(&mut getrandom::SysRng, 2048)
            .map_err(|error| format!("cannot make a session key: {error}"))?;
        let public_pem = private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|error| format!("cannot encode the session key: {error}"))?;
        Ok(Self {
            private,
            public_pem,
        })
    }
}

fn base64url(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The body of the rewrap request: a JSON object that holds a JWT, which
/// carries the request. The platform does not check the JWT's signature when
/// it does not enforce DPoP, but the token is signed with the session key all
/// the same, as a KAS that does enforce it expects. The token is dated
/// `issued_at`, in seconds since 1970.
pub(super) fn request_body(
    session: &SessionKey,
    request: &UnwrapRequest<'_>,
    issued_at: u64,
) -> Result<Vec<u8>, KasError> {
    let key_access = request.key_access;
    let mut object = json!({
        "type": key_access.kind.as_str(),
        "url": key_access.url,
        "protocol": key_access.protocol,
        "wrappedKey": key_access.wrapped_key,
        "policyBinding": {
            "alg": key_access.policy_binding.alg,
            "hash": key_access.policy_binding.hash,
        },
    });
    for (field, value) in [
        ("kid", &key_access.kid),
        ("sid", &key_access.sid),
        ("encryptedMetadata", &key_access.encrypted_metadata),
        // An object wrapped for an elliptic curve key: the KAS needs the
        // ephemeral key to make the agreement (docs/interop-notes.md, K14).
        ("ephemeralPublicKey", &key_access.ephemeral_public_key),
    ] {
        if let Some(value) = value {
            object[field] = json!(value);
        }
    }
    let unsigned_request = json!({
        "clientPublicKey": session.public_pem,
        "requests": [{
            "keyAccessObjects": [{"keyAccessObjectId": KEY_ACCESS_ID, "keyAccessObject": object}],
            "policy": {"id": POLICY_ID, "body": request.policy},
        }],
    });

    let header = base64url(br#"{"alg":"RS256","typ":"JWT"}"#);
    let claims = base64url(
        json!({
            "iat": issued_at,
            "exp": issued_at + TOKEN_LIFETIME,
            "requestBody": unsigned_request.to_string(),
        })
        .to_string()
        .as_bytes(),
    );
    let signing_input = format!("{header}.{claims}");
    let signature = session
        .private
        .pkcs1v15_sign::<Sha256>(signing_input.as_bytes())
        .map_err(|error| KasError::protocol(format!("cannot sign the request: {error}")))?;
    let token = format!("{signing_input}.{}", base64url(&signature));

    Ok(json!({ "signedRequestToken": token })
        .to_string()
        .into_bytes())
}

#[derive(Deserialize)]
struct RewrapResponse {
    #[serde(default)]
    responses: Vec<PolicyResult>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyResult {
    policy_id: String,
    #[serde(default)]
    results: Vec<KeyAccessResult>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyAccessResult {
    key_access_object_id: String,
    status: String,
    kas_wrapped_key: Option<String>,
    error: Option<String>,
}

/// What a Connect error carries.
#[derive(Deserialize)]
struct ConnectError {
    code: Option<String>,
    message: Option<String>,
}

/// The key that the KAS's answer releases, or why it does not.
pub(super) fn read_response(
    session: &SessionKey,
    response: &HttpResponse,
) -> Result<UnwrappedKey, KasError> {
    if !(200..300).contains(&response.status) {
        return Err(failed_status(response));
    }

    let answer: RewrapResponse = serde_json::from_slice(&response.body).map_err(|error| {
        KasError::protocol(format!("the answer is not a rewrap response: {error}"))
    })?;
    let result = answer
        .responses
        .iter()
        .filter(|policy| policy.policy_id == POLICY_ID)
        .flat_map(|policy| &policy.results)
        .find(|result| result.key_access_object_id == KEY_ACCESS_ID)
        .ok_or_else(|| KasError::protocol("the answer has no result for the key access object"))?;

    match (result.status.as_str(), &result.kas_wrapped_key) {
        ("permit", Some(wrapped)) => {
            let wrapped = STANDARD
                .decode(wrapped)
                .map_err(|_| KasError::protocol("the wrapped key is not base64"))?;
            let key = session
                .private
                .oaep_decrypt::<Sha1>(&wrapped)
                .map_err(|_| {
                    KasError::protocol("the wrapped key does not unwrap with the session key")
                })?;
            Ok(UnwrappedKey::new(key))
        }
        ("fail", _) => Err(KasError::refused(
            result
                .error
                .clone()
                .unwrap_or_else(|| "no reason given".into()),
        )),
        (status, _) => Err(KasError::protocol(format!(
            "the result has the status {status:?}"
        ))),
    }
}

/// An answer with an error status: a Connect error, whose code and message say
/// why. A status of the 4xx class is the KAS saying no. Another one is the
/// KAS, or what stands in front of it, failing to answer.
pub(super) fn failed_status(response: &HttpResponse) -> KasError {
    let error: Option<ConnectError> = serde_json::from_slice(&response.body).ok();
    let reason = match error {
        Some(ConnectError { code, message }) => [code, message]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(": "),
        None => String::new(),
    };
    let reason = if !reason.is_empty() {
        reason
    } else if (300..400).contains(&response.status) {
        format!(
            "HTTP status {}, a redirect, which is not followed",
            response.status
        )
    } else {
        format!("HTTP status {}", response.status)
    };
    if (400..500).contains(&response.status) {
        KasError::refused(reason)
    } else {
        KasError::network(reason)
    }
}
