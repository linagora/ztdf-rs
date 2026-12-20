//! The manifest of a TDF object: the JSON that says how the payload was
//! encrypted and where to get its key.
//!
//! The types follow the manifests that OpenTDF's tools write. Fields that a
//! manifest may leave out are optional, and fields this version does not read
//! are ignored. Written, a manifest leaves out the fields that are `None`, and
//! the list of assertions when it is empty.

use serde::{Deserialize, Serialize};

use crate::assertion::is_system_metadata;
use crate::{Error, Unsupported};

/// The manifest of a TDF object.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Manifest {
    /// The schema version of the manifest: `4.3.0` for the objects this version
    /// reads and writes. Older objects have none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    /// Where the encrypted payload is.
    pub payload: Payload,
    /// How the payload was encrypted, and where its key is.
    pub encryption_information: EncryptionInformation,
    /// Signed statements about the object. Opaque for now: objects that carry
    /// any are refused, apart from the system metadata that the Java SDK adds
    /// to every object it writes. Its statement says nothing that the object's
    /// use depends on, and is not read; its binding is verified when the
    /// object is decrypted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assertions: Vec<serde_json::Value>,
}

/// Where the encrypted payload is.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Payload {
    /// How the payload is referenced: `reference` for an entry of the archive.
    #[serde(rename = "type")]
    pub kind: String,
    /// The name of the archive entry that holds the payload.
    pub url: String,
    /// The packaging: `zip`.
    pub protocol: String,
    /// Whether the payload is encrypted. It must be.
    pub is_encrypted: bool,
    /// The MIME type of the plaintext.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
}

/// How the payload was encrypted, and where its key is.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct EncryptionInformation {
    /// The key management scheme: `split`.
    #[serde(rename = "type")]
    pub kind: String,
    /// The key access objects: one for each KAS that holds the key or a share
    /// of it.
    pub key_access: Vec<KeyAccess>,
    /// The cipher.
    pub method: Method,
    /// What proves that the payload is intact.
    pub integrity_information: IntegrityInformation,
    /// The policy, as the base64 of its JSON. It is what the key access
    /// objects' bindings authenticate, so it is kept as written.
    pub policy: String,
}

/// How a key access object holds the key.
///
/// The types that this version can release a key for are variants. Any other
/// type is kept by its name, so that the refusal can say which it is: `remote`
/// and `remoteWrapped`, which the specification lists, and the hybrid type
/// that linagora/dcs-onlyoffice#299 adds as a variant of its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(from = "String", into = "String")]
#[non_exhaustive]
pub enum KeyAccessType {
    /// `wrapped`: the key is encrypted with the KAS's RSA public key.
    Wrapped,
    /// `ec-wrapped`: the key is encrypted with a key that is derived from an
    /// elliptic curve key agreement between the KAS's key and an ephemeral key,
    /// which the key access object holds.
    EcWrapped,
    /// Another type, by the name that the manifest gives it.
    Other(String),
}

impl KeyAccessType {
    /// The type as a manifest spells it.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Wrapped => "wrapped",
            Self::EcWrapped => "ec-wrapped",
            Self::Other(name) => name,
        }
    }
}

impl From<String> for KeyAccessType {
    fn from(name: String) -> Self {
        match name.as_str() {
            "wrapped" => Self::Wrapped,
            "ec-wrapped" => Self::EcWrapped,
            _ => Self::Other(name),
        }
    }
}

impl From<KeyAccessType> for String {
    fn from(kind: KeyAccessType) -> Self {
        match kind {
            KeyAccessType::Other(name) => name,
            known => known.as_str().to_owned(),
        }
    }
}

/// Where a KAS holds the key, and what it needs to release it.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct KeyAccess {
    /// How the key is held.
    #[serde(rename = "type")]
    pub kind: KeyAccessType,
    /// The KAS's canonical address, as the object that was sealed for it
    /// records it.
    pub url: String,
    /// The protocol of the KAS: `kas`.
    pub protocol: String,
    /// The key, wrapped for the KAS, in base64.
    pub wrapped_key: String,
    /// What binds the policy to the key.
    pub policy_binding: PolicyBinding,
    /// The identifier of the KAS key that wrapped the key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    /// The identifier of the share, when the key is split.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Metadata for the KAS, encrypted, in base64.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_metadata: Option<String>,
    /// The version of the key access object's schema: `1.0` in the objects of
    /// OpenTDF's SDKs.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<String>,
    /// The ephemeral public key that an `ec-wrapped` key was wrapped with, as
    /// a PEM public key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ephemeral_public_key: Option<String>,
}

/// The keyed hash that binds a policy to a key.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[non_exhaustive]
pub struct PolicyBinding {
    /// The algorithm: `HS256`.
    pub alg: String,
    /// The hash: the base64 of the hexadecimal digits of the HMAC of the policy
    /// string, keyed with the payload key.
    pub hash: String,
}

/// The cipher of the payload.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Method {
    /// The algorithm: `AES-256-GCM`.
    pub algorithm: String,
    /// The initialisation vector, in base64. Each segment carries its own, so
    /// this one is of no use: it is empty in the objects of otdfctl, absent in
    /// those of the Java SDK, and not the IV of any segment in those of the
    /// JavaScript SDK. It is not read.
    #[serde(default)]
    pub iv: String,
    /// Whether the payload is made of segments that can be read one by one.
    pub is_streamable: bool,
}

/// What proves that the payload is intact.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IntegrityInformation {
    /// The signature of the segments' hashes.
    pub root_signature: RootSignature,
    /// How the segments' hashes are made: `GMAC`.
    pub segment_hash_alg: String,
    /// The size of a segment's plaintext, unless a segment says otherwise.
    pub segment_size_default: u64,
    /// The size of a segment once encrypted, unless a segment says otherwise.
    pub encrypted_segment_size_default: u64,
    /// The segments, in the order of the payload.
    pub segments: Vec<Segment>,
}

/// The signature over all the segments.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[non_exhaustive]
pub struct RootSignature {
    /// The algorithm: `HS256`.
    pub alg: String,
    /// The signature, in base64.
    pub sig: String,
}

/// A segment of the payload.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Segment {
    /// The segment's hash, in base64.
    pub hash: String,
    /// The size of the plaintext, when it is not the default. Written, it is
    /// always there: the Go and Java SDKs cannot default it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub segment_size: Option<u64>,
    /// The size of the encrypted segment, when it is not the default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encrypted_segment_size: Option<u64>,
}

impl Manifest {
    /// The one key access object of an object that this version can decrypt, or
    /// why it cannot: an older or newer schema, assertions, a key that is not
    /// wrapped for an RSA or an elliptic curve key or is split, or a cipher or
    /// a layout other than the ones that OpenTDF's tools write.
    pub(crate) fn supported_key_access(&self) -> Result<&KeyAccess, Error> {
        let info = &self.encryption_information;
        // A manifest with no key access object names no KAS to get a key from,
        // so no reader can use it, whatever else it carries: that is reported
        // first, before the schema version or the assertions are looked at.
        if info.key_access.is_empty() {
            return Err(Error::Manifest(
                "the manifest has no key access objects".into(),
            ));
        }
        if self.schema_version.as_deref() != Some("4.3.0") {
            return Err(Unsupported::SchemaVersion(self.schema_version.clone()).into());
        }
        if !self.assertions.iter().all(is_system_metadata) {
            return Err(Unsupported::Assertions.into());
        }
        let key_access = match info.key_access.as_slice() {
            [one] => one,
            _ => return Err(Unsupported::KeySplit.into()),
        };
        match &key_access.kind {
            KeyAccessType::Wrapped => {}
            // The KAS does the key agreement with the ephemeral key, and gives
            // the key as it does for an RSA object: the reader sends the
            // ephemeral key, and has nothing else to do.
            KeyAccessType::EcWrapped => {
                if key_access
                    .ephemeral_public_key
                    .as_deref()
                    .is_none_or(str::is_empty)
                {
                    return Err(Error::Manifest(
                        "an ec-wrapped key access object has no ephemeralPublicKey".into(),
                    ));
                }
            }
            KeyAccessType::Other(name) => {
                return Err(Unsupported::KeyAccessType(name.clone()).into());
            }
        }

        let method = &info.method;
        let integrity = &info.integrity_information;
        expect("payload.type", &self.payload.kind, "reference")?;
        expect("payload.protocol", &self.payload.protocol, "zip")?;
        expect(
            "payload.isEncrypted",
            &self.payload.is_encrypted.to_string(),
            "true",
        )?;
        expect("encryptionInformation.type", &info.kind, "split")?;
        expect("keyAccess.protocol", &key_access.protocol, "kas")?;
        expect("policyBinding.alg", &key_access.policy_binding.alg, "HS256")?;
        expect("method.algorithm", &method.algorithm, "AES-256-GCM")?;
        expect(
            "method.isStreamable",
            &method.is_streamable.to_string(),
            "true",
        )?;
        expect(
            "integrityInformation.segmentHashAlg",
            &integrity.segment_hash_alg,
            "GMAC",
        )?;
        expect("rootSignature.alg", &integrity.root_signature.alg, "HS256")?;
        Ok(key_access)
    }
}

/// `Ok` if the manifest's `field` holds `wanted`, and the unsupported value
/// otherwise.
fn expect(field: &'static str, found: &str, wanted: &str) -> Result<(), Error> {
    if found == wanted {
        Ok(())
    } else {
        Err(Unsupported::Value {
            field,
            found: found.into(),
        }
        .into())
    }
}
