//! The manifest of a TDF object: the JSON that says how the payload was
//! encrypted and where to get its key.
//!
//! The types follow the manifests that OpenTDF's tools write. Fields that a
//! manifest may leave out are optional, and fields this version does not read
//! are ignored.

use serde::Deserialize;

use crate::assertion::is_system_metadata;
use crate::{Error, Unsupported};

/// The manifest of a TDF object.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Manifest {
    /// The schema version of the manifest: `4.3.0` for the objects this version
    /// reads. Older objects have none.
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
    #[serde(default)]
    pub assertions: Vec<serde_json::Value>,
}

/// Where the encrypted payload is.
#[derive(Debug, Clone, Deserialize)]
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
    pub mime_type: Option<String>,
}

/// How the payload was encrypted, and where its key is.
#[derive(Debug, Clone, Deserialize)]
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

/// Where a KAS holds the key, and what it needs to release it.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct KeyAccess {
    /// How the key is held: `wrapped` for a key encrypted with the KAS's RSA
    /// public key.
    #[serde(rename = "type")]
    pub kind: String,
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
    pub kid: Option<String>,
    /// The identifier of the share, when the key is split.
    pub sid: Option<String>,
    /// Metadata for the KAS, encrypted, in base64.
    pub encrypted_metadata: Option<String>,
}

/// The keyed hash that binds a policy to a key.
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct PolicyBinding {
    /// The algorithm: `HS256`.
    pub alg: String,
    /// The hash: the base64 of the hexadecimal digits of the HMAC of the policy
    /// string, keyed with the payload key.
    pub hash: String,
}

/// The cipher of the payload.
#[derive(Debug, Clone, Deserialize)]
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
#[derive(Debug, Clone, Deserialize)]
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
#[derive(Debug, Clone, Deserialize)]
#[non_exhaustive]
pub struct RootSignature {
    /// The algorithm: `HS256`.
    pub alg: String,
    /// The signature, in base64.
    pub sig: String,
}

/// A segment of the payload.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct Segment {
    /// The segment's hash, in base64.
    pub hash: String,
    /// The size of the plaintext, when it is not the default.
    pub segment_size: Option<u64>,
    /// The size of the encrypted segment, when it is not the default.
    pub encrypted_segment_size: Option<u64>,
}

impl Manifest {
    /// The one key access object of an object that this version can decrypt, or
    /// why it cannot: an older or newer schema, assertions, a key that is not
    /// RSA-wrapped or is split, or a cipher or a layout other than the ones
    /// that OpenTDF's tools write.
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
        if key_access.kind != "wrapped" {
            return Err(Unsupported::KeyAccessType(key_access.kind.clone()).into());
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
