//! A TDF object in memory.

use core::fmt;

use crate::archive::Archive;
use crate::assertion;
use crate::crypto::{decode_base64, equal, hex, hmac_sha256};
use crate::manifest::{KeyAccess, Manifest};
use crate::payload;
use crate::{Error, Integrity, KasError, KeyAccessClient, UnwrapRequest};

/// The names a TDF archive gives its manifest. OpenTDF's tools write the
/// first one; the specification names the second.
pub(crate) const MANIFEST_NAMES: [&str; 2] = ["0.manifest.json", "manifest.json"];

/// The largest manifest read. At 2 MiB a segment, it holds the segments of
/// objects of hundreds of gigabytes.
pub(crate) const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;

/// A TDF object: a manifest and an encrypted payload.
#[derive(Clone)]
pub struct Tdf {
    manifest: Manifest,
    payload: Vec<u8>,
}

impl fmt::Debug for Tdf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The payload can be gigabytes: show its size, not its bytes.
        f.debug_struct("Tdf")
            .field("manifest", &self.manifest)
            .field("payload", &format_args!("{} bytes", self.payload.len()))
            .finish()
    }
}

impl Tdf {
    /// Reads the archive of a TDF object.
    ///
    /// # Errors
    ///
    /// [`Error::Archive`] if the bytes are not a TDF archive and
    /// [`Error::Manifest`] if the manifest is not what the schema describes.
    pub fn parse(archive: &[u8]) -> Result<Self, Error> {
        let archive = Archive::open(archive)?;
        let manifest = archive.read(&MANIFEST_NAMES, MAX_MANIFEST_BYTES)?;
        let manifest: Manifest = serde_json::from_slice(&manifest)
            .map_err(|error| Error::Manifest(error.to_string()))?;
        let payload = archive.read(&[manifest.payload.url.as_str()], u64::MAX)?;
        Ok(Self { manifest, payload })
    }

    /// An object made of a manifest and the payload that it describes.
    pub(crate) fn from_parts(manifest: Manifest, payload: Vec<u8>) -> Self {
        Self { manifest, payload }
    }

    /// The encrypted payload.
    pub(crate) fn payload_bytes(&self) -> &[u8] {
        &self.payload
    }

    /// The object's manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Checks what the object can tell without its key, and asks no KAS: that
    /// the sizes of the segments account for the payload exactly, and that the
    /// hash of each segment is the tag that ends it.
    ///
    /// Passing is not authentication. The policy binding, the root signature
    /// and the segments themselves need the key, and [`Tdf::decrypt`] checks
    /// them.
    ///
    /// # Errors
    ///
    /// [`Error::Integrity`], with the segment at fault when there is one.
    pub fn check_without_key(&self) -> Result<(), Error> {
        self.layout().map(|_| ())
    }

    /// Where each segment is, and the segments' hashes, once the layout has
    /// been checked: what an object tells without its key.
    fn layout(&self) -> Result<(Vec<payload::Span>, Vec<u8>), Error> {
        let info = &self.manifest.encryption_information.integrity_information;
        let spans = payload::spans(info, self.payload.len())?;
        let hashes = payload::checked_hashes(info, &self.payload, &spans)?;
        Ok((spans, hashes))
    }

    /// Decrypts the payload, with the key that `kas` releases.
    ///
    /// # Errors
    ///
    /// An [`Error`] that says whether the object is not supported, the KAS did
    /// not release the key, or a check on the object failed.
    pub async fn decrypt<C: KeyAccessClient>(&self, kas: &C) -> Result<Vec<u8>, Error> {
        let info = &self.manifest.encryption_information;
        let key_access = self.manifest.supported_key_access()?;

        // What the object can tell without its key comes first: a damaged
        // object never reaches the KAS.
        let (spans, hashes) = self.layout()?;

        // The key that the KAS released is the one copy of it that there is, and
        // it wipes itself when it is dropped, at the end of this function: from
        // here on the key is borrowed, never copied.
        let released = kas
            .unwrap(UnwrapRequest {
                key_access,
                policy: &info.policy,
            })
            .await
            .map_err(Error::Kas)?;
        let key: &[u8; 32] = released.as_bytes().try_into().map_err(|_| {
            KasError::protocol(format!(
                "the KAS released a key of {} bytes, not 32",
                released.as_bytes().len()
            ))
        })?;

        check_policy_binding(key, key_access, &info.policy)?;
        payload::check_root_signature(key, &info.integrity_information, &hashes)?;
        assertion::verify_bindings(key, &self.manifest.assertions, &hashes)?;

        Ok(payload::decrypt(key, &self.payload, &spans)?)
    }
}

/// Checks that `key` authenticates `policy`: the binding is the hexadecimal
/// digits of the HMAC of the policy string, keyed with the key, in base64.
fn check_policy_binding(key: &[u8; 32], key_access: &KeyAccess, policy: &str) -> Result<(), Error> {
    let binding = decode_base64("the policy binding", &key_access.policy_binding.hash)?;
    let expected = hex(&hmac_sha256(key, policy.as_bytes()));
    if equal(&binding, expected.as_bytes()) {
        Ok(())
    } else {
        Err(Integrity::PolicyBinding.into())
    }
}
