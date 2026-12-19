//! A TDF object in memory.

use crate::archive::Archive;
use crate::manifest::Manifest;
use crate::payload;
use crate::{Error, KeyAccessClient, UnwrapRequest};

/// The names a TDF archive gives its manifest. OpenTDF's tools write the
/// first one; the specification names the second.
const MANIFEST_NAMES: [&str; 2] = ["0.manifest.json", "manifest.json"];

/// The largest manifest read. At 2 MiB a segment, it holds the segments of
/// objects of hundreds of gigabytes.
const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;

/// A TDF object: a manifest and an encrypted payload.
#[derive(Debug, Clone)]
pub struct Tdf {
    manifest: Manifest,
    payload: Vec<u8>,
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

    /// The object's manifest.
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Decrypts the payload, with the key that `kas` releases.
    ///
    /// # Errors
    ///
    /// An [`Error`] that says whether the object is not supported, the KAS did
    /// not release the key, or a check on the object failed.
    pub async fn decrypt<C: KeyAccessClient>(&self, kas: &C) -> Result<Vec<u8>, Error> {
        let info = &self.manifest.encryption_information;
        let key_access = info
            .key_access
            .first()
            .ok_or_else(|| Error::Manifest("the manifest has no key access object".into()))?;
        let key = kas
            .unwrap(UnwrapRequest {
                key_access,
                policy: &info.policy,
            })
            .await
            .map_err(Error::Kas)?;

        let spans = payload::spans(&info.integrity_information, self.payload.len())?;
        Ok(payload::decrypt(key.as_bytes(), &self.payload, &spans)?)
    }
}
