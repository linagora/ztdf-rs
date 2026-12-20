//! Zero Trust Data Format (ZTDF) objects, interoperable with OpenTDF.
//!
//! A TDF object is a Zip archive with a manifest and an encrypted payload. The
//! payload's key is held by a key access server (KAS), which releases it to
//! callers its policy allows. This crate reads such objects:
//!
//! ```no_run
//! # async fn example(archive: &[u8], kas: impl ztdf::KeyAccessClient) -> Result<(), ztdf::Error> {
//! let tdf = ztdf::Tdf::parse(archive)?;
//! let plaintext = tdf.decrypt(&kas).await?;
//! # Ok(())
//! # }
//! ```
//!
//! Decryption is all or nothing and happens in memory: no plaintext is
//! released unless the object's checks all pass.
//!
//! It also writes them, for a KAS whose public key the caller holds:
//!
//! ```no_run
//! # fn example(plaintext: &[u8], pem: &str) -> Result<(), ztdf::Error> {
//! let key = ztdf::WrappingKey::from_pem(pem)?.with_kid("r1");
//! let options = ztdf::EncryptOptions::new("https://kas.example.com/kas", &key);
//! let archive = ztdf::Tdf::encrypt(plaintext, &options)?.to_bytes()?;
//! # Ok(())
//! # }
//! ```
//!
//! Objects are written in memory, as TDF 4.3.0, with an HS256 root signature
//! and GMAC segment hashes. No other algorithm is offered: a GMAC root signature
//! can be forged without the key, and OpenTDF's readers refuse it. The KAS's key
//! must have its identifier, as every object that the SDKs write records which
//! key of the KAS wrapped its key.
//!
//! The key comes from a [`KeyAccessClient`]. [`opentdf::OpenTdfClient`] is the
//! one for OpenTDF's KAS: the caller gives it the KAS's endpoint, a token and
//! an HTTP transport, so that the library does no network input or output of
//! its own. It sends the token over `https://`, or over plain `http://` to
//! this machine only.

mod archive;
mod assertion;
mod crypto;
mod encrypt;
mod error;
mod kas;
mod manifest;
pub mod opentdf;
mod payload;
mod tdf;
mod wrap;

pub use encrypt::EncryptOptions;
pub use error::{EncryptError, Error, Integrity, Unsupported};
pub use kas::{
    KasError, KeyAccessClient, PublicKeyAnswer, PublicKeyClient, UnwrapRequest, UnwrappedKey,
};
pub use manifest::{
    EncryptionInformation, IntegrityInformation, KeyAccess, KeyAccessType, Manifest, Method,
    Payload, PolicyBinding, RootSignature, Segment,
};
pub use tdf::Tdf;
pub use wrap::{Fingerprint, KeyAlgorithm, WrappingKey};
