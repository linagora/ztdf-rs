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

mod archive;
mod crypto;
mod error;
mod kas;
mod manifest;
mod payload;
mod tdf;

pub use error::{Error, Integrity, Unsupported};
pub use kas::{KasError, KeyAccessClient, UnwrapRequest, UnwrappedKey};
pub use manifest::{
    EncryptionInformation, IntegrityInformation, KeyAccess, Manifest, Method, Payload,
    PolicyBinding, RootSignature, Segment,
};
pub use tdf::Tdf;
