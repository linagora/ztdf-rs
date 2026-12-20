//! The ways in which reading or writing an object can fail.
//!
//! The errors tell apart what a caller has to treat differently: an object that
//! is not a TDF, an object this version cannot read yet, an object that was
//! tampered with, a KAS that did not release the key, and what cannot be
//! written: a key or an option that cannot be used.

use core::fmt;

use crate::KasError;

/// Why an object could not be decrypted, or written.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// The bytes are not a TDF archive: they are not a Zip archive, or an entry
    /// is missing, duplicated or compressed.
    Archive(String),
    /// The manifest is not JSON of the shape the TDF schema describes.
    Manifest(String),
    /// The object is well formed, but uses a feature this version does not
    /// support.
    Unsupported(Unsupported),
    /// The KAS did not release the key.
    Kas(KasError),
    /// A check on the object failed: it was tampered with, or it is corrupt.
    /// No plaintext was released.
    Integrity(Integrity),
    /// The object could not be written: a key or an option that cannot be used,
    /// or a plaintext that is too long.
    Encrypt(EncryptError),
}

/// A feature of the format that this version does not support.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Unsupported {
    /// The manifest's schema version is not 4.3.0, or there is none. Older
    /// objects encode their root signature and segment hashes differently.
    SchemaVersion(Option<String>),
    /// A key access object that is neither `wrapped` (RSA) nor `ec-wrapped`:
    /// the value is its type.
    KeyAccessType(String),
    /// More than one key access object: keys split across KAS, or alternative
    /// KAS.
    KeySplit,
    /// The object carries assertions, other than the system metadata that the
    /// Java SDK adds to every object, whose binding is verified and whose
    /// statement is not read.
    Assertions,
    /// A value of a field that names an algorithm or a layout, other than the
    /// one this version reads.
    Value {
        /// The field, as the manifest names it.
        field: &'static str,
        /// What the manifest holds.
        found: String,
    },
}

/// Why an object could not be written.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EncryptError {
    /// What was given as the KAS's key is not a public key or a certificate
    /// that can be read: it is not PEM, its label is another one, or its
    /// content is damaged.
    InvalidKey(String),
    /// The KAS's key can be read, but objects are not wrapped for keys of its
    /// kind: an RSA key of fewer than 2048 bits, an elliptic curve that is not
    /// supported, another type of key.
    UnsupportedKey(String),
    /// The KAS's key has no identifier. Every object that the SDKs write
    /// records the identifier of the key that wrapped its key
    /// (docs/interop-notes.md, O21), and the library writes none without it.
    MissingKeyId,
    /// An attribute is not the fully qualified name of an attribute value,
    /// `https://<namespace>/attr/<name>/value/<value>`. The value is the
    /// attribute as it was given.
    InvalidAttribute(String),
    /// An option has a value that cannot be used: the text says which, and why.
    InvalidOption(String),
    /// The plaintext is too long to be written as one object for now.
    TooLarge {
        /// The longest plaintext that is written, in bytes.
        limit: u64,
    },
    /// The source of random bytes failed.
    Random(String),
    /// The key could not be wrapped for the KAS's key.
    Wrap(String),
    /// A segment of the payload could not be encrypted.
    Segment(String),
    /// The policy could not be written as JSON.
    Policy(String),
    /// The manifest could not be written as JSON.
    Manifest(String),
    /// The archive could not be written.
    Archive(String),
}

/// A check that an object failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Integrity {
    /// The sizes the manifest gives for the segments do not add up to the
    /// payload.
    SegmentSizes,
    /// A segment's hash in the manifest is not the tag that ends the segment.
    SegmentHash {
        /// The position of the segment, from 0.
        index: usize,
    },
    /// The key does not authenticate the policy: the policy was changed, or
    /// belongs to another object.
    PolicyBinding,
    /// The root signature does not match the segments' hashes.
    RootSignature,
    /// A segment does not authenticate: its content was changed.
    Segment {
        /// The position of the segment, from 0.
        index: usize,
    },
    /// The binding of an assertion does not hold: the assertion was changed
    /// after it was bound, or was bound to another object, or its binding is
    /// not the signature under the payload key that this version verifies.
    AssertionBinding {
        /// The identifier of the assertion, as the manifest has it.
        id: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Archive(reason) => write!(f, "not a TDF archive: {reason}"),
            Self::Manifest(reason) => write!(f, "invalid manifest: {reason}"),
            Self::Unsupported(what) => write!(f, "unsupported: {what}"),
            Self::Kas(error) => write!(f, "key access failed: {error}"),
            Self::Integrity(check) => write!(f, "object refused: {check}"),
            Self::Encrypt(reason) => write!(f, "cannot write the object: {reason}"),
        }
    }
}

impl core::error::Error for Error {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Kas(error) => Some(error),
            _ => None,
        }
    }
}

impl fmt::Display for Unsupported {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SchemaVersion(Some(version)) => {
                write!(f, "schema version {version}, only 4.3.0 is read")
            }
            Self::SchemaVersion(None) => {
                write!(
                    f,
                    "no schema version: objects older than 4.3.0 hex-encode their signatures"
                )
            }
            Self::KeyAccessType(kind) => write!(
                f,
                "key access type {kind:?}, only \"wrapped\" (RSA) and \"ec-wrapped\" are read"
            ),
            Self::KeySplit => write!(f, "several key access objects (split keys)"),
            Self::Assertions => write!(f, "assertions"),
            Self::Value { field, found } => write!(f, "{field} is {found:?}"),
        }
    }
}

impl core::error::Error for Unsupported {}

impl fmt::Display for EncryptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidKey(reason) => write!(f, "the KAS's key cannot be read: {reason}"),
            Self::UnsupportedKey(reason) => write!(f, "the KAS's key cannot be used: {reason}"),
            Self::MissingKeyId => write!(
                f,
                "the KAS's key has no identifier (kid): the objects that the SDKs write record \
                 the identifier of the key that wrapped their key, and so does the library"
            ),
            Self::InvalidAttribute(attribute) => write!(
                f,
                "{attribute:?} is not an attribute value: write it as \
                 https://<namespace>/attr/<name>/value/<value>"
            ),
            Self::InvalidOption(reason) => f.write_str(reason),
            Self::TooLarge { limit } => write!(
                f,
                "a plaintext of more than {limit} bytes is not written yet: an object of 2 GiB \
                 or more waits for streaming (linagora/dcs-onlyoffice#302)"
            ),
            Self::Random(reason) => write!(f, "no random bytes: {reason}"),
            Self::Wrap(reason) => write!(f, "the key could not be wrapped: {reason}"),
            Self::Segment(reason) => write!(f, "a segment could not be encrypted: {reason}"),
            Self::Policy(reason) => write!(f, "the policy could not be written: {reason}"),
            Self::Manifest(reason) => write!(f, "the manifest could not be written: {reason}"),
            Self::Archive(reason) => write!(f, "the archive could not be written: {reason}"),
        }
    }
}

impl core::error::Error for EncryptError {}

impl fmt::Display for Integrity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SegmentSizes => write!(
                f,
                "the integrity information is wrong: the segments' sizes do not add up to the payload"
            ),
            Self::SegmentHash { index } => write!(
                f,
                "the signature of segment {index} is wrong: its hash is not the tag that ends the segment"
            ),
            Self::PolicyBinding => write!(f, "the policy binding does not match the policy"),
            Self::RootSignature => write!(f, "the root signature does not match the segments"),
            Self::Segment { index } => write!(f, "segment {index} does not authenticate"),
            Self::AssertionBinding { id } => write!(
                f,
                "the binding of the assertion {id:?} does not hold: it was changed, or bound to another object"
            ),
        }
    }
}

impl core::error::Error for Integrity {}

impl From<KasError> for Error {
    fn from(error: KasError) -> Self {
        Self::Kas(error)
    }
}

impl From<Unsupported> for Error {
    fn from(what: Unsupported) -> Self {
        Self::Unsupported(what)
    }
}

impl From<EncryptError> for Error {
    fn from(reason: EncryptError) -> Self {
        Self::Encrypt(reason)
    }
}

impl From<Integrity> for Error {
    fn from(check: Integrity) -> Self {
        Self::Integrity(check)
    }
}
