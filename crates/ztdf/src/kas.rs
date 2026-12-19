//! What the library asks of a key access server (KAS), without tying it to
//! one protocol.
//!
//! Decrypting an object needs its payload key, which only a KAS can release.
//! [`KeyAccessClient`] is the seam: the library hands it a key access object
//! and the policy that object guards, and gets the key back. OpenTDF's rewrap
//! ([`crate::opentdf::OpenTdfClient`]) is one implementation; another protocol
//! for a federated KAS is another implementation.

use core::fmt;
use core::future::Future;

use zeroize::Zeroizing;

use crate::manifest::KeyAccess;

/// What a KAS needs to release a key.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub struct UnwrapRequest<'a> {
    /// The key access object that holds the wrapped key, as the manifest has it.
    /// Its `url` is the object's canonical KAS address, which is not
    /// necessarily where the request goes: the caller picks the endpoint.
    pub key_access: &'a KeyAccess,
    /// The policy the key guards: the manifest's base64 string, as written.
    pub policy: &'a str,
}

/// The payload key, or a share of it, as a KAS released it.
///
/// The bytes are wiped from memory when the value is dropped.
pub struct UnwrappedKey(Zeroizing<Vec<u8>>);

impl UnwrappedKey {
    /// Wraps the bytes of a key that a KAS released.
    pub fn new(key: Vec<u8>) -> Self {
        Self(Zeroizing::new(key))
    }

    /// The key's bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Debug for UnwrappedKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("UnwrappedKey(..)")
    }
}

/// A KAS that releases the payload keys of the objects it guards.
///
/// Implementations talk to the KAS in their protocol, with the credentials
/// and at the address the caller chose.
///
/// The future that `unwrap` returns need not be `Send`: the library never
/// moves it between threads, and a browser's `fetch`, which a WebAssembly
/// build plugs in, could not be.
pub trait KeyAccessClient {
    /// Asks the KAS to release the key of `request`.
    fn unwrap(
        &self,
        request: UnwrapRequest<'_>,
    ) -> impl Future<Output = Result<UnwrappedKey, KasError>>;
}

/// Why a KAS did not release a key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum KasError {
    /// The KAS refused, and gave this reason.
    Refused {
        /// The KAS's own words.
        reason: String,
    },
    /// The KAS could not be reached, or its answer did not arrive.
    Network(String),
    /// The KAS's answer is not what the protocol says, or what it released is
    /// not a key.
    Protocol(String),
    /// The client did not send the access token, because its endpoint is plain
    /// `http://` to a host other than this machine: anyone on the path could
    /// read the token.
    InsecureEndpoint {
        /// The host that the endpoint names.
        host: String,
    },
}

impl KasError {
    /// A KAS refusal with its reason.
    pub fn refused(reason: impl Into<String>) -> Self {
        Self::Refused {
            reason: reason.into(),
        }
    }

    /// A failure to reach the KAS.
    pub fn network(message: impl Into<String>) -> Self {
        Self::Network(message.into())
    }

    /// An answer that is not what the protocol says.
    pub fn protocol(message: impl Into<String>) -> Self {
        Self::Protocol(message.into())
    }

    /// A token held back from a plain `http://` endpoint, which names `host`.
    pub fn insecure_endpoint(host: impl Into<String>) -> Self {
        Self::InsecureEndpoint { host: host.into() }
    }
}

impl fmt::Display for KasError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { reason } => write!(f, "the KAS refused: {reason}"),
            Self::Network(message) => write!(f, "the KAS could not be reached: {message}"),
            Self::Protocol(message) => write!(f, "the KAS's answer is not valid: {message}"),
            Self::InsecureEndpoint { host } => write!(
                f,
                "the access token is not sent over plain http to {host:?}: use an https endpoint \
                 (plain http is for this machine only)"
            ),
        }
    }
}

impl core::error::Error for KasError {}
