//! What the library asks of a key access server (KAS), without tying it to
//! one protocol.
//!
//! Decrypting an object needs its payload key, which only a KAS can release.
//! [`KeyAccessClient`] is the seam: the library hands it a key access object
//! and the policy that object guards, and gets the key back. OpenTDF's rewrap
//! ([`crate::opentdf::OpenTdfClient`]) is one implementation; another protocol
//! for a federated KAS is another implementation.
//!
//! Writing an object needs the other direction: the KAS's public key.
//! [`PublicKeyClient`] asks for it, and OpenTDF's call for it
//! ([`crate::opentdf::OpenTdfPublicKeys`]) is one implementation.

use core::fmt;
use core::future::Future;

use zeroize::Zeroizing;

use crate::KeyAlgorithm;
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

/// A KAS's answer to a request for its public key.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PublicKeyAnswer {
    /// The key, as a PEM: a public key, or a certificate that holds it.
    pub pem: String,
    /// The identifier that the KAS gives the key, which an object records.
    pub kid: Option<String>,
}

impl PublicKeyAnswer {
    /// An answer that holds this key, and this identifier if there is one.
    pub fn new(pem: impl Into<String>, kid: Option<String>) -> Self {
        Self {
            pem: pem.into(),
            kid,
        }
    }
}

/// A KAS that says which public key objects are wrapped for.
///
/// The key is public and the answer is not authenticated: a caller that must
/// not be given another key than the one it expects checks the key it gets
/// (its fingerprint) before it wraps anything for it.
///
/// The future that `public_key` returns need not be `Send`, for the reason
/// that [`KeyAccessClient`]'s need not.
pub trait PublicKeyClient {
    /// Asks the KAS for its public key of `algorithm`.
    fn public_key(
        &self,
        algorithm: KeyAlgorithm,
    ) -> impl Future<Output = Result<PublicKeyAnswer, KasError>>;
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
    /// The client did not send its request, because its endpoint is plain
    /// `http://` to a host other than this machine: anyone on the path could
    /// read the access token, or whatever else authenticates the request.
    InsecureEndpoint {
        /// The host that the endpoint names.
        host: String,
    },
    /// The client did not fetch the KAS's public key, because its endpoint is
    /// plain `http://` to a host other than this machine: anyone on the path
    /// could replace the key with one of their own.
    InsecureKeyEndpoint {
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

    /// A request held back from a plain `http://` endpoint, which names `host`.
    pub fn insecure_endpoint(host: impl Into<String>) -> Self {
        Self::InsecureEndpoint { host: host.into() }
    }

    /// A key not fetched from a plain `http://` endpoint, which names `host`.
    pub fn insecure_key_endpoint(host: impl Into<String>) -> Self {
        Self::InsecureKeyEndpoint { host: host.into() }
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
                "the request is not sent over plain http to {host:?}, where anyone on the path \
                 could read the access token, or what else authenticates it: use an https \
                 endpoint (plain http is for this machine only)"
            ),
            Self::InsecureKeyEndpoint { host } => write!(
                f,
                "the KAS's public key is not fetched over plain http from {host:?}, where anyone \
                 on the path could replace it: use an https endpoint (plain http is for this \
                 machine only)"
            ),
        }
    }
}

impl core::error::Error for KasError {}
