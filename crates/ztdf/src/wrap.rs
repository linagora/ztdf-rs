//! The KAS's key, as an object's key is wrapped for it.
//!
//! A KAS publishes the public key that objects are wrapped for, as a PEM: a
//! bare public key, or a certificate that holds it, according to how the KAS
//! keeps it. [`WrappingKey`] reads either, and says what its fingerprint is.

use core::fmt;
use core::str::FromStr;

use rand_core::TryCryptoRng;
use rsa::pkcs8::DecodePublicKey as _;
use rsa::traits::PublicKeyParts as _;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{Decode as _, Encode as _, pem};
use x509_cert::spki::{ObjectIdentifier, SubjectPublicKeyInfoRef};

use crate::{EncryptError, Error, KeyAccessType, PublicKeyClient};

/// The fewest bits of an RSA modulus that an object is wrapped for.
const MIN_RSA_BITS: usize = 2048;

/// `rsaEncryption`, the algorithm of an RSA key in a SubjectPublicKeyInfo.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// What a KAS key is, in the names that OpenTDF's KAS gives to the algorithms
/// of its keys: `rsa:2048`, `rsa:4096`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// An RSA key whose modulus has this many bits.
    Rsa {
        /// The size of the modulus, in bits.
        bits: usize,
    },
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa { bits } => write!(f, "rsa:{bits}"),
        }
    }
}

impl FromStr for KeyAlgorithm {
    type Err = EncryptError;

    /// Reads an algorithm as the KAS names it: `rsa:2048`.
    fn from_str(name: &str) -> Result<Self, EncryptError> {
        let bits = name
            .strip_prefix("rsa:")
            .filter(|bits| !bits.is_empty() && bits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|bits| bits.parse().ok());
        match bits {
            Some(bits) => Ok(Self::Rsa { bits }),
            None => Err(EncryptError::InvalidOption(format!(
                "{name:?} is not the name of a key algorithm: write it as the KAS names it, \
                 such as rsa:2048"
            ))),
        }
    }
}

/// The SHA-256 of a key's DER SubjectPublicKeyInfo: what to compare a key with,
/// whether the KAS gave it as a public key or as a certificate. It prints as
/// 64 lowercase hexadecimal digits.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Fingerprint([u8; 32]);

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&crate::crypto::hex(&self.0))
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({self})")
    }
}

/// The public key of a KAS, and the identifier that the KAS gave it, which an
/// object records beside the key it wrapped.
#[derive(Clone)]
pub struct WrappingKey {
    public: PublicKey,
    spki: Vec<u8>,
    kid: Option<String>,
}

#[derive(Clone)]
enum PublicKey {
    Rsa(rsa::PublicKey),
}

/// What wrapping a key gives: the bytes, what to say of them in the key access
/// object, and the ephemeral key when there is one.
pub(crate) struct Wrapped {
    pub(crate) kind: KeyAccessType,
    pub(crate) wrapped_key: Vec<u8>,
    pub(crate) ephemeral_public_key: Option<String>,
}

fn invalid(reason: impl fmt::Display) -> Error {
    EncryptError::InvalidKey(reason.to_string()).into()
}

/// The text of the first PEM block of `text`, so that an answer that holds a
/// chain of certificates gives its first, the KAS's own.
fn first_block(text: &str) -> &str {
    const END: &str = "-----END ";
    let Some(end) = text.find(END) else {
        return text;
    };
    let after_label = end + END.len();
    match text[after_label..].find("-----") {
        Some(close) => &text[..after_label + close + "-----".len()],
        None => text,
    }
}

impl WrappingKey {
    /// Reads a key from a PEM: a `PUBLIC KEY`, or a `CERTIFICATE` whose public
    /// key is the one, as a KAS publishes it.
    ///
    /// # Errors
    ///
    /// [`EncryptError::InvalidKey`] if the text is not one of those or is
    /// damaged, and [`EncryptError::UnsupportedKey`] if the key is of a kind
    /// that objects are not wrapped for: an RSA key of fewer than 2048 bits.
    pub fn from_pem(pem: &str) -> Result<Self, Error> {
        let (label, der) = pem::decode_vec(first_block(pem.trim()).as_bytes())
            .map_err(|error| invalid(format!("not PEM: {error}")))?;
        let spki = match label {
            "PUBLIC KEY" => der,
            "CERTIFICATE" => Certificate::from_der(&der)
                .and_then(|certificate| {
                    certificate
                        .tbs_certificate()
                        .subject_public_key_info()
                        .to_der()
                })
                .map_err(|error| invalid(format!("not a certificate: {error}")))?,
            other => {
                return Err(invalid(format!(
                    "a PEM {other} is neither a public key nor a certificate"
                )));
            }
        };
        Self::from_spki_der(spki)
    }

    /// Reads a key from its DER SubjectPublicKeyInfo.
    ///
    /// # Errors
    ///
    /// As [`WrappingKey::from_pem`].
    pub fn from_spki_der(spki: Vec<u8>) -> Result<Self, Error> {
        let info = SubjectPublicKeyInfoRef::from_der(&spki)
            .map_err(|error| invalid(format!("not a public key: {error}")))?;
        let public = if info.algorithm.oid == RSA_ENCRYPTION {
            let key = rsa::PublicKey::from_public_key_der(&spki)
                .map_err(|error| invalid(format!("not an RSA public key: {error}")))?;
            let bits = key.n().bit_width() as usize;
            if bits < MIN_RSA_BITS {
                return Err(EncryptError::UnsupportedKey(format!(
                    "an RSA key of {bits} bits: objects are wrapped for keys of {MIN_RSA_BITS} \
                     bits or more"
                ))
                .into());
            }
            PublicKey::Rsa(key)
        } else {
            return Err(EncryptError::UnsupportedKey(format!(
                "a key of the algorithm {}: only RSA keys are supported",
                info.algorithm.oid
            ))
            .into());
        };
        Ok(Self {
            public,
            spki,
            kid: None,
        })
    }

    /// Asks a KAS for its public key of `algorithm`, and reads what it answers.
    ///
    /// The key comes with the identifier that the KAS gave it, when it gave
    /// one: a key without one cannot be written for ([`EncryptError::MissingKeyId`]).
    /// It is the key of the algorithm that was asked for or none: a KAS that
    /// answers another kind of key is refused. Nothing else is checked of it:
    /// whether it is the key that the caller expects is for the caller to say,
    /// with its fingerprint, before it wraps anything for it.
    ///
    /// # Errors
    ///
    /// [`Error::Kas`] if the KAS cannot be asked or refuses, and
    /// [`EncryptError::InvalidKey`] or [`EncryptError::UnsupportedKey`] if what
    /// it answers is not a key that can be used.
    pub async fn fetch<C: PublicKeyClient>(
        client: &C,
        algorithm: KeyAlgorithm,
    ) -> Result<Self, Error> {
        let answer = client.public_key(algorithm).await?;
        let key = Self::from_pem(&answer.pem)?;
        if key.algorithm() != algorithm {
            return Err(invalid(format!(
                "the KAS was asked for a {algorithm} key and answered a {} key",
                key.algorithm()
            )));
        }
        Ok(match answer.kid {
            Some(kid) => key.with_kid(kid),
            None => key,
        })
    }

    /// The same key, with the identifier that its KAS gave it. An object records
    /// it (docs/interop-notes.md, O21), and the library writes none for a key
    /// that has no identifier.
    #[must_use]
    pub fn with_kid(mut self, kid: impl Into<String>) -> Self {
        self.kid = Some(kid.into());
        self
    }

    /// The identifier of the key at its KAS, if it is known.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// What kind of key this is.
    pub fn algorithm(&self) -> KeyAlgorithm {
        match &self.public {
            PublicKey::Rsa(key) => KeyAlgorithm::Rsa {
                bits: key.n().bit_width() as usize,
            },
        }
    }

    /// The SHA-256 of the key's DER SubjectPublicKeyInfo.
    pub fn fingerprint(&self) -> Fingerprint {
        Fingerprint(Sha256::digest(&self.spki).into())
    }

    /// Wraps `share`, a key that an object is encrypted with, or a share of it,
    /// for this key.
    pub(crate) fn wrap<R: TryCryptoRng + ?Sized>(
        &self,
        rng: &mut R,
        share: &[u8; 32],
    ) -> Result<Wrapped, EncryptError> {
        match &self.public {
            // RSAES-OAEP, with SHA-1 for the hash and for the mask: the KAS
            // fails every other hash (docs/interop-notes.md, O7). OAEP's
            // security does not rest on the hash being collision resistant,
            // which SHA-1 is not.
            PublicKey::Rsa(key) => key
                .oaep_encrypt_with_rng::<Sha1, _>(rng, share)
                .map(|wrapped_key| Wrapped {
                    kind: KeyAccessType::Wrapped,
                    wrapped_key,
                    ephemeral_public_key: None,
                })
                .map_err(|error| EncryptError::Wrap(error.to_string())),
        }
    }
}

impl fmt::Debug for WrappingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WrappingKey")
            .field("algorithm", &self.algorithm().to_string())
            .field("kid", &self.kid)
            .field("fingerprint", &self.fingerprint().to_string())
            .finish()
    }
}
