//! The KAS's key, as an object's key is wrapped for it.
//!
//! A KAS publishes the public key that objects are wrapped for, as a PEM: a
//! bare public key, or a certificate that holds it, according to how the KAS
//! keeps it. [`WrappingKey`] reads either, and says what its fingerprint is.
//!
//! An RSA key wraps the payload key with RSAES-OAEP. An elliptic curve key
//! wraps it as docs/interop-notes.md (O22) records: a key agreement with an
//! ephemeral key, HKDF, then AES-256-GCM.

use core::fmt;
use core::str::FromStr;

use elliptic_curve::pkcs8::{AssociatedOid, DecodePublicKey as _, EncodePublicKey, LineEnding};
use elliptic_curve::{
    CurveArithmetic, FieldBytes, PublicKey as EcPublicKey, SecretKey as EcSecretKey,
};
use hkdf::Hkdf;
use rand_core::TryCryptoRng;
use rsa::traits::PublicKeyParts as _;
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use x509_cert::Certificate;
use x509_cert::der::{Decode as _, Encode as _, pem};
use x509_cert::spki::{ObjectIdentifier, SubjectPublicKeyInfoRef};
use zeroize::{Zeroize as _, Zeroizing};

use crate::crypto::{IV_LEN, TAG_LEN, cipher, random, seal};
use crate::{EncryptError, Error, KeyAccessType, PublicKeyClient};

/// The fewest bits of an RSA modulus that an object is wrapped for.
const MIN_RSA_BITS: usize = 2048;

/// `rsaEncryption`, the algorithm of an RSA key in a SubjectPublicKeyInfo.
const RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");

/// `id-ecPublicKey`, the algorithm of an elliptic curve key in a
/// SubjectPublicKeyInfo, whose parameter is the OID of the curve.
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `prime256v1`, also named P-256 and `secp256r1`.
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `secp384r1`, also named P-384.
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `secp521r1`, also named P-521: a curve that objects are not wrapped for yet.
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// The salt of the HKDF that derives the key that wraps the payload key from
/// the key agreement: the SHA-256 of the three letters `TDF`.
fn kdf_salt() -> [u8; 32] {
    Sha256::digest(b"TDF").into()
}

/// What a KAS key is, in the names that OpenTDF's KAS gives to the algorithms
/// of its keys: `rsa:2048`, `rsa:4096`, `ec:secp256r1`, `ec:secp384r1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyAlgorithm {
    /// An RSA key whose modulus has this many bits.
    Rsa {
        /// The size of the modulus, in bits.
        bits: usize,
    },
    /// An elliptic curve key on NIST P-256, `ec:secp256r1`.
    EcSecp256r1,
    /// An elliptic curve key on NIST P-384, `ec:secp384r1`.
    EcSecp384r1,
}

impl fmt::Display for KeyAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rsa { bits } => write!(f, "rsa:{bits}"),
            Self::EcSecp256r1 => f.write_str("ec:secp256r1"),
            Self::EcSecp384r1 => f.write_str("ec:secp384r1"),
        }
    }
}

impl FromStr for KeyAlgorithm {
    type Err = EncryptError;

    /// Reads an algorithm as the KAS names it: `rsa:2048`, `ec:secp256r1`.
    fn from_str(name: &str) -> Result<Self, EncryptError> {
        match name {
            "ec:secp256r1" => return Ok(Self::EcSecp256r1),
            "ec:secp384r1" => return Ok(Self::EcSecp384r1),
            _ => {}
        }
        let bits = name
            .strip_prefix("rsa:")
            .filter(|bits| !bits.is_empty() && bits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|bits| bits.parse().ok());
        match bits {
            Some(bits) => Ok(Self::Rsa { bits }),
            None => Err(EncryptError::InvalidOption(format!(
                "{name:?} is not the name of a key algorithm: write it as the KAS names it, \
                 such as rsa:2048 or ec:secp256r1"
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
    P256(p256::PublicKey),
    P384(p384::PublicKey),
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
        } else if info.algorithm.oid == EC_PUBLIC_KEY {
            let curve = info
                .algorithm
                .parameters_oid()
                .map_err(|_| invalid("an elliptic curve key that does not name its curve"))?;
            if curve == P256 {
                PublicKey::P256(
                    p256::PublicKey::from_public_key_der(&spki)
                        .map_err(|error| invalid(format!("not a P-256 public key: {error}")))?,
                )
            } else if curve == P384 {
                PublicKey::P384(
                    p384::PublicKey::from_public_key_der(&spki)
                        .map_err(|error| invalid(format!("not a P-384 public key: {error}")))?,
                )
            } else {
                let named = if curve == P521 {
                    format!("secp521r1 ({curve})")
                } else {
                    curve.to_string()
                };
                return Err(EncryptError::UnsupportedKey(format!(
                    "an elliptic curve key on the curve {named}: objects are wrapped for keys \
                     on secp256r1 and secp384r1"
                ))
                .into());
            }
        } else {
            return Err(EncryptError::UnsupportedKey(format!(
                "a key of the algorithm {}: objects are wrapped for RSA keys and elliptic \
                 curve keys",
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
            PublicKey::P256(_) => KeyAlgorithm::EcSecp256r1,
            PublicKey::P384(_) => KeyAlgorithm::EcSecp384r1,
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
            PublicKey::P256(key) => wrap_ec(rng, key, share),
            PublicKey::P384(key) => wrap_ec(rng, key, share),
        }
    }
}

/// The ephemeral private key of a key agreement, from the random source: as
/// many bytes as the curve's field has, drawn again in the rare case that they
/// are not a scalar of the curve, which the bounded number of draws turns into
/// an error for a source that gives nothing but zeros.
fn ephemeral_secret<C: CurveArithmetic, R: TryCryptoRng + ?Sized>(
    rng: &mut R,
) -> Result<EcSecretKey<C>, EncryptError> {
    let mut bytes = Zeroizing::new(vec![0_u8; FieldBytes::<C>::default().len()]);
    for _ in 0..64 {
        random(rng, &mut bytes)?;
        if let Ok(secret) = EcSecretKey::<C>::from_slice(&bytes) {
            return Ok(secret);
        }
    }
    Err(EncryptError::Random(
        "no ephemeral key came out of the random source".into(),
    ))
}

/// Wraps `share` for the elliptic curve key `public`, as docs/interop-notes.md
/// (O22) records: a key agreement with an ephemeral key, HKDF with SHA-256 and
/// the salt SHA-256 of `TDF`, then AES-256-GCM with a random nonce. The wrapped
/// key is the nonce, the ciphertext and the tag; the ephemeral public key goes
/// in the key access object, as a PEM.
fn wrap_ec<C, R>(
    rng: &mut R,
    public: &EcPublicKey<C>,
    share: &[u8; 32],
) -> Result<Wrapped, EncryptError>
where
    C: CurveArithmetic + AssociatedOid,
    R: TryCryptoRng + ?Sized,
    EcPublicKey<C>: EncodePublicKey,
{
    let failed = |reason: &str| EncryptError::Wrap(reason.to_owned());
    let ephemeral = ephemeral_secret::<C, R>(rng)?;
    // The scalar is `Copy`, so that dropping a copy wipes nothing: the one copy
    // that is made is wiped here, by hand, once the key agreement is made.
    let mut scalar = ephemeral.to_nonzero_scalar();
    #[allow(
        clippy::needless_borrows_for_generic_args,
        reason = "passing the scalar itself would copy it again, and that copy would not be wiped"
    )]
    let shared = elliptic_curve::ecdh::diffie_hellman(&scalar, public.as_affine());
    scalar.zeroize();
    let mut wrapping_key = Zeroizing::new([0_u8; 32]);
    Hkdf::<Sha256>::new(Some(&kdf_salt()), shared.raw_secret_bytes())
        .expand(&[], &mut *wrapping_key)
        .map_err(|_| failed("the key derivation failed"))?;

    let mut nonce = [0_u8; IV_LEN];
    random(rng, &mut nonce)?;
    let mut wrapped_key = vec![0_u8; IV_LEN + share.len() + TAG_LEN];
    wrapped_key[..IV_LEN].copy_from_slice(&nonce);
    let (ciphertext, tag_out) = wrapped_key[IV_LEN..].split_at_mut(share.len());
    let tag = seal(&cipher(&wrapping_key), &nonce, share, ciphertext)
        .map_err(|_| failed("the key could not be encrypted"))?;
    tag_out.copy_from_slice(&tag);

    let ephemeral_public_key = ephemeral
        .public_key()
        .to_public_key_pem(LineEnding::LF)
        .map_err(|error| failed(&error.to_string()))?;
    Ok(Wrapped {
        kind: KeyAccessType::EcWrapped,
        wrapped_key,
        ephemeral_public_key: Some(ephemeral_public_key),
    })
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
