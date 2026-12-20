//! The few primitives that reading and writing an object are made of.

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::{AeadInOut, Aes256Gcm};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use hmac::{Hmac, KeyInit, Mac};
use rand_core::TryCryptoRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::{EncryptError, Error};

/// The length of the IV that starts an AES-GCM message: a segment of the
/// payload, or a key that is wrapped for an elliptic curve key.
pub(crate) const IV_LEN: usize = 12;

/// The length of the authentication tag that ends an AES-GCM message.
pub(crate) const TAG_LEN: usize = 16;

/// Fills `bytes` from the random source. The writer draws every random byte
/// through here, in the order that `encrypt.rs` fixes.
pub(crate) fn random<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    bytes: &mut [u8],
) -> Result<(), EncryptError> {
    rng.try_fill_bytes(bytes)
        .map_err(|error| EncryptError::Random(error.to_string()))
}

/// The AES-256-GCM cipher of `key`, which wipes the key it holds when it is
/// dropped.
///
/// The key is borrowed all the way into the cipher: no copy of it is made on the
/// way, which a copy of the array would be, and no copy of it could be wiped.
pub(crate) fn cipher(key: &[u8; 32]) -> Aes256Gcm {
    Aes256Gcm::new(key.into())
}

/// Encrypts `plaintext` into `ciphertext`, which is as long, with AES-256-GCM
/// under the key of `aes` and `iv`, and no additional data. It returns the tag.
///
/// An IV must never be used twice under a key: the caller draws a fresh one
/// for each message.
pub(crate) fn seal(
    aes: &Aes256Gcm,
    iv: &[u8; IV_LEN],
    plaintext: &[u8],
    ciphertext: &mut [u8],
) -> Result<[u8; TAG_LEN], aes_gcm::Error> {
    let buffer = InOutBuf::new(plaintext, ciphertext).map_err(|_| aes_gcm::Error)?;
    let tag = aes.encrypt_inout_detached(
        (&iv[..]).try_into().map_err(|_| aes_gcm::Error)?,
        b"",
        buffer,
    )?;
    let mut bytes = [0_u8; TAG_LEN];
    bytes.copy_from_slice(&tag);
    Ok(bytes)
}

/// HMAC-SHA256 of `message`, keyed with `key`.
pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(message);
    mac.finalize().into_bytes().into()
}

/// The lowercase hexadecimal digits of `bytes`.
pub(crate) fn hex(bytes: &[u8]) -> String {
    use core::fmt::Write as _;
    bytes.iter().fold(
        String::with_capacity(bytes.len() * 2),
        |mut digits, byte| {
            write!(digits, "{byte:02x}").expect("writing to a String cannot fail");
            digits
        },
    )
}

/// Whether two secrets, or values derived from them, are equal. The time it
/// takes does not depend on where they differ.
pub(crate) fn equal(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

/// The bytes that the base64 `text` of the manifest's `field` encodes.
pub(crate) fn decode_base64(field: &str, text: &str) -> Result<Vec<u8>, Error> {
    STANDARD
        .decode(text)
        .map_err(|_| Error::Manifest(format!("{field} is not base64")))
}
