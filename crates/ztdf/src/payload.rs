//! The payload of a TDF object: segments of AES-256-GCM, one after the other.
//!
//! A segment is a 12 byte IV, the ciphertext, and the 16 byte authentication
//! tag, with no additional data.

use aes_gcm::aead::inout::InOutBuf;
use aes_gcm::{AeadInOut, Aes256Gcm, Key, KeyInit};
use zeroize::Zeroizing;

use crate::crypto::{decode_base64, equal, hmac_sha256};
use crate::manifest::IntegrityInformation;
use crate::{Error, Integrity};

/// The IV that starts a segment.
const IV_LEN: usize = 12;
/// The authentication tag that ends a segment.
const TAG_LEN: usize = 16;

/// Where a segment is in the payload, and how long its plaintext is.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Span {
    pub(crate) offset: usize,
    pub(crate) encrypted_len: usize,
    pub(crate) plain_len: usize,
}

/// Where each segment of `info` is in a payload of `payload_len` bytes. The
/// sizes of the manifest must account for the payload exactly.
pub(crate) fn spans(
    info: &IntegrityInformation,
    payload_len: usize,
) -> Result<Vec<Span>, Integrity> {
    let mut spans = Vec::with_capacity(info.segments.len());
    let mut offset = 0_usize;
    for segment in &info.segments {
        let plain = segment.segment_size.unwrap_or(info.segment_size_default);
        let encrypted = segment
            .encrypted_segment_size
            .unwrap_or(info.encrypted_segment_size_default);
        let plain_len = usize::try_from(plain).map_err(|_| Integrity::SegmentSizes)?;
        let encrypted_len = usize::try_from(encrypted).map_err(|_| Integrity::SegmentSizes)?;
        if plain_len.checked_add(IV_LEN + TAG_LEN) != Some(encrypted_len) {
            return Err(Integrity::SegmentSizes);
        }
        spans.push(Span {
            offset,
            encrypted_len,
            plain_len,
        });
        offset = offset
            .checked_add(encrypted_len)
            .ok_or(Integrity::SegmentSizes)?;
    }
    if offset != payload_len {
        return Err(Integrity::SegmentSizes);
    }
    Ok(spans)
}

/// The tag that ends the segment at `span`.
fn tag<'a>(payload: &'a [u8], span: &Span) -> &'a [u8] {
    &payload[span.offset + span.encrypted_len - TAG_LEN..span.offset + span.encrypted_len]
}

/// The hashes of the segments, one after the other, once each has been
/// compared to the tag that ends its segment: that is what a GMAC hash is.
/// The root signature covers these bytes.
pub(crate) fn checked_hashes(
    info: &IntegrityInformation,
    payload: &[u8],
    spans: &[Span],
) -> Result<Vec<u8>, Error> {
    let mut hashes = Vec::with_capacity(spans.len() * TAG_LEN);
    for (index, (segment, span)) in info.segments.iter().zip(spans).enumerate() {
        let hash = decode_base64("a segment's hash", &segment.hash)?;
        if !equal(&hash, tag(payload, span)) {
            return Err(Integrity::SegmentHash { index }.into());
        }
        hashes.extend_from_slice(&hash);
    }
    Ok(hashes)
}

/// Checks the root signature of `info`: the HMAC, keyed with `key`, of the
/// segments' hashes.
pub(crate) fn check_root_signature(
    key: &[u8; 32],
    info: &IntegrityInformation,
    hashes: &[u8],
) -> Result<(), Error> {
    let signature = decode_base64("the root signature", &info.root_signature.sig)?;
    if equal(&hmac_sha256(key, hashes), &signature) {
        Ok(())
    } else {
        Err(Integrity::RootSignature.into())
    }
}

/// Decrypts the segments of `payload` with `key`. Nothing is returned unless
/// every segment authenticates.
pub(crate) fn decrypt(
    key: &[u8; 32],
    payload: &[u8],
    spans: &[Span],
) -> Result<Vec<u8>, Integrity> {
    let cipher = Aes256Gcm::new(&Key::<Aes256Gcm>::from(*key));
    let total = spans.iter().map(|span| span.plain_len).sum();
    let mut plaintext = Zeroizing::new(vec![0_u8; total]);
    let mut written = 0;
    for (index, span) in spans.iter().enumerate() {
        let segment = &payload[span.offset..span.offset + span.encrypted_len];
        let (iv, rest) = segment.split_at(IV_LEN);
        let (ciphertext, tag) = rest.split_at(span.plain_len);
        let out = &mut plaintext[written..written + span.plain_len];
        let buffer = InOutBuf::new(ciphertext, out).map_err(|_| Integrity::Segment { index })?;
        cipher
            .decrypt_inout_detached(
                iv.try_into().map_err(|_| Integrity::Segment { index })?,
                b"",
                buffer,
                tag.try_into().map_err(|_| Integrity::Segment { index })?,
            )
            .map_err(|_| Integrity::Segment { index })?;
        written += span.plain_len;
    }
    Ok(std::mem::take(&mut *plaintext))
}
