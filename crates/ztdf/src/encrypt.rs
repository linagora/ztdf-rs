//! Writing an object: encrypting a plaintext, wrapping its key for a KAS, and
//! packing the result in an archive.
//!
//! The object is the one that OpenTDF's SDKs agree on (docs/interop-notes.md):
//! a TDF 4.3.0 manifest, one key access object, a payload of AES-256-GCM
//! segments with GMAC hashes and an HS256 root signature, in a Zip archive that
//! holds the payload and then the manifest.
//!
//! The random bytes are drawn in a fixed order, so that a test can script them:
//! the payload key (32 bytes), the policy's uuid (16), what wrapping the key
//! takes (for an RSA key, the OAEP seed; for an elliptic curve key, the
//! ephemeral private key, as many bytes as the curve's field has, then the
//! 12 bytes of the nonce), then the IV of each segment (12).

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand_core::TryCryptoRng;
use serde::Serialize;
use zeroize::Zeroizing;

use crate::archive;
use crate::crypto::{IV_LEN, TAG_LEN, cipher, hex, hmac_sha256, random, seal};
use crate::manifest::{
    EncryptionInformation, IntegrityInformation, KeyAccess, Manifest, Method, Payload,
    PolicyBinding, RootSignature, Segment,
};
use crate::tdf::{MANIFEST_NAMES, MAX_MANIFEST_BYTES};
use crate::{EncryptError, Error, Tdf, WrappingKey};

/// The archive entry that holds the payload.
const PAYLOAD_NAME: &str = "0.payload";

/// What a segment's entry takes in the manifest, at most, for the check that
/// the manifest stays one that readers take.
const MANIFEST_BYTES_PER_SEGMENT: u64 = 128;

/// The longest plaintext that is written for now: 2 GiB less 64 MiB, which is
/// 2,080,374,784 bytes.
///
/// The archive stays below 2 GiB because the writer of the archive (`rawzip`)
/// writes a size or an offset as a plain 32-bit number up to 4 GiB, and a
/// reader that reads it as a signed number, as every release of the Java SDK
/// does, takes one of 2 GiB or more for a negative number. The suite calls the
/// remedy, ZIP64 from 2 GiB, `zip64-at-2gib` (`xtest/tdfs.py`); it comes with
/// streaming, which is linagora/dcs-onlyoffice#302's.
///
/// The 64 MiB leave room for what the archive holds besides the plaintext, at
/// most: the manifest, which is at most 32 MiB ([`MAX_MANIFEST_BYTES`]), and
/// the IV and the tag of each of the 262,144 segments that such a manifest
/// lists, 7 MiB. The archive of the longest plaintext is then below
/// [`MAX_ARCHIVE_LEN`].
const MAX_PLAINTEXT_LEN: u64 = (1 << 31) - (64 << 20);

/// The largest archive that is written: 4096 bytes below 2 GiB, which leave
/// room for the entries' headers and the central directory, so that no size or
/// offset in it reads as a negative number.
const MAX_ARCHIVE_LEN: u64 = (1 << 31) - 4096;

/// The largest segment: its sizes stay below what a reader that keeps them in
/// 32 bits signed takes.
const MAX_SEGMENT_SIZE: usize = i32::MAX as usize - (IV_LEN + TAG_LEN);

/// What an object is written with.
///
/// The key is the KAS's public key, which the caller got and trusts: the
/// library does not ask for it, and does not check it against anything
/// (docs/interop-notes.md, K12).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EncryptOptions<'a> {
    /// The KAS's canonical address, which the object records for its key
    /// access object. It is where the readers send their key requests, unless
    /// they are told another place; the library never contacts it.
    pub kas_url: &'a str,
    /// The KAS's public key, which the object's key is wrapped for.
    pub key: &'a WrappingKey,
    /// The attribute values that the policy requires of a reader, as fully
    /// qualified names (`https://example.com/attr/level/value/secret`). The
    /// library records them as they are given: it does not look them up, and
    /// it does not choose the KAS from their grants.
    pub attributes: &'a [String],
    /// The media type of the plaintext, recorded in the manifest.
    pub mime_type: Option<&'a str>,
    /// The number of plaintext bytes in a segment, the last excepted.
    pub segment_size: usize,
}

impl<'a> EncryptOptions<'a> {
    /// The segment size that OpenTDF's SDKs use: 2 MiB.
    pub const DEFAULT_SEGMENT_SIZE: usize = 2 * 1024 * 1024;

    /// Options for an object wrapped for `key`, whose KAS is at `kas_url`: no
    /// attribute, no media type, segments of the default size.
    pub fn new(kas_url: &'a str, key: &'a WrappingKey) -> Self {
        Self {
            kas_url,
            key,
            attributes: &[],
            mime_type: None,
            segment_size: Self::DEFAULT_SEGMENT_SIZE,
        }
    }
}

#[derive(Serialize)]
struct Policy<'a> {
    uuid: String,
    body: PolicyBody<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PolicyBody<'a> {
    data_attributes: Vec<DataAttribute<'a>>,
    dissem: Vec<&'a str>,
}

#[derive(Serialize)]
struct DataAttribute<'a> {
    attribute: &'a str,
}

/// A version 4 uuid, as OpenTDF's Java and JavaScript SDKs write the policy's:
/// no clock is needed for it.
fn uuid_v4<R: TryCryptoRng + ?Sized>(rng: &mut R) -> Result<String, EncryptError> {
    let mut bytes = [0_u8; 16];
    random(rng, &mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{}-{}-{}-{}-{}",
        hex(&bytes[0..4]),
        hex(&bytes[4..6]),
        hex(&bytes[6..8]),
        hex(&bytes[8..10]),
        hex(&bytes[10..16])
    ))
}

/// Whether `url` is an `http` or `https` address with a host.
fn is_http_address(url: &str) -> bool {
    let rest = ["https://", "http://"].into_iter().find_map(|scheme| {
        url.get(..scheme.len())
            .filter(|start| start.eq_ignore_ascii_case(scheme))
            .map(|_| &url[scheme.len()..])
    });
    let Some(rest) = rest else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    !host.is_empty() && !url.chars().any(|c| c.is_whitespace() || c.is_control())
}

/// Whether `attribute` is `https://<namespace>/attr/<name>/value/<value>`.
fn is_attribute_value(attribute: &str) -> bool {
    let Some(rest) = attribute.strip_prefix("https://") else {
        return false;
    };
    let mut parts = rest.split('/');
    let (Some(namespace), Some("attr"), Some(name), Some("value"), Some(value), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return false;
    };
    [namespace, name, value]
        .iter()
        .all(|part| !part.is_empty() && !part.chars().any(|c| c.is_whitespace() || c.is_control()))
}

fn check(plaintext_len: usize, options: &EncryptOptions<'_>) -> Result<(), EncryptError> {
    if options.key.kid().is_none_or(str::is_empty) {
        return Err(EncryptError::MissingKeyId);
    }
    if !is_http_address(options.kas_url) {
        return Err(EncryptError::InvalidOption(format!(
            "{:?} is not a KAS address: it must be an http or https address",
            options.kas_url
        )));
    }
    if let Some(attribute) = options
        .attributes
        .iter()
        .find(|attribute| !is_attribute_value(attribute))
    {
        return Err(EncryptError::InvalidAttribute(attribute.clone()));
    }
    if options.segment_size == 0 || options.segment_size > MAX_SEGMENT_SIZE {
        return Err(EncryptError::InvalidOption(format!(
            "the segment size is {}: it must be between 1 and {MAX_SEGMENT_SIZE} bytes",
            options.segment_size
        )));
    }
    if plaintext_len as u64 > MAX_PLAINTEXT_LEN {
        return Err(EncryptError::TooLarge {
            limit: MAX_PLAINTEXT_LEN,
        });
    }
    let segments = plaintext_len.div_ceil(options.segment_size).max(1) as u64;
    if segments * MANIFEST_BYTES_PER_SEGMENT > MAX_MANIFEST_BYTES {
        return Err(EncryptError::InvalidOption(format!(
            "a segment size of {} makes {segments} segments of this plaintext: the manifest \
             would be larger than the {MAX_MANIFEST_BYTES} bytes that readers take, so the \
             segment size must be larger",
            options.segment_size
        )));
    }
    Ok(())
}

/// The policy, as the text of the base64 of its JSON: the text that the
/// key access object's binding authenticates.
fn policy<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    attributes: &[String],
) -> Result<String, EncryptError> {
    let policy = Policy {
        uuid: uuid_v4(rng)?,
        body: PolicyBody {
            data_attributes: attributes
                .iter()
                .map(|attribute| DataAttribute { attribute })
                .collect(),
            dissem: Vec::new(),
        },
    };
    let json =
        serde_json::to_vec(&policy).map_err(|error| EncryptError::Policy(error.to_string()))?;
    Ok(STANDARD.encode(json))
}

/// The encrypted payload, and what the manifest says of each segment.
struct Sealed {
    payload: Vec<u8>,
    segments: Vec<Segment>,
    /// The hashes of the segments, one after the other, which the root
    /// signature covers.
    hashes: Vec<u8>,
}

/// Encrypts `plaintext` in segments of `segment_size` bytes, the last one
/// shorter, and one of no bytes for an empty plaintext. A segment is a fresh IV,
/// the ciphertext and the tag, with no additional data; its hash is its tag.
fn segments<R: TryCryptoRng + ?Sized>(
    rng: &mut R,
    key: &[u8; 32],
    plaintext: &[u8],
    segment_size: usize,
) -> Result<Sealed, EncryptError> {
    let count = plaintext.len().div_ceil(segment_size).max(1);
    let aes = cipher(key);
    let mut payload = vec![0_u8; plaintext.len() + count * (IV_LEN + TAG_LEN)];
    let mut segments = Vec::with_capacity(count);
    let mut hashes = Vec::with_capacity(count * TAG_LEN);

    let mut offset = 0;
    for index in 0..count {
        let start = index * segment_size;
        let chunk = &plaintext[start..plaintext.len().min(start + segment_size)];
        let end = offset + IV_LEN + chunk.len() + TAG_LEN;
        let (iv, rest) = payload[offset..end].split_at_mut(IV_LEN);
        let (body, tag_out) = rest.split_at_mut(chunk.len());
        let mut fresh_iv = [0_u8; IV_LEN];
        random(rng, &mut fresh_iv)?;
        iv.copy_from_slice(&fresh_iv);
        let tag = seal(&aes, &fresh_iv, chunk, body)
            .map_err(|_| EncryptError::Segment(format!("segment {index} could not be sealed")))?;
        tag_out.copy_from_slice(&tag);

        segments.push(Segment {
            hash: STANDARD.encode(tag),
            segment_size: Some(chunk.len() as u64),
            encrypted_segment_size: Some((chunk.len() + IV_LEN + TAG_LEN) as u64),
        });
        hashes.extend_from_slice(&tag);
        offset = end;
    }
    Ok(Sealed {
        payload,
        segments,
        hashes,
    })
}

impl Tdf {
    /// Encrypts `plaintext` and wraps its key for the KAS key of `options`,
    /// with random bytes from the system.
    ///
    /// The object is in memory; [`Tdf::to_bytes`] makes its archive.
    ///
    /// # Errors
    ///
    /// [`Error::Encrypt`] if the KAS's key has no identifier
    /// ([`EncryptError::MissingKeyId`]), an option cannot be used, the
    /// plaintext is longer than [`EncryptError::TooLarge`] says, or the key
    /// cannot be wrapped.
    pub fn encrypt(plaintext: &[u8], options: &EncryptOptions<'_>) -> Result<Self, Error> {
        Self::encrypt_with_rng(&mut getrandom::SysRng, plaintext, options)
    }

    /// As [`Tdf::encrypt`], with the random bytes from `rng`. A test can script
    /// them; anything else should use the system's.
    ///
    /// # Errors
    ///
    /// As [`Tdf::encrypt`].
    pub fn encrypt_with_rng<R: TryCryptoRng + ?Sized>(
        rng: &mut R,
        plaintext: &[u8],
        options: &EncryptOptions<'_>,
    ) -> Result<Self, Error> {
        check(plaintext.len(), options)?;

        let mut key = Zeroizing::new([0_u8; 32]);
        random(rng, &mut *key)?;
        let policy = policy(rng, options.attributes)?;
        let wrapped = options.key.wrap(rng, &key)?;
        let sealed = segments(rng, &key, plaintext, options.segment_size)?;

        // The binding authenticates the policy's text with the key the object
        // access object wraps; the root signature, the segments' hashes with
        // the payload key (docs/interop-notes.md, O9 and O10).
        let binding = hex(&hmac_sha256(&key[..], policy.as_bytes()));
        let root = hmac_sha256(&key[..], &sealed.hashes);
        let segment_size = options.segment_size as u64;

        let manifest = Manifest {
            schema_version: Some("4.3.0".into()),
            payload: Payload {
                kind: "reference".into(),
                url: PAYLOAD_NAME.into(),
                protocol: "zip".into(),
                is_encrypted: true,
                mime_type: options.mime_type.map(str::to_owned),
            },
            encryption_information: EncryptionInformation {
                kind: "split".into(),
                key_access: vec![KeyAccess {
                    kind: wrapped.kind,
                    url: options.kas_url.into(),
                    protocol: "kas".into(),
                    wrapped_key: STANDARD.encode(&wrapped.wrapped_key),
                    policy_binding: PolicyBinding {
                        alg: "HS256".into(),
                        hash: STANDARD.encode(binding),
                    },
                    kid: options.key.kid().map(str::to_owned),
                    sid: None,
                    encrypted_metadata: None,
                    schema_version: Some("1.0".into()),
                    ephemeral_public_key: wrapped.ephemeral_public_key,
                }],
                method: Method {
                    algorithm: "AES-256-GCM".into(),
                    iv: String::new(),
                    is_streamable: true,
                },
                integrity_information: IntegrityInformation {
                    root_signature: RootSignature {
                        alg: "HS256".into(),
                        sig: STANDARD.encode(root),
                    },
                    segment_hash_alg: "GMAC".into(),
                    segment_size_default: segment_size,
                    encrypted_segment_size_default: segment_size + (IV_LEN + TAG_LEN) as u64,
                    segments: sealed.segments,
                },
                policy,
            },
            assertions: Vec::new(),
        };
        Ok(Self::from_parts(manifest, sealed.payload))
    }

    /// The object as the bytes of its Zip archive: the payload, then the
    /// manifest, both stored.
    ///
    /// A manifest that this version parsed is written as it understands it:
    /// fields it does not read are not written back.
    ///
    /// # Errors
    ///
    /// [`EncryptError::TooLarge`] for an archive of 2 GiB or more.
    pub fn to_bytes(&self) -> Result<Vec<u8>, Error> {
        let manifest = serde_json::to_vec(self.manifest())
            .map_err(|error| EncryptError::Manifest(error.to_string()))?;
        let payload = self.payload_bytes();
        if (payload.len() + manifest.len()) as u64 >= MAX_ARCHIVE_LEN {
            return Err(EncryptError::TooLarge {
                limit: MAX_PLAINTEXT_LEN,
            }
            .into());
        }
        Ok(archive::write(&[
            (self.manifest().payload.url.as_str(), payload),
            (MANIFEST_NAMES[0], &manifest),
        ])?)
    }
}
