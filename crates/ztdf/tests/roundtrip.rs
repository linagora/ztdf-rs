//! What the library writes, it reads back: for every plaintext, segment size,
//! key and set of options in a few hundred generated cases, an object that
//! `Tdf::encrypt` wrote and `Tdf::to_bytes` packed is parsed again, without
//! loss, and decrypts to the plaintext through the KAS that holds the key.
//!
//! The cases come from a scripted random source, so that a failure repeats: the
//! message names the case. The sizes are those where a writer goes wrong, the
//! edges of a segment, and what a segment holds is worked out here from the
//! case, never read back from what the library wrote.

mod support;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rand_core::TryRng as _;
use serde_json::Value;
use support::{EcKas, RsaKas, ScriptedRng, entries};
use ztdf::{EncryptOptions, KeyAccessClient, Tdf, WrappingKey};

const KAS_URL: &str = "https://kas.example.test/kas";

/// The IV and the tag that a segment adds to its plaintext.
const SEGMENT_OVERHEAD: usize = 12 + 16;

/// The key that an object is written for, and the KAS that holds it.
#[derive(Debug, Clone, Copy)]
enum Kind {
    Rsa2048,
    P256,
    P384,
}

const KINDS: [Kind; 3] = [Kind::Rsa2048, Kind::P256, Kind::P384];

/// What an object is written from.
#[derive(Debug)]
struct Case {
    kind: Kind,
    plaintext: Vec<u8>,
    segment_size: usize,
    attributes: Vec<String>,
    mime_type: Option<&'static str>,
}

const SEGMENT_SIZES: [usize; 8] = [1, 2, 7, 16, 28, 100, 4096, 2 * 1024 * 1024];
const MIME_TYPES: [Option<&str>; 3] = [None, Some("text/plain"), Some("application/octet-stream")];

/// The lengths of plaintext to try for segments of `segment_size`: none, one
/// byte, and one byte either side of each whole number of segments, up to four
/// of them, or one for the large segments, to keep the run short.
fn lengths_around(segment_size: usize) -> Vec<usize> {
    let segments = if segment_size >= 1024 * 1024 { 1 } else { 4 };
    let mut lengths = vec![0, 1];
    for count in 1..=segments {
        let whole = count * segment_size;
        lengths.extend([whole - 1, whole, whole + 1]);
    }
    lengths.sort_unstable();
    lengths.dedup();
    lengths
}

fn draw(rng: &mut ScriptedRng, bound: usize) -> usize {
    (rng.try_next_u64().expect("the scripted source never fails") % bound as u64) as usize
}

/// `len` bytes that depend on their position and on the case, so that two
/// segments never hold the same bytes and a reader that swaps them is caught.
fn bytes(rng: &mut ScriptedRng, len: usize) -> Vec<u8> {
    let salt = rng.try_next_u64().expect("the scripted source never fails");
    (0..len as u64)
        .map(|position| {
            (position
                .wrapping_add(salt)
                .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                >> 56) as u8
        })
        .collect()
}

fn attributes(rng: &mut ScriptedRng) -> Vec<String> {
    (0..draw(rng, 4))
        .map(|number| {
            format!(
                "https://example.test/attr/name{number}/value/value{}",
                draw(rng, 100)
            )
        })
        .collect()
}

/// A few hundred cases, the same each time.
fn cases() -> Vec<Case> {
    let mut rng = ScriptedRng::new(b"roundtrip");
    let mut cases = Vec::new();
    for kind in KINDS {
        for segment_size in SEGMENT_SIZES {
            // What a segment of 2 MiB is made of does not depend on the key,
            // and each such case takes a third of a second: one key will do.
            if segment_size >= 1024 * 1024 && !matches!(kind, Kind::P256) {
                continue;
            }
            for len in lengths_around(segment_size) {
                cases.push(Case {
                    kind,
                    plaintext: bytes(&mut rng, len),
                    segment_size,
                    attributes: attributes(&mut rng),
                    mime_type: MIME_TYPES[draw(&mut rng, MIME_TYPES.len())],
                });
            }
        }
        // A plaintext of many segments, which no edge above reaches.
        cases.push(Case {
            kind,
            plaintext: bytes(&mut rng, 3000),
            segment_size: 28,
            attributes: attributes(&mut rng),
            mime_type: MIME_TYPES[draw(&mut rng, MIME_TYPES.len())],
        });
    }
    cases
}

/// The key that an object is written for, and what decrypts it: the KAS that
/// holds the key.
struct Holder {
    key: WrappingKey,
    decrypt: fn(&Tdf) -> Result<Vec<u8>, ztdf::Error>,
}

impl Holder {
    fn new(public_key: &str, decrypt: fn(&Tdf) -> Result<Vec<u8>, ztdf::Error>) -> Self {
        Self {
            key: WrappingKey::from_pem(public_key)
                .expect("a public key")
                .with_kid("k1"),
            decrypt,
        }
    }
}

fn decrypt_with<K: KeyAccessClient>(tdf: &Tdf, kas: &K) -> Result<Vec<u8>, ztdf::Error> {
    pollster::block_on(tdf.decrypt(kas))
}

/// The one place that says, of each kind, which key and which KAS it is.
fn holder(kind: Kind) -> Holder {
    match kind {
        Kind::Rsa2048 => Holder::new(&RsaKas::shared().public_key_pem(), |tdf| {
            decrypt_with(tdf, RsaKas::shared())
        }),
        Kind::P256 => Holder::new(&EcKas::p256().public_key_pem(), |tdf| {
            decrypt_with(tdf, EcKas::p256())
        }),
        Kind::P384 => Holder::new(&EcKas::p384().public_key_pem(), |tdf| {
            decrypt_with(tdf, EcKas::p384())
        }),
    }
}

fn check(case: &Case) {
    let said = format!(
        "{:?}, {} bytes in segments of {}",
        case.kind,
        case.plaintext.len(),
        case.segment_size
    );
    let holder = holder(case.kind);
    let mut options = EncryptOptions::new(KAS_URL, &holder.key);
    options.attributes = &case.attributes;
    options.mime_type = case.mime_type;
    options.segment_size = case.segment_size;

    let tdf = Tdf::encrypt(&case.plaintext, &options)
        .unwrap_or_else(|error| panic!("{said}: the object is not written: {error}"));
    let archive = tdf
        .to_bytes()
        .unwrap_or_else(|error| panic!("{said}: the archive is not written: {error}"));

    // It is read again, whole: nothing that was written is lost, and writing
    // what was read gives the same bytes.
    let parsed = Tdf::parse(&archive)
        .unwrap_or_else(|error| panic!("{said}: the archive is not read: {error}"));
    assert_eq!(
        serde_json::to_value(parsed.manifest()).expect("JSON"),
        serde_json::to_value(tdf.manifest()).expect("JSON"),
        "{said}: the manifest that was read is not the one that was written"
    );
    assert_eq!(
        parsed.to_bytes().expect("the archive is written"),
        archive,
        "{said}: writing what was read gives other bytes"
    );
    parsed
        .check_without_key()
        .unwrap_or_else(|error| panic!("{said}: it fails what needs no key: {error}"));

    // It decrypts to what it was written from.
    let decrypted = (holder.decrypt)(&parsed)
        .unwrap_or_else(|error| panic!("{said}: the object does not decrypt: {error}"));
    assert!(decrypted == case.plaintext, "{said}: another plaintext");

    // The archive and the manifest say what the case says, as worked out here.
    let segments = case.plaintext.len().div_ceil(case.segment_size).max(1);
    let archive_entries = entries(&archive);
    let names: Vec<&str> = archive_entries
        .iter()
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(names, ["0.payload", "0.manifest.json"], "{said}");
    assert_eq!(
        archive_entries[0].1.len(),
        case.plaintext.len() + segments * SEGMENT_OVERHEAD,
        "{said}: the payload"
    );

    let manifest: Value = serde_json::from_slice(&archive_entries[1].1).expect("JSON");
    let integrity = &manifest["encryptionInformation"]["integrityInformation"];
    assert_eq!(
        integrity["segmentSizeDefault"].as_u64(),
        Some(case.segment_size as u64),
        "{said}"
    );
    let listed = integrity["segments"].as_array().expect("a list");
    assert_eq!(listed.len(), segments, "{said}: the number of segments");
    let mut left = case.plaintext.len();
    for (index, segment) in listed.iter().enumerate() {
        let size = left.min(case.segment_size);
        assert_eq!(
            segment["segmentSize"].as_u64(),
            Some(size as u64),
            "{said}: segment {index}"
        );
        assert_eq!(
            segment["encryptedSegmentSize"].as_u64(),
            Some((size + SEGMENT_OVERHEAD) as u64),
            "{said}: segment {index}"
        );
        left -= size;
    }
    assert_eq!(left, 0, "{said}: the segments leave plaintext out");

    match case.mime_type {
        Some(mime_type) => assert_eq!(manifest["payload"]["mimeType"], mime_type, "{said}"),
        None => assert_eq!(manifest["payload"].get("mimeType"), None, "{said}"),
    }
    let policy = STANDARD
        .decode(
            manifest["encryptionInformation"]["policy"]
                .as_str()
                .expect("text"),
        )
        .expect("base64");
    let policy: Value = serde_json::from_slice(&policy).expect("JSON");
    let recorded: Vec<&str> = policy["body"]["dataAttributes"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|entry| entry["attribute"].as_str().expect("text"))
        .collect();
    assert_eq!(recorded, case.attributes, "{said}: the attributes");
}

#[test]
fn what_the_library_writes_it_reads_back() {
    let cases = cases();
    // A run that generated nothing would pass.
    assert!(cases.len() > 150, "only {} cases", cases.len());
    for case in &cases {
        check(case);
    }
}
