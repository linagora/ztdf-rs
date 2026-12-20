//! Integrity. The target writes an object with the library, with a key that it
//! knows, and then changes it as someone who holds no key can: bits of the
//! manifest's text and of the payload, a value of the manifest set or removed,
//! the segments cut, reordered, repeated, with their entries in the manifest
//! kept in step, so that every hash is still the tag that ends its segment.
//! The changed object is packed in a sound archive and decrypted with the right
//! key. It may be refused. It may even decrypt, when the change was to a field
//! that nothing depends on. But it must never give another plaintext.
//!
//! The same object, unchanged, must decrypt to its plaintext: that keeps the
//! target honest, and fails when the order of the random bytes that the writer
//! draws, which the target relies on to know the key, changes.

#![no_main]

use std::sync::OnceLock;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use rand_core::TryRng as _;
use serde_json::{Value, json};
use ztdf::{EncryptOptions, Tdf, WrappingKey};
use ztdf_fuzz::{DetRng, FixedKas, pack, unpack};

/// The keys that objects are written for: RSA 2048, P-256, P-384.
const KEYS: [&str; 3] = [
    include_str!("../../crates/ztdf/tests/fixtures/keys/rsa-2048.pub.pem"),
    include_str!("../../crates/ztdf/tests/fixtures/keys/ec-p256.pub.pem"),
    include_str!("../../crates/ztdf/tests/fixtures/keys/ec-p384.pub.pem"),
];

#[derive(Debug, Arbitrary)]
struct Input<'a> {
    seed: [u8; 4],
    segment_size: u8,
    key: u8,
    attributes: u8,
    edits: Vec<Edit>,
    plaintext: &'a [u8],
}

#[derive(Debug, Arbitrary)]
enum Edit {
    /// Flips a bit of the manifest's text, as it is packed.
    ManifestBit { at: u32, bit: u8 },
    /// Flips a bit of the payload.
    PayloadBit { at: u32, bit: u8 },
    /// Cuts bytes off the end of the payload.
    CutPayload { by: u16 },
    /// Adds bytes to the end of the payload.
    AppendToPayload { bytes: Vec<u8> },
    /// Sets a value of the manifest, which is the one that `leaf` numbers.
    Set { leaf: u16, value: Leaf },
    /// Takes a field or an element out of the manifest.
    Remove { leaf: u16 },
    /// Changes the segments, in the payload and in the manifest together.
    Segments(SegmentEdit),
}

/// A change to the segments that leaves every one of them whole, with its entry
/// in the manifest, so that each hash is still the tag that ends its segment.
#[derive(Debug, Arbitrary)]
enum SegmentEdit {
    /// Swaps two segments.
    Swap { a: u8, b: u8 },
    /// Takes a segment out.
    Drop { at: u8 },
    /// Repeats a segment.
    Repeat { at: u8 },
    /// Puts the segments in the reverse order.
    Reverse,
}

#[derive(Debug, Arbitrary)]
enum Leaf {
    Null,
    True,
    False,
    Number(u64),
    Text(String),
    EmptyText,
    EmptyList,
    EmptyObject,
}

impl Leaf {
    fn value(&self) -> Value {
        match self {
            Self::Null => Value::Null,
            Self::True => json!(true),
            Self::False => json!(false),
            Self::Number(number) => json!(number),
            Self::Text(text) => json!(text),
            Self::EmptyText => json!(""),
            Self::EmptyList => json!([]),
            Self::EmptyObject => json!({}),
        }
    }
}

/// The JSON pointers to the values of `value` that hold no other.
fn leaves(value: &Value, pointer: &mut String, found: &mut Vec<String>) {
    let mut descend = |step: &str, inner: &Value| {
        let length = pointer.len();
        pointer.push('/');
        pointer.push_str(step);
        leaves(inner, pointer, found);
        pointer.truncate(length);
    };
    match value {
        Value::Object(map) => {
            for (key, inner) in map {
                descend(&key.replace('~', "~0").replace('/', "~1"), inner);
            }
        }
        Value::Array(items) => {
            for (index, inner) in items.iter().enumerate() {
                descend(&index.to_string(), inner);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            found.push(pointer.clone());
        }
    }
}

fn nth_leaf(manifest: &Value, number: u16) -> Option<String> {
    let mut found = Vec::new();
    leaves(manifest, &mut String::new(), &mut found);
    (!found.is_empty()).then(|| found.swap_remove(usize::from(number) % found.len()))
}

const SEGMENTS: &str = "/encryptionInformation/integrityInformation/segments";

/// The segments of the object as pairs of the entry in the manifest and the
/// bytes of the segment in the payload, if the two agree.
fn split(manifest: &Value, payload: &[u8]) -> Option<Vec<(Value, Vec<u8>)>> {
    let entries = manifest.pointer(SEGMENTS)?.as_array()?;
    let mut offset = 0_usize;
    let mut pairs = Vec::new();
    for entry in entries {
        let size = usize::try_from(entry.get("encryptedSegmentSize")?.as_u64()?).ok()?;
        let end = offset.checked_add(size)?;
        pairs.push((entry.clone(), payload.get(offset..end)?.to_vec()));
        offset = end;
    }
    (offset == payload.len()).then_some(pairs)
}

fn join(manifest: &mut Value, payload: &mut Vec<u8>, pairs: Vec<(Value, Vec<u8>)>) {
    if let Some(entries) = manifest.pointer_mut(SEGMENTS) {
        *entries = Value::Array(pairs.iter().map(|(entry, _)| entry.clone()).collect());
    }
    *payload = pairs.into_iter().flat_map(|(_, bytes)| bytes).collect();
}

/// Changes the manifest and the payload by `edit`, and the manifest's text, once
/// it is written, by `text_edits`.
fn apply(
    edit: &Edit,
    manifest: &mut Value,
    payload: &mut Vec<u8>,
    text_edits: &mut Vec<(u32, u8)>,
) {
    match edit {
        Edit::ManifestBit { at, bit } => text_edits.push((*at, *bit)),
        Edit::PayloadBit { at, bit } => {
            if !payload.is_empty() {
                let at = *at as usize % payload.len();
                payload[at] ^= 1 << (bit % 8);
            }
        }
        Edit::CutPayload { by } => {
            let cut = usize::from(*by) % (payload.len() + 1);
            payload.truncate(payload.len() - cut);
        }
        Edit::AppendToPayload { bytes } => payload.extend_from_slice(bytes),
        Edit::Set { leaf, value } => {
            if let Some(slot) = nth_leaf(manifest, *leaf).and_then(|p| manifest.pointer_mut(&p)) {
                *slot = value.value();
            }
        }
        Edit::Remove { leaf } => {
            let Some(pointer) = nth_leaf(manifest, *leaf) else {
                return;
            };
            let Some((parent, step)) = pointer.rsplit_once('/') else {
                return;
            };
            match manifest.pointer_mut(parent) {
                Some(Value::Object(map)) => {
                    map.remove(&step.replace("~1", "/").replace("~0", "~"));
                }
                Some(Value::Array(items)) => {
                    if let Ok(index) = step.parse::<usize>()
                        && index < items.len()
                    {
                        items.remove(index);
                    }
                }
                // A value that holds no other has no value of its own to leave.
                Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_)) | None => {
                }
            }
        }
        Edit::Segments(change) => {
            let Some(mut pairs) = split(manifest, payload) else {
                return;
            };
            if pairs.is_empty() {
                return;
            }
            let count = pairs.len();
            match change {
                SegmentEdit::Swap { a, b } => {
                    pairs.swap(usize::from(*a) % count, usize::from(*b) % count);
                }
                SegmentEdit::Drop { at } => {
                    pairs.remove(usize::from(*at) % count);
                }
                SegmentEdit::Repeat { at } => {
                    let at = usize::from(*at) % count;
                    let pair = pairs[at].clone();
                    pairs.insert(at, pair);
                }
                SegmentEdit::Reverse => pairs.reverse(),
            }
            join(manifest, payload, pairs);
        }
    }
}

fn key(number: u8) -> &'static WrappingKey {
    static KEYS_PARSED: OnceLock<Vec<WrappingKey>> = OnceLock::new();
    let keys = KEYS_PARSED.get_or_init(|| {
        KEYS.iter()
            .map(|pem| {
                WrappingKey::from_pem(pem)
                    .expect("a key fixture")
                    .with_kid("k1")
            })
            .collect()
    });
    &keys[usize::from(number) % keys.len()]
}

fuzz_target!(|input: Input<'_>| {
    let plaintext = &input.plaintext[..input.plaintext.len().min(600)];
    let attributes: Vec<String> = (0..input.attributes % 3)
        .map(|number| format!("https://example.test/attr/a{number}/value/v"))
        .collect();
    let mut options = EncryptOptions::new("https://kas.example.test/kas", key(input.key));
    options.attributes = &attributes;
    options.segment_size = 1 + usize::from(input.segment_size) % 64;

    // The payload key is the first thing that the writer draws.
    let mut payload_key = [0_u8; 32];
    DetRng::new(&input.seed)
        .try_fill_bytes(&mut payload_key)
        .expect("the source never fails");
    let kas = FixedKas(payload_key.to_vec());

    let object = Tdf::encrypt_with_rng(&mut DetRng::new(&input.seed), plaintext, &options)
        .expect("an object is written");
    let archive = object.to_bytes().expect("the archive is written");
    let control = pollster::block_on(Tdf::parse(&archive).expect("it parses").decrypt(&kas));
    assert!(
        control.as_deref().is_ok_and(|control| control == plaintext),
        "the object, unchanged, does not decrypt to its plaintext"
    );

    let entries = unpack(&archive).expect("the archive is read");
    let mut manifest: Value = serde_json::from_slice(&entries[1].1).expect("JSON");
    let mut payload = entries[0].1.clone();
    let mut text_edits = Vec::new();
    for edit in &input.edits {
        apply(edit, &mut manifest, &mut payload, &mut text_edits);
    }
    let mut text = serde_json::to_vec(&manifest).expect("JSON");
    for (at, bit) in text_edits {
        if !text.is_empty() {
            let at = at as usize % text.len();
            text[at] ^= 1 << (bit % 8);
        }
    }

    let Some(changed) = pack(&[("0.payload", &payload), ("0.manifest.json", &text)]) else {
        return;
    };
    if let Ok(tdf) = Tdf::parse(&changed)
        && let Ok(released) = pollster::block_on(tdf.decrypt(&kas))
    {
        assert!(
            released == plaintext,
            "a changed object gave another plaintext: {:?}",
            input.edits
        );
    }
});
