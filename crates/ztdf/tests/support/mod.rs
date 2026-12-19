//! What the tests of the core share: the objects that otdfctl wrote, the
//! content key of each, and a stand-in for the KAS that answers with them.

#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::OnceLock;

use ztdf::{KasError, KeyAccessClient, Tdf, UnwrapRequest, UnwrappedKey};

/// An object that `ci/interop/make-fixtures.sh` wrote with otdfctl.
pub fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

/// The plaintext of `two-segments.tdf`: a line repeated up to one byte more
/// than the 2 MiB of a segment.
pub fn two_segments_plaintext() -> Vec<u8> {
    b"ztdf fixture line\n"
        .iter()
        .copied()
        .cycle()
        .take(2 * 1024 * 1024 + 1)
        .collect()
}

/// The objects that have their content key next to them, by name.
const KEYED_FIXTURES: [&str; 5] = [
    "hello",
    "empty",
    "two-segments",
    "legacy-4.2.2",
    "with-assertion",
];

/// The content key of the fixture whose key access object holds
/// `wrapped_key`, which is what a KAS that could unwrap the key would find.
/// `ci/interop/make-fixtures.sh` keeps the key of each object next to it, in
/// `<name>.key`. A wrapped key that no fixture has is one that no KAS holds
/// the key for: `None`.
pub fn content_key_for(wrapped_key: &str) -> Option<Vec<u8>> {
    static KEYS: OnceLock<HashMap<String, Vec<u8>>> = OnceLock::new();
    let keys = KEYS.get_or_init(|| {
        KEYED_FIXTURES
            .iter()
            .map(|name| {
                let tdf = Tdf::parse(&fixture(&format!("{name}.tdf"))).expect("a fixture parses");
                let wrapped = tdf.manifest().encryption_information.key_access[0]
                    .wrapped_key
                    .clone();
                let digits = String::from_utf8(fixture(&format!("{name}.key")))
                    .expect("a content key is text");
                let key = hex_decode(digits.trim());
                assert_eq!(key.len(), 32, "the content key of {name} is not 32 bytes");
                (wrapped, key)
            })
            .collect()
    });
    keys.get(wrapped_key).cloned()
}

fn hex_decode(digits: &str) -> Vec<u8> {
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hexadecimal digits");
            u8::from_str_radix(pair, 16).expect("hexadecimal digits")
        })
        .collect()
}

/// A KAS that holds the content key of each fixture. It answers with the key
/// of the object whose key access object it is given, as a KAS does once it
/// has checked the policy binding. It checks nothing, so that the tests of
/// the core's own checks are not hidden behind the KAS's.
pub struct TestKas;

impl TestKas {
    pub fn new() -> Self {
        Self
    }
}

impl KeyAccessClient for TestKas {
    async fn unwrap(&self, request: UnwrapRequest<'_>) -> Result<UnwrappedKey, KasError> {
        content_key_for(&request.key_access.wrapped_key)
            .map(UnwrappedKey::new)
            .ok_or_else(|| KasError::refused("the KAS cannot unwrap the key"))
    }
}
