//! What the library writes in the module, against vectors made by another
//! implementation: those of `crates/ztdf/tests/vectors`, which Python's
//! `cryptography` writes from scripted random bytes, replayed as the core's own
//! test replays them.
//!
//! The module is 32 bits where the library's tests are 64: sizes, offsets and
//! the arithmetic of the big integers of the keys are the places where the two
//! could differ, and a round trip through the writer and the reader of one
//! module would not show it, if both were wrong in the same way.
#![cfg(target_arch = "wasm32")]

use std::convert::Infallible;

use rand_core::{TryCryptoRng, TryRng};
use rawzip::ZipArchive;
use serde_json::Value;
use sha2::{Digest, Sha256};
use wasm_bindgen_test::wasm_bindgen_test;
use ztdf::{EncryptOptions, Tdf, WrappingKey};

const VECTORS: &str = include_str!("../../ztdf/tests/vectors/vectors.json");

/// A public key or a certificate of `crates/ztdf/tests/fixtures/keys`, by name.
fn key_fixture(name: &str) -> &'static str {
    match name {
        "rsa-2048.pub.pem" => include_str!("../../ztdf/tests/fixtures/keys/rsa-2048.pub.pem"),
        "rsa-4096.pub.pem" => include_str!("../../ztdf/tests/fixtures/keys/rsa-4096.pub.pem"),
        "ec-p256.pub.pem" => include_str!("../../ztdf/tests/fixtures/keys/ec-p256.pub.pem"),
        "ec-p256.crt.pem" => include_str!("../../ztdf/tests/fixtures/keys/ec-p256.crt.pem"),
        "ec-p384.crt.pem" => include_str!("../../ztdf/tests/fixtures/keys/ec-p384.crt.pem"),
        other => panic!("{other}: a key that the vectors use, to add to this file"),
    }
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

/// The data of the entry of an archive that has this name.
fn entry(archive: &[u8], name: &str) -> Vec<u8> {
    let zip = ZipArchive::from_slice(archive).expect("a Zip archive");
    for entry in zip.entries() {
        let entry = entry.expect("an entry that reads");
        if entry.file_path().as_ref() == name.as_bytes() {
            return zip
                .get_entry(entry.wayfinder())
                .expect("an entry")
                .data()
                .to_vec();
        }
    }
    panic!("no entry {name}");
}

/// A random source whose bytes are known in advance: block `i` is the SHA-256
/// of the seed followed by `i` as 8 bytes, big endian, and the stream is the
/// blocks one after the other. `crates/ztdf/tests/vectors/make-vectors.py` makes
/// the same stream.
struct ScriptedRng {
    seed: Vec<u8>,
    next_block: u64,
    block: [u8; 32],
    used: usize,
}

impl ScriptedRng {
    fn new(seed: &[u8]) -> Self {
        Self {
            seed: seed.to_vec(),
            next_block: 0,
            block: [0; 32],
            used: 32,
        }
    }

    fn byte(&mut self) -> u8 {
        if self.used == 32 {
            let mut hash = Sha256::new();
            hash.update(&self.seed);
            hash.update(self.next_block.to_be_bytes());
            self.block = hash.finalize().into();
            self.next_block += 1;
            self.used = 0;
        }
        self.used += 1;
        self.block[self.used - 1]
    }
}

impl TryRng for ScriptedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut bytes = [0; 4];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut bytes = [0; 8];
        self.try_fill_bytes(&mut bytes)?;
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        for byte in dst {
            *byte = self.byte();
        }
        Ok(())
    }
}

impl TryCryptoRng for ScriptedRng {}

#[wasm_bindgen_test]
fn what_the_module_writes_is_what_another_implementation_writes() {
    let all: Value = serde_json::from_str(VECTORS).expect("JSON");
    let cases = all["cases"].as_array().expect("cases");
    assert!(!cases.is_empty());

    for case in cases {
        let name = case["name"].as_str().expect("a name");
        let key = WrappingKey::from_pem(key_fixture(case["key"].as_str().expect("a key file")))
            .expect("a public key")
            .with_kid(case["kid"].as_str().expect("a key id"));
        let attributes: Vec<String> = case["attributes"]
            .as_array()
            .expect("a list")
            .iter()
            .map(|attribute| attribute.as_str().expect("text").to_owned())
            .collect();
        let mut options = EncryptOptions::new(case["kas_url"].as_str().expect("an address"), &key);
        options.attributes = &attributes;
        options.mime_type = case["mime_type"].as_str();
        options.segment_size = case["segment_size"].as_u64().expect("a size") as usize;

        let mut rng = ScriptedRng::new(case["seed"].as_str().expect("a seed").as_bytes());
        let plaintext = hex_decode(case["plaintext_hex"].as_str().expect("hex"));
        let tdf = Tdf::encrypt_with_rng(&mut rng, &plaintext, &options)
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        let archive = tdf.to_bytes().expect("the archive is written");

        assert_eq!(
            entry(&archive, "0.payload"),
            hex_decode(case["payload_hex"].as_str().expect("hex")),
            "{name}: the payload"
        );
        let manifest: Value =
            serde_json::from_slice(&entry(&archive, "0.manifest.json")).expect("JSON");
        assert_eq!(manifest, case["manifest"], "{name}: the manifest");
    }
}
