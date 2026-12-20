//! What the library writes, against vectors made by another implementation.
//!
//! `tests/vectors/make-vectors.py` writes the same objects with Python's
//! `cryptography`, `hmac` and `hashlib`, and RFC 8017's OAEP written out, from
//! the same scripted random bytes. A computation that the writer and the reader
//! made the same wrong way, so that a round trip through both holds, does not
//! hold here.

mod support;

use serde_json::Value;
use support::{ScriptedRng, entries, key_fixture};
use ztdf::{EncryptOptions, Tdf, WrappingKey};

fn vectors() -> Vec<Value> {
    let path = format!("{}/tests/vectors/vectors.json", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    let all: Value = serde_json::from_str(&text).expect("JSON");
    all["cases"].as_array().expect("cases").clone()
}

fn hex_decode(digits: &str) -> Vec<u8> {
    support::hex_decode(digits)
}

#[test]
fn what_the_library_writes_is_what_another_implementation_writes() {
    let cases = vectors();
    assert!(!cases.is_empty());

    for case in &cases {
        let name = case["name"].as_str().expect("a name");
        let key = WrappingKey::from_pem(&key_fixture(case["key"].as_str().expect("a key file")))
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

        let entries = entries(&archive);
        let payload = &entries
            .iter()
            .find(|(entry, _)| entry == "0.payload")
            .expect("a payload")
            .1;
        let manifest = &entries
            .iter()
            .find(|(entry, _)| entry == "0.manifest.json")
            .expect("a manifest")
            .1;
        assert_eq!(
            payload.as_slice(),
            hex_decode(case["payload_hex"].as_str().expect("hex")),
            "{name}: the payload"
        );
        let manifest: Value = serde_json::from_slice(manifest).expect("JSON");
        assert_eq!(manifest, case["manifest"], "{name}: the manifest");
    }
}
