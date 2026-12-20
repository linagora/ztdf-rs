//! What the tests of the core share: the objects that otdfctl wrote, the
//! content key of each, and a stand-in for the KAS that answers with them.

#![allow(dead_code)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::io::Write as _;
use std::sync::OnceLock;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rand_core::{TryCryptoRng, TryRng};
use rawzip::{CompressionMethod, ZipArchive, ZipArchiveWriter};
use rsa::pkcs8::{EncodePublicKey, LineEnding};
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use ztdf::{KasError, KeyAccessClient, KeyAccessType, Tdf, UnwrapRequest, UnwrappedKey};

/// An object that `ci/interop/make-fixtures.sh` wrote with otdfctl, or that
/// `ci/xtest/make-fixtures.sh` wrote with another SDK.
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

/// The entries of a Zip archive, with their names, in the order of the archive.
pub fn entries(archive: &[u8]) -> Vec<(String, Vec<u8>)> {
    let zip = ZipArchive::from_slice(archive).expect("the fixture is a Zip archive");
    zip.entries()
        .map(|entry| {
            let entry = entry.expect("the fixture's entries are readable");
            let name = String::from_utf8(entry.file_path().as_ref().to_vec()).expect("a name");
            let data = zip
                .get_entry(entry.wayfinder())
                .expect("an entry")
                .data()
                .to_vec();
            (name, data)
        })
        .collect()
}

/// A Zip archive of stored entries, in the given order.
pub fn zip_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    zip_with(entries, CompressionMethod::STORE)
}

/// A Zip archive whose entries are declared with `method`. The data is stored
/// all the same: a reader that refuses the method never looks at it.
pub fn zip_with(entries: &[(&str, &[u8])], method: CompressionMethod) -> Vec<u8> {
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, data) in entries {
        let (mut entry, config) = archive
            .new_file(name)
            .compression_method(method)
            .start()
            .expect("an entry starts");
        let mut writer = config.wrap(&mut entry);
        writer.write_all(data).expect("an entry is written");
        let (_, descriptor) = writer.finish().expect("an entry finishes");
        entry.finish(descriptor).expect("an entry is recorded");
    }
    archive.finish().expect("the archive finishes")
}

/// The fixture `name`, with its manifest and its payload changed by `edit`,
/// packed again as otdfctl packs them: the payload first.
pub fn edit(name: &str, edit: impl FnOnce(&mut Value, &mut Vec<u8>)) -> Vec<u8> {
    let mut manifest = None;
    let mut payload = None;
    for (entry, data) in entries(&fixture(name)) {
        match entry.as_str() {
            "0.manifest.json" => {
                manifest = Some(serde_json::from_slice::<Value>(&data).expect("JSON"))
            }
            "0.payload" => payload = Some(data),
            other => panic!("unexpected entry {other}"),
        }
    }
    let (mut manifest, mut payload) = (manifest.expect("a manifest"), payload.expect("a payload"));
    edit(&mut manifest, &mut payload);
    let manifest = serde_json::to_vec(&manifest).expect("JSON");
    zip_of(&[("0.payload", &payload), ("0.manifest.json", &manifest)])
}

/// The manifest of the fixture `name`, as it was written.
pub fn manifest_of(name: &str) -> Value {
    let (_, manifest) = entries(&fixture(name))
        .into_iter()
        .find(|(entry, _)| entry == "0.manifest.json")
        .expect("a manifest");
    serde_json::from_slice(&manifest).expect("JSON")
}

/// The assertion that the Java SDK (0.20.1) adds to every object it writes,
/// with the shape that it has there: it says which SDK wrote the object and on
/// what machine. Its binding is a placeholder, which holds for no object: see
/// `bound` for one that does.
pub fn system_metadata_assertion() -> Value {
    json!({
        "id": "system-metadata",
        "type": "other",
        "scope": "payload",
        "appliesToState": "unencrypted",
        "statement": {
            "format": "json",
            "schema": "system-metadata-v1",
            "value": "{\"tdf_spec_version\":\"4.3.0\",\"sdk_version\":\"Java-0.20.1\"}",
        },
        "binding": {"method": "JWS", "signature": "a.b.c"},
    })
}

/// A compact JWS, signed with HS256 under `key`, whose header and claims are
/// the texts given, as they are written.
pub fn jws(key: &[u8], header: &str, claims: &str) -> String {
    let signing_input = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims)
    );
    let mut mac = Hmac::<Sha256>::new_from_slice(key).expect("HMAC takes keys of any length");
    mac.update(signing_input.as_bytes());
    format!(
        "{signing_input}.{}",
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    )
}

/// What an assertion of the system metadata's shape is bound by: the hex digits
/// of the SHA-256 of its canonical form, which is its fields in the order of
/// their names, without whitespace and without its binding. It is spelled out
/// here for that shape, so that the library's own is held against another
/// writing of it.
pub fn assertion_hash(assertion: &Value) -> String {
    let text = |value: &Value| {
        serde_json::to_string(value.as_str().expect("a string")).expect("a JSON string")
    };
    let canonical = format!(
        r#"{{"appliesToState":{},"id":{},"scope":{},"statement":{{"format":{},"schema":{},"value":{}}},"type":{}}}"#,
        text(&assertion["appliesToState"]),
        text(&assertion["id"]),
        text(&assertion["scope"]),
        text(&assertion["statement"]["format"]),
        text(&assertion["statement"]["schema"]),
        text(&assertion["statement"]["value"]),
        text(&assertion["type"]),
    );
    hex_encode(&Sha256::digest(canonical.as_bytes()))
}

/// The hashes of the segments of `manifest`, decoded, one after the other:
/// what the root signature covers, and what an assertion is bound to.
pub fn aggregate_hash(manifest: &Value) -> Vec<u8> {
    manifest["encryptionInformation"]["integrityInformation"]["segments"]
        .as_array()
        .expect("segments")
        .iter()
        .flat_map(|segment| {
            STANDARD
                .decode(segment["hash"].as_str().expect("a hash"))
                .expect("base64")
        })
        .collect()
}

/// The content key of the fixture that `manifest` is the manifest of.
pub fn content_key_of(manifest: &Value) -> Vec<u8> {
    let wrapped = manifest["encryptionInformation"]["keyAccess"][0]["wrappedKey"]
        .as_str()
        .expect("a wrapped key");
    content_key_for(wrapped).expect("the key of a fixture")
}

/// `assertion`, bound as the Java SDK binds the assertions it writes: a
/// compact JWS signed with HS256 under `key`, whose claims are the hash of the
/// assertion, and the segments' hashes followed by it, in base64.
pub fn bind(key: &[u8], aggregate: &[u8], mut assertion: Value) -> Value {
    let hash = assertion_hash(&assertion);
    let mut covered = aggregate.to_vec();
    covered.extend(hex_decode(&hash));
    let claims = format!(
        r#"{{"assertionSig":"{}","assertionHash":"{hash}"}}"#,
        STANDARD.encode(covered)
    );
    assertion["binding"] = json!({
        "method": "JWS",
        "signature": jws(key, r#"{"alg":"HS256"}"#, &claims),
    });
    assertion
}

/// `assertion`, bound to the object that `manifest` is the manifest of.
pub fn bound(manifest: &Value, assertion: Value) -> Value {
    bind(
        &content_key_of(manifest),
        &aggregate_hash(manifest),
        assertion,
    )
}

/// The base64 of `bytes`.
pub fn base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// The base64 of `text`.
pub fn base64_of_text(text: &str) -> String {
    base64(text.as_bytes())
}

/// The objects that have their content key next to them, by name.
const KEYED_FIXTURES: [&str; 8] = [
    "hello",
    "empty",
    "two-segments",
    "legacy-4.2.2",
    "with-assertion",
    "java-sdk",
    "js-sdk",
    "hello-ec",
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

fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn hex_decode(digits: &str) -> Vec<u8> {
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

/// A public key or a certificate that the tests keep in
/// `tests/fixtures/keys`: public data, made with openssl (the README of the
/// fixtures says how), whose private halves were thrown away.
pub fn key_fixture(name: &str) -> String {
    let path = format!("{}/tests/fixtures/keys/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("cannot read {path}: {error}"))
}

/// A KAS that holds an RSA key pair, as the platform's KAS does for an object
/// that was wrapped for its key. It unwraps the key with RSAES-OAEP and SHA-1,
/// checks the policy binding as a KAS does before it releases a key, and says
/// no, in the platform's words, when the binding does not hold.
pub struct RsaKas {
    private: rsa::PrivateKey,
}

impl RsaKas {
    /// One key pair for all the tests of a binary: making one is slow.
    pub fn shared() -> &'static RsaKas {
        static KAS: OnceLock<RsaKas> = OnceLock::new();
        KAS.get_or_init(|| RsaKas {
            private: rsa::PrivateKey::new(&mut getrandom::SysRng, 2048).expect("a key pair"),
        })
    }

    /// The public key, as a PEM `PUBLIC KEY`.
    pub fn public_key_pem(&self) -> String {
        self.private
            .to_public_key()
            .to_public_key_pem(LineEnding::LF)
            .expect("a PEM public key")
    }
}

impl KeyAccessClient for RsaKas {
    async fn unwrap(&self, request: UnwrapRequest<'_>) -> Result<UnwrappedKey, KasError> {
        let bad_request = || {
            KasError::refused(
                "invalid_argument: request error\nrpc error: code = InvalidArgument desc = bad request",
            )
        };
        let key_access = request.key_access;
        // Every object that the library writes names the key that wrapped its
        // key, as the SDKs' do (docs/interop-notes.md, O21): this KAS wants it,
        // so that the tests see that it is there.
        if key_access.kind != KeyAccessType::Wrapped
            || key_access.kid.as_deref().is_none_or(str::is_empty)
        {
            return Err(bad_request());
        }
        let wrapped = STANDARD
            .decode(&key_access.wrapped_key)
            .map_err(|_| bad_request())?;
        let key = self
            .private
            .oaep_decrypt::<Sha1>(&wrapped)
            .map_err(|_| bad_request())?;

        let mut mac = Hmac::<Sha256>::new_from_slice(&key).map_err(|_| bad_request())?;
        mac.update(request.policy.as_bytes());
        let digits = hex_encode(&mac.finalize().into_bytes());
        let binding = STANDARD
            .decode(&key_access.policy_binding.hash)
            .map_err(|_| bad_request())?;
        if binding != digits.as_bytes() {
            return Err(bad_request());
        }
        Ok(UnwrappedKey::new(key))
    }
}

/// A random source whose bytes are known in advance: block `i` is the SHA-256
/// of the seed followed by `i` as 8 bytes, big endian, and the stream is the
/// blocks one after the other. `tests/vectors/make-vectors.py` makes the same
/// stream, so that what the library writes from it can be computed by another
/// implementation.
pub struct ScriptedRng {
    seed: Vec<u8>,
    next_block: u64,
    block: [u8; 32],
    used: usize,
}

impl ScriptedRng {
    pub fn new(seed: &[u8]) -> Self {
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
