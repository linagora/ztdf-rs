//! `Tdf::encrypt` with a stand-in for the KAS: what the library writes is
//! read back through a KAS that holds the key, and says what OpenTDF's SDKs
//! agree on (docs/interop-notes.md, O1 to O23). The constants below are those
//! observations, not what the code computes.

mod support;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use support::{RsaKas, ScriptedRng, entries, key_fixture};
use ztdf::{EncryptError, EncryptOptions, Error, Tdf, WrappingKey};

const KAS_URL: &str = "https://kas.example.test/kas";
const TWO_MIB: usize = 2 * 1024 * 1024;

/// The key of the shared stand-in KAS, as a caller gets it from the KAS's
/// answer: a PEM `PUBLIC KEY` and the identifier of the key.
fn kas_key() -> WrappingKey {
    WrappingKey::from_pem(&RsaKas::shared().public_key_pem())
        .expect("a public key")
        .with_kid("r1")
}

fn encrypt_as(
    plaintext: &[u8],
    attributes: &[String],
    segment_size: usize,
    mime_type: Option<&str>,
) -> Result<Tdf, Error> {
    let key = kas_key();
    let mut options = EncryptOptions::new(KAS_URL, &key);
    options.attributes = attributes;
    options.segment_size = segment_size;
    options.mime_type = mime_type;
    Tdf::encrypt(plaintext, &options)
}

fn encrypt(plaintext: &[u8]) -> Tdf {
    encrypt_as(plaintext, &[], TWO_MIB, Some("text/plain")).expect("the object is written")
}

fn decrypt(tdf: &Tdf) -> Result<Vec<u8>, Error> {
    pollster::block_on(tdf.decrypt(RsaKas::shared()))
}

/// The object as bytes, read again, as another party would read it.
fn through_bytes(tdf: &Tdf) -> Tdf {
    Tdf::parse(&tdf.to_bytes().expect("the archive is written")).expect("the archive is read")
}

fn manifest_json(tdf: &Tdf) -> Value {
    let bytes = tdf.to_bytes().expect("the archive is written");
    let (_, manifest) = entries(&bytes)
        .into_iter()
        .find(|(name, _)| name == "0.manifest.json")
        .expect("a manifest");
    serde_json::from_slice(&manifest).expect("JSON")
}

fn attribute(name: &str) -> String {
    format!("https://example.test/attr/{name}/value/yes")
}

#[test]
fn an_object_the_library_wrote_decrypts_through_a_kas_that_holds_the_key() {
    let tdf = encrypt(b"hello, ztdf\n");

    assert_eq!(
        decrypt(&through_bytes(&tdf)).expect("the object decrypts"),
        b"hello, ztdf\n"
    );
}

#[test]
fn the_manifest_says_what_the_sdks_agree_on() {
    let manifest = manifest_json(&encrypt(b"hello, ztdf\n"));

    // docs/interop-notes.md: O2 (the schema version), O3 and O21 (a key access
    // object), O4 (the method), O5 and O6 (segments), O10 (integrity).
    assert_eq!(manifest["schemaVersion"], "4.3.0");
    assert_eq!(
        manifest["payload"],
        json!({
            "type": "reference",
            "url": "0.payload",
            "protocol": "zip",
            "isEncrypted": true,
            "mimeType": "text/plain",
        })
    );
    assert_eq!(manifest.get("assertions"), None, "no assertion, no list");

    let info = &manifest["encryptionInformation"];
    assert_eq!(info["type"], "split");
    assert_eq!(
        info["method"],
        json!({"algorithm": "AES-256-GCM", "iv": "", "isStreamable": true})
    );

    let key_accesses = info["keyAccess"].as_array().expect("a list");
    assert_eq!(key_accesses.len(), 1);
    let key_access = key_accesses[0].as_object().expect("an object");
    let mut names: Vec<&str> = key_access.keys().map(String::as_str).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "kid",
            "policyBinding",
            "protocol",
            "schemaVersion",
            "type",
            "url",
            "wrappedKey"
        ],
        "no sid, no encrypted metadata, no ephemeral key for an RSA key"
    );
    assert_eq!(key_access["type"], "wrapped");
    assert_eq!(key_access["url"], KAS_URL);
    assert_eq!(key_access["protocol"], "kas");
    assert_eq!(key_access["kid"], "r1");
    assert_eq!(key_access["schemaVersion"], "1.0");
    assert_eq!(key_access["policyBinding"]["alg"], "HS256");
    let wrapped = STANDARD
        .decode(key_access["wrappedKey"].as_str().expect("text"))
        .expect("base64");
    assert_eq!(wrapped.len(), 256, "a 2048 bit key wraps to 256 bytes");

    let integrity = &info["integrityInformation"];
    assert_eq!(integrity["rootSignature"]["alg"], "HS256");
    let root = STANDARD
        .decode(integrity["rootSignature"]["sig"].as_str().expect("text"))
        .expect("base64");
    assert_eq!(root.len(), 32, "an HMAC-SHA256, not its hexadecimal digits");
    assert_eq!(integrity["segmentHashAlg"], "GMAC");
    assert_eq!(integrity["segmentSizeDefault"], 2_097_152);
    assert_eq!(integrity["encryptedSegmentSizeDefault"], 2_097_180);
    let segments = integrity["segments"].as_array().expect("a list");
    assert_eq!(segments.len(), 1);
    assert_eq!(segments[0]["segmentSize"], 12);
    assert_eq!(segments[0]["encryptedSegmentSize"], 40);
    let hash = STANDARD
        .decode(segments[0]["hash"].as_str().expect("text"))
        .expect("base64");
    assert_eq!(
        hash.len(),
        16,
        "the tag of the segment, not a hexadecimal digest"
    );
}

#[test]
fn a_key_that_has_no_identifier_is_refused() {
    // Every object that the SDKs write has a `kid` (docs/interop-notes.md,
    // O21): the library writes none that lacks one.
    let bare = WrappingKey::from_pem(&RsaKas::shared().public_key_pem()).expect("a public key");
    assert_eq!(bare.kid(), None);

    for (what, key) in [("none", bare.clone()), ("an empty one", bare.with_kid(""))] {
        let options = EncryptOptions::new(KAS_URL, &key);

        match Tdf::encrypt(b"x", &options) {
            Err(Error::Encrypt(EncryptError::MissingKeyId)) => {}
            other => panic!("{what}: expected the key to be refused, got {other:?}"),
        }
    }
}

#[test]
fn the_archive_holds_the_payload_and_then_the_manifest() {
    let tdf = encrypt(b"hello, ztdf\n");
    let archive = tdf.to_bytes().expect("the archive is written");

    let entries = entries(&archive);
    let names: Vec<&str> = entries.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["0.payload", "0.manifest.json"]);
    // A 12 byte IV, 12 bytes of ciphertext and a 16 byte tag.
    assert_eq!(entries[0].1.len(), 40);
}

#[test]
fn every_segment_says_both_of_its_sizes() {
    // Go and Java cannot default a size the manifest leaves out (the suite's
    // `chunky` feature), so a segment of the default size says them too.
    let plaintext: Vec<u8> = (0..40_u8).collect();
    let tdf = encrypt_as(&plaintext, &[], 16, None).expect("the object is written");

    let manifest = manifest_json(&tdf);
    let integrity = &manifest["encryptionInformation"]["integrityInformation"];
    assert_eq!(integrity["segmentSizeDefault"], 16);
    assert_eq!(integrity["encryptedSegmentSizeDefault"], 44);
    let sizes: Vec<(u64, u64)> = integrity["segments"]
        .as_array()
        .expect("a list")
        .iter()
        .map(|segment| {
            (
                segment["segmentSize"].as_u64().expect("a size"),
                segment["encryptedSegmentSize"].as_u64().expect("a size"),
            )
        })
        .collect();
    assert_eq!(sizes, [(16, 44), (16, 44), (8, 36)]);
    assert_eq!(
        decrypt(&through_bytes(&tdf)).expect("it decrypts"),
        plaintext
    );
}

#[test]
fn a_plaintext_of_whole_segments_has_no_empty_segment_after_them() {
    // docs/interop-notes.md, O6: exactly one segment's worth makes one
    // segment, and one byte more makes a second that holds one byte.
    let whole = encrypt_as(&[7; 32], &[], 16, None).expect("the object is written");
    let one_more = encrypt_as(&[7; 33], &[], 16, None).expect("the object is written");

    let count = |tdf: &Tdf| {
        manifest_json(tdf)["encryptionInformation"]["integrityInformation"]["segments"]
            .as_array()
            .expect("a list")
            .len()
    };
    assert_eq!(count(&whole), 2);
    assert_eq!(count(&one_more), 3);
}

#[test]
fn an_empty_plaintext_is_one_segment_of_no_bytes() {
    // O6: the IV and the tag alone, 28 bytes.
    let tdf = encrypt(b"");

    let manifest = manifest_json(&tdf);
    let segments = &manifest["encryptionInformation"]["integrityInformation"]["segments"];
    assert_eq!(segments.as_array().expect("a list").len(), 1);
    assert_eq!(segments[0]["segmentSize"], 0);
    assert_eq!(segments[0]["encryptedSegmentSize"], 28);
    assert_eq!(decrypt(&through_bytes(&tdf)).expect("it decrypts"), b"");
}

#[test]
fn a_plaintext_of_several_default_segments_decrypts() {
    let plaintext: Vec<u8> = (0..(2 * TWO_MIB + 5)).map(|i| (i % 251) as u8).collect();
    let tdf = encrypt_as(&plaintext, &[], TWO_MIB, None).expect("the object is written");

    assert_eq!(
        decrypt(&through_bytes(&tdf)).expect("it decrypts"),
        plaintext
    );
}

#[test]
fn the_archive_is_written_into_a_buffer_of_its_own_size() {
    // A buffer that grows by doubling holds, once the object is written, up to
    // twice what the object takes. Where memory is never given back, as in
    // WebAssembly, the peak of the memory is what the buffers have held: with
    // the plaintext and the payload, five times the plaintext, where three are
    // needed.
    let plaintext = vec![0x5a_u8; 4 * TWO_MIB];
    let tdf = encrypt(&plaintext);

    let archive = tdf.to_bytes().expect("the archive is written");

    assert!(archive.len() > plaintext.len());
    let unused = archive.capacity() - archive.len();
    assert!(
        unused < archive.len() / 16,
        "the archive of {} bytes was written into a buffer of {} bytes",
        archive.len(),
        archive.capacity()
    );
}

#[test]
fn the_attributes_are_recorded_in_the_policy_in_the_order_given() {
    let attributes = [attribute("beta"), attribute("alpha")];
    let tdf = encrypt_as(b"x", &attributes, TWO_MIB, None).expect("the object is written");

    let manifest = manifest_json(&tdf);
    let policy = STANDARD
        .decode(
            manifest["encryptionInformation"]["policy"]
                .as_str()
                .expect("text"),
        )
        .expect("base64");
    let policy: Value = serde_json::from_slice(&policy).expect("JSON");
    // docs/interop-notes.md, O18: the entries hold the attribute and nothing
    // else, and both lists are lists, never null.
    assert_eq!(
        policy["body"],
        json!({
            "dataAttributes": [
                {"attribute": "https://example.test/attr/beta/value/yes"},
                {"attribute": "https://example.test/attr/alpha/value/yes"},
            ],
            "dissem": [],
        })
    );
    let uuid = policy["uuid"].as_str().expect("text");
    assert_eq!(uuid.len(), 36);
    assert_eq!(uuid.as_bytes()[14], b'4', "a version 4 uuid: {uuid}");
    assert!(
        matches!(uuid.as_bytes()[19], b'8' | b'9' | b'a' | b'b'),
        "the variant of RFC 4122: {uuid}"
    );
}

#[test]
fn an_object_without_attributes_has_empty_lists_in_its_policy() {
    let manifest = manifest_json(&encrypt(b"x"));

    let policy = STANDARD
        .decode(
            manifest["encryptionInformation"]["policy"]
                .as_str()
                .expect("text"),
        )
        .expect("base64");
    let policy: Value = serde_json::from_slice(&policy).expect("JSON");
    assert_eq!(policy["body"], json!({"dataAttributes": [], "dissem": []}));
}

#[test]
fn an_attribute_that_is_not_a_fully_qualified_name_is_refused() {
    for name in [
        "",
        "level",
        "https://example.test",
        "example.test/attr/level/value/secret",
        "http://example.test/attr/level/value/secret",
        "https://example.test/attr/level",
        "https://example.test/attr//value/secret",
        "https://example.test/attr/level/value/",
        "https://example.test/attr/level/value/se cret",
        "https://example.test/attr/level/value/secret/more",
        "https://example.test/attr/level/value/se\ncret",
        "https:///attr/level/value/secret",
    ] {
        match encrypt_as(b"x", &[name.to_owned()], TWO_MIB, None) {
            Err(Error::Encrypt(EncryptError::InvalidAttribute(found))) => {
                assert_eq!(found, name)
            }
            other => panic!("{name:?}: expected the attribute to be refused, got {other:?}"),
        }
    }
}

#[test]
fn a_segment_size_of_zero_is_refused() {
    match encrypt_as(b"x", &[], 0, None) {
        Err(Error::Encrypt(EncryptError::InvalidOption(reason))) => {
            assert!(reason.contains("segment size"), "{reason}")
        }
        other => panic!("expected the segment size to be refused, got {other:?}"),
    }
}

#[test]
fn a_segment_size_that_would_make_a_manifest_no_reader_takes_is_refused() {
    // One byte a segment: eight million segments, a manifest of a gigabyte,
    // when the library's own reader stops at 32 MiB.
    let plaintext = vec![0_u8; 8 * 1024 * 1024];

    match encrypt_as(&plaintext, &[], 1, None) {
        Err(Error::Encrypt(EncryptError::InvalidOption(reason))) => {
            assert!(reason.contains("segment size"), "{reason}")
        }
        other => panic!("expected the segment size to be refused, got {other:?}"),
    }
}

#[test]
fn a_kas_address_that_is_not_an_http_address_is_refused() {
    let key = kas_key();
    for url in ["", "kas.example.test", "ftp://kas.example.test", "https://"] {
        let options = EncryptOptions::new(url, &key);
        match Tdf::encrypt(b"x", &options) {
            Err(Error::Encrypt(EncryptError::InvalidOption(reason))) => {
                assert!(reason.contains("KAS address"), "{url:?}: {reason}")
            }
            other => panic!("{url:?}: expected the address to be refused, got {other:?}"),
        }
    }
}

#[test]
fn a_plaintext_of_more_than_2_gib_less_64_mib_is_refused_for_now() {
    // The longest plaintext that is written is 2 GiB less 64 MiB, which is
    // 2,080,374,784 bytes (README, "Encrypting an object"): the archive of a
    // longer one could hold a 32-bit size or offset of 2 GiB or more, which
    // readers that read it as signed take for negative. Streaming and ZIP64
    // from 2 GiB are linagora/dcs-onlyoffice#302's. The zeroes are mapped, not
    // touched: the refusal comes before anything reads them.
    const LIMIT: usize = 2 * 1024 * 1024 * 1024 - 64 * 1024 * 1024;
    assert_eq!(LIMIT, 2_080_374_784);
    let plaintext = vec![0_u8; LIMIT + 1];

    match encrypt_as(&plaintext, &[], TWO_MIB, None) {
        Err(Error::Encrypt(error @ EncryptError::TooLarge { limit })) => {
            assert_eq!(limit, LIMIT as u64);
            let said = error.to_string();
            assert!(said.contains("2080374784"), "{said}");
            assert!(said.contains("linagora/dcs-onlyoffice#302"), "{said}");
        }
        other => panic!("expected a refusal for the size, got {other:?}"),
    }
}

#[test]
fn the_same_random_source_gives_the_same_object() {
    let key = kas_key();
    let options = EncryptOptions::new(KAS_URL, &key);

    let written = |seed: &[u8]| {
        Tdf::encrypt_with_rng(&mut ScriptedRng::new(seed), b"hello, ztdf\n", &options)
            .expect("the object is written")
            .to_bytes()
            .expect("the archive is written")
    };

    assert_eq!(written(b"one"), written(b"one"));
    assert_ne!(written(b"one"), written(b"another"));
}

#[test]
fn an_object_that_was_wrapped_for_another_key_is_refused_by_the_kas() {
    let other = WrappingKey::from_pem(&key_fixture("rsa-2048.pub.pem"))
        .expect("a public key")
        .with_kid("r1");
    let options = EncryptOptions::new(KAS_URL, &other);
    let tdf = Tdf::encrypt(b"x", &options).expect("the object is written");

    match decrypt(&through_bytes(&tdf)) {
        Err(Error::Kas(ztdf::KasError::Refused { .. })) => {}
        other => panic!("expected the KAS to refuse a key it did not wrap, got {other:?}"),
    }
}

// What a key is, and how a caller names it.

/// What openssl computes for the keys of `tests/fixtures/keys`:
/// `openssl pkey -pubin -in KEY -outform DER | openssl dgst -sha256`.
const FINGERPRINTS: [(&str, &str); 3] = [
    (
        "rsa-2048.pub.pem",
        "0b7d8cfab33d9c650dcabf7a91be62bf77ef4eac1300be9283e8961fb8c0f4df",
    ),
    (
        "rsa-3072.pub.pem",
        "eb8987b00c99bfcfb086a82e0b36ba422a386dc05a5255951bc8852f7d0c65fb",
    ),
    (
        "rsa-4096.pub.pem",
        "e9c9eece6d3720739d7dcc1172ed5e5b50b6e12075e6aa3a2b6748d3f3352649",
    ),
];

#[test]
fn a_key_has_the_fingerprint_that_openssl_gives() {
    for (name, expected) in FINGERPRINTS {
        let key = WrappingKey::from_pem(&key_fixture(name)).expect("a public key");

        assert_eq!(key.fingerprint().to_string(), expected, "{name}");
    }
}

#[test]
fn a_certificate_and_a_public_key_of_the_same_key_are_the_same_wrapping_key() {
    // The KAS answers a certificate when it holds the key as one (the xtest
    // stack), and a bare public key when it does not (the interop stack): the
    // key is the same, and so is its fingerprint (docs/interop-notes.md, K12).
    let certificate = WrappingKey::from_pem(&key_fixture("rsa-2048.crt.pem")).expect("a key");
    let bare = WrappingKey::from_pem(&key_fixture("rsa-2048.pub.pem")).expect("a key");

    assert_eq!(certificate.fingerprint(), bare.fingerprint());
    assert_eq!(
        certificate.fingerprint().to_string(),
        "0b7d8cfab33d9c650dcabf7a91be62bf77ef4eac1300be9283e8961fb8c0f4df"
    );
}

#[test]
fn keys_of_2048_bits_or_more_are_taken_and_say_their_size() {
    for (name, bits) in [
        ("rsa-2048.pub.pem", 2048),
        ("rsa-3072.pub.pem", 3072),
        ("rsa-4096.pub.pem", 4096),
    ] {
        let key = WrappingKey::from_pem(&key_fixture(name))
            .expect("a public key")
            .with_kid("k1");
        assert_eq!(key.algorithm().to_string(), format!("rsa:{bits}"));

        let options = EncryptOptions::new(KAS_URL, &key);
        let tdf = Tdf::encrypt(b"x", &options).expect("the object is written");
        let manifest = manifest_json(&tdf);
        let wrapped = STANDARD
            .decode(
                manifest["encryptionInformation"]["keyAccess"][0]["wrappedKey"]
                    .as_str()
                    .expect("text"),
            )
            .expect("base64");
        assert_eq!(wrapped.len(), bits / 8, "{name}");
    }
}

#[test]
fn a_key_of_fewer_than_2048_bits_is_refused() {
    match WrappingKey::from_pem(&key_fixture("rsa-1024.pub.pem")) {
        Err(Error::Encrypt(EncryptError::UnsupportedKey(reason))) => {
            assert!(reason.contains("1024"), "{reason}");
            assert!(reason.contains("2048"), "{reason}");
        }
        other => panic!("expected the key to be refused, got {other:?}"),
    }
}

#[test]
fn what_is_not_a_public_key_or_a_certificate_is_refused() {
    let private_looking = "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n";
    let broken_certificate = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    let broken_key = "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
    for (what, text) in [
        ("an empty answer", ""),
        ("a word", "a public key"),
        ("a private key's label", private_looking),
        ("a certificate of no content", broken_certificate),
        ("a public key of no content", broken_key),
    ] {
        match WrappingKey::from_pem(text) {
            Err(Error::Encrypt(EncryptError::InvalidKey(_))) => {}
            other => panic!("{what}: expected an invalid key, got {other:?}"),
        }
    }
}

// What an object says without its key.

#[test]
fn what_needs_no_key_passes_for_an_object_that_was_written_and_is_not_authentication() {
    // Its refusals, of the sizes and of a segment's hash, are the ones that
    // `refusals.rs` pins: decrypting makes the same check first. What is left to
    // show is what the check cannot see: the ciphertext, which only the key
    // authenticates.
    let plaintext: Vec<u8> = (0..40_u8).collect();
    let tdf = encrypt_as(&plaintext, &[], 16, None).expect("the object is written");
    tdf.check_without_key()
        .expect("an object that was written passes");

    let archive = tdf.to_bytes().expect("the archive is written");
    let parts = entries(&archive);
    let manifest = &parts
        .iter()
        .find(|(name, _)| name == "0.manifest.json")
        .expect("a manifest")
        .1;
    let payload = &parts
        .iter()
        .find(|(name, _)| name == "0.payload")
        .expect("a payload")
        .1;

    // A byte of the first segment's ciphertext, after its 12 byte IV.
    let mut changed = payload.clone();
    changed[12] ^= 1;
    let repacked = support::zip_of(&[("0.payload", &changed), ("0.manifest.json", manifest)]);
    Tdf::parse(&repacked)
        .expect("an archive")
        .check_without_key()
        .expect("a changed ciphertext is not seen without the key");
}

// Elliptic curve keys.

fn ec_key(kas: &support::EcKas) -> WrappingKey {
    WrappingKey::from_pem(&kas.public_key_pem())
        .expect("a public key")
        .with_kid("e1")
}

fn decrypt_through(tdf: &Tdf, kas: &support::EcKas) -> Result<Vec<u8>, Error> {
    pollster::block_on(tdf.decrypt(kas))
}

#[test]
fn an_object_wrapped_for_an_elliptic_curve_key_decrypts_through_a_kas_that_holds_it() {
    for kas in [support::EcKas::p256(), support::EcKas::p384()] {
        let key = ec_key(kas);
        let attributes = [attribute("alpha")];
        let mut options = EncryptOptions::new(KAS_URL, &key);
        options.attributes = &attributes;
        options.segment_size = 16;
        let plaintext: Vec<u8> = (0..40_u8).collect();

        let tdf = Tdf::encrypt(&plaintext, &options).expect("the object is written");

        assert_eq!(
            decrypt_through(&through_bytes(&tdf), kas).expect("the object decrypts"),
            plaintext,
            "{}",
            key.algorithm()
        );
    }
}

#[test]
fn the_key_access_object_of_an_elliptic_curve_object_says_what_the_sdks_agree_on() {
    // docs/interop-notes.md, O22: the type, the ephemeral key as a PEM public
    // key, a wrapped key of 60 bytes (a nonce, the key and the tag), and the
    // fields that the RSA objects have.
    for (kas, spki_len) in [(support::EcKas::p256(), 91), (support::EcKas::p384(), 120)] {
        let key = ec_key(kas);
        let options = EncryptOptions::new(KAS_URL, &key);
        let manifest = manifest_json(&Tdf::encrypt(b"x", &options).expect("the object is written"));

        let key_access = manifest["encryptionInformation"]["keyAccess"][0]
            .as_object()
            .expect("an object");
        let mut names: Vec<&str> = key_access.keys().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "ephemeralPublicKey",
                "kid",
                "policyBinding",
                "protocol",
                "schemaVersion",
                "type",
                "url",
                "wrappedKey"
            ]
        );
        assert_eq!(key_access["type"], "ec-wrapped");
        assert_eq!(key_access["kid"], "e1");
        let wrapped = STANDARD
            .decode(key_access["wrappedKey"].as_str().expect("text"))
            .expect("base64");
        assert_eq!(wrapped.len(), 60);

        let pem = key_access["ephemeralPublicKey"].as_str().expect("text");
        let lines: Vec<&str> = pem.lines().collect();
        assert_eq!(lines.first(), Some(&"-----BEGIN PUBLIC KEY-----"));
        assert_eq!(lines.last(), Some(&"-----END PUBLIC KEY-----"));
        assert!(
            pem.ends_with("-----END PUBLIC KEY-----\n"),
            "a final newline"
        );
        assert!(
            lines[1..lines.len() - 1]
                .iter()
                .all(|line| line.len() <= 64)
        );
        let der = STANDARD
            .decode(lines[1..lines.len() - 1].concat())
            .expect("base64");
        assert_eq!(
            der.len(),
            spki_len,
            "an uncompressed point in a SubjectPublicKeyInfo"
        );
    }
}

#[test]
fn an_elliptic_curve_key_is_taken_as_a_public_key_or_a_certificate_and_says_its_curve() {
    // What openssl computes: `openssl pkey -pubin -in KEY -outform DER |
    // openssl dgst -sha256`, for a certificate through `openssl x509 -pubkey`.
    for (key, certificate, curve, fingerprint) in [
        (
            "ec-p256.pub.pem",
            "ec-p256.crt.pem",
            "ec:secp256r1",
            "e096cc4202c33546d510f304ce822364b628f1ce85f1257a0672011dc454d9e7",
        ),
        (
            "ec-p384.pub.pem",
            "ec-p384.crt.pem",
            "ec:secp384r1",
            "e6f9255473eabfa973fb2e8fea36e1b98dcf7694452093b35499e1f164053ea1",
        ),
    ] {
        let bare = WrappingKey::from_pem(&key_fixture(key)).expect("a public key");
        let held = WrappingKey::from_pem(&key_fixture(certificate)).expect("a certificate");

        assert_eq!(bare.algorithm().to_string(), curve);
        assert_eq!(held.algorithm().to_string(), curve);
        assert_eq!(bare.fingerprint().to_string(), fingerprint, "{key}");
        assert_eq!(held.fingerprint(), bare.fingerprint(), "{certificate}");
    }
}

#[test]
fn a_curve_that_objects_are_not_wrapped_for_is_refused_and_named() {
    for (name, said) in [
        ("ec-p521.pub.pem", "secp521r1"),
        ("ec-secp256k1.pub.pem", "1.3.132.0.10"),
    ] {
        match WrappingKey::from_pem(&key_fixture(name)) {
            Err(Error::Encrypt(EncryptError::UnsupportedKey(reason))) => {
                assert!(reason.contains(said), "{name}: {reason}")
            }
            other => panic!("{name}: expected the curve to be refused, got {other:?}"),
        }
    }
}

/// The bytes that the writer draws before the ephemeral key: the payload key
/// (32) and the policy's uuid (16), in the order that the top of `encrypt.rs`
/// fixes.
const BEFORE_THE_EPHEMERAL_KEY: usize = 32 + 16;

#[test]
fn an_ephemeral_key_that_is_no_key_is_drawn_again() {
    // No private key is zero. 96 bytes of zeros are three draws on P-256 and two
    // on P-384, and then the stream gives a key.
    for kas in [support::EcKas::p256(), support::EcKas::p384()] {
        let key = ec_key(kas);
        let options = EncryptOptions::new(KAS_URL, &key);
        let mut rng =
            ScriptedRng::new(b"a source that stalls").with_zeros(BEFORE_THE_EPHEMERAL_KEY, 96);

        let tdf = Tdf::encrypt_with_rng(&mut rng, b"hello, ztdf\n", &options)
            .expect("the object is written");

        assert_eq!(
            decrypt_through(&through_bytes(&tdf), kas).expect("the object decrypts"),
            b"hello, ztdf\n",
            "{}",
            key.algorithm()
        );
    }
}

#[test]
fn a_source_that_gives_no_ephemeral_key_is_an_error_and_not_a_weak_key() {
    for kas in [support::EcKas::p256(), support::EcKas::p384()] {
        let key = ec_key(kas);
        let options = EncryptOptions::new(KAS_URL, &key);
        let mut rng =
            ScriptedRng::new(b"a dead source").with_zeros(BEFORE_THE_EPHEMERAL_KEY, usize::MAX / 2);

        match Tdf::encrypt_with_rng(&mut rng, b"x", &options) {
            Err(Error::Encrypt(EncryptError::Random(_))) => {}
            other => panic!(
                "{}: expected an error for a source that gives only zeros, got {other:?}",
                key.algorithm()
            ),
        }
    }
}

#[test]
fn an_object_wrapped_for_another_elliptic_curve_key_is_refused_by_the_kas() {
    let other = WrappingKey::from_pem(&key_fixture("ec-p256.pub.pem"))
        .expect("a public key")
        .with_kid("e1");
    let options = EncryptOptions::new(KAS_URL, &other);
    let tdf = Tdf::encrypt(b"x", &options).expect("the object is written");

    match decrypt_through(&through_bytes(&tdf), support::EcKas::p256()) {
        Err(Error::Kas(ztdf::KasError::Refused { .. })) => {}
        other => panic!("expected the KAS to refuse a key it did not wrap, got {other:?}"),
    }
}
