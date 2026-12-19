//! Objects that must be refused, and why: a table of changes to the objects
//! that otdfctl wrote. Each row changes one thing, and names the refusal that
//! must follow. A refusal for another reason does not count: a row can only
//! pass because of the check it is about.

mod support;

use rawzip::CompressionMethod;
use serde_json::Value;
use support::{TestKas, base64, base64_of_text, edit, entries, fixture, zip_of, zip_with};
use ztdf::{Error, Integrity, Tdf, Unsupported};

/// The refusal that a row expects.
#[derive(Debug)]
enum Expect {
    Archive,
    Manifest,
    Unsupported(Unsupported),
    Integrity(Integrity),
    KasRefused,
}

impl Expect {
    fn met_by(&self, error: &Error) -> bool {
        match (self, error) {
            (Self::Archive, Error::Archive(_)) | (Self::Manifest, Error::Manifest(_)) => true,
            (Self::Unsupported(expected), Error::Unsupported(found)) => expected == found,
            (Self::Integrity(expected), Error::Integrity(found)) => expected == found,
            (Self::KasRefused, Error::Kas(ztdf::KasError::Refused { .. })) => true,
            _ => false,
        }
    }
}

struct Row {
    name: &'static str,
    object: Vec<u8>,
    expect: Expect,
    /// Words that the error's text must carry.
    says: &'static [&'static str],
}

fn row(name: &'static str, object: Vec<u8>, expect: Expect) -> Row {
    Row {
        name,
        object,
        expect,
        says: &[],
    }
}

impl Row {
    /// The refusal must also carry these words, as written. OpenTDF's
    /// cross-SDK suite looks for them in what a reader prints for a tampered
    /// or malformed object (docs/interop-notes.md, S1 to S4), so a row that
    /// says them keeps the wording from drifting away from what the suite reads.
    fn says(mut self, words: &'static [&'static str]) -> Self {
        self.says = words;
        self
    }
}

/// Why `object` is refused, or `None` if it is decrypted.
fn refusal(object: &[u8]) -> Option<Error> {
    match Tdf::parse(object) {
        Err(error) => Some(error),
        Ok(tdf) => pollster::block_on(tdf.decrypt(&TestKas::new())).err(),
    }
}

fn encryption(manifest: &mut Value) -> &mut Value {
    &mut manifest["encryptionInformation"]
}

fn key_access(manifest: &mut Value) -> &mut Value {
    &mut manifest["encryptionInformation"]["keyAccess"][0]
}

fn integrity(manifest: &mut Value) -> &mut Value {
    &mut manifest["encryptionInformation"]["integrityInformation"]
}

/// A hash, or a signature, that is well formed and wrong.
fn zeros(len: usize) -> Value {
    Value::String(base64(&vec![0; len]))
}

fn changed_objects() -> Vec<Row> {
    vec![
        row(
            "the policy is widened",
            edit("hello.tdf", |manifest, _| {
                let policy = encryption(manifest)["policy"].as_str().expect("a policy");
                let json = String::from_utf8(base64_decode(policy)).expect("the policy is JSON");
                let widened =
                    json.replace(r#""dissem":null"#, r#""dissem":["mallory@example.test"]"#);
                assert_ne!(json, widened, "the fixture's policy has no dissem to widen");
                encryption(manifest)["policy"] = Value::String(base64_of_text(&widened));
            }),
            Expect::Integrity(Integrity::PolicyBinding),
        ),
        row(
            "the policy binding is another value",
            edit("hello.tdf", |manifest, _| {
                key_access(manifest)["policyBinding"]["hash"] =
                    Value::String(base64_of_text(&"0".repeat(64)));
            }),
            Expect::Integrity(Integrity::PolicyBinding),
        ),
        row(
            "the policy binding is raw bytes, not hexadecimal digits",
            edit("hello.tdf", |manifest, _| {
                key_access(manifest)["policyBinding"]["hash"] = zeros(32);
            }),
            Expect::Integrity(Integrity::PolicyBinding),
        ),
        row(
            "a segment's hash is another value",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["segments"][0]["hash"] = zeros(16);
            }),
            Expect::Integrity(Integrity::SegmentHash { index: 0 }),
        )
        .says(&["signature"]),
        row(
            "the hash of the second segment is another value",
            edit("two-segments.tdf", |manifest, _| {
                integrity(manifest)["segments"][1]["hash"] = zeros(16);
            }),
            Expect::Integrity(Integrity::SegmentHash { index: 1 }),
        ),
        row(
            "the tag that ends a segment is changed",
            edit("hello.tdf", |_, payload| {
                *payload.last_mut().expect("a payload") ^= 1;
            }),
            Expect::Integrity(Integrity::SegmentHash { index: 0 }),
        )
        .says(&["segment", "signature"]),
        row(
            "the ciphertext of a segment is changed",
            edit("hello.tdf", |_, payload| {
                payload[15] ^= 1;
            }),
            Expect::Integrity(Integrity::Segment { index: 0 }),
        ),
        row(
            "the IV of a segment is changed",
            edit("hello.tdf", |_, payload| {
                payload[0] ^= 1;
            }),
            Expect::Integrity(Integrity::Segment { index: 0 }),
        ),
        row(
            "the root signature is another value",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["rootSignature"]["sig"] = zeros(32);
            }),
            Expect::Integrity(Integrity::RootSignature),
        )
        .says(&["root", "signature"]),
        row(
            "the segments are listed in another order",
            edit("two-segments.tdf", |manifest, _| {
                let segments = integrity(manifest)["segments"]
                    .as_array_mut()
                    .expect("segments");
                segments.swap(0, 1);
            }),
            Expect::Integrity(Integrity::SegmentHash { index: 0 }),
        ),
        row(
            "the last segment is cut off the payload",
            edit("two-segments.tdf", |_, payload| {
                payload.truncate(payload.len() - 29);
            }),
            Expect::Integrity(Integrity::SegmentSizes),
        ),
        row(
            "bytes follow the last segment",
            edit("hello.tdf", |_, payload| {
                payload.push(0);
            }),
            Expect::Integrity(Integrity::SegmentSizes),
        ),
        row(
            "a segment's plaintext size does not match its encrypted size",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["segments"][0]["segmentSize"] = Value::from(13);
            }),
            Expect::Integrity(Integrity::SegmentSizes),
        )
        .says(&["integrity"]),
        row(
            "a segment's encrypted size is one byte short",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["segments"][0]["encryptedSegmentSize"] = Value::from(39);
            }),
            Expect::Integrity(Integrity::SegmentSizes),
        )
        .says(&["integrity"]),
        row(
            "a segment that the payload does not have is listed",
            edit("two-segments.tdf", |manifest, _| {
                let segments = integrity(manifest)["segments"]
                    .as_array_mut()
                    .expect("segments");
                let last = segments.last().expect("a segment").clone();
                segments.push(last);
            }),
            Expect::Integrity(Integrity::SegmentSizes),
        ),
        row(
            "a segment of the payload is not listed",
            edit("two-segments.tdf", |manifest, _| {
                let segments = integrity(manifest)["segments"]
                    .as_array_mut()
                    .expect("segments");
                segments.pop();
            }),
            Expect::Integrity(Integrity::SegmentSizes),
        ),
        row(
            "the wrapped key is changed, so that the KAS cannot unwrap it",
            edit("hello.tdf", |manifest, _| {
                key_access(manifest)["wrappedKey"] = zeros(256);
            }),
            Expect::KasRefused,
        ),
    ]
}

/// The two entries of a fixture: its payload and its manifest.
fn parts(name: &str) -> (Vec<u8>, Vec<u8>) {
    let mut payload = None;
    let mut manifest = None;
    for (entry, data) in entries(&fixture(name)) {
        match entry.as_str() {
            "0.payload" => payload = Some(data),
            "0.manifest.json" => manifest = Some(data),
            other => panic!("unexpected entry {other}"),
        }
    }
    (payload.expect("a payload"), manifest.expect("a manifest"))
}

fn damaged_archives() -> Vec<Row> {
    let (payload, manifest) = parts("hello.tdf");
    let whole = fixture("hello.tdf");
    vec![
        row(
            "the bytes are not an archive",
            b"this is not a Zip archive".to_vec(),
            Expect::Archive,
        ),
        row(
            "the archive is cut short",
            whole[..whole.len() - 20].to_vec(),
            Expect::Archive,
        ),
        row(
            "a byte of the payload is changed inside the archive, whose CRC says so",
            {
                // The payload's data follows its local header: 30 bytes and the
                // name, `0.payload`.
                let mut archive = whole.clone();
                archive[30 + 9 + 15] ^= 1;
                archive
            },
            Expect::Archive,
        ),
        row(
            "the archive has no manifest",
            zip_of(&[("0.payload", &payload)]),
            Expect::Archive,
        ),
        row(
            "the archive has no payload",
            zip_of(&[("0.manifest.json", &manifest)]),
            Expect::Archive,
        ),
        row(
            "the manifest is there twice",
            zip_of(&[
                ("0.payload", &payload),
                ("0.manifest.json", &manifest),
                ("0.manifest.json", &manifest),
            ]),
            Expect::Archive,
        ),
        row(
            "both of the manifest's names are there",
            zip_of(&[
                ("0.payload", &payload),
                ("0.manifest.json", &manifest),
                ("manifest.json", &manifest),
            ]),
            Expect::Archive,
        ),
        row(
            "the entries are compressed",
            zip_with(
                &[("0.payload", &payload), ("0.manifest.json", &manifest)],
                CompressionMethod::DEFLATE,
            ),
            Expect::Archive,
        ),
        row(
            "the manifest names a payload that the archive does not have",
            edit("hello.tdf", |manifest, _| {
                manifest["payload"]["url"] = Value::String("1.payload".into());
            }),
            Expect::Archive,
        ),
    ]
}

fn damaged_manifests() -> Vec<Row> {
    let (payload, _) = parts("hello.tdf");
    vec![
        row(
            "the manifest is not JSON",
            zip_of(&[("0.payload", &payload), ("0.manifest.json", b"{ not json")]),
            Expect::Manifest,
        ),
        row(
            "the manifest has no encryption information",
            edit("hello.tdf", |manifest, _| {
                manifest
                    .as_object_mut()
                    .expect("an object")
                    .remove("encryptionInformation");
            }),
            Expect::Manifest,
        ),
        row(
            "the manifest has no key access object",
            edit("hello.tdf", |manifest, _| {
                encryption(manifest)["keyAccess"] = Value::Array(Vec::new());
            }),
            Expect::Manifest,
        )
        .says(&["no key access objects"]),
        row(
            // It is the malformed manifest that is reported, not the
            // assertion, which this version could not read either.
            "the manifest has no key access object, and an assertion",
            edit("hello.tdf", |manifest, _| {
                encryption(manifest)["keyAccess"] = Value::Array(Vec::new());
                manifest["assertions"] = serde_json::json!([{
                    "id": "classification",
                    "type": "handling",
                    "scope": "tdo",
                    "appliesToState": "encrypted",
                    "statement": {"format": "string", "schema": "urn:x", "value": "SECRET"},
                    "binding": {"method": "jws", "signature": "a.b.c"},
                }]);
            }),
            Expect::Manifest,
        )
        .says(&["no key access objects"]),
        row(
            "a segment's size is negative",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["segments"][0]["segmentSize"] = Value::from(-1);
            }),
            Expect::Manifest,
        ),
        row(
            "a segment's hash is not base64",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["segments"][0]["hash"] = Value::String("not base64!".into());
            }),
            Expect::Manifest,
        ),
    ]
}

fn unsupported_objects() -> Vec<Row> {
    fn unsupported(field: &'static str, found: &str) -> Expect {
        Expect::Unsupported(Unsupported::Value {
            field,
            found: found.into(),
        })
    }
    vec![
        row(
            "an object written for TDF 4.2.2, with hex-encoded signatures",
            fixture("legacy-4.2.2.tdf"),
            Expect::Unsupported(Unsupported::SchemaVersion(None)),
        ),
        row(
            "the manifest has no schema version",
            edit("hello.tdf", |manifest, _| {
                manifest
                    .as_object_mut()
                    .expect("an object")
                    .remove("schemaVersion");
            }),
            Expect::Unsupported(Unsupported::SchemaVersion(None)),
        ),
        row(
            "the schema version is a later one",
            edit("hello.tdf", |manifest, _| {
                manifest["schemaVersion"] = Value::String("4.4.0".into());
            }),
            Expect::Unsupported(Unsupported::SchemaVersion(Some("4.4.0".into()))),
        ),
        row(
            "the key is wrapped for an EC key",
            edit("hello.tdf", |manifest, _| {
                key_access(manifest)["type"] = Value::String("ec-wrapped".into());
            }),
            Expect::Unsupported(Unsupported::KeyAccessType("ec-wrapped".into())),
        ),
        row(
            "the key is wrapped for a hybrid key",
            edit("hello.tdf", |manifest, _| {
                key_access(manifest)["type"] = Value::String("hybrid-wrapped".into());
            }),
            Expect::Unsupported(Unsupported::KeyAccessType("hybrid-wrapped".into())),
        ),
        row(
            "the key is split between two KAS",
            edit("hello.tdf", |manifest, _| {
                let first = key_access(manifest).clone();
                let mut second = first.clone();
                second["sid"] = Value::String("second-share".into());
                encryption(manifest)["keyAccess"] = Value::Array(vec![first, second]);
            }),
            Expect::Unsupported(Unsupported::KeySplit),
        ),
        row(
            "the object carries an assertion",
            fixture("with-assertion.tdf"),
            Expect::Unsupported(Unsupported::Assertions),
        ),
        row(
            "the cipher is not AES-256-GCM",
            edit("hello.tdf", |manifest, _| {
                encryption(manifest)["method"]["algorithm"] = Value::String("AES-128-GCM".into());
            }),
            unsupported("method.algorithm", "AES-128-GCM"),
        ),
        row(
            "the segments' hashes are not GMAC",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["segmentHashAlg"] = Value::String("HS256".into());
            }),
            unsupported("integrityInformation.segmentHashAlg", "HS256"),
        ),
        row(
            "the policy binding is not HS256",
            edit("hello.tdf", |manifest, _| {
                key_access(manifest)["policyBinding"]["alg"] = Value::String("HS512".into());
            }),
            unsupported("policyBinding.alg", "HS512"),
        ),
        row(
            "the root signature is not HS256",
            edit("hello.tdf", |manifest, _| {
                integrity(manifest)["rootSignature"]["alg"] = Value::String("RS256".into());
            }),
            unsupported("rootSignature.alg", "RS256"),
        ),
        row(
            "the method gives an IV, which the segments carry themselves",
            edit("hello.tdf", |manifest, _| {
                encryption(manifest)["method"]["iv"] = Value::String(base64(&[0; 12]));
            }),
            unsupported("method.iv", &base64(&[0; 12])),
        ),
        row(
            "the payload is not streamable",
            edit("hello.tdf", |manifest, _| {
                encryption(manifest)["method"]["isStreamable"] = Value::Bool(false);
            }),
            unsupported("method.isStreamable", "false"),
        ),
        row(
            "the payload is not encrypted",
            edit("hello.tdf", |manifest, _| {
                manifest["payload"]["isEncrypted"] = Value::Bool(false);
            }),
            unsupported("payload.isEncrypted", "false"),
        ),
        row(
            "the payload is packed another way",
            edit("hello.tdf", |manifest, _| {
                manifest["payload"]["protocol"] = Value::String("zipstream".into());
            }),
            unsupported("payload.protocol", "zipstream"),
        ),
        row(
            "the payload is not an entry of the archive",
            edit("hello.tdf", |manifest, _| {
                manifest["payload"]["type"] = Value::String("remote".into());
            }),
            unsupported("payload.type", "remote"),
        ),
        row(
            "the key is not managed as a split",
            edit("hello.tdf", |manifest, _| {
                encryption(manifest)["type"] = Value::String("shamir".into());
            }),
            unsupported("encryptionInformation.type", "shamir"),
        ),
        row(
            "the KAS speaks another protocol",
            edit("hello.tdf", |manifest, _| {
                key_access(manifest)["protocol"] = Value::String("other".into());
            }),
            unsupported("keyAccess.protocol", "other"),
        ),
    ]
}

fn base64_decode(text: &str) -> Vec<u8> {
    use base64::Engine as _;
    base64::engine::general_purpose::STANDARD
        .decode(text)
        .expect("base64")
}

#[test]
fn refuses_an_object_that_was_changed() {
    let mut wrong = Vec::new();
    let rows = changed_objects()
        .into_iter()
        .chain(damaged_archives())
        .chain(damaged_manifests())
        .chain(unsupported_objects());
    for row in rows {
        match refusal(&row.object) {
            None => wrong.push(format!("{}: the object was decrypted", row.name)),
            Some(error) if !row.expect.met_by(&error) => wrong.push(format!(
                "{}: refused as {error:?}, expected {:?}",
                row.name, row.expect
            )),
            Some(error) => {
                let text = error.to_string();
                for word in row.says {
                    if !text.contains(word) {
                        wrong.push(format!(
                            "{}: the refusal does not say {word:?}: {text}",
                            row.name
                        ));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "\n{}", wrong.join("\n"));
}

#[test]
fn still_decrypts_the_object_the_rows_start_from() {
    // The rows change one thing of an object that decrypts, packed again: if
    // that object stopped decrypting, every row would pass for the wrong
    // reason.
    for name in ["hello.tdf", "two-segments.tdf"] {
        let repacked = edit(name, |_, _| {});
        assert!(
            refusal(&repacked).is_none(),
            "{name}, packed again, is refused"
        );
    }
}
