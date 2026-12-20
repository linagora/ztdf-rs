//! Objects that must be refused, and why: a table of changes to the objects
//! that otdfctl wrote. Each row changes one thing, and names the refusal that
//! must follow. A refusal for another reason does not count: a row can only
//! pass because of the check it is about.

mod support;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rawzip::CompressionMethod;
use serde_json::Value;
use support::{
    TestKas, aggregate_hash, assertion_hash, base64, base64_of_text, bound, content_key_of, edit,
    entries, fixture, jws, manifest_of, system_metadata_assertion, zip_of, zip_with,
};
use ztdf::{Error, Integrity, Tdf, Unsupported};

/// The refusal that a row expects.
#[derive(Debug)]
enum Expect {
    Archive,
    Manifest,
    /// A manifest refused for its field of this name, which the refusal names.
    /// It is the manifest's own words, not the suite's, that the row looks for.
    ManifestAbout(&'static str),
    Unsupported(Unsupported),
    Integrity(Integrity),
    KasRefused,
}

impl Expect {
    fn met_by(&self, error: &Error) -> bool {
        match (self, error) {
            (Self::Archive, Error::Archive(_)) | (Self::Manifest, Error::Manifest(_)) => true,
            (Self::ManifestAbout(field), Error::Manifest(reason)) => reason.contains(field),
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
    /// or malformed object (docs/interop-notes.md, S1 to S5), so a row that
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

/// Changes the bytes that the base64 text of `value` encodes, with `change`, and
/// encodes them again. Rows use it for a hash or a signature that is the right
/// one with a byte taken off or added, which a comparison that stops at the end
/// of the shorter of two values takes for the right one.
fn change_decoded(value: &mut Value, change: impl FnOnce(&mut Vec<u8>)) {
    let mut bytes = base64_decode(value.as_str().expect("base64 text"));
    change(&mut bytes);
    *value = Value::String(base64(&bytes));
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
        // Each of the three comparisons that the key decides, of the binding, of
        // the segments' hashes and of the root signature, is of the whole value:
        // the right one cut short, or lengthened, is not the right one.
        row(
            "the policy binding is the right one without its last digit",
            edit("hello.tdf", |manifest, _| {
                change_decoded(
                    &mut key_access(manifest)["policyBinding"]["hash"],
                    |bytes| {
                        bytes.pop();
                    },
                );
            }),
            Expect::Integrity(Integrity::PolicyBinding),
        ),
        row(
            "the policy binding is the right one and a digit more",
            edit("hello.tdf", |manifest, _| {
                change_decoded(
                    &mut key_access(manifest)["policyBinding"]["hash"],
                    |bytes| {
                        bytes.push(b'0');
                    },
                );
            }),
            Expect::Integrity(Integrity::PolicyBinding),
        ),
        row(
            "a segment's hash is the right one without its last byte",
            edit("hello.tdf", |manifest, _| {
                change_decoded(&mut integrity(manifest)["segments"][0]["hash"], |bytes| {
                    bytes.pop();
                });
            }),
            Expect::Integrity(Integrity::SegmentHash { index: 0 }),
        ),
        row(
            "a segment's hash is the right one and a byte more",
            edit("hello.tdf", |manifest, _| {
                change_decoded(&mut integrity(manifest)["segments"][0]["hash"], |bytes| {
                    bytes.push(0);
                });
            }),
            Expect::Integrity(Integrity::SegmentHash { index: 0 }),
        ),
        row(
            "the root signature is the right one without its last byte",
            edit("hello.tdf", |manifest, _| {
                change_decoded(&mut integrity(manifest)["rootSignature"]["sig"], |bytes| {
                    bytes.pop();
                });
            }),
            Expect::Integrity(Integrity::RootSignature),
        ),
        row(
            "the root signature is the right one and a byte more",
            edit("hello.tdf", |manifest, _| {
                change_decoded(&mut integrity(manifest)["rootSignature"]["sig"], |bytes| {
                    bytes.push(0);
                });
            }),
            Expect::Integrity(Integrity::RootSignature),
        ),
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
        )
        .says(&["not a TDF archive:"]),
        row(
            "the archive is cut short",
            whole[..whole.len() - 20].to_vec(),
            Expect::Archive,
        )
        .says(&["not a TDF archive:"]),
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
            "the key is wrapped for an EC key, and the ephemeral key is gone",
            edit("hello-ec.tdf", |manifest, _| {
                key_access(manifest)
                    .as_object_mut()
                    .expect("a key access object")
                    .remove("ephemeralPublicKey");
            }),
            Expect::ManifestAbout("ephemeralPublicKey"),
        ),
        row(
            "the key is wrapped for an EC key, and the ephemeral key is empty",
            edit("hello-ec.tdf", |manifest, _| {
                key_access(manifest)["ephemeralPublicKey"] = Value::String(String::new());
            }),
            Expect::ManifestAbout("ephemeralPublicKey"),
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
            "the object carries the system metadata of the Java SDK, and an assertion with it",
            edit("with-assertion.tdf", |manifest, _| {
                manifest["assertions"]
                    .as_array_mut()
                    .expect("assertions")
                    .push(system_metadata_assertion());
            }),
            Expect::Unsupported(Unsupported::Assertions),
        ),
        row(
            "an assertion has the id of the system metadata, and is a handling assertion",
            edit("hello.tdf", |manifest, _| {
                let mut assertion = system_metadata_assertion();
                assertion["type"] = Value::String("handling".into());
                manifest["assertions"] = Value::Array(vec![assertion]);
            }),
            Expect::Unsupported(Unsupported::Assertions),
        ),
        row(
            "an assertion has the type of the system metadata, and another statement",
            edit("hello.tdf", |manifest, _| {
                let mut assertion = system_metadata_assertion();
                assertion["statement"]["schema"] = Value::String("urn:nato:stanag:5636".into());
                manifest["assertions"] = Value::Array(vec![assertion]);
            }),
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

/// The refusal of the system metadata whose binding does not hold.
fn unbound() -> Expect {
    Expect::Integrity(Integrity::AssertionBinding {
        id: "system-metadata".into(),
    })
}

/// The claims of a binding of the Java SDK's kind: that its signature covers
/// `covered`, and that the hash of the assertion is `claimed`.
fn claims_of(covered: &[u8], claimed: &str) -> String {
    format!(
        r#"{{"assertionSig":"{}","assertionHash":"{claimed}"}}"#,
        base64(covered)
    )
}

/// What the binding of an assertion whose hash is `hash` covers, when it is
/// bound to segments whose hashes are `aggregate`: those, then its own.
fn covered_by(aggregate: &[u8], hash: &str) -> Vec<u8> {
    [aggregate, &support::hex_decode(hash)].concat()
}

/// The claims of a binding of the Java SDK's kind, for the assertion whose
/// hash is `hash`, bound to segments whose hashes are `aggregate`.
fn claims(aggregate: &[u8], hash: &str) -> String {
    claims_of(&covered_by(aggregate, hash), hash)
}

/// As `claims`, with `claimed` as the hash that is claimed for the assertion,
/// and the real hash in the signature that covers the segments.
fn claims_with(aggregate: &[u8], hash: &str, claimed: &str) -> String {
    claims_of(&covered_by(aggregate, hash), claimed)
}

const HS256: &str = r#"{"alg":"HS256"}"#;

/// `hello.tdf` with the system metadata, whose binding is the JWS that `make`
/// gives from the object's key, the hashes of its segments and the hash of the
/// assertion: what the Java SDK would write, or something that it would not.
fn with_binding(make: impl FnOnce(&[u8], &[u8], &str) -> String) -> Vec<u8> {
    edit("hello.tdf", |manifest, _| {
        let key = content_key_of(manifest);
        let aggregate = aggregate_hash(manifest);
        let mut assertion = system_metadata_assertion();
        let hash = assertion_hash(&assertion);
        assertion["binding"]["signature"] = Value::String(make(&key, &aggregate, &hash));
        manifest["assertions"] = Value::Array(vec![assertion]);
    })
}

/// `hello.tdf` with the system metadata, bound with the right key to claims
/// that cover what they should, with `change` made to it.
fn with_covered_changed(change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    with_binding(|key, aggregate, hash| {
        let mut covered = covered_by(aggregate, hash);
        change(&mut covered);
        jws(key, HS256, &claims_of(&covered, hash))
    })
}

/// The Java SDK's fixture with the binding of its system metadata changed by `change`.
fn java_with_binding(change: impl FnOnce(&mut Value)) -> Vec<u8> {
    edit("java-sdk.tdf", |manifest, _| {
        change(&mut manifest["assertions"][0]["binding"]);
    })
}

/// The Java SDK's fixture with the bytes of the signature of its binding, which
/// the last part of the token encodes, changed by `change`.
fn java_with_signature_changed(change: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    java_with_binding(|binding| {
        let token = binding["signature"].as_str().expect("a signature");
        let (signing_input, mac) = token.rsplit_once('.').expect("a compact JWS");
        let mut mac = URL_SAFE_NO_PAD.decode(mac).expect("base64url");
        change(&mut mac);
        binding["signature"] =
            Value::String(format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(mac)));
    })
}

/// The system metadata of the Java SDK is read when its binding holds, and
/// refused when it does not, whatever way it does not: changed after it was
/// bound, bound to another object, or signed another way.
fn bound_assertions() -> Vec<Row> {
    let hs256 = |key: &[u8], claims: &str| jws(key, HS256, claims);
    vec![
        row(
            "the statement of the system metadata is changed after the Java SDK wrote it",
            edit("java-sdk.tdf", |manifest, _| {
                manifest["assertions"][0]["statement"]["value"] =
                    Value::String(r#"{"sdk_version":"Java-9.9.9"}"#.into());
            }),
            unbound(),
        ),
        row(
            "the signature of the binding is changed",
            java_with_binding(|binding| {
                let token = binding["signature"].as_str().expect("a signature");
                let (signing_input, mac) = token.rsplit_once('.').expect("a compact JWS");
                // Not its last character, which holds bits that base64 leaves out.
                let first = if mac.starts_with('A') { "B" } else { "A" };
                binding["signature"] =
                    Value::String(format!("{signing_input}.{first}{}", &mac[1..]));
            }),
            unbound(),
        ),
        row(
            "the signature of the binding is the right one without its last byte",
            java_with_signature_changed(|mac| {
                mac.pop();
            }),
            unbound(),
        ),
        row(
            "the signature of the binding is the right one and a byte more",
            java_with_signature_changed(|mac| mac.push(0)),
            unbound(),
        ),
        row(
            "the claims cover what they should and a byte more, and are signed with the right key",
            with_covered_changed(|covered| covered.push(0)),
            unbound(),
        ),
        row(
            "the claims cover what they should without its last byte, and are signed with the right key",
            with_covered_changed(|covered| {
                covered.pop();
            }),
            unbound(),
        ),
        row(
            "the assertion and its binding are those of another object",
            edit("hello.tdf", |manifest, _| {
                manifest["assertions"] = manifest_of("java-sdk.tdf")["assertions"].clone();
            }),
            unbound(),
        ),
        row(
            "the binding is signed with the right key, and covers the segments of another object",
            with_binding(|key, _, hash| hs256(key, &claims(&[0; 16], hash))),
            unbound(),
        ),
        row(
            "the binding covers the assertion's hash alone, and not the segments",
            with_binding(|key, _, hash| hs256(key, &claims(&[], hash))),
            unbound(),
        ),
        row(
            "the claims give the hash of another assertion, and are signed with the right key",
            with_binding(|key, aggregate, _| hs256(key, &claims(aggregate, &"0".repeat(64)))),
            unbound(),
        ),
        row(
            "the claims give a hash that is not the assertion's, over a signature that is right",
            with_binding(|key, aggregate, hash| {
                hs256(key, &claims_with(aggregate, hash, &"0".repeat(64)))
            }),
            unbound(),
        ),
        row(
            "the claims are not JSON, and are signed with the right key",
            with_binding(|key, _, _| hs256(key, "not JSON")),
            unbound(),
        ),
        row(
            "the binding is signed with the algorithm none, and has no signature",
            with_binding(|_, aggregate, hash| {
                format!(
                    "{}.{}.",
                    URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
                    URL_SAFE_NO_PAD.encode(claims(aggregate, hash))
                )
            }),
            unbound(),
        ),
        row(
            "the binding says HS512, and its signature is made with HS256",
            with_binding(|key, aggregate, hash| {
                jws(key, r#"{"alg":"HS512"}"#, &claims(aggregate, hash))
            }),
            unbound(),
        ),
        row(
            "the binding's header lists an extension that must be understood, and is signed with the right key",
            with_binding(|key, aggregate, hash| {
                jws(
                    key,
                    r#"{"alg":"HS256","crit":["exp"],"exp":1}"#,
                    &claims(aggregate, hash),
                )
            }),
            unbound(),
        ),
        row(
            "the binding is not a compact JWS",
            with_binding(|_, _, _| "a.b".into()),
            unbound(),
        ),
        row(
            "the binding is a JWS that has a part more than three",
            java_with_binding(|binding| {
                let token = binding["signature"].as_str().expect("a signature");
                binding["signature"] = Value::String(format!("{token}.AAAA"));
            }),
            unbound(),
        ),
        row(
            "the binding's method is not jws",
            java_with_binding(|binding| binding["method"] = Value::String("ldp".into())),
            unbound(),
        ),
        row(
            "the binding has no signature",
            java_with_binding(|binding| {
                binding
                    .as_object_mut()
                    .expect("a binding")
                    .remove("signature");
            }),
            unbound(),
        ),
        row(
            "the system metadata has no binding",
            edit("java-sdk.tdf", |manifest, _| {
                manifest["assertions"][0]
                    .as_object_mut()
                    .expect("an assertion")
                    .remove("binding");
            }),
            unbound(),
        ),
        // What is not the Java SDK's system metadata is not read, bound or not.
        row(
            "the system metadata has a field that the Java SDK does not write",
            edit("hello.tdf", |manifest, _| {
                let mut assertion = system_metadata_assertion();
                assertion["signingKey"] = Value::String("a key".into());
                manifest["assertions"] = Value::Array(vec![assertion]);
            }),
            Expect::Unsupported(Unsupported::Assertions),
        ),
        row(
            "the statement of the system metadata is not a string",
            edit("hello.tdf", |manifest, _| {
                let mut assertion = system_metadata_assertion();
                assertion["statement"]["value"] = serde_json::json!({"sdk_version": "Java-0.20.1"});
                manifest["assertions"] = Value::Array(vec![assertion]);
            }),
            Expect::Unsupported(Unsupported::Assertions),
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
        .chain(unsupported_objects())
        .chain(bound_assertions());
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

#[test]
fn binds_the_system_metadata_as_the_java_sdk_does() {
    // The rows bind assertions with a writing of the binding that is not the
    // library's. It is the Java SDK's: bound to the segments of its object,
    // under its key, the assertion of its fixture gets the very signature that
    // it carries, an HS256 signature being the same for the same text.
    let manifest = manifest_of("java-sdk.tdf");
    let written = manifest["assertions"][0].clone();
    let mut unbound = written.clone();
    unbound
        .as_object_mut()
        .expect("an assertion")
        .remove("binding");
    assert_eq!(bound(&manifest, unbound), written);
}
