//! `Tdf::decrypt` with a stand-in for the KAS, on objects that otdfctl wrote,
//! and on those objects changed the way that other OpenTDF SDKs write theirs
//! (docs/interop-notes.md, O13 to O17).

mod support;

use serde_json::Value;
use support::{
    TestKas, base64, bound, edit, fixture, system_metadata_assertion, two_segments_plaintext,
};
use ztdf::Tdf;

fn decrypt_bytes(object: &[u8]) -> Vec<u8> {
    let tdf = Tdf::parse(object).expect("a TDF 4.3.0 object parses");
    pollster::block_on(tdf.decrypt(&TestKas::new())).expect("the object decrypts")
}

fn decrypt(object: &str) -> Vec<u8> {
    decrypt_bytes(&fixture(object))
}

#[test]
fn decrypts_an_object_written_by_otdfctl() {
    assert_eq!(decrypt("hello.tdf"), b"hello, ztdf\n");
}

#[test]
fn decrypts_an_empty_plaintext() {
    // otdfctl writes one segment, of the IV and the tag alone.
    assert_eq!(decrypt("empty.tdf"), b"");
}

#[test]
fn decrypts_an_object_of_several_segments() {
    assert_eq!(decrypt("two-segments.tdf"), two_segments_plaintext());
}

#[test]
fn decrypts_an_object_wrapped_for_an_elliptic_curve_key() {
    // otdfctl 0.39.0, asked for `--wrapping-key-algorithm ec:secp256r1`: the key
    // access object is `ec-wrapped` and holds the ephemeral key of the agreement
    // (docs/interop-notes.md, O22). The KAS does the agreement and gives the key
    // as for an RSA object, so there is nothing else to do for the reader.
    assert_eq!(decrypt("hello-ec.tdf"), b"hello, ztdf\n");
}

#[test]
fn decrypts_an_object_written_by_the_java_sdk() {
    // With the system metadata that the SDK adds to every object, and whose
    // binding the library verifies, no IV in the method, and an archive of data
    // descriptors and ZIP64 extra fields.
    assert_eq!(decrypt("java-sdk.tdf"), b"hello, ztdf\n");
}

#[test]
fn decrypts_an_object_written_by_the_javascript_sdk() {
    // With an IV in the method that is the IV of no segment, and an archive of
    // data descriptors and ZIP64 extra fields.
    assert_eq!(decrypt("js-sdk.tdf"), b"hello, ztdf\n");
}

#[test]
fn decrypts_an_object_whose_method_gives_an_iv() {
    // The JavaScript SDK writes the base64 of 12 bytes in the method, which are
    // not the IV of any segment: each segment starts with its own, so the
    // method's is of no use.
    let object = edit("hello.tdf", |manifest, _| {
        manifest["encryptionInformation"]["method"]["iv"] = Value::String(base64(&[7; 12]));
    });
    assert_eq!(decrypt_bytes(&object), b"hello, ztdf\n");
}

#[test]
fn decrypts_an_object_whose_full_segments_leave_their_sizes_to_the_defaults() {
    // The JavaScript SDK does not write the sizes of a segment that has the
    // default size: the manifest's defaults are its sizes.
    let object = edit("two-segments.tdf", |manifest, _| {
        let segment = manifest["encryptionInformation"]["integrityInformation"]["segments"][0]
            .as_object_mut()
            .expect("a segment");
        segment.remove("segmentSize").expect("a size");
        segment.remove("encryptedSegmentSize").expect("a size");
    });
    assert_eq!(decrypt_bytes(&object), two_segments_plaintext());
}

#[test]
fn decrypts_an_object_with_the_system_metadata_that_the_java_sdk_writes() {
    // The Java SDK adds this assertion to every object, bound to its segments
    // with its payload key. The library checks that binding, and does not read
    // what the assertion says. This one is bound here, by another writing of
    // the binding than the library's own (docs/interop-notes.md, O17).
    let object = edit("hello.tdf", |manifest, _| {
        let assertion = bound(manifest, system_metadata_assertion());
        manifest["assertions"] = Value::Array(vec![assertion]);
    });
    assert_eq!(decrypt_bytes(&object), b"hello, ztdf\n");
}
