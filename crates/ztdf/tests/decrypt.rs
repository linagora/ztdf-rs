//! `Tdf::decrypt` with a stand-in for the KAS, on objects that otdfctl wrote.

mod support;

use support::{TestKas, fixture, two_segments_plaintext};
use ztdf::Tdf;

fn decrypt(object: &str) -> Vec<u8> {
    let tdf = Tdf::parse(&fixture(object)).expect("a TDF 4.3.0 object parses");
    pollster::block_on(tdf.decrypt(&TestKas::new())).expect("the object decrypts")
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
