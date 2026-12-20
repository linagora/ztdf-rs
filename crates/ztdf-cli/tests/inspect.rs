//! `ztdf inspect` on objects that were made to be wrong. The tool exists to look
//! at objects that nobody vouches for, so whatever they say, it says what they
//! are, and fails as a tool fails, and not as a program that fell over.
//!
//! Each case is the tool itself, run on an object that is written here from
//! `hello.tdf`, whose manifest is changed. It needs no platform.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output};

use rawzip::{CompressionMethod, ZipArchive, ZipArchiveWriter};
use serde_json::{Value, json};

/// The entries of an archive: the manifest, parsed, and the payload.
fn read(archive: &[u8]) -> (Value, Vec<u8>) {
    let zip = ZipArchive::from_slice(archive).expect("a Zip archive");
    let mut manifest = None;
    let mut payload = None;
    for entry in zip.entries() {
        let entry = entry.expect("an entry");
        let name = String::from_utf8(entry.file_path().as_ref().to_vec()).expect("a name");
        let data = zip
            .get_entry(entry.wayfinder())
            .expect("an entry")
            .data()
            .to_vec();
        match name.as_str() {
            "0.manifest.json" => manifest = Some(serde_json::from_slice(&data).expect("JSON")),
            "0.payload" => payload = Some(data),
            other => panic!("an entry that no fixture has: {other}"),
        }
    }
    (manifest.expect("a manifest"), payload.expect("a payload"))
}

/// An archive of the payload and then the manifest, both stored.
fn write(manifest: &Value, payload: &[u8]) -> Vec<u8> {
    let manifest = serde_json::to_vec(manifest).expect("JSON");
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, data) in [("0.payload", payload), ("0.manifest.json", &manifest[..])] {
        let (mut entry, config) = archive
            .new_file(name)
            .compression_method(CompressionMethod::STORE)
            .start()
            .expect("an entry starts");
        let mut writer = config.wrap(&mut entry);
        writer.write_all(data).expect("an entry is written");
        let (_, descriptor) = writer.finish().expect("an entry finishes");
        entry.finish(descriptor).expect("an entry is recorded");
    }
    archive.finish().expect("the archive finishes")
}

/// `ztdf inspect` on the fixture `hello.tdf` with its manifest changed by `edit`.
fn inspect_changed(name: &str, edit: impl FnOnce(&mut Value), arguments: &[&str]) -> Output {
    let fixture = format!(
        "{}/../ztdf/tests/fixtures/hello.tdf",
        env!("CARGO_MANIFEST_DIR")
    );
    let (mut manifest, payload) = read(&std::fs::read(&fixture).expect("the fixture"));
    edit(&mut manifest);

    let path: PathBuf = [env!("CARGO_TARGET_TMPDIR"), &format!("inspect-{name}.tdf")]
        .iter()
        .collect();
    std::fs::write(&path, write(&manifest, &payload)).expect("the object is written");
    Command::new(env!("CARGO_BIN_EXE_ztdf"))
        .arg("inspect")
        .arg(&path)
        .args(arguments)
        .output()
        .expect("the tool runs")
}

fn said(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

/// Two segments whose sizes, added, are more than any number can hold, each
/// with the size of its plaintext and the size once encrypted that agree.
fn two_segments_of_sizes_that_overflow(manifest: &mut Value) {
    let size: u64 = 1 << 63;
    let segment = json!({
        "hash": "AAAAAAAAAAAAAAAAAAAAAA==",
        "segmentSize": size,
        "encryptedSegmentSize": size + 28,
    });
    manifest["encryptionInformation"]["integrityInformation"]["segments"] =
        json!([segment.clone(), segment]);
}

#[test]
fn an_object_whose_segment_sizes_overflow_is_refused_as_the_tool_refuses_one() {
    for arguments in [&[][..], &["--json"][..]] {
        let output = inspect_changed("overflow", two_segments_of_sizes_that_overflow, arguments);
        let said = said(&output);

        // The tool refuses the object, which is exit status 1. A program that
        // falls over ends with 101 and says that it panicked.
        assert_eq!(output.status.code(), Some(1), "{arguments:?}: {said}");
        assert!(!said.contains("panicked"), "{arguments:?}: {said}");
        assert!(
            said.contains("sizes do not add up"),
            "{arguments:?}: the object is refused for another reason: {said}"
        );
    }
}
