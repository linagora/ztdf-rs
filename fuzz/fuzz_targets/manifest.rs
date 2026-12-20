//! A manifest and a payload, which the target packs in an archive that is
//! sound as a Zip file, CRC included: a change to the manifest's text then
//! reaches the manifest's parser and the checks after it, where a change to the
//! bytes of an archive stops at the CRC.
//!
//! The input is the manifest, a zero byte, and the payload. No JSON text holds
//! a zero byte, so the manifest ends there, whatever it says.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ztdf::{Manifest, Tdf};

fuzz_target!(|data: &[u8]| {
    let (manifest, payload) = match data.iter().position(|&byte| byte == 0) {
        Some(end) => (&data[..end], &data[end + 1..]),
        None => (data, &[][..]),
    };
    // The payload goes in the entry that the manifest names, when it names one.
    let name = serde_json::from_slice::<Manifest>(manifest)
        .map_or_else(|_| "0.payload".to_owned(), |manifest| manifest.payload.url);
    let Some(archive) = ztdf_fuzz::pack(&[(&name, payload), ("0.manifest.json", manifest)]) else {
        return;
    };
    if let Ok(tdf) = Tdf::parse(&archive) {
        ztdf_fuzz::exercise(&tdf);
    }
});
