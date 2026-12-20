//! The bytes of an archive, as they come: the Zip structure, the entries'
//! names, sizes and CRC, then whatever the manifest and the payload make of
//! it. A reader must answer an error and nothing worse.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ztdf::Tdf;

fuzz_target!(|data: &[u8]| {
    if let Ok(tdf) = Tdf::parse(data) {
        ztdf_fuzz::exercise(&tdf);
    }
});
