//! What the fuzz targets share: a random source whose bytes are known, stand-ins
//! for the KAS and for the HTTP transport, and the archive of an object.
//!
//! The targets themselves are in `fuzz_targets/`, and `docs/fuzzing.md` says how
//! to run them.

use core::convert::Infallible;
use std::io::Write as _;
use std::sync::OnceLock;

use rand_core::{TryCryptoRng, TryRng};
use rawzip::{CompressionMethod, ZipArchive, ZipArchiveWriter};
use sha2::{Digest as _, Sha256};
use ztdf::opentdf::{HttpRequest, HttpResponse, HttpTransport, TransportError};
use ztdf::{KasError, KeyAccessClient, Tdf, UnwrapRequest, UnwrappedKey};

/// The summary that `ztdf inspect` prints, which is built from an object that
/// came from anywhere: it is fuzzed with the library's readers, from the very
/// file that the tool is built from.
#[allow(dead_code)]
#[path = "../../crates/ztdf-cli/src/inspect.rs"]
pub mod inspect;

/// A random source whose bytes depend on its seed alone: the stream is the
/// SHA-256 of the seed followed by 0, 1, 2 and so on, as 8 bytes, big endian.
pub struct DetRng {
    seed: Vec<u8>,
    next_block: u64,
    block: [u8; 32],
    used: usize,
}

impl DetRng {
    /// The source of `seed`.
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

impl TryRng for DetRng {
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

impl TryCryptoRng for DetRng {}

/// A KAS that releases one key, whatever it is asked.
pub struct FixedKas(pub Vec<u8>);

impl KeyAccessClient for FixedKas {
    async fn unwrap(&self, _request: UnwrapRequest<'_>) -> Result<UnwrappedKey, KasError> {
        Ok(UnwrappedKey::new(self.0.clone()))
    }
}

/// The objects of `crates/ztdf/tests/fixtures` that are small, with the content
/// key of each.
const FIXTURES: [(&[u8], &str); 7] = [
    (
        include_bytes!("../../crates/ztdf/tests/fixtures/hello.tdf"),
        include_str!("../../crates/ztdf/tests/fixtures/hello.key"),
    ),
    (
        include_bytes!("../../crates/ztdf/tests/fixtures/empty.tdf"),
        include_str!("../../crates/ztdf/tests/fixtures/empty.key"),
    ),
    (
        include_bytes!("../../crates/ztdf/tests/fixtures/hello-ec.tdf"),
        include_str!("../../crates/ztdf/tests/fixtures/hello-ec.key"),
    ),
    (
        include_bytes!("../../crates/ztdf/tests/fixtures/legacy-4.2.2.tdf"),
        include_str!("../../crates/ztdf/tests/fixtures/legacy-4.2.2.key"),
    ),
    (
        include_bytes!("../../crates/ztdf/tests/fixtures/with-assertion.tdf"),
        include_str!("../../crates/ztdf/tests/fixtures/with-assertion.key"),
    ),
    (
        include_bytes!("../../crates/ztdf/tests/fixtures/java-sdk.tdf"),
        include_str!("../../crates/ztdf/tests/fixtures/java-sdk.key"),
    ),
    (
        include_bytes!("../../crates/ztdf/tests/fixtures/js-sdk.tdf"),
        include_str!("../../crates/ztdf/tests/fixtures/js-sdk.key"),
    ),
];

/// The first fixture, `hello.tdf`, as an object.
pub fn hello() -> Tdf {
    Tdf::parse(FIXTURES[0].0).expect("a fixture parses")
}

fn hex_decode(digits: &str) -> Vec<u8> {
    digits
        .trim()
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hexadecimal digits");
            u8::from_str_radix(pair, 16).expect("hexadecimal digits")
        })
        .collect()
}

/// A KAS that holds the content key of each fixture, as the KAS of the tests
/// does: it answers with the key of the fixture whose wrapped key it is given,
/// so that an object that is a fixture with a change that leaves its policy
/// and its signatures alone reaches as far as it can. Any other wrapped key
/// gets a key that fits no object.
pub struct FixtureKas;

impl KeyAccessClient for FixtureKas {
    async fn unwrap(&self, request: UnwrapRequest<'_>) -> Result<UnwrappedKey, KasError> {
        static KEYS: OnceLock<Vec<(String, Vec<u8>)>> = OnceLock::new();
        let keys = KEYS.get_or_init(|| {
            FIXTURES
                .iter()
                .map(|(archive, key)| {
                    let tdf = Tdf::parse(archive).expect("a fixture parses");
                    let wrapped = tdf.manifest().encryption_information.key_access[0]
                        .wrapped_key
                        .clone();
                    (wrapped, hex_decode(key))
                })
                .collect()
        });
        let key = keys
            .iter()
            .find(|(wrapped, _)| *wrapped == request.key_access.wrapped_key)
            .map_or_else(|| vec![0x42; 32], |(_, key)| key.clone());
        Ok(UnwrappedKey::new(key))
    }
}

/// What to do with an object that parsed: everything the library and the
/// command line tool do with one, with the key of a fixture, with a key that
/// fits nothing and with a key of the wrong length. None may panic, and an
/// object that decrypts must have passed what needs no key.
pub fn exercise(tdf: &Tdf) {
    let _ = format!("{tdf:?}");
    let without_key = tdf.check_without_key();

    let summary = inspect::Summary::of(tdf);
    let _ = (summary.text(), summary.json());
    assert_eq!(
        summary.failure().is_none(),
        without_key.is_ok(),
        "inspect and check_without_key disagree"
    );

    let decrypted = [
        pollster::block_on(tdf.decrypt(&FixtureKas)),
        pollster::block_on(tdf.decrypt(&FixedKas(vec![0x42; 31]))),
    ];
    if decrypted.iter().any(Result::is_ok) {
        assert!(
            without_key.is_ok(),
            "an object decrypted that fails what needs no key"
        );
    }

    if let Ok(bytes) = tdf.to_bytes() {
        let _ = Tdf::parse(&bytes);
    }
}

/// A Zip archive of stored entries, in the order given, with the sizes and the
/// CRC that a reader checks. `None` if `rawzip` will not write it.
pub fn pack(entries: &[(&str, &[u8])]) -> Option<Vec<u8>> {
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, data) in entries {
        let (mut entry, config) = archive
            .new_file(name)
            .compression_method(CompressionMethod::STORE)
            .start()
            .ok()?;
        let mut writer = config.wrap(&mut entry);
        writer.write_all(data).ok()?;
        let (_, descriptor) = writer.finish().ok()?;
        entry.finish(descriptor).ok()?;
    }
    archive.finish().ok()
}

/// The content of the entries of an archive that `pack` or the library wrote,
/// by name.
pub fn unpack(archive: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let zip = ZipArchive::from_slice(archive).ok()?;
    zip.entries()
        .map(|entry| {
            let entry = entry.ok()?;
            let name = String::from_utf8(entry.file_path().as_ref().to_vec()).ok()?;
            let data = zip.get_entry(entry.wayfinder()).ok()?.data().to_vec();
            Some((name, data))
        })
        .collect()
}

/// An HTTP transport that answers every request with the same response.
pub struct Canned(pub HttpResponse);

impl HttpTransport for Canned {
    async fn post(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
        Ok(self.0.clone())
    }
}

/// The status that the first byte of an input stands for: the ones that a KAS
/// answers with, and a few that it should not.
pub fn status_of(selector: u8) -> u16 {
    const STATUSES: [u16; 8] = [200, 200, 200, 400, 404, 500, 302, 100];
    STATUSES[usize::from(selector & 7)]
}
