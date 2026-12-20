//! The memory that the library frees holds none of its keys.
//!
//! The program is its own test (`harness = false`). Its allocator reads every
//! block that the thread frees or moves, for byte strings, before it gives the
//! block back (`ztdf_heap_wiping`). The program writes an object with the library
//! from scripted random bytes, so that the payload key, and what wrapping it
//! draws and derives, are known. It reads the object again, and decrypts it
//! through a KAS that releases the key, and through the OpenTDF client, with a
//! platform's KAS behind its transport. A block that still holds one of the keys
//! was given back with it in, which the library meant to wipe.
//!
//! A search that finds nothing proves nothing: a program that looks in the wrong
//! place finds nothing too. So the program first shows what it finds. A copy of
//! each string, left in a buffer that is dropped, is found, and so is one left in
//! a buffer that grows. The strings are the keys that the library used: the
//! wrapped key and the ephemeral key that it writes are the ones that another
//! implementation makes from them. And a type that holds a key is found to hold
//! it, when it is freed without being dropped. Only then does the program look at
//! what the library frees, and at what the types that it keeps its keys in leave
//! when they are dropped.
//!
//! The strings are in `patterns.json`, which `make-patterns.py` makes with
//! another implementation. The stack and the registers are beyond what an
//! allocator sees, as they are beyond any test.

#![allow(unsafe_code)] // To free a block without dropping what it holds, once.

use std::alloc::Layout;
use std::convert::Infallible;
use std::hint::black_box;

use aes_gcm::{Aes256Gcm, KeyInit as _};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hkdf::Hkdf;
use hmac::Hmac;
use rand_core::{TryCryptoRng, TryRng};
use rsa::pkcs8::DecodePublicKey as _;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::{Digest as _, Sha256};
use ztdf::opentdf::{
    AccessToken, HttpRequest, HttpResponse, HttpTransport, KasEndpoint, OpenTdfClient,
    TransportError,
};
use ztdf::{
    EncryptOptions, KasError, KeyAccessClient, Tdf, UnwrapRequest, UnwrappedKey, WrappingKey,
};
use ztdf_heap_wiping::{How, Looked, Watching, looking_for};

#[global_allocator]
static ALLOCATOR: Watching = Watching;

const PATTERNS: &str = include_str!("../patterns.json");
const KAS_URL: &str = "https://kas.example.test/kas";
const PLAINTEXT: &[u8] =
    b"hello, ztdf: this plaintext is long enough to make three segments of 64 bytes, \
    so that the cipher is keyed once and used for each of them, and the last is shorter";
const SEGMENT_SIZE: usize = 64;

fn hex(text: &str) -> Vec<u8> {
    text.as_bytes()
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("digits"), 16).expect("hex")
        })
        .collect()
}

/// The random bytes of the test: block `i` is the SHA-256 of the seed followed
/// by `i` as 8 bytes, big endian, and the stream is the blocks one after the
/// other, as `crates/ztdf/tests/support/mod.rs` and `make-patterns.py` make it.
struct Stream {
    seed: Vec<u8>,
    next_block: u64,
    block: [u8; 32],
    used: usize,
}

impl Stream {
    fn new(seed: &str) -> Self {
        Self {
            seed: seed.as_bytes().to_vec(),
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

impl TryRng for Stream {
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

impl TryCryptoRng for Stream {}

/// A KAS that releases the payload key to whoever asks.
struct Kas([u8; 32]);

impl KeyAccessClient for Kas {
    async fn unwrap(&self, _request: UnwrapRequest<'_>) -> Result<UnwrappedKey, KasError> {
        Ok(UnwrappedKey::new(self.0.to_vec()))
    }
}

/// A platform's KAS behind an HTTP transport: it releases the payload key,
/// wrapped for the key of the client's session, as the platform does.
struct Platform([u8; 32]);

impl HttpTransport for Platform {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let body: Value = serde_json::from_slice(&request.body).expect("JSON");
        let token = body["signedRequestToken"].as_str().expect("a token");
        let claims = URL_SAFE_NO_PAD
            .decode(token.split('.').nth(1).expect("claims"))
            .expect("base64url");
        let claims: Value = serde_json::from_slice(&claims).expect("JSON");
        let sent: Value =
            serde_json::from_str(claims["requestBody"].as_str().expect("a body")).expect("JSON");
        let client_key = rsa::PublicKey::from_public_key_pem(
            sent["clientPublicKey"].as_str().expect("a public key"),
        )
        .expect("the client's public key");
        let wrapped = client_key
            .oaep_encrypt::<Sha1>(&self.0)
            .expect("the key fits the client's");
        let object = &sent["requests"][0]["keyAccessObjects"][0];
        Ok(HttpResponse::new(
            200,
            serde_json::to_vec(&json!({"responses": [{
                "policyId": sent["requests"][0]["policy"]["id"],
                "results": [{
                    "keyAccessObjectId": object["keyAccessObjectId"],
                    "status": "permit",
                    "kasWrappedKey": STANDARD.encode(wrapped),
                }],
            }]}))
            .expect("JSON"),
        ))
    }
}

/// The byte strings of a group of `patterns.json`, with their names.
fn needles(group: &Value) -> Vec<(String, Vec<u8>)> {
    group["needles"]
        .as_object()
        .expect("needles")
        .iter()
        .map(|(name, digits)| (name.clone(), hex(digits.as_str().expect("hex"))))
        .collect()
}

fn slices(needles: &[(String, Vec<u8>)]) -> Vec<&[u8]> {
    needles.iter().map(|(_, bytes)| bytes.as_slice()).collect()
}

/// What the finds of a run say, for a line of the report.
fn said<T>(looked: &Looked<T>, names: &[(String, Vec<u8>)]) -> String {
    let mut lines = Vec::new();
    for find in &looked.finds {
        lines.push(format!(
            "{} was in a block of {} bytes that was {}{}",
            names[find.needle].0,
            find.block,
            match find.how {
                How::Freed => "freed",
                How::Moved => "moved",
            },
            if find.reversed { ", reversed" } else { "" }
        ));
    }
    if looked.total > looked.finds.len() {
        lines.push(format!("and {} more", looked.total - looked.finds.len()));
    }
    lines.join("; ")
}

/// What the run found, as an error: nothing may have been left behind, and the
/// allocator must have been able to read each block.
fn nothing_left<T>(looked: &Looked<T>, names: &[(String, Vec<u8>)]) -> Result<(), String> {
    if looked.unchecked > 0 {
        return Err(format!(
            "{} blocks were not read, which is not expected",
            looked.unchecked
        ));
    }
    if looked.total > 0 {
        return Err(said(looked, names));
    }
    Ok(())
}

/// A copy of the string, in a buffer that is dropped as a buffer is, with
/// nothing to wipe it.
fn leave_in_a_dropped_buffer(string: &[u8]) {
    let mut copy = vec![0_u8; 3 * string.len()];
    copy[string.len()..2 * string.len()].copy_from_slice(string);
    drop(black_box(copy));
}

/// A copy of the string, in a buffer that grows, and is then wiped: what is
/// left is in the block that growing leaves behind.
fn leave_in_a_grown_buffer(string: &[u8]) {
    let mut copy = Vec::with_capacity(string.len());
    copy.extend_from_slice(string);
    copy.extend_from_slice(&[7; 64]);
    black_box(&mut copy).fill(0);
    drop(black_box(copy));
}

/// Frees the block that `value` is in, without dropping `value`: the block holds
/// what the value held.
fn free_without_dropping<T>(value: Box<T>) {
    let raw = Box::into_raw(value);
    // SAFETY: `raw` is the pointer of a `Box<T>`, so the block is of the layout of
    // `T`; the value is not dropped and not used again.
    unsafe { std::alloc::dealloc(raw.cast(), Layout::new::<T>()) }
}

/// The allocator finds a string that was left in a block, each way that a block
/// is given up.
fn it_finds_what_is_left(group: &str, needles: &[(String, Vec<u8>)]) -> Result<(), String> {
    for (position, (name, string)) in needles.iter().enumerate() {
        let freed = looking_for(&slices(needles), || leave_in_a_dropped_buffer(string));
        if !freed
            .finds
            .iter()
            .any(|find| find.needle == position && find.how == How::Freed)
        {
            return Err(format!("{group}: {name} was not found in a freed buffer"));
        }
        let moved = looking_for(&slices(needles), || leave_in_a_grown_buffer(string));
        if !moved
            .finds
            .iter()
            .any(|find| find.needle == position && find.how == How::Moved)
        {
            return Err(format!(
                "{group}: {name} was not found in a buffer that grew"
            ));
        }
        let reversed: Vec<u8> = string.iter().rev().copied().collect();
        let found = looking_for(&slices(needles), || leave_in_a_dropped_buffer(&reversed));
        if !found
            .finds
            .iter()
            .any(|find| find.needle == position && find.reversed)
        {
            return Err(format!(
                "{group}: {name} was not found, reversed, in a freed buffer"
            ));
        }
    }
    Ok(())
}

/// What the library makes, from the scripted source: an object, written for the
/// key, read again, and decrypted by `decrypt`. It is all dropped when this returns.
fn write_and_read(
    seed: &str,
    key: &WrappingKey,
    decrypt: impl FnOnce(&Tdf) -> Result<Vec<u8>, ztdf::Error>,
) {
    let mut options = EncryptOptions::new(KAS_URL, key);
    options.segment_size = SEGMENT_SIZE;
    let tdf = Tdf::encrypt_with_rng(&mut Stream::new(seed), PLAINTEXT, &options)
        .expect("the object is written");
    let archive = tdf.to_bytes().expect("the archive is written");
    let read = Tdf::parse(&archive).expect("the archive is read");
    assert_eq!(decrypt(&read).expect("the object decrypts"), PLAINTEXT);
}

fn key_of(file: &str) -> WrappingKey {
    let path = format!(
        "{}/../crates/ztdf/tests/fixtures/keys/{file}",
        env!("CARGO_MANIFEST_DIR")
    );
    let pem = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("{path}: {error}"));
    WrappingKey::from_pem(&pem)
        .expect("a public key")
        .with_kid("k1")
}

/// The strings are the keys that the library used: what it writes from the
/// scripted bytes, the wrapped key and the ephemeral key of an elliptic curve
/// wrap, is what another implementation makes from the strings.
fn the_strings_are_the_keys_that_the_library_used(
    seed: &str,
    case: &Value,
    key: &WrappingKey,
) -> Result<(), String> {
    let mut options = EncryptOptions::new(KAS_URL, key);
    options.segment_size = SEGMENT_SIZE;
    let tdf = Tdf::encrypt_with_rng(&mut Stream::new(seed), PLAINTEXT, &options)
        .map_err(|error| error.to_string())?;
    let written = &tdf.manifest().encryption_information.key_access[0];
    if Some(written.wrapped_key.as_str()) != case["wrapped_key"].as_str() {
        return Err("the wrapped key is not the one that the strings make".into());
    }
    if let Some(expected) = case["ephemeral_public_key"].as_str()
        && written.ephemeral_public_key.as_deref() != Some(expected)
    {
        return Err("the ephemeral public key is not the one that the strings make".into());
    }
    Ok(())
}

/// The library writes an object and reads it again, through a KAS that releases
/// the key, and frees nothing that holds a key.
fn the_library_frees_no_key(
    seed: &str,
    dek: [u8; 32],
    case: &Value,
    key: &WrappingKey,
) -> Result<(), String> {
    let mut names = vec![("the payload key".to_owned(), dek.to_vec())];
    names.extend(needles(case));
    let looked = looking_for(&slices(&names), || {
        write_and_read(seed, key, |tdf| pollster::block_on(tdf.decrypt(&Kas(dek))));
    });
    nothing_left(&looked, &names)
}

/// The same, through the OpenTDF client and a platform behind its transport: the
/// key is released wrapped for the client's session key, and unwrapped by it.
fn the_client_frees_no_key(seed: &str, dek: [u8; 32], case: &Value) -> Result<(), String> {
    let key = key_of(case["key"].as_str().expect("a key"));
    let client = OpenTdfClient::new(
        Platform(dek),
        KasEndpoint::new("https://kas.example.test"),
        AccessToken::new("a token that the library holds for the length of the client"),
    );
    // The client makes its key pair when it first needs it, which is long and frees a
    // great deal: it does so before the allocator looks, and the object that is
    // read now is not looked at.
    write_and_read(seed, &key, |tdf| pollster::block_on(tdf.decrypt(&client)));

    let mut names = vec![("the payload key".to_owned(), dek.to_vec())];
    names.extend(needles(case));
    let looked = looking_for(&slices(&names), || {
        write_and_read(seed, &key, |tdf| pollster::block_on(tdf.decrypt(&client)));
    });
    nothing_left(&looked, &names)
}

/// A type that holds a key keeps it in the block that it is in, and wipes it when
/// it is dropped: the block that is freed without a drop holds the strings, and
/// the one that is dropped holds none.
fn a_type_wipes_what_it_holds<T>(
    group: &str,
    make: impl Fn() -> T,
    names: &[(String, Vec<u8>)],
) -> Result<(), String> {
    let kept = looking_for(&slices(names), || {
        free_without_dropping(black_box(Box::new(make())));
    });
    for (position, (name, _)) in names.iter().enumerate() {
        if !kept.finds.iter().any(|find| find.needle == position) {
            return Err(format!(
                "{group}: {name} is not in the block of the type, which is not what was assumed of it"
            ));
        }
    }
    let wiped = looking_for(&slices(names), || drop(black_box(Box::new(make()))));
    nothing_left(&wiped, names).map_err(|said| format!("{group}: {said}"))
}

fn main() {
    let patterns: Value = serde_json::from_str(PATTERNS).expect("patterns.json is JSON");
    let seed = patterns["seed"].as_str().expect("a seed");
    let dek: [u8; 32] = hex(patterns["dek"].as_str().expect("a key"))
        .try_into()
        .expect("32 bytes");
    // The states of a hash are strings of a little-endian machine.
    const {
        assert!(
            cfg!(target_endian = "little"),
            "patterns.json is for a little-endian machine"
        );
    }

    let mut failures = Vec::new();
    let mut done = |what: &str, result: Result<(), String>| match result {
        Ok(()) => println!("ok: {what}"),
        Err(why) => {
            println!("FAIL: {what}: {why}");
            failures.push(what.to_owned());
        }
    };

    let cases = patterns["cases"].as_object().expect("cases");
    for (name, case) in cases {
        let mut names = vec![("the payload key".to_owned(), dek.to_vec())];
        names.extend(needles(case));
        let key = key_of(case["key"].as_str().expect("a key"));

        done(
            &format!("{name}: the allocator finds what is left in a block"),
            it_finds_what_is_left(name, &names),
        );
        done(
            &format!("{name}: the strings are the keys that the library used"),
            the_strings_are_the_keys_that_the_library_used(seed, case, &key),
        );
        done(
            &format!("{name}: the library frees no key, writing and reading an object"),
            the_library_frees_no_key(seed, dek, case, &key),
        );
    }
    done(
        "rsa-2048: the client frees no key, asking a KAS for it",
        the_client_frees_no_key(seed, dek, &cases["rsa-2048"]),
    );

    let types = patterns["types"].as_object().expect("types");
    let salt = hex(types["hkdf_sha256"]["salt"].as_str().expect("a salt"));
    let ikm = hex(types["hkdf_sha256"]["ikm"].as_str().expect("a secret"));
    // A type that wipes nothing must be told from the ones that do, or a check
    // that passes for every type is no check of the types below.
    #[allow(
        dead_code,
        reason = "a key that is held and never read: that is the type"
    )]
    struct Plain([u8; 32]);
    done(
        "a type that holds a key and does not wipe it is told apart",
        match a_type_wipes_what_it_holds(
            "a plain array",
            || Plain(dek),
            &[("the payload key".to_owned(), dek.to_vec())],
        ) {
            Err(_) => Ok(()),
            Ok(()) => Err("it was taken for a type that wipes what it holds".to_owned()),
        },
    );
    done(
        "AES-256-GCM wipes its key when it is dropped",
        a_type_wipes_what_it_holds(
            "Aes256Gcm",
            || Aes256Gcm::new_from_slice(&dek).expect("a key"),
            &needles(&types["aes_256_gcm"]),
        ),
    );
    done(
        "HMAC wipes the states that it keeps for its key when it is dropped",
        a_type_wipes_what_it_holds(
            "Hmac<Sha256>",
            || <Hmac<Sha256> as hmac::KeyInit>::new_from_slice(&dek).expect("a key"),
            &needles(&types["hmac_sha256"]),
        ),
    );
    done(
        "HKDF wipes the states that it keeps for its key when it is dropped",
        a_type_wipes_what_it_holds(
            "Hkdf<Sha256>",
            || Hkdf::<Sha256>::new(Some(&salt), &ikm),
            &needles(&types["hkdf_sha256"]),
        ),
    );

    if failures.is_empty() {
        println!("All checks passed.");
    } else {
        eprintln!("{} of the checks failed.", failures.len());
        std::process::exit(1);
    }
}
