//! What a KAS answers when it is asked for its public key, whatever its
//! status: the JSON of OpenTDF's `PublicKey` call, the error that a Connect
//! service gives, or anything else that stands in front of it. The library
//! reads the answer and, for `fetch`, takes the key out of it.
//!
//! The first byte of the input says the status and the algorithm that was
//! asked for (`ztdf_fuzz::status_of`); the rest is the body.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ztdf::opentdf::{HttpResponse, KasEndpoint, OpenTdfPublicKeys};
use ztdf::{KeyAlgorithm, PublicKeyClient as _, WrappingKey};
use ztdf_fuzz::{Canned, status_of};

const ALGORITHMS: [KeyAlgorithm; 4] = [
    KeyAlgorithm::Rsa { bits: 2048 },
    KeyAlgorithm::EcSecp256r1,
    KeyAlgorithm::EcSecp384r1,
    KeyAlgorithm::Rsa { bits: 4096 },
];

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    let algorithm = ALGORITHMS[usize::from(selector >> 3) % ALGORITHMS.len()];
    let client = OpenTdfPublicKeys::new(
        Canned(HttpResponse::new(status_of(selector), body.to_vec())),
        KasEndpoint::new("https://kas.example.test"),
    );

    let answer = pollster::block_on(client.public_key(algorithm));
    if let Ok(answer) = answer {
        let _ = format!("{answer:?}");
    }
    let _ = pollster::block_on(WrappingKey::fetch(&client, algorithm));
});
