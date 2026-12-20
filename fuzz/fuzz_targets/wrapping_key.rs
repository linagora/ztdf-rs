//! The KAS's public key, as a KAS publishes it: a PEM that holds a public key
//! or a certificate, and the DER of a public key. What a key that is taken is
//! then used for: an object is written for it.
//!
//! The key comes from a KAS's answer, so it is as good as anything that a
//! stranger sends. An answer that holds a key of 16 kilobytes, or a certificate
//! that is not one, must be refused, not hang and not panic.

#![no_main]

use libfuzzer_sys::fuzz_target;
use ztdf::{EncryptOptions, Error, Tdf, WrappingKey};
use ztdf_fuzz::DetRng;

fn use_key(key: Result<WrappingKey, Error>, seed: &[u8]) {
    let Ok(key) = key else {
        return;
    };
    let _ = (key.algorithm().to_string(), key.fingerprint().to_string());
    let _ = format!("{key:?}");

    // Whatever key is taken, an object is written for it, or refused.
    let key = key.with_kid("k1");
    let options = EncryptOptions::new("https://kas.example.test/kas", &key);
    let _ = Tdf::encrypt_with_rng(&mut DetRng::new(seed), b"hello, ztdf\n", &options);
}

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data) {
        use_key(WrappingKey::from_pem(text), data);
    }
    use_key(WrappingKey::from_spki_der(data.to_vec()), data);
});
