//! Keys are wiped from memory when what holds them is dropped.
//!
//! This file holds the part of it that a test in the workspace can hold, and that
//! nothing else would notice if it went. The cipher and the hash wipe their state
//! only when the feature `zeroize` of their crates is on, which the code builds
//! without, and which a tidy-up of `Cargo.toml` could drop. The trait bound
//! below then stops being satisfied, and this file stops compiling: that is the
//! test. It needs no assertion at run time.
//!
//! Whether a buffer was wiped before it was freed is for `heap-wiping/`, a crate
//! of its own: the workspace forbids the `unsafe` code that an allocator that
//! reads the memory it frees takes. `docs/key-hygiene.md` lists what holds each
//! key.

use zeroize::ZeroizeOnDrop;

/// Compiles for the types that wipe themselves when they are dropped.
fn wipes_when_dropped<T: ZeroizeOnDrop>() {}

#[test]
fn what_holds_a_key_is_wiped_when_it_is_dropped() {
    // The payload key's cipher: the AES key schedule and the key of the GHASH.
    wipes_when_dropped::<aes_gcm::Aes256Gcm>();
    // The hash that HMAC, which keys the binding, the root signature and the
    // assertions, and HKDF, which derives the key that wraps for an elliptic
    // curve key, are made of. `Hmac<Sha256>` and `Hkdf<Sha256>` claim nothing
    // themselves: neither implements `ZeroizeOnDrop`, and a line for them here
    // would not compile. They keep two states of this hash, which wipe
    // themselves when it does, and `heap-wiping/` checks by what is left in
    // memory that they do.
    wipes_when_dropped::<sha2::Sha256>();
    // The session key that a KAS wraps the keys it releases for.
    wipes_when_dropped::<rsa::PrivateKey>();
    // The ephemeral key of an elliptic curve wrap, and the secret that the key
    // agreement makes with it.
    wipes_when_dropped::<elliptic_curve::SecretKey<p256::NistP256>>();
    wipes_when_dropped::<elliptic_curve::SecretKey<p384::NistP384>>();
    wipes_when_dropped::<elliptic_curve::ecdh::SharedSecret<p256::NistP256>>();
    wipes_when_dropped::<elliptic_curve::ecdh::SharedSecret<p384::NistP384>>();
}
