#!/usr/bin/env python3
"""The byte strings that tests/freed_heap.rs looks for in freed memory, made by
another implementation.

The test writes an object from scripted random bytes, and looks, in every block
that the library frees, for the keys that the object was made with: the payload
key, what wrapping it drew and derived, and the states that keyed hashes keep.
It needs to know them before the library makes them, and not from the library:
this script computes them with Python's hashlib, hmac and cryptography, RFC
8017's OAEP written out, and SHA-256's compression function written out, and
never runs the library. The test checks that each is what the library used, by
reading what the library wrote (the wrapped key and the ephemeral public key)
and the states of the hashes that it looks for in a block that was freed without
being dropped, so that a string that is nowhere is found out.

The random bytes. Block i of the stream is the SHA-256 of the seed followed by
i as 8 bytes, big endian, and the stream is the blocks one after the other
(tests/freed_heap.rs makes the same, as crates/ztdf/tests/support/mod.rs does).
The library draws from it, in this order: the payload key (32 bytes), the
policy's uuid (16), what wrapping the key takes (for an RSA key, the OAEP seed,
20 bytes; for an elliptic curve key, the ephemeral private key, as many bytes as
the curve's field has, 32 or 48, then the 12 bytes of the nonce), then the IV of
each segment (12 bytes each). The wrap of an elliptic curve key is the one of
docs/interop-notes.md, O22.

The state of a hash is read from memory as the eight 32-bit words of SHA-256's
state in the order of the machine, so these strings are those of a little-endian
machine, which every machine that CI uses is.

Run it, with a Python that has the `cryptography` package, when a string has to
change, and commit the result:

    python3 -I make-patterns.py > patterns.json
"""

import base64
import hashlib
import hmac
import json
import math
import os
import struct
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS = os.path.join(HERE, "..", "crates", "ztdf", "tests", "fixtures", "keys")
SEED = b"heap-wiping"


class Stream:
    """The random bytes of the test: see the top of this file."""

    def __init__(self, seed: bytes):
        self.seed = seed
        self.block = 0
        self.buffer = b""

    def take(self, count: int) -> bytes:
        while len(self.buffer) < count:
            self.buffer += hashlib.sha256(self.seed + self.block.to_bytes(8, "big")).digest()
            self.block += 1
        taken, self.buffer = self.buffer[:count], self.buffer[count:]
        return taken


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def load_public_key(name: str):
    with open(os.path.join(KEYS, name), "rb") as file:
        pem = file.read()
    if b"BEGIN CERTIFICATE" in pem:
        return x509.load_pem_x509_certificate(pem).public_key()
    return serialization.load_pem_public_key(pem)


# RSAES-OAEP of RFC 8017, 7.1.1, with SHA-1 for the hash and for the mask, an
# empty label, and the seed given: as crates/ztdf/tests/vectors/make-vectors.py
# writes it, and that script checks it against OpenSSL's.


def mgf1(seed: bytes, length: int) -> bytes:
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_sha1_encrypt(public: rsa.RSAPublicKey, message: bytes, seed: bytes) -> bytes:
    numbers = public.public_numbers()
    k = (numbers.n.bit_length() + 7) // 8
    h_len = hashlib.sha1().digest_size
    assert len(seed) == h_len and len(message) <= k - 2 * h_len - 2
    l_hash = hashlib.sha1(b"").digest()
    db = l_hash + b"\x00" * (k - len(message) - 2 * h_len - 2) + b"\x01" + message
    masked_db = xor(db, mgf1(seed, k - h_len - 1))
    masked_seed = xor(seed, mgf1(masked_db, h_len))
    em = b"\x00" + masked_seed + masked_db
    return pow(int.from_bytes(em, "big"), numbers.e, numbers.n).to_bytes(k, "big")


# SHA-256's compression function, FIPS 180-4, 6.2.2, written out from its
# definition: the constants are the first 32 bits of the fractional parts of the
# square roots of the first 8 primes and of the cube roots of the first 64.


def first_primes(count: int) -> list:
    found = []
    candidate = 2
    while len(found) < count:
        if all(candidate % p for p in found):
            found.append(candidate)
        candidate += 1
    return found


def integer_root(n: int, degree: int) -> int:
    low, high = 0, 1 << (n.bit_length() // degree + 1)
    while low < high:
        middle = (low + high + 1) // 2
        if middle**degree <= n:
            low = middle
        else:
            high = middle - 1
    return low


MASK = 0xFFFFFFFF
H0 = [math.isqrt(p << 64) & MASK for p in first_primes(8)]
K = [integer_root(p << 96, 3) & MASK for p in first_primes(64)]


def rotate_right(x: int, count: int) -> int:
    return ((x >> count) | (x << (32 - count))) & MASK


def compress(state: list, block: bytes) -> list:
    assert len(block) == 64
    w = list(struct.unpack(">16I", block))
    for i in range(16, 64):
        s0 = rotate_right(w[i - 15], 7) ^ rotate_right(w[i - 15], 18) ^ (w[i - 15] >> 3)
        s1 = rotate_right(w[i - 2], 17) ^ rotate_right(w[i - 2], 19) ^ (w[i - 2] >> 10)
        w.append((w[i - 16] + s0 + w[i - 7] + s1) & MASK)
    a, b, c, d, e, f, g, h = state
    for i in range(64):
        s1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25)
        choose = (e & f) ^ (~e & MASK & g)
        t1 = (h + s1 + choose + K[i] + w[i]) & MASK
        s0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22)
        majority = (a & b) ^ (a & c) ^ (b & c)
        t2 = (s0 + majority) & MASK
        h, g, f, e, d, c, b, a = g, f, e, (d + t1) & MASK, c, b, a, (t1 + t2) & MASK
    return [(x + y) & MASK for x, y in zip(state, [a, b, c, d, e, f, g, h])]


def finish(state: list, already: int, message: bytes) -> bytes:
    """The digest of what follows `already` bytes that the state has taken in,
    for a message that fits in one more block."""
    assert len(message) <= 55
    total = (already + len(message)) * 8
    block = message + b"\x80" + b"\x00" * (55 - len(message)) + total.to_bytes(8, "big")
    return struct.pack(">8I", *compress(state, block))


def check_compression() -> None:
    """The functions above are SHA-256's and HMAC's, as hashlib and hmac have
    them: the strings of this script do not rest on a mistake of its own."""
    for message in (b"", b"abc", bytes(range(55))):
        assert finish(H0, 0, message) == hashlib.sha256(message).digest()
    key, message = bytes(range(32)), b"a message"
    inner, outer = hmac_states(key)
    digest = finish(outer, 64, finish(inner, 64, message))
    assert digest == hmac.new(key, message, hashlib.sha256).digest()


def hmac_states(key: bytes) -> tuple:
    """The two states of SHA-256 that an HMAC keeps after the key's block: the
    key padded with zeros, with the inner pad and with the outer pad."""
    padded = key.ljust(64, b"\x00")
    inner = compress(H0, bytes(byte ^ 0x36 for byte in padded))
    outer = compress(H0, bytes(byte ^ 0x5C for byte in padded))
    return inner, outer


def memory(state: list) -> bytes:
    """A state as the library holds it: eight 32-bit words, in the order of the machine."""
    return struct.pack("<8I", *state)


def wrap_rsa(public, dek: bytes, stream: Stream) -> dict:
    seed = stream.take(20)
    return {
        "needles": {"oaep_seed": seed.hex()},
        "wrapped_key": b64(oaep_sha1_encrypt(public, dek, seed)),
    }


def wrap_ec(public, dek: bytes, stream: Stream) -> tuple:
    size = (public.curve.key_size + 7) // 8
    secret = stream.take(size)
    ephemeral = ec.derive_private_key(int.from_bytes(secret, "big"), public.curve)
    shared = ephemeral.exchange(ec.ECDH(), public)
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(b"TDF").digest(), info=None
    ).derive(shared)
    nonce = stream.take(12)
    wrapped = nonce + AESGCM(wrapping_key).encrypt(nonce, dek, None)
    pem = ephemeral.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return (
        {
            "needles": {
                "ephemeral_secret": secret.hex(),
                "shared_secret": shared.hex(),
                "wrapping_key": wrapping_key.hex(),
            },
            "wrapped_key": b64(wrapped),
            "ephemeral_public_key": pem.decode(),
        },
        shared,
    )


def main() -> None:
    check_compression()
    dek = Stream(SEED).take(32)
    cases = {}
    shared_p256 = b""
    for name, key_file in [
        ("rsa-2048", "rsa-2048.pub.pem"),
        ("ec-p256", "ec-p256.pub.pem"),
        ("ec-p384", "ec-p384.pub.pem"),
    ]:
        public = load_public_key(key_file)
        stream = Stream(SEED)
        assert stream.take(32) == dek
        stream.take(16)  # the policy's uuid
        if isinstance(public, rsa.RSAPublicKey):
            case = wrap_rsa(public, dek, stream)
        else:
            case, shared = wrap_ec(public, dek, stream)
            if name == "ec-p256":
                shared_p256 = shared
        case["key"] = key_file
        cases[name] = case

    # The states of the hashes that the library keys with a payload key (HMAC,
    # for the binding, the root signature and the assertions) and with the key
    # that HKDF extracts from the key agreement (HMAC again, inside HKDF).
    salt = hashlib.sha256(b"TDF").digest()
    prk = hmac.new(salt, shared_p256, hashlib.sha256).digest()
    hmac_inner, hmac_outer = hmac_states(dek)
    hkdf_inner, hkdf_outer = hmac_states(prk)

    json.dump(
        {
            "seed": SEED.decode(),
            "dek": dek.hex(),
            "cases": cases,
            "types": {
                "aes_256_gcm": {"key": dek.hex(), "needles": {"key": dek.hex()}},
                "hmac_sha256": {
                    "key": dek.hex(),
                    "needles": {
                        "inner_state": memory(hmac_inner).hex(),
                        "outer_state": memory(hmac_outer).hex(),
                    },
                },
                "hkdf_sha256": {
                    "salt": salt.hex(),
                    "ikm": shared_p256.hex(),
                    "needles": {
                        "inner_state": memory(hkdf_inner).hex(),
                        "outer_state": memory(hkdf_outer).hex(),
                    },
                },
            },
        },
        sys.stdout,
        indent=1,
    )
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
