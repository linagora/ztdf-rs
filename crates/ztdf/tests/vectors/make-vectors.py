#!/usr/bin/env python3
"""Known-answer vectors for what the library writes, from another implementation.

This script writes a TDF 4.3.0 object the way docs/interop-notes.md says that
OpenTDF's SDKs do, with Python's hashlib, hmac and cryptography, and RFC 8017's
RSAES-OAEP written out by hand: it never runs the library. tests/vectors.rs
reads vectors.json, writes the same objects with the library from the same
random bytes, and compares what comes out: the payload byte for byte, and every
field of the manifest.

The random bytes. Block i of the stream is the SHA-256 of the seed followed by
i as 8 bytes, big endian, and the stream is the blocks one after the other
(support/mod.rs, ScriptedRng, makes the same). The library draws from it, in
this order: the payload key (32 bytes), the policy's uuid (16), what wrapping the
key takes (for an RSA key, the OAEP seed, 20 bytes; for an elliptic curve key,
the ephemeral private key, as many bytes as the curve's field has, 32 or 48,
then the 12 bytes of the nonce), then the IV of each segment (12 bytes each).
The wrap of an elliptic curve key is the one of docs/interop-notes.md, O22.

The keys are the public keys of tests/fixtures/keys: public data, and the
private halves were thrown away, so that the wrapped key is checked as a
computation, not by unwrapping it.

Run it, with a Python that has the `cryptography` package, when a vector has to
change, and commit the result:

    python3 make-vectors.py > vectors.json
"""

import base64
import hashlib
import hmac
import json
import os
import sys
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

HERE = os.path.dirname(os.path.abspath(__file__))
KEYS = os.path.join(HERE, "..", "fixtures", "keys")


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


def mgf1(seed: bytes, length: int) -> bytes:
    """RFC 8017, B.2.1, with SHA-1."""
    out = b""
    counter = 0
    while len(out) < length:
        out += hashlib.sha1(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def oaep_sha1_encrypt(public: rsa.RSAPublicKey, message: bytes, seed: bytes) -> bytes:
    """RSAES-OAEP of RFC 8017, 7.1.1, with SHA-1 for the hash and for the mask,
    an empty label, and the seed given."""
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


def check_oaep_against_openssl() -> None:
    """The hand-written OAEP above opens with OpenSSL's RSAES-OAEP-SHA1, on a
    throwaway key: the vectors do not rest on a mistake of this script."""
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    wrapped = oaep_sha1_encrypt(private.public_key(), bytes(range(32)), os.urandom(20))
    opened = private.decrypt(
        wrapped,
        padding.OAEP(mgf=padding.MGF1(hashes.SHA1()), algorithm=hashes.SHA1(), label=None),
    )
    assert opened == bytes(range(32)), "the hand-written OAEP does not open with OpenSSL"


def uuid_v4(raw: bytes) -> str:
    raw = bytearray(raw)
    raw[6] = (raw[6] & 0x0F) | 0x40
    raw[8] = (raw[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(raw)))


def load_public_key(path: str):
    """The public key of a PEM file: a public key, or a certificate that holds it."""
    pem = open(path, "rb").read()
    if b"BEGIN CERTIFICATE" in pem:
        return x509.load_pem_x509_certificate(pem).public_key()
    return serialization.load_pem_public_key(pem)


def wrap_rsa(public, key: bytes, stream: Stream) -> dict:
    """The key access object's fields for a key wrapped for an RSA key."""
    return {"type": "wrapped", "wrappedKey": b64(oaep_sha1_encrypt(public, key, stream.take(20)))}


def wrap_ec(public, key: bytes, stream: Stream) -> dict:
    """The fields for a key wrapped for an elliptic curve key, by the wrap of
    docs/interop-notes.md, O22: the ephemeral private key, as many bytes as the
    curve's field has, then the nonce, are drawn from the stream."""
    size = (public.curve.key_size + 7) // 8
    ephemeral = ec.derive_private_key(int.from_bytes(stream.take(size), "big"), public.curve)
    shared = ephemeral.exchange(ec.ECDH(), public)
    wrapping_key = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=hashlib.sha256(b"TDF").digest(), info=None
    ).derive(shared)
    nonce = stream.take(12)
    wrapped = nonce + AESGCM(wrapping_key).encrypt(nonce, key, None)
    ephemeral_pem = ephemeral.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return {"type": "ec-wrapped", "wrappedKey": b64(wrapped), "ephemeralPublicKey": ephemeral_pem.decode()}


def case(name: str, key_file: str, kid: str, plaintext: bytes, segment_size: int, attributes: list) -> dict:
    seed = f"ztdf vector {name}".encode()
    stream = Stream(seed)
    public = load_public_key(os.path.join(KEYS, key_file))
    kas_url = "https://kas.example.test/kas"
    mime_type = "text/plain"

    key = stream.take(32)
    policy = json.dumps(
        {
            "uuid": uuid_v4(stream.take(16)),
            "body": {"dataAttributes": [{"attribute": a} for a in attributes], "dissem": []},
        },
        separators=(",", ":"),
    )
    policy_b64 = b64(policy.encode())
    wrap = wrap_rsa if isinstance(public, rsa.RSAPublicKey) else wrap_ec
    wrapped = wrap(public, key, stream)

    cipher = AESGCM(key)
    payload = b""
    segments = []
    tags = b""
    for start in range(0, max(len(plaintext), 1), segment_size):
        chunk = plaintext[start : start + segment_size]
        iv = stream.take(12)
        sealed = cipher.encrypt(iv, chunk, None)
        payload += iv + sealed
        tags += sealed[-16:]
        segments.append(
            {
                "hash": b64(sealed[-16:]),
                "segmentSize": len(chunk),
                "encryptedSegmentSize": len(chunk) + 28,
            }
        )

    binding = hmac.new(key, policy_b64.encode(), hashlib.sha256).hexdigest().encode()
    root = hmac.new(key, tags, hashlib.sha256).digest()
    manifest = {
        "schemaVersion": "4.3.0",
        "payload": {
            "type": "reference",
            "url": "0.payload",
            "protocol": "zip",
            "isEncrypted": True,
            "mimeType": mime_type,
        },
        "encryptionInformation": {
            "type": "split",
            "keyAccess": [
                {
                    "url": kas_url,
                    "protocol": "kas",
                    "policyBinding": {"alg": "HS256", "hash": b64(binding)},
                    "kid": kid,
                    "schemaVersion": "1.0",
                    **wrapped,
                }
            ],
            "method": {"algorithm": "AES-256-GCM", "iv": "", "isStreamable": True},
            "integrityInformation": {
                "rootSignature": {"alg": "HS256", "sig": b64(root)},
                "segmentHashAlg": "GMAC",
                "segmentSizeDefault": segment_size,
                "encryptedSegmentSizeDefault": segment_size + 28,
                "segments": segments,
            },
            "policy": policy_b64,
        },
    }
    return {
        "name": name,
        "seed": seed.decode(),
        "key": key_file,
        "kid": kid,
        "kas_url": kas_url,
        "mime_type": mime_type,
        "attributes": attributes,
        "segment_size": segment_size,
        "plaintext_hex": plaintext.hex(),
        "payload_hex": payload.hex(),
        "manifest": manifest,
    }


def main() -> None:
    check_oaep_against_openssl()
    text = b"hello, ztdf, written twice over: hello, ztdf\n"
    cases = [
        case(
            "rsa-2048",
            "rsa-2048.pub.pem",
            "r1",
            text,
            16,
            ["https://example.test/attr/level/value/secret", "https://example.test/attr/team/value/blue"],
        ),
        case("rsa-4096-empty", "rsa-4096.pub.pem", "r4", b"", 2 * 1024 * 1024, []),
        case(
            "ec-p256",
            "ec-p256.pub.pem",
            "e1",
            text,
            16,
            ["https://example.test/attr/level/value/secret"],
        ),
        case("ec-p384", "ec-p384.crt.pem", "e2", text, 32, []),
        case("ec-p256-empty", "ec-p256.crt.pem", "e1", b"", 2 * 1024 * 1024, []),
    ]
    json.dump({"cases": cases}, sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
