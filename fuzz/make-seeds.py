#!/usr/bin/env python3
"""Writes the seed corpus of the fuzz targets, in fuzz/seeds/<target>/, from the
test objects and the public keys that crates/ztdf/tests/fixtures holds.

    python3 -I fuzz/make-seeds.py

Nothing but the standard library is needed, and nothing is made up: a seed is
a fixture, cut or wrapped as its target reads its input (docs/fuzzing.md).
The seeds are small, about 40 kilobytes in all, and are committed: libFuzzer
starts from them instead of from nothing, and replays them on every run, which
makes each a regression test as well. What a run grows from them is not
committed.
"""

import base64
import json
import pathlib
import shutil
import sys
import zipfile

root = pathlib.Path(__file__).resolve().parent.parent
fixtures = root / "crates" / "ztdf" / "tests" / "fixtures"
seeds = root / "fuzz" / "seeds"

# The objects that are small: the one of two segments is two megabytes.
OBJECTS = [
    "hello",
    "empty",
    "hello-ec",
    "legacy-4.2.2",
    "with-assertion",
    "java-sdk",
    "js-sdk",
]


def write(target: str, name: str, data: bytes) -> None:
    directory = seeds / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data)


def pem_der(text: str) -> bytes:
    """The DER inside the first block of a PEM."""
    lines = [line for line in text.strip().splitlines() if not line.startswith("-----")]
    return base64.b64decode("".join(lines))


# What the first byte of the input of the two answer targets says: the low
# three bits choose the HTTP status, as fuzz/src/lib.rs `status_of` has it, and
# the next two the algorithm that the key is asked for, for the public key.
STATUS_OK, STATUS_BAD_REQUEST, STATUS_NOT_FOUND, STATUS_ERROR = 0, 3, 4, 5
RSA_2048, EC_P256, EC_P384, RSA_4096 = 0 << 3, 1 << 3, 2 << 3, 3 << 3


def main() -> int:
    if not fixtures.is_dir():
        print(f"no fixtures in {fixtures}", file=sys.stderr)
        return 1
    if seeds.exists():
        shutil.rmtree(seeds)

    # The objects as they are, and as a manifest, a zero byte and a payload.
    for name in OBJECTS:
        archive = (fixtures / f"{name}.tdf").read_bytes()
        write("archive", f"{name}.tdf", archive)
        with zipfile.ZipFile(fixtures / f"{name}.tdf") as zipped:
            manifest = zipped.read("0.manifest.json")
            payload = zipped.read("0.payload")
        write("manifest", name, manifest + b"\0" + payload)

    # The object of two segments is two megabytes: only its manifest, which says
    # two segments and has no payload to go with them, is a seed.
    with zipfile.ZipFile(fixtures / "two-segments.tdf") as zipped:
        two_segments = zipped.read("0.manifest.json")
    write("manifest", "two-segments", two_segments + b"\0")

    # What a run did not find by itself, and the tool's summary once fell over
    # on: two segments whose sizes, added, overflow. Coverage tells a fuzzer
    # nothing of an overflow, so the input that it needs is a seed.
    overflowing = json.loads(two_segments)
    segments = overflowing["encryptionInformation"]["integrityInformation"]["segments"]
    for segment in segments:
        segment["segmentSize"] = 2**63
        segment["encryptedSegmentSize"] = 2**63 + 28
    write(
        "manifest",
        "sizes-that-overflow",
        json.dumps(overflowing, separators=(",", ":")).encode() + b"\0",
    )

    # The keys, as a PEM and as the DER that is in it.
    for path in sorted((fixtures / "keys").glob("*.pem")):
        text = path.read_text()
        write("wrapping_key", path.name, text.encode())
        write("wrapping_key", path.name.removesuffix(".pem") + ".der", pem_der(text))

    # What a KAS answers when it is asked for its public key.
    def answer(selector: int, body: object) -> bytes:
        return bytes([selector]) + json.dumps(body, separators=(",", ":")).encode()

    keys = {
        "rsa-2048.pub": ("rsa-2048.pub.pem", RSA_2048),
        "rsa-2048.crt": ("rsa-2048.crt.pem", RSA_2048),
        "rsa-4096.pub": ("rsa-4096.pub.pem", RSA_4096),
        "ec-p256.pub": ("ec-p256.pub.pem", EC_P256),
        "ec-p256.crt": ("ec-p256.crt.pem", EC_P256),
        "ec-p384.pub": ("ec-p384.pub.pem", EC_P384),
    }
    for name, (file, algorithm) in keys.items():
        pem = (fixtures / "keys" / file).read_text()
        write(
            "public_key_answer",
            name,
            answer(STATUS_OK | algorithm, {"publicKey": pem, "kid": "r1"}),
        )
    write("public_key_answer", "no-key", answer(STATUS_OK, {"kid": "r1"}))
    write("public_key_answer", "empty-key", answer(STATUS_OK, {"publicKey": "", "kid": ""}))
    write(
        "public_key_answer",
        "not-found",
        answer(
            STATUS_NOT_FOUND,
            {"code": "not_found", "message": "invalid algorithm or format"},
        ),
    )
    write(
        "public_key_answer",
        "internal",
        answer(STATUS_ERROR, {"code": "internal", "message": "invalid config"}),
    )

    # What a KAS answers to a rewrap: the key, wrapped for the client, or why not.
    def rewrap(result: dict) -> object:
        return {
            "responses": [
                {"policyId": "policy", "results": [{"keyAccessObjectId": "kao-0", **result}]}
            ]
        }

    write(
        "rewrap_answer",
        "permit",
        answer(STATUS_OK, rewrap({"status": "permit", "kasWrappedKey": "AAAA"})),
    )
    write(
        "rewrap_answer",
        "fail",
        answer(
            STATUS_OK,
            rewrap({"status": "fail", "error": "forbidden: the policy is not met"}),
        ),
    )
    write(
        "rewrap_answer",
        "denied",
        answer(
            STATUS_BAD_REQUEST,
            {"code": "permission_denied", "message": "request denied"},
        ),
    )
    write("rewrap_answer", "nothing", answer(STATUS_OK, {"responses": []}))

    return 0


if __name__ == "__main__":
    sys.exit(main())
