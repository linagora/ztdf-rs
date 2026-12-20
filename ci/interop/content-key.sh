#!/usr/bin/env bash
# Prints the content key of a TDF object that was written for the interop
# stack's KAS: the 32 bytes that its payload is encrypted with, as lowercase
# hexadecimal digits. It unwraps the key of the object's key access object
# with the KAS's key, which stays in ci/interop/state/keys, where git does not
# look: the RSA key for a `wrapped` object, the P-256 key for an `ec-wrapped`
# one. KAS_PRIVATE_KEY and KAS_EC_PRIVATE_KEY name the keys of another stack's
# KAS, such as the one of ci/xtest.
#
#   content-key.sh OBJECT.tdf
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
object=${1:?usage: content-key.sh OBJECT.tdf}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

python3 -I - "$object" "$work" <<'PY'
import base64, json, sys, zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    manifest = json.loads(archive.read("0.manifest.json"))
key_access = manifest["encryptionInformation"]["keyAccess"][0]
work = sys.argv[2]
wrapped = base64.b64decode(key_access["wrappedKey"])
with open(f"{work}/type", "w") as out:
    out.write(key_access["type"])
with open(f"{work}/wrapped-key", "wb") as out:
    out.write(wrapped)
if key_access["type"] == "ec-wrapped":
    with open(f"{work}/ephemeral.pem", "w") as out:
        out.write(key_access["ephemeralPublicKey"])
    # The wrapped key is a 12 byte nonce, 32 bytes of ciphertext and a 16 byte tag.
    with open(f"{work}/nonce.hex", "w") as out:
        out.write(wrapped[:12].hex())
    with open(f"{work}/ciphertext", "wb") as out:
        out.write(wrapped[12:-16])
PY

case "$(<"$work/type")" in
  wrapped)
    # The platform wraps keys with RSAES-OAEP, SHA-1 for the hash and the mask.
    openssl pkeyutl -decrypt -inkey "${KAS_PRIVATE_KEY:-$here/state/keys/kas-private.pem}" -in "$work/wrapped-key" \
      -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1 -pkeyopt rsa_mgf1_md:sha1 |
      od -An -v -tx1 | tr -d ' \n'
    echo
    ;;
  ec-wrapped)
    # The key agreement of the KAS's key and the object's ephemeral key, then
    # HKDF with SHA-256 and the salt SHA-256("TDF") (docs/interop-notes.md,
    # O22), then AES-256-GCM. The tag is not checked here: the counter mode of
    # the cipher gives the plaintext, from the block of counter 2 on, and it
    # is the policy binding that says whether it is the key.
    openssl pkeyutl -derive -inkey "${KAS_EC_PRIVATE_KEY:-$here/state/keys/kas-ec-private.pem}" \
      -peerkey "$work/ephemeral.pem" -out "$work/shared"
    salt=$(printf TDF | openssl dgst -sha256 -binary | od -An -v -tx1 | tr -d ' \n')
    secret=$(od -An -v -tx1 "$work/shared" | tr -d ' \n')
    wrapping_key=$(openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt "hexkey:$secret" \
      -kdfopt "hexsalt:$salt" HKDF | tr -d ':' | tr 'A-F' 'a-f')
    openssl enc -d -aes-256-ctr -K "$wrapping_key" -iv "$(<"$work/nonce.hex")00000002" \
      -in "$work/ciphertext" | od -An -v -tx1 | tr -d ' \n'
    echo
    ;;
  *)
    echo "content-key.sh: a key access object of the type $(<"$work/type") is not read" >&2
    exit 1
    ;;
esac
