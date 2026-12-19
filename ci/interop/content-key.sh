#!/usr/bin/env bash
# Prints the content key of a TDF object that was written for the interop
# stack's KAS: the 32 bytes that its payload is encrypted with, as lowercase
# hexadecimal digits. It unwraps the key of the object's key access object
# with the KAS's RSA key, which stays in ci/interop/state/keys, where git
# does not look. KAS_PRIVATE_KEY names the key of another stack's KAS, such as
# the one of ci/xtest.
#
#   content-key.sh OBJECT.tdf
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
object=${1:?usage: content-key.sh OBJECT.tdf}

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

python3 -I - "$object" "$work/wrapped-key" <<'PY'
import base64, json, sys, zipfile

with zipfile.ZipFile(sys.argv[1]) as archive:
    manifest = json.loads(archive.read("0.manifest.json"))
wrapped = manifest["encryptionInformation"]["keyAccess"][0]["wrappedKey"]
with open(sys.argv[2], "wb") as out:
    out.write(base64.b64decode(wrapped))
PY

# The platform wraps keys with RSAES-OAEP, SHA-1 for the hash and the mask.
openssl pkeyutl -decrypt -inkey "${KAS_PRIVATE_KEY:-$here/state/keys/kas-private.pem}" -in "$work/wrapped-key" \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha1 -pkeyopt rsa_mgf1_md:sha1 |
  od -An -v -tx1 | tr -d ' \n'
echo
