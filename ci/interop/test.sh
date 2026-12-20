#!/usr/bin/env bash
# The interoperability test, from end to end, in both directions. Objects that
# OpenTDF's own tool, otdfctl, writes against the local platform are decrypted
# by `ztdf decrypt`, which asks the platform's KAS for their keys. Objects that
# `ztdf encrypt` writes, for the key that the platform's KAS gives, are decrypted
# by otdfctl. Objects that must be refused are refused, and nothing is written
# for them.
#
# Run it with the stack up (ci/interop/stack.sh up). It builds the tool, and
# installs otdfctl if it is missing.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
root=$(cd "$here/../.." && pwd)

"$here/fetch-otdfctl.sh"
cargo build --locked --quiet --manifest-path "$root/Cargo.toml" --package ztdf-cli
ztdf=$(cargo metadata --locked --format-version 1 --no-deps --manifest-path "$root/Cargo.toml" |
  sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/debug/ztdf

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

export ZTDF_TOKEN
ZTDF_TOKEN=$(access_token opentdf-sdk)

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

# encrypt INPUT OBJECT [OTDFCTL OPTIONS...] writes OBJECT with otdfctl. It is
# given no standard input, which it reads when the input is empty.
encrypt() {
  local input=$1 object=$2
  shift 2
  otdfctl_as opentdf-sdk encrypt "$input" --out "$object" "$@" </dev/null >/dev/null
}

# decrypt OBJECT OUTPUT runs the tool under test against the platform.
decrypt() {
  "$ztdf" decrypt "$1" --output "$2" --kas-endpoint "$platform_url"
}

# The address that objects written by the tool under test record for the KAS.
kas_url=$platform_url/kas

# ztdf_encrypt INPUT OBJECT [ZTDF OPTIONS...] writes OBJECT with the tool under
# test, for the key that the platform's KAS gives.
ztdf_encrypt() {
  local input=$1 object=$2
  shift 2
  "$ztdf" encrypt "$input" --output "$object" --kas-url "$kas_url" --kas-endpoint "$platform_url" "$@"
}

# edit_object IN OUT WHAT [PATH VALUE] repacks an object, changed. WHAT is
# `manifest`, which sets the manifest's field at PATH (dots, and numbers for
# lists) to VALUE, `drop`, which leaves the field at PATH out, `payload`, which
# flips a bit in the middle of the payload, or `tag`, which flips one in the
# tag that ends it. The Zip archive stays valid: only the object is changed.
edit_object() {
  python3 -I - "$@" <<'PY'
import json, sys, zipfile

source, target, what = sys.argv[1:4]
with zipfile.ZipFile(source) as archive:
    parts = {info.filename: archive.read(info) for info in archive.infolist()}
if what in ("manifest", "drop"):
    path = sys.argv[4]
    manifest = json.loads(parts["0.manifest.json"])
    node = manifest
    keys = path.split(".")
    for key in keys[:-1]:
        node = node[int(key)] if isinstance(node, list) else node[key]
    if what == "drop":
        del node[keys[-1]]
    else:
        node[keys[-1]] = sys.argv[5]
    parts["0.manifest.json"] = json.dumps(manifest).encode()
else:
    payload = bytearray(parts["0.payload"])
    # `tag` flips a bit of the last byte, which is in the tag that ends the last
    # segment: what the manifest's hash of that segment is compared with.
    payload[-1 if what == "tag" else len(payload) // 2] ^= 1
    parts["0.payload"] = bytes(payload)
with zipfile.ZipFile(target, "w", zipfile.ZIP_STORED) as archive:
    for name in ("0.payload", "0.manifest.json"):
        archive.writestr(name, parts[name])
PY
}

# decrypts_to NAME INPUT OBJECT: OBJECT must decrypt to the content of INPUT.
decrypts_to() {
  local name=$1 input=$2 object=$3 output="$work/$1.out"
  if ! decrypt "$object" "$output" 2>"$work/$name.err"; then
    fail "$name: the object was refused: $(cat "$work/$name.err")"
  elif ! cmp -s "$input" "$output"; then
    fail "$name: the plaintext is not the file that was encrypted"
  else
    echo "ok: $name"
  fi
}

# otdfctl_decrypts NAME INPUT OBJECT: otdfctl, another implementation, must
# decrypt OBJECT to the content of INPUT.
otdfctl_decrypts() {
  local name=$1 input=$2 object=$3 output="$work/$1.otdfctl.out"
  if ! otdfctl_as opentdf-sdk decrypt "$object" --out "$output" </dev/null >/dev/null 2>"$work/$name.otdfctl.err"; then
    fail "$name: otdfctl refused the object: $(cat "$work/$name.otdfctl.err")"
  elif ! cmp -s "$input" "$output"; then
    fail "$name: otdfctl did not give back the file that was encrypted"
  else
    echo "ok: $name"
  fi
}

# is_refused NAME OBJECT PATTERN: OBJECT must be refused, with an error that
# matches PATTERN, and no plaintext written.
is_refused() {
  local name=$1 object=$2 pattern=$3 output="$work/$1.out"
  if decrypt "$object" "$output" 2>"$work/$name.err"; then
    fail "$name: the object was decrypted"
  elif ! grep -q -- "$pattern" "$work/$name.err"; then
    fail "$name: refused for another reason than $pattern: $(cat "$work/$name.err")"
  elif [[ -e "$output" ]]; then
    fail "$name: a file was written for a refused object"
  else
    echo "ok: $name"
  fi
}

printf 'hello from the interoperability test\n' >"$work/small.txt"
: >"$work/empty.txt"
head -c 5242880 /dev/urandom >"$work/three-segments.bin"

encrypt "$work/small.txt" "$work/small.tdf"
encrypt "$work/empty.txt" "$work/empty.tdf"
encrypt "$work/three-segments.bin" "$work/three-segments.tdf"
decrypts_to "a small file" "$work/small.txt" "$work/small.tdf"
decrypts_to "an empty file" "$work/empty.txt" "$work/empty.tdf"
decrypts_to "a file of three segments" "$work/three-segments.bin" "$work/three-segments.tdf"

# The object keeps the KAS's address that it was written for. The key request
# goes to the endpoint that the caller gives, so an address nobody serves is
# of no consequence.
edit_object "$work/small.tdf" "$work/elsewhere.tdf" manifest encryptionInformation.keyAccess.0.url http://kas.invalid/kas
decrypts_to "an object whose KAS address is not served" "$work/small.txt" "$work/elsewhere.tdf"

# The platform refuses a key to a caller without the attribute. Nobody holds this one.
suffix=$RANDOM
namespace=$(otdfctl_as opentdf policy namespaces create --name "interop-$suffix.test" --json </dev/null |
  sed -n 's/.*"id": *"\([^"]*\)".*/\1/p' | head -n 1)
otdfctl_as opentdf policy attributes create --namespace "$namespace" --name level --rule ANY_OF --value secret </dev/null >/dev/null
encrypt "$work/small.txt" "$work/attribute.tdf" --attr "https://interop-$suffix.test/attr/level/value/secret"
is_refused "an object under an attribute that nobody holds" "$work/attribute.tdf" permission_denied

edit_object "$work/small.tdf" "$work/policy.tdf" manifest encryptionInformation.policy "$(printf '{"uuid":"changed","body":{"dataAttributes":null,"dissem":null}}' | base64 | tr -d '\n')"
is_refused "an object whose policy was changed" "$work/policy.tdf" invalid_argument

edit_object "$work/small.tdf" "$work/payload.tdf" payload
is_refused "an object whose payload was changed" "$work/payload.tdf" "does not authenticate"

encrypt "$work/small.txt" "$work/legacy.tdf" --target-mode 4.2.2
is_refused "an object older than TDF 4.3.0" "$work/legacy.tdf" unsupported

# An object wrapped for an elliptic curve key, as otdfctl writes it for the KAS's
# P-256 key: the KAS does the key agreement, and gives the key as it does for an
# RSA object, so the tool sends the object's ephemeral key and nothing else.
encrypt "$work/small.txt" "$work/ec.tdf" --wrapping-key-algorithm ec:secp256r1
decrypts_to "an object wrapped for an elliptic curve key" "$work/small.txt" "$work/ec.tdf"
edit_object "$work/ec.tdf" "$work/ec-policy.tdf" manifest encryptionInformation.policy "$(printf '{"uuid":"changed","body":{"dataAttributes":null,"dissem":null}}' | base64 | tr -d '\n')"
is_refused "an elliptic curve object whose policy was changed" "$work/ec-policy.tdf" invalid_argument
edit_object "$work/ec.tdf" "$work/ec-no-key.tdf" manifest encryptionInformation.keyAccess.0.ephemeralPublicKey ""
is_refused "an elliptic curve object without its ephemeral key" "$work/ec-no-key.tdf" ephemeralPublicKey

# What the platform needs of a key access object (docs/interop-notes.md, K14):
# the identifier of the key, for an object wrapped for an elliptic curve key, and
# the version of the key access object's schema, for none.
edit_object "$work/ec.tdf" "$work/ec-no-kid.tdf" drop encryptionInformation.keyAccess.0.kid
is_refused "an elliptic curve object without the identifier of its key" "$work/ec-no-kid.tdf" "bad request"
edit_object "$work/ec.tdf" "$work/ec-no-version.tdf" drop encryptionInformation.keyAccess.0.schemaVersion
decrypts_to "an elliptic curve object without its key access schema version" "$work/small.txt" "$work/ec-no-version.tdf"
edit_object "$work/small.tdf" "$work/no-kid.tdf" drop encryptionInformation.keyAccess.0.kid
decrypts_to "an RSA object without the identifier of its key" "$work/small.txt" "$work/no-kid.tdf"
edit_object "$work/small.tdf" "$work/no-version.tdf" drop encryptionInformation.keyAccess.0.schemaVersion
decrypts_to "an RSA object without its key access schema version" "$work/small.txt" "$work/no-version.tdf"

if ZTDF_TOKEN=not-a-token decrypt "$work/small.tdf" "$work/token.out" 2>"$work/token.err"; then
  fail "a wrong token: the object was decrypted"
elif ! grep -q unauthenticated "$work/token.err"; then
  fail "a wrong token: refused for another reason: $(cat "$work/token.err")"
else
  echo "ok: a wrong token"
fi

# The other direction: what `ztdf encrypt` writes, for the key that the platform's
# KAS gives, is read by otdfctl and by the tool itself.
# write_object NAME INPUT [ZTDF OPTIONS...] writes "$work/written-NAME.tdf", and
# says what the tool said when it cannot.
write_object() {
  local name=$1 input=$2
  shift 2
  if ! ztdf_encrypt "$input" "$work/written-$name.tdf" "$@" 2>"$work/written-$name.err"; then
    fail "ztdf could not write $name: $(cat "$work/written-$name.err")"
  fi
}
write_object small "$work/small.txt"
write_object empty "$work/empty.txt"
write_object three-segments "$work/three-segments.bin"
write_object short-segments "$work/small.txt" --segment-size 8
for name in small empty three-segments short-segments; do
  case $name in
    empty) input=$work/empty.txt ;;
    three-segments) input=$work/three-segments.bin ;;
    *) input=$work/small.txt ;;
  esac
  otdfctl_decrypts "otdfctl reads what ztdf wrote: $name" "$input" "$work/written-$name.tdf"
  decrypts_to "ztdf reads what ztdf wrote: $name" "$input" "$work/written-$name.tdf"
done
if grep -Eq 'SHA-256 fingerprint [0-9a-f]{64}' "$work/written-small.err" 2>/dev/null; then
  echo "ok: the tool says the fingerprint of the key it wrapped for"
else
  fail "the tool did not say the fingerprint of the key: $(cat "$work/written-small.err")"
fi

# The key can also come from a file, with its identifier.
curl --fail --silent --show-error --header 'Content-Type: application/json' \
  --data '{"algorithm":"rsa:2048"}' "$platform_url/kas.AccessService/PublicKey" >"$work/public-key.json"
python3 -I - "$work/public-key.json" "$work/kas-key.pem" "$work/kas-key.kid" <<'PY'
import json, sys

answer = json.load(open(sys.argv[1]))
open(sys.argv[2], "w").write(answer["publicKey"])
open(sys.argv[3], "w").write(answer["kid"])
PY
if ! "$ztdf" encrypt "$work/small.txt" --output "$work/written-from-file.tdf" --kas-url "$kas_url" \
  --kas-public-key "$work/kas-key.pem" --kas-key-id "$(cat "$work/kas-key.kid")" 2>"$work/written-from-file.err"; then
  fail "ztdf could not write for a key from a file: $(cat "$work/written-from-file.err")"
fi
otdfctl_decrypts "otdfctl reads an object written for a key from a file" "$work/small.txt" "$work/written-from-file.tdf"

# An elliptic curve key: the KAS's P-256 key, asked for by its algorithm. This KAS
# keeps its keys on a file keyring and does not unwrap for a P-384 key
# (docs/interop-notes.md, K16): that curve is tried against the stack of ci/xtest.
write_object ec "$work/small.txt" --algorithm ec:secp256r1
otdfctl_decrypts "otdfctl reads what ztdf wrote for a P-256 key" "$work/small.txt" "$work/written-ec.tdf"
decrypts_to "ztdf reads what ztdf wrote for a P-256 key" "$work/small.txt" "$work/written-ec.tdf"
ec_summary=$("$ztdf" inspect "$work/written-ec.tdf" 2>&1)
if grep -q 'ec-wrapped' <<<"$ec_summary"; then
  echo "ok: the object written for a P-256 key says that it is ec-wrapped"
else
  fail "the object written for a P-256 key does not say that it is ec-wrapped: $ec_summary"
fi

# An object written for an attribute that nobody holds is refused by the KAS,
# whoever wrote it.
write_object attribute "$work/small.txt" --attr "https://interop-$suffix.test/attr/level/value/secret"
if otdfctl_as opentdf-sdk decrypt "$work/written-attribute.tdf" --out "$work/written-attribute.out" </dev/null >/dev/null 2>"$work/written-attribute.err"; then
  fail "an object written under an attribute that nobody holds: the object was decrypted"
elif ! grep -q permission_denied "$work/written-attribute.err"; then
  fail "an object written under an attribute that nobody holds: refused for another reason: $(cat "$work/written-attribute.err")"
else
  echo "ok: an object written under an attribute that nobody holds"
fi

# What the tool refuses to write, and says why, before it writes anything.
refuses_to_write() {
  local name=$1 pattern=$2
  shift 2
  if "$ztdf" encrypt "$work/small.txt" --output "$work/refused.tdf" --kas-url "$kas_url" "$@" 2>"$work/refused.err"; then
    fail "$name: an object was written"
  elif ! grep -q -- "$pattern" "$work/refused.err"; then
    fail "$name: refused for another reason than $pattern: $(cat "$work/refused.err")"
  elif [[ -e "$work/refused.tdf" ]]; then
    fail "$name: a file was written for a refused object"
  else
    echo "ok: $name"
  fi
}
refuses_to_write "a name that is not an attribute value" "not an attribute value" \
  --kas-endpoint "$platform_url" --attr level
refuses_to_write "a key request over plain http to another machine" "plain http" \
  --kas-endpoint http://kas.invalid
refuses_to_write "a segment size of zero" "segment size" \
  --kas-endpoint "$platform_url" --segment-size 0
# The KAS's key comes one way, and a key from a file comes with its identifier,
# which the object records.
refuses_to_write "a key from a file without its identifier" "--kas-key-id" \
  --kas-public-key "$work/kas-key.pem"
refuses_to_write "no way to the KAS's key" "--kas-endpoint" \
  --segment-size 8
refuses_to_write "two ways to the KAS's key" "one of" \
  --kas-endpoint "$platform_url" --kas-public-key "$work/kas-key.pem" --kas-key-id r1
refuses_to_write "an algorithm for a key from a file" "--algorithm" \
  --kas-public-key "$work/kas-key.pem" --kas-key-id r1 --algorithm rsa:2048
refuses_to_write "a name that is not an algorithm" "rsa:2048" \
  --kas-endpoint "$platform_url" --algorithm aes:256

# What the library writes is checked by decrypting, whoever wrote the changes.
edit_object "$work/written-three-segments.tdf" "$work/written-body.tdf" payload
is_refused "an object that ztdf wrote, whose ciphertext was changed" "$work/written-body.tdf" "does not authenticate"

# `ztdf inspect` says what an object holds, and what can be checked without its key.
if ! "$ztdf" inspect "$work/written-three-segments.tdf" >"$work/inspect.out" 2>"$work/inspect.err"; then
  fail "inspect refused an object that ztdf wrote: $(cat "$work/inspect.err")"
elif ! grep -q 'schema version: 4.3.0' "$work/inspect.out" || ! grep -q 'kid r1' "$work/inspect.out" ||
  ! grep -q '3 segments' "$work/inspect.out" || ! grep -q 'checks that need no key: passed' "$work/inspect.out"; then
  fail "inspect did not say what the object holds: $(cat "$work/inspect.out")"
else
  echo "ok: inspect says what an object holds"
fi
"$ztdf" inspect "$work/small.tdf" --json >"$work/inspect.json" 2>"$work/inspect-json.err" || true
if python3 -I -c 'import json, sys; d = json.load(open(sys.argv[1])); assert d["schemaVersion"] == "4.3.0" and len(d["keyAccess"]) == 1' "$work/inspect.json" 2>/dev/null; then
  echo "ok: inspect --json describes an object that otdfctl wrote"
else
  fail "inspect --json did not describe the object that otdfctl wrote"
fi
# Without the key, a change of the ciphertext cannot be seen (decrypting sees it),
# but a change of the tag that a segment's hash is compared with can.
edit_object "$work/written-three-segments.tdf" "$work/written-changed.tdf" tag
if "$ztdf" inspect "$work/written-changed.tdf" >"$work/inspect-changed.out" 2>&1; then
  fail "inspect passed an object whose last segment's tag was changed"
elif ! grep -q 'segment 2' "$work/inspect-changed.out"; then
  fail "inspect refused a changed object for another reason: $(cat "$work/inspect-changed.out")"
else
  echo "ok: inspect refuses an object whose last segment's tag was changed"
fi
if "$ztdf" inspect "$work/written-body.tdf" >/dev/null 2>&1; then
  echo "ok: inspect does not claim to see a change of the ciphertext"
else
  fail "inspect refused an object whose ciphertext was changed, which only the key can tell"
fi

if ((failures > 0)); then
  echo "$failures check(s) failed." >&2
  exit 1
fi
echo "All checks passed."
