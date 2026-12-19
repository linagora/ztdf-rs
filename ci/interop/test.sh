#!/usr/bin/env bash
# The interoperability test, from end to end: objects that OpenTDF's own tool,
# otdfctl, writes against the local platform are decrypted by `ztdf decrypt`,
# which asks the platform's KAS for their keys. Objects that must be refused
# are refused, and nothing is written for them.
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

# edit_object IN OUT WHAT [PATH VALUE] repacks an object, changed. WHAT is
# `manifest`, which sets the manifest's field at PATH (dots, and numbers for
# lists) to VALUE, or `payload`, which flips a bit in the middle of the
# payload. The Zip archive stays valid: only the object is changed.
edit_object() {
  python3 -I - "$@" <<'PY'
import json, sys, zipfile

source, target, what = sys.argv[1:4]
with zipfile.ZipFile(source) as archive:
    parts = {info.filename: archive.read(info) for info in archive.infolist()}
if what == "manifest":
    path, value = sys.argv[4:6]
    manifest = json.loads(parts["0.manifest.json"])
    node = manifest
    keys = path.split(".")
    for key in keys[:-1]:
        node = node[int(key)] if isinstance(node, list) else node[key]
    node[keys[-1]] = value
    parts["0.manifest.json"] = json.dumps(manifest).encode()
else:
    payload = bytearray(parts["0.payload"])
    payload[len(payload) // 2] ^= 1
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

if ZTDF_TOKEN=not-a-token decrypt "$work/small.tdf" "$work/token.out" 2>"$work/token.err"; then
  fail "a wrong token: the object was decrypted"
elif ! grep -q unauthenticated "$work/token.err"; then
  fail "a wrong token: refused for another reason: $(cat "$work/token.err")"
else
  echo "ok: a wrong token"
fi

if ((failures > 0)); then
  echo "$failures check(s) failed." >&2
  exit 1
fi
echo "All checks passed."
