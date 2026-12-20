#!/usr/bin/env bash
# Writes the test objects of crates/ztdf/tests/fixtures with otdfctl, against
# the running stack (ci/interop/stack.sh up), and next to each object its
# content key, `<name>.key`, which content-key.sh unwraps with the stack's KAS
# key. The tests' stand-in for the KAS answers with these keys, wrapped for the
# client as a KAS does, so the KAS key never leaves ci/interop/state, which
# git ignores.
#
# The objects change at every run (keys, IVs, the policy's UUID). Run this
# when a fixture has to change, not on every test run, and commit the result.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
fixtures="$here/../../crates/ztdf/tests/fixtures"
mkdir -p "$fixtures"

"$here/fetch-otdfctl.sh"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# encrypt NAME INPUT [OTDFCTL OPTIONS...] writes NAME.tdf, and NAME.key beside
# it. otdfctl reads its standard input when the input is empty, so that is
# closed.
encrypt() {
  local name=$1 input=$2
  shift 2
  otdfctl_as opentdf-sdk encrypt "$input" "$@" --out "$work/$name.tdf" </dev/null
  mv "$work/$name.tdf" "$fixtures/$name.tdf"
  "$here/content-key.sh" "$fixtures/$name.tdf" >"$fixtures/$name.key"
}

printf 'hello, ztdf\n' >"$work/hello.txt"
: >"$work/empty.txt"
# One byte more than the 2 MiB of a segment: two segments. The tests rebuild
# this plaintext, the line repeated, to compare.
{ yes 'ztdf fixture line' || true; } | head -c 2097153 >"$work/two-segments.txt"
cat >"$work/assertions.json" <<'JSON'
[{"id":"assertion1","type":"handling","scope":"tdo","appliesToState":"encrypted","statement":{"format":"json+stanag5636","schema":"urn:nato:stanag:5636:A:1:elements:json","value":"{\"ocl\":\"2024-10-21T20:47:36Z\"}"}}]
JSON

encrypt hello "$work/hello.txt"
encrypt empty "$work/empty.txt"
encrypt two-segments "$work/two-segments.txt"
encrypt legacy-4.2.2 "$work/hello.txt" --target-mode 4.2.2
encrypt with-assertion "$work/hello.txt" --with-assertions "$work/assertions.json"
encrypt hello-ec "$work/hello.txt" --wrapping-key-algorithm ec:secp256r1

ls -l "$fixtures"
