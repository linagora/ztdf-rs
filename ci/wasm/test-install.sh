#!/usr/bin/env bash
# The offline test of the installer of the command line tool of wasm-bindgen
# (ci/wasm/fetch-wasm-bindgen.sh): it installs nothing that does not match the
# checksum that wasm-bindgen.sha256 holds, and leaves alone what is installed
# already at the pinned version. A `curl` that serves what the test wants stands
# in for the network.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() { echo "ok: $*"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

# A curl that writes what the test serves, and says that it was called.
cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
output=
while (($# > 0)); do
  if [[ "$1" == --output ]]; then output=$2; shift; fi
  shift
done
echo called >>"$FAKE_CURL_LOG"
printf 'not what the release publishes' >"$output"
EOF
chmod +x "$work/bin/curl"
export FAKE_CURL_LOG=$work/curl.log
: >"$FAKE_CURL_LOG"

# A download that does not match its checksum is refused, and nothing of it is
# installed.
if PATH="$work/bin:$PATH" WASM_STATE_DIR="$work/state" "$here/fetch-wasm-bindgen.sh" 2>"$work/error"; then
  fail "the installer took a download that does not match its checksum"
elif grep -q "does not match its checksum" "$work/error"; then
  pass "the installer refuses a download that does not match its checksum"
else
  fail "the installer failed, but not on the checksum: $(cat "$work/error")"
fi
if [[ -e "$work/state/bin/wasm-bindgen" ]]; then
  fail "the installer left a tool that did not match its checksum"
else
  pass "the installer installs nothing of a download that it refused"
fi

# What is installed at the pinned version is left as it is: nothing is fetched.
version=$(sed -n 's/^WASM_BINDGEN_VERSION=//p' "$here/pins.env")
mkdir -p "$work/installed/bin"
printf '#!/bin/sh\necho "wasm-bindgen %s"\n' "$version" >"$work/installed/bin/wasm-bindgen"
printf '#!/bin/sh\n' >"$work/installed/bin/wasm-bindgen-test-runner"
chmod +x "$work/installed/bin/wasm-bindgen" "$work/installed/bin/wasm-bindgen-test-runner"
: >"$FAKE_CURL_LOG"
if PATH="$work/bin:$PATH" WASM_STATE_DIR="$work/installed" "$here/fetch-wasm-bindgen.sh" \
  && [[ ! -s "$FAKE_CURL_LOG" ]]; then
  pass "the installer leaves a tool that is installed at the pinned version"
else
  fail "the installer fetched a tool that was installed at the pinned version"
fi

if ((failures > 0)); then
  echo "$failures check(s) failed." >&2
  exit 1
fi
