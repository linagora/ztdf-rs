#!/usr/bin/env bash
# The offline test of the pins of the WebAssembly package's job
# (ci/wasm/pins.env): they say what they must, and agree with what else in the
# repository names the same thing. It reads files only.
#
# The command line tool of wasm-bindgen must be of the version of the
# `wasm-bindgen` crate that the module is built with, and its test runner of
# the version of the test crates: a move of one in one place and not in the
# other would make a package that does not load, or tests that do not run.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() { echo "ok: $*"; }

# pin NAME prints the value of NAME in pins.env.
pin() {
  sed -n "s/^$1=//p" "$here/pins.env"
}

# locked CRATE prints the version of CRATE in Cargo.lock.
locked() {
  sed -n "/^name = \"$1\"\$/{n;s/^version = \"\\(.*\\)\"\$/\\1/p;}" "$root/Cargo.lock"
}

for name in WASM_TOOLCHAIN WASM_BINDGEN_VERSION WASM_RUNNER NODE_VERSION; do
  if [[ -n "$(pin "$name")" ]]; then
    pass "$name is pinned"
  else
    fail "pins.env pins no $name"
  fi
done

bindgen=$(pin WASM_BINDGEN_VERSION)
for crate in wasm-bindgen wasm-bindgen-test-shared; do
  version=$(locked "$crate")
  if [[ "$version" == "$bindgen" ]]; then
    pass "$crate of Cargo.lock is the version of the tool, $bindgen"
  else
    fail "Cargo.lock has $crate ${version:-none}, and the tool is pinned at $bindgen"
  fi
done
if grep -q "^wasm-bindgen = \"=$bindgen\"\$" "$root/crates/ztdf-wasm/Cargo.toml"; then
  pass "crates/ztdf-wasm holds the wasm-bindgen crate at the version of the tool"
else
  fail "crates/ztdf-wasm does not hold wasm-bindgen at =$bindgen"
fi

# The tool is installed from archives that fetch-wasm-bindgen.sh checks against
# wasm-bindgen.sha256: one line for each kind of machine that it installs on.
for target in aarch64-apple-darwin aarch64-unknown-linux-musl x86_64-unknown-linux-musl; do
  asset="wasm-bindgen-$bindgen-$target.tar.gz"
  digest=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$here/wasm-bindgen.sha256")
  if [[ "$digest" =~ ^[0-9a-f]{64}$ ]]; then
    pass "wasm-bindgen.sha256 has the checksum of $asset"
  else
    fail "wasm-bindgen.sha256 has no checksum for $asset"
  fi
done
if awk -v version="$bindgen" 'index($2, "wasm-bindgen-" version "-") != 1 { bad = 1 } END { exit bad }' \
  "$here/wasm-bindgen.sha256"; then
  pass "wasm-bindgen.sha256 holds nothing of another version"
else
  fail "wasm-bindgen.sha256 holds a line that is not of version $bindgen"
fi

# One toolchain does the builds and the checks of the minimum supported
# version: the one of `rust-version`.
msrv=$(sed -n 's/^rust-version = "\(.*\)"$/\1/p' "$root/Cargo.toml")
if [[ "$(pin WASM_TOOLCHAIN)" == "$msrv" || "$(pin WASM_TOOLCHAIN)" == "$msrv".* ]]; then
  pass "WASM_TOOLCHAIN is a release of the minimum supported version, $msrv"
else
  fail "WASM_TOOLCHAIN is $(pin WASM_TOOLCHAIN), and rust-version is $msrv"
fi

# The profile that builds the module is in the manifest, and not in the
# environment of a job: whoever builds it gets the same options.
profile=$(awk '/^\[profile\.wasm\]$/ { found = 1; next } /^\[/ { found = 0 } found' "$root/Cargo.toml")
for setting in 'inherits = "release"' 'opt-level = 3' 'lto = true' 'codegen-units = 1' 'panic = "abort"'; do
  if grep -qxF "$setting" <<<"$profile"; then
    pass "the profile wasm has $setting"
  else
    fail "the profile wasm of Cargo.toml lacks $setting"
  fi
done

# The job that builds the package runs on the host that the pins name: cargo
# puts the host into the hash of each crate, so the same bytes are promised
# there and nowhere else, and a `-latest` that moves would change them.
runner=$(awk '/^  wasm:$/ { found = 1; next } /^  [a-z-]+:$/ { found = 0 } found && $1 == "runs-on:" { print $2; exit }' \
  "$root/.github/workflows/ci.yml")
if [[ -n "$runner" && "$runner" == "$(pin WASM_RUNNER)" ]]; then
  pass "the job wasm of the workflow runs on $runner, the host of the pins"
else
  fail "the job wasm of the workflow runs on '${runner:-nothing}', and the pins say $(pin WASM_RUNNER)"
fi

if ((failures > 0)); then
  echo "$failures check(s) failed." >&2
  exit 1
fi
