#!/usr/bin/env bash
# The tests of crates/ztdf-wasm, which run the module itself, where the package
# runs: in Node.js, and in each browser that WASM_BROWSERS names (see
# browsers.sh) as a page and as a dedicated worker. It is the same test files in
# every environment, so that what differs between engines shows. Files that are
# given are the only ones run, as the names of the tests of crates/ztdf-wasm/tests
# (`test-module.sh package panic`).
#
# The tests are built with the toolchain of pins.env, and run by the
# wasm-bindgen-test-runner that install.sh puts in place.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
# shellcheck source=browsers.sh
# shellcheck source-path=SCRIPTDIR
source "$here/browsers.sh"
cd "$repo_root"

runner=$(wasm-bindgen-test-runner --version 2>/dev/null || true)
if [[ "$runner" != "wasm-bindgen-test-runner $WASM_BINDGEN_VERSION" ]]; then
  echo "wasm-bindgen-test-runner $WASM_BINDGEN_VERSION is needed, and this machine has '${runner:-none}': run ci/wasm/install.sh." >&2
  exit 1
fi

tests=()
for name in "$@"; do tests+=(--test "$name"); done

# The memory test takes a few seconds with the optimisations off, and the runner
# waits for twenty by default: a slow machine must not fail it for that.
export WASM_BINDGEN_TEST_TIMEOUT=${WASM_BINDGEN_TEST_TIMEOUT:-180}

# run NAME [VARIABLE=VALUE...] runs the tests in one environment.
run() {
  local name=$1
  shift
  echo "== $name"
  env "$@" cargo "+$WASM_TOOLCHAIN" test -p ztdf-wasm --target wasm32-unknown-unknown --locked ${tests[@]+"${tests[@]}"}
}

run node
for browser in $wasm_browsers; do
  # A runner that has two drivers takes one of them, so each is given alone.
  case $browser in
    chrome) other=GECKODRIVER ;;
    firefox) other=CHROMEDRIVER ;;
  esac
  run "$browser" -u "$other" WASM_BINDGEN_USE_BROWSER=1
  run "$browser, in a dedicated worker" -u "$other" WASM_BINDGEN_USE_DEDICATED_WORKER=1
done
