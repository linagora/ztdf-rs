#!/usr/bin/env bash
# Runs the offline tests of the WebAssembly package's job. They need no
# network, no browser and no build, so that the CI runs them with the format,
# the lint and the unit tests, on every push:
#
#   test-pins.sh      the pins, and what else names the same things
#   test-install.sh   the installer of the command line tool of wasm-bindgen
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

"$here/test-pins.sh"
"$here/test-install.sh"
