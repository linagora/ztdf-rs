#!/usr/bin/env bash
# Installs what the WebAssembly package's job needs: the toolchain that the
# pins name, with the WebAssembly target, and the command line tool of
# wasm-bindgen at the version that they name. What is installed already is
# left as it is. Node.js, npm and the browsers are the machine's: the
# workflow sets Node.js up, and the runner image carries the browsers.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

rustup toolchain install "$WASM_TOOLCHAIN" --profile minimal --target wasm32-unknown-unknown
"$here/fetch-wasm-bindgen.sh"
wasm-bindgen --version
