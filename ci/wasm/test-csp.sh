#!/usr/bin/env bash
# Loads a page that uses the package under the content security policy of
# docs/wasm-package.md, in the browsers that CHROMEDRIVER and GECKODRIVER name
# (the paths of their drivers, as for wasm-bindgen-test-runner), and checks that
# it works, and that it stops working when a directive of the policy is taken
# away. The package is the one that build.sh or reproduce.sh made, in
# target/wasm-package/package, or the folder that is given.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
exec node "$here/csp/run.mjs" "$@"
