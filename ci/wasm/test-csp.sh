#!/usr/bin/env bash
# Loads a page that uses the package under the content security policy of
# docs/wasm-package.md, in the browsers that WASM_BROWSERS names (see
# browsers.sh), and checks that it works, and that it stops working when a
# directive of the policy, or a header of the CORS answer of the KAS, is taken
# away. The package is the one that build.sh or reproduce.sh made, in
# target/wasm-package/package, or the folder that is given.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
# shellcheck source=browsers.sh
# shellcheck source-path=SCRIPTDIR
source "$here/browsers.sh"

exec node "$here/csp/run.mjs" "${1:-$repo_root/target/wasm-package/package}"
