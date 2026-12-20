#!/usr/bin/env bash
# The WebAssembly package against the OpenTDF platform of ci/interop, from end
# to end, in Node.js (interop.mjs says what is checked). Run it with the stack up
# (ci/interop/stack.sh up) and the package built (ci/wasm/build.sh, or
# reproduce.sh): the package is the one in target/wasm-package/package, or the
# folder that is given. It installs otdfctl if it is missing.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
# shellcheck source=../interop/env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/../interop/env.sh"

"$here/../interop/fetch-otdfctl.sh"

export ZTDF_PLATFORM_URL=$platform_url
export ZTDF_TOKEN_URL=$token_url
export ZTDF_CLIENT_SECRET=$client_secret
export ZTDF_OTDFCTL=$interop_dir/state/bin/otdfctl
export ZTDF_OTDFCTL_HOME=$interop_dir/state/otdfctl-home
exec node "$here/interop.mjs" "${1:-$repo_root/target/wasm-package/package}"
