# shellcheck shell=bash
# Shared by the scripts of the WebAssembly package's job, which source it: the
# pins, and where the tools that install.sh puts in place are. A caller's
# WASM_TOOLCHAIN wins over the pin: `WASM_TOOLCHAIN=stable ci/wasm/build.sh`
# builds with the stable toolchain of the machine, and the bytes of the package
# are not the ones of the pin then.

wasm_ci_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
repo_root=$(cd "$wasm_ci_dir/../.." && pwd -P)
# WASM_STATE_DIR moves what install.sh puts in place: the offline test of the
# installer keeps it out of the real one.
state_dir=${WASM_STATE_DIR:-$wasm_ci_dir/state}

caller_toolchain=${WASM_TOOLCHAIN:-}
set -a
# shellcheck source=pins.env
# shellcheck source-path=SCRIPTDIR
source "$wasm_ci_dir/pins.env"
set +a
WASM_TOOLCHAIN=${caller_toolchain:-$WASM_TOOLCHAIN}

# What install.sh installs comes first, so that the version of the pins is the
# one that runs, and not one that the machine has.
PATH=$state_dir/bin:$PATH
export PATH
