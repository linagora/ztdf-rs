# shellcheck shell=bash
# Shared by the scripts of the fuzzing job, which source it: the pins, and where
# the fuzz crate is. FUZZ_TOOLCHAIN and FUZZ_SECONDS, when the caller sets them,
# win over the pins: `FUZZ_TOOLCHAIN=nightly ci/fuzz/run.sh` fuzzes with the
# nightly toolchain of the machine, and FUZZ_SECONDS=600 for ten minutes a
# target.

fuzz_ci_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$fuzz_ci_dir/../.." && pwd)
fuzz_dir=$repo_root/fuzz

caller_toolchain=${FUZZ_TOOLCHAIN:-}
caller_seconds=${FUZZ_SECONDS:-}
set -a
# shellcheck source=pins.env
# shellcheck source-path=SCRIPTDIR
source "$fuzz_ci_dir/pins.env"
set +a
FUZZ_TOOLCHAIN=${caller_toolchain:-$FUZZ_TOOLCHAIN}
FUZZ_SECONDS=${caller_seconds:-$FUZZ_SECONDS}
