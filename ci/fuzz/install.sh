#!/usr/bin/env bash
# Installs what the fuzzing job needs: the nightly toolchain that the pins name,
# and cargo-fuzz at the version that they name. What is installed already is
# left as it is.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

rustup toolchain install "$FUZZ_TOOLCHAIN" --profile minimal

installed=$(cargo "+$FUZZ_TOOLCHAIN" fuzz --version 2>/dev/null || true)
if [[ "$installed" != "cargo-fuzz $CARGO_FUZZ_VERSION" ]]; then
  # With the toolchain of the machine, which is stable: the tool is not what
  # is fuzzed, and needs no nightly of its own to be built.
  cargo install cargo-fuzz --version "$CARGO_FUZZ_VERSION" --locked --force
fi
cargo "+$FUZZ_TOOLCHAIN" fuzz --version
