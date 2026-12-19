#!/usr/bin/env bash
# Installs the adapter in the suite's checkout as the SDK ztdf, version main:
# xtest/sdk/ztdf/dist/main/ holds the adapter (cli.sh), the features that the
# library declares (features.txt) and the command line tool (ztdf), which this
# builds in release mode unless ZTDF_BIN names one to use.
#
# Run ci/xtest/checkout.sh first.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

if [[ ! -d "$suite/xtest" ]]; then
  echo "No checkout of the suite in $suite: run ci/xtest/checkout.sh first." >&2
  exit 1
fi

ztdf=${ZTDF_BIN:-}
if [[ -z "$ztdf" ]]; then
  cargo build --release --locked --quiet --manifest-path "$repo_root/Cargo.toml" --package ztdf-cli
  ztdf=$(cargo metadata --locked --format-version 1 --no-deps --manifest-path "$repo_root/Cargo.toml" |
    sed -n 's/.*"target_directory":"\([^"]*\)".*/\1/p')/release/ztdf
fi

dist="$suite/xtest/sdk/ztdf/dist/main"
mkdir -p "$dist"
install -m 755 "$here/adapter/cli.sh" "$dist/cli.sh"
install -m 644 "$here/features.txt" "$dist/features.txt"
install -m 755 "$ztdf" "$dist/ztdf"
echo "Installed the adapter and $("$dist/ztdf" --version) in $dist."
