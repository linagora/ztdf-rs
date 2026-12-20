#!/usr/bin/env bash
# Installs the command line tool of wasm-bindgen, and the runner of its tests,
# in ci/wasm/state/bin/, after checking the download against the checksums of
# wasm-bindgen.sha256. The release is the one of WASM_BINDGEN_VERSION in
# pins.env, which is the version of the `wasm-bindgen` crate of Cargo.lock: the
# tool must be of the same version as the crate that its input was built with.
#
# The checksums are the ones that the release publishes for its archives. To
# move to another version, change the pin, replace the lines of
# wasm-bindgen.sha256, and say so in the commit.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
dest=$state_dir/bin

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=x86_64-unknown-linux-musl ;;
  Linux-aarch64 | Linux-arm64) target=aarch64-unknown-linux-musl ;;
  Darwin-arm64) target=aarch64-apple-darwin ;;
  *)
    echo "No wasm-bindgen $WASM_BINDGEN_VERSION in wasm-bindgen.sha256 for $(uname -s) on $(uname -m)." >&2
    exit 1
    ;;
esac
asset="wasm-bindgen-$WASM_BINDGEN_VERSION-$target.tar.gz"

if [[ -x "$dest/wasm-bindgen" && -x "$dest/wasm-bindgen-test-runner" ]]; then
  installed=$("$dest/wasm-bindgen" --version 2>/dev/null || true)
  if [[ "$installed" == "wasm-bindgen $WASM_BINDGEN_VERSION" ]]; then
    exit 0
  fi
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl --fail --silent --show-error --location \
  --output "$work/$asset" \
  "https://github.com/wasm-bindgen/wasm-bindgen/releases/download/$WASM_BINDGEN_VERSION/$asset"

expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$here/wasm-bindgen.sha256")
if [[ -z "$expected" ]]; then
  echo "wasm-bindgen.sha256 has no checksum for $asset." >&2
  exit 1
fi
if command -v sha256sum >/dev/null; then
  actual=$(sha256sum "$work/$asset" | awk '{ print $1 }')
else
  actual=$(shasum -a 256 "$work/$asset" | awk '{ print $1 }')
fi
if [[ "$actual" != "$expected" ]]; then
  echo "$asset does not match its checksum: expected $expected, got $actual." >&2
  exit 1
fi

# The archive holds a folder of the name of the asset, with the tools in it.
mkdir "$work/unpacked"
tar -xzf "$work/$asset" -C "$work/unpacked"
mkdir -p "$dest"
for tool in wasm-bindgen wasm-bindgen-test-runner; do
  mv "$work/unpacked/wasm-bindgen-$WASM_BINDGEN_VERSION-$target/$tool" "$dest/$tool"
  chmod +x "$dest/$tool"
done
echo "Installed wasm-bindgen $WASM_BINDGEN_VERSION ($target) in $dest."
