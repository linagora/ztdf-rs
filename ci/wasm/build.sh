#!/usr/bin/env bash
# Builds the WebAssembly package of this checkout, and puts it in OUT
# (target/wasm-package by default):
#
#   OUT/package/                    the files of the package
#   OUT/linagora-ztdf-VERSION.tgz   what `npm pack` makes of them
#   OUT/SHA256SUMS                  the checksum of each of them
#
# The toolchain and the tool that make it are the ones of pins.env, which
# install.sh puts in place. Two builds of the same commit, on the same kind of
# machine, make the same files: that is what reproduce.sh checks, and what the
# options below are for. docs/wasm-package.md says how to check a build.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
out=${1:-$repo_root/target/wasm-package}

installed=$(wasm-bindgen --version 2>/dev/null || true)
if [[ "$installed" != "wasm-bindgen $WASM_BINDGEN_VERSION" ]]; then
  echo "wasm-bindgen $WASM_BINDGEN_VERSION is needed, and this machine has '${installed:-none}': run ci/wasm/install.sh." >&2
  exit 1
fi
# The tool must be of the version of the crate that the module was built with.
locked=$(sed -n '/^name = "wasm-bindgen"$/{n;s/^version = "\(.*\)"$/\1/p;}' "$repo_root/Cargo.lock")
if [[ "$locked" != "$WASM_BINDGEN_VERSION" ]]; then
  echo "Cargo.lock has wasm-bindgen $locked, and pins.env pins the tool at $WASM_BINDGEN_VERSION." >&2
  exit 1
fi
version=$(awk '/^\[workspace.package\]/ { found = 1; next } /^\[/ { found = 0 } found && $1 == "version" { gsub(/"/, "", $3); print $3 }' "$repo_root/Cargo.toml")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The paths of this machine are not in the module: the checkout is /build and
# the cargo home /cargo. Without that, two builds of one commit in two places
# differ, and the module tells whoever reads it where its builder keeps its
# files. What the environment would add to the flags is not wanted: the
# options of the build are in the profile `wasm` of Cargo.toml, and here.
unset CARGO_ENCODED_RUSTFLAGS CARGO_BUILD_RUSTFLAGS CARGO_TARGET_DIR CARGO_BUILD_TARGET_DIR RUSTC_WRAPPER
cargo_home=${CARGO_HOME:-$HOME/.cargo}
mkdir -p "$cargo_home"
# A path has two spellings where a folder of it is a link, as /tmp is on macOS:
# the one that the caller wrote, and the one that the compiler is given by
# cargo, which asks the system where it is. Both are mapped.
remap=
for path in "$repo_root:/build" "$(cd "$here/../.." && pwd):/build" \
  "$cargo_home:/cargo" "$(cd "$cargo_home" && pwd -P):/cargo"; do
  remap+=" --remap-path-prefix=${path%:*}=${path##*:}"
done
export RUSTFLAGS=${remap# }
(
  cd "$repo_root"
  cargo "+$WASM_TOOLCHAIN" build -p ztdf-wasm --target wasm32-unknown-unknown --profile wasm --locked
)

# The module has the same bytes for every target of wasm-bindgen, and only its
# glue differs: the glue for the web is the package's, with the entry for
# Node.js that is written by hand. The names of the functions and the producers
# are not kept, which costs nothing on the wire and keeps the module the same.
wasm-bindgen --target web --out-dir "$work/glue" --out-name ztdf \
  --remove-name-section --remove-producers-section \
  "$repo_root/target/wasm32-unknown-unknown/wasm/ztdf_wasm.wasm"

package=$work/package
mkdir "$package"
for file in ztdf.js ztdf.d.ts ztdf_bg.wasm ztdf_bg.wasm.d.ts; do
  cp "$work/glue/$file" "$package/$file"
done
for file in node.js node.d.ts README.md; do
  cp "$repo_root/crates/ztdf-wasm/package/$file" "$package/$file"
done
sed "s/@VERSION@/$version/" "$repo_root/crates/ztdf-wasm/package/package.json.in" >"$package/package.json"
cp "$repo_root/LICENSE" "$package/LICENSE"

mkdir -p "$out"
rm -rf "${out:?}/package" "$out/SHA256SUMS" "$out"/*.tgz
cp -R "$package" "$out/package"
# `npm pack` fixes the dates, the owners and the compression of the archive, so
# that the same files make the same archive.
(cd "$out" && npm_config_update_notifier=false npm pack ./package --silent >/dev/null)

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}
(
  cd "$out"
  # shellcheck disable=SC2046
  sha256 $(find package -type f | LC_ALL=C sort) ./*.tgz >SHA256SUMS
)
cat "$out/SHA256SUMS"
echo "Built $out (version $version, toolchain $WASM_TOOLCHAIN, wasm-bindgen $WASM_BINDGEN_VERSION)."
