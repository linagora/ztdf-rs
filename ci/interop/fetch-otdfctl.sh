#!/usr/bin/env bash
# Installs OpenTDF's command line tool, otdfctl, in ci/interop/state/bin/,
# after checking the download against the checksums of otdfctl.sha256. These
# are the ones that the release publishes in otdfctl-0.39.0_checksums.txt.
#
# To move to another version, change `version` here, replace the lines of
# otdfctl.sha256 with the ones the new release publishes, and say so in the
# commit.
set -euo pipefail

version=0.39.0
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dest="$here/state/bin"

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) target=linux-amd64 ;;
  Linux-aarch64 | Linux-arm64) target=linux-arm64 ;;
  Darwin-arm64) target=darwin-arm64 ;;
  Darwin-x86_64) target=darwin-amd64 ;;
  *)
    echo "No otdfctl $version for $(uname -s) on $(uname -m)." >&2
    exit 1
    ;;
esac
asset="otdfctl-$version-$target.tar.gz"

if [[ -x "$dest/otdfctl" ]]; then
  installed=$("$dest/otdfctl" --version 2>/dev/null || true)
  if [[ "$installed" == *"version $version "* ]]; then
    exit 0
  fi
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

curl --fail --silent --show-error --location \
  --output "$work/$asset" \
  "https://github.com/opentdf/platform/releases/download/otdfctl/v$version/$asset"

expected=$(awk -v asset="$asset" '$2 == asset { print $1 }' "$here/otdfctl.sha256")
if [[ -z "$expected" ]]; then
  echo "otdfctl.sha256 has no checksum for $asset." >&2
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

# The archive holds one file, target/otdfctl-<version>-<target>.
mkdir "$work/unpacked"
tar -xzf "$work/$asset" -C "$work/unpacked"
mkdir -p "$dest"
mv "$work/unpacked/target/otdfctl-$version-$target" "$dest/otdfctl"
chmod +x "$dest/otdfctl"
echo "Installed $dest/otdfctl ($version, $target)."
