#!/usr/bin/env bash
# Builds the package twice from the commit that is checked out, in two places of
# different names and lengths, each with a cargo home of its own that holds
# nothing yet, and compares what comes out: the checksum of each file of the
# package, and of the archive. The two builds must be the same bytes, which is
# what makes a build something that a third party can check. The first build is
# left in target/wasm-package, with its SHA256SUMS, for the tests that follow.
#
# The commit is built, not the working tree: what is not committed is not in the
# builds. The same bytes are the same on this kind of machine only: docs/wasm-package.md
# says which, and why.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

commit=$(git -C "$repo_root" rev-parse HEAD)
if [[ -n "$(git -C "$repo_root" status --porcelain --untracked-files=no)" ]]; then
  echo "Note: the working tree has changes that are not committed. They are not in the builds." >&2
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

for n in 1 2; do
  # Two places that differ in depth and in length, as two machines' do.
  source_dir=$work/place-$n/$(printf 'deeper%.0s/' $(seq 1 "$n"))checkout-$n/ztdf-rs
  mkdir -p "$source_dir"
  git -C "$repo_root" archive "$commit" | tar -x -C "$source_dir"
  echo "== Build $n, of $commit, in $source_dir"
  # The tools are the ones of this machine's state, not of the copy's: the
  # copy has none. CARGO_HOME starts empty, so that the crates are fetched
  # again and what is built does not depend on what this machine kept.
  WASM_STATE_DIR=$state_dir CARGO_HOME=$work/cargo-home-$n \
    "$source_dir/ci/wasm/build.sh" "$work/out-$n" >"$work/build-$n.log" 2>&1 \
    || {
      cat "$work/build-$n.log" >&2
      exit 1
    }
  tail -n 1 "$work/build-$n.log"
done

if diff -u "$work/out-1/SHA256SUMS" "$work/out-2/SHA256SUMS"; then
  echo "== The two builds are the same, file by file and in the archive:"
  cat "$work/out-1/SHA256SUMS"
else
  echo "== The two builds differ: see above." >&2
  exit 1
fi

mkdir -p "$repo_root/target"
rm -rf "$repo_root/target/wasm-package"
cp -R "$work/out-1" "$repo_root/target/wasm-package"
echo "The first build is in $repo_root/target/wasm-package."
