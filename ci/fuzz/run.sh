#!/usr/bin/env bash
# Fuzzes the targets of fuzz/ for a bounded time each (FUZZ_SECONDS, 30 by
# default), and fails when one of them crashes, hangs or runs out of memory.
#
#   run.sh               every target
#   run.sh TARGET...     these targets
#
# A target starts from the seeds of fuzz/seeds/<target>, which are committed,
# and keeps what it finds in a directory that is removed at the end: the
# corpus of a run is not kept. A crash is written to fuzz/artifacts/<target>/,
# and the script says how to run it again. Run ci/fuzz/install.sh first, or
# have the toolchain and cargo-fuzz of the pins. docs/fuzzing.md says more.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

cd "$fuzz_dir"
fuzz=(cargo "+$FUZZ_TOOLCHAIN" fuzz)

# The targets that cargo-fuzz knows are the ones of fuzz/Cargo.toml: a file of
# fuzz_targets/ that is not there would never run, and the job would not say.
known=$("${fuzz[@]}" list)
for file in fuzz_targets/*.rs; do
  name=$(basename "$file" .rs)
  if ! grep -qxF "$name" <<<"$known"; then
    echo "$file is not a target of fuzz/Cargo.toml: add its [[bin]], or it is never fuzzed." >&2
    exit 1
  fi
done

if (($# > 0)); then
  targets=("$@")
else
  read -r -d '' -a targets <<<"$known" || true
fi

scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT

failed=()
for target in "${targets[@]}"; do
  mkdir -p "$scratch/$target"
  corpus=("$scratch/$target")
  if [[ -d "seeds/$target" ]]; then
    corpus+=("seeds/$target")
    echo "== $target: ${FUZZ_SECONDS}s, from the seeds of fuzz/seeds/$target"
  else
    echo "== $target: ${FUZZ_SECONDS}s, with no seeds"
  fi
  if ! "${fuzz[@]}" run "$target" "${corpus[@]}" -- \
    -max_total_time="$FUZZ_SECONDS" -max_len=4096 -timeout=10 -rss_limit_mb=2048 \
    -print_final_stats=1; then
    failed+=("$target")
  fi
done

if ((${#failed[@]} > 0)); then
  echo >&2
  echo "These targets failed: ${failed[*]}" >&2
  echo "A crash is in fuzz/artifacts/<target>/. Run it again with" >&2
  echo "  cd fuzz && cargo +$FUZZ_TOOLCHAIN fuzz run <target> artifacts/<target>/<file>" >&2
  exit 1
fi
