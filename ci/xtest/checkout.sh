#!/usr/bin/env bash
# Checks out OpenTDF's cross-SDK suite at the commit that pins.env pins, into
# the state directory, and applies our patches to it (ci/xtest/patches/).
# Running it again brings the checkout back to the pinned commit with the
# patches on, which is also what a move of the pin needs.
#
# A patch that does not apply to the pinned commit stops it: docs/cross-sdk-suite.md
# says what to do. The suite's test.env names ports 8080 and 8888; a machine
# that moved the stack (XTEST_PLATFORM_PORT, XTEST_KEYCLOAK_PORT) gets a test.env
# to match, which is the one change made outside the patches.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

if [[ ! "$XTEST_COMMIT" =~ ^[0-9a-f]{40}$ ]]; then
  echo "XTEST_COMMIT in pins.env is not a full commit: $XTEST_COMMIT" >&2
  exit 1
fi

mkdir -p "$state"
if [[ ! -d "$suite/.git" ]]; then
  git init --quiet "$suite"
  git -C "$suite" remote add origin "$XTEST_REPO"
fi
head=$(git -C "$suite" rev-parse --verify --quiet HEAD || true)
if [[ "$head" != "$XTEST_COMMIT" ]]; then
  git -C "$suite" fetch --quiet --depth 1 origin "$XTEST_COMMIT"
  # Forced, so that the patches of an earlier pin leave with it.
  git -C "$suite" checkout --quiet --force --detach FETCH_HEAD
fi
if [[ "$(git -C "$suite" rev-parse HEAD)" != "$XTEST_COMMIT" ]]; then
  echo "The suite's checkout is not at $XTEST_COMMIT." >&2
  exit 1
fi

for patch in "$here"/patches/*.patch; do
  if git -C "$suite" apply --check --reverse "$patch" 2>/dev/null; then
    echo "Already applied: $(basename "$patch")"
  elif git -C "$suite" apply --check "$patch"; then
    git -C "$suite" apply "$patch"
    echo "Applied: $(basename "$patch")"
  else
    echo "$(basename "$patch") does not apply to $XTEST_COMMIT: see docs/cross-sdk-suite.md." >&2
    exit 1
  fi
done

# The suite's test.env, from the pinned commit, with the ports of this stack.
git -C "$suite" show HEAD:xtest/test.env |
  sed -e "s|localhost:8888|localhost:$keycloak_port|g" -e "s|localhost:8080|localhost:$platform_port|g" \
    >"$suite/xtest/test.env.new"
mv "$suite/xtest/test.env.new" "$suite/xtest/test.env"

echo "The suite is at $XTEST_COMMIT, in $suite."
