#!/usr/bin/env bash
# Writes the test objects of crates/ztdf/tests/fixtures that other OpenTDF SDKs
# write: the Java SDK's and the JavaScript SDK's, with the versions of them that
# pins.env pins, installed in the suite's checkout (checkout.sh and
# install-sdks.sh), against the running stack (stack.sh up). Next to each object
# is its content key, `<name>.key`, which ci/interop/content-key.sh unwraps
# with the stack's KAS key, as ci/interop/make-fixtures.sh does for the objects
# of otdfctl: the KAS's own key stays in the state directory, which git does not
# look at, and the tests' stand-in for the KAS answers with the content keys.
#
# The objects are written here, by the SDKs, from a plaintext of ours: nothing
# of what OpenTDF's test suite keeps is copied. They change at every run (keys,
# IVs, the policy's UUID and the date), so run this when a fixture has to
# change, not on every test run, and commit the result.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
fixtures="$repo_root/crates/ztdf/tests/fixtures"

if [[ ! -d "$suite/xtest/sdk" ]]; then
  echo "No checkout of the suite in $suite: run checkout.sh and install-sdks.sh first." >&2
  exit 1
fi

# The SDKs encrypt for the platform's base key, which the suite sets.
"$here/run.sh" prepare >/dev/null

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
printf 'hello, ztdf\n' >"$work/hello.txt"

# fixture NAME SDK VERSION writes NAME.tdf and NAME.key with an SDK of the suite.
fixture() {
  local name=$1 sdk=$2 version=$3
  (
    cd "$suite/xtest"
    set -a
    # shellcheck disable=SC1091
    source test.env
    set +a
    "sdk/$sdk/dist/$(dist_name "$version")/cli.sh" encrypt "$work/hello.txt" "$work/$name.tdf" ztdf
  )
  mv "$work/$name.tdf" "$fixtures/$name.tdf"
  KAS_PRIVATE_KEY="$keys/kas-private.pem" "$repo_root/ci/interop/content-key.sh" "$fixtures/$name.tdf" >"$fixtures/$name.key"
}

fixture java-sdk java "$JAVA_SDK_VERSION"
fixture js-sdk js "$JS_SDK_VERSION"

ls -l "$fixtures"
