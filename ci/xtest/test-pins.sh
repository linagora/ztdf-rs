#!/usr/bin/env bash
# The offline test of the pins of the cross-SDK suite job (ci/xtest/pins.env):
# they say what they must, and agree with what else in the repository names the
# same thing. It reads files only.
#
# The job's platform runs the images of ci/interop, and no other: a move of one
# of them in one place and not in the other would test the library against a
# platform that the interoperability job does not.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
root=$(cd "$here/../.." && pwd)

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() { echo "ok: $*"; }

# pin NAME prints the value of NAME in pins.env.
pin() {
  sed -n "s/^$1=//p" "$here/pins.env"
}

# image_of IMAGE-WITHOUT-DIGEST FILE prints the reference of the image of
# a repository that FILE runs, up to its digest.
image_in() {
  grep -o "$1[^\"' ]*@sha256:[0-9a-f]\{64\}" "$2" | head -n 1
}

for name in PLATFORM KEYCLOAK POSTGRES; do
  reference=$(pin "${name}_IMAGE")
  repository=${reference%%:*}
  interop=$(image_in "$repository" "$root/ci/interop/compose.yaml")
  if [[ -z "$reference" ]]; then
    fail "pins.env pins no ${name}_IMAGE"
  elif [[ "$reference" == "$interop" ]]; then
    pass "${name}_IMAGE is the image that ci/interop runs, by the same digest"
  else
    fail "${name}_IMAGE is $reference, and ci/interop runs ${interop:-no such image}"
  fi
  if [[ "$reference" =~ @sha256:[0-9a-f]{64}$ ]]; then
    pass "${name}_IMAGE is pinned by digest"
  else
    fail "${name}_IMAGE is not pinned by digest: $reference"
  fi
done

platform_image=$(pin PLATFORM_IMAGE)
tag=${platform_image#*:}
tag=${tag%%@*}
if [[ "$(pin PLATFORM_VERSION)" == "$tag" ]]; then
  pass "PLATFORM_VERSION is the tag of the platform's image, $tag"
else
  fail "PLATFORM_VERSION is $(pin PLATFORM_VERSION), and the platform's image is tagged $tag"
fi

if [[ "$(pin XTEST_COMMIT)" =~ ^[0-9a-f]{40}$ ]]; then
  pass "the suite is pinned to a full commit"
else
  fail "XTEST_COMMIT is not a full commit: $(pin XTEST_COMMIT)"
fi

# The compose file takes its images from the pins, so that the digests are in
# one place only.
if grep -q '@sha256:' "$here/compose.yaml"; then
  fail "ci/xtest/compose.yaml names a digest of its own: the images come from pins.env"
else
  pass "ci/xtest/compose.yaml takes its images from pins.env"
fi

for name in GO_SDK_VERSION JAVA_SDK_VERSION JS_SDK_VERSION PYTHON_VERSION UV_VERSION JDK_VERSION NODE_VERSION GO_VERSION; do
  if [[ -n "$(pin "$name")" ]]; then
    pass "$name is pinned"
  else
    fail "pins.env pins no $name"
  fi
done

# What the workflow runs the job with is what the pins say.
for name in UV_VERSION PYTHON_VERSION JDK_VERSION NODE_VERSION GO_VERSION; do
  if grep -q "env\.$name" "$root/.github/workflows/ci.yml"; then
    pass "the workflow reads $name from the pins"
  else
    fail "the workflow does not read $name from the pins"
  fi
done

if ((failures > 0)); then
  echo "$failures check(s) failed." >&2
  exit 1
fi
echo "All checks passed."
