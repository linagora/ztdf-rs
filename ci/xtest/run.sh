#!/usr/bin/env bash
# Runs OpenTDF's cross-SDK suite against the platform of ci/xtest/stack.sh, with
# the library plugged in as an SDK (ci/xtest/adapter/cli.sh). Run it with the
# stack up, after checkout.sh, install-sdks.sh and install-adapter.sh.
#
#   run.sh prepare   set the platform's base key, as the suite expects (the
#                    other commands do it)
#   run.sh control   the go SDK with itself, on the suite's core tests of a
#                    round trip and of a tampered object. It says nothing about
#                    the library: when it fails, the platform or the suite's
#                    setup is at fault, and so would be any pair.
#   run.sh pairs     the core tests with the library decrypting what the go,
#                    java and js SDKs encrypt, and encrypting what they
#                    decrypt, and itself with itself; then check-report.py
#                    reads the report, so that a green that ran nothing fails.
#   run.sh pairs-ec the same tests of what the library encrypts, with the library
#                    wrapping the key for the KAS's P-256 key instead of its RSA
#                    key, as the go, java and js SDKs and itself decrypt it
#   run.sh p384      one object wrapped for the KAS's P-384 key, which the
#                    platform does not give out, decrypted by each SDK
#   run.sh all       control, pairs, pairs-ec, then p384. A control that fails
#                    stops it.
#
# Anything after `control`, `pairs` or `pairs-ec` goes to pytest, to run one test
# or one file (`run.sh pairs test_tdfs.py -k roundtrip`). The report is then not
# checked, as a part of a run cannot reach the floors of the whole.
#
# The reports of a run, and what the suite said, are in the state directory's
# reports/. XTEST_JOBS is the number of workers of the suite (auto by default).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

jobs=${XTEST_JOBS:-auto}
go_sdk=go@$(dist_name "$GO_SDK_VERSION")
java_sdk=java@$(dist_name "$JAVA_SDK_VERSION")
js_sdk=js@$(dist_name "$JS_SDK_VERSION")
ztdf_sdk=ztdf@main

if [[ ! -d "$suite/xtest/sdk/ztdf/dist/main" ]]; then
  echo "The suite is not ready in $suite: run checkout.sh, install-sdks.sh and install-adapter.sh." >&2
  exit 1
fi

# in_suite COMMAND... runs a command in the suite's directory, with what its
# tests read from the environment: test.env (where the platform is, and what
# client to be), the keys of the platform's KAS, the version of the platform and
# of the otdfctl that sets its policy up, and the root key of its KAS. The audit
# logs of the KAS are not read yet.
in_suite() {
  (
    cd "$suite/xtest"
    set -a
    # shellcheck disable=SC1091
    source test.env
    set +a
    export PLATFORM_DIR=$keys
    export PLATFORM_VERSION
    export SCHEMA_FILE=manifest.schema.json
    export OTDFCTL_TAG
    OTDFCTL_TAG=$(dist_name "$GO_SDK_VERSION")
    export OT_ROOT_KEY
    OT_ROOT_KEY=$(<"$state/root-key")
    export DISABLE_AUDIT_ASSERTIONS=1
    "$@"
  )
}

suite_python() {
  in_suite uv run --frozen --no-build --python "$PYTHON_VERSION" "$@"
}

# The platform's base key: the KAS's own key, which the suite imports and sets,
# so that attributes that no KAS is granted still have a key to wrap with.
prepare() {
  suite_python python -c \
    'from conftest import load_otdfctl; from fixtures.keys import provision_base_key; provision_base_key(load_otdfctl())'
}

# The KAS's elliptic curve keys, e1 (P-256) and e2 (P-384), which the platform
# holds in its registry besides the RSA key: the keys that objects are wrapped
# for in the second pass. They are the KAS's own keys of stack.sh, imported with
# the suite's wrappers of otdfctl, under the platform's root key, and they are
# not made the base key, which stays the RSA key. Importing them again is not an
# error.
prepare_ec() {
  suite_python python - <<'PY'
import os
from pathlib import Path

from conftest import load_otdfctl
from fixtures.kas import PLATFORM_DIR, load_cached_kas_keys

otdfctl = load_otdfctl()
kas = otdfctl.kas_registry_create_if_not_present(
    os.environ["KASURL"], load_cached_kas_keys()
)
held = {entry.key.key_id for entry in otdfctl.kas_registry_keys_list(kas)}
for name, key_id, algorithm in (
    ("kas-ec", "e1", "ec:secp256r1"),
    ("kas-ec384", "e2", "ec:secp384r1"),
):
    if key_id in held:
        continue
    directory = Path(PLATFORM_DIR)
    otdfctl.kas_registry_import_key(
        kas,
        private_pem=(directory / f"{name}-private.pem").read_text(),
        public_pem=(directory / f"{name}-cert.pem").read_text(),
        key_id=key_id,
        legacy=False,
        wrapping_key=os.environ["OT_ROOT_KEY"],
        wrapping_key_id="root",
        algorithm=algorithm,
    )
    print(f"imported the key {key_id} ({algorithm})")
PY
}

# pytest NAME ARGS... runs the suite's tests with a report of their own.
pytest() {
  local name=$1
  shift
  mkdir -p "$reports"
  rm -rf "$suite/xtest/tmp"
  suite_python pytest -ra -v -n "$jobs" --dist loadscope \
    --junitxml "$reports/$name.xml" "$@" 2>&1 | tee "$reports/$name.log"
}

# check_report NAME SDK MIN-PASSED [ARGS...] holds the report of a run to what
# the library claims. A run of only a part of the suite is not held to it.
check_report() {
  local name=$1 sdk=$2 floor=$3
  shift 3
  python3 -I "$here/check-report.py" "$reports/$name.xml" --sdk "$sdk" --min-passed "$floor" "$@"
}

# The control is the go SDK on both sides of the core tests of a round trip, of
# tampering and of an empty key access: the files below. When it fails, the
# message says what that means.
control() {
  prepare
  local selection=(test_tdfs.py test_empty_key_access.py) checked=1
  if (($# > 0)); then
    selection=("$@")
    checked=0
  fi
  if ! pytest control -m core --focus go --sdks-encrypt "$go_sdk" --sdks-decrypt "$go_sdk" \
    "${selection[@]}"; then
    echo >&2
    echo "The control failed: the go SDK cannot round trip with itself here. The platform or the" >&2
    echo "suite's setup is at fault, not the library. The pairs say nothing until it passes." >&2
    return 1
  fi
  if ((checked)); then
    check_report control "$go_sdk" "$XTEST_MIN_PASSED_CONTROL"
  fi
}

# pairs_prologue ARGS...: what `pairs` and `pairs-ec` do first. It prepares the
# platform, and completes what the caller declares local: `deselect`, the pytest
# options that take out of the run the tests that exclusions.txt deselects;
# `selection`, the arguments that pytest was given when only a part of the suite
# was asked for; and `checked`, which becomes 0 then, as a part of a run cannot
# reach the floors of the whole.
pairs_prologue() {
  prepare
  local kind test
  while read -r kind test _; do
    [[ "$kind" == deselect ]] && deselect+=(--deselect "$test")
  done < <(grep -v '^[[:space:]]*#' "$here/exclusions.txt")
  if (($# > 0)); then
    selection=("$@")
    checked=0
  fi
}

pairs() {
  local deselect=() selection=() checked=1
  pairs_prologue "$@"
  pytest pairs -m core --focus ztdf \
    --sdks-encrypt "$go_sdk $java_sdk $js_sdk $ztdf_sdk" --sdks-decrypt "$go_sdk $java_sdk $js_sdk $ztdf_sdk" \
    ${deselect[@]+"${deselect[@]}"} ${selection[@]+"${selection[@]}"}
  if ((checked)); then
    check_report pairs "$ztdf_sdk" "$XTEST_MIN_PASSED_PAIRS" \
      --features "$here/features.txt" --exclusions "$here/exclusions.txt" \
      --suite-tdfs "$suite/xtest/tdfs.py"
  fi
}

# is_ec_wrapped OBJECT: the library's tool says that OBJECT holds an ec-wrapped
# key access object.
is_ec_wrapped() {
  local summary
  summary=$("$suite/xtest/sdk/ztdf/dist/main/ztdf" inspect "$1")
  grep -q 'ec-wrapped' <<<"$summary"
}

# The second pass: what the library encrypts, with its key wrapped for the KAS's
# P-256 key, so that every object has an ephemeral key and the type ec-wrapped
# (docs/interop-notes.md, O22). The go, java and js SDKs and the library decrypt
# it, and the tests are the pairs' own, which the suite runs for any wrap.
#
# The tests that pin an RSA key are left out: test_tdf_roundtrip asserts that the
# key access object is of the type `wrapped` and has no ephemeral key. The
# suite's decryptors cannot tell an EC object from an RSA one by themselves
# (they succeed on either), so the pass is also held to what it writes: one
# object, written as the pass writes them, must say ec-wrapped.
pairs_ec() {
  local deselect=(--deselect 'test_tdfs.py::test_tdf_roundtrip[small-ztdf@main-') selection=() checked=1
  pairs_prologue "$@"
  prepare_ec
  (
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    echo ec >"$work/plain.txt"
    in_suite env ZTDF_KAS_ALGORITHM=ec:secp256r1 "$suite/xtest/sdk/ztdf/dist/main/cli.sh" \
      encrypt "$work/plain.txt" "$work/plain.tdf" ztdf
    if ! is_ec_wrapped "$work/plain.tdf"; then
      echo "The second pass would not test elliptic curve keys: the library did not write an ec-wrapped object." >&2
      exit 1
    fi
  )
  ZTDF_KAS_ALGORITHM=ec:secp256r1 pytest pairs-ec -m core --focus ztdf \
    --sdks-encrypt "$ztdf_sdk" --sdks-decrypt "$go_sdk $java_sdk $js_sdk $ztdf_sdk" \
    ${deselect[@]+"${deselect[@]}"} ${selection[@]+"${selection[@]}"}
  if ((checked)); then
    check_report pairs-ec "$ztdf_sdk" "$XTEST_MIN_PASSED_EC"
  fi
}

# One object for the KAS's P-384 key, which every SDK decrypts. The platform does
# not give this key out, whatever is asked (docs/interop-notes.md, K12), so the
# library takes it from the certificate that stack.sh made, with its identifier.
p384() {
  prepare
  prepare_ec
  (
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    echo "wrapped for a P-384 key" >"$work/plain.txt"
    in_suite env ZTDF_KAS_PUBLIC_KEY="$keys/kas-ec384-cert.pem" ZTDF_KAS_KEY_ID=e2 \
      "$suite/xtest/sdk/ztdf/dist/main/cli.sh" encrypt "$work/plain.txt" "$work/plain.tdf" ztdf
    is_ec_wrapped "$work/plain.tdf"
    for sdk in "$go_sdk" "$java_sdk" "$js_sdk" "$ztdf_sdk"; do
      shim=$suite/xtest/sdk/${sdk%@*}/dist/${sdk#*@}/cli.sh
      in_suite "$shim" decrypt "$work/plain.tdf" "$work/${sdk%@*}.out" ztdf
      if ! cmp -s "$work/plain.txt" "$work/${sdk%@*}.out"; then
        echo "$sdk decrypted the object to something else than what was encrypted." >&2
        exit 1
      fi
      echo "ok: $sdk decrypts an object wrapped for the KAS's P-384 key"
    done
  )
}

command=${1:-}
shift || true
case "$command" in
  prepare) prepare ;;
  control) control "$@" ;;
  pairs) pairs "$@" ;;
  pairs-ec) pairs_ec "$@" ;;
  p384) p384 ;;
  all)
    control
    pairs
    pairs_ec
    p384
    ;;
  *)
    echo "usage: $0 prepare|control|pairs|pairs-ec|p384|all" >&2
    exit 2
    ;;
esac
