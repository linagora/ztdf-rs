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
#   run.sh all       control, then pairs. A control that fails stops it.
#
# Anything after `control` or `pairs` goes to pytest, to run one test or one
# file (`run.sh pairs test_tdfs.py -k roundtrip`). The report is then not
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

pairs() {
  prepare
  local deselect=() kind test selection=() checked=1
  while read -r kind test _; do
    [[ "$kind" == deselect ]] && deselect+=(--deselect "$test")
  done < <(grep -v '^[[:space:]]*#' "$here/exclusions.txt")
  if (($# > 0)); then
    selection=("$@")
    checked=0
  fi
  pytest pairs -m core --focus ztdf \
    --sdks-encrypt "$go_sdk $java_sdk $js_sdk $ztdf_sdk" --sdks-decrypt "$go_sdk $java_sdk $js_sdk $ztdf_sdk" \
    ${deselect[@]+"${deselect[@]}"} ${selection[@]+"${selection[@]}"}
  if ((checked)); then
    check_report pairs "$ztdf_sdk" "$XTEST_MIN_PASSED_PAIRS" \
      --features "$here/features.txt" --exclusions "$here/exclusions.txt" \
      --suite-tdfs "$suite/xtest/tdfs.py"
  fi
}

command=${1:-}
shift || true
case "$command" in
  prepare) prepare ;;
  control) control "$@" ;;
  pairs) pairs "$@" ;;
  all)
    control
    pairs
    ;;
  *)
    echo "usage: $0 prepare|control|pairs|all" >&2
    exit 2
    ;;
esac
