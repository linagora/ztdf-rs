#!/usr/bin/env bash
#
# Plugs the ztdf library into OpenTDF's cross-SDK test suite
# (https://github.com/opentdf/tests, xtest/) as one more SDK. The suite runs it
# as it runs the shims of the go, java and js SDKs, from xtest/sdk/ztdf/dist/<version>/:
#
#   cli.sh decrypt <src-file> <dst-file> ztdf
#   cli.sh encrypt <src-file> <dst-file> ztdf    (not yet: the library cannot write objects)
#   cli.sh supports <feature>                    (exit status 0 when the library declares it)
#
# What it needs beside it: `ztdf`, the library's command line tool (or the one
# that ZTDF_BIN names), and features.txt, the features that the library declares
# (or the file that ZTDF_FEATURES_FILE names). The platform's address and the
# client's credentials come from the suite's test.env, as for the other SDKs.
#
# Extended configuration of the suite (XT_WITH_*): the library honours none of it
# yet, except XT_WITH_VERIFY_ASSERTIONS, which asks for nothing that it does not
# do already: it refuses every object that carries an assertion. The adapter
# refuses any other XT_WITH_* that a test sets, rather than ignore it, so that no
# test passes for an option that the library did not honour.
#   XT_CLI_LOG: a file that the adapter appends its diagnostics to, when the suite names one
#
# Everything that the tool says goes to the suite as it is, and so does its exit
# status: the suite judges what it reads.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" &>/dev/null && pwd)

# Diagnostics go to $XT_CLI_LOG when the suite names one, and nowhere else, so
# that the error output of a run is the tool's alone. Never log a secret.
xtlog() {
  if [[ -n "${XT_CLI_LOG:-}" ]]; then
    echo "$@" >>"$XT_CLI_LOG"
  fi
}

usage() {
  echo "usage: $0 decrypt|encrypt <src-file> <dst-file> ztdf" >&2
  echo "       $0 supports <feature>" >&2
  exit 2
}

if [[ "${1:-}" == supports ]]; then
  feature=${2:-}
  [[ -n "$feature" ]] || usage
  features=${ZTDF_FEATURES_FILE:-$SCRIPT_DIR/features.txt}
  if [[ ! -r "$features" ]]; then
    echo "No features file at $features" >&2
    exit 2
  fi
  # The feature is the first column of a line that is not a comment.
  if awk -F'|' -v feature="$feature" '
    /^[[:space:]]*(#|$)/ { next }
    { name = $1; gsub(/[[:space:]]/, "", name); if (name == feature) found = 1 }
    END { exit !found }' "$features"; then
    exit 0
  fi
  echo "ztdf does not declare $feature"
  exit 1
fi

command=${1:-}
src=${2:-}
dst=${3:-}
container=${4:-}
case "$command" in
  decrypt | encrypt) ;;
  *) usage ;;
esac
[[ -n "$src" && -n "$dst" && -n "$container" ]] || usage
if [[ "$container" != ztdf ]]; then
  echo "Unsupported container format: $container" >&2
  exit 2
fi
if [[ "$command" == encrypt ]]; then
  echo "ztdf cannot encrypt yet: the library does not write objects" >&2
  exit 1
fi

# The suite's test.env says where the platform is, and what client to be. It is
# in the closest directory above this one that has one: the suite's xtest.
suite_dir=$SCRIPT_DIR
until [[ -f "$suite_dir/test.env" ]]; do
  if [[ "$suite_dir" == / ]]; then
    echo "test.env not found in any directory above $SCRIPT_DIR" >&2
    exit 1
  fi
  suite_dir=$(dirname "$suite_dir")
done
# shellcheck disable=SC1091
source "$suite_dir/test.env"

# An option that a test sets and the library does not honour: refuse it.
while IFS= read -r option; do
  [[ "$option" == XT_WITH_VERIFY_ASSERTIONS ]] && continue
  echo "ztdf does not support $option, which this test sets" >&2
  exit 2
done < <(env | sed -n 's/^\(XT_WITH_[A-Za-z0-9_]*\)=..*/\1/p')

ztdf=${ZTDF_BIN:-$SCRIPT_DIR/ztdf}
if [[ ! -x "$ztdf" ]]; then
  echo "No ztdf command line tool at $ztdf" >&2
  exit 1
fi

# quote TEXT escapes TEXT for a value in double quotes in curl's configuration.
quote() {
  sed -e 's/\\/\\\\/g' -e 's/"/\\"/g' <<<"$1"
}

# The token of the client's credentials, from the identity provider. The request
# is read from the standard input, so that the secret is on no command line.
# When there is no token the platform is out of reach, or the credentials are
# wrong: that is not a refusal of the object, and the words say so as the suite
# counts them (docs/interop-notes.md, S4).
authenticate() {
  local response error
  error=$(mktemp)
  # shellcheck disable=SC2154
  if ! response=$(
    printf '%s\n' \
      fail \
      silent \
      show-error \
      "max-time = 60" \
      "url = \"$(quote "$TOKENENDPOINT")\"" \
      "data-urlencode = \"grant_type=client_credentials\"" \
      "data-urlencode = \"client_id=$(quote "$CLIENTID")\"" \
      "data-urlencode = \"client_secret=$(quote "$CLIENTSECRET")\"" |
      curl --config - 2>"$error"
  ); then
    echo "ztdf adapter: failed to authenticate: no token from $TOKENENDPOINT: $(tr '\n' ' ' <"$error")" >&2
    rm -f "$error"
    exit 1
  fi
  rm -f "$error"
  token=$(sed -n 's/.*"access_token" *: *"\([^"]*\)".*/\1/p' <<<"$response")
  if [[ -z "$token" ]]; then
    echo "ztdf adapter: failed to authenticate: the answer of $TOKENENDPOINT holds no access token" >&2
    exit 1
  fi
}

authenticate
xtlog "$ztdf" decrypt "$src" --output "$dst" --kas-endpoint "$PLATFORMURL"
ZTDF_TOKEN=$token exec "$ztdf" decrypt "$src" --output "$dst" --kas-endpoint "$PLATFORMURL"
