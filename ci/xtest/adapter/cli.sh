#!/usr/bin/env bash
#
# Plugs the ztdf library into OpenTDF's cross-SDK test suite
# (https://github.com/opentdf/tests, xtest/) as one more SDK. The suite runs it
# as it runs the shims of the go, java and js SDKs, from xtest/sdk/ztdf/dist/<version>/:
#
#   cli.sh decrypt <src-file> <dst-file> ztdf
#   cli.sh encrypt <src-file> <dst-file> ztdf
#   cli.sh supports <feature>                    (exit status 0 when the library declares it)
#
# What it needs beside it: `ztdf`, the library's command line tool (or the one
# that ZTDF_BIN names), and features.txt, the features that the library declares
# (or the file that ZTDF_FEATURES_FILE names). The platform's address and the
# client's credentials come from the suite's test.env, as for the other SDKs.
#
# `encrypt` asks the platform's KAS for its public key (which is public: it asks
# for no token), and writes the object for the KAS of test.env (KASURL). The
# algorithm of the key that it asks for is RSA 2048, unless
#   ZTDF_KAS_ALGORITHM: names another (ec:secp256r1), as the suite's second pass does
# or the key is not asked for, but read from a file, as the platform does not
# give out all the keys that it holds (docs/interop-notes.md, K12):
#   ZTDF_KAS_PUBLIC_KEY: the file, a PEM public key or certificate
#   ZTDF_KAS_KEY_ID: the identifier that the KAS gave the key in the file, which
#                    the object records: it is required with the file, and for
#                    no other use
#
# Extended configuration of the suite (XT_WITH_*): the library honours
# XT_WITH_MIME_TYPE and XT_WITH_ATTRIBUTES when it encrypts, XT_WITH_TARGET_MODE
# when it is 4.3.0, which is all that it writes, and XT_WITH_VERIFY_ASSERTIONS
# when it decrypts, which asks for nothing that it does not do already: it
# refuses every object that carries an assertion. The adapter refuses any other
# XT_WITH_* that a test sets, rather than ignore it, so that no test passes for
# an option that the library did not honour.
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

# An option that a test sets and the library does not honour: refuse it. What
# is honoured depends on what is asked: a reader has nothing to do with the
# media type of an object that it reads.
if [[ "$command" == encrypt ]]; then
  honoured=" XT_WITH_MIME_TYPE XT_WITH_ATTRIBUTES XT_WITH_TARGET_MODE "
else
  honoured=" XT_WITH_VERIFY_ASSERTIONS "
fi
while IFS= read -r option; do
  [[ "$honoured" == *" $option "* ]] && continue
  echo "ztdf does not support $option, which this test sets" >&2
  exit 2
done < <(env | sed -n 's/^\(XT_WITH_[A-Za-z0-9_]*\)=..*/\1/p')
# The only format that the library writes is the one that it writes anyway.
if [[ "$command" == encrypt && -n "${XT_WITH_TARGET_MODE:-}" && "$XT_WITH_TARGET_MODE" != 4.3.0 ]]; then
  echo "ztdf does not support XT_WITH_TARGET_MODE=$XT_WITH_TARGET_MODE: it writes TDF 4.3.0 only" >&2
  exit 2
fi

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

if [[ "$command" == encrypt ]]; then
  # The KAS's public key is public: there is no token to get. The KAS's own
  # address is the one of test.env, which the object records; the platform is
  # where the key is asked for, unless the key is in a file.
  # shellcheck disable=SC2154
  args=(encrypt "$src" --output "$dst" --kas-url "$KASURL")
  if [[ -n "${ZTDF_KAS_PUBLIC_KEY:-}" ]]; then
    # A key from a file comes with the identifier that the KAS gave it, which the
    # object records.
    if [[ -z "${ZTDF_KAS_KEY_ID:-}" ]]; then
      echo "ztdf does not write for ZTDF_KAS_PUBLIC_KEY without ZTDF_KAS_KEY_ID, the identifier that the KAS gave the key" >&2
      exit 2
    fi
    args+=(--kas-public-key "$ZTDF_KAS_PUBLIC_KEY" --kas-key-id "$ZTDF_KAS_KEY_ID")
  elif [[ -n "${ZTDF_KAS_KEY_ID:-}" ]]; then
    echo "ztdf does not take ZTDF_KAS_KEY_ID without ZTDF_KAS_PUBLIC_KEY, the file that it is the identifier of" >&2
    exit 2
  else
    args+=(--kas-endpoint "$PLATFORMURL")
  fi
  if [[ -n "${XT_WITH_MIME_TYPE:-}" ]]; then
    args+=(--mime-type "$XT_WITH_MIME_TYPE")
  fi
  if [[ -n "${XT_WITH_ATTRIBUTES:-}" ]]; then
    args+=(--attr "$XT_WITH_ATTRIBUTES")
  fi
  if [[ -n "${ZTDF_KAS_ALGORITHM:-}" ]]; then
    args+=(--algorithm "$ZTDF_KAS_ALGORITHM")
  fi
  xtlog "$ztdf" "${args[@]}"
  exec "$ztdf" "${args[@]}"
fi

authenticate
xtlog "$ztdf" decrypt "$src" --output "$dst" --kas-endpoint "$PLATFORMURL"
ZTDF_TOKEN=$token exec "$ztdf" decrypt "$src" --output "$dst" --kas-endpoint "$PLATFORMURL"
