#!/usr/bin/env bash
# The offline test of the adapter that plugs the library into OpenTDF's
# cross-SDK suite as one more SDK. It runs ci/xtest/adapter/cli.sh in a
# stand-in for the suite's checkout, with a fake `ztdf` and a fake `curl` that
# record what they are given, so that it needs no platform, no Docker and no
# network.
#
# It checks the suite's contract for an SDK, which the suite's own shims for
# go, java and js follow: `cli.sh supports FEATURE` answers from features.txt,
# `cli.sh decrypt SRC DST ztdf` gets a token and calls the tool, and an option
# the library cannot honour is refused instead of ignored, so that a test never
# passes for a feature that the library lacks.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}
pass() { echo "ok: $*"; }

# The layout that ci/xtest/install-adapter.sh makes in a checkout of the suite:
# the adapter and its features in sdk/ztdf/dist/main, below the suite's test.env,
# which the adapter finds by walking up.
suite="$work/suite"
dist="$suite/xtest/sdk/ztdf/dist/main"
mkdir -p "$dist" "$work/bin" "$work/calls"
cp "$here/adapter/cli.sh" "$dist/cli.sh"
# A secret with characters that a form body and curl's configuration both treat
# specially.
cat >"$suite/xtest/test.env" <<'EOF'
CLIENTID=the-client
CLIENTSECRET='s3 cr&t="x\y'
TOKENENDPOINT=http://keycloak.test/auth/realms/test/protocol/openid-connect/token
PLATFORMURL=http://platform.test:8080
KASURL=http://platform.test:8080/kas
EOF
cat >"$dist/features.txt" <<'EOF'
# A comment, and then a blank line.

hexless
  chunky   | test_x.py::test_chunky | 3
# multikao is only named in a comment
reject_empty_key_access | the | evidence | and a floor
EOF
secret='s3 cr&t="x\y'

cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
# Records what it is given, and answers as Keycloak's token endpoint, or does not.
printf '%s\n' "$@" >"$FAKE_CALLS/curl.args"
cat >"$FAKE_CALLS/curl.stdin"
case "${FAKE_CURL:-token}" in
  token) printf '{"access_token":"fake-token-123","expires_in":300,"token_type":"Bearer"}' ;;
  denied)
    echo "curl: (22) The requested URL returned error: 401" >&2
    exit 22
    ;;
  garbage) printf '<html>not a token</html>' ;;
esac
EOF
cat >"$work/bin/ztdf" <<'EOF'
#!/usr/bin/env bash
# Records what it is given, and decrypts, or refuses, as the tool does.
printf '%s\n' "$@" >"$FAKE_CALLS/ztdf.args"
printf '%s' "${ZTDF_TOKEN-}" >"$FAKE_CALLS/ztdf.token"
output=
while (($# > 0)); do
  if [[ $1 == --output ]]; then output=$2; fi
  shift
done
case "${FAKE_ZTDF:-ok}" in
  ok) printf 'the plaintext' >"$output" ;;
  refuse)
    echo "ztdf: object refused: the root signature does not match the segments" >&2
    exit 1
    ;;
esac
EOF
chmod +x "$work/bin/curl" "$work/bin/ztdf"

# cli [NAME=value...] ARGS... runs the adapter as the suite does: from another
# directory, with the fakes first in the path. It leaves the exit status, the
# standard output and the standard error in $status, $work/out and $work/err,
# and what the fakes were given in $work/calls.
status=0
cli() {
  local assignments=()
  while (($# > 0)) && [[ $1 =~ ^[A-Z_]+= ]]; do
    assignments+=("$1")
    shift
  done
  rm -f "$work"/calls/* "$work/out" "$work/err"
  status=0
  (
    cd "$work"
    env PATH="$work/bin:$PATH" FAKE_CALLS="$work/calls" ZTDF_BIN="$work/bin/ztdf" \
      ${assignments[@]+"${assignments[@]}"} "$dist/cli.sh" "$@"
  ) >"$work/out" 2>"$work/err" || status=$?
}

# expect NAME CONDITION: records a pass or a failure.
expect() {
  local name=$1
  shift
  if "$@"; then pass "$name"; else fail "$name"; fi
}

says() { grep -qF -- "$1" "$work/$2"; }
has_line() { grep -qxF -- "$1" "$work/$2"; }
is_empty() { [[ ! -s "$work/$1" ]]; }

echo hello >"$work/object.tdf"

# --- supports ----------------------------------------------------------------

cli supports hexless
expect "supports answers yes for a declared feature" test "$status" -eq 0
cli supports chunky
expect "supports reads the first column, whatever is around it" test "$status" -eq 0
cli supports reject_empty_key_access
expect "supports ignores the other columns" test "$status" -eq 0
cli supports multikao
expect "supports answers no for a feature that a comment names" test "$status" -eq 1
cli supports evidence
expect "supports answers no for a word of another column" test "$status" -eq 1
cli supports ecwrap
expect "supports answers no for a feature that is not declared" test "$status" -eq 1
cli supports hex
expect "supports does not take a prefix for the feature" test "$status" -eq 1
cli supports
expect "supports without a feature is a usage error" test "$status" -eq 2

# The suite asks `supports` of every SDK before it runs a test, from wherever
# it runs: it needs neither the suite's files nor a token.
mkdir "$work/alone"
cp "$here/adapter/cli.sh" "$work/alone/cli.sh"
cp "$dist/features.txt" "$work/alone/features.txt"
status=0
"$work/alone/cli.sh" supports hexless >/dev/null 2>&1 || status=$?
expect "supports needs neither the suite's files nor a token" test "$status" -eq 0

# --- decrypt -----------------------------------------------------------------

cli decrypt "$work/object.tdf" "$work/plain.out" ztdf
expect "decrypt succeeds" test "$status" -eq 0
expect "decrypt writes the plaintext where it is asked" test "$(cat "$work/plain.out" 2>/dev/null)" = "the plaintext"
expect "decrypt says nothing when it succeeds" is_empty out
expect "decrypt says nothing on the error output when it succeeds" is_empty err
expect "decrypt calls the tool with the object, the output and the platform" \
  test "$(tr '\n' ' ' <"$work/calls/ztdf.args")" = "decrypt $work/object.tdf --output $work/plain.out --kas-endpoint http://platform.test:8080 "
expect "decrypt hands the token to the tool in its environment" \
  test "$(cat "$work/calls/ztdf.token")" = "fake-token-123"

# The token request: the credentials of test.env, to the token endpoint, with a
# client credentials grant, read by curl from its standard input.
expect "decrypt reads curl's options from its standard input" \
  test "$(tr '\n' ' ' <"$work/calls/curl.args")" = "--config - "
expect "decrypt asks the token endpoint of test.env" \
  says 'url = "http://keycloak.test/auth/realms/test/protocol/openid-connect/token"' calls/curl.stdin
expect "decrypt asks for a client credentials grant" says 'data-urlencode = "grant_type=client_credentials"' calls/curl.stdin
expect "decrypt names the client" says 'data-urlencode = "client_id=the-client"' calls/curl.stdin
expect "decrypt escapes the secret for curl's options" \
  says 'data-urlencode = "client_secret=s3 cr&t=\"x\\y"' calls/curl.stdin
expect "decrypt has curl fail on an HTTP error, so that no body is taken for a token" has_line 'fail' calls/curl.stdin
leaked=0
for file in curl.args ztdf.args; do
  if grep -qF -- "$secret" "$work/calls/$file" || grep -qF -- 'cr&t' "$work/calls/$file"; then leaked=1; fi
done
expect "decrypt puts the secret on no command line" test "$leaked" -eq 0

# What the tool says when it refuses an object is what the suite reads, and its
# status is the suite's verdict. Nothing is written for a refused object.
cli FAKE_ZTDF=refuse decrypt "$work/object.tdf" "$work/refused.out" ztdf
expect "decrypt fails as the tool fails" test "$status" -eq 1
expect "decrypt passes the tool's words on" \
  test "$(cat "$work/err")" = "ztdf: object refused: the root signature does not match the segments"
expect "decrypt says nothing on the standard output when the tool refuses" is_empty out
expect "decrypt writes nothing for an object that is refused" test ! -e "$work/refused.out"

# A token that cannot be had is an environment failure, and says so in words
# that the suite counts as one (docs/interop-notes.md, S4): a refusal that the
# suite took for a reader's would hide a platform that is down.
cli FAKE_CURL=denied decrypt "$work/object.tdf" "$work/token.out" ztdf
expect "decrypt fails when the token is refused" test "$status" -ne 0
expect "decrypt says that it failed to authenticate" says "failed to authenticate" err
expect "decrypt names the token endpoint it asked" says "keycloak.test" err
expect "decrypt does not print the secret when the token is refused" \
  test "$(grep -cF -- 'cr&t' "$work/err")" -eq 0
expect "decrypt does not call the tool without a token" test ! -e "$work/calls/ztdf.args"
expect "decrypt writes nothing without a token" test ! -e "$work/token.out"
cli FAKE_CURL=garbage decrypt "$work/object.tdf" "$work/token.out" ztdf
expect "decrypt fails when the answer holds no token" test "$status" -ne 0
expect "decrypt says that it failed to authenticate, for an answer with no token" says "failed to authenticate" err

# Diagnostics go where the suite points them, so that the error output is the
# tool's alone.
cli XT_CLI_LOG="$work/cli.log" decrypt "$work/object.tdf" "$work/logged.out" ztdf
expect "decrypt logs its command to XT_CLI_LOG" says "decrypt $work/object.tdf" cli.log
expect "decrypt leaves its diagnostics out of its output" is_empty err
expect "decrypt does not log the token" test "$(grep -cF fake-token-123 "$work/cli.log")" -eq 0
expect "decrypt does not log the secret" test "$(grep -cF -- 'cr&t' "$work/cli.log")" -eq 0

# --- encrypt -----------------------------------------------------------------

# The suite sets the options of an encryption in the environment: the media
# type and the attributes, comma separated, which the tool takes as they come.
echo "a plaintext" >"$work/plain.txt"
cli XT_WITH_MIME_TYPE=text/plain XT_WITH_ATTRIBUTES=https://a.test/attr/x/value/y,https://b.test/attr/z/value/w \
  encrypt "$work/plain.txt" "$work/written.tdf" ztdf
expect "encrypt succeeds" test "$status" -eq 0
expect "encrypt writes the object where it is asked" test -s "$work/written.tdf"
expect "encrypt says nothing when it succeeds" is_empty out
expect "encrypt calls the tool with the file, the output, the KAS and the platform of test.env" \
  test "$(tr '\n' ' ' <"$work/calls/ztdf.args")" = "encrypt $work/plain.txt --output $work/written.tdf --kas-url http://platform.test:8080/kas --kas-endpoint http://platform.test:8080 --mime-type text/plain --attr https://a.test/attr/x/value/y,https://b.test/attr/z/value/w "
# The KAS's public key is public: no token is asked for, none is given.
expect "encrypt asks for no token" test ! -e "$work/calls/curl.args"
expect "encrypt gives the tool no token" test -z "$(cat "$work/calls/ztdf.token")"

cli encrypt "$work/plain.txt" "$work/bare.tdf" ztdf
expect "encrypt without options succeeds" test "$status" -eq 0
expect "encrypt without options gives the tool none" \
  test "$(tr '\n' ' ' <"$work/calls/ztdf.args")" = "encrypt $work/plain.txt --output $work/bare.tdf --kas-url http://platform.test:8080/kas --kas-endpoint http://platform.test:8080 "

# The tool's words and its status are the suite's to read, and nothing is
# written for an object that the tool does not write.
cli FAKE_ZTDF=refuse encrypt "$work/plain.txt" "$work/failed.tdf" ztdf
expect "encrypt fails as the tool fails" test "$status" -eq 1
expect "encrypt passes the tool's words on" \
  test "$(cat "$work/err")" = "ztdf: object refused: the root signature does not match the segments"
expect "encrypt writes nothing when the tool fails" test ! -e "$work/failed.tdf"

# The key's algorithm is the adapter's to choose from the environment: the
# suite's second pass has the library wrap for an EC key (docs/cross-sdk-suite.md).
cli ZTDF_KAS_ALGORITHM=ec:secp256r1 encrypt "$work/plain.txt" "$work/ec.tdf" ztdf
expect "encrypt asks the tool for the algorithm that the environment names" \
  test "$(tr '\n' ' ' <"$work/calls/ztdf.args")" = "encrypt $work/plain.txt --output $work/ec.tdf --kas-url http://platform.test:8080/kas --kas-endpoint http://platform.test:8080 --algorithm ec:secp256r1 "

# Or the key comes from a file, with its identifier, and the platform is not asked
# for it: that is how a key that the platform does not give out is used.
cli ZTDF_KAS_PUBLIC_KEY=/keys/kas-ec384-cert.pem ZTDF_KAS_KEY_ID=e2 encrypt "$work/plain.txt" "$work/p384.tdf" ztdf
expect "encrypt gives the tool the key file that the environment names, and its identifier" \
  test "$(tr '\n' ' ' <"$work/calls/ztdf.args")" = "encrypt $work/plain.txt --output $work/p384.tdf --kas-url http://platform.test:8080/kas --kas-public-key /keys/kas-ec384-cert.pem --kas-key-id e2 "
cli ZTDF_KAS_PUBLIC_KEY=/keys/kas-ec384-cert.pem encrypt "$work/plain.txt" "$work/p384.tdf" ztdf
expect "encrypt refuses a key file without its identifier" test "$status" -eq 2
expect "encrypt names the identifier that it wants with a key file" says ZTDF_KAS_KEY_ID err
expect "encrypt does not go on with a key file that has no identifier" test ! -e "$work/calls/ztdf.args"
cli ZTDF_KAS_KEY_ID=e2 encrypt "$work/plain.txt" "$work/p384.tdf" ztdf
expect "encrypt does not take an identifier for a key that it asks the platform for" test "$status" -eq 2
expect "encrypt names the key file that the identifier goes with" says ZTDF_KAS_PUBLIC_KEY err

# What the library writes is TDF 4.3.0 and nothing older, and carries no
# assertion: an option for anything else is refused, not ignored.
cli XT_WITH_TARGET_MODE=4.3.0 encrypt "$work/plain.txt" "$work/mode.tdf" ztdf
expect "encrypt accepts to write TDF 4.3.0, which it does anyway" test "$status" -eq 0
for option in XT_WITH_TARGET_MODE=4.2.2 'XT_WITH_ASSERTIONS=[{}]' XT_WITH_ECDSA_BINDING=true \
  XT_WITH_PLAINTEXT_POLICY=true XT_WITH_VERIFY_ASSERTION_KEYS=keys.json XT_WITH_AN_OPTION_OF_A_LATER_SUITE=1; do
  cli "$option" encrypt "$work/plain.txt" "$work/option.tdf" ztdf
  expect "encrypt refuses ${option%%=*} instead of ignoring it" test "$status" -eq 2
  expect "encrypt names ${option%%=*} when it refuses it" says "${option%%=*}" err
  expect "encrypt does not go on with ${option%%=*}" test ! -e "$work/calls/ztdf.args"
done
cli XT_WITH_ASSERTIONS= XT_WITH_TARGET_MODE= encrypt "$work/plain.txt" "$work/unset.tdf" ztdf
expect "encrypt takes an option that is set to nothing for an option that is not set" test "$status" -eq 0
cli encrypt "$work/plain.txt" "$work/nano.tdf" nano
expect "encrypt refuses a container that is not ztdf" test "$status" -eq 2
cli encrypt "$work/plain.txt"
expect "encrypt without its arguments is a usage error" test "$status" -eq 2

# --- options the library cannot honour ---------------------------------------

# Verifying assertions is no option for a reader that refuses every object
# that carries one, whether it is asked to verify them or not.
cli XT_WITH_VERIFY_ASSERTIONS=false decrypt "$work/object.tdf" "$work/verify.out" ztdf
expect "decrypt accepts not to verify assertions, as it reads none" test "$status" -eq 0
cli XT_WITH_VERIFY_ASSERTIONS=true decrypt "$work/object.tdf" "$work/verify.out" ztdf
expect "decrypt accepts to verify assertions, as it reads none" test "$status" -eq 0

for option in XT_WITH_ASSERTION_VERIFICATION_KEYS=keys.json XT_WITH_KAS_ALLOWLIST=http://kas.test \
  XT_WITH_KAS_ALLOW_LIST=http://kas.test XT_WITH_IGNORE_KAS_ALLOWLIST=true XT_WITH_PLAINTEXT_RANGE=0: \
  XT_WITH_SESSION_ENCRYPTION_MECHANISM=rsa:4096 XT_WITH_SESSION_KEY_ALGORITHM=rsa:4096 \
  XT_WITH_AN_OPTION_OF_A_LATER_SUITE=1; do
  cli "$option" decrypt "$work/object.tdf" "$work/option.out" ztdf
  expect "decrypt refuses ${option%%=*} instead of ignoring it" test "$status" -eq 2
  expect "decrypt names ${option%%=*} when it refuses it" says "${option%%=*}" err
  expect "decrypt does not go on with ${option%%=*}" test ! -e "$work/calls/ztdf.args"
done
cli XT_WITH_PLAINTEXT_RANGE= XT_WITH_KAS_ALLOWLIST= decrypt "$work/object.tdf" "$work/option.out" ztdf
expect "decrypt takes an option that is set to nothing for an option that is not set" test "$status" -eq 0

# --- what is not supported yet -----------------------------------------------

cli decrypt "$work/object.tdf" "$work/nano.out" nano
expect "decrypt refuses a container that is not ztdf" test "$status" -eq 2
expect "decrypt names the container it refuses" says "nano" err
cli decrypt "$work/object.tdf"
expect "decrypt without its arguments is a usage error" test "$status" -eq 2
cli frobnicate "$work/object.tdf" "$work/x.out" ztdf
expect "an unknown command is a usage error" test "$status" -eq 2

# --- the suite's files -------------------------------------------------------

mv "$suite/xtest/test.env" "$suite/xtest/test.env.away"
cli decrypt "$work/object.tdf" "$work/noenv.out" ztdf
expect "decrypt fails without the suite's test.env" test "$status" -eq 1
expect "decrypt names test.env when it is missing" says "test.env" err
mv "$suite/xtest/test.env.away" "$suite/xtest/test.env"

# --- the features that are declared ------------------------------------------

# Every feature that the repository declares is answered yes by the adapter,
# and is a plain word: a feature with a typo in it would be declared to nobody.
cp "$here/features.txt" "$dist/features.txt"
declared=$(awk -F'|' '!/^[[:space:]]*(#|$)/ { gsub(/[[:space:]]/, "", $1); print $1 }' "$here/features.txt")
expect "the repository declares features" test -n "$declared"
for feature in $declared; do
  cli supports "$feature"
  expect "the adapter supports $feature, which ci/xtest/features.txt declares" test "$status" -eq 0
  expect "$feature is a plain word" test -z "$(tr -d 'A-Za-z0-9_-' <<<"$feature")"
done

if ((failures > 0)); then
  echo "$failures check(s) failed." >&2
  exit 1
fi
echo "All checks passed."
