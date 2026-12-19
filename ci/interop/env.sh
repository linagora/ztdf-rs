# shellcheck shell=bash
# Shared by the interoperability scripts, which source it. It names the
# stack's addresses and wraps otdfctl and the token endpoint.

interop_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
platform_url=http://localhost:28080
token_url=http://localhost:28888/auth/realms/opentdf/protocol/openid-connect/token
# The clients of ci/interop/keycloak-data.yaml. They share one secret.
client_secret=interop-secret

# access_token CLIENT prints a bearer token that the client-credentials grant
# gives to CLIENT: opentdf-sdk reads and writes TDFs, opentdf administers the
# policy.
access_token() {
  local response
  response=$(curl --fail --silent --show-error \
    --data grant_type=client_credentials \
    --data "client_id=$1" \
    --data "client_secret=$client_secret" \
    "$token_url")
  sed -n 's/.*"access_token":"\([^"]*\)".*/\1/p' <<<"$response"
}

# otdfctl_as CLIENT ARGS... runs otdfctl against the stack as CLIENT. otdfctl
# keeps settings in the home directory, so it gets one of its own.
otdfctl_as() {
  local client=$1
  shift
  HOME="$interop_dir/state/otdfctl-home" XDG_CONFIG_HOME="$interop_dir/state/otdfctl-home/.config" \
    "$interop_dir/state/bin/otdfctl" --host "$platform_url" \
    --with-client-creds "{\"clientId\":\"$client\",\"clientSecret\":\"$client_secret\"}" "$@"
}
