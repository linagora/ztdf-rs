#!/usr/bin/env bash
# Runs the local OpenTDF platform of ci/interop/compose.yaml, the compose
# project "ztdf-interop".
#
#   stack.sh up     generate the KAS's keys if they are missing, start the stack
#                   and wait until the platform answers
#   stack.sh logs   show the logs of the stack (stack.sh logs --follow to follow)
#   stack.sh stop   stop the containers and keep their volumes
#   stack.sh down   remove the containers, the network and the volumes
#
# Ports published on 127.0.0.1: 28080 (platform) and 28888 (Keycloak).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
keys="$here/state/keys"
compose=(docker compose --project-name ztdf-interop --file "$here/compose.yaml")

# The KAS's keys: an RSA key (kid r1), and an elliptic curve key, P-256 (e1),
# each with a certificate. The elliptic curve key is made by `openssl genpkey`,
# which writes PKCS#8. They protect nothing: they only exist for this stack, and
# the platform runs as another user in its container.
generate_kas_keys() {
  mkdir -p "$keys"
  if [[ ! -f "$keys/kas-private.pem" || ! -f "$keys/kas-cert.pem" ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$keys/kas-private.pem"
    openssl req -new -x509 -key "$keys/kas-private.pem" -subj "/CN=kas" -days 3650 -out "$keys/kas-cert.pem"
  fi
  if [[ ! -f "$keys/kas-ec-private.pem" || ! -f "$keys/kas-ec-cert.pem" ]]; then
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$keys/kas-ec-private.pem"
    openssl req -new -x509 -key "$keys/kas-ec-private.pem" -subj "/CN=kas-ec" -days 3650 -out "$keys/kas-ec-cert.pem"
  fi
  chmod 644 "$keys"/*.pem
}

wait_for_platform() {
  local deadline=$((SECONDS + ${STACK_TIMEOUT:-300}))
  until curl --silent --fail --output /dev/null http://localhost:28080/healthz; do
    if ((SECONDS > deadline)); then
      echo "The platform did not answer on http://localhost:28080/healthz in time." >&2
      "${compose[@]}" ps --all >&2 || true
      "${compose[@]}" logs --no-color --tail 60 >&2 || true
      return 1
    fi
    sleep 3
  done
}

case "${1:-}" in
  up)
    generate_kas_keys
    "${compose[@]}" up --detach
    wait_for_platform
    echo "The platform is up on http://localhost:28080, Keycloak on http://localhost:28888/auth."
    ;;
  logs)
    shift
    "${compose[@]}" logs --no-color "$@"
    ;;
  stop) "${compose[@]}" stop ;;
  down) "${compose[@]}" down --volumes ;;
  *)
    echo "usage: $0 up|logs|stop|down" >&2
    exit 2
    ;;
esac
