#!/usr/bin/env bash
# Runs the local OpenTDF platform of ci/interop/compose.yaml, the compose
# project "ztdf-interop".
#
#   stack.sh up     generate the KAS key if it is missing, start the stack and
#                   wait until the platform answers
#   stack.sh logs   show the logs of the stack (stack.sh logs --follow to follow)
#   stack.sh stop   stop the containers and keep their volumes
#   stack.sh down   remove the containers, the network and the volumes
#
# Ports published on 127.0.0.1: 28080 (platform) and 28888 (Keycloak).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
keys="$here/state/keys"
compose=(docker compose --project-name ztdf-interop --file "$here/compose.yaml")

generate_kas_key() {
  if [[ -f "$keys/kas-private.pem" && -f "$keys/kas-cert.pem" ]]; then
    return
  fi
  mkdir -p "$keys"
  openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$keys/kas-private.pem"
  openssl req -new -x509 -key "$keys/kas-private.pem" -subj "/CN=kas" -days 3650 -out "$keys/kas-cert.pem"
  # The platform runs as another user in its container. This key protects
  # nothing: it only exists for this stack.
  chmod 644 "$keys/kas-private.pem" "$keys/kas-cert.pem"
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
    generate_kas_key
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
