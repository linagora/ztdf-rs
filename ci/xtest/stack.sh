#!/usr/bin/env bash
# Runs the local OpenTDF platform of ci/xtest/compose.yaml, the compose project
# "ztdf-xtest", for OpenTDF's cross-SDK suite.
#
#   stack.sh up     generate the keys of the KAS if they are missing, render the
#                   configuration, start the stack and wait until the platform
#                   answers
#   stack.sh logs   show the logs of the stack (stack.sh logs --follow to follow)
#   stack.sh stop   stop the containers and keep their volumes
#   stack.sh down   remove the containers, the network and the volumes
#
# Ports published on 127.0.0.1: XTEST_PLATFORM_PORT (8080, the platform) and
# XTEST_KEYCLOAK_PORT (8888, Keycloak), which are the ones that the suite's
# test.env names. A machine that has one of them taken says so here, before
# anything starts.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

port_in_use() {
  (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
}

check_ports() {
  # The ports are this stack's own when an earlier `up` made its containers,
  # and `up` brings them to the state that is asked for.
  if [[ -n $(compose ps --all --quiet 2>/dev/null) ]]; then
    return
  fi
  local port
  for port in "$platform_port" "$keycloak_port"; do
    if port_in_use "$port"; then
      echo "The port $port is taken on this machine, by something that is not this stack." >&2
      echo "Move the stack: XTEST_PLATFORM_PORT=... XTEST_KEYCLOAK_PORT=... (ci/xtest/env.sh)." >&2
      exit 1
    fi
  done
}

# The keys of the platform's KAS: RSA, kid r1, and EC, kid e1 (P-256) and e2
# (P-384), under the names that the suite looks for (PLATFORM_DIR,
# xtest/fixtures/kas.py). They protect nothing but this stack. The EC keys are
# PKCS#8: the KAS cannot unwrap with a key of the registry that is SEC1, which
# `openssl ecparam -genkey` writes (docs/interop-notes.md, K15). A state
# directory that an older version of this script made holds the P-256 key as
# SEC1: it is converted in place, and stays the same key.
generate_keys() {
  mkdir -p "$keys"
  if [[ ! -f "$keys/kas-private.pem" || ! -f "$keys/kas-cert.pem" ]]; then
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$keys/kas-private.pem"
    openssl req -new -x509 -key "$keys/kas-private.pem" -subj "/CN=kas/O=OpenTDF" -days 365 -out "$keys/kas-cert.pem"
  fi
  local name curve
  for name in kas-ec:P-256 kas-ec384:P-384; do
    curve=${name#*:}
    name=${name%%:*}
    if [[ ! -f "$keys/$name-private.pem" || ! -f "$keys/$name-cert.pem" ]]; then
      openssl genpkey -algorithm EC -pkeyopt "ec_paramgen_curve:$curve" -out "$keys/$name-private.pem"
      openssl req -new -x509 -key "$keys/$name-private.pem" -subj "/CN=$name/O=OpenTDF" -days 365 -out "$keys/$name-cert.pem"
    elif grep -q 'BEGIN EC PRIVATE KEY' "$keys/$name-private.pem"; then
      openssl pkcs8 -topk8 -nocrypt -in "$keys/$name-private.pem" -out "$keys/$name-private.pem.pkcs8"
      mv "$keys/$name-private.pem.pkcs8" "$keys/$name-private.pem"
    fi
  done
  # The platform runs as another user in its container.
  chmod 644 "$keys"/*.pem
  if [[ ! -f "$state/root-key" ]]; then
    (umask 077 && openssl rand -hex 32 >"$state/root-key")
  fi
}

# render TEMPLATE TARGET fills in the placeholders of a configuration.
render() {
  local root_key
  root_key=$(<"$state/root-key")
  sed -e "s|@PLATFORM_PORT@|$platform_port|g" \
    -e "s|@KEYCLOAK_PORT@|$keycloak_port|g" \
    -e "s|@ROOT_KEY@|$root_key|g" "$1" >"$2"
  chmod 644 "$2"
}

wait_for_platform() {
  local deadline=$((SECONDS + ${STACK_TIMEOUT:-300}))
  until curl --silent --fail --output /dev/null "http://localhost:$platform_port/healthz"; do
    if ((SECONDS > deadline)); then
      echo "The platform did not answer on http://localhost:$platform_port/healthz in time." >&2
      compose ps --all >&2 || true
      compose logs --no-color --tail 60 >&2 || true
      return 1
    fi
    sleep 3
  done
}

case "${1:-}" in
  up)
    check_ports
    mkdir -p "$state"
    generate_keys
    render "$here/opentdf.yaml.in" "$state/opentdf.yaml"
    render "$here/keycloak-data.yaml.in" "$state/keycloak-data.yaml"
    compose up --detach
    wait_for_platform
    echo "The platform is up on http://localhost:$platform_port, Keycloak on http://localhost:$keycloak_port/auth."
    ;;
  logs)
    shift
    compose logs --no-color "$@"
    ;;
  stop) compose stop ;;
  down) compose down --volumes ;;
  *)
    echo "usage: $0 up|logs|stop|down" >&2
    exit 2
    ;;
esac
