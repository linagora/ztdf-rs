# shellcheck shell=bash
# Shared by the scripts of the cross-SDK suite job, which source it: the pins,
# where the job keeps what it downloads and builds, and the ports of its
# platform.

xtest_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo_root=$(cd "$xtest_dir/../.." && pwd)

set -a
# shellcheck source=pins.env
# shellcheck source-path=SCRIPTDIR
source "$xtest_dir/pins.env"
set +a

# Everything that the job downloads, builds and writes goes under one directory,
# which git does not look at: the suite's checkout, the keys of the platform's
# KAS, the platform's configuration, the reports of the runs. XTEST_STATE moves
# it, to a scratch directory for instance.
export XTEST_STATE=${XTEST_STATE:-$xtest_dir/state}
state=$XTEST_STATE
suite=$state/suite
keys=$state/keys
reports=$state/reports

# The suite expects its platform on the port 8080 and its identity provider on
# the port 8888 (xtest/test.env). A machine that has one of them taken for
# something else moves them with these two, and checkout.sh then writes the
# suite's test.env to match.
export XTEST_PLATFORM_PORT=${XTEST_PLATFORM_PORT:-8080}
export XTEST_KEYCLOAK_PORT=${XTEST_KEYCLOAK_PORT:-8888}
platform_port=$XTEST_PLATFORM_PORT
keycloak_port=$XTEST_KEYCLOAK_PORT

# compose ARGS... runs Docker Compose on the platform of this job, the compose
# project "ztdf-xtest", which no other project of the machine shares a name,
# a container, a volume or a network with.
compose() {
  docker compose --project-name ztdf-xtest --env-file "$xtest_dir/pins.env" \
    --file "$xtest_dir/compose.yaml" "$@"
}

# dist_name VERSION is the name that the suite's manager gives the directory of
# an installed SDK: the version with a leading v, which is also how the suite
# names the SDK in its test ids (go@v0.42.0).
dist_name() {
  echo "v${1#v}"
}
