#!/usr/bin/env bash
# Installs the OpenTDF SDKs that write the objects the library reads, at the
# versions that pins.env pins, with the suite's own manager, otdf-sdk-mgr. They
# land in xtest/sdk/{go,java,js}/dist/<version>/ of the suite's checkout.
#
# Go needs a Go toolchain: otdfctl is built from its module. Java needs a JDK
# and Maven: the version that has no prebuilt jar is built against the SDK
# published to Maven Central. JavaScript needs Node and npm. The suite's
# manager and its tests need uv, and the Python of pins.env.
#
# Run ci/xtest/checkout.sh first.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"

if [[ ! -d "$suite/xtest" ]]; then
  echo "No checkout of the suite in $suite: run ci/xtest/checkout.sh first." >&2
  exit 1
fi

cd "$suite"
uv sync --project otdf-sdk-mgr --locked --python "$PYTHON_VERSION"
for spec in "go:$(dist_name "$GO_SDK_VERSION")" "js:$(dist_name "$JS_SDK_VERSION")" "java:$(dist_name "$JAVA_SDK_VERSION")"; do
  uv run --project otdf-sdk-mgr --locked --python "$PYTHON_VERSION" otdf-sdk-mgr install release "$spec"
done

# What the suite's own tests need.
cd "$suite/xtest"
uv sync --locked --no-build --python "$PYTHON_VERSION"
