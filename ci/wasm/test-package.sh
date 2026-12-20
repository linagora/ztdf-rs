#!/usr/bin/env bash
# Installs the package that build.sh or reproduce.sh made (target/wasm-package
# by default, or the folder that is given) in a project of the kind that uses
# it, and uses it as that project would:
#
#   the archive        holds the files that it must, and no others
#   import.mjs         a Node.js program that imports it, and goes through a
#                      stand-in KAS: encrypt, decrypt, the code of a failure
#   require.cjs        the same from CommonJS
#   redirect.mjs       an endpoint that redirects, with the fetch of Node.js: no
#                      request may go further, and no answer that a fetch of the
#                      program followed it to is taken
#   memory.mjs         a host that gives the module less memory than a call
#                      needs: the call is refused, and does not hang
#   consumer.ts        a TypeScript project, for Node.js (the entry that the
#                      node condition selects) and for a browser (the other),
#                      which tsc checks
#   page/              a Vite build, which must emit the module as an asset
#   server.mjs         a Vite build for a server, with the package inside the
#                      bundle, which must load the module when it runs
#
# ci/wasm/smoke/ is the project, with the lock of its tools: Vite and
# TypeScript. It needs the network, for npm.
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
# shellcheck source=env.sh
# shellcheck source-path=SCRIPTDIR
source "$here/env.sh"
built=${1:-$repo_root/target/wasm-package}

tarballs=("$built"/*.tgz)
if [[ ${#tarballs[@]} -ne 1 || ! -f "${tarballs[0]}" ]]; then
  echo "Expected one archive in $built: run ci/wasm/build.sh first." >&2
  exit 1
fi
tarball=${tarballs[0]}

node_major=$(node --version | sed 's/^v\([0-9]*\)\..*/\1/')
if [[ "$node_major" != "$NODE_VERSION" ]]; then
  echo "Note: Node.js $node_major runs this, and pins.env pins $NODE_VERSION." >&2
fi

# The archive holds the files that the package is made of, and nothing else: a
# file that package.json leaves out of `files` is a file that its users miss.
expected="package/LICENSE
package/README.md
package/node.d.ts
package/node.js
package/package.json
package/ztdf.d.ts
package/ztdf.js
package/ztdf_bg.wasm
package/ztdf_bg.wasm.d.ts"
actual=$(tar -tzf "$tarball" | LC_ALL=C sort)
if [[ "$actual" != "$expected" ]]; then
  echo "The archive does not hold the files of the package:" >&2
  diff <(echo "$expected") <(echo "$actual") >&2 || true
  exit 1
fi
echo "ok: the archive holds the files of the package"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$here/smoke/." "$work/"
cp "$repo_root/crates/ztdf-wasm/tests/standin-kas.js" "$work/standin-kas.js"
cd "$work"

export npm_config_update_notifier=false npm_config_audit=false npm_config_fund=false
npm ci --ignore-scripts --silent
# Not saved: the lock holds the tools, and an archive that changes with each build.
npm install --no-save --ignore-scripts --silent "$tarball"

node import.mjs
node require.cjs
node redirect.mjs
node memory.mjs
npx --no-install tsc -p tsconfig.json
echo "ok: tsc, for Node.js"
npx --no-install tsc -p tsconfig.browser.json
echo "ok: tsc, for a browser"

npx --no-install vite build --logLevel warn
emitted=$(find dist -name '*.wasm' | head -n 1)
if [[ -z "$emitted" ]]; then
  echo "Vite emitted no module." >&2
  exit 1
fi
cmp "$emitted" node_modules/@linagora/ztdf/ztdf_bg.wasm
if ! grep -lq "$(basename "$emitted")" dist/assets/*.js; then
  echo "No script of the build names $(basename "$emitted")." >&2
  exit 1
fi
echo "ok: the Vite build emits the module, byte for byte, and its script names it"

# The entry for Node.js loads the module when it is imported, and a bundler drops
# it when package.json says that this import has no effect. Vite does not carry
# the module into a bundle for a server: it goes next to the bundle, as
# docs/wasm-package.md says.
npx --no-install vite build --config vite.server.config.js --logLevel warn
cp node_modules/@linagora/ztdf/ztdf_bg.wasm dist-server/
node dist-server/server.js
echo "ok: the Vite build for a server loads the module"
