#!/usr/bin/env bash
# Runs the offline tests of the cross-SDK suite job. They need no Docker, no
# network and no checkout of the suite, so that the CI runs them with the
# format, the lint and the unit tests, on every push:
#
#   test-adapter.sh      the adapter that plugs the library into the suite
#   test_check_report.py the check of a run's report
#   test-pins.sh         the pins, and what else names the same things
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

"$here/test-adapter.sh"
python3 -I "$here/test_check_report.py"
"$here/test-pins.sh"
