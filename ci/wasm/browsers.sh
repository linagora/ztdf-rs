# shellcheck shell=bash
# Sourced by the scripts that need a browser. WASM_BROWSERS says which ones they
# use: `chrome firefox` by default, and WASM_BROWSERS= for none, so that a
# machine without them runs the tests in Node.js alone. It exports CHROMEDRIVER
# and GECKODRIVER, the variables that wasm-bindgen-test-runner and the test of
# the content security policy read, set to the path of the driver of each
# browser that is used, and leaves the others unset: a runner that has the
# variable of a browser takes it, even empty. The paths come from the caller, or
# from GitHub's runner images, which say where their drivers are.

wasm_browsers=${WASM_BROWSERS-chrome firefox}
chromedriver=${CHROMEDRIVER-${CHROMEWEBDRIVER:+$CHROMEWEBDRIVER/chromedriver}}
geckodriver=${GECKODRIVER-${GECKOWEBDRIVER:+$GECKOWEBDRIVER/geckodriver}}
unset CHROMEDRIVER GECKODRIVER
for browser in $wasm_browsers; do
  case $browser in
    chrome) driver=$chromedriver ;;
    firefox) driver=$geckodriver ;;
    *)
      echo "WASM_BROWSERS names $browser, which is not chrome or firefox." >&2
      return 1
      ;;
  esac
  if [[ ! -x "$driver" ]]; then
    echo "The driver of $browser is not at '${driver}': set CHROMEDRIVER or GECKODRIVER, or WASM_BROWSERS without $browser." >&2
    return 1
  fi
  case $browser in
    chrome) export CHROMEDRIVER=$driver ;;
    firefox) export GECKODRIVER=$driver ;;
  esac
done
