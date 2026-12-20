// What the host makes of a trap. When a panic aborts the module, the engine
// raises a `WebAssembly.RuntimeError` out of the task that the panic met, where
// no caller can catch it: the host reports it as an exception that nothing
// handles, and a test run takes that for a failure of its own. A test that makes
// the module panic on purpose catches the report here.

/**
 * Catches the traps that the host reports from now on. `caught` lists them,
 * `trapped` settles with the first, and `stop()` leaves the traps to the host
 * again.
 */
export function catchTraps() {
  const caught = [];
  let report;
  const trapped = new Promise((resolve) => (report = resolve));
  const on = (error) => {
    caught.push(error);
    report(error);
  };
  let stop;
  if (typeof process !== 'undefined' && typeof process.on === 'function') {
    // Node.js: an exception that nothing handles.
    process.on('uncaughtException', on);
    stop = () => process.off('uncaughtException', on);
  } else {
    // A window or a worker: the `error` event, which the page would log.
    const listener = (event) => {
      event.preventDefault();
      on(event.error);
    };
    globalThis.addEventListener('error', listener);
    stop = () => globalThis.removeEventListener('error', listener);
  }
  return { caught, trapped, stop };
}
