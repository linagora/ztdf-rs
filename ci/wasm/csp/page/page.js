// The page: it runs the steps in itself, or in a worker, and leaves the report
// in `window.__ztdf`, which the test reads. The violations of the policy that
// the page sees come with it, to tell what a failure was.
import { run } from '/page/steps.js';

const params = new URLSearchParams(location.search);
const kas = params.get('kas');
const violations = [];
document.addEventListener('securitypolicyviolation', (event) => {
  violations.push({ directive: event.violatedDirective, blocked: event.blockedURI });
});

const finish = (report) => {
  window.__ztdf = { ...report, violations: [...violations, ...(report.violations ?? [])] };
};

if (params.get('worker') === '1') {
  try {
    const worker = new Worker(`/page/worker.js?v=${params.get('v')}&kas=${encodeURIComponent(kas)}`, {
      type: 'module',
    });
    worker.onmessage = (event) => finish({ worker: true, ...event.data });
    worker.onerror = (event) => finish({ worker: true, workerError: event.message || 'the worker did not start' });
  } catch (error) {
    finish({ worker: true, workerError: String(error) });
  }
} else {
  finish({ worker: false, ...(await run(kas)) });
}
