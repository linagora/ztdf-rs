// The worker of page.js: the same steps, under the policy of the response that
// serves this script.
import { run } from '/page/steps.js';

const kas = new URL(import.meta.url).searchParams.get('kas');
const violations = [];
self.addEventListener('securitypolicyviolation', (event) => {
  violations.push({ directive: event.violatedDirective, blocked: event.blockedURI });
});

const report = await run(kas);
postMessage({ ...report, violations });
