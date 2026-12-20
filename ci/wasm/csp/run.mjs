// Loads a page that uses the package in Chrome and in Firefox, headless, under
// the content security policy that docs/wasm-package.md gives, with the KAS on
// another origin than the page. The page starts the package, encrypts a text
// for the KAS (which asks the KAS for its key: a request of another origin,
// preflight included), and decrypts the object through it. Each directive of
// the documented policy, and each CORS header that the documentation says a KAS
// must answer with, is then taken away in a variant of its own, and the page
// must fail the way that the documentation says it does: so what the
// documentation says is needed is needed, and what it says is enough is
// enough.
//
//   node ci/wasm/csp/run.mjs [PACKAGE_DIR]
//
// PACKAGE_DIR is the `package/` folder that ci/wasm/build.sh makes
// (target/wasm-package/package by default). CHROMEDRIVER and GECKODRIVER are the
// paths of the drivers of the browsers, as wasm-bindgen-test-runner reads them;
// a browser whose variable is not set is not tried.
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { startServers } from './servers.mjs';
import { openBrowser } from './webdriver.mjs';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '../../..');
const packageDir = resolve(process.argv[2] ?? join(root, 'target/wasm-package/package'));
const drivers = { chrome: process.env.CHROMEDRIVER, firefox: process.env.GECKODRIVER };
const browsers = Object.keys(drivers).filter((name) => drivers[name]);
if (browsers.length === 0) {
  console.error('Set CHROMEDRIVER or GECKODRIVER to the path of the driver of a browser.');
  process.exit(2);
}

// What the documentation gives: the policy, as a map of the directives to their
// sources, and the CORS headers of a KAS, as a map of names to values. The
// origins that they name are examples, and the test puts its own in their place.
const kasExample = 'https://kas.example.com';
const pageExample = 'https://the-origin-of-the-page.example';
const fence = '`'.repeat(3);

function blockOf(language) {
  const text = readFileSync(join(root, 'docs/wasm-package.md'), 'utf8');
  const blocks = [...text.matchAll(new RegExp(`^${fence}${language}\\n([\\s\\S]*?)^${fence}$`, 'gm'))];
  if (blocks.length !== 1) {
    throw new Error(`docs/wasm-package.md must hold one block of the language ${language}, and holds ${blocks.length}`);
  }
  return blocks[0][1];
}

function documentedPolicy() {
  const policy = new Map();
  for (const directive of blockOf('csp').split(';')) {
    const [name, ...sources] = directive.trim().split(/\s+/);
    if (name) policy.set(name, sources);
  }
  if (!JSON.stringify([...policy.values()]).includes(kasExample)) {
    throw new Error(`the policy of docs/wasm-package.md does not name ${kasExample}, which the test puts the origin of its KAS in place of`);
  }
  return policy;
}

function documentedCors() {
  const headers = new Map();
  for (const line of blockOf('http').split('\n')) {
    const [name, ...value] = line.split(':');
    if (name.trim()) headers.set(name.trim(), value.join(':').trim());
  }
  for (const wanted of ['Access-Control-Allow-Origin', 'Access-Control-Allow-Headers']) {
    if (!headers.has(wanted)) throw new Error(`the CORS headers of docs/wasm-package.md do not hold ${wanted}`);
  }
  if (headers.get('Access-Control-Allow-Origin') !== pageExample) {
    throw new Error(`Access-Control-Allow-Origin of docs/wasm-package.md is not ${pageExample}, which the test puts the origin of its page in place of`);
  }
  return headers;
}

const copy = (policy) => new Map([...policy].map(([name, sources]) => [name, [...sources]]));
const render = (policy) => [...policy].map(([name, sources]) => [name, ...sources].join(' ')).join('; ');

/** The policy with `change` made to a copy of it. */
function edited(policy, change) {
  const next = copy(policy);
  change(next);
  return next;
}

/** Where a source of a directive is, or a mistake when the policy has not got it: the variants cannot go on holding a piece that the documentation dropped. */
function find(policy, directive, wanted) {
  const sources = policy.get(directive);
  const index = sources?.indexOf(wanted) ?? -1;
  if (index < 0) throw new Error(`the documented policy has no ${wanted} in ${directive}`);
  return { sources, index };
}
const without = (policy, directive, wanted) =>
  edited(policy, (next) => {
    const { sources, index } = find(next, directive, wanted);
    sources.splice(index, 1);
  });
const replacing = (policy, directive, wanted, by) =>
  edited(policy, (next) => {
    const { sources, index } = find(next, directive, wanted);
    sources[index] = by;
  });

/** The CORS headers, without one header name in `Access-Control-Allow-Headers`. */
function notAllowing(cors, header) {
  const allowed = cors.get('Access-Control-Allow-Headers').split(/\s*,\s*/);
  if (!allowed.includes(header)) throw new Error(`the CORS headers of docs/wasm-package.md do not allow ${header}`);
  return new Map(cors).set('Access-Control-Allow-Headers', allowed.filter((name) => name !== header).join(', '));
}

// What the KAS must have been asked, as the methods and the routes it saw.
const FULL = ['OPTIONS PublicKey', 'OPTIONS Rewrap', 'POST PublicKey', 'POST Rewrap'];
const NOT_REACHED = [];
const PREFLIGHT_REFUSED = ['OPTIONS PublicKey'];
const ok = { init: 'ok', encrypt: 'ok', decrypt: 'ok' };
const kasDown = { init: 'ok', encrypt: { code: 'kas_network' }, decrypt: 'skipped' };
const wasmBlocked = { init: { name: 'CompileError' }, encrypt: 'skipped', decrypt: 'skipped' };

// Each variant changes the documented policy, or the answer of the KAS, or both.
// `policy` and `cors` get the documented one, with the origins of the test.
const same = (documented) => documented;
const variants = [
  { name: 'the documented policy', policy: same, expect: ok, kas: FULL },
  {
    name: "a nonce in place of 'self' for scripts",
    policy: (documented, { nonce }) => replacing(documented, 'script-src', "'self'", `'nonce-${nonce}'`),
    expect: ok,
    kas: FULL,
  },
  {
    name: "'unsafe-eval' in place of 'wasm-unsafe-eval'",
    policy: (documented) => replacing(documented, 'script-src', "'wasm-unsafe-eval'", "'unsafe-eval'"),
    expect: ok,
    kas: FULL,
  },
  {
    name: 'the KAS narrowed to a path',
    policy: (documented, { kas }) => replacing(documented, 'connect-src', kas, `${kas}/api/`),
    expect: ok,
    kas: FULL,
  },
  {
    name: 'Trusted Types required for scripts',
    policy: (documented) => edited(documented, (next) => next.set('require-trusted-types-for', ["'script'"])),
    expect: ok,
    kas: FULL,
  },
  { name: 'the same in a worker', worker: true, policy: same, expect: ok, kas: FULL },
  {
    name: "without 'wasm-unsafe-eval'",
    policy: (documented) => without(documented, 'script-src', "'wasm-unsafe-eval'"),
    expect: wasmBlocked,
    kas: NOT_REACHED,
  },
  {
    name: "connect-src without 'self', where the module is",
    policy: (documented) => without(documented, 'connect-src', "'self'"),
    expect: { init: { name: 'TypeError' }, encrypt: 'skipped', decrypt: 'skipped' },
    kas: NOT_REACHED,
  },
  {
    name: 'connect-src without the KAS',
    policy: (documented, { kas }) => without(documented, 'connect-src', kas),
    expect: kasDown,
    kas: NOT_REACHED,
  },
  {
    name: "a worker served without 'wasm-unsafe-eval'",
    worker: true,
    policy: same,
    workerPolicy: (documented) => without(documented, 'script-src', "'wasm-unsafe-eval'"),
    expect: wasmBlocked,
    kas: NOT_REACHED,
  },
  {
    name: 'a KAS with no CORS headers, as the platform has by default',
    policy: same,
    cors: () => null,
    expect: kasDown,
    kas: PREFLIGHT_REFUSED,
  },
  {
    name: 'a KAS that does not allow content-type',
    policy: same,
    cors: (documented) => notAllowing(documented, 'content-type'),
    expect: kasDown,
    kas: PREFLIGHT_REFUSED,
  },
  {
    name: 'a KAS that does not allow connect-protocol-version',
    policy: same,
    cors: (documented) => notAllowing(documented, 'connect-protocol-version'),
    expect: kasDown,
    kas: PREFLIGHT_REFUSED,
  },
  {
    // The key is asked for with no token, so the first call needs no leave to
    // send one: the rewrap, which carries the token, is the one that fails.
    name: 'a KAS that does not allow authorization',
    policy: same,
    cors: (documented) => notAllowing(documented, 'authorization'),
    expect: { init: 'ok', encrypt: 'ok', decrypt: { code: 'kas_network' } },
    kas: ['OPTIONS PublicKey', 'OPTIONS Rewrap', 'POST PublicKey'],
  },
  {
    name: 'a KAS that answers with a redirect',
    policy: same,
    redirects: true,
    expect: kasDown,
    kas: ['OPTIONS PublicKey', 'POST PublicKey'],
  },
];

const describe = (stage) =>
  stage === undefined ? 'nothing' : stage.result === 'failed' ? `${stage.name} ${stage.code ?? ''} (${stage.message})` : stage.result;

/** What the page and the KAS did that the variant says they would not: nothing, when the variant came out as it should. */
function mismatches(variant, report, kasLog, pageOrigin) {
  const found = [];
  if (report.worker !== Boolean(variant.worker)) found.push(`it ran ${report.worker ? 'in a worker' : 'in the page'}`);
  if (report.workerError) found.push(`the worker failed: ${report.workerError}`);
  // The package must not need what a page has to give up its isolation for.
  if (report.crossOriginIsolated !== false) found.push(`crossOriginIsolated is ${report.crossOriginIsolated}`);
  for (const [name, wanted] of Object.entries(variant.expect)) {
    const stage = report.stages?.[name];
    if (typeof wanted === 'string') {
      if (stage?.result !== wanted) found.push(`${name}: wanted ${wanted}, got ${describe(stage)}`);
    } else if (stage?.result !== 'failed' || Object.entries(wanted).some(([key, value]) => stage[key] !== value)) {
      found.push(`${name}: wanted a failure ${JSON.stringify(wanted)}, got ${describe(stage)}`);
    }
  }
  // What reached the KAS says why a step failed: a policy that stops a request
  // sends nothing, and a KAS that refuses the preflight sees only that.
  const seen = [...new Set(kasLog.map(({ method, route }) => `${method} ${route}`))].sort();
  if (JSON.stringify(seen) !== JSON.stringify([...variant.kas].sort())) {
    found.push(`the KAS saw [${seen.join(', ')}], and it should have seen [${variant.kas.join(', ')}]`);
  }
  if (kasLog.some(({ origin }) => origin !== pageOrigin)) {
    found.push(`a request to the KAS did not come from the page: ${JSON.stringify(kasLog)}`);
  }
  return found;
}

const documented = documentedPolicy();
const documentedHeaders = documentedCors();
const work = mkdtempSync(join(tmpdir(), 'ztdf-csp-'));
let servers;
let failures = 0;
try {
  // The stand-in KAS is an ES module that has no package.json near it.
  writeFileSync(join(work, 'package.json'), '{"type":"module"}\n');
  cpSync(join(root, 'crates/ztdf-wasm/tests/standin-kas.js'), join(work, 'standin-kas.js'));
  const { makeKas } = await import(pathToFileURL(join(work, 'standin-kas.js')).href);

  // The header that a variant gives to the response of the page, or of its
  // worker: the documented policy, with the KAS of the test where the
  // documentation names its example, and the variant's change.
  const headerOf = (variant, kind, nonce) => {
    const forKas = edited(documented, (next) => {
      for (const [directive, sources] of next) {
        next.set(directive, sources.map((one) => (one === kasExample ? servers.kasOrigin : one)));
      }
    });
    const make = kind === 'worker' && variant.workerPolicy ? variant.workerPolicy : variant.policy;
    return render(make(forKas, { nonce, kas: servers.kasOrigin }));
  };

  // The CORS headers that a variant has the KAS answer with, or null for none.
  const corsOf = (variant) => {
    const forPage = new Map(documentedHeaders).set('Access-Control-Allow-Origin', servers.pageOrigin);
    const headers = (variant.cors ?? same)(forPage);
    return headers === null ? null : Object.fromEntries(headers);
  };

  servers = await startServers({
    kas: await makeKas(),
    pageDir: join(here, 'page'),
    packageDir,
    policyFor: ({ variant, kind, nonce }) => headerOf(variants[Number(variant)], kind, nonce),
  });

  for (const name of browsers) {
    const browser = await openBrowser(name, drivers[name]);
    console.log(`== ${browser.version}`);
    try {
      for (const [index, variant] of variants.entries()) {
        servers.setCors(corsOf(variant));
        servers.setRedirects(Boolean(variant.redirects));
        servers.takeKasLog();
        const address = new URL(`${servers.pageOrigin}/page/index.html`);
        address.searchParams.set('v', index);
        address.searchParams.set('kas', servers.kasOrigin);
        if (variant.worker) address.searchParams.set('worker', '1');
        await browser.navigate(address.href);
        const report = await browser.waitFor('return window.__ztdf ?? null');
        const found = mismatches(variant, report, servers.takeKasLog(), servers.pageOrigin);
        if (found.length === 0) {
          console.log(`ok    ${variant.name}`);
        } else {
          failures += 1;
          console.log(`FAIL  ${variant.name}`);
          for (const line of found) console.log(`        ${line}`);
          console.log(`        policy: ${headerOf(variant, 'document', 'NONCE')}`);
          console.log(`        CORS: ${JSON.stringify(corsOf(variant))}`);
          console.log(`        violations: ${JSON.stringify(report.violations)}`);
        }
      }
    } finally {
      await browser.close();
    }
  }
} finally {
  await servers?.close();
  rmSync(work, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`${failures} variant(s) did not come out as the documentation says.`);
  process.exit(1);
}
console.log(`${variants.length} variants in ${browsers.length} browser(s): all as the documentation says.`);
