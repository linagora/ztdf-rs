// The WebAssembly package against a real OpenTDF platform, in Node.js, in both
// directions, with the stack of ci/interop: objects that otdfctl writes are
// decrypted by the package, which asks the platform's KAS for their keys, and
// objects that the package writes, for the key that the KAS gives, are
// decrypted by otdfctl. The KAS keys are an RSA 2048 key and a P-256 key. The
// platform's own answers tell what the stand-in KAS of the package's tests
// cannot: the headers that it takes, the way it refuses a token, and the keys
// that it wraps for.
//
// Run it through ci/wasm/test-interop.sh, with the stack up
// (ci/interop/stack.sh up) and the package built (ci/wasm/build.sh). The
// addresses and the secret come from the environment, which that script fills
// from ci/interop/env.sh.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const need = (name) => {
  const value = process.env[name];
  if (!value) throw new Error(`${name} is not set: run ci/wasm/test-interop.sh`);
  return value;
};
const platformUrl = need('ZTDF_PLATFORM_URL');
const tokenUrl = need('ZTDF_TOKEN_URL');
const clientSecret = need('ZTDF_CLIENT_SECRET');
const otdfctl = need('ZTDF_OTDFCTL');
const otdfctlHome = need('ZTDF_OTDFCTL_HOME');
const packageDir = resolve(process.argv[2] ?? need('ZTDF_PACKAGE_DIR'));

const { default: init, decrypt, encrypt } = await import(pathToFileURL(join(packageDir, 'node.js')).href);
await init();

async function accessToken(client) {
  const response = await fetch(tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'client_credentials', client_id: client, client_secret: clientSecret }),
  });
  if (!response.ok) throw new Error(`no token for ${client}: ${response.status} ${await response.text()}`);
  return (await response.json()).access_token;
}

/** Runs otdfctl against the stack as the client `opentdf-sdk`, and gives what it said on the standard error. */
function otdfctlRuns(...args) {
  const credentials = JSON.stringify({ clientId: 'opentdf-sdk', clientSecret });
  try {
    execFileSync(otdfctl, ['--host', platformUrl, '--with-client-creds', credentials, ...args], {
      env: { ...process.env, HOME: otdfctlHome, XDG_CONFIG_HOME: join(otdfctlHome, '.config') },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    return null;
  } catch (error) {
    return String(error.stderr ?? error);
  }
}

const work = mkdtempSync(join(tmpdir(), 'ztdf-wasm-interop-'));
const token = await accessToken('opentdf-sdk');
const algorithms = ['rsa:2048', 'ec:secp256r1'];
const contents = {
  'a small text': Buffer.from('hello from the package interoperability test\n'),
  'an empty file': Buffer.alloc(0),
  'a file of three segments': randomBytes(5 * 1024 * 1024),
};

let failures = 0;
let count = 0;
async function check(name, body) {
  count += 1;
  try {
    await body();
    console.log(`ok: ${name}`);
  } catch (error) {
    failures += 1;
    console.log(`FAIL: ${name}: ${error?.message ?? error}`);
  }
}

const same = (got, wanted, what) => assert.ok(Buffer.from(got).equals(wanted), `${what}: the plaintext is not the file that was encrypted`);
const failureOf = async (promise) => {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  throw new Error('the call did not fail');
};

try {
  for (const algorithm of algorithms) {
    // What the platform's KAS holds for each of its keys decides what is tried:
    // the larger files only for the RSA key, as ci/interop/test.sh does.
    const names = algorithm === 'rsa:2048' ? Object.keys(contents) : ['a small text'];
    for (const name of names) {
      const plaintext = contents[name];
      const input = join(work, 'input.bin');
      writeFileSync(input, plaintext);

      await check(`the package reads what otdfctl wrote for ${algorithm}: ${name}`, async () => {
        const object = join(work, 'by-otdfctl.tdf');
        const flags = algorithm === 'rsa:2048' ? [] : ['--wrapping-key-algorithm', algorithm];
        const said = otdfctlRuns('encrypt', input, '--out', object, ...flags);
        assert.equal(said, null, `otdfctl could not write the object: ${said}`);
        same(await decrypt(readFileSync(object), { kasEndpoint: platformUrl, token }), plaintext, 'decrypt');
      });

      const written = join(work, 'by-package.tdf');
      await check(`otdfctl reads what the package wrote for ${algorithm}: ${name}`, async () => {
        const object = await encrypt(plaintext, { kasUrl: `${platformUrl}/kas`, kasEndpoint: platformUrl, algorithm });
        writeFileSync(written, object);
        const kind = algorithm === 'rsa:2048' ? 'wrapped' : 'ec-wrapped';
        assert.match(Buffer.from(object).toString('latin1'), new RegExp(`"type"\\s*:\\s*"${kind}"`), `the key access object is not ${kind}`);
        const output = join(work, 'by-package.out');
        const said = otdfctlRuns('decrypt', written, '--out', output);
        assert.equal(said, null, `otdfctl refused the object: ${said}`);
        same(readFileSync(output), plaintext, 'otdfctl');
      });

      await check(`the package reads what it wrote for ${algorithm}: ${name}`, async () => {
        same(await decrypt(readFileSync(written), { kasEndpoint: platformUrl, token }), plaintext, 'decrypt');
      });
    }
  }

  // The token: the platform refuses a wrong one and a missing one, and the
  // package sends the header only when it has a token.
  const object = await encrypt(contents['a small text'], {
    kasUrl: `${platformUrl}/kas`,
    kasEndpoint: platformUrl,
  });
  await check('a wrong token is refused', async () => {
    const error = await failureOf(decrypt(object, { kasEndpoint: platformUrl, token: 'not-a-token' }));
    assert.equal(error.code, 'kas_refused');
    assert.match(error.message, /unauthenticated/);
  });
  await check('no token is refused by this platform, which does not know the caller', async () => {
    const error = await failureOf(decrypt(object, { kasEndpoint: platformUrl }));
    assert.equal(error.code, 'kas_refused');
    assert.match(error.message, /unauthenticated/);
  });
  await check('a function gives the token, and gets the address that the object keeps for its KAS', async () => {
    const asked = [];
    const given = await decrypt(object, {
      kasEndpoint: platformUrl,
      token: async (kasUrl) => {
        asked.push(kasUrl);
        return token;
      },
    });
    same(given, contents['a small text'], 'decrypt');
    assert.deepEqual(asked, [`${platformUrl}/kas`]);
  });
  await check('an object whose KAS address is not served is decrypted at the endpoint that the caller gives', async () => {
    const elsewhere = await encrypt(contents['a small text'], {
      kasUrl: 'http://kas.invalid/kas',
      kasEndpoint: platformUrl,
    });
    same(await decrypt(elsewhere, { kasEndpoint: platformUrl, token }), contents['a small text'], 'decrypt');
  });
} finally {
  rmSync(work, { recursive: true, force: true });
}

if (failures > 0) {
  console.error(`${failures} of ${count} checks failed.`);
  process.exit(1);
}
console.log(`${count} checks of the package against the platform: all passed.`);
