// A stand-in for the KAS of an OpenTDF platform, for the tests of the package.
// It is written with WebCrypto and the Fetch API alone, so that the same file
// runs in Node.js, in a browser, in a worker, and behind an HTTP server
// (ci/wasm/csp). It is a second implementation of the protocol, written
// differently from the library's, as the vectors' are: it unwraps the key with
// RSAES-OAEP, checks the policy binding, and wraps the key for the client's
// public key, as docs/interop-notes.md (K5 to K14) records that the platform
// does. The tests hand its `fetch` to the package.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const base64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
export const unbase64 = (text) => Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
const unbase64url = (text) => unbase64(text.replace(/-/g, '+').replace(/_/g, '/'));
const hex = (bytes) => [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, '0')).join('');
const unhex = (text) => Uint8Array.from(text.match(/../g), (pair) => parseInt(pair, 16));

function pem(label, der) {
  const lines = base64(der).match(/.{1,64}/g).join('\n');
  return `-----BEGIN ${label}-----\n${lines}\n-----END ${label}-----\n`;
}

function derOf(text) {
  return unbase64(text.replace(/-----[A-Z ]+-----/g, '').replace(/\s+/g, ''));
}

const json = (status, body) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

const refusal = (policyId, objectId, error) =>
  json(200, {
    responses: [{ policyId, results: [{ keyAccessObjectId: objectId, status: 'fail', error }] }],
  });

/**
 * A KAS. Its `fetch` answers what the platform answers at
 * `/kas.AccessService/PublicKey` and `/kas.AccessService/Rewrap`.
 *
 * - `token`: the bearer token that it accepts. `null` accepts a request that
 *   carries none, as a relay does that holds the caller's session.
 * - `kid`: the identifier of its key.
 * - `contentKey`: the hexadecimal digits of a payload key. The KAS then
 *   releases this key, whatever the object wraps, as a KAS that holds the key
 *   of an object that it did not wrap for itself would. Without it the KAS
 *   unwraps the key of the object with its own key.
 * - `checkBinding`: whether the KAS checks the policy binding before it
 *   releases the key, as the platform does. A KAS that does not lets the
 *   client's own check show what it does with a key that is not the object's.
 *
 * Besides `fetch` it gives the PEM of its public key, its `kid`, and
 * `requests`, the list of what it was asked, as `{ url, init }`.
 */
export async function makeKas({
  token = 'secret-token',
  kid = 'r1',
  contentKey = null,
  checkBinding = true,
} = {}) {
  const pair = await crypto.subtle.generateKey(
    { name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' },
    true,
    ['encrypt', 'decrypt'],
  );
  const publicKeyPem = pem('PUBLIC KEY', await crypto.subtle.exportKey('spki', pair.publicKey));
  const requests = [];

  async function rewrap(init) {
    const headers = Object.fromEntries(
      Object.entries(init.headers ?? {}).map(([name, value]) => [name.toLowerCase(), value]),
    );
    if (token !== null && headers.authorization !== `Bearer ${token}`) {
      return json(401, { code: 'unauthenticated', message: 'no valid token' });
    }
    const body = JSON.parse(decoder.decode(init.body));
    const claims = JSON.parse(decoder.decode(unbase64url(body.signedRequestToken.split('.')[1])));
    const request = JSON.parse(claims.requestBody);
    const policy = request.requests[0].policy;
    const entry = request.requests[0].keyAccessObjects[0];
    const object = entry.keyAccessObject;

    const key =
      contentKey !== null
        ? unhex(contentKey)
        : new Uint8Array(
            await crypto.subtle.decrypt({ name: 'RSA-OAEP' }, pair.privateKey, unbase64(object.wrappedKey)),
          );
    const mac = await crypto.subtle.sign(
      'HMAC',
      await crypto.subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']),
      encoder.encode(policy.body),
    );
    if (checkBinding && decoder.decode(unbase64(object.policyBinding.hash)) !== hex(mac)) {
      return refusal(policy.id, entry.keyAccessObjectId, 'invalid_argument: the policy binding does not hold');
    }
    const clientKey = await crypto.subtle.importKey(
      'spki',
      derOf(request.clientPublicKey),
      { name: 'RSA-OAEP', hash: 'SHA-1' },
      false,
      ['encrypt'],
    );
    const wrapped = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, clientKey, key);
    return json(200, {
      responses: [
        {
          policyId: policy.id,
          results: [{ keyAccessObjectId: entry.keyAccessObjectId, status: 'permit', kasWrappedKey: base64(wrapped) }],
        },
      ],
    });
  }

  async function standInFetch(url, init = {}) {
    requests.push({ url: String(url), init });
    const path = new URL(url).pathname;
    if (path.endsWith('/kas.AccessService/PublicKey')) return json(200, { publicKey: publicKeyPem, kid });
    if (path.endsWith('/kas.AccessService/Rewrap')) return rewrap(init);
    return json(404, { code: 'not_found', message: 'no such route' });
  }

  return { fetch: standInFetch, requests, publicKeyPem, kid };
}

/** A `fetch` that answers every request with this status and text. */
export const answering = (status, text) => async () => new Response(text, { status });

/** A `fetch` that fails as one does when the network does: with a `TypeError`. */
export const failing = (message) => async () => {
  throw new TypeError(message);
};

/**
 * A `fetch` that never answers, and says when it was called: as one that waits
 * for a KAS that does not come, until its `signal` aborts it, as a `fetch` does
 * (unless `obeys` is false: one that takes no notice of its signal). `called` is
 * a promise that settles with the address of the first request when it is
 * made, and `cancelled` one that settles when the signal that the request was
 * given aborts.
 */
export function hangingFetch(obeys = true) {
  let started;
  let stopped;
  const called = new Promise((resolve) => (started = resolve));
  const cancelled = new Promise((resolve) => (stopped = resolve));
  const hanging = (url, init = {}) =>
    new Promise((_, reject) => {
      started(String(url));
      if (!obeys) return;
      init.signal?.addEventListener(
        'abort',
        () => {
          stopped(true);
          reject(init.signal.reason);
        },
        { once: true },
      );
    });
  return { fetch: hanging, called, cancelled };
}

/** A signal that is aborted already. */
export function abortedSignal() {
  const controller = new AbortController();
  controller.abort();
  return controller.signal;
}

/** An `AbortController`, which a test aborts when it wants to. */
export const abortController = () => new AbortController();

/**
 * What the promise settles with, or a rejection once `ms` milliseconds have
 * passed: a call that never settles fails its test, and does not stall the run.
 */
export function within(ms, promise) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error(`nothing settled within ${ms} ms`)), ms);
  });
  return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}
