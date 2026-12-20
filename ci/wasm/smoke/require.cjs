// The same as import.mjs, for a program that still `require`s: the package is
// an ES module, which Node.js 22 loads from CommonJS.
const assert = require('node:assert/strict');
const ztdf = require('@linagora/ztdf');

(async () => {
  const { makeKas } = await import('./standin-kas.js');
  const kas = await makeKas();
  const plaintext = new TextEncoder().encode('hello from a required package\n');
  const object = await ztdf.encrypt(plaintext, {
    kasUrl: 'https://kas.example.test/kas',
    kasPublicKey: { pem: kas.publicKeyPem, kid: kas.kid },
    fetch: kas.fetch,
  });
  const opened = await ztdf.decrypt(object, {
    kasEndpoint: 'https://relay.example.test/api',
    token: 'secret-token',
    fetch: kas.fetch,
  });
  assert.deepEqual(opened, plaintext);
  console.log('require: ok');
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
