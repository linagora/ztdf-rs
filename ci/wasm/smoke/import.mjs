// What a Node.js program that imports the installed package does: loads it,
// encrypts, decrypts, and gets the code of a failure. The KAS is a stand-in
// behind the `fetch` that the program gives (standin-kas.js, copied here by
// test-package.sh).
import assert from 'node:assert/strict';
import init, { decrypt, encrypt } from '@linagora/ztdf';
import { makeKas } from './standin-kas.js';

await init();

const kas = await makeKas();
const plaintext = new TextEncoder().encode('hello from an installed package\n');
const object = await encrypt(plaintext, {
  kasUrl: 'https://kas.example.test/kas',
  kasPublicKey: { pem: kas.publicKeyPem, kid: kas.kid },
  fetch: kas.fetch,
});
assert.ok(object instanceof Uint8Array && object.length > plaintext.length);

const options = {
  kasEndpoint: 'https://relay.example.test/api',
  token: 'secret-token',
  fetch: kas.fetch,
};
assert.deepEqual(await decrypt(object, options), plaintext);

await assert.rejects(decrypt(object, { ...options, token: 'another' }), (error) => {
  assert.equal(error.name, 'ZtdfError');
  assert.equal(error.code, 'kas_refused');
  return true;
});
console.log('import: ok');
