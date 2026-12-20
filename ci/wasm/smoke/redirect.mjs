// An endpoint that answers with a redirect, with the `fetch` of Node.js itself:
// the package has checked the address that it was given, and goes to no other.
// The place that the redirect leads to answers as a KAS does, with a key of its
// own, for which no object may be wrapped, not even when the program gives a
// `fetch` that goes there all the same.
import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer } from 'node:http';
import { decrypt, encrypt } from '@linagora/ztdf';
import { makeKas } from './standin-kas.js';

async function listen(answer) {
  const server = createServer((request, response) => {
    request.resume().on('end', () => answer(request, response));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return { server, origin: `http://127.0.0.1:${server.address().port}` };
}

const { publicKeyPem, kid } = await makeKas();
const reached = [];
const elsewhere = await listen((request, response) => {
  reached.push(`${request.method} ${request.url}`);
  response.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ publicKey: publicKeyPem, kid }));
});
let status;
const endpoint = await listen((request, response) => {
  response.writeHead(status, { Location: `${elsewhere.origin}${request.url}` }).end();
});

const plaintext = new TextEncoder().encode('hello from behind a redirect\n');
const kasUrl = 'https://kas.example.test/kas';
const kasEndpoint = endpoint.origin;
const token = 'secret-token';
const object = await encrypt(plaintext, { kasUrl, kasPublicKey: { pem: publicKeyPem, kid } });

// A wrapper that a program writes, to send its cookies for example, and that
// hands on what it knows of: not `redirect`. (The body is a text, which Node.js
// can send a second time, to the place that the redirect leads to.)
const following = (url, { method, headers, body }) =>
  fetch(url, { method, headers, body: new TextDecoder().decode(body) });

try {
  const refused = { name: 'ZtdfError', code: 'kas_network' };
  for (status of [301, 302, 303, 307, 308]) {
    await assert.rejects(encrypt(plaintext, { kasUrl, kasEndpoint }), refused, `encrypt, with ${status}`);
    await assert.rejects(decrypt(object, { kasEndpoint, token }), refused, `decrypt, with ${status}`);
    assert.deepEqual(reached, [], `the place that the redirect leads to was asked, with ${status}`);
  }
  for (status of [301, 302, 303, 307, 308]) {
    const options = { kasEndpoint, fetch: following };
    await assert.rejects(encrypt(plaintext, { ...options, kasUrl }), refused, `encrypt, followed, with ${status}`);
    await assert.rejects(decrypt(object, { ...options, token }), refused, `decrypt, followed, with ${status}`);
    assert.equal(reached.splice(0).length, 2, `the redirect was to be followed twice, with ${status}`);
  }
} finally {
  for (const { server } of [elsewhere, endpoint]) {
    server.close();
    server.closeAllConnections();
  }
}
console.log('redirect: ok');
