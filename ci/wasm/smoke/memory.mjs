// A host that gives the module no more memory, as a phone may do well below the
// limit of a call. An allocation that fails inside the module ends its work with
// a trap that no hook sees, and the promise of the call would never settle: the
// package asks for the memory before it begins, and says that there is none.
//
// No host can be told to give less, so the module is changed: its memory is
// declared with a maximum, at which growing it fails as it does where there is no
// memory left. It is loaded by the entry for browsers, which takes the module
// that it is given.
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { decrypt, encrypt, initSync } from './node_modules/@linagora/ztdf/ztdf.js';
import { makeKas } from './standin-kas.js';

const MIB = 1 << 20;
const PAGE = 64 << 10;

/** The unsigned LEB128 number at `at`, and where what follows it begins. */
function readNumber(bytes, at) {
  let value = 0;
  for (let shift = 0; ; shift += 7) {
    const byte = bytes[at++];
    value += (byte & 0x7f) * 2 ** shift;
    if (byte < 0x80) return [value, at];
  }
}

function writeNumber(value) {
  const bytes = [];
  for (; value > 0x7f; value = Math.floor(value / 0x80)) bytes.push((value % 0x80) | 0x80);
  return [...bytes, value];
}

/** The module, with a memory that grows to `most` bytes and no further. */
function capped(module, most) {
  // After the magic number and the version, each section is its number, its
  // length and its content.
  for (let at = 8; at < module.length; ) {
    const [length, content] = readNumber(module, at + 1);
    const end = content + length;
    if (module[at] === 5) {
      // One memory, with no maximum (a zero), and its size at the start in pages.
      assert.deepEqual([...module.subarray(content, content + 2)], [1, 0]);
      const [least] = readNumber(module, content + 2);
      const limits = [1, 1, ...writeNumber(least), ...writeNumber(most / PAGE)];
      return Buffer.concat([
        module.subarray(0, at),
        Uint8Array.from([5, ...writeNumber(limits.length), ...limits]),
        module.subarray(end),
      ]);
    }
    at = end;
  }
  throw new Error('the module declares no memory');
}

const module = readFileSync(new URL('./node_modules/@linagora/ztdf/ztdf_bg.wasm', import.meta.url));
initSync({ module: capped(module, 64 * MIB) });

const kas = await makeKas();
const toEncrypt = {
  kasUrl: 'https://kas.example.test/kas',
  kasPublicKey: { pem: kas.publicKeyPem, kid: kas.kid },
};
const toDecrypt = { kasEndpoint: 'https://relay.example.test/api', token: 'secret-token', fetch: kas.fetch };

// A call of 16 MiB needs about 48: it has them.
const large = new Uint8Array(16 * MIB);
const object = await encrypt(large, toEncrypt);
assert.equal((await decrypt(object, toDecrypt)).length, large.length);

// One of 32 MiB needs more than there is.
const refused = { name: 'ZtdfError', code: 'out_of_memory' };
const tooMuch = new Uint8Array(32 * MIB);
await assert.rejects(encrypt(tooMuch, toEncrypt), refused, 'encrypt');
await assert.rejects(decrypt(tooMuch, toDecrypt), refused, 'decrypt');

// The module goes on to work.
assert.equal((await decrypt(await encrypt(large, toEncrypt), toDecrypt)).length, large.length);
console.log('memory: ok');
