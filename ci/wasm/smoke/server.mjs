// A program for a server that imports no `init`, which Node.js has no need of:
// the import of the package loads the module. vite.server.config.js puts the two
// in one bundle, where only that import says that the module is wanted.
import assert from 'node:assert/strict';
import { encrypt } from '@linagora/ztdf';

// The module refuses the options. A module that is not loaded refuses nothing.
await assert.rejects(encrypt(new Uint8Array(), {}), { name: 'ZtdfError', code: 'options' });
console.log('server: ok');
