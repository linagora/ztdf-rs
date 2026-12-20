// The entry of the package for Node.js: the module is read from the file next
// to this one and compiled when the package is imported, where a browser
// fetches it with `init()`. `init()` is here all the same, and does nothing, so
// that the code of a page and the code of a server are the same.
import { readFileSync } from 'node:fs';
import { initSync } from './ztdf.js';

initSync({ module: readFileSync(new URL('./ztdf_bg.wasm', import.meta.url)) });

export default async function init() {}

export { encrypt, decrypt } from './ztdf.js';
