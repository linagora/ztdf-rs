# @linagora/ztdf

The [ztdf](https://github.com/linagora/ztdf-rs) library, compiled to WebAssembly,
for browsers and Node.js: `encrypt` and `decrypt` for the TDF objects of
OpenTDF, bytes in and bytes out.

```js
import init, { decrypt } from '@linagora/ztdf';

await init(); // a browser fetches ztdf_bg.wasm here; in Node.js it does nothing
const plaintext = await decrypt(object, { kasEndpoint, token });
```

The documentation, the options, the errors and what a content security policy
must allow are in
[docs/wasm-package.md](https://github.com/linagora/ztdf-rs/blob/main/docs/wasm-package.md).
