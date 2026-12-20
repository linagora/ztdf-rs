# The WebAssembly package

`@linagora/ztdf` is the library compiled to WebAssembly, for browsers and Node.js. This file is its documentation.

## Content security policy

A page whose [content security policy](https://developer.mozilla.org/docs/Web/HTTP/CSP) is strict has to allow what the package does, and the policy below is all of it. It starts from `default-src 'none'`, so that nothing the package needs is left unnamed, and it is the policy that [ci/wasm/csp](../ci/wasm/csp) loads a page under, in Chrome and in Firefox, with the key access server (KAS) on another origin than the page. The page encrypts and decrypts under it, and each directive below is also taken away in turn, to check that the page then fails.

```csp
default-src 'none';
script-src 'self' 'wasm-unsafe-eval';
connect-src 'self' https://kas.example.com
```

- **`'wasm-unsafe-eval'` in `script-src`.** It is the keyword that lets a page compile a WebAssembly module and nothing else, from Chrome and Edge 97, Firefox 102 and Safari 16. `'unsafe-eval'` works too, and allows `eval` besides, which the package never calls. Without either, `init()` rejects with a `CompileError`.
- **The origin of the script that imports the package in `script-src`.** It is `'self'` above. A nonce works as well, and the modules of the package, which the script imports, inherit it.
- **The origin that serves `ztdf_bg.wasm` in `connect-src`.** It is `'self'` above. The package *fetches* its module, and a browser holds a `fetch` to `connect-src`, not to `script-src`. Without it `init()` rejects with a `TypeError`. Serve the file as `application/wasm`.
- **The origin of the KAS, or of the relay that stands for it, in `connect-src`.** It is the `kasEndpoint` of the options, and a path that ends with a slash narrows it: `https://kas.example.com/api/`. Without it the call that sends a request to the KAS rejects with the code `kas_network`, and no request leaves the page.
- **A worker needs `'wasm-unsafe-eval'` in the policy of the response that serves its script.** A worker has the policy of that response, and not the page's. A worker that is served with a policy that lacks it fails in `init()`, whatever the page allows.

The package uses nothing else. It has no `eval`, no inline script, no `blob:` or `data:` URL, no Trusted Types sink (a page that has `require-trusted-types-for 'script'` loads it as it is) and no shared memory, so it needs no `Cross-Origin-Opener-Policy` and no `Cross-Origin-Embedder-Policy`.

### A KAS on another origin

The request to a KAS is a `POST` with `Content-Type: application/json`, `Connect-Protocol-Version: 1` and, when there is a token, `Authorization`. Those headers make a browser send a preflight request first, always, so a KAS that is on another origin than the page must answer it with these headers, and the answer to the request itself needs the first of them too:

```http
Access-Control-Allow-Origin: https://the-origin-of-the-page.example
Access-Control-Allow-Headers: authorization, connect-protocol-version, content-type
```

A `POST` needs no `Access-Control-Allow-Methods`: a page may use it without the leave of the KAS. The test takes each of the three headers away in turn, and the page fails. `authorization` is needed only when the calls carry a token.

A KAS that does not answer so is not reached, and the call rejects with `kas_network`, as it does for a network that is down: a browser tells a page nothing more of a refusal by CORS than that the request failed. The OpenTDF platform that [ci/interop](../ci/interop) starts (v0.27.0, with no CORS setting) answers a preflight with a success and none of these headers, so a deployment that calls a platform from a page has to configure its CORS, or to put a relay on the origin of the page, which needs none.

### Safari

The package is not tested in Safari: no test of it runs there. Safari 16 is the first to know `'wasm-unsafe-eval'`, so it is the floor that the package can have, and whether it works there is not known.
