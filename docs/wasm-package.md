# The WebAssembly package

`@linagora/ztdf` is the library compiled to WebAssembly, for browsers and Node.js: `encrypt` and `decrypt`, bytes in and bytes out, for the TDF 4.3.0 objects of OpenTDF. It is the same code as the command line tool's, with a KAS that the caller reaches through its own `fetch`. The package is built and tested by CI, which keeps it as an artifact of each run. It is not published to npm yet.

The files of the package, which the typings describe:

| File | What it is |
| --- | --- |
| `ztdf.js`, `ztdf.d.ts` | the glue for browsers, and the typings of both entries |
| `ztdf_bg.wasm` | the module: the same file for browsers and for Node.js, about 1.1 MB (the whole archive is about 400 KB) |
| `node.js`, `node.d.ts` | the entry that Node.js selects: it reads the module from the file, where a browser fetches it |

## Using the package

```js
import init, { decrypt, encrypt } from '@linagora/ztdf';

await init(); // a browser fetches ztdf_bg.wasm, which sits next to ztdf.js; Node.js has loaded it already

const object = await encrypt(plaintext, {
  kasUrl: 'https://platform.example.com/kas',
  kasEndpoint: 'https://platform.example.com',
  attributes: ['https://example.com/attr/level/value/secret'],
});

const same = await decrypt(object, {
  kasEndpoint: 'https://platform.example.com',
  token: async (kasUrl) => getAccessToken(),
});
```

`plaintext` and `object` are `Uint8Array`s, and so is what the promises give. A bundler finds the module through `new URL('ztdf_bg.wasm', import.meta.url)`, which the glue holds: Vite is the one that the tests build with. Vite does not carry the module into a bundle for a server: copy `ztdf_bg.wasm` next to the bundle, which reads it from there. In Node.js `init()` does nothing, so that the code of a page and the code of a server are the same, and `require('@linagora/ztdf')` works from Node.js 22.12, where `require` loads an ES module. The tests run on Node.js 22, Chrome and Firefox, in a page and in a dedicated worker.

### `encrypt(plaintext, options)`

- `kasUrl` is the KAS's own address, which the object records and its readers send their key requests to, unless they are told another place. It is never contacted.
- The KAS's public key comes from `kasPublicKey`, `{ pem, kid }`, a PEM public key or certificate with the identifier that the KAS gave it, or from `kasEndpoint`, the address under which the KAS's Connect service is served, which is asked for its key with a call that is public: no token is sent. Give one of the two. `algorithm` says which key to ask for, `rsa:2048` by default, or `rsa:4096`, `ec:secp256r1`, `ec:secp384r1`, and goes with `kasEndpoint`: a key that you give says its own. A key that comes from `kasEndpoint` is as sure as the connection that brought it: give `kasPublicKey` when it must be the one that you expect.
- `attributes` are attribute values, as fully qualified names, recorded in the object's policy as they are given. `mimeType` is recorded in the object. `segmentSize` is the number of plaintext bytes in a segment, 2 MiB by default.
- Plain `http://` is accepted for `localhost`, `127.0.0.1` and `::1`, and refused for any other host, before a request is sent: anyone on the path could replace the key.

### `decrypt(object, options)`

- `kasEndpoint` is where the key request goes: the address under which the KAS's Connect service is served, such as an OpenTDF platform's address, or a relay's. It always comes from you. The address that the object keeps for its KAS is only sent along with the request, and is never contacted.
- `token` is the access token that the KAS accepts, as a string, or a function that gives it, or gives a promise of it. The function gets the address that the object keeps for its KAS, and is called once the object has been read, not before: an object that is refused as no archive, or as unsupported, costs no call. What it throws, or rejects with, is what the promise of `decrypt` rejects with, as it is. An empty token is an error.
- With no `token`, no `Authorization` header is sent: that is for an endpoint that knows the caller another way, such as a relay on the page's origin that keeps the caller's session. The package sets no `credentials` on its requests, so a `fetch` does what it does by default, which is to send the cookies of the page's own origin and none other. A caller that needs another mode gives a `fetch` that sets it.
- Plain `http://` is accepted for `localhost`, `127.0.0.1` and `::1`, and refused for any other host before a request is sent: anyone on the path could read the token.
- Decryption is all or nothing: the policy binding, the hash of every segment and the root signature are checked before any plaintext is released.

### Both calls

- `fetch` is the function that sends the requests, the global one by default. It is called as `fetch(url, { method: 'POST', redirect: 'error', headers, body, signal })`, with `headers` as a plain object and `body` as a `Uint8Array`, and it must give a response that has `status` and `arrayBuffer()`. A test gives a stand-in for the KAS this way.
- A redirect is not followed, and the call rejects with the code `kas_network`. The package has checked the endpoint that you gave, and not where a redirect leads, which could be plain `http://` to another host. Give the address that the endpoint redirects to. A `fetch` that you write hands on the whole of what it is given: one that leaves `redirect` out follows a redirect, and sends the request, token included, where it leads. The call does not take that answer, which says that it was redirected (`response.redirected`), and rejects with `kas_network` all the same.
- `signal` is an `AbortSignal`. A call whose signal is aborted already rejects at once, and one whose signal aborts later rejects at once with the code `aborted`, whatever it is waiting for. The request is told through the same signal. The work that is under way in the module is not interrupted: it stops at its next step.
- An option that is not of the type that the typings say, or a value that is not a `Uint8Array`, rejects with the code `options`, and the message says which.

### Errors

A call rejects with an `Error` that is named `ZtdfError` and has a `code`, unless the `token` function of `decrypt` fails: what it throws comes out as it is.

| Code | What it says |
| --- | --- |
| `options` | An option is missing, or is not of its type; a token is empty, or the function gave none. |
| `archive` | The bytes are not a TDF archive. |
| `manifest` | The manifest cannot be read. |
| `unsupported` | The object is well formed, but uses what this version does not read: a schema version other than 4.3.0, a key access object that is neither `wrapped` nor `ec-wrapped`, several key access objects, an assertion other than the system metadata that the Java SDK adds, another algorithm or layout. |
| `kas_refused` | The KAS answered, and refused: a token that is wrong or missing, an attribute that the caller lacks, a policy that does not match its binding. The message holds the KAS's words. |
| `kas_network` | The request got no answer: the network is down, or the page's policy, or the KAS's CORS, stopped it, or the endpoint answered with a redirect. A browser tells a page no more than that. An answer with an HTTP status of 500 or more has this code too. |
| `kas_protocol` | The KAS's answer is not what the protocol says. |
| `kas_insecure_endpoint` | An endpoint is plain `http://` to a host that is not this machine. Nothing was sent. |
| `integrity` | A check of the object failed, and no plaintext was released. `kind` says which: `segmentSizes`, `segmentHash`, `policyBinding`, `rootSignature`, `segment`, `assertionBinding` or `other`. |
| `encrypt` | No object can be written: a key that is not usable, a key without an identifier, an attribute that is not a fully qualified name, a segment size of zero. |
| `too_large` | The input is above what a call takes. `limit` is the most, in bytes. |
| `out_of_memory` | The host does not give the module the memory that the call needs. Nothing was sent, and the module goes on to work. See [Size](#size). |
| `aborted` | The call's signal aborted. |
| `panic` | The module met a bug. See below. |
| `unknown` | A failure of the library that this version of the package has no code for. |

A caller reads `error.code`, and `error.name` to tell the error from the others. There is no class to import: it would need a file of its own in the package.

### Size

The whole plaintext and the whole object are in memory, until the streaming interface of linagora/dcs-onlyoffice#302 takes that away. A call needs about three times its input in the module, besides the input and the result, which the host holds: 3.03 times, measured with 64 MiB, to encrypt a plaintext and to decrypt the object, with the segments of 2 MiB of the default, and 3.08 with segments of 4 KiB. So a call takes at most 256 MiB of plaintext, and `decrypt` at most 288 MiB of object, which is what 256 MiB of plaintext makes, and an eighth more for small segments. A call with more rejects with `too_large`, before the bytes are copied into the module, and no request leaves for the KAS. The memory of a WebAssembly module never shrinks: a page that has made a large call keeps what it took.

Before it begins, a call asks the host for three times its input and an eighth, and gives it back to the module for its work. A host that does not give it, as a phone may not, well below the limit, makes the call reject with `out_of_memory`, before any request leaves, and the module goes on to work. A call that needs more than it asked for, because its segments are smaller still, or because other large calls run at the same time and take the memory first, ends the module's work with a trap when the host gives no more, as a panic does (see below), and nothing rejects its promise. A caller that must not wait for ever gives such a call a `signal` that aborts after a time: the call then rejects with `aborted`.

### Time

Each call to `decrypt` makes an RSA key pair of 2048 bits, for which the KAS wraps the key of the object, and the time that this takes changes from one call to the next. In Node.js 22, on a Mac with an Apple processor and with a stand-in KAS in the same process, `decrypt` of an object of 5 bytes took 0.16 s as a median of 60 calls, and from 0.03 to 0.5 s. `encrypt` makes no RSA key pair: 5 bytes took about a millisecond. With 32 MiB, `encrypt` took 0.24 s and `decrypt` from 0.3 to 0.8 s.

### When the module meets a bug

A panic of the library ends the module's work with a trap, which a browser or Node.js raises out of the task that it met, where no caller can catch it: a promise that waits for that work would never settle. The module's panic hook rejects every call that is pending with the code `panic`, writes the panic's message to `console.error`, and goes on to what was there before it. The trap is still reported as an uncaught exception or an `error` event. The module is not promised to work after a panic: load the page again, or restart the process. An allocation that the host refuses is no panic, and the hook does not see it: [Size](#size) says what the package does about it.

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

The request to a KAS is a `POST` with `Content-Type: application/json`, `Connect-Protocol-Version: 1` and, when there is a token, `Authorization`. Those headers make a browser send a preflight request first, always, so a KAS that is on another origin than the page must answer it with these headers, and the answer to the request itself needs `Access-Control-Allow-Origin` too:

```http
Access-Control-Allow-Origin: https://the-origin-of-the-page.example
Access-Control-Allow-Headers: authorization, connect-protocol-version, content-type
```

A `POST` needs no `Access-Control-Allow-Methods`: a page may use it without the leave of the KAS. The test takes away each of the three names of the second header in turn, and the page fails. `authorization` is needed only when the calls carry a token.

A KAS that does not answer so is not reached, and the call rejects with `kas_network`, as it does for a network that is down: a browser tells a page nothing more of a refusal by CORS than that the request failed. The OpenTDF platform that [ci/interop](../ci/interop) starts (v0.27.0, with no CORS setting) answers a preflight with a success and none of these headers, so a deployment that calls a platform from a page has to configure its CORS, or to put a relay on the origin of the page, which needs none.

### Safari

The package is not tested in Safari: no test of it runs there. Safari 16 is the first version that knows `'wasm-unsafe-eval'`, so an older one cannot run the package under a policy that has no `'unsafe-eval'`. Whether the package works in any Safari is not known.

## Building the package

```sh
ci/wasm/install.sh      # the pinned toolchain, and wasm-bindgen from its release, checked against ci/wasm/wasm-bindgen.sha256
ci/wasm/build.sh        # target/wasm-package/: package/, the archive that `npm pack` makes of it, and SHA256SUMS
ci/wasm/reproduce.sh    # builds the commit twice, and compares the two
```

The module is built by cargo, with the profile `wasm` of the workspace's `Cargo.toml`, which has `opt-level = 3` and fat LTO: measured on AES-GCM, `opt-level = "s"` makes the module 17% smaller and the encryption 2.5 times slower, and `"z"` 11% smaller and 7 times slower. The glue is made by the command line tool of wasm-bindgen, in the version of the `wasm-bindgen` crate that `Cargo.lock` holds, which `ci/wasm/test-pins.sh` checks. There is no `wasm-pack` and no `wasm-opt`: the first is a wrapper, and the second is a tool of its own to pin for a gain that this module does not need. The toolchain is the one of `rust-version`.

Two builds of one commit are the same, byte for byte, on one kind of machine. `ci/wasm/reproduce.sh` checks it: it builds the commit that `HEAD` names twice, from `git archive`, in two places of different depths and with two empty cargo homes, and compares the checksum of every file of the package and of the archive. The build maps the folder of the checkout to `/build` and the cargo home to `/cargo`, each under both of its spellings, as without that the paths of the machine are in the module, in the places where the library panics; it uses `--locked`; and the options of the build are in the manifest, and not in the environment of a job.

The same bytes are promised on the same kind of machine only: cargo puts the host into the hash of each crate, which changes the names of the symbols that the glue and the module hold, so builds on macOS and on Linux, or on Linux for x86-64 and for arm64, differ. The CI job runs on `ubuntu-24.04`, which `ci/wasm/pins.env` pins as `WASM_RUNNER`, and not on a label that moves; its artifact has the checksum of each file in `SHA256SUMS`, which is what to compare a build on a Linux x86-64 machine with. The archive is the one file whose bytes also depend on the Node.js that makes it: `npm pack` compresses it with the zlib of Node.js, and the same files can make two archives. On a Mac, Node.js 22 and 24 of nodejs.org made the same archive, and a Node.js 26 built with another zlib another one. Compare the files of `package/` first.

## What is tested

Each test is at the seam where the behaviour shows, and CI runs them in the job "WebAssembly package", except where it is said otherwise.

| What | How | Where |
| --- | --- | --- |
| The calls, their errors, the signal, the panic, the limits, the memory and the known-answer vectors, with a stand-in KAS behind the injected `fetch` | `ci/wasm/test-module.sh`: the tests of `crates/ztdf-wasm/tests` | Node.js, and Chrome and Firefox, in a page and in a dedicated worker |
| A page under a content security policy, with the KAS on another origin | `ci/wasm/test-csp.sh`: the policy and the CORS headers above are read from this file | Chrome and Firefox, headless, through WebDriver |
| The package installed in a project: `import`, `require`, an endpoint that redirects, with the `fetch` of Node.js and with one that follows the redirect, a module that the host gives less memory than a call needs, `tsc` for Node.js and for a browser, a Vite build for a page and one for a server | `ci/wasm/test-package.sh` | Node.js 22 |
| Two builds of one commit | `ci/wasm/reproduce.sh` | the pinned host |
| A real OpenTDF platform, in both directions, with RSA 2048 and P-256 keys | `ci/wasm/test-interop.sh`, in the job "Interoperability with OpenTDF" | Node.js |
| The pins, and the installer of the tool | `ci/wasm/test-offline.sh`, in the job "Format, lint and test" | no network |

The tests of the module run its test build, without the optimisations of the package, and the others use the package that `ci/wasm/build.sh` makes. Not tested: Safari, phones, bundlers other than Vite, and Node.js other than 22. A call computes on the thread that runs it, and is not interrupted by its signal, so a page that handles large files is better served by a worker.
