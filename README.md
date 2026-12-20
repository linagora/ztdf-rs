# ztdf-rs

A Rust implementation of the client side of the Zero Trust Data Format (ZTDF), compiled to WebAssembly for browsers and Node.js, with a command line tool. The objects it writes open with OpenTDF's SDKs, and the objects they write open with it.

**Status:** the first feature works. The command line tool decrypts the TDF 4.3.0 objects that OpenTDF's SDKs write, through the KAS of an OpenTDF platform: CI runs OpenTDF's cross-SDK test suite with the library as one more SDK, against the Go, Java and JavaScript SDKs ([docs/cross-sdk-suite.md](docs/cross-sdk-suite.md)). The library and the command line tool also write TDF 4.3.0 objects, wrapped for an RSA key of the KAS, or for its P-256 or P-384 key, and the tool inspects objects. The WebAssembly package, `encrypt` and `decrypt` for browsers and Node.js, is built and tested by CI, in Chrome, Firefox and Node.js, and against a real platform ([docs/wasm-package.md](docs/wasm-package.md)). The hybrid key type, split keys and the P-521 curve are still to come. Nothing is published yet.

## Goals

- Read and write ZTDF objects: the manifest, key access objects, the policy binding, segment integrity and assertions, all checked before any plaintext is released.
- Key access objects for RSA, EC-wrapped keys and the hybrid key type that combines secp384r1 and ML-KEM-1024; keys split across several key access servers (KAS).
- A KAS client behind an interface of its own, independent of OpenTDF's KAS protocol.
- Pure Rust cryptography, without OpenSSL, so that the same code runs natively and in WebAssembly.
- Interoperability proven in CI by OpenTDF's cross-SDK test suite, in both directions against each OpenTDF SDK.
- Keys wiped from memory after use, and secrets compared in constant time, as far as the crates that the library is built on let it: they do not let it wipe the padded key block that `hmac` builds on the stack, the pseudo-random key of `hkdf`, or some intermediate values of `rsa`'s private key operations, and a move of a value can leave a copy behind ([docs/key-hygiene.md](docs/key-hygiene.md)).
- The readers fuzzed on every push ([docs/fuzzing.md](docs/fuzzing.md)).

The library is written from the public specification and protocol definitions, without code from OpenTDF's SDKs, and published under the Apache License 2.0, which grants patent rights. Its first user is [DCS ONLYOFFICE](https://github.com/linagora/dcs-onlyoffice).

## Packages

| Package | Contents |
| --- | --- |
| `ztdf` (crate) | the format, the cryptography and the KAS client interface |
| `@linagora/ztdf` (npm, to come) | the WebAssembly package for browsers and Node.js: [docs/wasm-package.md](docs/wasm-package.md) |

The command line tool is `ztdf`, from the `ztdf-cli` crate.

## Decrypting an object

```sh
export ZTDF_TOKEN=<an access token that the KAS accepts>
ztdf decrypt document.pdf.tdf --kas-endpoint https://platform.example.com --output document.pdf
```

- `--kas-endpoint` is where the key request goes: the address under which the KAS's Connect service is served, such as an OpenTDF platform's address, or a relay's. It always comes from you. The address that the object keeps for its KAS is only sent along with the request, and is never contacted.
- The token comes from the environment variable that `--token-env` names (`ZTDF_TOKEN` by default), never from the command line. It is sent over `https://`, or over plain `http://` to `localhost`, `127.0.0.1` or `::1`, where a test stack or a local relay listens. The tool refuses any other `http://` endpoint, naming its host, before it sends anything. It follows no redirect, which could lead it to one: give the address that the endpoint redirects to.
- Decryption is all or nothing. The policy binding, the hash of every segment and the root signature are checked before any plaintext is released, and no file is written for an object that fails a check.

What it reads so far: TDF 4.3.0 objects with one key access object, RSA-wrapped or EC-wrapped, as `otdfctl` 0.39.0 and the Java and JavaScript SDKs write them. For an EC-wrapped one the KAS does the key agreement, and the tool sends it the object's ephemeral key. It refuses, with a reason of its own, objects of an older schema, hybrid keys, split keys, assertions (apart from the system metadata that the Java SDK adds to its objects, whose binding it verifies), and other ciphers or layouts. [docs/interop-notes.md](docs/interop-notes.md) records what was observed on real objects, and how.

## Encrypting an object

```sh
ztdf encrypt document.pdf --kas-url https://platform.example.com/kas \
  --kas-endpoint https://platform.example.com \
  --attr https://example.com/attr/level/value/secret
```

- `--kas-url` is the KAS's own address, which the object records and its readers send their key requests to, unless they are told another place. This command never contacts it.
- The KAS's public key comes from `--kas-endpoint`, the address under which the KAS's Connect service is served (its `kas.AccessService/PublicKey` call, which is public: no token is sent), or from a file with `--kas-public-key` (a PEM public key or certificate). Give one of the two. Plain `http://` is refused, except to `localhost`, `127.0.0.1` or `::1`: anyone on the path could replace the key. A redirect is not followed, for the same reason. The tool says the key's SHA-256 fingerprint, the digest of its DER SubjectPublicKeyInfo, which is what to compare the key with when it must be the one you expect. It does not check it against anything yet.
- `--kas-key-id` is the identifier that the KAS gave the key. The object records it, as the objects of OpenTDF's SDKs do (docs/interop-notes.md, O21), so a key from a file must come with it, and no object is written for a key that the KAS gave no identifier for.
- `--algorithm` says which key to ask the KAS for: `rsa:2048` unless told otherwise, or `rsa:4096`, `ec:secp256r1`, `ec:secp384r1`. What the KAS gives out depends on how it keeps its keys, and a KAS may answer for some of its keys only: take the key from a file when it does not give it out (docs/interop-notes.md, K12). A key in a file says its own algorithm.
- The object is TDF 4.3.0, for one KAS and one of its keys: an RSA key of 2048 bits or more, wrapped with RSAES-OAEP, or a P-256 or P-384 key, for which the object holds an ephemeral key and the KAS does the key agreement (docs/interop-notes.md, O22). OAEP uses SHA-1 because the KAS fails every other hash (docs/interop-notes.md, O7); that does not weaken it, as OAEP does not depend on the collision resistance that SHA-1 lacks. The segments are of 2 MiB (`--segment-size`), with an HS256 root signature and GMAC segment hashes: there is no option for the integrity algorithms, because a root signature of the GMAC kind can be forged without the key, and OpenTDF's readers refuse it. It is written next to the file, with `.tdf` added, unless `--output` says where.
- `--attr` records attribute values, as fully qualified names, in the object's policy, as they are given: the grants of the attributes are not consulted, and the key is wrapped for the KAS named here. An attribute that is granted to another KAS needs the key of that KAS, which this version does not look up.
- A plaintext of more than 2 GiB less 64 MiB, which is 2,080,374,784 bytes, is refused for now. Beyond that, the archive could hold a size or an offset of 2 GiB or more as a plain 32-bit number, which readers that read it as signed take for negative, as the Java SDK's releases do: the suite calls the remedy, ZIP64 from 2 GiB, `zip64-at-2gib`. It comes with streaming (linagora/dcs-onlyoffice#302). The 64 MiB leave room for the manifest and the segments' IVs and tags.

## Inspecting an object

```sh
ztdf inspect document.pdf.tdf          # or --json
```

It says what the object holds: its schema version, key access objects, policy and attributes, segments, assertions. It checks what needs no key, that the segments' sizes add up to the payload and that each segment's hash is the tag that ends it, and says which checks wait for the KAS: the policy binding, the root signature and the segments' content, which decrypting makes. Nothing secret is shown.

## Building and testing

Rust 1.87 or later:

```sh
cargo build --workspace
cargo test --workspace
```

The interoperability test runs the tool against a real OpenTDF platform, in both directions: it decrypts objects that `otdfctl` writes, and `otdfctl` decrypts the objects that it writes. It needs Docker, and `curl`, `openssl` and `python3`:

```sh
ci/interop/stack.sh up    # the platform, Keycloak and PostgreSQL, on ports 28080 and 28888
ci/interop/test.sh
ci/interop/stack.sh down
```

The cross-SDK suite job has offline tests, which need neither Docker nor a network, and which CI runs on every push; running the suite itself is described in [docs/cross-sdk-suite.md](docs/cross-sdk-suite.md):

```sh
ci/xtest/test-offline.sh
```

The WebAssembly package has a job of its own, with its tools pinned. Its offline tests need no network, and CI runs them on every push; building and testing the package itself needs the `wasm32-unknown-unknown` target, Node.js, and Chrome and Firefox with their drivers, and [docs/wasm-package.md](docs/wasm-package.md) says what each script checks:

```sh
ci/wasm/test-offline.sh
ci/wasm/install.sh && ci/wasm/build.sh && ci/wasm/test-module.sh
```

The fuzz targets are a crate of their own, which is not part of the workspace: they need a nightly toolchain and a C++ compiler. CI runs each for 30 seconds on every push, and [docs/fuzzing.md](docs/fuzzing.md) says how to run them for longer:

```sh
ci/fuzz/install.sh
ci/fuzz/run.sh
```

The check of the memory that the library frees is a crate of its own too, because its allocator needs `unsafe` code, which the workspace forbids. It needs stable Rust only, and CI runs it on every push ([docs/key-hygiene.md](docs/key-hygiene.md)):

```sh
cargo test --manifest-path heap-wiping/Cargo.toml
```

## Contributing

Every commit is signed off under the [Developer Certificate of Origin](https://developercertificate.org/), as [CONTRIBUTING.md](CONTRIBUTING.md) explains. [GOVERNANCE.md](GOVERNANCE.md) says how decisions are made, and [MAINTAINERS.md](MAINTAINERS.md) who makes them. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) says.

## Licence

Apache License 2.0: see [LICENSE](LICENSE).
