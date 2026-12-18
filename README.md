# ztdf-rs

A Rust implementation of the client side of the Zero Trust Data Format (ZTDF), compiled to WebAssembly for browsers and Node.js, with a command line tool. The objects it writes open with OpenTDF's SDKs, and the objects they write open with it.

**Status:** the repository is being set up. Nothing is usable yet.

## Goals

- Read and write ZTDF objects: the manifest, key access objects, the policy binding, segment integrity and assertions, all checked before any plaintext is released.
- Key access objects for RSA, EC-wrapped keys and the hybrid key type that combines secp384r1 and ML-KEM-1024; keys split across several key access servers (KAS).
- A KAS client behind an interface of its own, independent of OpenTDF's KAS protocol.
- Pure Rust cryptography, without OpenSSL, so that the same code runs natively and in WebAssembly.
- Interoperability proven in CI by OpenTDF's cross-SDK test suite, in both directions against each OpenTDF SDK.

The library is written from the public specification and protocol definitions, without code from OpenTDF's SDKs, and published under the Apache License 2.0, which grants patent rights. Its first user is [DCS ONLYOFFICE](https://github.com/linagora/dcs-onlyoffice).

## Packages

| Package | Contents |
| --- | --- |
| `ztdf` (crate) | the format, the cryptography and the KAS client interface |
| `@linagora/ztdf` (npm, to come) | the WebAssembly package for browsers and Node.js |

The command line tool comes with the first decryption feature.

## Building

Rust 1.85 or later:

```sh
cargo build --workspace
cargo test --workspace
```

## Contributing

Every commit is signed off under the [Developer Certificate of Origin](https://developercertificate.org/), as [CONTRIBUTING.md](CONTRIBUTING.md) explains. [GOVERNANCE.md](GOVERNANCE.md) says how decisions are made, and [MAINTAINERS.md](MAINTAINERS.md) who makes them. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) says.

## Licence

Apache License 2.0: see [LICENSE](LICENSE).
