# ztdf-rs

A Rust implementation of the client side of the Zero Trust Data Format (ZTDF), compiled to WebAssembly for browsers and Node.js, with a command line tool. The objects it writes open with OpenTDF's SDKs, and the objects they write open with it.

**Status:** the first feature works. The command line tool decrypts the TDF 4.3.0 objects that OpenTDF's SDKs write, through the KAS of an OpenTDF platform: CI runs OpenTDF's cross-SDK test suite with the library as one more SDK, against the Go, Java and JavaScript SDKs ([docs/cross-sdk-suite.md](docs/cross-sdk-suite.md)). The library also writes TDF 4.3.0 objects, wrapped for an RSA key of the KAS; the command line tool does not write them yet. The other key types and the WebAssembly package are still to come. Nothing is published yet.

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

The command line tool is `ztdf`, from the `ztdf-cli` crate.

## Decrypting an object

```sh
export ZTDF_TOKEN=<an access token that the KAS accepts>
ztdf decrypt document.pdf.tdf --kas-endpoint https://platform.example.com --output document.pdf
```

- `--kas-endpoint` is where the key request goes: the address under which the KAS's Connect service is served, such as an OpenTDF platform's address, or a relay's. It always comes from you. The address that the object keeps for its KAS is only sent along with the request, and is never contacted.
- The token comes from the environment variable that `--token-env` names (`ZTDF_TOKEN` by default), never from the command line. It is sent over `https://`, or over plain `http://` to `localhost`, `127.0.0.1` or `::1`, where a test stack or a local relay listens. The tool refuses any other `http://` endpoint, naming its host, before it sends anything.
- Decryption is all or nothing. The policy binding, the hash of every segment and the root signature are checked before any plaintext is released, and no file is written for an object that fails a check.

What it reads so far: TDF 4.3.0 objects with one RSA-wrapped key access object, as `otdfctl` 0.39.0 and the Java and JavaScript SDKs write them. It refuses, with a reason of its own, objects of an older schema, EC-wrapped and hybrid keys, split keys, assertions (apart from the system metadata that the Java SDK adds to its objects, whose binding it verifies), and other ciphers or layouts. [docs/interop-notes.md](docs/interop-notes.md) records what was observed on real objects, and how.

## Building and testing

Rust 1.87 or later:

```sh
cargo build --workspace
cargo test --workspace
```

The interoperability test runs the tool against a real OpenTDF platform, with objects that `otdfctl` writes. It needs Docker, and `curl`, `openssl` and `python3`:

```sh
ci/interop/stack.sh up    # the platform, Keycloak and PostgreSQL, on ports 28080 and 28888
ci/interop/test.sh
ci/interop/stack.sh down
```

The cross-SDK suite job has offline tests, which need neither Docker nor a network, and which CI runs on every push; running the suite itself is described in [docs/cross-sdk-suite.md](docs/cross-sdk-suite.md):

```sh
ci/xtest/test-offline.sh
```

## Contributing

Every commit is signed off under the [Developer Certificate of Origin](https://developercertificate.org/), as [CONTRIBUTING.md](CONTRIBUTING.md) explains. [GOVERNANCE.md](GOVERNANCE.md) says how decisions are made, and [MAINTAINERS.md](MAINTAINERS.md) who makes them. Report vulnerabilities privately, as [SECURITY.md](SECURITY.md) says.

## Licence

Apache License 2.0: see [LICENSE](LICENSE).
