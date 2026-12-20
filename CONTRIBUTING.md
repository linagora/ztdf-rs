# Contributing

Contributions are welcome from anyone, and from any organisation on equal terms ([GOVERNANCE.md](GOVERNANCE.md)).

## Before you start

- Open an issue to discuss a change of behaviour or of the public interface before you write it. Fixes of obvious bugs and of the documentation can go straight to a pull request.
- Never report a vulnerability in an issue: [SECURITY.md](SECURITY.md) says how to report it privately.

## Developer Certificate of Origin

Every commit carries a `Signed-off-by` line with the name and email address of its author. It certifies the [Developer Certificate of Origin 1.1](https://developercertificate.org/): that you wrote the change, or otherwise have the right to submit it under the project's licence. `git commit --signoff` (or `-s`) adds the line. The CI refuses a pull request with a commit that lacks it.

Contributions are accepted under the Apache License 2.0, the project's licence, without a separate contributor licence agreement.

## Written from the specification

The library is written from the public specification and protocol definitions of ZTDF and OpenTDF. Do not copy, translate or adapt code from OpenTDF's SDKs, whose licence grants no patent rights. Tests may run those SDKs to check interoperability.

- Read the specification ([opentdf/spec](https://github.com/opentdf/spec)), the protocol definitions (the platform's `.proto` and OpenAPI files), OpenTDF's documentation and its cross-SDK test suite ([opentdf/tests](https://github.com/opentdf/tests)). Do not read the source code of OpenTDF's SDKs (Go, Java, JavaScript), nor of other implementations of the format, such as the `opentdf-rs` crate. The suite's golden files and its SDK shims are test data and scripts: run them, and patch the suite as `ci/xtest/patches` does, but copy nothing of them into this repository.
- What the specification leaves open, or states differently from the objects, is settled by observation: objects that `otdfctl` writes, and the answers of a platform, read with code of your own. Record each fact with how it was observed in [docs/interop-notes.md](docs/interop-notes.md).
- Test objects are written by `ci/interop/make-fixtures.sh`, with the content key of each next to it: the KAS's own key stays in an ignored folder and never enters the repository. Never copy the golden files of OpenTDF's test suite: the objects that the Java and JavaScript SDKs write are written by `ci/xtest/make-fixtures.sh`.

## Changes

- Write the test first, at the seam where the behaviour shows, and no test elsewhere:
  1. The command line tool, end to end, against a real local OpenTDF platform, in both directions (`ztdf` decrypts what `otdfctl` writes, `otdfctl` decrypts what `ztdf` writes): `ci/interop/test.sh`, which CI runs.
  2. `Tdf::decrypt` and `Tdf::encrypt` in process, with a stand-in for the KAS (`KeyAccessClient`, `PublicKeyClient`, then `HttpTransport`), objects that `otdfctl` wrote, and objects that the library writes and reads back: `crates/ztdf/tests/decrypt.rs`, `opentdf.rs`, `encrypt.rs` and `public_key.rs`.
  3. The refusals of changed objects, as a table of changes: `crates/ztdf/tests/refusals.rs`. A new check adds a row that only that check can make pass. A row can also say the words that the refusal must carry, which OpenTDF's cross-SDK suite reads (docs/interop-notes.md, S1 to S5).
  4. What other OpenTDF SDKs write and read, by OpenTDF's own cross-SDK test suite with the library plugged in as an SDK, which CI runs: `ci/xtest`, described in [docs/cross-sdk-suite.md](docs/cross-sdk-suite.md). A feature that the library declares to the suite is declared only when its tests pass, and the job's own scripts are tested offline: `ci/xtest/test-offline.sh`.

  5. What the library writes, against known-answer vectors that another implementation made, from the same scripted random bytes: `crates/ztdf/tests/vectors.rs`. `crates/ztdf/tests/vectors/make-vectors.py` writes the vectors with Python's `cryptography`, `hashlib` and `hmac`, and RFC 8017's OAEP written out; it never runs the library. A computation that the writer and the reader make the same wrong way passes a round trip, and fails here.
  6. What the library writes, read back whole, for a few hundred generated cases: `crates/ztdf/tests/roundtrip.rs`.
  7. What the command line tool does with what was made to be wrong, with no platform: `crates/ztdf-cli/tests/inspect.rs` runs it on a fixture whose manifest is changed, and holds that it refuses the object as a tool does, and does not fall over. `crates/ztdf-cli/tests/redirect.rs` gives it an endpoint that redirects, and holds that it goes no further.
  8. Whether a key is wiped. The memory that the library frees is read, for the keys that it made, by an allocator: `heap-wiping/`, a crate of its own, outside the workspace, because the allocator needs `unsafe` code, which the workspace forbids. The features of the dependencies that do the wiping are held on by `crates/ztdf/tests/wiping.rs`, which stops compiling when one is taken out. [docs/key-hygiene.md](docs/key-hygiene.md) says what each checks, and what no test sees: the stack, the registers, and the time that a comparison takes.
  9. What the readers make of bytes that nobody wrote, by the fuzz targets of `fuzz/`, which CI runs for a bounded time on every push ([docs/fuzzing.md](docs/fuzzing.md)). What fuzzing finds gets its test first, at one of the seams above, and its input is added to the seeds.
  10. What the WebAssembly package does where it runs, which no native test sees: the tests of `crates/ztdf-wasm/tests` in Node.js and in headless Chrome and Firefox, as a page and as a worker, with a stand-in KAS behind the injected `fetch`, including known-answer vectors, the panic that must reject the pending call, and the limits of size (`ci/wasm/test-module.sh`); a page under the content security policy of the documentation, with the KAS on another origin (`ci/wasm/test-csp.sh`); the installed package, from Node.js, `tsc` and Vite, with an endpoint that redirects and a module that the host gives too little memory (`ci/wasm/test-package.sh`); two builds of one commit, which must be the same (`ci/wasm/reproduce.sh`); and a real platform, in both directions (`ci/wasm/test-interop.sh`). CI runs them in the job "WebAssembly package", and in "Interoperability with OpenTDF" for the last. [docs/wasm-package.md](docs/wasm-package.md) says what each is for, and the job's pins and installer have offline tests: `ci/wasm/test-offline.sh`.

  Known-answer vectors for cryptography come with their source.
- Before you push, run:

  ```sh
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  cargo fmt --manifest-path fuzz/Cargo.toml --check
  cargo clippy --manifest-path fuzz/Cargo.toml --all-targets -- -D warnings
  cargo fmt --manifest-path heap-wiping/Cargo.toml --check
  cargo clippy --manifest-path heap-wiping/Cargo.toml --all-targets -- -D warnings
  cargo test --manifest-path heap-wiping/Cargo.toml
  ci/xtest/test-offline.sh
  ci/wasm/test-offline.sh
  ci/interop/stack.sh up && ci/interop/test.sh   # needs Docker
  ci/fuzz/run.sh                                 # when you change what the library reads: needs a nightly toolchain
  ```

  When you change `crates/ztdf-wasm`, or what it builds on, also run `ci/wasm/install.sh && ci/wasm/test-module.sh` (it needs Node.js, and Chrome and Firefox with their drivers, whose paths are `CHROMEDRIVER` and `GECKODRIVER`; `WASM_BROWSERS=` leaves the browsers out), `cargo clippy -p ztdf-wasm --target wasm32-unknown-unknown --all-targets -- -D warnings`, and, for what a page or an installation sees, `ci/wasm/build.sh` with `ci/wasm/test-package.sh` and `ci/wasm/test-csp.sh`.

  The fuzz crate and `heap-wiping/` are not members of the workspace, so that `--workspace` does not reach them: the lines for them are their own. The images of the interoperability stack are pinned by digest, and `otdfctl` by version and checksum: change a pin deliberately, and say so in the commit. The tools of the WebAssembly job are pinned in `ci/wasm/pins.env`, `ci/wasm/wasm-bindgen.sha256` and `ci/wasm/smoke/package-lock.json`.

- The workspace forbids `unsafe` code.
- In the library's code (`crates/ztdf/src`), a key, a share of a key or any other secret lives in a type that wipes itself, and a value that a key makes or vouches for is compared with `crypto::equal`, never with `==`. The tests, the command line tool and the crates outside the workspace are not held to it. No test sees the stack, or the time that a comparison takes whatever its values are, so types and review hold those: [docs/key-hygiene.md](docs/key-hygiene.md) lists what each secret lives in and every comparison, and a change that makes a new key adds it to the strings that `heap-wiping/` looks for.
- Depend only on maintained crates under licences compatible with the Apache License 2.0, such as MIT, BSD, ISC or Apache-2.0, and name each new one in the pull request. Cryptography comes from pure Rust implementations, without OpenSSL, so that the code runs in WebAssembly.
- Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/) form, `feat: ...`, `fix: ...` or `docs: ...`, with a subject in the imperative and a body that says why.
- Keep a pull request to one subject. It is merged once the CI passes and a maintainer has approved it.
