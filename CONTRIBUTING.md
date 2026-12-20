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

  Known-answer vectors for cryptography come with their source.
- Before you push, run:

  ```sh
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ci/xtest/test-offline.sh
  ci/interop/stack.sh up && ci/interop/test.sh   # needs Docker
  ```

  The images of the interoperability stack are pinned by digest, and `otdfctl` by version and checksum: change a pin deliberately, and say so in the commit.

- The workspace forbids `unsafe` code.
- Depend only on maintained crates under licences compatible with the Apache License 2.0, such as MIT, BSD, ISC or Apache-2.0, and name each new one in the pull request. Cryptography comes from pure Rust implementations, without OpenSSL, so that the code runs in WebAssembly.
- Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/) form, `feat: ...`, `fix: ...` or `docs: ...`, with a subject in the imperative and a body that says why.
- Keep a pull request to one subject. It is merged once the CI passes and a maintainer has approved it.
