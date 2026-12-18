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

## Changes

- Write tests with each change: unit and property tests in Rust, and known-answer vectors for cryptography, with their source.
- Before you push, run:

  ```sh
  cargo fmt --all --check
  cargo clippy --workspace --all-targets -- -D warnings
  cargo test --workspace
  ```

- The workspace forbids `unsafe` code.
- Depend only on maintained crates under licences compatible with the Apache License 2.0, such as MIT, BSD, ISC or Apache-2.0, and name each new one in the pull request. Cryptography comes from pure Rust implementations, without OpenSSL, so that the code runs in WebAssembly.
- Write commit messages in the [Conventional Commits](https://www.conventionalcommits.org/) form, `feat: ...`, `fix: ...` or `docs: ...`, with a subject in the imperative and a body that says why.
- Keep a pull request to one subject. It is merged once the CI passes and a maintainer has approved it.
