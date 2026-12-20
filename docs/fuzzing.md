# Fuzzing

The library reads bytes that nobody vouches for: an archive from anywhere, the answer of a KAS, a key that a KAS publishes. A reader must answer an error to what is wrong and nothing worse: no panic, no hang, no memory that grows without end, and never a plaintext that is not the one that was sealed. The fuzz targets in [fuzz/](../fuzz/) feed the readers what no one wrote, and CI runs them for a bounded time on every push.

## The targets

Each target is a file of [fuzz/fuzz_targets/](../fuzz/fuzz_targets/), and what it has in common with the others is in [fuzz/src/lib.rs](../fuzz/src/lib.rs).

| Target | Input | What it checks |
| --- | --- | --- |
| `archive` | The bytes of an archive, as they come. | `Tdf::parse` and what the library and `ztdf inspect` do with an object that parsed (below). A change to the bytes of an entry stops at its CRC, which is why the next target exists. |
| `manifest` | A manifest, a zero byte, and a payload, which the target packs in an archive that is sound as a Zip file, CRC included. | The same, with the changes reaching the parser of the manifest and the checks after it. |
| `tamper` | A plaintext, a segment size, a key and a list of edits. | An object that the library wrote, with a key that the target knows, then changed as someone without the key can: bits of the manifest and the payload, values of the manifest set or taken out, segments cut, reordered or repeated with their entries kept in step. It may be refused, or it may decrypt when the change was to something that nothing depends on. It must never give another plaintext. The object unchanged must decrypt to its plaintext. |
| `wrapping_key` | A PEM or a DER. | `WrappingKey::from_pem` and `from_spki_der`, then an object written for every key that is taken. |
| `public_key_answer` | A status, an algorithm and a body. | What the library makes of the answer of a KAS's `PublicKey` call, through `OpenTdfPublicKeys` and `WrappingKey::fetch`. |
| `rewrap_answer` | A status and a body. | What the library makes of the answer of a KAS's rewrap, through `OpenTdfClient`. It is slower than the others: each request signs a token with the session key. |

What `archive` and `manifest` do with an object that parsed: its `Debug`, `check_without_key`, the summary that `ztdf inspect` prints (the file `crates/ztdf-cli/src/inspect.rs` is compiled into the crate as it is), decryption with the content key of a fixture, with a key that fits nothing and with a key of the wrong length, and `to_bytes` and `parse` again. An object that decrypts must have passed `check_without_key`, and `inspect` must say what `check_without_key` says.

The first draw of the library's random source is the payload key, which `tamper` relies on to know it: the order is documented in `crates/ztdf/src/encrypt.rs`, and the target fails on an unchanged object when the order changes.

## The engine

[cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) with libFuzzer. It guides the mutations by the code that an input reaches, it runs with AddressSanitizer, and with debug assertions and overflow checks on, which `cargo build --release` does not: an overflow that the release build wraps is a panic here. It is the usual engine for Rust, and the code under test needs no change for it.

It needs a nightly toolchain, for the sanitizer, and a C++ compiler, for libFuzzer. So the crate is **not a member of the workspace**: `cargo test --workspace` and the build on the minimum supported Rust version never meet it, and the library keeps its MSRV. `ci/fuzz/pins.env` pins a dated nightly (a nightly of the day could break the job) and the version of cargo-fuzz.

Targets that run as ordinary tests on stable, or a property-testing crate, were not chosen for the fuzzing: they do not follow the code, so they find what a person thought of. What they are good for is `tests/roundtrip.rs`, which is a property test of what the library writes (a few hundred generated cases, from a scripted source, so that a failure repeats), and which runs with every `cargo test`.

## Running a target

```sh
ci/fuzz/install.sh                       # the pinned nightly toolchain and cargo-fuzz
ci/fuzz/run.sh                           # every target, FUZZ_SECONDS each (30 by default)
FUZZ_SECONDS=600 ci/fuzz/run.sh tamper   # one target, for ten minutes
FUZZ_TOOLCHAIN=nightly ci/fuzz/run.sh    # with the nightly of the machine, not the pinned one
```

By hand, from `fuzz/`: `cargo +nightly fuzz run manifest corpus/manifest seeds/manifest` fuzzes without a time limit until it finds something or you stop it, keeps what it grows in `fuzz/corpus/manifest`, which git ignores, and reads the seeds. The first directory is the one that libFuzzer writes to: never put `seeds/` first. `cargo +nightly fuzz list` lists the targets.

## In CI

The job `fuzz` of [ci.yml](../.github/workflows/ci.yml) is a job of its own, so that it holds back no other. It checks the format and the lints of the fuzz crate, installs the pins, and runs `ci/fuzz/run.sh`: each target for `FUZZ_SECONDS` (30 by default, in `ci/fuzz/pins.env`), from the seeds. It fails when a target crashes, hangs for more than ten seconds on one input, or takes more than 2 GiB. A target of `fuzz/fuzz_targets/` that `fuzz/Cargo.toml` does not list fails it too: it would never run otherwise.

A run begins with a fresh corpus: what a run grows is thrown away, and the next one grows its own. A run of thirty seconds finds what a few seconds of thought would, and a longer run finds more: use `FUZZ_SECONDS`, or a machine of your own, for that.

When the job fails, the crash is in the artifact `fuzz-artifacts`. To reproduce it:

```sh
cd fuzz && cargo +nightly fuzz run <target> path/to/crash-file
cargo +nightly fuzz tmin <target> path/to/crash-file    # a smaller one
```

Then write the test first, at the seam where the behaviour shows ([CONTRIBUTING.md](../CONTRIBUTING.md)): a row of the table of refusals in `crates/ztdf/tests/refusals.rs` for an object that is not refused, or a test of the command line tool, as `crates/ztdf-cli/tests/inspect.rs` is, and make it pass. Add the crash to the seeds of its target when it is small, so that every run replays it: `fuzz/make-seeds.py` writes the seeds, and a seed that is not made from a fixture goes in it with its reason.

A crash that looks like a vulnerability, a tampered object that is released, for instance, is not for a public pull request: report it as [SECURITY.md](../SECURITY.md) says, and keep the file out of the pull request until it is fixed.

## The seeds

`fuzz/seeds/<target>/` holds the inputs that a run starts from, and replays first: so each is also a regression test. They are the objects and the keys of `crates/ztdf/tests/fixtures`, cut as each target reads its input, by `fuzz/make-seeds.py` (`python3 -I fuzz/make-seeds.py` writes them again), and the inputs of what fuzzing found. They are about 40 kilobytes in all. The corpus that a run grows is not committed: it is large, changes with every run, and no one can review it.

## What it does not do

- It does not reach the network. The KAS's answers are canned, and the HTTP transport, TLS included, is a stand-in. The command line tool's transport is not fuzzed.
- A bounded run follows the code, not the arithmetic: nothing in coverage tells a fuzzer that a sum is about to overflow. The overflow that `ztdf inspect` had in its summary of the segments' sizes was not found by a run of four minutes from a manifest of two segments, and its input is now a seed (`sizes-that-overflow`). Think of the sums, and give them seeds.
- It does not show that the cryptography is right: `crates/ztdf/tests/vectors.rs` and OpenTDF's own suite do.

## Licence

`libfuzzer-sys` carries the sources of libFuzzer, and its licence is `(MIT OR Apache-2.0) AND NCSA`: NCSA is a permissive licence, like BSD, of those sources. The project accepts it for the fuzz binaries only, which are what hold the sources: the library and the command line tool depend neither on `libfuzzer-sys` nor on the fuzz crate.
