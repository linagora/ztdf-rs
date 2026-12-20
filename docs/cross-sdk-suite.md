# OpenTDF's cross-SDK suite

Interoperability is shown, not claimed. OpenTDF keeps a test suite for its SDKs, [opentdf/tests](https://github.com/opentdf/tests) (the `xtest` folder), which runs every pair of an SDK that encrypts and an SDK that decrypts against a local platform. The CI job `xtest` runs that suite, at a commit that [ci/xtest/pins.env](../ci/xtest/pins.env) pins, with this library plugged in as one more SDK, `ztdf`. The library plays both parts: it reads what the Go, Java and JavaScript SDKs write, they read what it writes, and it reads what it writes itself.

Everything of the job is in [ci/xtest/](../ci/xtest/). [ci/interop/](../ci/interop/) is another job, with a platform of its own, and tests the command line tool and the WebAssembly package against otdfctl alone: each decrypts what otdfctl writes, and otdfctl decrypts what each writes ([wasm-package.md](wasm-package.md)).

## What is tested, and where

Five seams, from the one that matters most:

1. **The suite's pairs, through the adapter.** The core tests (`-m core`) with `ztdf` on one side of every pair at least: the Go, Java and JavaScript SDKs encrypting and `ztdf` decrypting, `ztdf` encrypting and each of the three decrypting, and `ztdf` with itself. A round trip, a changed policy, binding, signature, segment and payload, a manifest without key access objects, the forged root signatures, the attribute policies, the manifest's schema, the integrity algorithms that every encrypting SDK writes, a payload of several segments, and, for the Java and JavaScript SDKs, the ranged reads of what the library writes; and, of what the three SDKs write, the structural and adversarial ZIP containers. `ci/xtest/run.sh pairs`.
2. **The same tests, for an elliptic curve key.** The library encrypting with its key wrapped for the KAS's P-256 key, and each of the four decrypting: [the second pass](#the-elliptic-curve-pass), `ci/xtest/run.sh pairs-ec`, and one object for the KAS's P-384 key, `ci/xtest/run.sh p384`.
3. **The report of those runs.** [check-report.py](../ci/xtest/check-report.py) reads the JUnit report, because a green run is also what a run that tested nothing looks like. It fails when no test ran for `ztdf`, when anything failed, when a feature that the library declares ([features.txt](../ci/xtest/features.txt)) had fewer of its tests pass than the file says, when a test was skipped, in words that name `ztdf`, for a feature that is declared, and when a feature is declared that the suite does not know. A skip that names the SDK on the other side of a pair is not the library's: now that it encrypts as well as decrypts, a cell can skip because the Go, Java or JavaScript SDK lacks a feature, whatever the library declares, and the check tells the two apart by the SDK that the reason names. It lists what was skipped, with the reason that [exclusions.txt](../ci/xtest/exclusions.txt) gives when the library leaves the feature out and the skip is its own. The floors on the number of passed tests are in `pins.env`.
4. **A control pair.** `ci/xtest/run.sh control` runs the suite's round trip and tamper tests with the Go SDK on both sides. When it fails, the platform or the suite's setup is at fault, and so would be any pair: the job stops there, with a message that says so, instead of blaming the library.
5. **The adapter, offline.** [test-adapter.sh](../ci/xtest/test-adapter.sh) runs the adapter in a stand-in for the suite's checkout, with a fake `ztdf` and a fake `curl`, so that the contract is tested without a platform. [test_check_report.py](../ci/xtest/test_check_report.py) tests the check of the report, and [test-pins.sh](../ci/xtest/test-pins.sh) the pins. `ci/xtest/test-offline.sh` runs the three, and the `check` job of the CI too, on every push.

## How the library is plugged in

The suite runs each SDK through a shell script, `xtest/sdk/<sdk>/dist/<version>/cli.sh`, with a fixed command line. The adapter, [adapter/cli.sh](../ci/xtest/adapter/cli.sh), is the script of `ztdf`, installed as `xtest/sdk/ztdf/dist/main/` with the library's command line tool and `features.txt`:

- `cli.sh supports FEATURE` exits with 0 for the features that `features.txt` declares, and with 1 for all the others. The suite then skips the tests that need a feature that is not declared, with the name of the feature in the reason.
- `cli.sh decrypt SRC DST ztdf` gets a token for the client of the suite's `test.env` from the identity provider, and runs `ztdf decrypt` against the platform of the suite. The client's secret goes to `curl` on its standard input, and the token to `ztdf` in its environment: neither is on a command line. What `ztdf` says, and its exit status, are the suite's to read. When no token can be had the adapter says it failed to authenticate, which the suite counts as a broken environment, not as a refusal of the object.
- `cli.sh encrypt SRC DST ztdf` runs `ztdf encrypt` for the KAS of the suite's `test.env` (`KASURL`, which the object records) and asks the platform for the KAS's public key, which is public: it asks the identity provider for no token. The suite sets the media type and the attributes of the test, which the adapter passes on. What `ztdf` says, and its exit status, are the suite's to read, as for `decrypt`. Three variables of the environment, which the suite does not know, choose the key: `ZTDF_KAS_ALGORITHM` (`ec:secp256r1`) asks the platform for its key of that algorithm instead of the RSA 2048 one, and `ZTDF_KAS_PUBLIC_KEY` and `ZTDF_KAS_KEY_ID` take the key from a file, with its identifier, and ask the platform for nothing.
- The suite sets the options of its tests as `XT_WITH_*` variables. The adapter refuses any it does not honour rather than ignore it: an ignored option would let a test pass for something that did not happen. When it encrypts it honours the media type, the attributes, and a target mode of 4.3.0, which is all that it writes; when it decrypts, `XT_WITH_VERIFY_ASSERTIONS`.

The suite names its SDKs in its code, so two small changes are made to it, [in a patch](../ci/xtest/patches/0001-Add-ztdf-as-an-SDK.patch): `ztdf` is added to the type of SDKs (`tdfs.py`), and to the table of the diagnostics that each SDK gives for a ZIP container it rejects (`test_zip_conformance.py`). The first rejection that the library gives is `not a TDF archive:`. Nothing else of the suite is changed, apart from its `test.env`, which `checkout.sh` writes with the ports of the stack when they are not the suite's.

## What the job runs

1. `checkout.sh` fetches the suite at the pinned commit and applies the patch, with `git apply --check` first, so that a patch that no longer applies stops it.
2. `install-sdks.sh` installs, with the suite's own manager, the SDKs at the pinned versions: otdfctl (Go) is built from its module, the Java command line is built against the SDK published to Maven Central, and the JavaScript one comes from npm. None is a copy of ours.
3. `install-adapter.sh` builds `ztdf` in release mode and installs the adapter.
4. `stack.sh up` starts the platform in the compose project `ztdf-xtest`, with the images of `ci/interop` (the same digests, from `pins.env`): PostgreSQL, Keycloak with the client `opentdf` that the suite uses for everything, and the platform, whose KAS holds an RSA key (`r1`) and two EC keys, P-256 (`e1`) and P-384 (`e2`), that the script generates, the EC ones as PKCS#8 ([docs/interop-notes.md](interop-notes.md), K15): a state directory that an older `stack.sh` made holds the P-256 key as SEC1, and `stack.sh up` converts it in place, to the same key. The P-384 key is there for the P-384 check alone ([the elliptic curve pass](#the-elliptic-curve-pass)). The platform manages keys (a root key wraps them), as the suite expects of the platform it runs against: `run.sh` imports the KAS's RSA key and sets it as the platform's base key before the first test, and the EC pass and the P-384 check import the two EC keys, which are not made the base key.
5. `run.sh all` runs the control, the pairs and the elliptic curve pass, each with the check of its report, and then the P-384 check.

The audit assertions of the suite are off (`DISABLE_AUDIT_ASSERTIONS=1`): they read the logs of the KAS, which the job does not collect yet.

## The elliptic curve pass

The core cells wrap for the platform's base key, which is the RSA key, so the first pass shows the RSA wrap only (S9 of [interop-notes.md](interop-notes.md)). `ci/xtest/run.sh pairs-ec` runs the cells in which the library encrypts again, with its key wrapped for an elliptic curve key of the KAS: the adapter is given `ZTDF_KAS_ALGORITHM=ec:secp256r1`, the library asks the platform for its P-256 key (`e1`, which the pass imports into the platform's registry; it is not made the base key), and every object it writes has the type `ec-wrapped` and an ephemeral key (O22). The Go, Java and JavaScript SDKs and the library decrypt them. It differs from the first pass in three ways:

- The four cells of `test_tdf_roundtrip` that have the library as the encryptor are deselected, in `run.sh`: they assert a key access object of the type `wrapped` without an ephemeral key (S7), which is what the pass changes. The suite's other cells do not tell the two wraps apart, so a pass that wrapped for the RSA key would be green. Before the tests, the pass has the library write one object, and stops when its tool does not say `ec-wrapped`.
- The cells in which the library only decrypts are not run again: what the other SDKs write does not change.
- The pass is held to no feature: the features that the library declares are shown by the first pass. Its floor on the passed tests is `XTEST_MIN_PASSED_EC`, which leaves out the NFS cell for the reason given below.

The platform does not give out its P-384 key, whatever it is asked for (K12), so `ci/xtest/run.sh p384` takes it from the certificate that `stack.sh` made, with `ZTDF_KAS_PUBLIC_KEY` and `ZTDF_KAS_KEY_ID`, has the library write one object, and has each of the four decrypt it, through the same `cli.sh` that the suite runs it by. It is a check made by the script, with no report: it fails at the first SDK that does not decrypt what was encrypted.

## What is declared, and what is not

A feature is declared only when its tests pass. [features.txt](../ci/xtest/features.txt) lists them, each with the tests that show it and the least number of those that must pass:

| Feature | What it says | Shown by |
| --- | --- | --- |
| `hexless` | the library reads the TDF 4.3.0 encoding of signatures, which is why the suite's encrypters write 4.3.0 for it, and, as an encrypting SDK, writes 4.3.0 by default, which is what the suite expects of an encrypting SDK that declares it | `test_tdf_spec_target_430` (the library decrypting) and `test_tdf_roundtrip` (the library encrypting and decrypting) |
| `chunky` | a segment without its sizes takes the manifest's defaults, as the JavaScript SDK writes them | `test_chunky_roundtrip` |
| `reject_empty_key_access` | a manifest without key access objects is refused before anything else, with the words the suite looks for | `test_empty_key_access_is_refused` |
| `zip64-offset-bounds` | a ZIP64 offset that no file position can hold is refused cleanly | two cells of `test_malformed_zip_never_yields_wrong_plaintext` |

What the library leaves out is in [exclusions.txt](../ci/xtest/exclusions.txt), each with its reason, and the check of the report prints the reason next to the tests that were skipped for it:

| Left out | Why |
| --- | --- |
| TDF 4.2.2 (`test_tdf_spec_target_422`, taken out of the run) | The library reads and writes 4.3.0 only. The test has no guard on the decrypting side, so it cannot be left to skip. |
| Targeting a container format (`hexaflexible`) | The library writes TDF 4.3.0 and has no option for another. The suite then expects 4.3.0 of it, because it declares `hexless`, and the cells that ask an encrypting SDK to target a format skip. |
| Assertions (`assertions`, `assertion_verification`, `assertion_selected_key_only`) | The library neither reads nor writes assertions. It refuses an object that carries one, apart from the system metadata that the Java SDK adds to all of its objects: it verifies the binding of that one, which is signed with the payload key, and reads no statement. |
| Several key access objects (`multikao`) | Split keys and alternative KAS belong to a later step. |
| The KAS allow list (`kasallowlist`) | `test_tdf_with_malicious_kao` expects a refusal for an object whose KAS address is not on a list. The library has no list and no need of one: it never contacts the address of the KAS that an object keeps, and the key request goes to the endpoint that the caller gives. The feature stays undeclared, and the test skips. |
| Ranged decryption (`partial_decrypt`, `http_range_source`) | The library decrypts a whole object in memory. |
| `better-messages-2024` | The refusals use the words that the suite looks for in the others, and their own for the rest ([docs/interop-notes.md](interop-notes.md), S1 and S2). |

The tests of the `legacy` tier, which decrypt the golden objects of older SDKs, are not run: those objects are not all of the schema that the library reads. The one test that needs the same SDK to encrypt and decrypt (`test_decrypt_through_nfs_mount`) runs for the library with itself, and mounts an NFS share, which the job's runner must be able to do (the job installs the client, as the suite's own workflow does). It is the one cell that depends on the runner, which is why the floor of passed tests leaves it out. If it fails on a runner that cannot mount NFS, `deselect` it in `exclusions.txt`, with that reason: do not drop the pair.

The structural and adversarial ZIP cells (`test_zip_conformance.py`) take the JavaScript SDK as their one producer, because they rebuild the archive's trailer: they skip for any other encrypting SDK, the library included, and the library's archive is shown by the other cells, which read it whole and, for Java and JavaScript, by ranges.

## Not covered yet

- **Elliptic curve keys, further.** The library writes P-256 and P-384 keys; a P-521 key is refused as unsupported. The suite's own cells for elliptic curve keys (`ecwrap`) are of the `multikas` tier, which needs several KAS that the stack does not start (S9), so `ecwrap` stays undeclared and the second pass is the library's own arrangement over the core cells.
- **The audit assertions.** The suite checks the audit events of the KAS in its logs. The job runs with them off until it collects the logs of the platform in the form the suite reads.
- **Later platforms.** The job runs against the platform v0.27.0. The platform v0.32.0 is a later step, with the facts of `interop-notes.md` checked again.
- **What the library leaves out**, in the table above, which grows smaller as it learns to do each.

## Running it on your machine

It needs Docker, `curl`, `openssl`, `python3`, [uv](https://docs.astral.sh/uv/), a Rust toolchain, Go, Node, a JDK and Maven. The versions that the job uses are in `pins.env`; a newer JDK than the suite's 11 builds the Java SDK as well. From the root of the repository:

```sh
ci/xtest/checkout.sh        # the suite, at the pinned commit, patched
ci/xtest/install-sdks.sh    # go, java and js, at the pinned versions
ci/xtest/install-adapter.sh # the library's tool, and the adapter
ci/xtest/stack.sh up        # the platform, on 8080, and Keycloak on 8888
ci/xtest/run.sh all         # the control, the pairs, the elliptic curve pass, P-384
ci/xtest/stack.sh down
```

`run.sh pairs test_tdfs.py -k roundtrip` runs a part of the pairs, as pytest takes it, and so does `run.sh pairs-ec`. The suite expects its platform on port 8080 and Keycloak on 8888. When one of them is taken on your machine, `stack.sh up` says so, before it starts anything: move the stack with `XTEST_PLATFORM_PORT` and `XTEST_KEYCLOAK_PORT` for every script, and `checkout.sh` writes the suite's `test.env` to match. `XTEST_STATE` moves everything that the job downloads, builds and writes (`ci/xtest/state`, which git does not look at) to another directory. `XTEST_JOBS` is the number of workers of the suite.

## Moving a pin

Every pin is in `pins.env`, and `test-pins.sh` checks that they agree with what else names them: the images with those of `ci/interop`, and the platform's version with its image.

**The suite's commit.**

1. Choose a full commit of opentdf/tests. Read what changed in `xtest/` since the pin: `tdfs.py` (the features, `supports`), `conftest.py`, the shims in `sdk/`, `test.env`, and the tests that decrypt.
2. Change `XTEST_COMMIT`, and run `ci/xtest/checkout.sh`. It fetches the commit and applies each patch of `ci/xtest/patches/` with `git apply --check` first. When a patch does not apply, redo its two changes by hand in the checkout (`state/suite`), save them with `git -C ci/xtest/state/suite diff -- xtest/tdfs.py xtest/test_zip_conformance.py`, and put the result in the patch file under its explanatory header.
3. Run `ci/xtest/run.sh all`. A feature that the suite added and the library does not declare is answered no, and the tests that need it skip, with a reason that the check lists: decide whether the library can pass them (declare the feature) or leaves them out (add it to `exclusions.txt`). An option that a new test sets is refused by the adapter and fails that test: honour it, or decide the test is not for the library.
4. Move the floors `XTEST_MIN_PASSED_CONTROL`, `XTEST_MIN_PASSED_PAIRS` and `XTEST_MIN_PASSED_EC` to the counts of the run, when the suite has more tests, or fewer for a reason that you can name. The second pass deselects the cells of `test_tdf_roundtrip` by the prefix of their names (`run.sh`, `pairs_ec`): check that it still matches them, as a new SDK in the suite changes the names.
5. Commit with the pins, the patch and the floors together, and say in the body what changed upstream that matters.

**An SDK's version.** Change `GO_SDK_VERSION`, `JAVA_SDK_VERSION` or `JS_SDK_VERSION`, and read the objects that the new version writes: what differs is recorded in [docs/interop-notes.md](interop-notes.md), O13 to O16 for the Java and JavaScript SDKs. `ci/xtest/make-fixtures.sh` writes their test objects again.

**The platform.** Change `PLATFORM_VERSION` and the three images together (`ci/interop/compose.yaml` follows, with its own commit), and check the facts of `interop-notes.md` again: the platform's answers are what the library relies on. Moving to a later platform than v0.27.0 is a step of its own.

**Declaring a feature.** Make its tests pass, add a line to `features.txt` with their names and how many of them must pass, remove the line of `exclusions.txt` if there is one, and run the offline tests: the adapter answers yes, and the check holds the next run to it.
