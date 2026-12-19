# Interoperability notes

The specification ([opentdf/spec](https://github.com/opentdf/spec)) and the protocol definitions (the platform's `kas.proto` and OpenAPI file) leave some details open, and the objects differ from the specification in a few places. This file records what the library relies on beyond them. Each fact says how it was observed, so that anyone can observe it again. Nothing here comes from the source code of OpenTDF's SDKs: the library is written from the specification, the protocol definitions and what the tools below do.

## How the facts were observed

- **Objects.** Written by otdfctl 0.39.0, installed by `ci/interop/fetch-otdfctl.sh` after a check against the release's published checksums, against the OpenTDF platform v0.27.0 that `ci/interop/stack.sh` starts. Its KAS holds an RSA 2048 key that the script generates.
- **Encodings and cipher layout.** Each object was taken apart with code outside this repository (Python's `cryptography` package and `openssl pkeyutl`), using the KAS private key to unwrap the payload key, and the manifest's values were recomputed from it. An object counts as understood when every hash, binding and signature matched and the plaintext came out.
- **Protocol.** A logging proxy between otdfctl and the platform captured otdfctl's requests. Requests of our own were sent with a script, and the answers read back.
- **Date.** 19 December 2026. A new version of otdfctl or of the platform needs these facts checked again.

## Objects

An object is a Zip archive written by otdfctl's default target mode (TDF 4.3.0).

| # | Fact | Where it differs from the specification | Seen with |
| --- | --- | --- | --- |
| O1 | The archive has two entries, in this order: `0.payload`, then `0.manifest.json`. Both are stored (method 0, not compressed). The payload entry has the data descriptor flag, so its local header holds no size: sizes and CRC come from the central directory. | The specification names the manifest `manifest.json`. | `unzip -l`, `zipinfo -v`, Python's `zipfile` |
| O2 | The manifest's top level has `encryptionInformation`, `payload`, `schemaVersion` (`"4.3.0"`) and, only when there are assertions, `assertions`. | The specification has `tdf_spec_version`, and no `schemaVersion`. | Manifests of every object |
| O3 | A key access object has `type` (`wrapped`), `url`, `protocol` (`kas`), `wrappedKey`, `policyBinding` (`alg` `HS256`, `hash`), `kid` (`r1`) and `schemaVersion` (`"1.0"`). With one key there is no `sid`, and no `encryptedMetadata`. The `url` is the platform's KAS address, here `http://localhost:28080/kas`. | | Manifests |
| O4 | `method` is `{"algorithm": "AES-256-GCM", "iv": "", "isStreamable": true}`. The IV is empty because each segment carries its own. | The specification gives a base64 IV. | Manifests |
| O5 | The payload is its segments, one after the other. A segment is a 12 byte IV, the ciphertext, and the 16 byte AES-GCM tag, with no additional data. `encryptedSegmentSize` is `segmentSize` plus 28. | | Decrypting each segment with another implementation |
| O6 | `segmentSizeDefault` is 2097152 (2 MiB). A plaintext of exactly 2 MiB makes one segment, 2 MiB plus one byte makes two (the second holds one byte), and an empty plaintext makes one segment of size 0, whose encrypted size is 28 (the IV and the tag). | | Objects written from files of 0, 12, 2097152, 2097153 and 5242880 bytes |
| O7 | `wrappedKey` is the 32 byte payload key encrypted with RSAES-OAEP, with SHA-1 as both the hash and the mask generation hash, under the KAS's RSA public key. SHA-256, SHA-384 and SHA-512 variants fail to decrypt. | | `openssl pkeyutl -decrypt` with each variant |
| O8 | `policy` is the base64 of `{"uuid": ..., "body": {"dataAttributes": ..., "dissem": ...}}`. Both arrays can be `null` when empty. With an attribute, `dataAttributes` holds objects with `attribute`, `displayName`, `isDefault`, `pubKey` and `kasURL`. | | Objects written with and without `--attr` |
| O9 | `policyBinding.hash` is the base64 of the 64 hexadecimal digits of HMAC-SHA256 over the policy string, keyed with the payload key. The string that is authenticated is the base64 text exactly as the manifest holds it. | The specification says base64 of the HMAC. | Recomputed from the unwrapped key |
| O10 | A segment's `hash` (`segmentHashAlg` `GMAC`) is the base64 of its 16 byte AES-GCM tag. `rootSignature.sig` (`alg` `HS256`) is the base64 of HMAC-SHA256, keyed with the payload key, over the concatenation of the segments' raw hashes in order. | | Recomputed, for objects of one, two and three segments |
| O11 | With `--target-mode 4.2.2`, the manifest has no `schemaVersion`, and the root signature and the segments' hashes are the base64 of the hexadecimal digits, as the policy binding is in 4.3.0. The root signature is the HMAC-SHA256, keyed with the payload key, of the hexadecimal digits of the segment hash, not of its raw bytes. The library refuses these objects. | | Object of one segment written with `--target-mode 4.2.2`, recomputed |
| O12 | With `--with-assertions`, the manifest gains an `assertions` array whose entries have `id`, `type`, `scope`, `appliesToState`, `statement` and `binding` (`method` `jws`). The library refuses these objects. | | Object written with an assertion of the help text's example |

## KAS protocol

The platform serves the rewrap at `/kas.AccessService/Rewrap`, at the root of its address, through the Connect protocol.

| # | Fact | Seen with |
| --- | --- | --- |
| K1 | otdfctl posts the rewrap to the origin of the key access object's `url` followed by `/kas.AccessService/Rewrap`: the object's `/kas` path is dropped. Under `/kas/kas.AccessService/Rewrap` the platform answers 403. | Logging proxy, curl |
| K2 | otdfctl sends `Content-Type: application/proto`, `Connect-Protocol-Version: 1`, `Authorization: DPoP <token>`, a `DPoP` proof and `X-Rewrap-Additional-Context`. The platform accepts JSON as well, with `Content-Type: application/json`. | Logging proxy, own requests |
| K3 | A plain bearer token from the client-credentials grant (`Authorization: Bearer <token>`, no DPoP proof) is accepted, as `server.auth.dpop.enforce` is `false`. | Own requests |
| K4 | The body is `{"signedRequestToken": "<JWT>"}`. otdfctl's JWT has the header `{"alg": "ES256", "typ": "JWT"}` and the claims `iat`, `exp` (60 seconds later) and `requestBody`, a string holding the JSON of the request. | Logging proxy |
| K5 | otdfctl's `requestBody` holds `clientPublicKey` (a PEM public key), `requests` and, too, the deprecated `keyAccess` and `policy`. The platform accepts a `requestBody` with `clientPublicKey` and `requests` alone. | Logging proxy, own requests |
| K6 | The platform did not check the JWT's signature: a JWT signed with the right key, one with a flipped signature bit and one with `"alg": "none"` were all accepted. | Own requests |
| K7 | A successful answer is HTTP 200 with `{"responses": [{"policyId": ..., "results": [{"metadata": {"X-Required-Obligations": []}, "keyAccessObjectId": ..., "status": "permit", "kasWrappedKey": ...}]}]}`. `kasWrappedKey` is the payload key encrypted, for a 2048 bit RSA `clientPublicKey`, with RSAES-OAEP with SHA-1 as both hashes, so 256 bytes. `sessionPublicKey` is absent. | Own requests, decrypted with the key pair of the request |
| K8 | A refused key access object does not fail the request: HTTP 200 with `"status": "fail"` and an `error`, for instance `invalid_argument: request error\nrpc error: code = InvalidArgument desc = bad request` when the policy does not match the binding, and `permission_denied: request error\nrpc error: code = PermissionDenied desc = forbidden` when the caller lacks the attribute. | Own requests with a modified policy, and with an object under an attribute that nobody holds |
| K9 | An invalid token fails the whole request: HTTP 401 with `{"code": "unauthenticated", "message": "unauthenticated"}`. | Own requests |
| K10 | A client-credentials token comes from `POST /auth/realms/opentdf/protocol/openid-connect/token` of Keycloak, with `grant_type=client_credentials`, and has the type `Bearer`. | curl |
| K11 | The platform does not look at the key access object's `url`: an object whose `url` is `http://kas.invalid/kas` is rewrapped all the same, when the request reaches the platform. | `ci/interop/test.sh`, the case of an object whose KAS address is not served |

## What the cross-SDK suite looks for in a refusal

OpenTDF's cross-SDK suite ([opentdf/tests](https://github.com/opentdf/tests), `xtest/`, at commit 6a4c48b) judges a reader that must refuse an object by the words of its output. These facts were read in the suite's own tests, never in the SDKs they run. The library says these words in its refusals, and each is held by a row of `crates/ztdf/tests/refusals.rs`.

| # | Fact | Read in |
| --- | --- | --- |
| S1 | After a tampered object, the suite reads the standard output and the standard error of the reader together. It looks, case-sensitively, for a word that names what was changed: `root` for the root signature, `signature` for a segment's hash, `segment` for the end of the payload, and nothing for a segment's encrypted size. A reader that does not declare the feature `better-messages-2024`, which this library does not, must also say one of `integrity`, `signature` or `bad request`, in any case. | `xtest/test_tdfs.py`, `assert_tamper_error` and the tamper tests |
| S2 | A reader that declares `better-messages-2024` must say, in any case, `tamper` or `IntegrityError`, or `integrity check` too when the change is neither to the root signature nor to a segment's hash. This library does not declare it: its words are its own. | `xtest/test_tdfs.py`, `assert_tamper_error` |
| S3 | An object whose manifest has no key access object must be refused as soon as it is loaded, before any call to a KAS, any integrity check and any assertion check, with a message that holds `no key access objects`, and no output file, or an empty one. The suite's object also carries an assertion: the missing key access objects come first. | `xtest/test_empty_key_access.py` |
| S4 | A failure whose output holds one of `failed to connect to the platform`, `failed to authenticate`, `connection refused`, `econnrefused`, `fetch failed`, `getaddrinfo`, `no such host`, `unauthorized_client`, `invalid_client`, `connectexception` or `unknownhostexception`, in any case, counts as a broken environment and not as a refusal, and a refusal that prints nothing fails the test. | `xtest/test_root_signature.py`, `INFRA_FAILURE_MARKERS` and `decrypt_failure` |

## Not observed yet

The library refuses what it has not seen on a real object, rather than guess. These are the cases where another tool may well write something else, and where the cross-SDK suite will tell:

- Archive entries that are compressed, or a manifest named `manifest.json` (the specification's name; otdfctl writes `0.manifest.json`, and the library reads both).
- A `segmentHashAlg` other than `GMAC`, a `method.iv` that is not empty, a payload that is not `streamable`, a `payload.protocol` other than `zip`.
- Key access objects with a `sid`, several key access objects, and `ec-wrapped` or `hybrid-wrapped` types.
- Legacy objects of several segments: O11's formula for the root signature was recomputed on an object of one segment only.
- An `X-Rewrap-Additional-Context` header (otdfctl sends `{"obligations":{"fulfillableFQNs":null}}`, base64 encoded): the platform accepts requests without it.
