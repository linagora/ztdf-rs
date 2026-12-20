# Test objects

The `.tdf` files are objects that OpenTDF's command line tool, otdfctl 0.39.0, wrote against the local platform of `ci/interop`. `ci/interop/make-fixtures.sh` writes them again. Two of them, `java-sdk.tdf` and `js-sdk.tdf`, are written by other OpenTDF SDKs against the platform of `ci/xtest`, and `ci/xtest/make-fixtures.sh` writes those again. Nothing here is copied from the files that OpenTDF's test suite keeps.

Next to each object is its content key, `<name>.key`: the hexadecimal digits of the 32 bytes that its payload is encrypted with. `ci/interop/content-key.sh` unwraps it with the platform's KAS key, which stays in the state directory of the stack (`ci/interop/state`, `ci/xtest/state`) and is never committed. The tests' stand-ins for the KAS answer with these keys, as a KAS does once it has checked the policy binding, and the one that speaks HTTP wraps the key for the client's public key. The keys protect nothing but these objects.

| Object | Plaintext | What it is |
| --- | --- | --- |
| `hello.tdf` | `hello, ztdf` and a newline | One segment. |
| `empty.tdf` | nothing | One segment, of the IV and the tag alone. |
| `two-segments.tdf` | the line `ztdf fixture line`, repeated, cut at 2 MiB plus one byte | Two segments: a full one, and one of a single byte. |
| `legacy-4.2.2.tdf` | as `hello.tdf` | Written with `--target-mode 4.2.2`: no schema version, hex-encoded signatures. |
| `with-assertion.tdf` | as `hello.tdf` | Written with an assertion. |
| `hello-ec.tdf` | as `hello.tdf` | Written with `--wrapping-key-algorithm ec:secp256r1`, for the KAS's P-256 key: an `ec-wrapped` key access object, with its ephemeral key (docs/interop-notes.md, O22). Its content key is the one that `content-key.sh` derives with the KAS's key, with openssl. |
| `java-sdk.tdf` | as `hello.tdf` | Written by the Java SDK 0.20.1: its system metadata assertion, no IV in the method, and an archive of data descriptors (docs/interop-notes.md, O13). |
| `js-sdk.tdf` | as `hello.tdf` | Written by the JavaScript SDK 0.24.0: an IV in the method that is the IV of no segment, and an archive of data descriptors (docs/interop-notes.md, O14 and O16). |

## Keys

`keys/` holds the public keys and the certificates that the tests of the writer wrap keys for: public data, made with openssl, whose private halves were thrown away. Nothing of a KAS is here. A test that needs a KAS that can unwrap makes a key pair of its own (`tests/support/mod.rs`, `RsaKas`, `EcKas`); the vectors (`tests/vectors/`) check the wrapped key as a computation, not by unwrapping it.

| File | What it is |
| --- | --- |
| `rsa-1024.pub.pem` | A public key of 1024 bits, to be refused. |
| `rsa-2048.pub.pem`, `rsa-3072.pub.pem`, `rsa-4096.pub.pem` | Public keys, as a PEM `PUBLIC KEY`, the shape that a KAS on a file keyring answers (docs/interop-notes.md, K12). |
| `rsa-2048.crt.pem` | A self-signed certificate of the key of `rsa-2048.pub.pem`, the shape that a KAS that holds its key as a certificate answers. |
| `ec-p256.pub.pem`, `ec-p384.pub.pem` | Public keys on the curves that objects are wrapped for, as a PEM `PUBLIC KEY`. |
| `ec-p256.crt.pem`, `ec-p384.crt.pem` | Self-signed certificates of the keys of the two files above. |
| `ec-p521.pub.pem`, `ec-secp256k1.pub.pem` | Public keys on curves that objects are not wrapped for, to be refused. |

They were made with `openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:BITS` (`-algorithm EC -pkeyopt ec_paramgen_curve:CURVE` for the others), `openssl pkey -pubout`, and `openssl req -new -x509 -days 36500` for the certificates. The fingerprints that the tests expect are what `openssl pkey -pubin -in KEY -outform DER | openssl dgst -sha256` prints: the library's own computation is held against openssl's.
