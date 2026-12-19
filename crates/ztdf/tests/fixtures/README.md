# Test objects

The `.tdf` files are objects that OpenTDF's command line tool, otdfctl 0.39.0, wrote against the local platform of `ci/interop`. `ci/interop/make-fixtures.sh` writes them again.

Next to each object is its content key, `<name>.key`: the hexadecimal digits of the 32 bytes that its payload is encrypted with. `ci/interop/content-key.sh` unwraps it with the platform's KAS key, which stays in `ci/interop/state` and is never committed. The tests' stand-ins for the KAS answer with these keys, as a KAS does once it has checked the policy binding, and the one that speaks HTTP wraps the key for the client's public key. The keys protect nothing but these objects.

| Object | Plaintext | What it is |
| --- | --- | --- |
| `hello.tdf` | `hello, ztdf` and a newline | One segment. |
| `empty.tdf` | nothing | One segment, of the IV and the tag alone. |
| `two-segments.tdf` | the line `ztdf fixture line`, repeated, cut at 2 MiB plus one byte | Two segments: a full one, and one of a single byte. |
| `legacy-4.2.2.tdf` | as `hello.tdf` | Written with `--target-mode 4.2.2`: no schema version, hex-encoded signatures. |
| `with-assertion.tdf` | as `hello.tdf` | Written with an assertion. |
