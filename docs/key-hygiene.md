# Keys and secrets in memory

The library holds the payload key of every object it reads or writes, and a few keys that come from it. It promises two things about them, and says here what it does not promise.

- **A key is wiped from memory when what holds it is dropped.** Each key lives in one place, in a type that wipes itself, and is borrowed from there.
- **A value that a key makes, or vouches for, is compared in constant time.** There is one function for it, `equal` in `crates/ztdf/src/crypto.rs`, which is `ConstantTimeEq` of the `subtle` crate, and nothing else compares such a value.

What a test can show of them is a part of the first, and nothing of the second. A test can look at the heap: memory that was freed must hold no key. It cannot look at the stack or the registers, and a measurement of how long a comparison takes says nothing on a shared runner, where the compiler decides what the code does. Types and review hold what the tests cannot, with the checks of the last section.

## What is not promised

- **The stack and the registers.** Rust moves values, and a move can leave a copy behind that no code of ours can reach. The library makes as few copies as it can, and wipes the ones it makes; it cannot say there is none. `crypto::cipher` returns the expanded AES key schedule by value: it is a large value, and a move of it can copy it.
- **What the dependencies do inside.** The `hmac` crate pads the key of an HMAC in a block on the stack that it does not wipe, and `hkdf` keeps its pseudo-random key and the blocks of its output on the stack the same way. The `rsa` crate says in its source that some of the intermediate values of its private key operations are not wiped yet: `TODO(tarcieri): zeroize intermediate parameters` (`private_key.rs`, where the values that the Chinese remainder theorem needs are precomputed) and `TODO(tarcieri): zeroize intermediates` (`algorithms/rsa.rs`, in the operation itself). The states that these crates keep for the length of a call are wiped by their types, and are listed below.
- **Swap, core dumps, hibernation.** The library does not lock pages in memory.
- **The access token, beyond the type that holds it.** `AccessToken` wipes its copy. The `Authorization` header that the client builds from it is plain text in an `HttpRequest`, which belongs to the transport as soon as it is handed over, and the transport's HTTP stack makes copies of its own. The command line tool reads the token from the environment, which keeps it for the life of the process. The WebAssembly package copies the token that its caller gives into a `String` of the module, which it keeps for the length of the call and does not wipe; the caller's own string belongs to the JavaScript engine.
- **The plaintext.** It is data, not a key. A caller that must wipe it does so.

## Where each secret lives

What is not in this table is not a secret: the MACs of the manifest (the policy binding, the root signature, the segments' hashes) equal what the manifest publishes, and so do the wrapped key, the ephemeral public key, the KAS's public key, the IVs and the policy.

| Secret | Where it lives | What wipes it |
| --- | --- | --- |
| The payload key, as the reader gets it | `UnwrappedKey`, which holds a `Zeroizing<Vec<u8>>`. `Tdf::decrypt` borrows it as a `&[u8; 32]` for the policy binding, the root signature, the assertions and the payload, and makes no copy. | The value, when `decrypt` returns. |
| The payload key, as the writer makes it | A `Zeroizing<[u8; 32]>` in `Tdf::encrypt_with_rng`, which the random source fills in place. | The value, when `encrypt_with_rng` returns. |
| A share of the key (split keys, linagora/dcs-onlyoffice#300) | Not made yet. What a KAS releases for a share is an `UnwrappedKey` already. The shares that the writer will split a key into must be `Zeroizing` too, and the XOR that combines shares done in place. | |
| The AES-256-GCM key schedule and the key of GHASH | `Aes256Gcm`, built by `crypto::cipher` from the borrowed key, once for each key that it is made for: the payload key, and the key that wraps it for an elliptic curve key. | The `aes` and `ghash` crates, when the cipher is dropped (their `zeroize` feature, which `tests/wiping.rs` holds on, and `heap-wiping/` shows at work). |
| HMAC keyed with the payload key, or with the key that HKDF extracts | The two states of SHA-256 that `Hmac<Sha256>` holds, in which the key's padded block was absorbed. | The `sha2` crate, when the HMAC is dropped. `Hmac` and `Hkdf` implement no `ZeroizeOnDrop`, so nothing can assert it of them: `heap-wiping/` shows that their states are gone from the block that they were in. The padded block itself, on the stack, is `hmac`'s, and is not wiped (see above). |
| The RSA OAEP seed and the encoded message, as the writer wraps the key | A `Zeroizing<Vec<u8>>` inside the `rsa` crate's OAEP encryption: the seed is drawn into it. The library does not see it. | The `rsa` crate. `heap-wiping/` looks for the seed. |
| The ephemeral private key of an elliptic curve wrap | The bytes drawn for it, in a `Zeroizing<Vec<u8>>`, and the `SecretKey` made from them. | `Zeroizing`, and the `SecretKey`, which wipes itself. `heap-wiping/` looks for the bytes. |
| The scalar of that key, as the key agreement takes it | `to_nonzero_scalar` gives a `Copy` value that dropping does not wipe: `wrap_ec` wipes the one copy that it makes, once the agreement is done. | `wrap_ec`, by hand. |
| The shared secret of the key agreement | `SharedSecret`. | Its `Drop`. `heap-wiping/` looks for it. |
| The key that wraps the payload key, derived by HKDF | A `Zeroizing<[u8; 32]>` in `wrap_ec`, and the HKDF's HMAC states. | `Zeroizing`, and `sha2` for the states. HKDF's pseudo-random key and the blocks of its output, on the stack, are `hkdf`'s (see above). `heap-wiping/` looks for the key. |
| The session key pair that a KAS wraps the keys it releases for | `rsa::PrivateKey` in the `OpenTdfClient`, made when the client first needs it and kept for the life of the client. | Its `ZeroizeOnDrop`, when the client is dropped. Not what `rsa` makes of it while it makes it (see above). |
| The key that the KAS releases, as the session key unwraps it | The padding buffers of OAEP decryption in the `rsa` crate, and then `UnwrappedKey`. | `rsa`'s `Zeroizing`, and `UnwrappedKey`. `heap-wiping/` looks for the key. |
| The access token | `AccessToken`, which holds a `Zeroizing<String>`. | The value. The header copy is the transport's (see above). |

## Where a secret is compared

| Comparison | Where | How |
| --- | --- | --- |
| The policy binding with the HMAC of the policy | `check_policy_binding`, `tdf.rs` | `equal` |
| Each segment's hash with the tag that ends the segment | `checked_hashes`, `payload.rs` | `equal` |
| The root signature with the HMAC of the segments' hashes | `check_root_signature`, `payload.rs` | `equal` |
| The signature of an assertion's binding with its HMAC | `binding_holds`, `assertion.rs` | `equal` |
| The bytes that the binding's claims say they cover | `binding_holds`, `assertion.rs` | `equal` |
| The hash that the claims give for the assertion | `binding_holds`, `assertion.rs` | `equal`. It is the hash of public text, and no secret, but no value that a key vouches for is left to `==`, so that nobody has to decide which comparisons matter. |
| The tag of a segment, when it is decrypted | The `aes-gcm` crate | `ctutils::CtEq`, before anything is decrypted |
| The padding of an OAEP message that the session key unwraps | The `rsa` crate | Constant-time operations of `crypto-bigint` |

Everything else in the library that is compared with `==` is a name, an identifier, an algorithm, a size or an address.

`HttpRequest` has no `PartialEq`, because a derived one compares its headers, the access token among them, byte by byte.

## What holds the two properties

- **Types.** Each secret is in a `Zeroizing`, in a type that wipes itself, or borrowed from one. A function that needs a key borrows it: only the constructors of `UnwrappedKey` and `AccessToken` take one by value, to put it in the type that wipes it. Both print as `UnwrappedKey(..)` and `AccessToken(..)`.
- **`heap-wiping/`**, a crate of its own, outside the workspace, because its allocator needs the `unsafe` code that the workspace forbids. Its test program writes an object with the library from scripted random bytes, so that the payload key and what wrapping it draws and derives are known, and reads it back: through a KAS that releases the key, and through the OpenTDF client, with a platform's KAS behind its transport. The allocator reads every block that the thread frees or moves for those strings, before it gives the block back, and none may be there. The strings come from another implementation (`make-patterns.py`). A search that finds nothing proves nothing, so the program first shows what it finds: a copy of each string, left in a buffer that is dropped or one that grows, and the keys that the library wrote, which it makes from the strings; and a type that holds a key and is freed without being dropped holds it. It then checks that an `Aes256Gcm`, an `Hmac<Sha256>` and an `Hkdf<Sha256>` hold nothing once they are dropped, which a trait bound cannot say of the last two. With a copy of the payload key left in `Tdf::decrypt`, in `UnwrappedKey`, or the bytes of the ephemeral key in a plain `Vec`, it fails, and names the string and the block. It sees the heap only, and only what it looks for: not the stack, not the registers, and not a key that it does not know, such as the session key that the client makes.
- **`tests/wiping.rs`.** The cipher, the hash and the keys wipe themselves through the `zeroize` feature of their crates, and the code builds and passes without it. The file asserts that the types implement `ZeroizeOnDrop`, and stops compiling when a tidy-up of `Cargo.toml` takes the feature out.
- **The table of refusals** (`tests/refusals.rs`) holds that the whole of each compared value is compared: the policy binding, a segment's hash, the root signature, an assertion's signature and the bytes it covers, each cut short by a byte and lengthened by one, are refused. A comparison that stops at the shorter of two values accepts them.
- **Review.** A change that adds a key, a share or a secret, or a comparison of one, answers two questions: what wipes it, and does the comparison go through `equal`. For split keys that means a `Zeroizing` for each share, and no `Vec<u8>` that holds one. `heap-wiping/` is where to add the strings of a new key.
