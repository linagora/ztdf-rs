//! The typings of the package, which `wasm-bindgen` adds to the declarations
//! that it writes for the exports.

use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
/** The public key of a KAS, as the object is wrapped for it. */
export interface KasPublicKey {
  /** A PEM `PUBLIC KEY`, or a `CERTIFICATE` that holds the key. */
  pem: string;
  /** The identifier that the KAS gave the key, which the object records. */
  kid: string;
}

/**
 * What `encrypt` takes besides the plaintext: the KAS that the object is
 * for, and its key, which comes from `kasPublicKey`, or from the KAS itself,
 * when `kasEndpoint` is given.
 */
export interface EncryptOptions {
  /**
   * The KAS's own address, which the object records. The readers send their key
   * requests to it, unless they are told another place. It is never contacted.
   */
  kasUrl: string;
  /** The key of the KAS, which the caller knows and trusts. */
  kasPublicKey?: KasPublicKey;
  /**
   * Where the KAS's Connect service is served, to ask it for its public key.
   * The call is public: no token is sent. A redirect is not followed. An
   * alternative to `kasPublicKey`.
   */
  kasEndpoint?: string;
  /**
   * The algorithm of the key to ask the KAS for, as the KAS names it:
   * `rsa:2048` by default, `rsa:4096`, `ec:secp256r1` or `ec:secp384r1`. It goes
   * with `kasEndpoint`: a key that the caller gives says its own algorithm.
   */
  algorithm?: string;
  /**
   * The attribute values that a reader must hold, as fully qualified names such
   * as `https://example.com/attr/level/value/secret`. They are recorded as they
   * are given: the key is wrapped for the KAS named here.
   */
  attributes?: string[];
  /** The media type of the plaintext, recorded in the object. */
  mimeType?: string;
  /** The number of plaintext bytes in a segment, 2 MiB by default. */
  segmentSize?: number;
  /** The `fetch` that sends the request for the key: the global one by default. */
  fetch?: typeof fetch;
  /**
   * Aborts the call: the promise rejects with the code `aborted` at once, and
   * the request is told through the signal that it is given. The work that is
   * under way in the module is not interrupted: it stops at its next step.
   */
  signal?: AbortSignal;
}

/** What `decrypt` takes besides the object. */
export interface DecryptOptions {
  /**
   * Where the KAS's Connect service is served: an OpenTDF platform's address,
   * or a relay's. It always comes from the caller: the address that the object
   * keeps for its KAS is sent along with the request, and never contacted. A
   * redirect is not followed.
   */
  kasEndpoint: string;
  /**
   * The access token that the KAS accepts, or a function that gives it. The
   * function gets the address that the object keeps for the KAS, and is called
   * once the object has been read, not before. What it throws, or rejects with,
   * is what the call rejects with, as it is. Leave it out for an endpoint that
   * authenticates the caller another way, such as a relay that keeps the
   * caller's session: no `Authorization` header is sent.
   */
  token?: string | ((kasUrl: string) => string | Promise<string>);
  /** The `fetch` that sends the request: the global one by default. */
  fetch?: typeof fetch;
  /**
   * Aborts the call: the promise rejects with the code `aborted` at once, and
   * the request is told through the signal that it is given. The work that is
   * under way in the module is not interrupted: it stops at its next step.
   */
  signal?: AbortSignal;
}

/** Which failure a `ZtdfError` is. */
export type ZtdfErrorCode =
  | "archive"
  | "manifest"
  | "unsupported"
  | "kas_refused"
  | "kas_network"
  | "kas_protocol"
  | "kas_insecure_endpoint"
  | "integrity"
  | "encrypt"
  | "options"
  | "aborted"
  | "panic"
  | "too_large"
  | "out_of_memory"
  | "unknown";

/** What check an object failed, for the code `integrity`. */
export type ZtdfIntegrityKind =
  | "segmentSizes"
  | "segmentHash"
  | "policyBinding"
  | "rootSignature"
  | "segment"
  | "assertionBinding"
  | "other";

/**
 * The error that a call rejects with, unless the `token` function of its options
 * fails: that error is the caller's, and comes out as it is.
 */
export interface ZtdfError extends Error {
  name: "ZtdfError";
  code: ZtdfErrorCode;
  /** Which check failed, when `code` is `integrity`. */
  kind?: ZtdfIntegrityKind;
  /** The most bytes that a call takes, when `code` is `too_large`. */
  limit?: number;
}
"#;
