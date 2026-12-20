//! The typings of the package, which `wasm-bindgen` adds to the declarations
//! that it writes for the exports.

use wasm_bindgen::prelude::*;

#[wasm_bindgen(typescript_custom_section)]
const TYPES: &str = r#"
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
  | "too_large"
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
}
"#;
