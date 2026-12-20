//! The client that reads an object's key from its KAS, for the caller's
//! options.

use std::cell::RefCell;

use js_sys::{Function, Promise};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use ztdf::opentdf::{AccessToken, KasEndpoint, OpenTdfClient};
use ztdf::{KasError, KeyAccessClient, UnwrapRequest, UnwrappedKey};

use crate::error;
use crate::options;
use crate::transport::FetchTransport;

/// Seconds since 1970, by the clock of the host: `wasm32-unknown-unknown` has
/// none of its own.
fn clock() -> Option<u64> {
    Some((js_sys::Date::now() / 1000.0) as u64)
}

/// Where the access token of a call comes from.
enum TokenSource {
    /// No token: the endpoint authenticates the caller another way.
    None,
    Value(String),
    Function(Function),
}

impl TokenSource {
    fn from_options(options: &JsValue) -> Result<Self, JsValue> {
        let Some(token) = options::given(options, "token")? else {
            return Ok(Self::None);
        };
        if let Some(token) = token.as_string() {
            Ok(Self::Value(token))
        } else if token.is_function() {
            Ok(Self::Function(token.unchecked_into()))
        } else {
            Err(error::options(
                "token must be a string, or a function that gives one",
            ))
        }
    }

    /// The token to send to the KAS that the object names at `kas_url`, if
    /// there is one. A failure is the caller's own: what its function threw,
    /// or what it gave when it was not a token.
    async fn resolve(&self, kas_url: &str) -> Result<Option<String>, JsValue> {
        let token = match self {
            Self::None => return Ok(None),
            Self::Value(token) => token.clone(),
            Self::Function(function) => {
                let given = function.call1(&JsValue::UNDEFINED, &kas_url.into())?;
                JsFuture::from(Promise::resolve(&given))
                    .await?
                    .as_string()
                    .ok_or_else(|| error::options("the token function must give a string"))?
            }
        };
        if token.is_empty() {
            Err(error::options(
                "the token is empty: leave it out to send none",
            ))
        } else {
            Ok(Some(token))
        }
    }
}

/// The client of a call to `decrypt`: it asks the KAS that the object names, at
/// the endpoint of the options, with the token that the caller gives for that
/// KAS when the request is about to be sent.
pub(crate) struct Client {
    endpoint: String,
    token: TokenSource,
    transport: FetchTransport,
    /// Why no token could be had, which is the caller's to hear of.
    token_failure: RefCell<Option<JsValue>>,
}

impl Client {
    /// The client for the options of a call to `decrypt`.
    pub(crate) fn from_options(options: &JsValue) -> Result<Self, JsValue> {
        Ok(Self {
            endpoint: options::required_string(options, "kasEndpoint")?,
            token: TokenSource::from_options(options)?,
            transport: FetchTransport {
                fetch: options::fetch(options)?,
            },
            token_failure: RefCell::new(None),
        })
    }

    /// Why the client could not get a token, once, if it could not: a failure
    /// that is not the library's, which a call hands to its caller as it is.
    pub(crate) fn take_token_failure(&self) -> Option<JsValue> {
        self.token_failure.take()
    }
}

impl KeyAccessClient for Client {
    async fn unwrap(&self, request: UnwrapRequest<'_>) -> Result<UnwrappedKey, KasError> {
        let token = match self.token.resolve(&request.key_access.url).await {
            Ok(token) => token,
            Err(failure) => {
                *self.token_failure.borrow_mut() = Some(failure);
                return Err(KasError::protocol("there is no token to send"));
            }
        };
        let endpoint = KasEndpoint::new(self.endpoint.clone());
        let client = match token {
            Some(token) => {
                OpenTdfClient::new(self.transport.clone(), endpoint, AccessToken::new(token))
            }
            None => OpenTdfClient::without_token(self.transport.clone(), endpoint),
        };
        client.with_clock(clock).unwrap(request).await
    }
}
