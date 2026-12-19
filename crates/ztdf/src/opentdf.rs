//! OpenTDF's key access protocol: the rewrap.
//!
//! [`OpenTdfClient`] asks an OpenTDF KAS to rewrap the key of an object for a
//! key pair that the client makes for the purpose, and unwraps what the KAS
//! returns. The request goes where the caller says ([`KasEndpoint`]), with the
//! token the caller gives ([`AccessToken`]), through the transport the caller
//! plugs in ([`HttpTransport`]): the library does no network input or output
//! of its own.

mod rewrap;

use core::fmt;
use core::future::Future;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::{KasError, KeyAccessClient, UnwrapRequest, UnwrappedKey};

use rewrap::SessionKey;

/// Where the KAS's Connect service is served: the address under which
/// `kas.AccessService/Rewrap` is a path.
///
/// For an OpenTDF platform that is its address, such as
/// `https://platform.example.com`. A relay that forwards the platform's calls
/// has its own, such as `https://portal.example.com/api/opentdf`. It is the
/// caller's to choose, and never the address that an object keeps for its KAS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KasEndpoint(String);

impl KasEndpoint {
    /// An endpoint at `base`, with or without a trailing slash.
    pub fn new(base: impl Into<String>) -> Self {
        let mut base = base.into();
        base.truncate(base.trim_end_matches('/').len());
        Self(base)
    }

    /// The URL that the rewrap is posted to.
    pub fn rewrap_url(&self) -> String {
        format!("{}/kas.AccessService/Rewrap", self.0)
    }
}

/// The bearer token that a KAS accepts, which the client sends with each
/// request. It is wiped from memory when dropped, and never shown by `Debug`.
pub struct AccessToken(Zeroizing<String>);

impl AccessToken {
    /// A token, as the identity provider issued it.
    pub fn new(token: impl Into<String>) -> Self {
        Self(Zeroizing::new(token.into()))
    }
}

impl fmt::Debug for AccessToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccessToken(..)")
    }
}

/// An HTTP request that the client asks its transport to send: always a POST.
#[derive(Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpRequest {
    /// The URL.
    pub url: String,
    /// The headers, as names and values.
    pub headers: Vec<(String, String)>,
    /// The body.
    pub body: Vec<u8>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The token is a secret: show the names of the headers, not the values.
        let names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("HttpRequest")
            .field("url", &self.url)
            .field("headers", &names)
            .field("body", &format_args!("{} bytes", self.body.len()))
            .finish()
    }
}

/// The answer to an [`HttpRequest`], whatever its status.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpResponse {
    /// The HTTP status code.
    pub status: u16,
    /// The body.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// A response with this status and body.
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self { status, body }
    }
}

/// A request that could not be sent, or whose answer did not arrive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransportError(String);

impl TransportError {
    /// An error with this description.
    pub fn new(description: impl Into<String>) -> Self {
        Self(description.into())
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for TransportError {}

/// What the client needs to reach a KAS: a way to POST over HTTP.
///
/// A command line tool plugs in an HTTP client, a browser its `fetch`. An
/// answer with an error status is still an answer: only a request that fails to
/// complete is an error.
///
/// The future that `post` returns need not be `Send`, so that a browser's
/// `fetch` can be plugged in.
pub trait HttpTransport {
    /// Sends the request and returns the response.
    fn post(
        &self,
        request: HttpRequest,
    ) -> impl Future<Output = Result<HttpResponse, TransportError>>;
}

/// A [`KeyAccessClient`] for an OpenTDF platform's KAS.
///
/// It makes an RSA key pair when it first needs one, and uses it for every key
/// it asks for. The KAS wraps each key it releases for the public half.
pub struct OpenTdfClient<T> {
    transport: T,
    endpoint: KasEndpoint,
    token: AccessToken,
    session: OnceLock<Result<SessionKey, String>>,
}

impl<T: HttpTransport> OpenTdfClient<T> {
    /// A client that posts to `endpoint` with `token`, through `transport`.
    pub fn new(transport: T, endpoint: KasEndpoint, token: AccessToken) -> Self {
        Self {
            transport,
            endpoint,
            token,
            session: OnceLock::new(),
        }
    }
}

impl<T> fmt::Debug for OpenTdfClient<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenTdfClient")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl<T: HttpTransport> KeyAccessClient for OpenTdfClient<T> {
    async fn unwrap(&self, request: UnwrapRequest<'_>) -> Result<UnwrappedKey, KasError> {
        let session = self
            .session
            .get_or_init(SessionKey::generate)
            .as_ref()
            .map_err(|reason| KasError::protocol(reason.clone()))?;

        let body = rewrap::request_body(session, &request)?;
        let http_request = HttpRequest {
            url: self.endpoint.rewrap_url(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Connect-Protocol-Version".into(), "1".into()),
                (
                    "Authorization".into(),
                    format!("Bearer {}", self.token.0.as_str()),
                ),
            ],
            body,
        };
        let response = self
            .transport
            .post(http_request)
            .await
            .map_err(|error| KasError::network(error.to_string()))?;
        rewrap::read_response(session, &response)
    }
}
