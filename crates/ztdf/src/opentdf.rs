//! OpenTDF's key access protocol: the rewrap, and the call for the KAS's public
//! key.
//!
//! [`OpenTdfClient`] asks an OpenTDF KAS to rewrap the key of an object for a
//! key pair that the client makes for the purpose, and unwraps what the KAS
//! returns. The request goes where the caller says ([`KasEndpoint`]), with the
//! token the caller gives ([`AccessToken`]), through the transport the caller
//! plugs in ([`HttpTransport`]): the library does no network input or output
//! of its own.
//!
//! [`OpenTdfPublicKeys`] asks the KAS for the public key that an object is
//! wrapped for. The call is public, so it takes no token.

mod public_key;
mod rewrap;

use core::fmt;
use core::future::Future;
use std::net::IpAddr;
use std::sync::OnceLock;

use zeroize::Zeroizing;

use crate::{
    KasError, KeyAccessClient, KeyAlgorithm, PublicKeyAnswer, PublicKeyClient, UnwrapRequest,
    UnwrappedKey,
};

use rewrap::SessionKey;

/// Where the KAS's Connect service is served: the address under which
/// `kas.AccessService/Rewrap` is a path.
///
/// For an OpenTDF platform that is its address, such as
/// `https://platform.example.com`. A relay that forwards the platform's calls
/// has its own, such as `https://portal.example.com/api/opentdf`. It is the
/// caller's to choose, and never the address that an object keeps for its KAS.
///
/// The client sends its access token to this address, so it refuses a plain
/// `http://` endpoint on another machine, where anyone on the path could read
/// the token: [`KasError::InsecureEndpoint`], before anything is sent. Plain
/// `http://` is accepted for `localhost`, `127.0.0.1` and `::1`, where a test
/// stack or a local relay listens. A client that has no token keeps the rule:
/// what authenticates its request in the token's place, a session cookie that
/// its transport adds, is as much to protect.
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

    /// The URL that the call for the KAS's public key is posted to.
    pub fn public_key_url(&self) -> String {
        format!("{}/kas.AccessService/PublicKey", self.0)
    }

    /// The host that the endpoint names, if it is plain `http://` to a host
    /// that is not this machine: the access token is not sent to it, nor is a
    /// public key fetched from it.
    ///
    /// The endpoint is read as a browser reads a URL, so that no spelling makes
    /// a remote host look local: tabs and line breaks are dropped, spaces and
    /// control characters around it are stripped, a backslash ends the host as
    /// a slash does, and the slashes after `http:` may be fewer or more than
    /// two.
    fn remote_host_over_plain_http(&self) -> Option<String> {
        let url: String = self
            .0
            .trim_matches(|c: char| c <= ' ')
            .chars()
            .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
            .collect();
        // A browser reads `http:host`, `http:/host` and `http:\\host` as it reads
        // `http://host`: any run of slashes and backslashes follows the scheme.
        let rest = match url.get(..5) {
            Some(scheme) if scheme.eq_ignore_ascii_case("http:") => &url[5..],
            _ => return None,
        };
        let authority = rest
            .trim_start_matches(['/', '\\'])
            .split(['/', '\\', '?', '#'])
            .next()
            .unwrap_or_default();
        // What precedes the last `@` is a user name and a password.
        let host_and_port = authority.rsplit('@').next().unwrap_or_default();
        let host = match host_and_port.strip_prefix('[') {
            // An IPv6 address. Without its closing bracket, it is not one.
            Some(inside) => inside.split_once(']').map_or("", |(address, _)| address),
            None => host_and_port.split(':').next().unwrap_or_default(),
        };
        let local = host.eq_ignore_ascii_case("localhost")
            || host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        (!local).then(|| host.to_owned())
    }
}

/// The bearer token that a KAS accepts, which the client sends with each
/// request, over `https://` or over plain `http://` to this machine (see
/// [`KasEndpoint`]). It is wiped from memory when dropped, and never shown by
/// `Debug`.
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
///
/// An `Authorization` header holds the access token, as plain text: the request
/// is the transport's from the moment that the client hands it over, and what
/// the transport does with its copies of the token, which wiping them is part
/// of, is the transport's to do. The request has no `==`, which would compare
/// the token byte by byte, and its `Debug` leaves out the values of the headers.
#[derive(Clone)]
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
/// A transport follows no redirect: it gives it back as the answer that it is,
/// or as an error. The client checks the [`KasEndpoint`] that the caller chose,
/// and would not see the address that a redirect leads to, which may be plain
/// `http://` to another machine.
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

/// The system's clock, in seconds since 1970. It is none when the clock is set
/// before 1970.
#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
fn system_clock() -> Option<u64> {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

/// `wasm32-unknown-unknown` has no clock, and `SystemTime::now` panics there:
/// the host gives the client one ([`OpenTdfClient::with_clock`]).
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
fn system_clock() -> Option<u64> {
    None
}

/// A [`KeyAccessClient`] for an OpenTDF platform's KAS.
///
/// It makes an RSA key pair when it first needs one, and uses it for every key
/// it asks for. The KAS wraps each key it releases for the public half.
///
/// It dates each request by the system's clock. A target that has none, such as
/// WebAssembly in a browser, gives the client another with
/// [`with_clock`](Self::with_clock), and without one the client sends nothing.
pub struct OpenTdfClient<T> {
    transport: T,
    endpoint: KasEndpoint,
    token: Option<AccessToken>,
    session: OnceLock<Result<SessionKey, String>>,
    clock: fn() -> Option<u64>,
}

impl<T: HttpTransport> OpenTdfClient<T> {
    /// A client that posts to `endpoint` with `token`, through `transport`.
    pub fn new(transport: T, endpoint: KasEndpoint, token: AccessToken) -> Self {
        Self::with(transport, endpoint, Some(token))
    }

    /// A client that sends no token: its requests carry no `Authorization`
    /// header. The endpoint is one that authenticates the caller by itself, as a
    /// relay does that holds the caller's session, and whose transport sends the
    /// session along. The rule on plain `http://` is the same as with a token
    /// ([`KasEndpoint`]).
    pub fn without_token(transport: T, endpoint: KasEndpoint) -> Self {
        Self::with(transport, endpoint, None)
    }

    fn with(transport: T, endpoint: KasEndpoint, token: Option<AccessToken>) -> Self {
        Self {
            transport,
            endpoint,
            token,
            session: OnceLock::new(),
            clock: system_clock,
        }
    }

    /// The same client, dating its requests by `clock`: the time in seconds
    /// since 1970, or none when there is no time to give.
    #[must_use]
    pub fn with_clock(mut self, clock: fn() -> Option<u64>) -> Self {
        self.clock = clock;
        self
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
        // Nothing is sent before this is settled, with a token or without.
        if let Some(host) = self.endpoint.remote_host_over_plain_http() {
            return Err(KasError::insecure_endpoint(host));
        }

        let session = self
            .session
            .get_or_init(SessionKey::generate)
            .as_ref()
            .map_err(|reason| KasError::protocol(reason.clone()))?;

        let issued_at = (self.clock)().ok_or_else(|| {
            KasError::protocol(
                "the client has no time to date its request by: the target has no clock, or \
                 its clock is set before 1970 (OpenTdfClient::with_clock gives the client one)",
            )
        })?;
        let body = rewrap::request_body(session, &request, issued_at)?;
        let mut headers = vec![
            ("Content-Type".into(), "application/json".into()),
            ("Connect-Protocol-Version".into(), "1".into()),
        ];
        if let Some(token) = &self.token {
            headers.push((
                "Authorization".into(),
                format!("Bearer {}", token.0.as_str()),
            ));
        }
        let http_request = HttpRequest {
            url: self.endpoint.rewrap_url(),
            headers,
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

/// A [`PublicKeyClient`] for an OpenTDF platform's KAS.
///
/// It posts to the endpoint that the caller gives, which may be a relay's, and
/// takes no token: the platform's call for the key is public. It refuses a
/// plain `http://` endpoint on another machine (as [`KasEndpoint`] says for the
/// token), where anyone on the path could replace the key.
pub struct OpenTdfPublicKeys<T> {
    transport: T,
    endpoint: KasEndpoint,
}

impl<T: HttpTransport> OpenTdfPublicKeys<T> {
    /// A client that asks `endpoint`, through `transport`.
    pub fn new(transport: T, endpoint: KasEndpoint) -> Self {
        Self {
            transport,
            endpoint,
        }
    }
}

impl<T> fmt::Debug for OpenTdfPublicKeys<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenTdfPublicKeys")
            .field("endpoint", &self.endpoint)
            .finish_non_exhaustive()
    }
}

impl<T: HttpTransport> PublicKeyClient for OpenTdfPublicKeys<T> {
    async fn public_key(&self, algorithm: KeyAlgorithm) -> Result<PublicKeyAnswer, KasError> {
        if let Some(host) = self.endpoint.remote_host_over_plain_http() {
            return Err(KasError::insecure_key_endpoint(host));
        }
        let request = HttpRequest {
            url: self.endpoint.public_key_url(),
            headers: vec![
                ("Content-Type".into(), "application/json".into()),
                ("Connect-Protocol-Version".into(), "1".into()),
            ],
            body: public_key::request_body(algorithm),
        };
        let response = self
            .transport
            .post(request)
            .await
            .map_err(|error| KasError::network(error.to_string()))?;
        public_key::read_response(&response)
    }
}
