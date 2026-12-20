//! `OpenTdfClient` with a stand-in for the platform's KAS behind the HTTP
//! transport. The stand-in answers as the platform v0.27.0 does, as
//! docs/interop-notes.md records, and refuses a request that the platform
//! would refuse.

mod support;

use std::cell::RefCell;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use hmac::{Hmac, KeyInit, Mac};
use rsa::pkcs8::DecodePublicKey;
use serde_json::{Value, json};
use sha1::Sha1;
use sha2::Sha256;
use support::{content_key_for, fixture, manifest_of};
use ztdf::opentdf::{
    AccessToken, HttpRequest, HttpResponse, HttpTransport, KasEndpoint, OpenTdfClient,
    TransportError,
};
use ztdf::{Error, KasError, Tdf};

/// What the stand-in does when it is asked for a key.
enum Answer {
    /// What the platform does: check the request, and release the key.
    Release,
    /// Refuse the key, as the platform does when the caller lacks an attribute.
    Refuse(&'static str),
    /// Answer with this status and body.
    Status(u16, &'static str),
    /// Fail as a network does.
    Unreachable,
}

struct FakeKas {
    answer: Answer,
    requests: RefCell<Vec<HttpRequest>>,
}

impl FakeKas {
    fn new(answer: Answer) -> Self {
        Self {
            answer,
            requests: RefCell::new(Vec::new()),
        }
    }

    fn only_request(&self) -> HttpRequest {
        let requests = self.requests.borrow();
        assert_eq!(requests.len(), 1, "one request was expected");
        requests[0].clone()
    }
}

impl HttpTransport for &FakeKas {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.requests.borrow_mut().push(request.clone());
        match &self.answer {
            Answer::Release => Ok(release(&request)),
            Answer::Refuse(reason) => Ok(json_response(
                200,
                &json!({"responses": [{"policyId": "policy", "results": [{
                    "metadata": {"X-Required-Obligations": []},
                    "keyAccessObjectId": "kao-0",
                    "status": "fail",
                    "error": reason,
                }]}]}),
            )),
            Answer::Status(status, body) => {
                Ok(HttpResponse::new(*status, body.as_bytes().to_vec()))
            }
            Answer::Unreachable => Err(TransportError::new("connection refused")),
        }
    }
}

fn json_response(status: u16, body: &Value) -> HttpResponse {
    HttpResponse::new(status, serde_json::to_vec(body).expect("JSON"))
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

fn base64url_json(part: &str) -> Value {
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).expect("base64url")).expect("JSON")
}

/// The claims of the signed token that the one request of the stand-in carries.
fn sent_claims(kas: &FakeKas) -> Value {
    let body: Value = serde_json::from_slice(&kas.only_request().body).expect("JSON");
    base64url_json(
        body["signedRequestToken"]
            .as_str()
            .expect("a token")
            .split('.')
            .nth(1)
            .expect("claims"),
    )
}

/// The key access object that the one request of the stand-in carries, as the
/// client sent it: in the claims of the signed token, in the request body.
fn sent_key_access(kas: &FakeKas) -> Value {
    let claims = sent_claims(kas);
    let request_body: Value =
        serde_json::from_str(claims["requestBody"].as_str().expect("a body")).expect("JSON");
    request_body["requests"][0]["keyAccessObjects"][0]["keyAccessObject"].clone()
}

/// The platform's answer to a request that is well formed.
fn release(request: &HttpRequest) -> HttpResponse {
    let body: Value = serde_json::from_slice(&request.body).expect("the body is JSON");
    let token = body["signedRequestToken"].as_str().expect("a signed token");
    let parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "the token is a JWT");
    assert_eq!(
        base64url_json(parts[0]),
        json!({"alg": "RS256", "typ": "JWT"})
    );
    let claims = base64url_json(parts[1]);
    let request_body: Value =
        serde_json::from_str(claims["requestBody"].as_str().expect("a request body"))
            .expect("the request body is JSON");

    // The platform does not check the signature, but a KAS that enforces DPoP
    // will: it is made with the key whose public half the request carries.
    let client_key = rsa::PublicKey::from_public_key_pem(
        request_body["clientPublicKey"]
            .as_str()
            .expect("a public key"),
    )
    .expect("the client's public key is a PEM public key");
    let signature = URL_SAFE_NO_PAD.decode(parts[2]).expect("base64url");
    client_key
        .pkcs1v15_verify::<Sha256>(format!("{}.{}", parts[0], parts[1]).as_bytes(), &signature)
        .expect("the token is signed with the key of the request");
    assert!(claims["exp"].as_u64().expect("exp") > claims["iat"].as_u64().expect("iat"));

    let policy_request = &request_body["requests"][0];
    let policy = policy_request["policy"]["body"].as_str().expect("a policy");
    let object = &policy_request["keyAccessObjects"][0];
    let key_access = &object["keyAccessObject"];

    // The platform wants the ephemeral key of an object that was wrapped for an
    // elliptic curve key, to make the agreement with its own (docs/interop-notes.md,
    // K14), and the identifier of its key.
    if key_access["type"] == "ec-wrapped"
        && (key_access["ephemeralPublicKey"]
            .as_str()
            .is_none_or(str::is_empty)
            || key_access["kid"].as_str().is_none_or(str::is_empty))
    {
        return refused(
            "invalid_argument: request error\nrpc error: code = InvalidArgument desc = invalid ephemeral public key",
        );
    }

    // The KAS holds the content key of each fixture. A key access object that
    // no fixture has is one that it cannot unwrap.
    let Some(key) = content_key_for(key_access["wrappedKey"].as_str().expect("a wrapped key"))
    else {
        return refused(
            "invalid_argument: request error\nrpc error: code = InvalidArgument desc = bad request",
        );
    };

    // The platform checks the binding of the policy to the key before it
    // releases the key.
    let mut mac = Hmac::<Sha256>::new_from_slice(&key).expect("a key");
    mac.update(policy.as_bytes());
    let digits: String = mac
        .finalize()
        .into_bytes()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let binding = STANDARD
        .decode(
            key_access["policyBinding"]["hash"]
                .as_str()
                .expect("a binding"),
        )
        .expect("base64");
    if binding != digits.as_bytes() {
        return refused(
            "invalid_argument: request error\nrpc error: code = InvalidArgument desc = bad request",
        );
    }

    let for_client = client_key
        .oaep_encrypt::<Sha1>(&key)
        .expect("the key fits the client's");
    json_response(
        200,
        &json!({"responses": [{"policyId": policy_request["policy"]["id"], "results": [{
            "metadata": {"X-Required-Obligations": []},
            "keyAccessObjectId": object["keyAccessObjectId"],
            "status": "permit",
            "kasWrappedKey": STANDARD.encode(for_client),
        }]}]}),
    )
}

fn refused(reason: &str) -> HttpResponse {
    json_response(
        200,
        &json!({"responses": [{"policyId": "policy", "results": [{
            "keyAccessObjectId": "kao-0", "status": "fail", "error": reason,
        }]}]}),
    )
}

fn client(kas: &FakeKas) -> OpenTdfClient<&FakeKas> {
    OpenTdfClient::new(
        kas,
        KasEndpoint::new("https://relay.example.test/api/opentdf/"),
        AccessToken::new("a-bearer-token"),
    )
}

fn decrypt(kas: &FakeKas) -> Result<Vec<u8>, Error> {
    let tdf = Tdf::parse(&fixture("hello.tdf")).expect("the object parses");
    pollster::block_on(tdf.decrypt(&client(kas)))
}

fn decrypt_at(kas: &FakeKas, endpoint: &str) -> Result<Vec<u8>, Error> {
    let tdf = Tdf::parse(&fixture("hello.tdf")).expect("the object parses");
    let client = OpenTdfClient::new(
        kas,
        KasEndpoint::new(endpoint),
        AccessToken::new("a-bearer-token"),
    );
    pollster::block_on(tdf.decrypt(&client))
}

#[test]
fn decrypts_through_the_endpoint_the_caller_gave() {
    let kas = FakeKas::new(Answer::Release);

    assert_eq!(
        decrypt(&kas).expect("the object decrypts"),
        b"hello, ztdf\n"
    );

    let request = kas.only_request();
    // The object says its KAS is at http://localhost:28080/kas. The key request
    // goes where the caller said, whatever the object says.
    assert_eq!(
        request.url,
        "https://relay.example.test/api/opentdf/kas.AccessService/Rewrap"
    );
    assert_eq!(
        header(&request, "Authorization"),
        Some("Bearer a-bearer-token")
    );
    assert_eq!(header(&request, "Content-Type"), Some("application/json"));
    assert_eq!(header(&request, "Connect-Protocol-Version"), Some("1"));
    // The KAS still learns which address the object keeps for it.
    assert_eq!(sent_key_access(&kas)["url"], "http://localhost:28080/kas");
}

#[test]
fn asks_for_the_key_of_an_elliptic_curve_object_with_its_ephemeral_key() {
    // docs/interop-notes.md, K13 and K14: the request for an object that was
    // wrapped for an elliptic curve key holds the key access object as it is,
    // its type, its key's identifier and its ephemeral key included. The
    // platform answers for it as for an RSA one, wrapped for the client's key.
    let kas = FakeKas::new(Answer::Release);
    let tdf = Tdf::parse(&fixture("hello-ec.tdf")).expect("the object parses");
    let client = client(&kas);

    let plaintext = pollster::block_on(tdf.decrypt(&client)).expect("the object decrypts");

    assert_eq!(plaintext, b"hello, ztdf\n");
    let sent = sent_key_access(&kas);
    let written = &manifest_of("hello-ec.tdf")["encryptionInformation"]["keyAccess"][0];
    assert_eq!(sent["type"], "ec-wrapped");
    assert_eq!(sent["kid"], written["kid"]);
    assert_eq!(sent["ephemeralPublicKey"], written["ephemeralPublicKey"]);
}

#[test]
fn sends_no_ephemeral_key_for_an_rsa_object() {
    let kas = FakeKas::new(Answer::Release);

    decrypt(&kas).expect("the object decrypts");

    assert_eq!(sent_key_access(&kas).get("ephemeralPublicKey"), None);
}

#[test]
fn reports_a_refusal_with_the_reason_the_kas_gave() {
    let reason =
        "permission_denied: request error\nrpc error: code = PermissionDenied desc = forbidden";
    let kas = FakeKas::new(Answer::Refuse(reason));

    match decrypt(&kas) {
        Err(Error::Kas(KasError::Refused { reason: found })) => assert_eq!(found, reason),
        other => panic!("expected the KAS's refusal, got {other:?}"),
    }
}

#[test]
fn reports_an_unauthenticated_caller_as_a_refusal() {
    let kas = FakeKas::new(Answer::Status(
        401,
        r#"{"code":"unauthenticated","message":"unauthenticated"}"#,
    ));

    match decrypt(&kas) {
        Err(Error::Kas(KasError::Refused { reason })) => {
            assert!(reason.contains("unauthenticated"), "{reason}")
        }
        other => panic!("expected the KAS's refusal, got {other:?}"),
    }
}

#[test]
fn reports_a_network_failure_apart_from_a_refusal() {
    let kas = FakeKas::new(Answer::Unreachable);

    match decrypt(&kas) {
        Err(Error::Kas(KasError::Network(message))) => {
            assert!(message.contains("connection refused"), "{message}")
        }
        other => panic!("expected a network failure, got {other:?}"),
    }
}

#[test]
fn reports_a_redirect_as_one_that_is_not_followed() {
    // What a transport hands over that follows no redirect. It is no refusal:
    // the KAS has not answered.
    let kas = FakeKas::new(Answer::Status(307, ""));

    match decrypt(&kas) {
        Err(Error::Kas(KasError::Network(message))) => assert_eq!(
            message,
            "HTTP status 307, a redirect, which is not followed"
        ),
        other => panic!("expected a network failure, got {other:?}"),
    }
}

#[test]
fn reports_an_answer_that_is_not_the_protocol() {
    let kas = FakeKas::new(Answer::Status(200, "<html>a proxy's error page</html>"));

    match decrypt(&kas) {
        Err(Error::Kas(KasError::Protocol(_))) => {}
        other => panic!("expected an answer that is not valid, got {other:?}"),
    }
}

#[test]
fn does_not_send_the_token_over_plain_http_to_a_remote_host() {
    // Each of these is read as plain http to a host other than the local
    // machine, by a URL parser or by a browser, whatever it looks like.
    for endpoint in [
        "http://kas.example.test",
        "http://kas.example.test:8080/api/opentdf",
        "HTTP://KAS.EXAMPLE.TEST/",
        "http://10.0.0.1:8080",
        "http://[2001:db8::1]:8080",
        "http://localhost.example.test",
        "http://127.0.0.1.example.test",
        "http://localhost@kas.example.test",
        "http://localhost:80@kas.example.test/",
        "http://kas.example.test\\@localhost/",
        "http://kas.example.test#@localhost/",
        "http://kas.example.test?@localhost/",
        "http:kas.example.test",
        "http:/kas.example.test",
        "http:///kas.example.test",
        "http:\\\\kas.example.test",
        " http://kas.example.test",
        "\u{1}http://kas.example.test",
        "http://kas.example.test\u{1f}",
        "ht\ttp://kas.example.test",
        "http://[::1",
        "http://",
    ] {
        let kas = FakeKas::new(Answer::Release);

        match decrypt_at(&kas, endpoint) {
            Err(Error::Kas(error @ KasError::InsecureEndpoint { .. })) => {
                assert!(error.to_string().contains("https"), "{endpoint}: {error}")
            }
            other => panic!("{endpoint}: expected the token to be held back, got {other:?}"),
        }
        assert!(
            kas.requests.borrow().is_empty(),
            "{endpoint}: the token was sent"
        );
    }
}

#[test]
fn sends_the_token_over_https_or_plain_http_to_the_local_machine() {
    for (endpoint, rewrap_url) in [
        (
            "https://kas.example.test/api/opentdf",
            "https://kas.example.test/api/opentdf/kas.AccessService/Rewrap",
        ),
        (
            "http://localhost:28080",
            "http://localhost:28080/kas.AccessService/Rewrap",
        ),
        (
            "HTTP://LOCALHOST",
            "HTTP://LOCALHOST/kas.AccessService/Rewrap",
        ),
        (
            "http://127.0.0.1:8080/api/opentdf/",
            "http://127.0.0.1:8080/api/opentdf/kas.AccessService/Rewrap",
        ),
        (
            "http://[::1]:8080",
            "http://[::1]:8080/kas.AccessService/Rewrap",
        ),
    ] {
        let kas = FakeKas::new(Answer::Release);

        assert_eq!(
            decrypt_at(&kas, endpoint).expect("the object decrypts"),
            b"hello, ztdf\n",
            "{endpoint}"
        );
        assert_eq!(kas.only_request().url, rewrap_url);
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is set after 1970")
        .as_secs()
}

#[test]
fn dates_the_request_by_the_system_clock_unless_the_caller_gives_one() {
    let kas = FakeKas::new(Answer::Release);
    let before = now();

    decrypt(&kas).expect("the object decrypts");

    let claims = sent_claims(&kas);
    let issued = claims["iat"].as_u64().expect("a time of issue");
    assert!((before..=now()).contains(&issued), "issued at {issued}");
    assert_eq!(claims["exp"].as_u64(), Some(issued + 60));
}

#[test]
fn dates_the_request_by_the_clock_that_the_caller_gives() {
    // A target that has no system clock, WebAssembly in a browser, has the host
    // give the client the time.
    let kas = FakeKas::new(Answer::Release);
    let tdf = Tdf::parse(&fixture("hello.tdf")).expect("the object parses");
    let client = client(&kas).with_clock(|| Some(1_700_000_000));

    pollster::block_on(tdf.decrypt(&client)).expect("the object decrypts");

    let claims = sent_claims(&kas);
    assert_eq!(claims["iat"], 1_700_000_000);
    assert_eq!(claims["exp"], 1_700_000_060);
}

#[test]
fn sends_nothing_when_the_clock_gives_no_time() {
    let kas = FakeKas::new(Answer::Release);
    let tdf = Tdf::parse(&fixture("hello.tdf")).expect("the object parses");
    let client = client(&kas).with_clock(|| None);

    match pollster::block_on(tdf.decrypt(&client)) {
        Err(Error::Kas(KasError::Protocol(message))) => {
            assert!(message.contains("clock"), "{message}")
        }
        other => panic!("expected an error that names the clock, got {other:?}"),
    }
    assert!(kas.requests.borrow().is_empty(), "a request was sent");
}

/// A client that has no token to send, as one behind a relay that holds the
/// caller's session and adds the token itself.
fn decrypt_without_token_at(kas: &FakeKas, endpoint: &str) -> Result<Vec<u8>, Error> {
    let tdf = Tdf::parse(&fixture("hello.tdf")).expect("the object parses");
    let client = OpenTdfClient::without_token(kas, KasEndpoint::new(endpoint));
    pollster::block_on(tdf.decrypt(&client))
}

#[test]
fn sends_no_authorization_header_without_a_token() {
    let kas = FakeKas::new(Answer::Release);

    assert_eq!(
        decrypt_without_token_at(&kas, "https://relay.example.test/api/opentdf")
            .expect("the object decrypts"),
        b"hello, ztdf\n"
    );

    let request = kas.only_request();
    assert_eq!(header(&request, "Authorization"), None);
    assert_eq!(header(&request, "Content-Type"), Some("application/json"));
    assert_eq!(header(&request, "Connect-Protocol-Version"), Some("1"));
    assert_eq!(request.headers.len(), 2, "{:?}", request.headers);
}

#[test]
fn holds_a_request_without_a_token_back_from_plain_http_to_a_remote_host() {
    // What the client sends in the token's place, a session cookie that its
    // transport adds, and the key that the KAS releases are as much to protect.
    for endpoint in [
        "http://kas.example.test",
        "http://10.0.0.1:8080/api/opentdf",
        "http://[2001:db8::1]:8080",
        "http://localhost.example.test",
    ] {
        let kas = FakeKas::new(Answer::Release);

        match decrypt_without_token_at(&kas, endpoint) {
            Err(Error::Kas(error @ KasError::InsecureEndpoint { .. })) => {
                assert!(error.to_string().contains("https"), "{endpoint}: {error}")
            }
            other => panic!("{endpoint}: expected the request to be held back, got {other:?}"),
        }
        assert!(
            kas.requests.borrow().is_empty(),
            "{endpoint}: a request was sent"
        );
    }
}

#[test]
fn sends_a_request_without_a_token_over_plain_http_to_the_local_machine() {
    let kas = FakeKas::new(Answer::Release);

    assert_eq!(
        decrypt_without_token_at(&kas, "http://localhost:28080").expect("the object decrypts"),
        b"hello, ztdf\n"
    );

    assert_eq!(header(&kas.only_request(), "Authorization"), None);
}
