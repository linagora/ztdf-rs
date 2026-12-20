//! `WrappingKey::fetch` and the OpenTDF client behind it, with a stand-in for
//! the platform's KAS behind the HTTP transport. The stand-in answers as the
//! platform v0.27.0 does (docs/interop-notes.md, K12): a certificate when the
//! KAS holds its key as one, a public key when it does not, and its words for
//! what it cannot give.

mod support;

use std::cell::RefCell;

use serde_json::{Value, json};
use support::{RsaKas, key_fixture};
use ztdf::opentdf::{
    HttpRequest, HttpResponse, HttpTransport, KasEndpoint, OpenTdfPublicKeys, TransportError,
};
use ztdf::{EncryptError, EncryptOptions, Error, KasError, KeyAlgorithm, Tdf, WrappingKey};

/// What the stand-in does when it is asked for a key.
enum Answer {
    /// Answer 200 with this key and this identifier.
    Key { pem: String, kid: &'static str },
    /// Answer 200 with this key and no identifier.
    KeyWithoutId { pem: String },
    /// Answer with this status and body.
    Status(u16, &'static str),
    /// Fail as a network does.
    Unreachable,
}

struct StandIn {
    answer: Answer,
    requests: RefCell<Vec<HttpRequest>>,
}

impl StandIn {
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

impl HttpTransport for &StandIn {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.requests.borrow_mut().push(request);
        match &self.answer {
            Answer::Key { pem, kid } => Ok(HttpResponse::new(
                200,
                serde_json::to_vec(&json!({"publicKey": pem, "kid": kid})).expect("JSON"),
            )),
            Answer::KeyWithoutId { pem } => Ok(HttpResponse::new(
                200,
                serde_json::to_vec(&json!({"publicKey": pem})).expect("JSON"),
            )),
            Answer::Status(status, body) => {
                Ok(HttpResponse::new(*status, body.as_bytes().to_vec()))
            }
            Answer::Unreachable => Err(TransportError::new("connection refused")),
        }
    }
}

fn header<'a>(request: &'a HttpRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

const RSA_2048: KeyAlgorithm = KeyAlgorithm::Rsa { bits: 2048 };
const RSA_4096: KeyAlgorithm = KeyAlgorithm::Rsa { bits: 4096 };
const EC_P256: KeyAlgorithm = KeyAlgorithm::EcSecp256r1;
const EC_P384: KeyAlgorithm = KeyAlgorithm::EcSecp384r1;

fn fetch(
    stand_in: &StandIn,
    endpoint: &str,
    algorithm: KeyAlgorithm,
) -> Result<WrappingKey, Error> {
    let client = OpenTdfPublicKeys::new(stand_in, KasEndpoint::new(endpoint));
    pollster::block_on(WrappingKey::fetch(&client, algorithm))
}

const RELAY: &str = "https://relay.example.test/api/opentdf/";

#[test]
fn asks_where_the_caller_says_and_reads_the_public_key_it_is_given() {
    let stand_in = StandIn::new(Answer::Key {
        pem: key_fixture("rsa-2048.pub.pem"),
        kid: "r1",
    });

    let key = fetch(&stand_in, RELAY, RSA_2048).expect("the key is fetched");

    assert_eq!(key.kid(), Some("r1"));
    assert_eq!(key.algorithm().to_string(), "rsa:2048");
    assert_eq!(
        key.fingerprint().to_string(),
        "0b7d8cfab33d9c650dcabf7a91be62bf77ef4eac1300be9283e8961fb8c0f4df"
    );

    let request = stand_in.only_request();
    assert_eq!(
        request.url,
        "https://relay.example.test/api/opentdf/kas.AccessService/PublicKey"
    );
    assert_eq!(header(&request, "Content-Type"), Some("application/json"));
    assert_eq!(header(&request, "Connect-Protocol-Version"), Some("1"));
    // The call is public: the key is not secret and nothing identifies the
    // caller.
    assert_eq!(header(&request, "Authorization"), None);
    let body: Value = serde_json::from_slice(&request.body).expect("JSON");
    assert_eq!(body, json!({"algorithm": "rsa:2048"}));
}

#[test]
fn reads_a_certificate_as_well_as_a_public_key() {
    let stand_in = StandIn::new(Answer::Key {
        pem: key_fixture("rsa-2048.crt.pem"),
        kid: "r1",
    });

    let key = fetch(&stand_in, RELAY, RSA_2048).expect("the key is fetched");

    assert_eq!(
        key.fingerprint().to_string(),
        "0b7d8cfab33d9c650dcabf7a91be62bf77ef4eac1300be9283e8961fb8c0f4df"
    );
}

#[test]
fn an_object_written_for_a_fetched_key_decrypts_through_the_kas_that_holds_it() {
    let kas = RsaKas::shared();
    let stand_in = StandIn::new(Answer::Key {
        pem: kas.public_key_pem(),
        kid: "r1",
    });

    let key = fetch(&stand_in, RELAY, RSA_2048).expect("the key is fetched");
    let options = EncryptOptions::new("https://kas.example.test/kas", &key);
    let tdf = Tdf::encrypt(b"hello, ztdf\n", &options).expect("the object is written");

    let plaintext = pollster::block_on(tdf.decrypt(kas)).expect("the object decrypts");
    assert_eq!(plaintext, b"hello, ztdf\n");
    assert_eq!(
        serde_json::to_value(tdf.manifest()).expect("JSON")["encryptionInformation"]["keyAccess"]
            [0]["kid"],
        "r1",
        "the object records the key's identifier as the KAS gave it"
    );
}

#[test]
fn a_kas_that_has_no_key_of_that_algorithm_refuses_with_its_reason() {
    let stand_in = StandIn::new(Answer::Status(
        404,
        r#"{"code":"not_found","message":"invalid config\nno default key for algorithm"}"#,
    ));

    match fetch(&stand_in, RELAY, RSA_4096) {
        Err(Error::Kas(KasError::Refused { reason })) => {
            assert!(reason.contains("not_found"), "{reason}");
            assert!(reason.contains("no default key"), "{reason}");
        }
        other => panic!("expected the KAS's refusal, got {other:?}"),
    }
    // What was asked for is the algorithm that the caller named.
    let body: Value = serde_json::from_slice(&stand_in.only_request().body).expect("JSON");
    assert_eq!(body, json!({"algorithm": "rsa:4096"}));
}

#[test]
fn a_kas_that_fails_inside_is_not_a_refusal() {
    // The platform answers a request that it cannot serve with HTTP 500 and
    // `internal`: `fmt` set to `jwk` is one on the platform of `ci/xtest`
    // (docs/interop-notes.md, K12). That is the KAS failing, not refusing.
    let stand_in = StandIn::new(Answer::Status(
        500,
        r#"{"code":"internal","message":"internal error"}"#,
    ));

    match fetch(&stand_in, RELAY, RSA_2048) {
        Err(Error::Kas(KasError::Network(message))) => {
            assert!(message.contains("internal"), "{message}")
        }
        other => panic!("expected a failure of the KAS, got {other:?}"),
    }
}

#[test]
fn reports_a_network_failure_apart_from_a_refusal() {
    let stand_in = StandIn::new(Answer::Unreachable);

    match fetch(&stand_in, RELAY, RSA_2048) {
        Err(Error::Kas(KasError::Network(message))) => {
            assert!(message.contains("connection refused"), "{message}")
        }
        other => panic!("expected a network failure, got {other:?}"),
    }
}

#[test]
fn an_answer_that_is_not_the_protocol_is_reported_as_such() {
    for body in [
        "<html>a proxy's error page</html>",
        "{}",
        r#"{"kid":"r1"}"#,
        r#"{"publicKey":"","kid":"r1"}"#,
    ] {
        let stand_in = StandIn::new(Answer::Status(200, body));

        match fetch(&stand_in, RELAY, RSA_2048) {
            Err(Error::Kas(KasError::Protocol(_))) => {}
            other => panic!("{body}: expected an answer that is not valid, got {other:?}"),
        }
    }
}

#[test]
fn an_answer_that_holds_no_readable_key_is_an_invalid_key() {
    let stand_in = StandIn::new(Answer::Key {
        pem: "not a key".into(),
        kid: "r1",
    });

    match fetch(&stand_in, RELAY, RSA_2048) {
        Err(Error::Encrypt(EncryptError::InvalidKey(_))) => {}
        other => panic!("expected an invalid key, got {other:?}"),
    }
}

#[test]
fn a_key_of_another_algorithm_than_the_one_asked_for_is_refused() {
    // (the key of the fixture, the algorithm asked for, the one that it is)
    for (name, asked, answered) in [
        ("rsa-4096.pub.pem", RSA_2048, "rsa:4096"),
        ("rsa-3072.pub.pem", RSA_2048, "rsa:3072"),
        ("rsa-2048.pub.pem", RSA_4096, "rsa:2048"),
        ("ec-p256.pub.pem", EC_P384, "ec:secp256r1"),
        ("ec-p384.pub.pem", EC_P256, "ec:secp384r1"),
        ("rsa-2048.pub.pem", EC_P256, "rsa:2048"),
        ("ec-p256.pub.pem", RSA_2048, "ec:secp256r1"),
    ] {
        let stand_in = StandIn::new(Answer::Key {
            pem: key_fixture(name),
            kid: "k1",
        });

        match fetch(&stand_in, RELAY, asked) {
            Err(Error::Encrypt(EncryptError::InvalidKey(reason))) => {
                assert!(reason.contains(&asked.to_string()), "{reason}");
                assert!(reason.contains(answered), "{reason}");
            }
            other => panic!("{name} for {asked}: expected the key to be refused, got {other:?}"),
        }
    }
}

#[test]
fn a_key_that_the_kas_gives_no_identifier_for_is_not_written_for() {
    // The platform always names its keys. A KAS that does not gives a key that
    // can be read, and no object is written for it: an object records which key
    // wrapped its key (docs/interop-notes.md, O21).
    let stand_in = StandIn::new(Answer::KeyWithoutId {
        pem: key_fixture("rsa-2048.pub.pem"),
    });

    let key = fetch(&stand_in, RELAY, RSA_2048).expect("the key is fetched");

    assert_eq!(key.kid(), None);
    let options = EncryptOptions::new("https://kas.example.test/kas", &key);
    match Tdf::encrypt(b"x", &options) {
        Err(Error::Encrypt(EncryptError::MissingKeyId)) => {}
        other => panic!("expected the key without an identifier to be refused, got {other:?}"),
    }
}

#[test]
fn an_algorithm_is_written_and_read_as_the_kas_names_it() {
    for (name, algorithm) in [
        ("rsa:2048", RSA_2048),
        ("rsa:4096", RSA_4096),
        ("ec:secp256r1", EC_P256),
        ("ec:secp384r1", EC_P384),
    ] {
        assert_eq!(algorithm.to_string(), name);
        assert_eq!(
            name.parse::<KeyAlgorithm>().expect("an algorithm"),
            algorithm
        );
    }
    for name in [
        "",
        "rsa",
        "rsa:",
        "rsa:+2048",
        "rsa:20 48",
        "RSA:2048",
        "aes:256",
        "ec:",
        "ec:secp521r1",
    ] {
        assert!(
            matches!(
                name.parse::<KeyAlgorithm>(),
                Err(EncryptError::InvalidOption(_))
            ),
            "{name:?} is not the name of an algorithm"
        );
    }
}

#[test]
fn does_not_fetch_a_key_over_plain_http_from_a_remote_host() {
    // The key that an object is wrapped for must not be one that anyone on the
    // path could have replaced. Each of these is plain http to a host other
    // than this machine, however it is spelled (the same reading as the token's
    // endpoint, tests/opentdf.rs).
    for endpoint in [
        "http://kas.example.test",
        "http://kas.example.test:8080/api/opentdf",
        "HTTP://KAS.EXAMPLE.TEST/",
        "http://10.0.0.1:8080",
        "http://[2001:db8::1]:8080",
        "http://localhost.example.test",
        "http://127.0.0.1.example.test",
        "http://kas.example.test\\@localhost/",
        "http:kas.example.test",
        " http://kas.example.test",
        "http://",
    ] {
        let stand_in = StandIn::new(Answer::Key {
            pem: key_fixture("rsa-2048.pub.pem"),
            kid: "r1",
        });

        match fetch(&stand_in, endpoint, RSA_2048) {
            Err(Error::Kas(error @ KasError::InsecureKeyEndpoint { .. })) => {
                assert!(error.to_string().contains("https"), "{endpoint}: {error}")
            }
            other => panic!("{endpoint}: expected the fetch to be refused, got {other:?}"),
        }
        assert!(
            stand_in.requests.borrow().is_empty(),
            "{endpoint}: a request was sent"
        );
    }
}

#[test]
fn fetches_a_key_over_https_or_plain_http_to_the_local_machine() {
    for (endpoint, url) in [
        (
            "https://kas.example.test/api/opentdf",
            "https://kas.example.test/api/opentdf/kas.AccessService/PublicKey",
        ),
        (
            "http://localhost:28080",
            "http://localhost:28080/kas.AccessService/PublicKey",
        ),
        (
            "http://127.0.0.1:8080/",
            "http://127.0.0.1:8080/kas.AccessService/PublicKey",
        ),
        (
            "http://[::1]:8080",
            "http://[::1]:8080/kas.AccessService/PublicKey",
        ),
    ] {
        let stand_in = StandIn::new(Answer::Key {
            pem: key_fixture("rsa-2048.pub.pem"),
            kid: "r1",
        });

        fetch(&stand_in, endpoint, RSA_2048).expect("the key is fetched");

        assert_eq!(stand_in.only_request().url, url);
    }
}

#[test]
fn fetches_an_elliptic_curve_key_as_a_public_key_or_as_a_certificate() {
    // The platform answers an elliptic curve key as it holds it (docs/interop-notes.md,
    // K12): a public key on a file keyring, a certificate where keys are registered
    // from certificates.
    for (name, algorithm) in [
        ("ec-p256.pub.pem", EC_P256),
        ("ec-p256.crt.pem", EC_P256),
        ("ec-p384.pub.pem", EC_P384),
        ("ec-p384.crt.pem", EC_P384),
    ] {
        let stand_in = StandIn::new(Answer::Key {
            pem: key_fixture(name),
            kid: "e1",
        });

        let key = fetch(&stand_in, RELAY, algorithm).expect("the key is fetched");

        assert_eq!(key.algorithm(), algorithm, "{name}");
        assert_eq!(key.kid(), Some("e1"));
        let body: Value = serde_json::from_slice(&stand_in.only_request().body).expect("JSON");
        assert_eq!(body, json!({"algorithm": algorithm.to_string()}));
    }
}
