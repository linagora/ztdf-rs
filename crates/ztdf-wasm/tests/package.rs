//! The exports of the package, `encrypt` and `decrypt`, as a caller of the
//! package calls them: with a stand-in for the KAS behind the `fetch` that the
//! caller gives, and so with no network. The file runs in Node.js, in a
//! headless browser and in a worker alike (docs/wasm-package.md says how), to
//! see what differs from one engine to the next: `fetch`, the arrays, the
//! random source of `crypto`.
//!
//! The stand-in is `standin-kas.js`: a second implementation of the platform's
//! protocol, in WebCrypto.
#![cfg(target_arch = "wasm32")]

use std::cell::RefCell;
use std::io::Write as _;
use std::rc::Rc;

use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
use rawzip::{CompressionMethod, ZipArchiveWriter};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use wasm_bindgen_test::wasm_bindgen_test;
use ztdf::{KeyAccessType, Tdf};
use ztdf_wasm::{decrypt, encrypt};

#[wasm_bindgen(module = "/tests/standin-kas.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = makeKas)]
    async fn make_kas(options: &JsValue) -> Result<JsValue, JsValue>;
    fn answering(status: u16, text: &str) -> Function;
    fn failing(message: &str) -> Function;
    #[wasm_bindgen(js_name = hangingFetch)]
    fn hanging_fetch(obeys: bool) -> JsValue;
    #[wasm_bindgen(js_name = abortedSignal)]
    fn aborted_signal() -> JsValue;
    #[wasm_bindgen(js_name = abortController)]
    fn abort_controller() -> JsValue;
    fn within(ms: u32, promise: Promise) -> Promise;
}

/// A JavaScript object of these fields, as a caller writes an options object.
fn object(fields: &[(&str, JsValue)]) -> JsValue {
    let object = Object::new();
    for (name, value) in fields {
        Reflect::set(&object, &(*name).into(), value).expect("a field is set");
    }
    object.into()
}

fn field(value: &JsValue, name: &str) -> JsValue {
    Reflect::get(value, &name.into()).expect("a field is read")
}

/// Bytes as a caller hands them over: a `Uint8Array`.
fn bytes(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

/// What a call gave: the bytes that its promise resolved to, or the error that
/// it rejected with.
async fn settled(promise: Promise) -> Result<Vec<u8>, JsValue> {
    JsFuture::from(promise)
        .await
        .map(|value| Uint8Array::new(&value).to_vec())
}

/// An object of `crates/ztdf/tests/fixtures`, with the payload key of it in
/// hexadecimal digits, and the plaintext that it holds.
struct Fixture {
    name: &'static str,
    object: &'static [u8],
    key: &'static str,
    /// What the object holds, but for `two-segments.tdf`'s, which
    /// `two_segments_plaintext` makes.
    plaintext: Option<&'static [u8]>,
}

const HELLO: &[u8] = b"hello, ztdf\n";
const HELLO_OBJECT: &[u8] = include_bytes!("../../ztdf/tests/fixtures/hello.tdf");
const HELLO_KEY: &str = include_str!("../../ztdf/tests/fixtures/hello.key");
const FIXTURES: [Fixture; 6] = [
    Fixture {
        name: "hello.tdf, which otdfctl wrote",
        object: HELLO_OBJECT,
        key: HELLO_KEY,
        plaintext: Some(HELLO),
    },
    Fixture {
        name: "hello-ec.tdf, wrapped for an elliptic curve key",
        object: include_bytes!("../../ztdf/tests/fixtures/hello-ec.tdf"),
        key: include_str!("../../ztdf/tests/fixtures/hello-ec.key"),
        plaintext: Some(HELLO),
    },
    Fixture {
        name: "empty.tdf, of no bytes",
        object: include_bytes!("../../ztdf/tests/fixtures/empty.tdf"),
        key: include_str!("../../ztdf/tests/fixtures/empty.key"),
        plaintext: Some(b""),
    },
    Fixture {
        name: "java-sdk.tdf, which the Java SDK wrote",
        object: include_bytes!("../../ztdf/tests/fixtures/java-sdk.tdf"),
        key: include_str!("../../ztdf/tests/fixtures/java-sdk.key"),
        plaintext: Some(HELLO),
    },
    Fixture {
        name: "js-sdk.tdf, which the JavaScript SDK wrote",
        object: include_bytes!("../../ztdf/tests/fixtures/js-sdk.tdf"),
        key: include_str!("../../ztdf/tests/fixtures/js-sdk.key"),
        plaintext: Some(HELLO),
    },
    Fixture {
        name: "two-segments.tdf, of two segments",
        object: include_bytes!("../../ztdf/tests/fixtures/two-segments.tdf"),
        key: include_str!("../../ztdf/tests/fixtures/two-segments.key"),
        plaintext: None,
    },
];

/// The plaintext of `two-segments.tdf`: a line repeated up to one byte more
/// than the 2 MiB of a segment.
fn two_segments_plaintext() -> Vec<u8> {
    b"ztdf fixture line\n"
        .iter()
        .copied()
        .cycle()
        .take(2 * 1024 * 1024 + 1)
        .collect()
}

/// A stand-in that holds the payload key of the fixture `hello.tdf`.
async fn hello_kas() -> JsValue {
    make_kas(&object(&[("contentKey", HELLO_KEY.trim().into())]))
        .await
        .expect("the stand-in starts")
}

/// The options of a call to `decrypt` through this stand-in, as a caller of a
/// relay writes them, with `more` besides.
fn options_with(kas: &JsValue, more: &[(&str, JsValue)]) -> JsValue {
    let mut fields = vec![
        (
            "kasEndpoint",
            JsValue::from("https://relay.example.test/api/opentdf/"),
        ),
        ("token", "secret-token".into()),
        ("fetch", field(kas, "fetch")),
    ];
    fields.retain(|(name, _)| !more.iter().any(|(other, _)| other == name));
    fields.extend(more.iter().map(|(name, value)| (*name, value.clone())));
    object(&fields)
}

/// The requests that the stand-in was asked, as `{ url, init }`.
fn requests(kas: &JsValue) -> Vec<JsValue> {
    js_sys::Array::from(&field(kas, "requests")).to_vec()
}

fn header(request: &JsValue, name: &str) -> Option<String> {
    field(&field(&field(request, "init"), "headers"), name).as_string()
}

/// The error that a call rejected with: a `ZtdfError`, with this code.
fn assert_failure(error: &JsValue, code: &str) {
    assert_eq!(
        field(error, "name").as_string().as_deref(),
        Some("ZtdfError"),
        "{error:?}"
    );
    assert_eq!(
        field(error, "code").as_string().as_deref(),
        Some(code),
        "{error:?}"
    );
}

#[wasm_bindgen_test]
async fn decrypts_the_objects_that_the_sdks_write() {
    for fixture in FIXTURES {
        let name = fixture.name;
        let kas = make_kas(&object(&[("contentKey", fixture.key.trim().into())]))
            .await
            .expect("the stand-in starts");

        let opened = settled(decrypt(bytes(fixture.object), options_with(&kas, &[])))
            .await
            .unwrap_or_else(|error| panic!("{name}: {error:?}"));

        let expected = fixture
            .plaintext
            .map_or_else(two_segments_plaintext, <[u8]>::to_vec);
        assert!(
            opened == expected,
            "{name}: the plaintext is not the one that was sealed"
        );
    }
}

#[wasm_bindgen_test]
async fn asks_the_endpoint_that_the_caller_gives_with_the_token_that_the_caller_gives() {
    let kas = hello_kas().await;

    settled(decrypt(bytes(HELLO_OBJECT), options_with(&kas, &[])))
        .await
        .expect("the object decrypts");

    let requests = requests(&kas);
    assert_eq!(requests.len(), 1);
    // The object says that its KAS is at http://localhost:28080/kas: the request
    // goes where the caller said.
    assert_eq!(
        field(&requests[0], "url").as_string().as_deref(),
        Some("https://relay.example.test/api/opentdf/kas.AccessService/Rewrap")
    );
    assert_eq!(
        header(&requests[0], "Authorization").as_deref(),
        Some("Bearer secret-token")
    );
    assert_eq!(
        header(&requests[0], "Content-Type").as_deref(),
        Some("application/json")
    );
    // The package leaves the credentials of the request to the caller's fetch.
    assert!(field(&field(&requests[0], "init"), "credentials").is_undefined());
    // A redirect would lead to an address that the package has not checked.
    assert_eq!(
        field(&field(&requests[0], "init"), "redirect")
            .as_string()
            .as_deref(),
        Some("error")
    );
}

type TokenFunction = Closure<dyn FnMut(String) -> Promise>;

/// A function that gives the token of the stand-in, and the addresses that it
/// is asked the token of.
fn token_function() -> (TokenFunction, Rc<RefCell<Vec<String>>>) {
    let asked = Rc::new(RefCell::new(Vec::new()));
    let token = {
        let asked = asked.clone();
        Closure::new(move |kas_url| {
            asked.borrow_mut().push(kas_url);
            Promise::resolve(&JsValue::from_str("secret-token"))
        })
    };
    (token, asked)
}

#[wasm_bindgen_test]
async fn asks_a_token_function_for_the_token_of_the_kas_that_the_object_names() {
    let kas = hello_kas().await;
    let (token, asked) = token_function();

    settled(decrypt(
        bytes(HELLO_OBJECT),
        options_with(&kas, &[("token", token.as_ref().clone())]),
    ))
    .await
    .expect("the object decrypts");

    assert_eq!(*asked.borrow(), ["http://localhost:28080/kas"]);
    assert_eq!(
        header(&requests(&kas)[0], "Authorization").as_deref(),
        Some("Bearer secret-token")
    );
}

#[wasm_bindgen_test]
async fn sends_no_authorization_without_a_token() {
    // A relay that keeps the caller's session asks for no token. The stand-in
    // that stands for it takes a request that has none.
    let kas = make_kas(&object(&[
        ("contentKey", HELLO_KEY.trim().into()),
        ("token", JsValue::NULL),
    ]))
    .await
    .expect("the stand-in starts");

    let opened = settled(decrypt(
        bytes(HELLO_OBJECT),
        options_with(&kas, &[("token", JsValue::UNDEFINED)]),
    ))
    .await
    .expect("the object decrypts");

    assert_eq!(opened, HELLO);
    let requests = requests(&kas);
    assert_eq!(requests.len(), 1);
    assert_eq!(header(&requests[0], "Authorization"), None);
}

#[wasm_bindgen_test]
async fn leaves_what_the_token_function_throws_to_the_caller() {
    let kas = hello_kas().await;
    let token = TokenFunction::new(|_| Promise::reject(&JsValue::from_str("the login failed")));

    let error = settled(decrypt(
        bytes(HELLO_OBJECT),
        options_with(&kas, &[("token", token.as_ref().clone())]),
    ))
    .await
    .expect_err("there is no token");

    assert_eq!(error.as_string().as_deref(), Some("the login failed"));
    assert!(requests(&kas).is_empty(), "the KAS was asked");
}

#[wasm_bindgen_test]
async fn asks_for_no_token_for_an_object_that_is_refused_before_the_kas() {
    let kas = hello_kas().await;
    let (token, asked) = token_function();

    let error = settled(decrypt(
        bytes(b"this is not an archive"),
        options_with(&kas, &[("token", token.as_ref().clone())]),
    ))
    .await
    .expect_err("the object is refused");

    assert_failure(&error, "archive");
    assert!(asked.borrow().is_empty(), "the token function was called");
}

/// An archive of stored entries, as a TDF object is packed.
fn archive_of(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut archive = ZipArchiveWriter::new(Vec::new());
    for (name, data) in entries {
        let (mut entry, config) = archive
            .new_file(name)
            .compression_method(CompressionMethod::STORE)
            .start()
            .expect("an entry starts");
        let mut writer = config.wrap(&mut entry);
        writer.write_all(data).expect("an entry is written");
        let (_, descriptor) = writer.finish().expect("an entry finishes");
        entry.finish(descriptor).expect("an entry is recorded");
    }
    archive.finish().expect("the archive finishes")
}

#[wasm_bindgen_test]
async fn says_which_failure_it_is_with_a_code() {
    let legacy = include_bytes!("../../ztdf/tests/fixtures/legacy-4.2.2.tdf");
    let with_assertion = include_bytes!("../../ztdf/tests/fixtures/with-assertion.tdf");
    let no_manifest = archive_of(&[("0.payload", b"x"), ("0.manifest.json", b"not JSON")]);
    let kas = hello_kas().await;
    // A KAS that does not check the policy binding, and releases the key of
    // another object: the check is the client's.
    let wrong_key = make_kas(&object(&[
        (
            "contentKey",
            include_str!("../../ztdf/tests/fixtures/two-segments.key")
                .trim()
                .into(),
        ),
        ("checkBinding", false.into()),
    ]))
    .await
    .expect("the stand-in starts");

    let cases: [(&str, &[u8], JsValue, &str); 9] = [
        (
            "not an archive",
            b"not an archive",
            options_with(&kas, &[]),
            "archive",
        ),
        (
            "a manifest that is not JSON",
            &no_manifest,
            options_with(&kas, &[]),
            "manifest",
        ),
        (
            "an object of 4.2.2",
            legacy,
            options_with(&kas, &[]),
            "unsupported",
        ),
        (
            "an assertion",
            with_assertion,
            options_with(&kas, &[]),
            "unsupported",
        ),
        (
            "a token that the KAS refuses",
            HELLO_OBJECT,
            options_with(&kas, &[("token", "another".into())]),
            "kas_refused",
        ),
        (
            "a network that fails",
            HELLO_OBJECT,
            options_with(&kas, &[("fetch", failing("fetch failed").into())]),
            "kas_network",
        ),
        (
            "an answer that is not the protocol's",
            HELLO_OBJECT,
            options_with(
                &kas,
                &[(
                    "fetch",
                    answering(200, "<html>a proxy's page</html>").into(),
                )],
            ),
            "kas_protocol",
        ),
        (
            "plain http to another machine",
            HELLO_OBJECT,
            options_with(
                &kas,
                &[("kasEndpoint", "http://relay.example.test/api".into())],
            ),
            "kas_insecure_endpoint",
        ),
        (
            "a key that is not the object's",
            HELLO_OBJECT,
            options_with(&wrong_key, &[]),
            "integrity",
        ),
    ];
    for (name, object_bytes, options, code) in cases {
        let error = settled(decrypt(bytes(object_bytes), options))
            .await
            .expect_err(name);
        assert_failure(&error, code);
        assert!(
            field(&error, "message")
                .as_string()
                .is_some_and(|message| !message.is_empty()),
            "{name}: no message"
        );
    }

    // What check the object failed, for the code `integrity`.
    let error = settled(decrypt(bytes(HELLO_OBJECT), options_with(&wrong_key, &[])))
        .await
        .expect_err("the key is not the object's");
    assert_eq!(
        field(&error, "kind").as_string().as_deref(),
        Some("policyBinding")
    );
    // The KAS was never asked for what plain http would have carried.
    assert!(requests(&kas).iter().all(|request| {
        field(request, "url")
            .as_string()
            .is_some_and(|url| !url.starts_with("http:"))
    }));
}

#[wasm_bindgen_test]
async fn refuses_a_call_that_is_not_made_as_the_typings_say() {
    let kas = hello_kas().await;
    let no_endpoint = object(&[
        ("token", "secret-token".into()),
        ("fetch", field(&kas, "fetch")),
    ]);
    let cases: [(&str, JsValue, JsValue); 7] = [
        ("no options", bytes(HELLO_OBJECT), JsValue::UNDEFINED),
        ("no endpoint", bytes(HELLO_OBJECT), no_endpoint),
        (
            "a signal that is not a signal",
            bytes(HELLO_OBJECT),
            options_with(&kas, &[("signal", "abort".into())]),
        ),
        (
            "an endpoint that is not a string",
            bytes(HELLO_OBJECT),
            options_with(&kas, &[("kasEndpoint", 42.into())]),
        ),
        (
            "a token that is neither a string nor a function",
            bytes(HELLO_OBJECT),
            options_with(&kas, &[("token", 42.into())]),
        ),
        (
            "an empty token",
            bytes(HELLO_OBJECT),
            options_with(&kas, &[("token", "".into())]),
        ),
        (
            "an object that is not a Uint8Array",
            "an object".into(),
            options_with(&kas, &[]),
        ),
    ];
    for (name, object_bytes, options) in cases {
        let error = settled(decrypt(object_bytes, options))
            .await
            .expect_err(name);
        assert_failure(&error, "options");
    }
    assert!(requests(&kas).is_empty(), "the KAS was asked");
}

/// A stand-in that holds a key of its own, which unwraps the objects that
/// `encrypt` wraps for its public key.
async fn own_kas() -> JsValue {
    make_kas(&object(&[])).await.expect("the stand-in starts")
}

/// The public key of a stand-in, as `encrypt` takes a key from its caller.
fn key_of(kas: &JsValue) -> JsValue {
    object(&[
        ("pem", field(kas, "publicKeyPem")),
        ("kid", field(kas, "kid")),
    ])
}

/// The options of a call to `encrypt` with the key of this stand-in, with
/// `more` besides.
fn encrypt_options_with(kas: &JsValue, more: &[(&str, JsValue)]) -> JsValue {
    let mut fields = vec![
        ("kasUrl", JsValue::from("https://kas.example.test/kas")),
        ("kasPublicKey", key_of(kas)),
        ("fetch", field(kas, "fetch")),
    ];
    fields.retain(|(name, _)| !more.iter().any(|(other, _)| other == name));
    fields.extend(more.iter().map(|(name, value)| (*name, value.clone())));
    object(&fields)
}

/// The manifest of an object that `encrypt` wrote.
fn manifest_of(object_bytes: &[u8]) -> ztdf::Manifest {
    Tdf::parse(object_bytes)
        .expect("the object parses")
        .manifest()
        .clone()
}

#[wasm_bindgen_test]
async fn writes_objects_that_decrypt_through_the_kas_whose_key_the_caller_gave() {
    let kas = own_kas().await;
    let long: Vec<u8> = (0..2 * 1024 * 1024 + 1).map(|i| (i % 251) as u8).collect();

    for plaintext in [&b""[..], b"hello, ztdf\n", &long] {
        let sealed = settled(encrypt(bytes(plaintext), encrypt_options_with(&kas, &[])))
            .await
            .expect("the object is written");

        let opened = settled(decrypt(bytes(&sealed), options_with(&kas, &[])))
            .await
            .expect("the object decrypts");
        assert!(
            opened == plaintext,
            "a plaintext of {} bytes",
            plaintext.len()
        );
    }
}

#[wasm_bindgen_test]
async fn records_what_the_caller_says_in_the_object() {
    let kas = own_kas().await;
    let attributes = js_sys::Array::of2(
        &"https://example.test/attr/level/value/secret".into(),
        &"https://example.test/attr/team/value/blue".into(),
    );

    let sealed = settled(encrypt(
        bytes(&[1; 5000]),
        encrypt_options_with(
            &kas,
            &[
                ("attributes", attributes.into()),
                ("mimeType", "application/octet-stream".into()),
                ("segmentSize", 1024.into()),
            ],
        ),
    ))
    .await
    .expect("the object is written");

    let manifest = manifest_of(&sealed);
    let key_access = &manifest.encryption_information.key_access;
    assert_eq!(key_access.len(), 1);
    // The address that the object keeps for its KAS, which nothing contacts.
    assert_eq!(key_access[0].url, "https://kas.example.test/kas");
    assert_eq!(key_access[0].kid.as_deref(), Some("r1"));
    assert_eq!(key_access[0].kind, KeyAccessType::Wrapped);
    assert_eq!(
        manifest.payload.mime_type.as_deref(),
        Some("application/octet-stream")
    );
    let integrity = &manifest.encryption_information.integrity_information;
    assert_eq!(integrity.segment_size_default, 1024);
    assert_eq!(integrity.segments.len(), 5);
    let policy = base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        &manifest.encryption_information.policy,
    )
    .expect("the policy is base64");
    let policy = String::from_utf8(policy).expect("the policy is text");
    let (secret, blue) = (
        policy.find("/attr/level/value/secret"),
        policy.find("/attr/team/value/blue"),
    );
    assert!(secret.is_some() && blue > secret, "{policy}");
    assert!(
        requests(&kas).is_empty(),
        "nothing was asked of the KAS: the caller gave its key"
    );
}

#[wasm_bindgen_test]
async fn asks_the_kas_for_its_key_when_the_caller_gives_none() {
    let kas = own_kas().await;
    let options = object(&[
        ("kasUrl", "https://kas.example.test/kas".into()),
        ("kasEndpoint", "https://relay.example.test/api".into()),
        ("fetch", field(&kas, "fetch")),
    ]);

    let sealed = settled(encrypt(bytes(HELLO), options))
        .await
        .expect("the object is written");

    let requests = requests(&kas);
    assert_eq!(requests.len(), 1);
    assert_eq!(
        field(&requests[0], "url").as_string().as_deref(),
        Some("https://relay.example.test/api/kas.AccessService/PublicKey")
    );
    // The call for the key is public: no token goes with it.
    assert_eq!(header(&requests[0], "Authorization"), None);
    let body = field(&field(&requests[0], "init"), "body");
    let body = String::from_utf8(Uint8Array::new(&body).to_vec()).expect("a JSON text");
    assert_eq!(body, r#"{"algorithm":"rsa:2048"}"#);
    // The key was the stand-in's: it opens the object.
    let opened = settled(decrypt(bytes(&sealed), options_with(&kas, &[])))
        .await
        .expect("the object decrypts");
    assert_eq!(opened, HELLO);
}

#[wasm_bindgen_test]
async fn asks_for_the_algorithm_that_the_caller_names_and_takes_no_other() {
    let kas = own_kas().await;
    let options = object(&[
        ("kasUrl", "https://kas.example.test/kas".into()),
        ("kasEndpoint", "https://relay.example.test/api".into()),
        ("algorithm", "ec:secp256r1".into()),
        ("fetch", field(&kas, "fetch")),
    ]);

    // The stand-in answers its RSA key, whatever it is asked for.
    let error = settled(encrypt(bytes(HELLO), options))
        .await
        .expect_err("the key is not the one that was asked for");

    assert_failure(&error, "encrypt");
    let body = field(&field(&requests(&kas)[0], "init"), "body");
    let body = String::from_utf8(Uint8Array::new(&body).to_vec()).expect("a JSON text");
    assert_eq!(body, r#"{"algorithm":"ec:secp256r1"}"#);
}

#[wasm_bindgen_test]
async fn writes_objects_for_the_elliptic_curve_keys_of_a_kas() {
    let kas = own_kas().await;
    let keys = [
        include_str!("../../ztdf/tests/fixtures/keys/ec-p256.pub.pem"),
        include_str!("../../ztdf/tests/fixtures/keys/ec-p384.crt.pem"),
    ];

    for pem in keys {
        let key = object(&[("pem", pem.into()), ("kid", "e1".into())]);

        let sealed = settled(encrypt(
            bytes(HELLO),
            encrypt_options_with(&kas, &[("kasPublicKey", key)]),
        ))
        .await
        .expect("the object is written");

        let manifest = manifest_of(&sealed);
        let key_access = &manifest.encryption_information.key_access[0];
        assert_eq!(key_access.kind, KeyAccessType::EcWrapped);
        assert!(key_access.ephemeral_public_key.is_some());
    }
}

#[wasm_bindgen_test]
async fn refuses_a_call_to_encrypt_that_is_not_made_as_the_typings_say() {
    let kas = own_kas().await;
    let key_without = |name: &str| {
        let fields: Vec<(&str, JsValue)> = [
            ("pem", field(&kas, "publicKeyPem")),
            ("kid", field(&kas, "kid")),
        ]
        .into_iter()
        .filter(|(field_name, _)| *field_name != name)
        .collect();
        object(&fields)
    };
    let no_url = object(&[("kasPublicKey", key_of(&kas))]);
    let neither = object(&[("kasUrl", "https://kas.example.test/kas".into())]);
    let cases: Vec<(&str, JsValue, JsValue)> = vec![
        ("no options", bytes(HELLO), JsValue::UNDEFINED),
        ("no KAS address", bytes(HELLO), no_url),
        ("no key and no endpoint", bytes(HELLO), neither),
        (
            "a key and an endpoint",
            bytes(HELLO),
            encrypt_options_with(
                &kas,
                &[("kasEndpoint", "https://relay.example.test".into())],
            ),
        ),
        (
            "a key and an algorithm",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("algorithm", "rsa:2048".into())]),
        ),
        (
            "a key without its pem",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("kasPublicKey", key_without("pem"))]),
        ),
        (
            "a key without its identifier",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("kasPublicKey", key_without("kid"))]),
        ),
        (
            "a key that is not an object",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("kasPublicKey", "a pem".into())]),
        ),
        (
            "attributes that are not a list",
            bytes(HELLO),
            encrypt_options_with(
                &kas,
                &[("attributes", "https://a.test/attr/b/value/c".into())],
            ),
        ),
        (
            "an attribute that is not a string",
            bytes(HELLO),
            encrypt_options_with(
                &kas,
                &[("attributes", js_sys::Array::of1(&1.into()).into())],
            ),
        ),
        (
            "a segment size that is not a whole number",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("segmentSize", 1.5.into())]),
        ),
        (
            "a negative segment size",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("segmentSize", (-1).into())]),
        ),
        (
            "a media type that is not a string",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("mimeType", 1.into())]),
        ),
        (
            "a plaintext that is not a Uint8Array",
            "hello".into(),
            encrypt_options_with(&kas, &[]),
        ),
        (
            "a signal that is not a signal",
            bytes(HELLO),
            encrypt_options_with(&kas, &[("signal", JsValue::from(true))]),
        ),
    ];
    for (name, plaintext, options) in cases {
        let error = settled(encrypt(plaintext, options)).await.expect_err(name);
        assert_failure(&error, "options");
    }
}

#[wasm_bindgen_test]
async fn says_which_failure_a_call_to_encrypt_met_with_a_code() {
    let kas = own_kas().await;
    let endpoint_options = |fetch: Function| {
        object(&[
            ("kasUrl", "https://kas.example.test/kas".into()),
            ("kasEndpoint", "https://relay.example.test/api".into()),
            ("fetch", fetch.into()),
        ])
    };
    let cases: Vec<(&str, JsValue, &str)> = vec![
        (
            "a KAS address that is not an address",
            encrypt_options_with(&kas, &[("kasUrl", "not an address".into())]),
            "encrypt",
        ),
        (
            "an attribute that is not an attribute value",
            encrypt_options_with(
                &kas,
                &[("attributes", js_sys::Array::of1(&"secret".into()).into())],
            ),
            "encrypt",
        ),
        (
            "a segment size of nothing",
            encrypt_options_with(&kas, &[("segmentSize", 0.into())]),
            "encrypt",
        ),
        (
            "a key without an identifier",
            encrypt_options_with(
                &kas,
                &[(
                    "kasPublicKey",
                    object(&[("pem", field(&kas, "publicKeyPem")), ("kid", "".into())]),
                )],
            ),
            "encrypt",
        ),
        (
            "a key that is not a key",
            encrypt_options_with(
                &kas,
                &[(
                    "kasPublicKey",
                    object(&[("pem", "not a key".into()), ("kid", "r1".into())]),
                )],
            ),
            "encrypt",
        ),
        (
            "a network that fails",
            endpoint_options(failing("fetch failed")),
            "kas_network",
        ),
        (
            "a KAS that cannot answer",
            endpoint_options(answering(503, "")),
            "kas_network",
        ),
        (
            "a KAS that refuses",
            endpoint_options(answering(
                403,
                r#"{"code":"permission_denied","message":"no"}"#,
            )),
            "kas_refused",
        ),
        (
            "an answer that is not the protocol's",
            endpoint_options(answering(200, "<html>a proxy's page</html>")),
            "kas_protocol",
        ),
        (
            "plain http to another machine",
            object(&[
                ("kasUrl", "https://kas.example.test/kas".into()),
                ("kasEndpoint", "http://relay.example.test/api".into()),
                ("fetch", field(&kas, "fetch")),
            ]),
            "kas_insecure_endpoint",
        ),
    ];
    for (name, options, code) in cases {
        let error = settled(encrypt(bytes(HELLO), options))
            .await
            .expect_err(name);
        assert_failure(&error, code);
    }
    assert!(requests(&kas).is_empty(), "the KAS was asked");
}

/// Aborts the controller, as a caller does: by calling its method `abort`.
fn abort(controller: &JsValue) {
    Reflect::get(controller, &"abort".into())
        .expect("a controller has a method abort")
        .unchecked_into::<Function>()
        .call0(controller)
        .expect("a controller aborts");
}

/// How long a call that waits for the KAS has to give up once its signal
/// aborts: far more than it takes, so that only a call that never gives up
/// fails the test.
const GIVE_UP_WITHIN_MS: u32 = 5_000;

#[wasm_bindgen_test]
async fn gives_up_at_once_on_a_signal_that_is_aborted_already() {
    let kas = own_kas().await;
    let (token, asked) = token_function();
    let to_encrypt = object(&[
        ("kasUrl", "https://kas.example.test/kas".into()),
        ("kasEndpoint", "https://relay.example.test/api".into()),
        ("fetch", field(&kas, "fetch")),
        ("signal", aborted_signal()),
    ]);
    let to_decrypt = options_with(
        &kas,
        &[
            ("signal", aborted_signal()),
            ("token", token.as_ref().clone()),
        ],
    );

    let error = settled(encrypt(bytes(HELLO), to_encrypt))
        .await
        .expect_err("the call is aborted");
    assert_failure(&error, "aborted");
    let error = settled(decrypt(bytes(HELLO_OBJECT), to_decrypt))
        .await
        .expect_err("the call is aborted");
    assert_failure(&error, "aborted");

    assert!(requests(&kas).is_empty(), "the KAS was asked");
    assert!(asked.borrow().is_empty(), "the token function was called");
}

#[wasm_bindgen_test]
async fn stops_waiting_for_the_kas_when_the_signal_aborts_and_tells_the_fetch() {
    let cases = [
        ("the key of the object", true),
        ("the key of the KAS", true),
        // The call does not wait for a fetch that takes no notice of the signal.
        (
            "the key of the object, from a fetch deaf to the signal",
            false,
        ),
    ];
    for (what, obeys) in cases {
        let hanging = hanging_fetch(obeys);
        let controller = abort_controller();
        let signal = field(&controller, "signal");
        let call = if what.starts_with("the key of the object") {
            decrypt(
                bytes(HELLO_OBJECT),
                object(&[
                    ("kasEndpoint", "https://relay.example.test/api".into()),
                    ("token", "secret-token".into()),
                    ("fetch", field(&hanging, "fetch")),
                    ("signal", signal),
                ]),
            )
        } else {
            encrypt(
                bytes(HELLO),
                object(&[
                    ("kasUrl", "https://kas.example.test/kas".into()),
                    ("kasEndpoint", "https://relay.example.test/api".into()),
                    ("fetch", field(&hanging, "fetch")),
                    ("signal", signal),
                ]),
            )
        };

        // The KAS is asked, and does not answer.
        JsFuture::from(field(&hanging, "called").unchecked_into::<Promise>())
            .await
            .unwrap_or_else(|error| panic!("{what}: the KAS is not asked: {error:?}"));
        abort(&controller);

        let error = settled(within(GIVE_UP_WITHIN_MS, call))
            .await
            .expect_err(what);
        assert_failure(&error, "aborted");
        if obeys {
            // The request itself was told, as a `fetch` is by the signal that it
            // gets.
            let cancelled = field(&hanging, "cancelled").unchecked_into::<Promise>();
            JsFuture::from(within(GIVE_UP_WITHIN_MS, cancelled))
                .await
                .unwrap_or_else(|error| panic!("{what}: {error:?}"));
        }
    }
}
