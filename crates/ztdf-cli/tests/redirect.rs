//! `ztdf` when the endpoint of the KAS answers with a redirect. The tool refuses
//! an endpoint that is plain `http://` on another machine, and a redirect must
//! not lead it to one all the same: it asks the address that it was given, and
//! no other.
//!
//! Each case is the tool itself, with two servers of this file on this machine:
//! the endpoint, which redirects every request, and the place that it leads to,
//! which answers as a KAS does, with a key of its own. It needs no platform.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::{fs, thread};

use serde_json::json;

/// The statuses that an HTTP client may follow.
const REDIRECTS: [&str; 5] = [
    "301 Moved Permanently",
    "302 Found",
    "303 See Other",
    "307 Temporary Redirect",
    "308 Permanent Redirect",
];

/// A server that gives the same answer to every request.
struct Server {
    address: SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(status: &str, header: &str, body: &str) -> Self {
        let answer = format!(
            "HTTP/1.1 {status}\r\n{header}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let listener = TcpListener::bind("127.0.0.1:0").expect("a port is free");
        let address = listener.local_addr().expect("the server has an address");
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&requests);
        thread::spawn(move || {
            for connection in listener.incoming() {
                let connection = connection.expect("a connection");
                let request = read_request(&connection);
                seen.lock().expect("the list is whole").push(request);
                (&connection)
                    .write_all(answer.as_bytes())
                    .expect("the answer is sent");
            }
        });
        Self { address, requests }
    }

    /// The first line of each request that it got.
    fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("the list is whole").clone()
    }
}

/// Reads a request to its end, so that the client gets the answer, and gives its
/// first line.
fn read_request(connection: &TcpStream) -> String {
    let mut reader = BufReader::new(connection);
    let mut first = String::new();
    reader.read_line(&mut first).expect("a request");
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).expect("a header");
        if header.trim_end().is_empty() {
            break;
        }
        if let Some((_, value)) = header
            .split_once(':')
            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        {
            length = value.trim().parse().expect("a length");
        }
    }
    reader.read_exact(&mut vec![0; length]).expect("a body");
    first.trim_end().to_owned()
}

/// Runs the tool with an endpoint that redirects with `status`, and holds that
/// it stops there.
fn assert_stops_at_the_redirect(status: &str, arguments: &[&str]) {
    let key = json!({
        "publicKey": include_str!("../../ztdf/tests/fixtures/keys/rsa-2048.pub.pem"),
        "kid": "not-the-kas",
    });
    let elsewhere = Server::start("200 OK", "Content-Type: application/json", &key.to_string());
    let endpoint = Server::start(
        status,
        &format!("Location: http://{}/", elsewhere.address),
        "",
    );

    let output: Output = Command::new(env!("CARGO_BIN_EXE_ztdf"))
        .args(arguments)
        .arg("--kas-endpoint")
        .arg(format!("http://{}", endpoint.address))
        .env("ZTDF_TOKEN", "secret-token")
        .output()
        .expect("the tool runs");
    let said = String::from_utf8_lossy(&output.stderr);

    assert_eq!(
        elsewhere.requests(),
        Vec::<String>::new(),
        "{status}: the place that the redirect leads to was asked"
    );
    assert_eq!(endpoint.requests().len(), 1, "{status}: {said}");
    assert_eq!(output.status.code(), Some(1), "{status}: {said}");
    assert!(
        said.contains("a redirect, which is not followed"),
        "{status}: the tool does not say why: {said}"
    );
}

/// A file of this test, which no earlier run has left.
fn fresh(name: &str) -> PathBuf {
    let path = [env!("CARGO_TARGET_TMPDIR"), name].iter().collect();
    let _ = fs::remove_file(&path);
    path
}

#[test]
fn encrypt_takes_no_key_from_where_a_redirect_leads() {
    let plaintext = fresh("redirect-plaintext.txt");
    fs::write(&plaintext, "hello").expect("the plaintext is written");
    for status in REDIRECTS {
        let object = fresh("redirect-object.tdf");
        assert_stops_at_the_redirect(
            status,
            &[
                "encrypt",
                plaintext.to_str().expect("a path in UTF-8"),
                "--kas-url",
                "https://kas.example.test/kas",
                "--output",
                object.to_str().expect("a path in UTF-8"),
            ],
        );
        assert!(!object.exists(), "{status}: an object was written");
    }
}

#[test]
fn decrypt_asks_for_no_key_where_a_redirect_leads() {
    let object = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../ztdf/tests/fixtures/hello.tdf"
    );
    for status in REDIRECTS {
        let plaintext = fresh("redirect-decrypted.txt");
        assert_stops_at_the_redirect(
            status,
            &[
                "decrypt",
                object,
                "--output",
                plaintext.to_str().expect("a path in UTF-8"),
            ],
        );
        assert!(!plaintext.exists(), "{status}: a plaintext was written");
    }
}
