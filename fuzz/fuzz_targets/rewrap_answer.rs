//! What a KAS answers to a request for a key, whatever its status: the JSON of
//! OpenTDF's rewrap, which says permit or fail for the key access object and
//! gives the key wrapped for the client, the error that a Connect service
//! gives, or anything else that stands in front of it. The library reads the
//! answer and unwraps the key with the key pair that it made for the session.
//!
//! The first byte of the input says the status (`ztdf_fuzz::status_of`); the
//! rest is the body. The client is made once: it makes its key pair when it is
//! first asked for a key, which takes long for one input.

#![no_main]

use std::cell::RefCell;
use std::rc::Rc;

use libfuzzer_sys::fuzz_target;
use ztdf::Tdf;
use ztdf::opentdf::{
    AccessToken, HttpRequest, HttpResponse, HttpTransport, KasEndpoint, OpenTdfClient,
    TransportError,
};
use ztdf_fuzz::status_of;

/// A transport that answers with whatever the input says, which it shares with
/// the target.
struct Shared(Rc<RefCell<HttpResponse>>);

impl HttpTransport for Shared {
    async fn post(&self, _request: HttpRequest) -> Result<HttpResponse, TransportError> {
        Ok(self.0.borrow().clone())
    }
}

struct Session {
    answer: Rc<RefCell<HttpResponse>>,
    client: OpenTdfClient<Shared>,
    tdf: Tdf,
}

thread_local! {
    static SESSION: Session = {
        let answer = Rc::new(RefCell::new(HttpResponse::new(200, Vec::new())));
        Session {
            client: OpenTdfClient::new(
                Shared(Rc::clone(&answer)),
                KasEndpoint::new("https://kas.example.test"),
                AccessToken::new("token"),
            ),
            answer,
            tdf: ztdf_fuzz::hello(),
        }
    };
}

fuzz_target!(|data: &[u8]| {
    let Some((&selector, body)) = data.split_first() else {
        return;
    };
    SESSION.with(|session| {
        *session.answer.borrow_mut() = HttpResponse::new(status_of(selector), body.to_vec());
        // The object is one that the library reads, so that it gets as far as
        // asking the KAS, which it does with a request of its own making.
        let _ = pollster::block_on(session.tdf.decrypt(&session.client));
    });
});
