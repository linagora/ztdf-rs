//! The KAS's requests, sent with the `fetch` of the caller.
//!
//! The package sets no `credentials`: whatever `fetch` does by default, which
//! is to send the cookies of the page's own origin and no others, is what a
//! relay that keeps the caller's session needs, and a caller that wants another
//! mode gives a `fetch` that sets it.
//!
//! It asks that no redirect be followed: the library has checked the endpoint,
//! and not where a redirect leads. A `fetch` that the caller wrote may follow one
//! all the same, when it does not hand on what it is asked: the answer says so,
//! and is not taken.

use js_sys::{Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::prelude::*;
use wasm_bindgen_futures::JsFuture;
use ztdf::opentdf::{HttpRequest, HttpResponse, HttpTransport, TransportError};

use crate::options;

/// The `fetch` of the options, and the signal that goes with each request.
#[derive(Clone)]
pub(crate) struct FetchTransport {
    fetch: Function,
    signal: Option<JsValue>,
}

impl FetchTransport {
    /// The transport for the options of a call.
    pub(crate) fn from_options(options: &JsValue) -> Result<Self, JsValue> {
        Ok(Self {
            fetch: options::fetch(options)?,
            signal: options::signal(options)?,
        })
    }
}

/// What a rejection or an exception says, as text.
fn message_of(value: &JsValue) -> String {
    value
        .as_string()
        .or_else(|| {
            Reflect::get(value, &"message".into())
                .ok()
                .and_then(|message| message.as_string())
        })
        .unwrap_or_else(|| "the request failed".to_owned())
}

impl FetchTransport {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, JsValue> {
        let headers = Object::new();
        for (name, value) in &request.headers {
            Reflect::set(&headers, &name.into(), &value.into())?;
        }
        let init = Object::new();
        Reflect::set(&init, &"method".into(), &"POST".into())?;
        Reflect::set(&init, &"redirect".into(), &"error".into())?;
        Reflect::set(&init, &"headers".into(), &headers)?;
        Reflect::set(&init, &"body".into(), &Uint8Array::from(&request.body[..]))?;
        if let Some(signal) = &self.signal {
            Reflect::set(&init, &"signal".into(), signal)?;
        }

        let response = self
            .fetch
            .call2(&JsValue::UNDEFINED, &request.url.into(), &init)?;
        let response = JsFuture::from(Promise::resolve(&response)).await?;
        if Reflect::get(&response, &"redirected".into())?.is_truthy() {
            return Err(
                "the fetch of the caller followed a redirect, and its answer is not taken".into(),
            );
        }
        let status = Reflect::get(&response, &"status".into())?
            .as_f64()
            .ok_or_else(|| JsValue::from_str("the response has no status"))?;
        let read: Function = Reflect::get(&response, &"arrayBuffer".into())?.dyn_into()?;
        let body = JsFuture::from(Promise::resolve(&read.call0(&response)?)).await?;
        Ok(HttpResponse::new(
            status as u16,
            Uint8Array::new(&body).to_vec(),
        ))
    }
}

impl HttpTransport for FetchTransport {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        self.send(request)
            .await
            .map_err(|error| TransportError::new(message_of(&error)))
    }
}
