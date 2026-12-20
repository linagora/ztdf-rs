//! The HTTP transport of the command line tool: a blocking client, which the
//! tool drives to completion, one request at a time.

use std::time::Duration;

use ztdf::opentdf::{HttpRequest, HttpResponse, HttpTransport, TransportError};

/// An HTTP client that speaks TLS, for the key requests.
pub struct UreqTransport {
    agent: ureq::Agent,
}

impl UreqTransport {
    pub fn new() -> Self {
        // The KAS says why it refuses in the body of an error status: keep it.
        // A redirect is given back as it is, and not followed: the library has
        // checked the endpoint, and not where a redirect leads.
        let config = ureq::Agent::config_builder()
            .http_status_as_error(false)
            .max_redirects(0)
            .timeout_global(Some(Duration::from_secs(60)))
            .build();
        Self {
            agent: config.into(),
        }
    }
}

impl HttpTransport for UreqTransport {
    async fn post(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
        let mut builder = self.agent.post(&request.url);
        for (name, value) in &request.headers {
            builder = builder.header(name, value);
        }
        let mut response = builder
            .send(&request.body[..])
            .map_err(|error| TransportError::new(error.to_string()))?;
        let status = response.status().as_u16();
        let body = response
            .body_mut()
            .read_to_vec()
            .map_err(|error| TransportError::new(error.to_string()))?;
        Ok(HttpResponse::new(status, body))
    }
}
