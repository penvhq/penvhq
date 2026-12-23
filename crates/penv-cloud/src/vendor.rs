//! Sends one request to a vendor that is not penv.cloud, under the TLS rules
//! every request penv makes follows. It knows no vendor and holds no credential.

use std::io::Read;
use std::time::Duration;

use ureq::http::{HeaderValue, Request};

use crate::api::checked_url;
use crate::error::{CloudError, Result};

pub struct Sender {
    /// Through the proxy the environment names, if it names one.
    outside: ureq::Agent,
    /// Plain http stays on this machine, so no proxy sees it.
    loopback: ureq::Agent,
    max_body: usize,
}

pub struct Answer {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    /// At most one byte more than the limit, which tells the caller it was passed.
    pub body: Vec<u8>,
}

impl Sender {
    /// `timeout` covers a whole request, from connecting to the last byte.
    pub fn new(timeout: Duration, max_body: usize) -> Sender {
        let agent = |direct: bool| {
            let mut config = ureq::Agent::config_builder()
                .tls_config(crate::tls::config())
                .max_redirects(0)
                .max_redirects_will_error(false)
                .http_status_as_error(false)
                .user_agent(format!("penv/{}", env!("CARGO_PKG_VERSION")))
                .timeout_global(Some(timeout));
            if direct {
                config = config.proxy(None);
            }
            ureq::Agent::new_with_config(config.build())
        };
        Sender {
            outside: agent(false),
            loopback: agent(true),
            max_body,
        }
    }

    /// A redirect is an answer like any other: it is handed back, never followed.
    pub fn send(
        &self,
        method: &str,
        url: &str,
        headers: &[(String, String)],
        body: Option<&str>,
    ) -> Result<Answer> {
        let url = checked_url(url)?;
        // No part of the URL is in the error: a path may name what is stored.
        let offline = |reason: &str| CloudError::Offline {
            url: String::new(),
            reason: reason.to_string(),
        };
        let agent = if url.starts_with("http://") {
            &self.loopback
        } else {
            &self.outside
        };
        let mut request = Request::builder().method(method).uri(&url);
        for (name, value) in headers {
            let value = HeaderValue::from_bytes(value.as_bytes())
                .map_err(|_| offline("a header cannot be sent"))?;
            request = request.header(name, value);
        }
        let unsendable = |_| offline("the request cannot be sent");
        let sent = match body {
            Some(body) => agent.run(request.body(body).map_err(unsendable)?),
            None => agent.run(request.body(()).map_err(unsendable)?),
        };
        let response = sent.map_err(|_| offline("no answer"))?;
        let status = response.status().as_u16();
        let headers = response
            .headers()
            .iter()
            .filter_map(|(name, value)| Some((name.to_string(), value.to_str().ok()?.to_string())))
            .collect();
        let mut body = Vec::new();
        response
            .into_body()
            .into_reader()
            .take(self.max_body as u64 + 1)
            .read_to_end(&mut body)
            .map_err(|_| offline("the answer ended early"))?;
        Ok(Answer {
            status,
            headers,
            body,
        })
    }
}
