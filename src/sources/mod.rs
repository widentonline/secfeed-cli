//! The three collectors, and the one HTTP client they share.

pub mod aws;
pub mod nvd;
pub mod rustsec;

use std::time::Duration;

use crate::error::{Error, Result};

/// A blocking HTTP client with a timeout and an identifying user agent.
///
/// Blocking on purpose: this is a cron job that makes a handful of requests and
/// exits, so an async runtime would be weight with nothing to carry.
pub struct Http {
    agent: ureq::Agent,
}

impl Http {
    pub fn new(timeout: Duration) -> Self {
        let config = ureq::Agent::config_builder()
            .user_agent(concat!("secfeed-cli/", env!("CARGO_PKG_VERSION")))
            .timeout_global(Some(timeout))
            .build();

        Self {
            agent: config.into(),
        }
    }

    pub fn text(&self, url: &str, limit: u64) -> Result<String> {
        self.text_with(url, limit, &[])
    }

    /// `text`, with request headers. NVD is the only source that takes one — an
    /// API key — and it goes in a header rather than the query string so it
    /// stays out of any log that records URLs.
    pub fn text_with(&self, url: &str, limit: u64, headers: &[(&str, String)]) -> Result<String> {
        self.bytes_with(url, limit, headers).and_then(|body| {
            String::from_utf8(body).map_err(|_| Error::Http(format!("{url} did not return UTF-8")))
        })
    }

    /// `limit` is a hard cap on the response body. A collector states its own,
    /// because the difference between a JSON page and the advisory-db tarball
    /// is two orders of magnitude and neither should be given the other's room.
    pub fn bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>> {
        self.bytes_with(url, limit, &[])
    }

    pub fn bytes_with(&self, url: &str, limit: u64, headers: &[(&str, String)]) -> Result<Vec<u8>> {
        let mut request = self.agent.get(url);

        for (name, value) in headers {
            request = request.header(*name, value);
        }

        let mut response = request
            .call()
            .map_err(|error| Error::Http(format!("{url}: {error}")))?;

        let status = response.status().as_u16();

        if !(200..300).contains(&status) {
            return Err(Error::Http(format!("{url} answered {status}")));
        }

        response
            .body_mut()
            .with_config()
            .limit(limit)
            .read_to_vec()
            .map_err(|error| Error::Http(format!("{url}: {error}")))
    }

    pub fn post_json(&self, url: &str, body: &str, headers: &[(&str, String)]) -> Result<u16> {
        let mut request = self.agent.post(url).content_type("application/json");

        for (name, value) in headers {
            request = request.header(*name, value);
        }

        let response = request
            .send(body)
            .map_err(|error| Error::Http(format!("{url}: {error}")))?;

        Ok(response.status().as_u16())
    }
}

impl Default for Http {
    fn default() -> Self {
        Self::new(Duration::from_secs(120))
    }
}
