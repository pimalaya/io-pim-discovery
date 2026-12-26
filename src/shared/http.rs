//! # Shared HTTP module
//!
//! [`discovery_http_get`] sends one GET on a fully-qualified [`Url`]
//! and returns the raw response body bytes, beside the URL they came
//! from. It refuses a non-success status, and a redirect unless its host
//! decides to follow it: both autoconfig and PACC want the document of
//! the origin they asked, and a caller trusts a document served from
//! another origin no more than that origin.
//!
//! Body deserialization is the caller's responsibility: autoconfig
//! parses the bytes as XML, PACC parses them as JSON and also keeps
//! the raw bytes for digest verification.

use core::{error::Error, fmt};

use alloc::vec::Vec;

use io_free::io::Io;
use io_http::{
    coroutine::{HttpRedirectDecision, HttpSendError, HttpSendParams, http_send},
    rfc3986::redact::HttpUrlLog,
    rfc9110::request::HttpRequest,
};
use log::{debug, trace};
use url::Url;

use crate::coroutine::{
    DiscoveryHttpIo,
    redirect::{DiscoveryRedirectStep, discovery_redirect_step},
};

/// Errors that can occur during a single HTTP GET.
///
/// Its [`Display`](fmt::Display) and [`Debug`](fmt::Debug) show a
/// redirect target through io-http's [`HttpUrlLog`].
pub enum DiscoveryHttpGetError {
    /// The server returned an unexpected non-2xx status.
    Status(u16),
    /// The server redirected and the redirect was not followed: the
    /// host decided to stop (the default), the redirect left HTTP or
    /// TLS, or came past the bound.
    Redirect {
        /// Location the server redirected to.
        url: Url,
        /// HTTP status code of the redirect response.
        code: u16,
    },
    /// The HTTP exchange failed.
    Http(HttpSendError),
}

impl fmt::Display for DiscoveryHttpGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(status) => write!(f, "HTTP GET returned unexpected status {status}"),
            Self::Redirect { url, code } => write!(
                f,
                "HTTP GET reached unexpected redirection {code} to {}",
                HttpUrlLog(url.as_str())
            ),
            Self::Http(_) => f.write_str("HTTP GET failed"),
        }
    }
}

impl Error for DiscoveryHttpGetError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Http(err) => Some(err),
            Self::Status(_) | Self::Redirect { .. } => None,
        }
    }
}

impl fmt::Debug for DiscoveryHttpGetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Status(code) => f.debug_tuple("Status").field(code).finish(),
            Self::Redirect { url, code } => f
                .debug_struct("Redirect")
                .field("url", &HttpUrlLog(url.as_str()))
                .field("code", code)
                .finish(),
            Self::Http(err) => f.debug_tuple("Http").field(err).finish(),
        }
    }
}

impl From<HttpSendError> for DiscoveryHttpGetError {
    fn from(err: HttpSendError) -> Self {
        Self::Http(err)
    }
}

/// The document [`discovery_http_get`] fetched.
///
/// Its [`Debug`](fmt::Debug) shows the URL through io-http's
/// [`HttpUrlLog`] and the body by its length.
#[derive(Clone)]
pub struct DiscoveryHttpGetOutput {
    /// URL the document came from: the URL asked, or the last target of
    /// the redirects the host decided to follow.
    pub url: Url,
    /// The response body.
    pub body: Vec<u8>,
}

impl fmt::Debug for DiscoveryHttpGetOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryHttpGetOutput")
            .field("url", &HttpUrlLog(self.url.as_str()))
            .field("body_len", &self.body.len())
            .finish()
    }
}

/// Sends one GET on `url` and returns the response body, with the URL
/// it came from.
///
/// A redirect asks the host to decide ([`HttpRedirectDecide`]),
/// proposing [`HttpRedirectDecision::Stop`]: a host leaving it to
/// io-http's layer gets [`DiscoveryHttpGetError::Redirect`]. A host
/// deciding to follow makes the GET go to the target, five redirects
/// at most, never from `https` to `http` nor to another scheme, and the
/// output names the last target: the document is that origin's, not
/// the one of `url`.
///
/// [`HttpRedirectDecide`]: io_http::coroutine::HttpRedirectDecide
pub async fn discovery_http_get<V: DiscoveryHttpIo>(
    io: Io<V>,
    url: &Url,
) -> Result<DiscoveryHttpGetOutput, DiscoveryHttpGetError> {
    let mut send = HttpSendParams::new(HttpRequest::get(url.clone()));
    let mut redirects = 0;

    loop {
        debug!("send discovery HTTP GET");
        trace!("url: {}", HttpUrlLog(send.request.url.as_str()));

        let response = http_send(io, send.clone()).await?;
        let stop = HttpRedirectDecision::Stop;

        match discovery_redirect_step(io, &send, &response, redirects, stop).await {
            DiscoveryRedirectStep::Follow(next) => {
                redirects += 1;
                send = next;
                continue;
            }
            DiscoveryRedirectStep::Stopped(redirect) => {
                return Err(DiscoveryHttpGetError::Redirect {
                    url: redirect.url,
                    code: *response.status,
                });
            }
            DiscoveryRedirectStep::Answer => {}
        }

        trace!("{response:?}");

        if !response.status.is_success() {
            return Err(DiscoveryHttpGetError::Status(*response.status));
        }

        return Ok(DiscoveryHttpGetOutput {
            url: send.request.url,
            body: response.body,
        });
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString};

    use url::Url;

    use crate::shared::http::DiscoveryHttpGetError;

    #[test]
    fn a_redirect_error_prints_its_url_redacted() {
        let url = Url::parse("https://example.net/x?emailaddress=anna%40example.org").unwrap();
        let err = DiscoveryHttpGetError::Redirect { url, code: 302 };

        assert!(!err.to_string().contains("anna"), "{err}");
        assert!(!format!("{err:?}").contains("anna"), "{err:?}");
    }
}
