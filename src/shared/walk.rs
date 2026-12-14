//! # HTTP redirect walk
//!
//! [`discovery_http_walk`] sends one request and replays it on every
//! redirect target until a response is not a redirect, the way the
//! bootstrap mechanisms locate a resource (RFC 6764 §5, RFC 8620 §2.2:
//! "following any redirects"). It reports the terminal URL and
//! response and leaves judging them to its caller.
//!
//! Each redirect asks the host to decide ([`HttpRedirectDecide`]),
//! proposing [`HttpRedirectDecision::FollowWithoutAuth`] whatever the
//! target's origin: the walk runs unauthenticated, and a provider
//! moving its service to another host is what the bootstrap looks for.
//! The terminal URL, on whichever origin, comes back with the
//! response, so a caller never mistakes it for the one it asked. A
//! redirect is followed to `https`, or to `http` from an `http` URL,
//! five times at most: past them, or leaving HTTP or TLS, the walk
//! ends without asking.
//!
//! [`HttpRedirectDecide`]: io_http::coroutine::HttpRedirectDecide

use core::fmt;

use io_free::io::Io;
use io_http::{
    coroutine::{HttpRedirectDecision, HttpSendError, HttpSendParams, http_send},
    rfc3986::redact::HttpUrlLog,
    rfc9110::{request::HttpRequest, response::HttpResponse},
};
use log::{debug, trace};
use url::Url;

use crate::coroutine::{
    DiscoveryHttpIo,
    redirect::{DiscoveryRedirectStep, discovery_redirect_step},
};

/// The end of a redirect walk.
///
/// Its [`Debug`](fmt::Debug) shows the URL through io-http's
/// [`HttpUrlLog`].
#[derive(Clone)]
pub struct DiscoveryHttpWalkOutput {
    /// URL the terminal response came from.
    pub url: Url,
    /// Redirects followed to reach it.
    pub hops: u8,
    /// The terminal, non-redirect response.
    pub response: HttpResponse,
}

impl fmt::Debug for DiscoveryHttpWalkOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryHttpWalkOutput")
            .field("url", &HttpUrlLog(self.url.as_str()))
            .field("hops", &self.hops)
            .field("response", &self.response)
            .finish()
    }
}

/// Sends `request`, replayed as is, only its URL changing, on every
/// redirect followed. Completes with the terminal response, or `None`
/// when a redirect was not followed: the host stopped it, it left HTTP
/// or TLS, or the chain went past the bound.
pub async fn discovery_http_walk<V: DiscoveryHttpIo>(
    io: Io<V>,
    request: HttpRequest,
) -> Result<Option<DiscoveryHttpWalkOutput>, HttpSendError> {
    let mut send = HttpSendParams::new(request);
    let mut hops = 0u8;

    loop {
        trace!(
            "walk {} {}",
            send.request.method,
            HttpUrlLog(send.request.url.as_str())
        );

        let response = http_send(io, send.clone()).await?;
        let proposed = HttpRedirectDecision::FollowWithoutAuth;
        let redirects = usize::from(hops);

        match discovery_redirect_step(io, &send, &response, redirects, proposed).await {
            DiscoveryRedirectStep::Answer => {
                return Ok(Some(DiscoveryHttpWalkOutput {
                    url: send.request.url,
                    hops,
                    response,
                }));
            }
            DiscoveryRedirectStep::Stopped(redirect) => {
                debug!("redirect not followed, end the walk");
                trace!("redirect to {}", HttpUrlLog(redirect.url.as_str()));
                return Ok(None);
            }
            DiscoveryRedirectStep::Follow(next) => {
                trace!("redirected to {}", HttpUrlLog(next.request.url.as_str()));
                hops += 1;
                send = next;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec::Vec};

    use io_http::rfc9110::{response::HttpResponse, status::HttpStatusCode};
    use url::Url;

    use crate::shared::walk::DiscoveryHttpWalkOutput;

    #[test]
    fn the_debug_of_a_walk_output_redacts_its_url() {
        let output = DiscoveryHttpWalkOutput {
            url: Url::parse("https://dav.example.com/dav/?k=s3cr3t").unwrap(),
            hops: 0,
            response: HttpResponse {
                status: HttpStatusCode(204),
                version: "HTTP/1.1".into(),
                headers: Vec::new(),
                body: Vec::new(),
            },
        };

        let shown = format!("{output:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("dav.example.com/dav/"), "{shown}");
    }
}
