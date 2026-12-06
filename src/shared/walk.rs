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

use crate::coroutine::{DiscoveryHttpIo, DiscoveryRedirectStep, discovery_redirect_step};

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
    use io_http::{coroutine::HttpRedirectDecision, rfc9110::request::HttpRequest};
    use url::Url;

    use crate::{client::IO, script::*, shared::walk::discovery_http_walk};

    /// Walks from `from`, answered with a redirect to `to`, then, when
    /// `followed`, with a 204 at the target: the URL the walk ended at,
    /// `None` when it stopped.
    fn redirected(from: &str, to: &str, followed: bool) -> Option<Url> {
        let request = HttpRequest::get(Url::parse(from).unwrap());
        let mut replies = vec![send_with(301, &[("Location", to)])];

        if followed {
            replies.push(send(204, b""));
        }

        let run = script(discovery_http_walk(IO, request), replies);
        run.output.unwrap().map(|output| output.url)
    }

    #[test]
    fn a_redirect_is_followed_over_http_only_and_never_out_of_tls() {
        let https = "https://example.com/.well-known/caldav";
        let http = "http://example.com/.well-known/caldav";

        assert_eq!(redirected(https, "tcp://10.0.0.5:6379/x", false), None);
        assert_eq!(redirected(http, "tcp://10.0.0.5:6379/x", false), None);
        assert_eq!(redirected(https, "http://example.com/dav/", false), None);

        for (from, to) in [
            (https, "https://dav.example.com/dav/"),
            (http, "https://dav.example.com/dav/"),
            (http, "http://dav.example.com/dav/"),
        ] {
            assert_eq!(redirected(from, to, true).unwrap().as_str(), to);
        }
    }

    #[test]
    fn a_redirect_leaving_tls_is_never_asked_whatever_the_host_would_decide() {
        let request = HttpRequest::get(Url::parse("https://example.com/").unwrap());
        let replies = vec![send_with(302, &[("Location", "http://example.com/x")])];
        let run = script(discovery_http_walk(IO, request), replies);

        assert!(run.output.as_ref().unwrap().is_none());
        assert!(run.decides().is_empty());
    }

    #[test]
    fn the_walk_proposes_to_follow_unauthenticated_and_the_host_decides() {
        let redirect = || send_with(302, &[("Location", "https://other.example/x")]);
        let request = || HttpRequest::get(Url::parse("https://example.com/").unwrap());

        let run = script(
            discovery_http_walk(IO, request()),
            vec![redirect(), send(204, b"")],
        );
        let decides = run.decides();
        assert_eq!(decides.len(), 1);
        assert_eq!(decides[0].proposed, HttpRedirectDecision::FollowWithoutAuth);
        assert!(!decides[0].same_origin);
        let output = run.output.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(output.url.as_str(), "https://other.example/x");
        assert_eq!(output.hops, 1);

        let replies = vec![redirect(), decide(HttpRedirectDecision::Stop)];
        let stopped = script(discovery_http_walk(IO, request()), replies);
        assert!(stopped.output.as_ref().unwrap().is_none());
        assert_eq!(stopped.requests().len(), 1);
    }

    #[test]
    fn the_walk_stops_after_five_redirects() {
        let request = HttpRequest::get(Url::parse("https://example.com/").unwrap());
        let replies = (0..6)
            .map(|_| send_with(301, &[("Location", "/again")]))
            .collect();
        let run = script(discovery_http_walk(IO, request), replies);

        assert!(run.output.as_ref().unwrap().is_none());
        assert_eq!(run.requests().len(), 6);
        assert_eq!(run.decides().len(), 5);
    }

    #[test]
    fn the_debug_of_a_walk_output_redacts_its_url() {
        let output = crate::shared::walk::DiscoveryHttpWalkOutput {
            url: Url::parse("https://dav.example.com/dav/?k=s3cr3t").unwrap(),
            hops: 0,
            response: response(204, &[], b""),
        };

        let shown = alloc::format!("{output:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("dav.example.com/dav/"), "{shown}");
    }
}
