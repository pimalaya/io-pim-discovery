//! # Redirect step
//!
//! The redirect step shared by the HTTP probes.

use io_free::{io::Io, vocab::Yields};
use io_http::{
    coroutine::{HttpRedirectDecide, HttpRedirectDecision, HttpSendParams, http_redirect_follow},
    rfc3986::redact::HttpUrlLog,
    rfc9110::{response::HttpResponse, send::HttpRedirect},
};
use log::{debug, trace};
use url::Url;

use crate::coroutine::DISCOVERY_MAX_REDIRECTS;

/// What comes after a response to a discovery request.
pub(crate) enum DiscoveryRedirectStep {
    /// The response is no redirect: it is the answer.
    Answer,
    /// The response is a redirect not followed: past the bound, leaving
    /// HTTP or TLS, or stopped by the host.
    Stopped(HttpRedirect),
    /// The redirect is followed: the next exchange to send.
    Follow(HttpSendParams),
}

/// Whether a redirect from `from` to `to` stays on HTTP and in TLS: to
/// `https` always, to `http` only from `http`.
fn discovery_redirect_kept(from: &Url, to: &Url) -> bool {
    match to.scheme() {
        "https" => true,
        "http" => from.scheme() == "http",
        _ => false,
    }
}

/// Reads `response`, the answer to `sent`, after `redirects` redirects
/// followed: a redirect within the bounds asks [`HttpRedirectDecide`]
/// through io-http's [`http_redirect_follow`], proposing `proposed`.
pub(crate) async fn discovery_redirect_step<V: Yields<HttpRedirectDecide>>(
    io: Io<V>,
    sent: &HttpSendParams,
    response: &HttpResponse,
    redirects: usize,
    proposed: HttpRedirectDecision,
) -> DiscoveryRedirectStep {
    let from = &sent.request.url;

    let Some(redirect) = HttpRedirect::from_response(from, response) else {
        return DiscoveryRedirectStep::Answer;
    };

    if redirects >= DISCOVERY_MAX_REDIRECTS {
        debug!("redirected more than {DISCOVERY_MAX_REDIRECTS} times, give up");
        return DiscoveryRedirectStep::Stopped(redirect);
    }

    if !discovery_redirect_kept(from, &redirect.url) {
        debug!("redirect leaves HTTP or TLS, give up");
        trace!(
            "{} -> {}",
            HttpUrlLog(from.as_str()),
            HttpUrlLog(redirect.url.as_str())
        );
        return DiscoveryRedirectStep::Stopped(redirect);
    }

    match http_redirect_follow(io, sent, response, |_| proposed).await {
        Some(next) => DiscoveryRedirectStep::Follow(next),
        None => DiscoveryRedirectStep::Stopped(redirect),
    }
}
