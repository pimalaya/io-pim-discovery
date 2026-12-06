//! # `.well-known/{caldav,carddav}` probe (RFC 6764 §5)
//!
//! [`discovery_dav_well_known_probe`] sends the bootstrap `PROPFIND`
//! of the [`context`] check to `<origin>/.well-known/{service}`,
//! follows the redirect chain, and reports its terminal URL as the DAV
//! context root when the origin redirected at least once and a DAV
//! server answered at the end. A web page at the end of the chain, such
//! as the login form an apex domain bounces `.well-known/*` onto, or an
//! origin that does not redirect, resolves to `None`.
//!
//! Each redirect asks the host to decide, proposing to follow it, as
//! the shared walk says; the root found comes back as the URL the
//! chain ended at, whichever its origin.
//!
//! Discovery runs unauthenticated by design (RFC 6764 bootstrap); the
//! per-user principal walk that needs credentials lives in the WebDAV
//! client, not here.
//!
//! [`context`]: crate::rfc6764::context

use core::{error::Error, fmt};

use io_free::io::Io;
use io_http::{coroutine::HttpSendError, rfc3986::redact::HttpUrlLog};
use log::trace;
use url::Url;

use crate::{
    coroutine::DiscoveryHttpIo,
    rfc6764::{
        context::{is_context_root, propfind},
        service::DiscoveryDavService,
    },
    shared::walk::discovery_http_walk,
};

/// Errors emitted by [`discovery_dav_well_known_probe`].
#[derive(Debug)]
pub enum DiscoveryDavWellKnownProbeError {
    /// The underlying HTTP exchange failed.
    Http(HttpSendError),
}

impl fmt::Display for DiscoveryDavWellKnownProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(_) => f.write_str("DAV well-known probe failed"),
        }
    }
}

impl Error for DiscoveryDavWellKnownProbeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Http(err) => Some(err),
        }
    }
}

impl From<HttpSendError> for DiscoveryDavWellKnownProbeError {
    fn from(err: HttpSendError) -> Self {
        Self::Http(err)
    }
}

/// Probes `.well-known/{service}` on `origin`, a scheme + host + port
/// root such as `https://carddav.example.com/`: the context root, or
/// `None` when the origin did not redirect to a DAV server.
pub async fn discovery_dav_well_known_probe<V: DiscoveryHttpIo>(
    io: Io<V>,
    origin: &Url,
    service: DiscoveryDavService,
) -> Result<Option<Url>, DiscoveryDavWellKnownProbeError> {
    let mut url = origin.clone();
    url.set_path(service.well_known_path());

    let Some(output) = discovery_http_walk(io, propfind(url)).await? else {
        return Ok(None);
    };

    let status = *output.response.status;

    if output.hops == 0 {
        trace!("well-known answered {status} without redirect");
        return Ok(None);
    }

    if !is_context_root(&output.response) {
        let url = HttpUrlLog(output.url.as_str());
        trace!("well-known led to {url}, which answered {status}, not a DAV server");
        return Ok(None);
    }

    trace!(
        "well-known led to DAV context root {}",
        HttpUrlLog(output.url.as_str())
    );

    Ok(Some(output.url))
}

#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use url::Url;

    use crate::{
        client::IO,
        rfc6764::{service::DiscoveryDavService, well_known::discovery_dav_well_known_probe},
        script::*,
    };

    /// Probes `.well-known/caldav` on `https://example.com/`, answering
    /// each request of the redirect chain with the next of `replies`.
    fn probe(replies: Vec<Reply>) -> Option<Url> {
        let origin = Url::parse("https://example.com/").unwrap();
        let probe = discovery_dav_well_known_probe(IO, &origin, DiscoveryDavService::Caldav);
        let run = script(probe, replies);

        assert!(
            run.requests()[0]
                .url
                .as_str()
                .ends_with("/.well-known/caldav")
        );
        run.output.unwrap()
    }

    #[test]
    fn redirect_chain_is_followed_to_the_dav_server() {
        let root = probe(vec![
            send_with(
                301,
                &[("Location", "https://dav.example.com/.well-known/caldav")],
            ),
            send_with(
                301,
                &[("Location", "https://dav.example.com/dav/calendars")],
            ),
            send_with(401, &[("WWW-Authenticate", "Basic realm=\"dav\", Bearer")]),
        ]);

        assert_eq!(
            root.unwrap().as_str(),
            "https://dav.example.com/dav/calendars"
        );
    }

    #[test]
    fn redirect_to_a_login_page_is_not_a_context_root() {
        let root = probe(vec![
            send_with(301, &[("Location", "https://login.example.com/login")]),
            Reply::Send(Ok(response(
                405,
                &[("Content-Type", "text/html")],
                b"<html></html>",
            ))),
        ]);

        assert!(root.is_none());
    }

    #[test]
    fn origin_without_redirect_is_not_a_context_root() {
        let root = probe(vec![send_with(
            401,
            &[("WWW-Authenticate", "Basic realm=\"dav\"")],
        )]);

        assert!(root.is_none());
    }
}
