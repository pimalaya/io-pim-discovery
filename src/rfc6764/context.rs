//! # DAV context root check (RFC 6764 §6)
//!
//! [`discovery_dav_context_check`] tells whether a URL leads to a
//! CalDAV or CardDAV server before discovery hands it out as a context
//! root. It sends the first request of the RFC 6764 §6 bootstrap, a
//! `PROPFIND` with `Depth: 0` asking for `current-user-principal`,
//! follows any redirect chain (the shared [`discovery_http_walk`]), and
//! accepts the terminal URL when the response is a `207 Multi-Status`,
//! or a `401` carrying a `WWW-Authenticate` challenge (discovery runs
//! unauthenticated, so the credentials a DAV server asks for are the
//! sign of it). A web page answers the method with a 405 or a 200, and
//! is rejected.
//!
//! [`discovery_http_walk`]: crate::shared::walk::discovery_http_walk

use core::{error::Error, fmt};

use alloc::{string::ToString, vec};

use io_free::io::Io;
use io_http::{
    coroutine::HttpSendError,
    rfc3986::redact::HttpUrlLog,
    rfc9110::{request::HttpRequest, response::HttpResponse},
};
use log::trace;
use url::Url;

use crate::{coroutine::DiscoveryHttpIo, shared::walk::discovery_http_walk};

/// Body of the bootstrap `PROPFIND` (RFC 6764 §6, RFC 5397).
const PROPFIND: &str = r#"<?xml version="1.0" encoding="utf-8"?><propfind xmlns="DAV:"><prop><current-user-principal/></prop></propfind>"#;

/// Errors emitted by [`discovery_dav_context_check`].
#[derive(Debug)]
pub enum DiscoveryDavContextError {
    /// The underlying HTTP exchange failed.
    Http(HttpSendError),
}

impl fmt::Display for DiscoveryDavContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(_) => f.write_str("DAV context check failed"),
        }
    }
}

impl Error for DiscoveryDavContextError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Http(err) => Some(err),
        }
    }
}

impl From<HttpSendError> for DiscoveryDavContextError {
    fn from(err: HttpSendError) -> Self {
        Self::Http(err)
    }
}

/// Checks `url`, a candidate context root: the terminal URL of its
/// redirect chain, on whichever origin, or `None` when no DAV server
/// answered there or a redirect was not followed.
pub async fn discovery_dav_context_check<V: DiscoveryHttpIo>(
    io: Io<V>,
    url: &Url,
) -> Result<Option<Url>, DiscoveryDavContextError> {
    let Some(output) = discovery_http_walk(io, propfind(url.clone())).await? else {
        return Ok(None);
    };

    if !is_context_root(&output.response) {
        let status = *output.response.status;
        let url = HttpUrlLog(output.url.as_str());
        trace!("{url} answered {status}, not a DAV server");
        return Ok(None);
    }

    trace!("DAV server answered at {}", HttpUrlLog(output.url.as_str()));
    Ok(Some(output.url))
}

/// Builds the bootstrap `PROPFIND` against `url`.
pub(crate) fn propfind(url: Url) -> HttpRequest {
    HttpRequest {
        method: "PROPFIND".to_string(),
        url,
        headers: vec![
            ("Depth".to_string(), "0".to_string()),
            (
                "Content-Type".to_string(),
                "application/xml; charset=utf-8".to_string(),
            ),
        ],
        body: PROPFIND.as_bytes().to_vec(),
    }
}

/// Whether `response` to the bootstrap `PROPFIND` comes from a DAV
/// server: a `207 Multi-Status`, or a `401` carrying a challenge.
pub(crate) fn is_context_root(response: &HttpResponse) -> bool {
    match *response.status {
        207 => true,
        401 => !response.challenges().is_empty(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use url::Url;

    use crate::{client::IO, rfc6764::context::discovery_dav_context_check, script::*};

    /// Checks `https://dav.example.com/dav/` against `reply`, asserting
    /// the request is the bootstrap `PROPFIND`.
    fn check(reply: Reply) -> Option<Url> {
        let url = Url::parse("https://dav.example.com/dav/").unwrap();
        let run = script(discovery_dav_context_check(IO, &url), vec![reply]);

        let request = run.wire();
        assert!(request.starts_with("PROPFIND /dav/ HTTP/1.1\r\n"));
        assert!(request.contains("Depth: 0\r\n"));
        assert!(request.contains("<current-user-principal/>"));

        run.output.unwrap()
    }

    #[test]
    fn multi_status_is_a_dav_server() {
        let multistatus = Reply::Send(Ok(response(
            207,
            &[("Content-Type", "application/xml")],
            br#"<multistatus xmlns="DAV:"/>"#,
        )));

        let root = check(multistatus).unwrap();
        assert_eq!(root.as_str(), "https://dav.example.com/dav/");
    }

    #[test]
    fn challenged_401_is_a_dav_server() {
        let challenge = send_with(401, &[("WWW-Authenticate", "Basic realm=\"sabre/dav\"")]);

        assert!(check(challenge).is_some());
    }

    #[test]
    fn unchallenged_401_is_not_a_dav_server() {
        assert!(check(send(401, b"Unauthorized")).is_none());
    }

    #[test]
    fn web_page_rejecting_propfind_is_not_a_dav_server() {
        let page = Reply::Send(Ok(response(
            405,
            &[("Content-Type", "text/html")],
            b"<html></html>",
        )));

        assert!(check(page).is_none());
    }
}
