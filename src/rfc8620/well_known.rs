//! # `.well-known/jmap` session probe (RFC 8620 §2.2)
//!
//! [`discovery_jmap_well_known_probe`] GETs `<origin>/.well-known/jmap`
//! and follows any redirect chain (RFC 8620 locates the session
//! resource "following any redirects"; apex domains routinely bounce
//! through marketing hosts), then validates the terminal response
//! before reporting it as the JMAP Session resource. A 2xx qualifies
//! when its body is a session object (RFC 8620 §2: `capabilities`
//! holding the core capability, and `apiUrl`), whatever its content
//! type. A 401 qualifies when it carries a `WWW-Authenticate`
//! challenge: discovery runs unauthenticated by design, so the
//! credentials it asks for are the only sign of the session. Anything
//! else, including the HTML login page an apex domain bounces
//! `.well-known/*` onto, resolves to `None` (no JMAP behind that
//! origin). The walk itself is the shared [`discovery_http_walk`]: the
//! session found comes back at the URL the chain ended at.
//!
//! [`discovery_http_walk`]: crate::shared::walk::discovery_http_walk

use core::{error::Error, fmt};

use alloc::{string::String, vec::Vec};

use io_free::io::Io;
use io_http::{
    coroutine::HttpSendError, rfc3986::redact::HttpUrlLog, rfc9110::request::HttpRequest,
};
use log::trace;
use serde_json::Value;
use url::Url;

use crate::{coroutine::DiscoveryHttpIo, rfc9110::auth_schemes, shared::walk::discovery_http_walk};

/// The capability every JMAP session advertises (RFC 8620 §2).
const JMAP_CORE: &str = "urn:ietf:params:jmap:core";

/// Errors emitted by [`discovery_jmap_well_known_probe`].
#[derive(Debug)]
pub enum DiscoveryJmapWellKnownError {
    /// The underlying HTTP exchange failed.
    Http(HttpSendError),
}

impl fmt::Display for DiscoveryJmapWellKnownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(_) => f.write_str("JMAP well-known probe failed"),
        }
    }
}

impl Error for DiscoveryJmapWellKnownError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Http(err) => Some(err),
        }
    }
}

impl From<HttpSendError> for DiscoveryJmapWellKnownError {
    fn from(err: HttpSendError) -> Self {
        Self::Http(err)
    }
}

/// The JMAP Session resource located by the probe: its URL and the
/// lowercased authentication schemes its unauthenticated 401
/// advertised through `WWW-Authenticate` (empty when the terminal
/// response was a 2xx, or advertised nothing).
///
/// Its [`Debug`](fmt::Debug) shows the URL through io-http's
/// [`HttpUrlLog`].
#[derive(Clone)]
pub struct DiscoveryJmapSessionResource {
    /// URL of the JMAP Session resource (RFC 8620 §2).
    pub url: Url,
    /// Lowercased auth-scheme names from the terminal `WWW-Authenticate`
    /// response (empty on 2xx or when no schemes were advertised).
    pub auth_schemes: Vec<String>,
}

impl fmt::Debug for DiscoveryJmapSessionResource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryJmapSessionResource")
            .field("url", &HttpUrlLog(self.url.as_str()))
            .field("auth_schemes", &self.auth_schemes)
            .finish()
    }
}

/// Probes `.well-known/jmap` on `origin`, a scheme + host + port root
/// such as `https://api.example.com/`: the session resource, or `None`
/// when the origin serves no JMAP.
pub async fn discovery_jmap_well_known_probe<V: DiscoveryHttpIo>(
    io: Io<V>,
    origin: &Url,
) -> Result<Option<DiscoveryJmapSessionResource>, DiscoveryJmapWellKnownError> {
    let mut url = origin.clone();
    url.set_path("/.well-known/jmap");

    let request = HttpRequest::get(url).header("Accept", "application/json");

    let Some(output) = discovery_http_walk(io, request).await? else {
        trace!("well-known jmap redirect not followed, no JMAP behind this origin");
        return Ok(None);
    };

    let status = *output.response.status;
    let auth_schemes = auth_schemes(&output.response);

    let session = match status {
        200..=299 => is_session(&output.response.body),
        401 => !auth_schemes.is_empty(),
        _ => false,
    };

    if !session {
        trace!("well-known jmap answered {status} without a session, no JMAP behind this origin");
        return Ok(None);
    }

    trace!(
        "well-known jmap answered {status}, session lives at {} (schemes {auth_schemes:?})",
        HttpUrlLog(output.url.as_str())
    );

    Ok(Some(DiscoveryJmapSessionResource {
        url: output.url,
        auth_schemes,
    }))
}

/// Whether `body` is a JMAP Session object (RFC 8620 §2): a JSON
/// object whose `capabilities` hold the core capability, with an
/// `apiUrl` string.
fn is_session(body: &[u8]) -> bool {
    let Ok(session) = serde_json::from_slice::<Value>(body) else {
        return false;
    };

    let core = session
        .get("capabilities")
        .and_then(Value::as_object)
        .is_some_and(|capabilities| capabilities.contains_key(JMAP_CORE));

    core && session.get("apiUrl").is_some_and(Value::is_string)
}

#[cfg(test)]
mod tests {
    use alloc::{string::String, vec, vec::Vec};

    use url::Url;

    use crate::{
        client::IO,
        rfc8620::well_known::{
            DiscoveryJmapSessionResource, DiscoveryJmapWellKnownError,
            discovery_jmap_well_known_probe,
        },
        script::*,
    };

    const SESSION: &[u8] = br#"{"capabilities":{"urn:ietf:params:jmap:core":{}},"apiUrl":"https://jmap.example.com/api/"}"#;

    /// Probes `https://example.com/` against `replies`, checking the
    /// request asks for JSON.
    fn probe(
        replies: Vec<Reply>,
    ) -> Run<Result<Option<DiscoveryJmapSessionResource>, DiscoveryJmapWellKnownError>> {
        let origin = Url::parse("https://example.com/").unwrap();
        let run = script(discovery_jmap_well_known_probe(IO, &origin), replies);

        let request = crate::script::wire(run.requests()[0]).to_ascii_lowercase();
        assert!(request.contains("accept: application/json\r\n"));

        run
    }

    /// The session of a probe answered with `reply` alone.
    fn resolved(reply: Reply) -> Option<DiscoveryJmapSessionResource> {
        probe(vec![reply]).output.unwrap()
    }

    #[test]
    fn html_login_page_is_not_a_session() {
        let html = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "text/html")],
            b"<html>login</html>",
        )));

        assert!(resolved(html).is_none());
    }

    #[test]
    fn json_without_core_capability_is_not_a_session() {
        let json = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "application/json")],
            br#"{"capabilities":{},"apiUrl":"https://jmap.example.com/api/"}"#,
        )));

        assert!(resolved(json).is_none());
    }

    #[test]
    fn session_object_is_a_session_whatever_its_content_type() {
        let json = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "text/plain")],
            SESSION,
        )));

        let session = resolved(json).unwrap();
        assert_eq!(session.url.as_str(), "https://example.com/.well-known/jmap");
        assert!(session.auth_schemes.is_empty());
    }

    #[test]
    fn unchallenged_401_is_not_a_session() {
        let portal = Reply::Send(Ok(response(
            401,
            &[("Content-Type", "text/plain")],
            b"Unauthorized",
        )));

        assert!(resolved(portal).is_none());
    }

    #[test]
    fn challenged_401_is_a_session() {
        let challenge = Reply::Send(Ok(response(
            401,
            &[
                ("Content-Type", "text/plain"),
                (
                    "WWW-Authenticate",
                    "Bearer resource_metadata=\"https://example.com/meta\"",
                ),
            ],
            b"No Authorization header",
        )));

        let session = resolved(challenge).unwrap();
        assert_eq!(session.auth_schemes, vec![String::from("bearer")]);
    }

    #[test]
    fn session_is_validated_at_the_end_of_the_redirect_chain() {
        let redirect = send_with(301, &[("Location", "https://jmap.example.com/session")]);
        let json = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "application/json")],
            SESSION,
        )));
        let run = probe(vec![redirect, json]);

        assert_eq!(
            run.requests()[1].url.as_str(),
            "https://jmap.example.com/session"
        );
        let session = run.output.unwrap().unwrap();
        assert_eq!(session.url.as_str(), "https://jmap.example.com/session");
    }

    #[test]
    fn the_debug_of_a_session_resource_redacts_its_url() {
        let session = DiscoveryJmapSessionResource {
            url: Url::parse("https://jmap.example.com/session?k=s3cr3t").unwrap(),
            auth_schemes: Vec::new(),
        };

        let shown = alloc::format!("{session:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("jmap.example.com/session"), "{shown}");
    }
}
