//! # HTTP authentication scheme probe (RFC 9110 §11.6.1)
//!
//! [`discovery_auth_probe`] GETs a URL unauthenticated, follows any
//! redirect chain (the shared [`discovery_http_walk`]), and reports the
//! lowercased authentication schemes the terminal response advertised
//! through `WWW-Authenticate` (a 401 per RFC 9110 §11.6.1; empty when
//! the response carried none). This is how a client learns which
//! schemes an HTTP service accepts, per service: account-level
//! configuration documents cannot express that a provider takes
//! passwords on CardDAV but only bearer tokens on JMAP (fastmail does
//! exactly this).
//!
//! [`discovery_http_walk`]: crate::shared::walk::discovery_http_walk

use alloc::{string::String, vec::Vec};

use io_free::io::Io;
use io_http::{
    coroutine::HttpSendError,
    rfc3986::redact::HttpUrlLog,
    rfc9110::{request::HttpRequest, response::HttpResponse},
};
use log::trace;
use thiserror::Error;
use url::Url;

use crate::{coroutine::DiscoveryHttpIo, shared::walk::discovery_http_walk};

/// Errors emitted by [`discovery_auth_probe`].
#[derive(Debug, Error)]
pub enum DiscoveryProbeAuthError {
    /// The HTTP exchange failed.
    #[error("Authentication scheme probe failed: {0}")]
    Http(#[from] HttpSendError),
}

/// Probes `target`, any HTTP URL: the schemes its terminal response
/// advertised, empty when it advertised none or a redirect was not
/// followed.
pub async fn discovery_auth_probe<V: DiscoveryHttpIo>(
    io: Io<V>,
    target: &Url,
) -> Result<Vec<String>, DiscoveryProbeAuthError> {
    let request = HttpRequest::get(target.clone());

    let Some(output) = discovery_http_walk(io, request).await? else {
        return Ok(Vec::new());
    };

    let schemes = auth_schemes(&output.response);

    trace!(
        "auth probe answered {} at {} (schemes {schemes:?})",
        *output.response.status,
        HttpUrlLog(output.url.as_str()),
    );

    Ok(schemes)
}

/// Lowercased scheme names of every `WWW-Authenticate` challenge of
/// the response (parsed by io-http's rfc9110 challenge module).
pub fn auth_schemes(response: &HttpResponse) -> Vec<String> {
    response
        .challenges()
        .into_iter()
        .map(|challenge| challenge.scheme)
        .collect()
}
