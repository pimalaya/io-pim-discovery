//! # Combined RFC 8620 resolve
//!
//! [`discovery_jmap_resolve`] turns a bare domain into a JMAP Session
//! resource URL by chaining the two RFC 8620 §2.2 mechanisms:
//!
//! 1. An SRV lookup on `_jmap._tcp.<domain>`, picking the best record
//!    to fix the origin host and port (the session is always HTTPS).
//! 2. A `.well-known/jmap` probe on that origin, following any
//!    redirect chain to the session resource.
//!
//! When the domain publishes no SRV record it falls back to
//! `https://<domain>:443/` and probes `.well-known/jmap` there. An
//! origin whose redirect chain ends on neither a session object nor a
//! challenged 401 means no JMAP service: the resolve fails with
//! [`DiscoveryJmapResolveError::NotFound`].

use core::{error::Error, fmt};

use alloc::{
    format,
    string::{String, ToString},
};

use io_free::io::Io;
use io_http::rfc3986::redact::HttpUrlLog;
use log::{debug, trace};
use url::{Host, ParseError, Url};

use crate::{
    coroutine::DiscoveryIo,
    rfc6186::srv::discovery_dns_srv_lookup,
    rfc8620::well_known::{
        DiscoveryJmapSessionResource, DiscoveryJmapWellKnownError, discovery_jmap_well_known_probe,
    },
};

/// Errors emitted by [`discovery_jmap_resolve`].
///
/// Its [`Display`](fmt::Display) and [`Debug`](fmt::Debug) show the
/// URLs through io-http's [`HttpUrlLog`]. [`Self::WellKnownProbe`] is
/// transparent: it shows the probe's message and hands on its source.
pub enum DiscoveryJmapResolveError {
    /// An error occurred during the `.well-known/jmap` probe step.
    WellKnownProbe(DiscoveryJmapWellKnownError),
    /// The domain or the SRV record yielded a host/port that is not a
    /// host name, or a URL that could not be parsed.
    InvalidOrigin(String, ParseError),
    /// No JMAP session resource was found at the resolved origin.
    NotFound(Url),
}

impl fmt::Display for DiscoveryJmapResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WellKnownProbe(err) => fmt::Display::fmt(err, f),
            Self::InvalidOrigin(raw, _) => write!(
                f,
                "RFC 8620 resolve built an invalid origin URL `{}`",
                HttpUrlLog(raw)
            ),
            Self::NotFound(url) => write!(
                f,
                "RFC 8620 resolve found no JMAP session on `{}`",
                HttpUrlLog(url.as_str())
            ),
        }
    }
}

impl Error for DiscoveryJmapResolveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::WellKnownProbe(err) => err.source(),
            Self::InvalidOrigin(_, err) => Some(err),
            Self::NotFound(_) => None,
        }
    }
}

impl From<DiscoveryJmapWellKnownError> for DiscoveryJmapResolveError {
    fn from(err: DiscoveryJmapWellKnownError) -> Self {
        Self::WellKnownProbe(err)
    }
}

impl fmt::Debug for DiscoveryJmapResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::WellKnownProbe(err) => f.debug_tuple("WellKnownProbe").field(err).finish(),
            Self::InvalidOrigin(raw, err) => f
                .debug_tuple("InvalidOrigin")
                .field(&HttpUrlLog(raw))
                .field(err)
                .finish(),
            Self::NotFound(url) => f
                .debug_tuple("NotFound")
                .field(&HttpUrlLog(url.as_str()))
                .finish(),
        }
    }
}

/// The session resource found by [`discovery_jmap_resolve`].
///
/// Its derived [`Debug`](core::fmt::Debug) shows the session URL as the
/// session resource's does, through io-http's `HttpUrlLog`.
#[derive(Clone, Debug)]
pub struct DiscoveryJmapResolveOutput {
    /// The JMAP Session resource.
    pub session: DiscoveryJmapSessionResource,
    /// Whether an SRV record named the origin, not the domain itself.
    pub srv: bool,
}

/// Resolves `domain` to its JMAP session resource, the SRV lookup
/// asked of `resolver` (a `tcp://host:port` resolver or an RFC 8484
/// one).
///
/// An unreachable resolver (mobile networks routinely block outbound
/// DNS) does not fail the resolve: it proceeds as if no SRV record was
/// published and probes `.well-known/jmap` on the domain itself, whose
/// host the HTTP connection resolves through the system.
pub async fn discovery_jmap_resolve<V: DiscoveryIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<DiscoveryJmapResolveOutput, DiscoveryJmapResolveError> {
    let domain = domain.trim_matches('.');
    let qname = format!("_jmap._tcp.{domain}");

    let best = match discovery_dns_srv_lookup(io, resolver, &qname).await {
        Ok(records) => records.into_iter().next().map(|record| {
            let srv = record.rdata;
            let host = srv.name.to_string().trim_end_matches('.').to_string();
            (host, srv.port.get())
        }),
        Err(err) => {
            debug!("skip failed SRV lookup, probe .well-known/jmap");
            trace!("{err:?}");
            None
        }
    };

    let srv = best.is_some();
    let origin = jmap_origin(domain, best)?;

    match discovery_jmap_well_known_probe(io, &origin).await? {
        Some(session) => Ok(DiscoveryJmapResolveOutput { session, srv }),
        None => Err(DiscoveryJmapResolveError::NotFound(origin)),
    }
}

/// The origin the SRV record `srv` names, or `https` on `domain`
/// without one. RFC 8620 §2.2: the session resource is always HTTPS,
/// whatever the SRV record's port.
fn jmap_origin(domain: &str, srv: Option<(String, u16)>) -> Result<Url, DiscoveryJmapResolveError> {
    let (host, port) = srv.unwrap_or_else(|| (domain.to_string(), 443));
    let raw = format!("https://{host}:{port}/");

    if let Err(err) = Host::parse(&host) {
        return Err(DiscoveryJmapResolveError::InvalidOrigin(raw, err));
    }

    Url::parse(&raw).map_err(|err| DiscoveryJmapResolveError::InvalidOrigin(raw, err))
}

#[cfg(test)]
mod tests {
    use crate::rfc8620::resolve::jmap_origin;

    #[test]
    fn a_domain_that_is_not_a_host_name_builds_no_origin() {
        assert!(jmap_origin("example.org:8443/x?", None).is_err());
        assert!(jmap_origin("example.org", Some(("jmap.example.net/x?".into(), 443))).is_err());
    }
}
