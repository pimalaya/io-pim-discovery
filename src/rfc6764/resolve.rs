//! # Combined RFC 6764 resolve
//!
//! [`discovery_dav_resolve`] turns a bare domain into a CalDAV/CardDAV
//! context root by chaining the three RFC 6764 mechanisms:
//!
//! 1. SRV lookups (§3), picking the best record for the requested
//!    service (secure `_caldavs`/`_carddavs` first, plain
//!    `_caldav`/`_carddav` next) to fix the origin host and port.
//! 2. A TXT `path` lookup (§4) on that same SRV name: when present,
//!    its path joined onto the origin is the first candidate. A
//!    failed lookup, or a value that is no absolute path (starting
//!    with one `/`), counts as no path.
//! 3. A `.well-known` probe (§5) on the origin, following the
//!    context-path redirect chain.
//! 4. The origin itself.
//!
//! Every candidate is checked by [`discovery_dav_context_check`] and
//! the first one leading to a DAV server wins; when none does, the
//! resolve fails with [`DiscoveryDavResolveError::NotFound`]. When the
//! domain publishes no SRV record the origin is
//! `https://<domain>:443/`.
//!
//! The DNS lookups share one connection to the resolver, closed before
//! the HTTP probes start.
//!
//! [`discovery_dav_context_check`]: crate::rfc6764::context::discovery_dav_context_check

use core::{error::Error, fmt};

use alloc::{format, string::String};

use io_free::io::Io;
use io_http::rfc3986::redact::HttpUrlLog;
use log::{debug, trace};
use url::{Host, Url};

use crate::{
    coroutine::DiscoveryIo,
    rfc6186::service::DiscoverySrvService,
    rfc6764::{
        context::{DiscoveryDavContextError, discovery_dav_context_check},
        discover::{DiscoveryDavSrvLookupError, dav_srv_lookup},
        service::DiscoveryDavService,
        txt::{DiscoveryDavTxtLookupError, dav_txt_lookup},
        well_known::{DiscoveryDavWellKnownProbeError, discovery_dav_well_known_probe},
    },
    shared::dns::DiscoveryDns,
};

/// Errors emitted by [`discovery_dav_resolve`].
///
/// Its [`Display`](fmt::Display) and [`Debug`](fmt::Debug) show the
/// URLs through io-http's [`HttpUrlLog`]. The variants wrapping a step's
/// error are transparent: they show its message and hand on its source.
pub enum DiscoveryDavResolveError {
    /// One of the four RFC 6764 §3 SRV lookups failed.
    SrvLookup(DiscoveryDavSrvLookupError),
    /// The RFC 6764 §4 TXT `path` lookup failed.
    TxtLookup(DiscoveryDavTxtLookupError),
    /// The RFC 6764 §5 `.well-known` probe failed.
    WellKnownProbe(DiscoveryDavWellKnownProbeError),
    /// Checking a candidate context root failed.
    Context(DiscoveryDavContextError),
    /// The scheme + host + port assembled from SRV records did not
    /// form a valid URL, or the host is not a host name.
    InvalidOrigin(String, url::ParseError),
    /// Joining the TXT `path` value onto the origin URL failed.
    InvalidPath(String, url::ParseError),
    /// No candidate context root led to a DAV server.
    NotFound(Url),
}

impl fmt::Display for DiscoveryDavResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SrvLookup(err) => fmt::Display::fmt(err, f),
            Self::TxtLookup(err) => fmt::Display::fmt(err, f),
            Self::WellKnownProbe(err) => fmt::Display::fmt(err, f),
            Self::Context(err) => fmt::Display::fmt(err, f),
            Self::InvalidOrigin(raw, _) => write!(
                f,
                "RFC 6764 resolve built an invalid origin URL `{}`",
                HttpUrlLog(raw)
            ),
            Self::InvalidPath(path, _) => {
                write!(f, "RFC 6764 resolve could not apply TXT path `{path}`")
            }
            Self::NotFound(url) => write!(
                f,
                "RFC 6764 resolve found no DAV server on `{}`",
                HttpUrlLog(url.as_str())
            ),
        }
    }
}

impl Error for DiscoveryDavResolveError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::SrvLookup(err) => err.source(),
            Self::TxtLookup(err) => err.source(),
            Self::WellKnownProbe(err) => err.source(),
            Self::Context(err) => err.source(),
            Self::InvalidOrigin(_, err) | Self::InvalidPath(_, err) => Some(err),
            Self::NotFound(_) => None,
        }
    }
}

impl From<DiscoveryDavSrvLookupError> for DiscoveryDavResolveError {
    fn from(err: DiscoveryDavSrvLookupError) -> Self {
        Self::SrvLookup(err)
    }
}

impl From<DiscoveryDavTxtLookupError> for DiscoveryDavResolveError {
    fn from(err: DiscoveryDavTxtLookupError) -> Self {
        Self::TxtLookup(err)
    }
}

impl From<DiscoveryDavWellKnownProbeError> for DiscoveryDavResolveError {
    fn from(err: DiscoveryDavWellKnownProbeError) -> Self {
        Self::WellKnownProbe(err)
    }
}

impl From<DiscoveryDavContextError> for DiscoveryDavResolveError {
    fn from(err: DiscoveryDavContextError) -> Self {
        Self::Context(err)
    }
}

impl fmt::Debug for DiscoveryDavResolveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::SrvLookup(err) => f.debug_tuple("SrvLookup").field(err).finish(),
            Self::TxtLookup(err) => f.debug_tuple("TxtLookup").field(err).finish(),
            Self::WellKnownProbe(err) => f.debug_tuple("WellKnownProbe").field(err).finish(),
            Self::Context(err) => f.debug_tuple("Context").field(err).finish(),
            Self::InvalidOrigin(raw, err) => f
                .debug_tuple("InvalidOrigin")
                .field(&HttpUrlLog(raw))
                .field(err)
                .finish(),
            Self::InvalidPath(path, err) => {
                f.debug_tuple("InvalidPath").field(path).field(err).finish()
            }
            Self::NotFound(url) => f
                .debug_tuple("NotFound")
                .field(&HttpUrlLog(url.as_str()))
                .finish(),
        }
    }
}

/// The context root found by [`discovery_dav_resolve`].
///
/// Its [`Debug`](fmt::Debug) shows the root through io-http's
/// [`HttpUrlLog`].
#[derive(Clone, Eq, PartialEq)]
pub struct DiscoveryDavResolveOutput {
    /// The DAV context root.
    pub root: Url,
    /// Whether an SRV record named the origin, not the domain itself.
    pub srv: bool,
}

impl fmt::Debug for DiscoveryDavResolveOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryDavResolveOutput")
            .field("root", &HttpUrlLog(self.root.as_str()))
            .field("srv", &self.srv)
            .finish()
    }
}

/// Resolves `service` on `domain` to its DAV context root, the SRV and
/// TXT lookups asked of `resolver` (a `tcp://host:port` resolver or an
/// RFC 8484 one).
///
/// With `secure_only`, the plain `_caldav` / `_carddav` record is
/// ignored, so that no `http://` origin is built: the origin is then
/// the TLS record's, or `https` on the domain.
///
/// An unreachable resolver (mobile networks routinely block outbound
/// DNS) does not fail the resolve: it proceeds as if no SRV record was
/// published and probes the domain itself, whose host the HTTP
/// connection resolves through the system.
pub async fn discovery_dav_resolve<V: DiscoveryIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
    service: DiscoveryDavService,
    secure_only: bool,
) -> Result<DiscoveryDavResolveOutput, DiscoveryDavResolveError> {
    let domain = domain.trim_matches('.');
    let mut dns = DiscoveryDns::new(resolver);
    let located = dav_locate(io, &mut dns, domain, service, secure_only).await;
    dns.close(io).await;

    let (origin, srv, path) = located?;

    if let Some(path) = path {
        let root = match origin.join(&path) {
            Ok(root) => root,
            Err(err) => return Err(DiscoveryDavResolveError::InvalidPath(path, err)),
        };

        if root.origin() != origin.origin() {
            debug!("skip TXT path leaving the origin, probe .well-known");
        } else if let Some(root) = discovery_dav_context_check(io, &root).await? {
            return Ok(DiscoveryDavResolveOutput { root, srv });
        } else {
            debug!("skip TXT path leading to no DAV server, probe .well-known");
        }
    }

    if let Some(root) = discovery_dav_well_known_probe(io, &origin, service).await? {
        return Ok(DiscoveryDavResolveOutput { root, srv });
    }

    match discovery_dav_context_check(io, &origin).await? {
        Some(root) => Ok(DiscoveryDavResolveOutput { root, srv }),
        None => Err(DiscoveryDavResolveError::NotFound(origin)),
    }
}

/// The DNS half of the resolve: the origin, whether an SRV record named
/// it, and the TXT `path` of that record's name.
///
/// RFC 6764 §6 queries the TXT `path` record only for a name that
/// published an SRV record: with no SRV record there is no service name
/// to look up.
async fn dav_locate<V: DiscoveryIo>(
    io: Io<V>,
    dns: &mut DiscoveryDns<'_>,
    domain: &str,
    service: DiscoveryDavService,
    secure_only: bool,
) -> Result<(Url, bool, Option<String>), DiscoveryDavResolveError> {
    let record = match dav_srv_lookup(io, dns, domain).await {
        Ok(report) => {
            let (secure, plain) = match service {
                DiscoveryDavService::Caldav => (report.caldavs, report.caldav),
                DiscoveryDavService::Carddav => (report.carddavs, report.carddav),
            };

            dav_record(secure_only, secure, plain)
        }
        Err(err) => {
            debug!("skip failed SRV lookups, probe .well-known");
            trace!("{err:?}");
            None
        }
    };

    let origin = dav_origin(domain, record.as_ref())?;
    let srv = record.is_some();

    let Some((tls, _)) = record else {
        return Ok((origin, srv, None));
    };

    let qname = service.srv_qname(tls, domain);

    let path = match dav_txt_lookup(io, dns, &qname).await {
        Ok(path) => path,
        Err(err) => {
            debug!("skip failed TXT lookup, probe .well-known");
            trace!("{err:?}");
            None
        }
    };

    Ok((origin, srv, path))
}

/// Picks the SRV record fixing the origin, paired with whether it is
/// the TLS one: the TLS record first, then the plain one unless
/// `secure_only`.
fn dav_record(
    secure_only: bool,
    secure: Option<DiscoverySrvService>,
    plain: Option<DiscoverySrvService>,
) -> Option<(bool, DiscoverySrvService)> {
    match (secure, plain) {
        (Some(secure), _) => Some((true, secure)),
        (None, Some(plain)) if !secure_only => Some((false, plain)),
        _ => None,
    }
}

/// The origin `record` names, or `https` on `domain` without one.
fn dav_origin(
    domain: &str,
    record: Option<&(bool, DiscoverySrvService)>,
) -> Result<Url, DiscoveryDavResolveError> {
    let (scheme, host, port) = match record {
        Some((true, srv)) => ("https", srv.host.as_str(), srv.port),
        Some((false, srv)) => ("http", srv.host.as_str(), srv.port),
        None => ("https", domain, 443),
    };

    let raw = format!("{scheme}://{host}:{port}/");

    if let Err(err) = Host::parse(host) {
        return Err(DiscoveryDavResolveError::InvalidOrigin(raw, err));
    }

    Url::parse(&raw).map_err(|err| DiscoveryDavResolveError::InvalidOrigin(raw, err))
}

#[cfg(test)]
mod tests {
    use alloc::{format, string::ToString, vec::Vec};

    use url::Url;

    use crate::{
        client::IO,
        rfc6186::service::DiscoverySrvService,
        rfc6764::{
            resolve::{DiscoveryDavResolveOutput, dav_origin, dav_record, discovery_dav_resolve},
            service::DiscoveryDavService,
        },
        script::*,
    };

    fn origin(secure_only: bool) -> Url {
        let plain = DiscoverySrvService {
            host: "dav.example.com".into(),
            port: 8080,
            priority: 0,
            weight: 1,
        };

        let record = dav_record(secure_only, None, Some(plain));
        dav_origin("example.com", record.as_ref()).unwrap()
    }

    #[test]
    fn plain_record_builds_an_http_origin() {
        assert_eq!(origin(false).as_str(), "http://dav.example.com:8080/");
    }

    #[test]
    fn secure_only_ignores_the_plain_record() {
        assert_eq!(origin(true).as_str(), "https://example.com/");
    }

    #[test]
    fn a_domain_that_is_not_a_host_name_builds_no_origin() {
        assert!(dav_origin("example.org:8443/x?", None).is_err());
    }

    /// A bare DNS answer: one SRV record naming `target` on port 443, or
    /// no record.
    fn srv_answer(target: Option<&str>) -> Vec<u8> {
        let records: Vec<Vec<u8>> = target
            .map(|target| {
                let mut rdata = vec![0, 0, 0, 1, 0x01, 0xBB];
                rdata.extend(dns_wire_name(target));
                dns_record(33, &rdata)
            })
            .into_iter()
            .collect();

        dns_answer(&records)
    }

    /// Resolves CalDAV on `example.com` against `replies`.
    fn resolve(replies: Vec<Reply>) -> DiscoveryDavResolveOutput {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Caldav;
        let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, false);
        script(resolve, replies).output.unwrap()
    }

    fn redirect() -> Reply {
        send_with(301, &[("Location", "/dav/")])
    }

    fn challenge() -> Reply {
        send_with(401, &[("WWW-Authenticate", "Basic realm=\"dav\"")])
    }

    #[test]
    fn the_output_tells_whether_an_srv_record_named_the_origin() {
        let none = || dns(&srv_answer(None));
        let output = resolve(vec![
            none(),
            none(),
            none(),
            none(),
            redirect(),
            challenge(),
        ]);
        assert_eq!(output.root.as_str(), "https://example.com/dav/");
        assert!(!output.srv);

        let named = dns(&srv_answer(Some("dav.example.net")));
        let replies = vec![
            none(),
            named,
            none(),
            none(),
            none(),
            redirect(),
            challenge(),
        ];
        let output = resolve(replies);
        assert_eq!(output.root.as_str(), "https://dav.example.net/dav/");
        assert!(output.srv);
    }

    /// The TXT stream closes unanswered on the kept connection, and on
    /// the new one the lookup is asked again on.
    #[test]
    fn a_failed_txt_lookup_counts_as_no_path() {
        let none = || dns(&srv_answer(None));
        let named = dns(&srv_answer(Some("dav.example.net")));
        let replies = vec![
            none(),
            named,
            none(),
            none(),
            eof(),
            eof(),
            redirect(),
            challenge(),
        ];
        let output = resolve(replies);

        assert_eq!(output.root.as_str(), "https://dav.example.net/dav/");
    }

    #[test]
    fn the_dns_connection_closes_before_the_http_probes() {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Carddav;
        let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, false);
        let none = || dns(&srv_answer(None));
        let run = script(
            resolve,
            vec![none(), none(), none(), none(), redirect(), challenge()],
        );

        assert_eq!(run.connects().len(), 1, "one connection for four lookups");
        assert_eq!(run.closes(), 1);
        assert_eq!(run.requests().len(), 2);
    }

    /// A TXT answer carrying `value`.
    fn txt_answer(value: &str) -> Vec<u8> {
        let mut rdata = vec![value.len() as u8];
        rdata.extend(value.as_bytes());
        dns_answer(&[dns_record(16, &rdata)])
    }

    /// In secure-only mode, a TXT `path` that is no absolute path (an
    /// `http` URL, a network-path reference, a backslash read as one, a
    /// relative path) counts as no path: the resolve probes the TLS
    /// origin's well-known URI, never another origin.
    #[test]
    fn a_txt_path_that_is_no_absolute_path_counts_as_no_path() {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Caldav;
        let none = || dns(&srv_answer(None));

        for path in [
            "http://evil.example/dav/",
            "//evil.example/dav/",
            "/\\evil.example/dav/",
            "dav/",
        ] {
            let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, true);
            let replies = vec![
                none(),
                dns(&srv_answer(Some("dav.example.com"))),
                none(),
                none(),
                dns(&txt_answer(&format!("path={path}"))),
                redirect(),
                challenge(),
            ];
            let run = script(resolve, replies);

            let urls: Vec<_> = run.requests().iter().map(|r| r.url.to_string()).collect();
            assert_eq!(
                urls,
                [
                    "https://dav.example.com/.well-known/caldav",
                    "https://dav.example.com/dav/"
                ],
                "{path}"
            );
            assert_eq!(
                run.output.unwrap().root.as_str(),
                "https://dav.example.com/dav/"
            );
        }
    }

    #[test]
    fn an_absolute_txt_path_is_the_first_candidate() {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Caldav;
        let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, true);
        let none = || dns(&srv_answer(None));
        let replies = vec![
            none(),
            dns(&srv_answer(Some("dav.example.com"))),
            none(),
            none(),
            dns(&txt_answer("path=/caldav/")),
            challenge(),
        ];
        let run = script(resolve, replies);

        assert_eq!(
            run.requests()[0].url.as_str(),
            "https://dav.example.com/caldav/"
        );
        assert_eq!(
            run.output.unwrap().root.as_str(),
            "https://dav.example.com/caldav/"
        );
    }

    #[test]
    fn the_debug_of_a_resolve_output_redacts_its_root() {
        let output = DiscoveryDavResolveOutput {
            root: Url::parse("https://dav.example.com/dav/?k=s3cr3t").unwrap(),
            srv: false,
        };

        let shown = format!("{output:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(shown.contains("dav.example.com/dav/"), "{shown}");
    }
}
