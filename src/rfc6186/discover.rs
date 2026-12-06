//! # Combined RFC 6186 SRV lookup
//!
//! [`discovery_mail_srv_lookup`] runs the four RFC 6186 / RFC 8314 SRV
//! lookups (`_imap._tcp.<domain>`, `_imaps._tcp.<domain>`,
//! `_submission._tcp.<domain>`, `_submissions._tcp.<domain>`) in series
//! over one connection to the resolver, picks the best record per
//! service (lowest priority, highest weight on ties; already sorted by
//! [`discovery_dns_srv_lookup`]), and returns a single
//! [`DiscoverySrvReport`].
//!
//! A per-service DNS failure terminates the whole lookup with
//! [`DiscoveryMailSrvLookupError`]; empty SRV answers do not, the matching slot
//! is simply left as `None` in the report.
//!
//! [`discovery_dns_srv_lookup`]: crate::rfc6186::srv::discovery_dns_srv_lookup

use core::{error::Error, fmt};

use alloc::{format, string::ToString};

use io_free::io::Io;
use url::Url;

use crate::{
    coroutine::DiscoveryDnsIo,
    rfc6186::{
        service::{DiscoverySrvReport, DiscoverySrvService},
        srv::{DiscoveryDnsSrvError, SrvRecord, srv_lookup},
    },
    shared::dns::DiscoveryDns,
};

/// Errors emitted by [`discovery_mail_srv_lookup`].
#[derive(Debug)]
pub enum DiscoveryMailSrvLookupError {
    /// The `_imap._tcp` SRV lookup failed with a DNS-level error.
    Imap(DiscoveryDnsSrvError),
    /// The `_imaps._tcp` SRV lookup failed with a DNS-level error.
    Imaps(DiscoveryDnsSrvError),
    /// The `_submission._tcp` SRV lookup failed with a DNS-level error.
    Submission(DiscoveryDnsSrvError),
    /// The `_submissions._tcp` SRV lookup failed with a DNS-level error.
    Submissions(DiscoveryDnsSrvError),
}

impl fmt::Display for DiscoveryMailSrvLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let service = match self {
            Self::Imap(_) => "_imap._tcp",
            Self::Imaps(_) => "_imaps._tcp",
            Self::Submission(_) => "_submission._tcp",
            Self::Submissions(_) => "_submissions._tcp",
        };

        write!(f, "DNS SRV lookup for `{service}` failed")
    }
}

impl Error for DiscoveryMailSrvLookupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Imap(err) | Self::Imaps(err) | Self::Submission(err) | Self::Submissions(err) => {
                Some(err)
            }
        }
    }
}

/// Runs the four RFC 6186 / RFC 8314 SRV lookups on `domain` against
/// `resolver` (a `tcp://host:port` resolver or an RFC 8484 one) and
/// assembles their best records into a [`DiscoverySrvReport`].
pub async fn discovery_mail_srv_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<DiscoverySrvReport, DiscoveryMailSrvLookupError> {
    let domain = domain.trim_matches('.');
    let mut dns = DiscoveryDns::new(resolver);
    let report = mail_srv_lookup(io, &mut dns, domain).await;
    dns.close(io).await;
    report
}

async fn mail_srv_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    dns: &mut DiscoveryDns<'_>,
    domain: &str,
) -> Result<DiscoverySrvReport, DiscoveryMailSrvLookupError> {
    let imap = srv_lookup(io, dns, &format!("_imap._tcp.{domain}")).await;
    let imap = imap.map_err(DiscoveryMailSrvLookupError::Imap)?;

    let imaps = srv_lookup(io, dns, &format!("_imaps._tcp.{domain}")).await;
    let imaps = imaps.map_err(DiscoveryMailSrvLookupError::Imaps)?;

    let submission = srv_lookup(io, dns, &format!("_submission._tcp.{domain}")).await;
    let submission = submission.map_err(DiscoveryMailSrvLookupError::Submission)?;

    let submissions = srv_lookup(io, dns, &format!("_submissions._tcp.{domain}")).await;
    let submissions = submissions.map_err(DiscoveryMailSrvLookupError::Submissions)?;

    Ok(DiscoverySrvReport {
        imap: imap.into_iter().next().map(into_service),
        imaps: imaps.into_iter().next().map(into_service),
        submission: submission.into_iter().next().map(into_service),
        submissions: submissions.into_iter().next().map(into_service),
    })
}

/// The fields of `record` a mail client uses.
pub(crate) fn into_service(record: SrvRecord) -> DiscoverySrvService {
    DiscoverySrvService {
        host: record
            .rdata
            .name
            .to_string()
            .trim_end_matches('.')
            .to_string(),
        port: record.rdata.port.get(),
        priority: record.rdata.priority.get(),
        weight: record.rdata.weight.get(),
    }
}
