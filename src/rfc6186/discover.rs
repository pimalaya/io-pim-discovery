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
//! [`DiscoverySrvError`]; empty SRV answers do not, the matching slot
//! is simply left as `None` in the report.
//!
//! [`discovery_dns_srv_lookup`]: crate::rfc6186::srv::discovery_dns_srv_lookup

use alloc::{format, string::ToString};

use io_free::io::Io;
use thiserror::Error;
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
#[derive(Debug, Error)]
pub enum DiscoverySrvError {
    /// The `_imap._tcp` SRV lookup failed with a DNS-level error.
    #[error("DNS SRV lookup for `_imap._tcp` failed: {0}")]
    Imap(#[source] DiscoveryDnsSrvError),
    /// The `_imaps._tcp` SRV lookup failed with a DNS-level error.
    #[error("DNS SRV lookup for `_imaps._tcp` failed: {0}")]
    Imaps(#[source] DiscoveryDnsSrvError),
    /// The `_submission._tcp` SRV lookup failed with a DNS-level error.
    #[error("DNS SRV lookup for `_submission._tcp` failed: {0}")]
    Submission(#[source] DiscoveryDnsSrvError),
    /// The `_submissions._tcp` SRV lookup failed with a DNS-level error.
    #[error("DNS SRV lookup for `_submissions._tcp` failed: {0}")]
    Submissions(#[source] DiscoveryDnsSrvError),
}

/// Runs the four RFC 6186 / RFC 8314 SRV lookups on `domain` against
/// `resolver` (a `tcp://host:port` resolver or an RFC 8484 one) and
/// assembles their best records into a [`DiscoverySrvReport`].
pub async fn discovery_mail_srv_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<DiscoverySrvReport, DiscoverySrvError> {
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
) -> Result<DiscoverySrvReport, DiscoverySrvError> {
    let imap = srv_lookup(io, dns, &format!("_imap._tcp.{domain}")).await;
    let imap = imap.map_err(DiscoverySrvError::Imap)?;

    let imaps = srv_lookup(io, dns, &format!("_imaps._tcp.{domain}")).await;
    let imaps = imaps.map_err(DiscoverySrvError::Imaps)?;

    let submission = srv_lookup(io, dns, &format!("_submission._tcp.{domain}")).await;
    let submission = submission.map_err(DiscoverySrvError::Submission)?;

    let submissions = srv_lookup(io, dns, &format!("_submissions._tcp.{domain}")).await;
    let submissions = submissions.map_err(DiscoverySrvError::Submissions)?;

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
