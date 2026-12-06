//! # Combined RFC 6764 SRV lookup
//!
//! [`discovery_dav_srv_lookup`] runs the four RFC 6764 §3 SRV lookups
//! (`_caldav._tcp.<domain>`, `_caldavs._tcp.<domain>`,
//! `_carddav._tcp.<domain>`, `_carddavs._tcp.<domain>`) in series over
//! one connection to the resolver, picks the best record per service
//! (lowest priority, highest weight on ties; already sorted by the SRV
//! lookup), and returns a single [`DiscoveryWebdavSrvReport`].
//!
//! A per-service DNS failure terminates the whole lookup with
//! [`DiscoveryDavSrvLookupError`]; empty SRV answers do not, the matching
//! slot is simply left as `None` in the report.

use core::{error::Error, fmt};

use alloc::format;

use io_free::io::Io;
use url::Url;

use crate::{
    coroutine::DiscoveryDnsIo,
    rfc6186::{
        discover::into_service,
        srv::{DiscoveryDnsSrvError, srv_lookup},
    },
    rfc6764::service::DiscoveryWebdavSrvReport,
    shared::dns::DiscoveryDns,
};

/// Errors emitted by [`discovery_dav_srv_lookup`].
#[derive(Debug)]
pub enum DiscoveryDavSrvLookupError {
    /// The `_caldav._tcp` SRV lookup failed with a DNS-level error.
    Caldav(DiscoveryDnsSrvError),
    /// The `_caldavs._tcp` SRV lookup failed with a DNS-level error.
    Caldavs(DiscoveryDnsSrvError),
    /// The `_carddav._tcp` SRV lookup failed with a DNS-level error.
    Carddav(DiscoveryDnsSrvError),
    /// The `_carddavs._tcp` SRV lookup failed with a DNS-level error.
    Carddavs(DiscoveryDnsSrvError),
}

impl fmt::Display for DiscoveryDavSrvLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let service = match self {
            Self::Caldav(_) => "_caldav._tcp",
            Self::Caldavs(_) => "_caldavs._tcp",
            Self::Carddav(_) => "_carddav._tcp",
            Self::Carddavs(_) => "_carddavs._tcp",
        };

        write!(f, "DNS SRV lookup for `{service}` failed")
    }
}

impl Error for DiscoveryDavSrvLookupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Caldav(err) | Self::Caldavs(err) | Self::Carddav(err) | Self::Carddavs(err) => {
                Some(err)
            }
        }
    }
}

/// Runs the four RFC 6764 SRV lookups on `domain` against `resolver`
/// (a `tcp://host:port` resolver or an RFC 8484 one) and assembles
/// their best records into a [`DiscoveryWebdavSrvReport`].
pub async fn discovery_dav_srv_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<DiscoveryWebdavSrvReport, DiscoveryDavSrvLookupError> {
    let domain = domain.trim_matches('.');
    let mut dns = DiscoveryDns::new(resolver);
    let report = dav_srv_lookup(io, &mut dns, domain).await;
    dns.close(io).await;
    report
}

/// [`discovery_dav_srv_lookup`] over the connection of `dns`.
pub(crate) async fn dav_srv_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    dns: &mut DiscoveryDns<'_>,
    domain: &str,
) -> Result<DiscoveryWebdavSrvReport, DiscoveryDavSrvLookupError> {
    let caldav = srv_lookup(io, dns, &format!("_caldav._tcp.{domain}")).await;
    let caldav = caldav.map_err(DiscoveryDavSrvLookupError::Caldav)?;

    let caldavs = srv_lookup(io, dns, &format!("_caldavs._tcp.{domain}")).await;
    let caldavs = caldavs.map_err(DiscoveryDavSrvLookupError::Caldavs)?;

    let carddav = srv_lookup(io, dns, &format!("_carddav._tcp.{domain}")).await;
    let carddav = carddav.map_err(DiscoveryDavSrvLookupError::Carddav)?;

    let carddavs = srv_lookup(io, dns, &format!("_carddavs._tcp.{domain}")).await;
    let carddavs = carddavs.map_err(DiscoveryDavSrvLookupError::Carddavs)?;

    Ok(DiscoveryWebdavSrvReport {
        caldav: caldav.into_iter().next().map(into_service),
        caldavs: caldavs.into_iter().next().map(into_service),
        carddav: carddav.into_iter().next().map(into_service),
        carddavs: carddavs.into_iter().next().map(into_service),
    })
}
