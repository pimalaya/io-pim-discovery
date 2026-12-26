//! # Mozilla autoconfig `mailconf=<URL>` TXT lookup
//!
//! [`discovery_mailconf_lookup`] wraps the shared
//! [`discovery_dns_txt_lookup`] to query TXT records for a domain and
//! locate one prefixed with `mailconf=`. Per the Mozilla
//! [Autoconfiguration] convention, that prefix introduces a URL
//! pointing at an autoconfig XML document.
//!
//! Per RFC 1035 §3.3.14 a TXT record is a sequence of length-prefixed
//! character-strings. Long values may be split across multiple
//! character-strings; the lookup concatenates them (no separator, per
//! RFC 6376 §3.6.2.2 / RFC 7208 §3.3) before checking the prefix.
//!
//! Per-record failures (missing `mailconf=` prefix, non-UTF-8 value,
//! malformed URL) are skipped silently: the lookup only fails if no
//! record at the queried name yields a valid URL.
//!
//! [Autoconfiguration]: https://wiki.mozilla.org/Thunderbird:Autoconfiguration

use core::{error::Error, fmt, str};

use alloc::vec::Vec;

use io_free::io::Io;
use log::trace;
use url::Url;

use crate::{
    coroutine::DiscoveryDnsIo,
    shared::dns::{DiscoveryDnsTxtError, discovery_dns_txt_lookup},
};

/// Errors that can occur during a single mailconf discovery.
///
/// [`Self::Dns`] is transparent: it shows its inner error's message and
/// hands on its inner error's source.
#[derive(Debug)]
pub enum DiscoveryMailconfError {
    /// The underlying DNS TXT lookup failed.
    Dns(DiscoveryDnsTxtError),
    /// The domain published no `mailconf=` TXT redirect record.
    NoMailconfRecord,
}

impl fmt::Display for DiscoveryMailconfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(err) => fmt::Display::fmt(err, f),
            Self::NoMailconfRecord => {
                f.write_str("no `mailconf=` TXT record found for the queried domain")
            }
        }
    }
}

impl Error for DiscoveryMailconfError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Dns(err) => err.source(),
            Self::NoMailconfRecord => None,
        }
    }
}

impl From<DiscoveryDnsTxtError> for DiscoveryMailconfError {
    fn from(err: DiscoveryDnsTxtError) -> Self {
        Self::Dns(err)
    }
}

/// Looks the TXT records of `domain` up against `resolver` (a
/// `tcp://host:port` resolver or an RFC 8484 one) and returns the first
/// valid `mailconf=<URL>` value.
pub async fn discovery_mailconf_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<Url, DiscoveryMailconfError> {
    let records = discovery_dns_txt_lookup(io, resolver, domain).await?;

    for record in records {
        let mut joined = Vec::new();

        for cs in record.rdata.iter() {
            joined.extend_from_slice(&cs.octets);
        }

        let Some(value) = joined.strip_prefix(b"mailconf=") else {
            trace!("no `mailconf=` prefix in TXT record, skip");
            continue;
        };

        let Ok(url_str) = str::from_utf8(value) else {
            trace!("`mailconf=` TXT value is not valid UTF-8, skip");
            continue;
        };

        let Ok(url) = Url::parse(url_str.trim()) else {
            trace!("`mailconf=` TXT value is not a valid URL, skip");
            continue;
        };

        return Ok(url);
    }

    Err(DiscoveryMailconfError::NoMailconfRecord)
}
