//! # RFC 6764 §4 DNS TXT `path` lookup
//!
//! [`discovery_dav_txt_lookup`] wraps the shared TXT lookup to query
//! the TXT record at a CalDAV/CardDAV SRV name (e.g.
//! `_carddavs._tcp.example.org`) and extract its `path` key (RFC 6764
//! §4). That key carries the context path of the service on the host
//! named by the matching SRV record, letting a client skip the
//! `.well-known` round-trip.
//!
//! Per RFC 1035 §3.3.14 a TXT record is a sequence of length-prefixed
//! character-strings; the lookup concatenates them before looking for
//! the `path=` key, kept only when it is an absolute path (starting
//! with one `/`). A name with no such `path` record resolves to `None`
//! (normal: the caller then falls back to `.well-known`); only a
//! DNS-level failure resolves to an error.

use core::{error::Error, fmt, str};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use io_free::io::Io;
use log::trace;
use url::Url;

use crate::{
    coroutine::DiscoveryDnsIo,
    shared::dns::{DiscoveryDns, DiscoveryDnsTxtError, TxtRecord, txt_lookup},
};

/// Errors emitted by [`discovery_dav_txt_lookup`].
///
/// [`Self::Dns`] is transparent: it shows its inner error's message and
/// hands on its inner error's source.
#[derive(Debug)]
pub enum DiscoveryDavTxtLookupError {
    /// The underlying DNS TXT exchange failed.
    Dns(DiscoveryDnsTxtError),
}

impl fmt::Display for DiscoveryDavTxtLookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dns(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for DiscoveryDavTxtLookupError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Dns(err) => err.source(),
        }
    }
}

impl From<DiscoveryDnsTxtError> for DiscoveryDavTxtLookupError {
    fn from(err: DiscoveryDnsTxtError) -> Self {
        Self::Dns(err)
    }
}

/// Queries `qname` (a full SRV name such as
/// `_carddavs._tcp.example.org`) for its RFC 6764 §4 TXT `path` key
/// against `resolver` (a `tcp://host:port` resolver or an RFC 8484
/// one): the context path, or `None` when the name publishes no `path`
/// record.
pub async fn discovery_dav_txt_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    qname: &str,
) -> Result<Option<String>, DiscoveryDavTxtLookupError> {
    let mut dns = DiscoveryDns::new(resolver);
    let path = dav_txt_lookup(io, &mut dns, qname).await;
    dns.close(io).await;
    path
}

/// [`discovery_dav_txt_lookup`] over the connection of `dns`.
pub(crate) async fn dav_txt_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    dns: &mut DiscoveryDns<'_>,
    qname: &str,
) -> Result<Option<String>, DiscoveryDavTxtLookupError> {
    let records = txt_lookup(io, dns, qname).await?;
    Ok(txt_path(records))
}

/// Whether `path` is an absolute path (RFC 3986 §4.2): it starts with
/// one `/`, not two, nor with a `/` then a `\` (which URL parsers read
/// as `//`). Anything else, joined onto the origin, could name another
/// host or another scheme.
fn is_absolute_path(path: &str) -> bool {
    let mut chars = path.chars();

    chars.next() == Some('/') && !matches!(chars.next(), Some('/' | '\\'))
}

/// The first `path` value of `records` that is an absolute path.
fn txt_path(records: Vec<TxtRecord>) -> Option<String> {
    for record in records {
        let mut joined = Vec::new();

        for cs in record.rdata.iter() {
            joined.extend_from_slice(&cs.octets);
        }

        let Some(value) = joined.strip_prefix(b"path=") else {
            trace!("no `path=` key in TXT record, skip");
            continue;
        };

        let Ok(path) = str::from_utf8(value) else {
            trace!("`path=` TXT value is not valid UTF-8, skip");
            continue;
        };

        let path = path.trim();
        if !is_absolute_path(path) {
            trace!("`path=` TXT value is no absolute path, skip");
            continue;
        }

        trace!("found RFC 6764 TXT path `{path}`");
        return Some(path.to_string());
    }

    None
}
