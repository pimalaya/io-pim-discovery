//! # DNS SRV lookup
//!
//! [`discovery_dns_srv_lookup`] asks one DNS SRV question through the
//! shared DNS transport (DNS over TCP or RFC 8484 DNS over HTTPS,
//! picked from the resolver URL scheme) and parses the response into
//! [`Srv`] records sorted per RFC 2782 (ascending priority, then
//! descending weight). Records whose target is the root name (RFC 2782
//! §3, "service not available") are dropped.

use alloc::{
    boxed::Box,
    string::{String, ToString},
    vec::Vec,
};

use domain::{
    new::{
        base::{
            MessageItem, QType, Record,
            build::MessageBuildError,
            name::{NameParseError, RevNameBuf},
            parse::MessageParser,
        },
        rdata::{RecordData, Srv},
    },
    utils::dst::UnsizedCopy,
};
use io_free::{io::Io, net::NetError};
use thiserror::Error;
use url::Url;

use crate::{
    coroutine::DiscoveryDnsIo,
    shared::dns::{
        DNS_QUERY_BUF_SIZE, DiscoveryDns, DiscoveryDnsExchangeError, DnsQueryError,
        dns_answer_owners, dns_name,
    },
};

/// Owned DNS SRV answer record returned by [`discovery_dns_srv_lookup`].
pub type SrvRecord = Record<RevNameBuf, Box<Srv>>;

/// Errors that can occur during a single DNS SRV exchange.
#[derive(Debug, Error)]
pub enum DiscoveryDnsSrvError {
    /// The fully-qualified query name is not a valid DNS name.
    #[error("DNS SRV qname `{1}` is not a valid name")]
    InvalidQname(#[source] NameParseError, String),
    /// The serialised DNS query exceeded the fixed query buffer.
    #[error("DNS SRV query did not fit in the {DNS_QUERY_BUF_SIZE}-byte buffer")]
    QueryTooLarge(#[source] MessageBuildError),
    /// The DNS response message could not be parsed.
    #[error("DNS SRV response could not be parsed")]
    InvalidResponse(String),
    /// The DNS stream closed before a complete response was received.
    #[error("DNS SRV stream reached EOF before a full response")]
    Eof,
    /// The underlying DNS exchange failed.
    #[error("DNS SRV exchange failed")]
    Exchange(#[source] DiscoveryDnsExchangeError),
}

/// Exchanges one DNS SRV question about the fully-formed `qname` (e.g.
/// `_imap._tcp.example.org`) with `resolver`, a `tcp://host:port`
/// DNS-over-TCP resolver or an RFC 8484 `https://…/dns-query` one.
pub async fn discovery_dns_srv_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    qname: &str,
) -> Result<Vec<SrvRecord>, DiscoveryDnsSrvError> {
    let mut dns = DiscoveryDns::new(resolver);
    let records = srv_lookup(io, &mut dns, qname).await;
    dns.close(io).await;
    records
}

/// [`discovery_dns_srv_lookup`] over the connection of `dns`.
pub(crate) async fn srv_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    dns: &mut DiscoveryDns<'_>,
    qname: &str,
) -> Result<Vec<SrvRecord>, DiscoveryDnsSrvError> {
    let query = match dns.query(qname, QType::SRV) {
        Ok(query) => query,
        Err(DnsQueryError::Name(err)) => {
            return Err(DiscoveryDnsSrvError::InvalidQname(err, qname.to_string()));
        }
        Err(DnsQueryError::TooLarge(err)) => return Err(DiscoveryDnsSrvError::QueryTooLarge(err)),
    };

    let response = match dns.exchange(io, query).await {
        Ok(response) => response,
        Err(DiscoveryDnsExchangeError::Net(NetError::Eof)) => {
            return Err(DiscoveryDnsSrvError::Eof);
        }
        Err(err) => return Err(DiscoveryDnsSrvError::Exchange(err)),
    };

    let parser = MessageParser::new(&response)
        .map_err(|err| DiscoveryDnsSrvError::InvalidResponse(err.to_string()))?;

    let owners = dns_answer_owners(&response, qname);
    let mut records: Vec<SrvRecord> = Vec::new();

    for item in parser {
        let Ok(MessageItem::Answer(record)) = item else {
            continue;
        };

        let RecordData::Srv(srv) = record.rdata else {
            continue;
        };

        if !owners.contains(&dns_name(&record.rname.to_name().to_string())) {
            continue;
        }

        if srv.name.is_root() {
            continue;
        }

        records.push(Record {
            rname: record.rname,
            rtype: record.rtype,
            rclass: record.rclass,
            ttl: record.ttl,
            rdata: srv.unsized_copy_into(),
        });
    }

    records.sort_by(|a, b| {
        a.rdata
            .priority
            .cmp(&b.rdata.priority)
            .then_with(|| b.rdata.weight.cmp(&a.rdata.weight))
    });

    Ok(records)
}
