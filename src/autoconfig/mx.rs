//! # DNS MX lookup
//!
//! [`discovery_dns_mx_lookup`] asks one DNS MX question through the
//! shared DNS transport (DNS over TCP or RFC 8484 DNS over HTTPS,
//! picked from the resolver URL scheme) and parses the response into
//! MX answer records sorted by ascending preference (best first, per
//! RFC 5321 §5.1).

use core::{error::Error, fmt};

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use domain::new::{
    base::{
        MessageItem, QType, Record,
        build::MessageBuildError,
        name::{NameBuf, NameParseError, RevNameBuf},
        parse::MessageParser,
    },
    rdata::{Mx, RecordData},
};
use io_free::io::Io;
use io_net::NetError;
use psl::domain_str;
use url::Url;

use crate::{
    coroutine::DiscoveryDnsIo,
    shared::dns::{
        DNS_QUERY_BUF_SIZE, DiscoveryDns, DiscoveryDnsExchangeError, DnsQueryError,
        dns_answer_owners, dns_name,
    },
};

/// Errors that can occur during a single DNS MX exchange.
#[derive(Debug)]
pub enum DiscoveryDnsMxError {
    /// The queried domain is not a valid DNS name.
    InvalidDomain(NameParseError, String),
    /// The built query did not fit in the fixed query buffer.
    QueryTooLarge(MessageBuildError),
    /// The MX response could not be parsed.
    InvalidResponse(String),
    /// The stream reached EOF before a full response arrived.
    Eof,
    /// The underlying DNS message exchange failed.
    Exchange(DiscoveryDnsExchangeError),
}

impl fmt::Display for DiscoveryDnsMxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDomain(_, name) => write!(f, "DNS MX domain `{name}` is not a valid name"),
            Self::QueryTooLarge(_) => write!(
                f,
                "DNS MX query did not fit in the {DNS_QUERY_BUF_SIZE}-byte buffer"
            ),
            Self::InvalidResponse(_) => f.write_str("DNS MX response could not be parsed"),
            Self::Eof => f.write_str("DNS MX stream reached EOF before a full response"),
            Self::Exchange(_) => f.write_str("DNS MX exchange failed"),
        }
    }
}

impl Error for DiscoveryDnsMxError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::InvalidDomain(err, _) => Some(err),
            Self::QueryTooLarge(err) => Some(err),
            Self::Exchange(err) => Some(err),
            Self::InvalidResponse(_) | Self::Eof => None,
        }
    }
}

/// Owned DNS MX answer record returned by [`discovery_dns_mx_lookup`].
pub type MxRecord = Record<RevNameBuf, Mx<NameBuf>>;

/// Exchanges one DNS MX question about `domain` with `resolver` (a
/// `tcp://host:port` resolver or an RFC 8484 one) and returns the MX
/// records, best first; empty when the response carries no MX answer.
pub async fn discovery_dns_mx_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<Vec<MxRecord>, DiscoveryDnsMxError> {
    let mut dns = DiscoveryDns::new(resolver);

    let query = match dns.query(domain, QType::MX) {
        Ok(query) => query,
        Err(DnsQueryError::Name(err)) => {
            return Err(DiscoveryDnsMxError::InvalidDomain(err, domain.to_string()));
        }
        Err(DnsQueryError::TooLarge(err)) => return Err(DiscoveryDnsMxError::QueryTooLarge(err)),
    };

    let response = dns.exchange(io, query).await;
    dns.close(io).await;

    let response = match response {
        Ok(response) => response,
        Err(DiscoveryDnsExchangeError::Net(NetError::Eof)) => {
            return Err(DiscoveryDnsMxError::Eof);
        }
        Err(err) => return Err(DiscoveryDnsMxError::Exchange(err)),
    };

    let parser = MessageParser::new(&response)
        .map_err(|err| DiscoveryDnsMxError::InvalidResponse(err.to_string()))?;

    let owners = dns_answer_owners(&response, domain);
    let mut records: Vec<MxRecord> = Vec::new();

    for item in parser {
        let Ok(MessageItem::Answer(record)) = item else {
            continue;
        };

        let RecordData::Mx(mx) = record.rdata else {
            continue;
        };

        if !owners.contains(&dns_name(&record.rname.to_name().to_string())) {
            continue;
        }

        records.push(Record {
            rname: record.rname,
            rtype: record.rtype,
            rclass: record.rclass,
            ttl: record.ttl,
            rdata: mx,
        });
    }

    records.sort_by(|a, b| a.rdata.cmp(&b.rdata));

    Ok(records)
}

/// Returns the registrable domain of an MX target, per the Public
/// Suffix List (`mx.example.co.uk` → `example.co.uk`), lowercased.
///
/// It names the mail host's provider, whose autoconfig serves the
/// domains it hosts. `None` for a public suffix or an invalid name:
/// the parent of a suffix is open to registration, so its autoconfig
/// could be anyone's.
pub fn mx_base_domain(target: &str) -> Option<String> {
    let target = target.trim_end_matches('.').to_ascii_lowercase();
    domain_str(&target).map(ToString::to_string)
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use crate::autoconfig::mx::mx_base_domain;

    #[test]
    fn mx_base_domain_stops_at_the_registrable_domain() {
        assert_eq!(
            mx_base_domain("migadu-48722629.mx.flatmail.com."),
            Some("flatmail.com".to_string())
        );
        assert_eq!(
            mx_base_domain("MX1.Example.CO.UK"),
            Some("example.co.uk".to_string())
        );
        assert_eq!(mx_base_domain("co.uk."), None);
    }
}
