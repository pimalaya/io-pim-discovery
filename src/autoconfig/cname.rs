//! # DNS CNAME lookup
//!
//! [`discovery_dns_cname_lookup`] asks one DNS A question through the
//! shared DNS transport, whose answer carries the whole CNAME chain (a
//! CNAME question gets its first hop only), and follows that chain to
//! its last target.
//!
//! A provider serving the autoconfig of the domains it hosts has them
//! alias `autoconfig.<domain>` to its own host, whose TLS certificate
//! rarely covers the alias: fetching the target instead authenticates
//! the provider. The alias is trusted as much as the DNS answer
//! carrying it, the trust an MX record already gets.

use alloc::{
    string::{String, ToString},
    vec::Vec,
};

use domain::new::{
    base::{
        MessageItem, QType, build::MessageBuildError, name::NameParseError, parse::MessageParser,
    },
    rdata::RecordData,
};
use io_free::{io::Io, net::NetError};
use thiserror::Error;
use url::Url;

use crate::{
    coroutine::DiscoveryDnsIo,
    shared::dns::{
        DNS_QUERY_BUF_SIZE, DiscoveryDns, DiscoveryDnsExchangeError, DnsQueryError, dns_name,
    },
};

/// Errors that can occur during a single DNS CNAME exchange.
#[derive(Debug, Error)]
pub enum DiscoveryDnsCnameError {
    /// The queried domain is not a valid DNS name.
    #[error("DNS CNAME domain `{1}` is not a valid name")]
    InvalidDomain(#[source] NameParseError, String),
    /// The built query did not fit in the fixed query buffer.
    #[error("DNS CNAME query did not fit in the {DNS_QUERY_BUF_SIZE}-byte buffer")]
    QueryTooLarge(#[source] MessageBuildError),
    /// The CNAME response could not be parsed.
    #[error("DNS CNAME response could not be parsed")]
    InvalidResponse(String),
    /// The stream reached EOF before a full response arrived.
    #[error("DNS CNAME stream reached EOF before a full response")]
    Eof,
    /// The underlying DNS message exchange failed.
    #[error("DNS CNAME exchange failed")]
    Exchange(#[source] DiscoveryDnsExchangeError),
}

/// Resolves the name `domain` aliases against `resolver` (a
/// `tcp://host:port` resolver or an RFC 8484 one): the last target of
/// its CNAME chain, or `None` when it aliases nothing.
pub async fn discovery_dns_cname_lookup<V: DiscoveryDnsIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<Option<String>, DiscoveryDnsCnameError> {
    let mut dns = DiscoveryDns::new(resolver);

    let query = match dns.query(domain, QType::A) {
        Ok(query) => query,
        Err(DnsQueryError::Name(err)) => {
            return Err(DiscoveryDnsCnameError::InvalidDomain(
                err,
                domain.to_string(),
            ));
        }
        Err(DnsQueryError::TooLarge(err)) => {
            return Err(DiscoveryDnsCnameError::QueryTooLarge(err));
        }
    };

    let response = dns.exchange(io, query).await;
    dns.close(io).await;

    let response = match response {
        Ok(response) => response,
        Err(DiscoveryDnsExchangeError::Net(NetError::Eof)) => {
            return Err(DiscoveryDnsCnameError::Eof);
        }
        Err(err) => return Err(DiscoveryDnsCnameError::Exchange(err)),
    };

    let parser = MessageParser::new(&response)
        .map_err(|err| DiscoveryDnsCnameError::InvalidResponse(err.to_string()))?;

    let mut aliases: Vec<(String, String)> = Vec::new();

    for item in parser {
        let Ok(MessageItem::Answer(record)) = item else {
            continue;
        };

        let RecordData::CName(cname) = record.rdata else {
            continue;
        };

        aliases.push((
            dns_name(&record.rname.to_name().to_string()),
            dns_name(&cname.name.to_string()),
        ));
    }

    Ok(follow(domain, &aliases))
}

/// Follows the `(owner, target)` aliases from `domain` to the last
/// target. Bounded by the alias count, so a loop ends.
fn follow(domain: &str, aliases: &[(String, String)]) -> Option<String> {
    let mut current = dns_name(domain);
    let mut target = None;

    for _ in 0..aliases.len() {
        let Some((_, next)) = aliases.iter().find(|(owner, _)| *owner == current) else {
            break;
        };
        current = next.clone();
        target = Some(next.clone());
    }

    target
}

#[cfg(test)]
mod tests {
    use crate::autoconfig::cname::*;

    #[test]
    fn follow_reaches_the_last_target_of_a_chain() {
        let aliases = vec![
            ("b.example.org".to_string(), "c.example.net".to_string()),
            ("a.example.com".to_string(), "b.example.org".to_string()),
        ];
        assert_eq!(
            follow("A.example.com.", &aliases),
            Some("c.example.net".to_string())
        );
        assert_eq!(follow("other.example.com", &aliases), None);

        let looped = vec![
            ("a.example.com".to_string(), "b.example.com".to_string()),
            ("b.example.com".to_string(), "a.example.com".to_string()),
        ];
        assert!(follow("a.example.com", &looped).is_some());
    }
}
