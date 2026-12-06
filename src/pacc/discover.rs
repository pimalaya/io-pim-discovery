//! # PACC discovery
//!
//! [`discovery_pacc_resolve`] performs the full PACC exchange defined
//! by [draft-ietf-mailmaint-pacc-02] in three steps, in order:
//!
//! 1. HTTPS GET the well-known URL
//!    `https://ua-auto-config.<domain>/.well-known/user-agent-configuration.json`
//!    and keep the raw response bytes.
//! 2. DNS TXT lookup for `_ua-auto-config.<domain>`. Each record is
//!    parsed as a `v=UAAC1; a=sha256; d=<base64>` tag set; the first
//!    record whose decoded `d` digest constant-time matches a SHA-256
//!    of the raw HTTP body wins.
//! 3. Once a record matches, parse the raw bytes as JSON and return
//!    the resulting [`DiscoveryPaccConfig`].
//!
//! Per RFC 1035 §3.3.14 a TXT record is a sequence of length-prefixed
//! character-strings. Long values get split across multiple
//! character-strings; the lookup concatenates them (no separator, per
//! RFC 6376 §3.6.2.2 / RFC 7208 §3.3) before parsing.
//!
//! [draft-ietf-mailmaint-pacc-02]: https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-pacc-02

use core::fmt;

use alloc::{
    format, str,
    string::{String, ToString},
    vec::Vec,
};

use base64_codec::codec::Base64Codec;
use io_free::io::Io;
use io_http::rfc3986::redact::HttpUrlLog;
use log::trace;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use thiserror::Error;
use url::{Host, ParseError, Url};

use crate::{
    coroutine::DiscoveryIo,
    pacc::config::DiscoveryPaccConfig,
    shared::{
        dns::{DiscoveryDnsTxtError, discovery_dns_txt_lookup},
        http::{DiscoveryHttpGetError, discovery_http_get},
    },
};

/// Errors that can occur during a single PACC discovery.
#[derive(Debug, Error)]
pub enum DiscoveryPaccError {
    /// The constructed well-known URL is not a valid URL.
    #[error("PACC URL for domain `{1}` is not valid")]
    InvalidUrl(#[source] ParseError, String),
    /// No `_ua-auto-config` TXT record whose digest matched the
    /// fetched configuration body was found.
    #[error("no `_ua-auto-config` TXT record matched the configuration body")]
    NoValidTxtRecord,
    /// The body passed digest verification but could not be parsed as
    /// a valid PACC JSON document.
    #[error("PACC body matched the published digest but is not valid JSON")]
    Json(#[source] serde_json::Error),

    /// An error occurred during the HTTPS fetch of the well-known
    /// configuration document.
    #[error(transparent)]
    Http(#[from] DiscoveryHttpGetError),
    /// An error occurred during the DNS TXT lookup for the digest
    /// record.
    #[error(transparent)]
    Dns(#[from] DiscoveryDnsTxtError),
}

/// The PACC document [`discovery_pacc_resolve`] verified.
///
/// Its [`Debug`](fmt::Debug) shows the URL through io-http's
/// [`HttpUrlLog`].
pub struct DiscoveryPaccOutput {
    /// URL the document came from: the well-known URL, or the last
    /// target of the redirects the host decided to follow.
    pub url: Url,
    /// The parsed document.
    pub config: DiscoveryPaccConfig,
}

impl fmt::Debug for DiscoveryPaccOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryPaccOutput")
            .field("url", &HttpUrlLog(self.url.as_str()))
            .field("config", &self.config)
            .finish()
    }
}

/// Builds the well-known PACC URL for `domain`:
/// `https://ua-auto-config.<domain>/.well-known/user-agent-configuration.json`.
/// Fails on a domain that is not a host name.
pub fn discovery_pacc_url(domain: impl AsRef<str>) -> Result<Url, DiscoveryPaccError> {
    let d = domain.as_ref().trim_matches('.');
    let invalid = |err| DiscoveryPaccError::InvalidUrl(err, d.to_string());

    let host = Host::parse(d).map_err(invalid)?;
    let url = format!("https://ua-auto-config.{host}/.well-known/user-agent-configuration.json");

    Url::parse(&url).map_err(invalid)
}

/// Runs the full PACC discovery for `domain` (fetch, digest
/// verification against `resolver`, a `tcp://host:port` resolver or an
/// RFC 8484 one, then JSON parse), naming the URL the document came
/// from: a redirect is followed only when the host decides to, as
/// [`discovery_http_get`] says.
///
/// The base64 codec decodes leniently and never fails, so a digest it
/// does not read clean is refused; one of the wrong length fails the
/// comparison.
pub async fn discovery_pacc_resolve<V: DiscoveryIo>(
    io: Io<V>,
    resolver: &Url,
    domain: &str,
) -> Result<DiscoveryPaccOutput, DiscoveryPaccError> {
    let url = discovery_pacc_url(domain)?;
    let qname = format!("_ua-auto-config.{}", domain.trim_matches('.'));

    let fetched = discovery_http_get(io, &url).await?;
    let raw_body = fetched.body;
    let records = discovery_dns_txt_lookup(io, resolver, &qname).await?;

    for record in records {
        let mut config = Vec::new();

        for data in record.rdata.iter() {
            config.extend_from_slice(&data.octets);
        }

        let Ok(config) = str::from_utf8(&config) else {
            trace!("invalid UTF-8 TXT record, skip");
            continue;
        };

        let mut v = None;
        let mut a = None;
        let mut d = None;

        for tag in config.split(';') {
            let Some((name, val)) = tag.split_once('=') else {
                continue;
            };

            match name.trim() {
                n if n.eq_ignore_ascii_case("v") => v = Some(val.trim()),
                n if n.eq_ignore_ascii_case("a") => a = Some(val.trim()),
                n if n.eq_ignore_ascii_case("d") => d = Some(val.trim()),
                _ => continue,
            }
        }

        let (Some(v), Some(a), Some(d)) = (v, a, d) else {
            trace!("missing v, a or d in TXT record, skip");
            continue;
        };

        if !v.eq_ignore_ascii_case("UAAC1") {
            trace!("invalid `v`: expect `UAAC1` got `{v}`, skip");
            continue;
        }

        if !a.eq_ignore_ascii_case("sha256") {
            trace!("invalid `a`: expect `sha256` got `{a}`, skip");
            continue;
        }

        let mut expected_digest = Vec::new();
        let codec = Base64Codec::default();

        if !codec.decode_vec(d.as_bytes(), &mut expected_digest) {
            trace!("invalid base64 digest `{d}`, skip");
            continue;
        }

        trace!("expected digest: {expected_digest:x?}");

        let actual_digest = Sha256::digest(&raw_body);
        trace!("actual digest: {actual_digest:x?}");

        if !bool::from(expected_digest.ct_eq(&actual_digest)) {
            trace!("digest mismatch, skip");
            continue;
        }

        let config = serde_json::from_slice(&raw_body).map_err(DiscoveryPaccError::Json)?;

        return Ok(DiscoveryPaccOutput {
            url: fetched.url,
            config,
        });
    }

    Err(DiscoveryPaccError::NoValidTxtRecord)
}

#[cfg(test)]
mod tests {
    use crate::pacc::discover::discovery_pacc_url;

    #[test]
    fn a_domain_that_is_not_a_host_name_builds_no_url() {
        assert!(discovery_pacc_url("example.org:8443/x?").is_err());

        let url = discovery_pacc_url("example.org.").unwrap();
        assert_eq!(
            url.as_str(),
            "https://ua-auto-config.example.org/.well-known/user-agent-configuration.json"
        );
    }
}
