//! # Per-URL ISP autoconfig HTTP+XML fetch
//!
//! [`discovery_isp_get`] fetches one URL through the shared
//! [`discovery_http_get`] and parses the response body as a Mozilla
//! [Autoconfiguration] XML document. URL selection is the caller's:
//! it pairs the fetch with one of the URL helpers
//! ([`discovery_isp_main_url`], [`discovery_isp_host_url`],
//! [`discovery_isp_fallback_url`], [`discovery_isp_db_url`],
//! [`discovery_isp_all_urls`]).
//!
//! [Autoconfiguration]: https://wiki.mozilla.org/Thunderbird:Autoconfiguration

use core::{error::Error, fmt};

use alloc::{
    format,
    string::{FromUtf8Error, String},
};

use io_free::io::Io;
use io_http::rfc3986::redact::HttpUrlLog;
use serde_xml_rs::from_str;
use url::{Host, ParseError, Url};

use crate::{
    autoconfig::config::DiscoveryAutoconfig,
    coroutine::DiscoveryHttpIo,
    shared::http::{DiscoveryHttpGetError, discovery_http_get},
};

/// Errors that can occur during a single ISP autoconfig HTTP exchange.
#[derive(Debug)]
pub enum DiscoveryIspError {
    /// The ISP autoconfig response body was not valid UTF-8.
    Utf8(FromUtf8Error),
    /// The ISP autoconfig response body was not valid autoconfig XML.
    Xml(serde_xml_rs::Error),
    /// The underlying HTTP GET failed.
    Http(DiscoveryHttpGetError),
}

impl fmt::Display for DiscoveryIspError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Utf8(_) => f.write_str("ISP call returned invalid UTF-8 body"),
            Self::Xml(_) => f.write_str("ISP call returned invalid XML body"),
            Self::Http(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for DiscoveryIspError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Utf8(err) => Some(err),
            Self::Xml(err) => Some(err),
            Self::Http(err) => err.source(),
        }
    }
}

impl From<DiscoveryHttpGetError> for DiscoveryIspError {
    fn from(err: DiscoveryHttpGetError) -> Self {
        Self::Http(err)
    }
}

/// The autoconfig document [`discovery_isp_get`] fetched.
///
/// Its [`Debug`](fmt::Debug) shows the URL through io-http's
/// [`HttpUrlLog`].
pub struct DiscoveryIspOutput {
    /// URL the document came from: the URL asked, or the last target of
    /// the redirects the host decided to follow.
    pub url: Url,
    /// The parsed document.
    pub config: DiscoveryAutoconfig,
}

impl fmt::Debug for DiscoveryIspOutput {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryIspOutput")
            .field("url", &HttpUrlLog(self.url.as_str()))
            .field("config", &self.config)
            .finish()
    }
}

/// Builds the URL for the main ISP location
/// (`http[s]://autoconfig.<domain>/mail/config-v1.1.xml?...`).
/// Like its siblings, fails on a domain that is not a host name.
pub fn discovery_isp_main_url(
    local_part: impl AsRef<str>,
    domain: impl AsRef<str>,
    secure: bool,
) -> Result<Url, ParseError> {
    let domain = domain.as_ref().trim_matches('.');
    let email = format!("{}@{domain}", local_part.as_ref());
    let host = format!("autoconfig.{}", Host::parse(domain)?);

    discovery_isp_host_url(email, host, secure)
}

/// Builds the URL of the main ISP location served by `host` for
/// `email` (`http[s]://<host>/mail/config-v1.1.xml?emailaddress=<email>`),
/// for a host not derived from the address: the provider named by
/// the MX records, or the target of an `autoconfig.<domain>` alias.
pub fn discovery_isp_host_url(
    email: impl AsRef<str>,
    host: impl AsRef<str>,
    secure: bool,
) -> Result<Url, ParseError> {
    let host = Host::parse(host.as_ref().trim_matches('.'))?;
    let s = if secure { "s" } else { "" };
    let mut url = Url::parse(&format!("http{s}://{host}/mail/config-v1.1.xml"))?;
    url.query_pairs_mut()
        .append_pair("emailaddress", email.as_ref());
    Ok(url)
}

/// Builds the URL for the alternative ISP location
/// (`http[s]://<domain>/.well-known/autoconfig/mail/config-v1.1.xml`).
pub fn discovery_isp_fallback_url(
    domain: impl AsRef<str>,
    secure: bool,
) -> Result<Url, ParseError> {
    let domain = Host::parse(domain.as_ref().trim_matches('.'))?;
    let s = if secure { "s" } else { "" };
    let url = format!("http{s}://{domain}/.well-known/autoconfig/mail/config-v1.1.xml");
    Url::parse(&url)
}

/// Builds the URL for the Thunderbird ISPDB
/// (`http[s]://autoconfig.thunderbird.net/v1.1/<domain>`).
pub fn discovery_isp_db_url(domain: impl AsRef<str>, secure: bool) -> Result<Url, ParseError> {
    let domain = Host::parse(domain.as_ref().trim_matches('.'))?;
    let s = if secure { "s" } else { "" };
    let url = format!("http{s}://autoconfig.thunderbird.net/v1.1/{domain}");
    Url::parse(&url)
}

/// Returns the five candidate URLs to try in order: secure and
/// plaintext flavors of [`discovery_isp_main_url`] and
/// [`discovery_isp_fallback_url`], then [`discovery_isp_db_url`]
/// (secure only).
pub fn discovery_isp_all_urls(
    local_part: impl AsRef<str>,
    domain: impl AsRef<str>,
) -> Result<[Url; 5], ParseError> {
    let local_part = local_part.as_ref();
    let domain = domain.as_ref();

    Ok([
        discovery_isp_main_url(local_part, domain, true)?,
        discovery_isp_main_url(local_part, domain, false)?,
        discovery_isp_fallback_url(domain, true)?,
        discovery_isp_fallback_url(domain, false)?,
        discovery_isp_db_url(domain, true)?,
    ])
}

/// Fetches the autoconfig document at `url` and parses it, naming the
/// URL it came from.
///
/// A redirect is followed only when the host decides to, as
/// [`discovery_http_get`] says.
pub async fn discovery_isp_get<V: DiscoveryHttpIo>(
    io: Io<V>,
    url: &Url,
) -> Result<DiscoveryIspOutput, DiscoveryIspError> {
    let output = discovery_http_get(io, url).await?;
    let body = String::from_utf8(output.body).map_err(DiscoveryIspError::Utf8)?;
    let config = from_str(&body).map_err(DiscoveryIspError::Xml)?;

    Ok(DiscoveryIspOutput {
        url: output.url,
        config,
    })
}

#[cfg(test)]
mod tests {
    use alloc::{string::ToString, vec::Vec};

    use crate::autoconfig::isp::*;

    #[test]
    fn the_address_reaches_the_query_as_one_value() {
        let url = discovery_isp_main_url("anna+lists&x=1#y", "example.org", true).unwrap();
        let pairs: Vec<_> = url.query_pairs().into_owned().collect();

        assert_eq!(
            pairs,
            [(
                "emailaddress".to_string(),
                "anna+lists&x=1#y@example.org".to_string()
            )]
        );
        assert_eq!(url.host_str(), Some("autoconfig.example.org"));
        assert_eq!(url.fragment(), None);
    }

    #[test]
    fn a_domain_that_is_not_a_host_name_builds_no_url() {
        let steering = "example.org:8443/x?";

        assert!(discovery_isp_main_url("anna", steering, true).is_err());
        assert!(discovery_isp_fallback_url(steering, true).is_err());
        assert!(discovery_isp_host_url("anna@example.org", steering, true).is_err());
        assert!(discovery_isp_db_url("example.org/../../x", true).is_err());

        let url = discovery_isp_db_url("example.org.", true).unwrap();
        assert_eq!(
            url.as_str(),
            "https://autoconfig.thunderbird.net/v1.1/example.org"
        );
    }
}
