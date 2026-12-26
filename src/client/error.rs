//! # Discovery command error
//!
//! The error of every discovery command, one transparent variant per
//! coroutine error, and the HTTP exchange failure under any of them.

use core::{error::Error, fmt};

use io_http::coroutine::{HttpSendError, http_send_error};
#[cfg(feature = "autoconfig")]
use url::ParseError;

#[cfg(feature = "autoconfig")]
use crate::autoconfig::{
    cname::DiscoveryDnsCnameError, isp::DiscoveryIspError, mailconf::DiscoveryMailconfError,
    mx::DiscoveryDnsMxError,
};
#[cfg(feature = "pacc")]
use crate::pacc::discover::DiscoveryPaccError;
#[cfg(feature = "rfc6186")]
use crate::rfc6186::{discover::DiscoveryMailSrvLookupError, srv::DiscoveryDnsSrvError};
#[cfg(feature = "rfc6764")]
use crate::rfc6764::{
    context::DiscoveryDavContextError, discover::DiscoveryDavSrvLookupError,
    resolve::DiscoveryDavResolveError, txt::DiscoveryDavTxtLookupError,
    well_known::DiscoveryDavWellKnownProbeError,
};
#[cfg(feature = "rfc8414")]
use crate::rfc8414::DiscoveryOauthServerResolveError;
#[cfg(feature = "rfc8620")]
use crate::rfc8620::{resolve::DiscoveryJmapResolveError, well_known::DiscoveryJmapWellKnownError};
#[cfg(feature = "rfc8620")]
use crate::rfc9110::DiscoveryAuthProbeError;
#[cfg(feature = "rfc9728")]
use crate::rfc9728::DiscoveryOauthResourceResolveError;
#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]
use crate::shared::dns::{DiscoveryDnsProbeError, DiscoveryDnsTxtError};

/// Errors returned by the discovery commands.
///
/// Every variant is transparent: it shows its inner error's message and
/// hands on its inner error's source.
#[derive(Debug)]
pub enum DiscoveryClientError {
    /// The resolver probe failed.
    #[cfg(any(
        feature = "autoconfig",
        feature = "pacc",
        feature = "rfc6186",
        feature = "rfc6764",
        feature = "rfc8620"
    ))]
    DnsProbe(DiscoveryDnsProbeError),
    /// A TXT lookup failed.
    #[cfg(any(
        feature = "autoconfig",
        feature = "pacc",
        feature = "rfc6186",
        feature = "rfc6764",
        feature = "rfc8620"
    ))]
    DnsTxt(DiscoveryDnsTxtError),
    /// An MX lookup failed.
    #[cfg(feature = "autoconfig")]
    DnsMx(DiscoveryDnsMxError),
    /// A CNAME lookup failed.
    #[cfg(feature = "autoconfig")]
    DnsCname(DiscoveryDnsCnameError),
    /// The mailconf TXT lookup failed.
    #[cfg(feature = "autoconfig")]
    Mailconf(DiscoveryMailconfError),
    /// An autoconfig document fetch failed.
    #[cfg(feature = "autoconfig")]
    Isp(DiscoveryIspError),
    /// An autoconfig URL could not be built from the input.
    #[cfg(feature = "autoconfig")]
    UrlParse(ParseError),
    /// The PACC discovery failed.
    #[cfg(feature = "pacc")]
    Pacc(DiscoveryPaccError),
    /// An SRV lookup failed.
    #[cfg(feature = "rfc6186")]
    DnsSrv(DiscoveryDnsSrvError),
    /// One of the four RFC 6186 SRV lookups failed.
    #[cfg(feature = "rfc6186")]
    MailSrvLookup(DiscoveryMailSrvLookupError),
    /// One of the four RFC 6764 SRV lookups failed.
    #[cfg(feature = "rfc6764")]
    DavSrvLookup(DiscoveryDavSrvLookupError),
    /// The RFC 6764 TXT `path` lookup failed.
    #[cfg(feature = "rfc6764")]
    DavTxtLookup(DiscoveryDavTxtLookupError),
    /// The RFC 6764 `.well-known` probe failed.
    #[cfg(feature = "rfc6764")]
    DavWellKnownProbe(DiscoveryDavWellKnownProbeError),
    /// The DAV context root check failed.
    #[cfg(feature = "rfc6764")]
    DavContext(DiscoveryDavContextError),
    /// The RFC 6764 resolve failed.
    #[cfg(feature = "rfc6764")]
    DavResolve(DiscoveryDavResolveError),
    /// The `.well-known/jmap` probe failed.
    #[cfg(feature = "rfc8620")]
    JmapWellKnown(DiscoveryJmapWellKnownError),
    /// The RFC 8620 resolve failed.
    #[cfg(feature = "rfc8620")]
    JmapResolve(DiscoveryJmapResolveError),
    /// The authentication scheme probe failed.
    #[cfg(feature = "rfc8620")]
    AuthProbe(DiscoveryAuthProbeError),
    /// The RFC 8414 metadata resolve failed.
    #[cfg(feature = "rfc8414")]
    OauthServer(DiscoveryOauthServerResolveError),
    /// The RFC 9728 metadata resolve failed.
    #[cfg(feature = "rfc9728")]
    OauthResource(DiscoveryOauthResourceResolveError),
}

impl DiscoveryClientError {
    /// The HTTP exchange failure this error comes from, if any, whatever
    /// the method: the connection could not be opened
    /// ([`HttpSendError::Connect`], no byte of the request written), was
    /// lost or interrupted once the exchange started
    /// ([`HttpSendError::Net`]), or the response could not be read
    /// ([`HttpSendError::Send`]).
    ///
    /// `None` for a failure of discovery's own (a status, a document
    /// that does not parse, a DNS failure) and for a request refused
    /// before any byte of it was sent ([`HttpSendError::is_refused`]).
    /// It walks the source chain with io-http's [`http_send_error`].
    pub fn http_send_error(&self) -> Option<&HttpSendError> {
        http_send_error(self)
    }
}

impl fmt::Display for DiscoveryClientError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            #[cfg(any(
                feature = "autoconfig",
                feature = "pacc",
                feature = "rfc6186",
                feature = "rfc6764",
                feature = "rfc8620"
            ))]
            Self::DnsProbe(err) => fmt::Display::fmt(err, f),
            #[cfg(any(
                feature = "autoconfig",
                feature = "pacc",
                feature = "rfc6186",
                feature = "rfc6764",
                feature = "rfc8620"
            ))]
            Self::DnsTxt(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "autoconfig")]
            Self::DnsMx(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "autoconfig")]
            Self::DnsCname(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "autoconfig")]
            Self::Mailconf(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "autoconfig")]
            Self::Isp(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "autoconfig")]
            Self::UrlParse(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "pacc")]
            Self::Pacc(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc6186")]
            Self::DnsSrv(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc6186")]
            Self::MailSrvLookup(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc6764")]
            Self::DavSrvLookup(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc6764")]
            Self::DavTxtLookup(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc6764")]
            Self::DavWellKnownProbe(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc6764")]
            Self::DavContext(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc6764")]
            Self::DavResolve(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc8620")]
            Self::JmapWellKnown(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc8620")]
            Self::JmapResolve(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc8620")]
            Self::AuthProbe(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc8414")]
            Self::OauthServer(err) => fmt::Display::fmt(err, f),
            #[cfg(feature = "rfc9728")]
            Self::OauthResource(err) => fmt::Display::fmt(err, f),
        }
    }
}

impl Error for DiscoveryClientError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            #[cfg(any(
                feature = "autoconfig",
                feature = "pacc",
                feature = "rfc6186",
                feature = "rfc6764",
                feature = "rfc8620"
            ))]
            Self::DnsProbe(err) => err.source(),
            #[cfg(any(
                feature = "autoconfig",
                feature = "pacc",
                feature = "rfc6186",
                feature = "rfc6764",
                feature = "rfc8620"
            ))]
            Self::DnsTxt(err) => err.source(),
            #[cfg(feature = "autoconfig")]
            Self::DnsMx(err) => err.source(),
            #[cfg(feature = "autoconfig")]
            Self::DnsCname(err) => err.source(),
            #[cfg(feature = "autoconfig")]
            Self::Mailconf(err) => err.source(),
            #[cfg(feature = "autoconfig")]
            Self::Isp(err) => err.source(),
            #[cfg(feature = "autoconfig")]
            Self::UrlParse(err) => err.source(),
            #[cfg(feature = "pacc")]
            Self::Pacc(err) => err.source(),
            #[cfg(feature = "rfc6186")]
            Self::DnsSrv(err) => err.source(),
            #[cfg(feature = "rfc6186")]
            Self::MailSrvLookup(err) => err.source(),
            #[cfg(feature = "rfc6764")]
            Self::DavSrvLookup(err) => err.source(),
            #[cfg(feature = "rfc6764")]
            Self::DavTxtLookup(err) => err.source(),
            #[cfg(feature = "rfc6764")]
            Self::DavWellKnownProbe(err) => err.source(),
            #[cfg(feature = "rfc6764")]
            Self::DavContext(err) => err.source(),
            #[cfg(feature = "rfc6764")]
            Self::DavResolve(err) => err.source(),
            #[cfg(feature = "rfc8620")]
            Self::JmapWellKnown(err) => err.source(),
            #[cfg(feature = "rfc8620")]
            Self::JmapResolve(err) => err.source(),
            #[cfg(feature = "rfc8620")]
            Self::AuthProbe(err) => err.source(),
            #[cfg(feature = "rfc8414")]
            Self::OauthServer(err) => err.source(),
            #[cfg(feature = "rfc9728")]
            Self::OauthResource(err) => err.source(),
        }
    }
}

#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]
impl From<DiscoveryDnsProbeError> for DiscoveryClientError {
    fn from(err: DiscoveryDnsProbeError) -> Self {
        Self::DnsProbe(err)
    }
}

#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]
impl From<DiscoveryDnsTxtError> for DiscoveryClientError {
    fn from(err: DiscoveryDnsTxtError) -> Self {
        Self::DnsTxt(err)
    }
}

#[cfg(feature = "autoconfig")]
impl From<DiscoveryDnsMxError> for DiscoveryClientError {
    fn from(err: DiscoveryDnsMxError) -> Self {
        Self::DnsMx(err)
    }
}

#[cfg(feature = "autoconfig")]
impl From<DiscoveryDnsCnameError> for DiscoveryClientError {
    fn from(err: DiscoveryDnsCnameError) -> Self {
        Self::DnsCname(err)
    }
}

#[cfg(feature = "autoconfig")]
impl From<DiscoveryMailconfError> for DiscoveryClientError {
    fn from(err: DiscoveryMailconfError) -> Self {
        Self::Mailconf(err)
    }
}

#[cfg(feature = "autoconfig")]
impl From<DiscoveryIspError> for DiscoveryClientError {
    fn from(err: DiscoveryIspError) -> Self {
        Self::Isp(err)
    }
}

#[cfg(feature = "autoconfig")]
impl From<ParseError> for DiscoveryClientError {
    fn from(err: ParseError) -> Self {
        Self::UrlParse(err)
    }
}

#[cfg(feature = "pacc")]
impl From<DiscoveryPaccError> for DiscoveryClientError {
    fn from(err: DiscoveryPaccError) -> Self {
        Self::Pacc(err)
    }
}

#[cfg(feature = "rfc6186")]
impl From<DiscoveryDnsSrvError> for DiscoveryClientError {
    fn from(err: DiscoveryDnsSrvError) -> Self {
        Self::DnsSrv(err)
    }
}

#[cfg(feature = "rfc6186")]
impl From<DiscoveryMailSrvLookupError> for DiscoveryClientError {
    fn from(err: DiscoveryMailSrvLookupError) -> Self {
        Self::MailSrvLookup(err)
    }
}

#[cfg(feature = "rfc6764")]
impl From<DiscoveryDavSrvLookupError> for DiscoveryClientError {
    fn from(err: DiscoveryDavSrvLookupError) -> Self {
        Self::DavSrvLookup(err)
    }
}

#[cfg(feature = "rfc6764")]
impl From<DiscoveryDavTxtLookupError> for DiscoveryClientError {
    fn from(err: DiscoveryDavTxtLookupError) -> Self {
        Self::DavTxtLookup(err)
    }
}

#[cfg(feature = "rfc6764")]
impl From<DiscoveryDavWellKnownProbeError> for DiscoveryClientError {
    fn from(err: DiscoveryDavWellKnownProbeError) -> Self {
        Self::DavWellKnownProbe(err)
    }
}

#[cfg(feature = "rfc6764")]
impl From<DiscoveryDavContextError> for DiscoveryClientError {
    fn from(err: DiscoveryDavContextError) -> Self {
        Self::DavContext(err)
    }
}

#[cfg(feature = "rfc6764")]
impl From<DiscoveryDavResolveError> for DiscoveryClientError {
    fn from(err: DiscoveryDavResolveError) -> Self {
        Self::DavResolve(err)
    }
}

#[cfg(feature = "rfc8620")]
impl From<DiscoveryJmapWellKnownError> for DiscoveryClientError {
    fn from(err: DiscoveryJmapWellKnownError) -> Self {
        Self::JmapWellKnown(err)
    }
}

#[cfg(feature = "rfc8620")]
impl From<DiscoveryJmapResolveError> for DiscoveryClientError {
    fn from(err: DiscoveryJmapResolveError) -> Self {
        Self::JmapResolve(err)
    }
}

#[cfg(feature = "rfc8620")]
impl From<DiscoveryAuthProbeError> for DiscoveryClientError {
    fn from(err: DiscoveryAuthProbeError) -> Self {
        Self::AuthProbe(err)
    }
}

#[cfg(feature = "rfc8414")]
impl From<DiscoveryOauthServerResolveError> for DiscoveryClientError {
    fn from(err: DiscoveryOauthServerResolveError) -> Self {
        Self::OauthServer(err)
    }
}

#[cfg(feature = "rfc9728")]
impl From<DiscoveryOauthResourceResolveError> for DiscoveryClientError {
    fn from(err: DiscoveryOauthResourceResolveError) -> Self {
        Self::OauthResource(err)
    }
}

#[cfg(all(test, feature = "rfc6764", feature = "rfc8414", feature = "rfc8620"))]
mod tests {
    #[cfg(feature = "rfc9728")]
    use core::error::Error;

    #[cfg(feature = "rfc9728")]
    use alloc::{boxed::Box, string::ToString, vec, vec::Vec};

    use io_http::coroutine::HttpSendError;
    use io_net::NetError;
    #[cfg(feature = "rfc9728")]
    use url::Url;

    use crate::{
        client::error::DiscoveryClientError,
        rfc6764::{resolve::DiscoveryDavResolveError, well_known::DiscoveryDavWellKnownProbeError},
        rfc8414::DiscoveryOauthServerResolveError,
        rfc9110::DiscoveryAuthProbeError,
    };
    #[cfg(feature = "rfc9728")]
    use crate::{
        rfc6186::{discover::DiscoveryMailSrvLookupError, srv::DiscoveryDnsSrvError},
        rfc6764::{context::DiscoveryDavContextError, discover::DiscoveryDavSrvLookupError},
        rfc8620::{resolve::DiscoveryJmapResolveError, well_known::DiscoveryJmapWellKnownError},
        rfc9728::DiscoveryOauthResourceResolveError,
        shared::http::DiscoveryHttpGetError,
    };

    /// The same network failure reads the same whatever the command, and
    /// a failure of discovery's own reads as none: the errors are those
    /// `discovery_auth_probe` and `discovery_oauth_server_resolve` build.
    #[test]
    fn http_send_error_tells_the_network_from_a_refusal() {
        let lost = HttpSendError::Net(NetError::Eof);
        let err = DiscoveryClientError::from(DiscoveryAuthProbeError::Http(lost));
        assert!(
            matches!(err.http_send_error(), Some(HttpSendError::Net(_))),
            "{err:?}"
        );

        let connect = HttpSendError::Connect(NetError::TimedOut);
        let err =
            DiscoveryClientError::from(DiscoveryOauthServerResolveError::SendHttpFetch(connect));
        assert!(
            matches!(err.http_send_error(), Some(HttpSendError::Connect(_))),
            "{err:?}"
        );

        let status = DiscoveryOauthServerResolveError::Status { code: 500 };
        let err = DiscoveryClientError::from(status);
        assert!(err.http_send_error().is_none(), "{err:?}");

        let refused = HttpSendError::UrlUnsupportedScheme("http".into());
        let err = DiscoveryClientError::from(DiscoveryAuthProbeError::Http(refused));
        assert!(err.http_send_error().is_none(), "{err:?}");
    }

    /// A deep discovery error still finds its exchange failure: the
    /// well-known probe `discovery_dav_resolve` runs when no SRV record
    /// answers, its exchange lost.
    #[test]
    fn http_send_error_walks_through_a_resolve() {
        let lost = HttpSendError::Net(NetError::Eof);
        let probe = DiscoveryDavWellKnownProbeError::Http(lost);
        let err = DiscoveryClientError::from(DiscoveryDavResolveError::WellKnownProbe(probe));

        assert!(
            matches!(err.http_send_error(), Some(HttpSendError::Net(_))),
            "{err:?}"
        );
    }

    /// The top message of each chain says its own level once: none
    /// repeats the message of an error its `source` chain returns
    /// (GUIDELINES crate-009).
    #[cfg(feature = "rfc9728")]
    #[test]
    fn no_error_message_repeats_its_source() {
        let lost = || HttpSendError::Net(NetError::Eof);
        let parse = || Url::parse("http://[::1").unwrap_err();

        let errors: Vec<Box<dyn Error>> = vec![
            Box::new(DiscoveryMailSrvLookupError::Imap(DiscoveryDnsSrvError::Eof)),
            Box::new(DiscoveryDavSrvLookupError::Caldavs(
                DiscoveryDnsSrvError::Eof,
            )),
            Box::new(DiscoveryClientError::from(
                DiscoveryMailSrvLookupError::Imaps(DiscoveryDnsSrvError::Eof),
            )),
            Box::new(DiscoveryAuthProbeError::Http(lost())),
            Box::new(DiscoveryDavWellKnownProbeError::Http(lost())),
            Box::new(DiscoveryDavContextError::Http(lost())),
            Box::new(DiscoveryJmapWellKnownError::Http(lost())),
            Box::new(DiscoveryHttpGetError::Http(lost())),
            Box::new(DiscoveryOauthServerResolveError::SendHttpFetch(lost())),
            Box::new(DiscoveryOauthResourceResolveError::SendHttpFetch(lost())),
            Box::new(DiscoveryDavResolveError::InvalidOrigin(
                "http://[::1".into(),
                parse(),
            )),
            Box::new(DiscoveryDavResolveError::InvalidPath(
                "/dav".into(),
                parse(),
            )),
            Box::new(DiscoveryJmapResolveError::InvalidOrigin(
                "http://[::1".into(),
                parse(),
            )),
        ];

        for err in errors {
            let top = err.to_string();
            let mut cur = err.source();

            while let Some(source) = cur {
                assert!(
                    !top.contains(&source.to_string()),
                    "{top:?} repeats {source}"
                );
                cur = source.source();
            }
        }
    }
}
