//! # Discovery client surfaces
//!
//! Two traits and one implementation of them. [`DiscoveryClient`] and
//! [`DiscoveryClientAsync`] carry the method surface (`client` feature,
//! no std): implement `run`, which pumps a coroutine over the
//! [`Discovery`] vocabulary against a transport, and the accessor to
//! the DNS resolver, and inherit one method per coroutine of the
//! mechanisms enabled. [`DiscoveryClientStd`] (`std` feature) is the
//! opinionated blocking implementation: pimalaya-stream's [`NetHost`]
//! answering the DNS-over-TCP requests, with io-http's [`HttpLayer`]
//! on it answering the HTTP exchanges, one connection per origin.
//!
//! One trait pair serves every mechanism: they all run over the same
//! vocabulary, so an application implements `run` once, on its own
//! host, whatever it discovers.
//!
//! The crate picks no TLS provider: the application enables one on
//! pimalaya-stream (`rustls-ring`, `rustls-aws` or `native-tls`), and
//! feature unification hands it to the host. Without one, an `https`
//! request fails at its connection.
//!
//! # Example
//!
//! ```rust,no_run
//! # #[cfg(all(feature = "std", feature = "rfc6186"))]
//! # fn main() {
//! use io_pim_discovery::client::{DiscoveryClient, DiscoveryClientStd};
//! use url::Url;
//!
//! let resolver: Url = "tcp://1.1.1.1:53".parse().unwrap();
//! let mut client = DiscoveryClientStd::new(resolver, Default::default());
//! let report = client.mail_srv_lookup("example.org").unwrap();
//!
//! println!("{report:?}");
//! # }
//! # #[cfg(not(all(feature = "std", feature = "rfc6186")))]
//! # fn main() {}
//! ```
//!
//! [`NetHost`]: pimalaya_stream::net::NetHost
//! [`HttpLayer`]: io_http::layer::HttpLayer

#[cfg(feature = "std")]
use core::pin::{Pin, pin};
use core::{error::Error, fmt, future::Future, time::Duration};

#[allow(unused_imports)]
use alloc::{boxed::Box, string::String, vec::Vec};

use io_free::io::Io;
#[cfg(feature = "std")]
use io_free::{
    buffer::ReadBuffers,
    net::{Net, NetProfile, NetYield},
    pump::{Pump, PumpState},
};
use io_http::coroutine::{HttpSendError, http_send_error};
#[cfg(feature = "std")]
use io_http::{
    layer::HttpLayer, rfc3986::redact::HttpUrlLog,
    rfc9112::read_headers::HTTP_DEFAULT_MAX_HEADERS_LEN,
};
#[cfg(feature = "std")]
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};
use url::Url;

#[cfg(feature = "autoconfig")]
use crate::autoconfig::{
    cname::{DiscoveryDnsCnameError, discovery_dns_cname_lookup},
    isp::{
        DiscoveryIspError, DiscoveryIspOutput, discovery_isp_db_url, discovery_isp_fallback_url,
        discovery_isp_get, discovery_isp_main_url,
    },
    mailconf::{DiscoveryMailconfError, discovery_mailconf_lookup},
    mx::{DiscoveryDnsMxError, MxRecord, discovery_dns_mx_lookup},
};
#[cfg(feature = "std")]
use crate::coroutine::DiscoveryOutput;
use crate::coroutine::{Discovery, DiscoveryYield};
#[cfg(feature = "pacc")]
use crate::pacc::discover::{DiscoveryPaccError, DiscoveryPaccOutput, discovery_pacc_resolve};
#[cfg(feature = "rfc6186")]
use crate::rfc6186::{
    discover::{DiscoveryMailSrvLookupError, discovery_mail_srv_lookup},
    service::DiscoverySrvReport,
    srv::{DiscoveryDnsSrvError, SrvRecord, discovery_dns_srv_lookup},
};
#[cfg(feature = "rfc6764")]
use crate::rfc6764::{
    context::{DiscoveryDavContextError, discovery_dav_context_check},
    discover::{DiscoveryDavSrvLookupError, discovery_dav_srv_lookup},
    resolve::{DiscoveryDavResolveError, DiscoveryDavResolveOutput, discovery_dav_resolve},
    service::{DiscoveryDavService, DiscoveryWebdavSrvReport},
    txt::{DiscoveryDavTxtLookupError, discovery_dav_txt_lookup},
    well_known::{DiscoveryDavWellKnownProbeError, discovery_dav_well_known_probe},
};
#[cfg(feature = "rfc8414")]
use crate::rfc8414::{
    DiscoveryOauthServerMetadata, DiscoveryOauthServerResolveError, discovery_oauth_server_resolve,
};
#[cfg(feature = "rfc8620")]
use crate::rfc8620::{
    resolve::{DiscoveryJmapResolveError, DiscoveryJmapResolveOutput, discovery_jmap_resolve},
    well_known::{
        DiscoveryJmapSessionResource, DiscoveryJmapWellKnownError, discovery_jmap_well_known_probe,
    },
};
#[cfg(feature = "rfc8620")]
use crate::rfc9110::{DiscoveryAuthProbeError, discovery_auth_probe};
#[cfg(feature = "rfc9728")]
use crate::rfc9728::{
    DiscoveryOauthResourceMetadata, DiscoveryOauthResourceResolveError,
    discovery_oauth_resource_resolve,
};
#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]
use crate::shared::dns::{
    DiscoveryDnsProbeError, DiscoveryDnsRcode, DiscoveryDnsTxtError, TxtRecord,
    discovery_dns_probe, discovery_dns_txt_lookup,
};

/// The vocabulary token every client method runs with.
pub const IO: Io<Discovery> = Io::new();

/// How long a read of [`DiscoveryClientStd`] waits for an HTTP server
/// (a DNS-over-HTTPS resolver included), and how long the connect, the
/// TLS handshake and each write of an HTTP exchange wait, by default:
/// 60 s, as across the family.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub const DISCOVERY_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a connect, a write or a read of [`DiscoveryClientStd`]
/// waits for a DNS-over-TCP resolver, by default: 10 s, as the `tcp`
/// stream factory of 0.15 waited. A resolver answers in milliseconds or
/// not at all, and the compose orchestrator checks it before anything
/// relies on it.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub const DISCOVERY_DNS_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The profile [`DiscoveryClientStd`] opens its DNS-over-TCP
/// connections with: direct, whatever proxy its HTTP connections take.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub const DISCOVERY_DNS_PROFILE: NetProfile = NetProfile(1);

/// The capacity the read buffers of [`DiscoveryClientStd`] start with.
#[cfg(feature = "std")]
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The most a read buffer of [`DiscoveryClientStd`] grows to: past the
/// largest HTTP head and the largest DNS message (64 KiB).
#[cfg(feature = "std")]
const READ_BUFFER_LIMIT: usize = 16 * HTTP_DEFAULT_MAX_HEADERS_LEN;

/// The network vocabulary token io-http's layer runs with.
#[cfg(feature = "std")]
const NET: Io<Net> = Io::new();

/// Errors returned by the client surfaces.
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
    UrlParse(url::ParseError),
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
    /// The implementor's own transport failed.
    ///
    /// [`DiscoveryClientStd`] answers its network failures to the
    /// coroutine, so they come back in its error; this variant is for
    /// failures outside any coroutine, such as a JNI upcall or a
    /// runtime-specific socket error.
    Transport(Box<dyn Error + Send + Sync>),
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
            Self::Transport(err) => fmt::Display::fmt(err, f),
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
            Self::Transport(err) => err.source(),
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
impl From<url::ParseError> for DiscoveryClientError {
    fn from(err: url::ParseError) -> Self {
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
    #[allow(irrefutable_let_patterns)]
    pub fn http_send_error(&self) -> Option<&HttpSendError> {
        if let Self::Transport(err) = self {
            return http_send_error(err.as_ref());
        }

        http_send_error(self)
    }
}

/// Emits the [`DiscoveryClient`] and [`DiscoveryClientAsync`] method
/// surfaces from a single list of delegations.
///
/// Both traits carry the same one-line bodies, differing only in
/// whether they hand back a value or a future, so the list is written
/// once and expanded twice. The invocation opens with `|resolver|`,
/// the name its coroutine expressions give the resolver URL: each body
/// clones it out of the client first, so that the coroutine borrows
/// nothing of the client `run` takes mutably.
macro_rules! discovery_client_methods {
    (
        |$r:ident|
        $(
            $(#[$meta:meta])*
            fn $name:ident($($arg:ident: $ty:ty),* $(,)?) -> $out:ty {
                $($body:tt)*
            }
        )*
    ) => {
        /// Blocking discovery surface: implement [`run`] and
        /// [`resolver`], and inherit every method.
        ///
        /// [`DiscoveryClientStd`] (`std` feature) implements it over
        /// pimalaya-stream's `NetHost` and io-http's layer; an
        /// application whose transport is its own (a platform HTTP
        /// stack, a JNI upcall bridge, an in-memory test double)
        /// implements the same two methods, answering io-free's network
        /// requests (the DNS-over-TCP lookups), io-http's `HttpSend` and
        /// `HttpRedirectDecide`, and gets the rest.
        ///
        /// [`run`] takes any future, as io-free pumps them: a coroutine
        /// of another vocabulary, or a future that is no coroutine at
        /// all, compiles and panics at its first resume. The methods
        /// below run over [`Discovery`].
        ///
        /// The host stamps the network profile: a coroutine asks its
        /// connections and its exchanges with the default
        /// `NetProfile`, and a host sets the profile of its own
        /// settings on each request before answering it (an exchange's
        /// with io-http's `HttpYield::set_profile`).
        ///
        /// The coroutines read with no deadline of their own: [`run`]
        /// bounds each read, as [`DiscoveryClientStd`] does with its
        /// `dns_read_timeout` for the reads of DNS over TCP and its
        /// `read_timeout` for the others, or a server or a resolver gone
        /// silent blocks the run for ever.
        ///
        /// A host hands a 3xx response back unchanged and never follows
        /// it itself: following would send the request to an origin the
        /// coroutine never chose. Where a redirect belongs to the
        /// discovery (a well-known URI, an autoconfig or a metadata
        /// document), the coroutine asks `HttpRedirectDecide` first,
        /// proposing its own policy (to follow, unauthenticated, on the
        /// redirect walks of RFC 6764, RFC 8620 and the scheme probe; to
        /// stop on an autoconfig, PACC or metadata document), and the
        /// host answers it to decide, or leaves it to io-http's layer,
        /// which replies the proposal. Whatever the host decides, a
        /// coroutine follows five redirects at most, and never from
        /// `https` to `http` nor to another scheme. Discovery sends no
        /// credential, so following carries none.
        ///
        /// A host may resend a safe request: io-http's layer, which
        /// [`DiscoveryClientStd`] runs, sends a GET or a PROPFIND once
        /// more on a new connection when a reused one fails before any
        /// byte of the response. It never sends a write again: the POST
        /// of a DNS-over-HTTPS lookup lost that way is written once and
        /// fails with the network error that lost it, which
        /// [`DiscoveryClientError::http_send_error`] finds, where a
        /// lookup on a kept DNS-over-TCP connection is asked once more.
        ///
        /// The trait is not dyn-compatible, because [`run`] is generic.
        ///
        /// [`run`]: Self::run
        /// [`resolver`]: Self::resolver
        pub trait DiscoveryClient {
            /// Runs a coroutine over [`Discovery`] to completion,
            /// answering its requests against the transport.
            fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, DiscoveryClientError>
            where
                F: Future<Output = Result<T, E>>,
                DiscoveryClientError: From<E>;

            /// The DNS resolver the lookups ask: a `tcp://host:port`
            /// DNS-over-TCP resolver, or an RFC 8484
            /// `https://…/dns-query` one.
            fn resolver(&self) -> &Url;

            $(
                $(#[$meta])*
                fn $name(&mut self, $($arg: $ty),*) -> Result<$out, DiscoveryClientError> {
                    let resolver = self.resolver().clone();
                    self.run(async move {
                        let $r: &Url = &resolver;
                        let _ = $r;
                        Ok::<_, DiscoveryClientError>({ $($body)* })
                    })
                }
            )*
        }

        /// Async discovery surface, the [`DiscoveryClient`] twin for
        /// callers whose transport is a future.
        ///
        /// The coroutines know nothing of the runtime: [`run`] answers
        /// their requests with the transport's own futures between two
        /// resumes. The `Send` bounds keep every method spawnable: a
        /// plain `async fn` in a trait cannot promise that the future
        /// it returns is `Send`, so the return types are spelled out as
        /// `impl Future<..> + Send`, with `Send` as a supertrait so
        /// `&mut Self` carries through, as io-http's `HttpClientAsync`.
        /// [`DiscoveryClient`] carries no such bound: a blocking call
        /// returns a value, and requiring `Send` there would exclude a
        /// client built on a thread-affine handle.
        ///
        /// What [`DiscoveryClient`] says of the profile, of the read
        /// deadline, of redirects and of resends holds here.
        ///
        /// [`run`]: Self::run
        pub trait DiscoveryClientAsync: Send {
            /// Runs a coroutine over [`Discovery`] to completion,
            /// answering its requests against the transport.
            fn run<F, T, E>(
                &mut self,
                coroutine: F,
            ) -> impl Future<Output = Result<T, DiscoveryClientError>> + Send
            where
                F: Future<Output = Result<T, E>> + Send,
                T: Send,
                E: Send,
                DiscoveryClientError: From<E>;

            /// The DNS resolver the lookups ask: a `tcp://host:port`
            /// DNS-over-TCP resolver, or an RFC 8484
            /// `https://…/dns-query` one.
            fn resolver(&self) -> &Url;

            $(
                $(#[$meta])*
                fn $name(
                    &mut self,
                    $($arg: $ty),*
                ) -> impl Future<Output = Result<$out, DiscoveryClientError>> + Send {
                    let resolver = self.resolver().clone();
                    self.run(async move {
                        let $r: &Url = &resolver;
                        let _ = $r;
                        Ok::<_, DiscoveryClientError>({ $($body)* })
                    })
                }
            )*
        }
    };
}

discovery_client_methods! {
    |resolver|

    /// Asks the resolver one SOA question about `domain`, only to learn
    /// whether it answers: the answer's response code
    /// ([`discovery_dns_probe`]).
    #[cfg(any(
        feature = "autoconfig",
        feature = "pacc",
        feature = "rfc6186",
        feature = "rfc6764",
        feature = "rfc8620"
    ))]
    fn dns_probe(domain: &str) -> DiscoveryDnsRcode {
        discovery_dns_probe(IO, resolver, domain).await?
    }

    /// Looks the TXT records of `domain` up
    /// ([`discovery_dns_txt_lookup`]).
    #[cfg(any(
        feature = "autoconfig",
        feature = "pacc",
        feature = "rfc6186",
        feature = "rfc6764",
        feature = "rfc8620"
    ))]
    fn dns_txt_lookup(domain: &str) -> Vec<TxtRecord> {
        discovery_dns_txt_lookup(IO, resolver, domain).await?
    }

    /// Returns the MX records for `domain`, sorted by ascending
    /// preference (best first); empty when the response carries no MX
    /// answer ([`discovery_dns_mx_lookup`]).
    #[cfg(feature = "autoconfig")]
    fn mx_lookup(domain: &str) -> Vec<MxRecord> {
        discovery_dns_mx_lookup(IO, resolver, domain).await?
    }

    /// Returns the last target of the CNAME chain of `domain`, `None`
    /// when it aliases nothing ([`discovery_dns_cname_lookup`]).
    #[cfg(feature = "autoconfig")]
    fn cname_lookup(domain: &str) -> Option<String> {
        discovery_dns_cname_lookup(IO, resolver, domain).await?
    }

    /// Looks up the `mailconf=<URL>` TXT record on `domain` and returns
    /// the redirect URL it names ([`discovery_mailconf_lookup`]).
    #[cfg(feature = "autoconfig")]
    fn mailconf_lookup(domain: &str) -> Url {
        discovery_mailconf_lookup(IO, resolver, domain).await?
    }

    /// Fetches and parses the autoconfig document at `url`, naming the
    /// URL it came from ([`discovery_isp_get`]).
    #[cfg(feature = "autoconfig")]
    fn isp_get(url: &Url) -> DiscoveryIspOutput {
        discovery_isp_get(IO, url).await?
    }

    /// Fetches the ISP main URL
    /// (`http[s]://autoconfig.<domain>/mail/config-v1.1.xml?emailaddress=...`).
    #[cfg(feature = "autoconfig")]
    fn isp_main_get(local_part: &str, domain: &str, secure: bool) -> DiscoveryIspOutput {
        let url = discovery_isp_main_url(local_part, domain, secure)?;
        discovery_isp_get(IO, &url).await?
    }

    /// Fetches the ISP fallback URL
    /// (`http[s]://<domain>/.well-known/autoconfig/mail/config-v1.1.xml`).
    #[cfg(feature = "autoconfig")]
    fn isp_fallback_get(domain: &str, secure: bool) -> DiscoveryIspOutput {
        let url = discovery_isp_fallback_url(domain, secure)?;
        discovery_isp_get(IO, &url).await?
    }

    /// Fetches the Thunderbird ISPDB entry of `domain`
    /// (`http[s]://autoconfig.thunderbird.net/v1.1/<domain>`).
    #[cfg(feature = "autoconfig")]
    fn ispdb_get(domain: &str, secure: bool) -> DiscoveryIspOutput {
        let url = discovery_isp_db_url(domain, secure)?;
        discovery_isp_get(IO, &url).await?
    }

    /// Runs the full PACC discovery for `domain`: HTTPS fetch of the
    /// well-known URL, DNS TXT digest verification, JSON parse, naming
    /// the URL the document came from ([`discovery_pacc_resolve`]).
    #[cfg(feature = "pacc")]
    fn pacc_resolve(domain: &str) -> DiscoveryPaccOutput {
        discovery_pacc_resolve(IO, resolver, domain).await?
    }

    /// Looks the SRV records of the fully-formed `qname` up, best first
    /// ([`discovery_dns_srv_lookup`]).
    #[cfg(feature = "rfc6186")]
    fn srv_lookup(qname: &str) -> Vec<SrvRecord> {
        discovery_dns_srv_lookup(IO, resolver, qname).await?
    }

    /// Runs the four RFC 6186 / RFC 8314 SRV lookups (`_imap._tcp`,
    /// `_imaps._tcp`, `_submission._tcp`, `_submissions._tcp`) on
    /// `domain` and returns the best record per service
    /// ([`discovery_mail_srv_lookup`]).
    #[cfg(feature = "rfc6186")]
    fn mail_srv_lookup(domain: &str) -> DiscoverySrvReport {
        discovery_mail_srv_lookup(IO, resolver, domain).await?
    }

    /// Runs the four RFC 6764 SRV lookups (`_caldav._tcp`,
    /// `_caldavs._tcp`, `_carddav._tcp`, `_carddavs._tcp`) on `domain`
    /// and returns the best record per service
    /// ([`discovery_dav_srv_lookup`]).
    #[cfg(feature = "rfc6764")]
    fn dav_srv_lookup(domain: &str) -> DiscoveryWebdavSrvReport {
        discovery_dav_srv_lookup(IO, resolver, domain).await?
    }

    /// Queries the RFC 6764 §4 TXT `path` record for `service` on
    /// `domain` (the secure `_caldavs` / `_carddavs` name): the
    /// advertised context path, or `None` when no `path` record is
    /// published ([`discovery_dav_txt_lookup`]).
    #[cfg(feature = "rfc6764")]
    fn dav_txt_lookup(domain: &str, service: DiscoveryDavService) -> Option<String> {
        let qname = service.srv_qname(true, domain);
        discovery_dav_txt_lookup(IO, resolver, &qname).await?
    }

    /// Probes `.well-known/{service}` on `origin` (a scheme + host +
    /// port root): `Some(root)` when the origin redirects to a DAV
    /// server, `None` when it does not
    /// ([`discovery_dav_well_known_probe`]).
    #[cfg(feature = "rfc6764")]
    fn dav_well_known_probe(origin: &Url, service: DiscoveryDavService) -> Option<Url> {
        discovery_dav_well_known_probe(IO, origin, service).await?
    }

    /// Checks whether `url` leads to a DAV server: the terminal URL of
    /// its redirect chain, or `None` ([`discovery_dav_context_check`]).
    #[cfg(feature = "rfc6764")]
    fn dav_context_check(url: &Url) -> Option<Url> {
        discovery_dav_context_check(IO, url).await?
    }

    /// Resolves `domain` to a CalDAV/CardDAV context root: the SRV
    /// lookups, then the TXT path, the `.well-known` redirect and the
    /// origin itself, keeping the first that leads to a DAV server. The
    /// origin is `https://<domain>:443/` when no SRV record is
    /// published, and never `http` with `secure_only`
    /// ([`discovery_dav_resolve`]).
    #[cfg(feature = "rfc6764")]
    fn dav_resolve(
        domain: &str,
        service: DiscoveryDavService,
        secure_only: bool,
    ) -> DiscoveryDavResolveOutput {
        discovery_dav_resolve(IO, resolver, domain, service, secure_only).await?
    }

    /// Probes `.well-known/jmap` on `origin`: the session resource, or
    /// `None` when the origin serves no JMAP
    /// ([`discovery_jmap_well_known_probe`]).
    #[cfg(feature = "rfc8620")]
    fn jmap_well_known_probe(origin: &Url) -> Option<DiscoveryJmapSessionResource> {
        discovery_jmap_well_known_probe(IO, origin).await?
    }

    /// Resolves `domain` to its JMAP session resource, through its
    /// `_jmap._tcp` SRV record or the domain itself
    /// ([`discovery_jmap_resolve`]).
    #[cfg(feature = "rfc8620")]
    fn jmap_resolve(domain: &str) -> DiscoveryJmapResolveOutput {
        discovery_jmap_resolve(IO, resolver, domain).await?
    }

    /// Probes `url` for the authentication schemes its unauthenticated
    /// response advertises ([`discovery_auth_probe`]).
    #[cfg(feature = "rfc8620")]
    fn auth_probe(url: &Url) -> Vec<String> {
        discovery_auth_probe(IO, url).await?
    }

    /// Fetches the RFC 8414 metadata of `issuer` at `url`
    /// ([`discovery_oauth_server_resolve`]).
    #[cfg(feature = "rfc8414")]
    fn oauth_server_resolve(url: &Url, issuer: &Url) -> DiscoveryOauthServerMetadata {
        discovery_oauth_server_resolve(IO, url, issuer).await?
    }

    /// Fetches the RFC 9728 metadata of `resource` at `url`
    /// ([`discovery_oauth_resource_resolve`]).
    #[cfg(feature = "rfc9728")]
    fn oauth_resource_resolve(url: &Url, resource: &Url) -> DiscoveryOauthResourceMetadata {
        discovery_oauth_resource_resolve(IO, url, resource).await?
    }
}

/// Optional settings for [`DiscoveryClientStd`].
///
/// The default uses the TLS backend default, resolves the HTTP proxy
/// from the environment, waits [`DISCOVERY_DNS_READ_TIMEOUT`] for a
/// DNS-over-TCP resolver and [`DISCOVERY_READ_TIMEOUT`] for an HTTP
/// server, and sends plain HTTP requests.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
#[derive(Clone, Debug)]
pub struct DiscoveryClientStdOptions {
    /// How `https` connections are secured. A non-empty
    /// `tls.rustls.alpn` replaces the ALPN protocols offered; empty,
    /// the default, offers [`DiscoveryClientStd::default_alpn`]
    /// (`http/1.1`).
    pub tls: Tls,
    /// How the HTTP connections reach their servers: [`Proxy::System`]
    /// resolves it from the environment, [`Proxy::None`] connects
    /// directly. The DNS-over-TCP connections always go direct
    /// ([`DISCOVERY_DNS_PROFILE`]).
    pub proxy: Proxy,
    /// How long a read waits for an HTTP server (a DNS-over-HTTPS
    /// resolver included), `None` waiting for ever. It bounds the
    /// connect, the TLS handshake and each write of an HTTP exchange
    /// too.
    pub read_timeout: Option<Duration>,
    /// How long a read waits for a DNS-over-TCP resolver, and the
    /// connect and the write before it, `None` leaving them to
    /// `read_timeout`. A zero timeout reads without blocking, as
    /// pimalaya-stream's `NetHost` reads one.
    pub dns_read_timeout: Option<Duration>,
    /// Refuses every plain `http` exchange before any connection, as
    /// an unsupported scheme (`HttpSendError::UrlUnsupportedScheme`).
    pub secure_only: bool,
}

#[cfg(feature = "std")]
impl Default for DiscoveryClientStdOptions {
    fn default() -> Self {
        Self {
            tls: Tls::default(),
            proxy: Proxy::default(),
            read_timeout: Some(DISCOVERY_READ_TIMEOUT),
            dns_read_timeout: Some(DISCOVERY_DNS_READ_TIMEOUT),
            secure_only: false,
        }
    }
}

/// Std-blocking discovery client: pimalaya-stream's [`NetHost`], with
/// io-http's [`HttpLayer`] on it keeping one connection per origin, the
/// read buffers of those connections, and the resolver.
///
/// The DNS-over-TCP connections open with [`DISCOVERY_DNS_PROFILE`],
/// direct, the HTTP ones with the TLS and the proxy of the options. A
/// DNS-over-TCP connect, write or read waits the options'
/// `dns_read_timeout`, those of an HTTP exchange their `read_timeout`.
/// A redirect is decided as the coroutine proposes, as io-http's layer
/// answers it.
///
/// Nothing is sent until the first method runs: the connections open
/// as the requests need them. The HTTP connections live in the layer
/// across calls, one per origin, an idle one reused by the next call to
/// its origin. The DNS-over-TCP connections are the coroutine's: one per
/// call, closed when it ends, a lookup on it lost before its answer
/// asked once more on a new one. A DNS-over-HTTPS lookup is a POST,
/// which io-http's layer does not send again when a reused connection
/// is lost before the answer: that lookup fails.
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub struct DiscoveryClientStd {
    host: NetHost,
    buffers: ReadBuffers,
    layer: HttpLayer,
    read_timeout: Option<Duration>,
    dns_read_timeout: Option<Duration>,
    /// The DNS resolver the lookups ask.
    pub resolver: Url,
    /// Whether every plain `http` exchange is refused.
    pub secure_only: bool,
}

#[cfg(feature = "std")]
impl DiscoveryClient for DiscoveryClientStd {
    fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, DiscoveryClientError>
    where
        F: Future<Output = Result<T, E>>,
        DiscoveryClientError: From<E>,
    {
        let coroutine = pin!(coroutine);
        Ok(self.pump(coroutine)?)
    }

    fn resolver(&self) -> &Url {
        &self.resolver
    }
}

#[cfg(feature = "std")]
impl DiscoveryClientStd {
    /// Builds a client asking `resolver`, a `tcp://host:port`
    /// DNS-over-TCP resolver or an RFC 8484 `https://…/dns-query` one,
    /// its HTTP connections opened with the TLS and the proxy of `opts`.
    pub fn new(resolver: Url, opts: DiscoveryClientStdOptions) -> Self {
        let DiscoveryClientStdOptions {
            tls,
            proxy,
            read_timeout,
            dns_read_timeout,
            secure_only,
        } = opts;

        let mut layer = HttpLayer::default();
        if !tls.rustls.alpn.is_empty() {
            layer.alpn = tls.rustls.alpn.clone();
        }

        let mut host = NetHost::new(tls, proxy);
        host.set_profile(DISCOVERY_DNS_PROFILE, Tls::default(), Proxy::None);
        host.set_read_timeout(read_timeout);

        Self {
            host,
            buffers: ReadBuffers::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            layer,
            read_timeout,
            dns_read_timeout,
            resolver,
            secure_only,
        }
    }

    /// Default ALPN identifiers for HTTPS connections, those io-http's
    /// layer offers: `http/1.1`.
    pub fn default_alpn() -> Vec<String> {
        HttpLayer::default().alpn
    }

    /// The layer answering the HTTP exchanges: its ALPN protocols, head
    /// limit and idle probe are the client's.
    pub fn layer(&mut self) -> &mut HttpLayer {
        &mut self.layer
    }

    /// Runs a coroutine over [`Discovery`] to completion: the network
    /// requests answered by the host (a connect with
    /// [`DISCOVERY_DNS_PROFILE`], a read with no timeout of its own
    /// with the DNS read timeout, since the only requests asked outside
    /// the layer are DNS-over-TCP ones), an exchange by the layer over
    /// the host, a redirect as the coroutine proposes. The host takes
    /// the connect and write timeouts of each request before answering
    /// it.
    ///
    /// The coroutine comes behind a trait object, so this loop compiles
    /// once per output type, not once per method.
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self {
            host,
            buffers,
            layer,
            read_timeout,
            dns_read_timeout,
            secure_only,
            ..
        } = self;

        let mut pump = Pump::<Discovery, _, _>::new(coroutine, &mut *buffers);

        loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            let timeout = discovery_request_timeout(&request, *read_timeout, *dns_read_timeout);
            host.set_connect_timeout(timeout);
            host.set_write_timeout(timeout);

            match request {
                DiscoveryYield::Net(NetYield::Connect(mut to)) => {
                    to.profile = DISCOVERY_DNS_PROFILE;
                    host.answer(NetYield::Connect(to), answer);
                }
                DiscoveryYield::Net(NetYield::Read((handle, None))) => {
                    host.answer(NetYield::Read((handle, *dns_read_timeout)), answer);
                }
                DiscoveryYield::Net(ask) => host.answer(ask, answer),
                DiscoveryYield::Send(params)
                    if *secure_only && params.request.url.scheme() == "http" =>
                {
                    let refused = HttpSendError::UrlUnsupportedScheme(String::from("http"));
                    answer.reply(DiscoveryOutput::Send(Err(refused)));
                }
                DiscoveryYield::Send(params) => {
                    let send = pin!(layer.send(NET, params));
                    let reply = net(host, answer.buffers(), send);
                    answer.reply(DiscoveryOutput::Send(reply));
                }
                DiscoveryYield::RedirectDecide(params) => {
                    answer.reply(DiscoveryOutput::RedirectDecide(params.proposed));
                }
            }
        }
    }
}

/// Runs a coroutine over the network requests to completion, each
/// answered by `host` over `buffers`.
#[cfg(feature = "std")]
fn net<O>(
    host: &mut NetHost,
    buffers: &mut &mut ReadBuffers,
    coroutine: Pin<&mut dyn Future<Output = O>>,
) -> O {
    let mut pump = Pump::<Net, _, _>::new(coroutine, &mut **buffers);

    loop {
        match pump.resume() {
            PumpState::Yielded { request, answer } => host.answer(request, answer),
            PumpState::Complete(output) => break output,
        }
    }
}

/// How long the connect and each write answering `request` wait at
/// most: `dns_timeout`, or `timeout` without one, for a network request,
/// and `timeout` for any other.
///
/// A host answering the HTTP exchanges with io-http's layer sees a
/// network request only for a DNS-over-TCP lookup, whose resolver
/// answers in milliseconds or not at all, so it takes the DNS deadline
/// while the HTTP exchanges keep theirs.
pub fn discovery_request_timeout(
    request: &DiscoveryYield,
    timeout: Option<Duration>,
    dns_timeout: Option<Duration>,
) -> Option<Duration> {
    match request {
        DiscoveryYield::Net(_) => dns_timeout.or(timeout),
        DiscoveryYield::Send(_) | DiscoveryYield::RedirectDecide(_) => timeout,
    }
}

#[cfg(feature = "std")]
impl fmt::Debug for DiscoveryClientStd {
    /// Shows the resolver redacted, the secure-only flag, the two
    /// timeouts and the layer, not the host, whose settings are the
    /// options' to show, nor the read buffers, which may hold the bytes
    /// of a response.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryClientStd")
            .field("resolver", &HttpUrlLog(self.resolver.as_str()))
            .field("secure_only", &self.secure_only)
            .field("read_timeout", &self.read_timeout)
            .field("dns_read_timeout", &self.dns_read_timeout)
            .field("layer", &self.layer)
            .finish_non_exhaustive()
    }
}

#[cfg(all(
    test,
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8414",
    feature = "rfc8620",
    feature = "rfc9728"
))]
mod tests {
    use core::{future::Future, mem};

    use alloc::{boxed::Box, vec::Vec};

    use io_free::net::NetError;
    use io_http::coroutine::HttpSendError;
    use url::Url;

    use crate::{
        client::{DiscoveryClient, DiscoveryClientAsync, DiscoveryClientError},
        script::*,
    };

    /// A client answering each request with the next canned reply.
    struct Scripted {
        replies: Vec<Reply>,
        resolver: Url,
    }

    impl DiscoveryClient for Scripted {
        fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, DiscoveryClientError>
        where
            F: Future<Output = Result<T, E>>,
            DiscoveryClientError: From<E>,
        {
            Ok(script(coroutine, mem::take(&mut self.replies)).output?)
        }

        fn resolver(&self) -> &Url {
            &self.resolver
        }
    }

    fn scripted(replies: Vec<Reply>) -> Scripted {
        Scripted {
            replies,
            resolver: Url::parse("tcp://1.1.1.1:53").unwrap(),
        }
    }

    /// A method runs its coroutine through `run`, against the resolver
    /// the accessor gives.
    #[test]
    fn a_method_runs_through_run() {
        let empty = || dns(&dns_header(0));
        let mut client = scripted(vec![empty(), empty(), empty(), empty()]);

        let report = client.mail_srv_lookup("example.org").unwrap();
        assert!(report.imap.is_none());
        assert!(client.replies.is_empty());
    }

    /// An async client whose transport is never reached.
    struct Detached {
        resolver: Url,
    }

    impl DiscoveryClientAsync for Detached {
        async fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, DiscoveryClientError>
        where
            F: Future<Output = Result<T, E>> + Send,
            T: Send,
            E: Send,
            DiscoveryClientError: From<E>,
        {
            drop(coroutine);
            Err(DiscoveryClientError::Transport(Box::from("detached")))
        }

        fn resolver(&self) -> &Url {
            &self.resolver
        }
    }

    fn assert_send<T: Send>(_: T) {}

    /// The futures of the async twin move onto a spawned task.
    #[test]
    fn async_methods_are_send() {
        use crate::rfc6764::service::DiscoveryDavService;

        let mut client = Detached {
            resolver: Url::parse("tcp://1.1.1.1:53").unwrap(),
        };
        let url: Url = "https://example.org/".parse().unwrap();
        let service = DiscoveryDavService::Caldav;

        assert_send(client.dns_probe("example.org"));
        assert_send(client.mx_lookup("example.org"));
        assert_send(client.isp_main_get("anna", "example.org", true));
        assert_send(client.pacc_resolve("example.org"));
        assert_send(client.mail_srv_lookup("example.org"));
        assert_send(client.dav_resolve("example.org", service, false));
        assert_send(client.jmap_resolve("example.org"));
        assert_send(client.auth_probe(&url));
        assert_send(client.oauth_server_resolve(&url, &url));
        assert_send(client.oauth_resource_resolve(&url, &url));
    }

    /// The same network failure reads the same whatever the method, and
    /// a failure of discovery's own reads as none.
    #[test]
    fn http_send_error_tells_the_network_from_a_refusal() {
        let url: Url = "https://example.org/jmap".parse().unwrap();

        let lost = fail(HttpSendError::Net(NetError::Eof));
        let err = scripted(vec![lost]).auth_probe(&url).unwrap_err();
        assert!(
            matches!(err.http_send_error(), Some(HttpSendError::Net(_))),
            "{err:?}"
        );

        let connect = fail(HttpSendError::Connect(NetError::TimedOut));
        let err = scripted(vec![connect])
            .oauth_server_resolve(&url, &url)
            .unwrap_err();
        assert!(
            matches!(err.http_send_error(), Some(HttpSendError::Connect(_))),
            "{err:?}"
        );

        let err = scripted(vec![send(500, b"")])
            .oauth_server_resolve(&url, &url)
            .unwrap_err();
        assert!(err.http_send_error().is_none(), "{err:?}");

        let refused = fail(HttpSendError::UrlUnsupportedScheme("http".into()));
        let err = scripted(vec![refused]).auth_probe(&url).unwrap_err();
        assert!(err.http_send_error().is_none(), "{err:?}");
    }

    /// A deep discovery error still finds its exchange failure.
    #[test]
    fn http_send_error_walks_through_a_resolve() {
        use crate::rfc6764::service::DiscoveryDavService;

        let empty = || dns(&dns_header(0));
        let lost = fail(HttpSendError::Net(NetError::Eof));
        let mut client = scripted(vec![empty(), empty(), empty(), empty(), lost]);
        let err = client
            .dav_resolve("example.org", DiscoveryDavService::Carddav, false)
            .unwrap_err();

        assert!(
            matches!(err.http_send_error(), Some(HttpSendError::Net(_))),
            "{err:?}"
        );
    }

    #[cfg(feature = "std")]
    mod std {
        use std::{
            io::{ErrorKind, Read, Write},
            net::TcpListener,
            thread,
            time::{Duration, Instant},
        };

        use alloc::{format, string::ToString, vec};

        use io_free::net::NetError;
        use io_http::coroutine::HttpSendError;
        use pimalaya_stream::proxy::Proxy;
        use url::Url;

        use crate::{
            client::{
                DISCOVERY_DNS_READ_TIMEOUT, DISCOVERY_READ_TIMEOUT, DiscoveryClient,
                DiscoveryClientError, DiscoveryClientStd, DiscoveryClientStdOptions, IO,
                discovery_request_timeout,
            },
            rfc9110::{DiscoveryAuthProbeError, discovery_auth_probe},
            script::*,
            shared::dns::{DiscoveryDnsProbeError, discovery_dns_probe},
        };

        fn opts() -> DiscoveryClientStdOptions {
            DiscoveryClientStdOptions {
                proxy: Proxy::None,
                ..Default::default()
            }
        }

        /// A secure-only client refuses a plain `http` exchange at its
        /// transport, opening no connection.
        #[test]
        fn a_secure_only_client_sends_no_plain_http_request() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let port = listener.local_addr().unwrap().port();

            let resolver = Url::parse("tcp://127.0.0.1:9").unwrap();
            let opts = DiscoveryClientStdOptions {
                secure_only: true,
                ..opts()
            };
            let mut client = DiscoveryClientStd::new(resolver, opts);
            let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();

            let err = client.auth_probe(&url).unwrap_err();
            assert!(
                matches!(
                    err,
                    DiscoveryClientError::AuthProbe(DiscoveryAuthProbeError::Http(
                        HttpSendError::UrlUnsupportedScheme(_)
                    ))
                ),
                "{err:?}"
            );

            let accepted = listener.accept();
            assert!(
                matches!(&accepted, Err(err) if err.kind() == ErrorKind::WouldBlock),
                "a connection reached the server"
            );
        }

        /// A local port accepting connections and saying nothing for
        /// three seconds.
        fn silent() -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            thread::spawn(move || {
                for peer in listener.incoming() {
                    thread::spawn(move || {
                        thread::sleep(Duration::from_secs(3));
                        drop(peer);
                    });
                }
            });
            port
        }

        /// The client's DNS read timeout, not its read timeout, bounds a
        /// lookup against a resolver gone silent.
        #[test]
        fn a_silent_resolver_fails_at_the_read_deadline() {
            let port = silent();
            let resolver = Url::parse(&format!("tcp://127.0.0.1:{port}")).unwrap();
            let opts = DiscoveryClientStdOptions {
                read_timeout: Some(Duration::from_secs(30)),
                dns_read_timeout: Some(Duration::from_millis(200)),
                ..opts()
            };
            let mut client = DiscoveryClientStd::new(resolver, opts);

            let started = Instant::now();
            let err = client.dns_probe("example.org").unwrap_err();

            assert!(
                matches!(
                    err,
                    DiscoveryClientError::DnsProbe(DiscoveryDnsProbeError::NoAnswer(
                        NetError::TimedOut
                    ))
                ),
                "{err:?}"
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        }

        /// An HTTP read keeps the read timeout, whatever the DNS one.
        #[test]
        fn a_silent_http_server_fails_at_the_read_deadline() {
            let port = silent();
            let resolver = Url::parse("tcp://127.0.0.1:9").unwrap();
            let opts = DiscoveryClientStdOptions {
                read_timeout: Some(Duration::from_millis(200)),
                dns_read_timeout: Some(Duration::from_secs(30)),
                ..opts()
            };
            let mut client = DiscoveryClientStd::new(resolver, opts);
            let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();

            let started = Instant::now();
            let err = client.auth_probe(&url).unwrap_err();

            assert!(err.http_send_error().is_some(), "{err:?}");
            assert!(started.elapsed() < Duration::from_secs(1));
            assert_eq!(
                DiscoveryClientStdOptions::default().dns_read_timeout,
                Some(DISCOVERY_DNS_READ_TIMEOUT)
            );
        }

        /// The connect and the write of a DNS-over-TCP exchange wait the
        /// DNS timeout, as its read does, or the read timeout without
        /// one; an HTTP exchange, a DNS-over-HTTPS lookup included, keeps
        /// the read timeout.
        #[test]
        fn a_dns_over_tcp_request_waits_the_dns_timeout() {
            let timeout = Some(DISCOVERY_READ_TIMEOUT);
            let dns_timeout = Some(DISCOVERY_DNS_READ_TIMEOUT);

            let resolver = Url::parse("tcp://127.0.0.1:53").unwrap();
            let lookup = discovery_dns_probe(IO, &resolver, "example.org");
            let lookup = script(lookup, vec![dns(&dns_header(0))]);
            assert_eq!(lookup.connects().len(), 1);
            assert_eq!(lookup.writes().len(), 1);

            for request in &lookup.asked {
                let asked = discovery_request_timeout(request, timeout, dns_timeout);
                assert_eq!(asked, dns_timeout);

                let asked = discovery_request_timeout(request, timeout, None);
                assert_eq!(asked, timeout);
            }

            let resolver = Url::parse("https://dns.example/dns-query").unwrap();
            let lost = fail(HttpSendError::Net(NetError::Eof));
            let lookup = discovery_dns_probe(IO, &resolver, "example.org");
            let lookup = script(lookup, vec![lost]);
            assert_eq!(lookup.requests().len(), 1);

            let url = Url::parse("https://example.org/").unwrap();
            let probe = script(discovery_auth_probe(IO, &url), vec![send(401, b"")]);
            assert_eq!(probe.requests().len(), 1);

            for request in lookup.asked.iter().chain(&probe.asked) {
                let asked = discovery_request_timeout(request, timeout, dns_timeout);
                assert_eq!(asked, timeout);
            }
        }

        /// A local resolver answering `NOERROR` to one question.
        fn answering() -> u16 {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                let mut len = [0u8; 2];
                stream.read_exact(&mut len).unwrap();
                let mut query = vec![0; u16::from_be_bytes(len) as usize];
                stream.read_exact(&mut query).unwrap();

                let answer = dns_frame(&dns_stamp(&query, &dns_header(0)));
                stream.write_all(&answer).unwrap();
            });
            port
        }

        /// The client gives its host the timeouts of each request: after
        /// a DNS-over-TCP lookup, a TLS handshake against a server gone
        /// silent fails at the read timeout, not at the DNS one.
        #[test]
        fn an_http_connect_waits_the_read_timeout_after_a_dns_lookup() {
            let resolver = Url::parse(&format!("tcp://127.0.0.1:{}", answering())).unwrap();
            let opts = DiscoveryClientStdOptions {
                read_timeout: Some(Duration::from_millis(200)),
                dns_read_timeout: Some(Duration::from_secs(30)),
                ..opts()
            };
            let mut client = DiscoveryClientStd::new(resolver, opts);
            assert!(client.dns_probe("example.org").unwrap().is_answer());

            let url = Url::parse(&format!("https://127.0.0.1:{}/", silent())).unwrap();
            let started = Instant::now();
            let err = client.auth_probe(&url).unwrap_err();

            assert!(
                matches!(
                    err.http_send_error(),
                    Some(HttpSendError::Connect(NetError::TimedOut))
                ),
                "{err:?}"
            );
            assert!(started.elapsed() < Duration::from_secs(1));
        }

        /// The client offers `http/1.1` through ALPN unless the options
        /// name protocols of their own, which replace it.
        #[test]
        fn the_client_offers_http11_unless_the_options_name_protocols() {
            let resolver = Url::parse("tcp://127.0.0.1:9").unwrap();
            let mut client = DiscoveryClientStd::new(resolver.clone(), opts());
            assert_eq!(client.layer().alpn, ["http/1.1"]);

            let mut options = opts();
            options.tls.rustls.alpn = vec!["h2".to_string()];
            let mut client = DiscoveryClientStd::new(resolver, options);
            assert_eq!(client.layer().alpn, ["h2"]);
        }

        /// The resolver of a client prints redacted.
        #[test]
        fn the_debug_of_a_client_redacts_its_resolver() {
            let resolver = Url::parse("https://dns.example/dns-query?token=s3cr3t").unwrap();
            let client = DiscoveryClientStd::new(resolver, opts());

            assert!(!format!("{client:?}").contains("s3cr3t"));
        }
    }

    /// The top message of each chain says its own level once: none
    /// repeats the message of an error its `source` chain returns
    /// (GUIDELINES crate-009).
    #[test]
    fn no_error_message_repeats_its_source() {
        use alloc::string::ToString;
        use core::error::Error;

        use crate::{
            rfc6186::{discover::DiscoveryMailSrvLookupError, srv::DiscoveryDnsSrvError},
            rfc6764::{
                context::DiscoveryDavContextError, discover::DiscoveryDavSrvLookupError,
                resolve::DiscoveryDavResolveError, well_known::DiscoveryDavWellKnownProbeError,
            },
            rfc8414::DiscoveryOauthServerResolveError,
            rfc8620::{
                resolve::DiscoveryJmapResolveError, well_known::DiscoveryJmapWellKnownError,
            },
            rfc9110::DiscoveryAuthProbeError,
            rfc9728::DiscoveryOauthResourceResolveError,
            shared::http::DiscoveryHttpGetError,
        };

        let lost = || HttpSendError::Net(NetError::Eof);
        let parse = || Url::parse("http://[::1").unwrap_err();

        let errors: Vec<Box<dyn Error>> = alloc::vec![
            Box::new(DiscoveryMailSrvLookupError::Imap(DiscoveryDnsSrvError::Eof)),
            Box::new(DiscoveryDavSrvLookupError::Caldavs(
                DiscoveryDnsSrvError::Eof
            )),
            Box::new(DiscoveryClientError::from(
                DiscoveryMailSrvLookupError::Imaps(DiscoveryDnsSrvError::Eof,)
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
                parse()
            )),
            Box::new(DiscoveryDavResolveError::InvalidPath(
                "/dav".into(),
                parse()
            )),
            Box::new(DiscoveryJmapResolveError::InvalidOrigin(
                "http://[::1".into(),
                parse()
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
