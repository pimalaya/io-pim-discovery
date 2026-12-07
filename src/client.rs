//! # Discovery client
//!
//! The client traits [`DiscoveryClient`] and [`DiscoveryClientAsync`]:
//! implement `run` and `resolver`, inherit one method per coroutine.
//!
//! One trait pair serves every mechanism: they all run over the
//! [`Discovery`] vocabulary, so an application implements `run` once, on
//! its own host. [`DiscoveryClientStd`] (`std`) implements them on
//! pimalaya-stream's `NetHost` and io-http's layer, from the runtime-free
//! [`DiscoveryClientOptions`] (`connect`).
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
//! use io_pim_discovery::client::{DiscoveryClient, std::DiscoveryClientStd};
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
//! [`DiscoveryClientStd`]: crate::client::std::DiscoveryClientStd
//! [`DiscoveryClientOptions`]: crate::client::connect::DiscoveryClientOptions

#[cfg(feature = "connect")]
#[cfg_attr(docsrs, doc(cfg(feature = "connect")))]
pub mod connect;
pub mod error;
#[cfg(feature = "std")]
#[cfg_attr(docsrs, doc(cfg(feature = "std")))]
pub mod std;

use core::{future::Future, time::Duration};

#[allow(unused_imports)]
use alloc::{string::String, vec::Vec};

use io_free::io::Io;
use url::Url;

use crate::{
    client::error::DiscoveryClientError,
    coroutine::{Discovery, DiscoveryYield},
};

#[cfg(feature = "autoconfig")]
use crate::autoconfig::{
    cname::discovery_dns_cname_lookup,
    isp::{
        DiscoveryIspOutput, discovery_isp_db_url, discovery_isp_fallback_url, discovery_isp_get,
        discovery_isp_main_url,
    },
    mailconf::discovery_mailconf_lookup,
    mx::{MxRecord, discovery_dns_mx_lookup},
};
#[cfg(feature = "pacc")]
use crate::pacc::discover::{DiscoveryPaccOutput, discovery_pacc_resolve};
#[cfg(feature = "rfc6186")]
use crate::rfc6186::{
    discover::discovery_mail_srv_lookup,
    service::DiscoverySrvReport,
    srv::{SrvRecord, discovery_dns_srv_lookup},
};
#[cfg(feature = "rfc6764")]
use crate::rfc6764::{
    context::discovery_dav_context_check,
    discover::discovery_dav_srv_lookup,
    resolve::{DiscoveryDavResolveOutput, discovery_dav_resolve},
    service::{DiscoveryDavService, DiscoveryWebdavSrvReport},
    txt::discovery_dav_txt_lookup,
    well_known::discovery_dav_well_known_probe,
};
#[cfg(feature = "rfc8414")]
use crate::rfc8414::{DiscoveryOauthServerMetadata, discovery_oauth_server_resolve};
#[cfg(feature = "rfc8620")]
use crate::rfc8620::{
    resolve::{DiscoveryJmapResolveOutput, discovery_jmap_resolve},
    well_known::{DiscoveryJmapSessionResource, discovery_jmap_well_known_probe},
};
#[cfg(feature = "rfc8620")]
use crate::rfc9110::discovery_auth_probe;
#[cfg(feature = "rfc9728")]
use crate::rfc9728::{DiscoveryOauthResourceMetadata, discovery_oauth_resource_resolve};
#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]
use crate::shared::dns::{
    DiscoveryDnsRcode, TxtRecord, discovery_dns_probe, discovery_dns_txt_lookup,
};

/// The vocabulary token every client method runs with.
pub const IO: Io<Discovery> = Io::new();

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
        /// [`DiscoveryClientStd`]: crate::client::std::DiscoveryClientStd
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
