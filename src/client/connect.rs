//! # Discovery client connections
//!
//! The settings of the connections a client opens, which no runtime
//! changes: how its HTTP connections are secured and routed, how long each
//! waits, and the direct profile of its DNS-over-TCP ones.
//!
//! [`DiscoveryClientStd`] builds its host from them; a runtime of its own,
//! or an application host, takes the same values.
//!
//! [`DiscoveryClientStd`]: crate::client::std::DiscoveryClientStd

use core::time::Duration;

use io_free::net::NetProfile;
use pimalaya_stream::{proxy::Proxy, tls::Tls};

/// How long a read waits for an HTTP server (a DNS-over-HTTPS resolver
/// included), and how long the connect, the TLS handshake and each write
/// of an HTTP exchange wait, by default: 60 s, as across the family.
pub const DISCOVERY_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// How long a connect, a write or a read waits for a DNS-over-TCP
/// resolver, by default: 10 s, as the `tcp` stream factory of 0.15 waited.
///
/// A resolver answers in milliseconds or not at all, and the compose
/// orchestrator checks it before anything relies on it.
pub const DISCOVERY_DNS_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// The profile the DNS-over-TCP connections open with: direct, whatever
/// proxy the HTTP connections take.
pub const DISCOVERY_DNS_PROFILE: NetProfile = NetProfile(1);

/// Optional settings of a client.
///
/// The default uses the TLS backend default, resolves the HTTP proxy from
/// the environment, waits [`DISCOVERY_DNS_READ_TIMEOUT`] for a DNS-over-TCP
/// resolver and [`DISCOVERY_READ_TIMEOUT`] for an HTTP server.
#[derive(Clone, Debug)]
pub struct DiscoveryClientOptions {
    /// How `https` connections are secured.
    ///
    /// A non-empty `tls.rustls.alpn` replaces the ALPN protocols offered;
    /// empty, the default, offers io-http's layer default (`http/1.1`).
    pub tls: Tls,
    /// How the HTTP connections reach their servers.
    ///
    /// [`Proxy::System`] resolves it from the environment, [`Proxy::None`]
    /// connects directly. The DNS-over-TCP connections always go direct
    /// ([`DISCOVERY_DNS_PROFILE`]).
    pub proxy: Proxy,
    /// How long a read waits for an HTTP server, `None` for ever.
    ///
    /// A DNS-over-HTTPS resolver included. It bounds the connect, the TLS
    /// handshake and each write of an HTTP exchange too.
    pub read_timeout: Option<Duration>,
    /// How long a read waits for a DNS-over-TCP resolver.
    ///
    /// It bounds the connect and the write before it too, `None` leaving
    /// them to `read_timeout`. A zero timeout reads without blocking, as
    /// pimalaya-stream's `NetHost` reads one.
    pub dns_read_timeout: Option<Duration>,
    /// Refuses every plain `http` exchange before any connection.
    ///
    /// The refusal is an unsupported scheme
    /// (`HttpSendError::UrlUnsupportedScheme`).
    pub secure_only: bool,
}

impl Default for DiscoveryClientOptions {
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
