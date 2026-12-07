//! # Blocking discovery client
//!
//! [`DiscoveryClientStd`] implements the client traits over
//! pimalaya-stream's [`NetHost`], io-http's [`HttpLayer`] on it answering
//! the HTTP exchanges, one connection per origin.
//!
//! [`NetHost`]: pimalaya_stream::net::NetHost
//! [`HttpLayer`]: io_http::layer::HttpLayer

use core::{
    fmt,
    future::Future,
    pin::{Pin, pin},
    time::Duration,
};

use alloc::{string::String, vec::Vec};

use io_free::{
    buffer::ReadBuffers,
    io::Io,
    net::{Net, NetYield},
    pump::{Pump, PumpState},
};
use io_http::{
    coroutine::HttpSendError, layer::HttpLayer, rfc3986::redact::HttpUrlLog,
    rfc9112::read_headers::HTTP_DEFAULT_MAX_HEADERS_LEN,
};
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};
use url::Url;

use crate::{
    client::{
        DiscoveryClient,
        connect::{DISCOVERY_DNS_PROFILE, DiscoveryClientOptions},
        discovery_request_timeout,
        error::DiscoveryClientError,
    },
    coroutine::{Discovery, DiscoveryOutput, DiscoveryYield},
};

/// The capacity the read buffers of [`DiscoveryClientStd`] start with.
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The most a read buffer of [`DiscoveryClientStd`] grows to: past the
/// largest HTTP head and the largest DNS message (64 KiB).
const READ_BUFFER_LIMIT: usize = 16 * HTTP_DEFAULT_MAX_HEADERS_LEN;

/// The network vocabulary token io-http's layer runs with.
const NET: Io<Net> = Io::new();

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

impl DiscoveryClientStd {
    /// Builds a client asking `resolver`, a `tcp://host:port`
    /// DNS-over-TCP resolver or an RFC 8484 `https://…/dns-query` one,
    /// its HTTP connections opened with the TLS and the proxy of `opts`.
    pub fn new(resolver: Url, opts: DiscoveryClientOptions) -> Self {
        let DiscoveryClientOptions {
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

/// Runs a coroutine over the network requests to completion, each
/// answered by `host` over `buffers`.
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
