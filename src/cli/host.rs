//! # The CLI's host
//!
//! [`DiscoveryCliHost`] is the io-free host the `pim-discovery` binary
//! runs the discovery coroutines on: pimalaya-stream's [`NetHost`]
//! answering the DNS-over-TCP requests, io-http's [`HttpLayer`] on it
//! answering the HTTP exchanges, one connection per origin, and the
//! read buffers of those connections. It implements
//! [`DiscoveryClient`], so that the compose orchestrator runs each
//! mechanism on a host of its own.
//!
//! The DNS connections open direct ([`DISCOVERY_DNS_PROFILE`]), the
//! HTTP ones through the proxy of the environment. A DNS-over-TCP
//! connect, write or read waits [`DISCOVERY_DNS_READ_TIMEOUT`] at most;
//! the connect, the TLS handshake, each write and each read of an HTTP
//! exchange wait [`DISCOVERY_READ_TIMEOUT`], as the library's std client
//! does by default. The host follows no redirect itself: a redirect the
//! coroutine may follow is decided as the coroutine proposes. In
//! secure-only mode, a plain `http` exchange is refused before any
//! connection.

use std::{
    future::Future,
    pin::{Pin, pin},
    string::String,
};

use io_free::{
    buffer::ReadBuffers,
    io::Io,
    net::{Net, NetYield},
    pump::{Pump, PumpState},
};
use io_http::{
    coroutine::HttpSendError, layer::HttpLayer, rfc9112::read_headers::HTTP_DEFAULT_MAX_HEADERS_LEN,
};
use pimalaya_stream::{net::NetHost, proxy::Proxy, tls::Tls};
use url::Url;

use crate::{
    client::{
        DISCOVERY_DNS_PROFILE, DISCOVERY_DNS_READ_TIMEOUT, DISCOVERY_READ_TIMEOUT, DiscoveryClient,
        DiscoveryClientError, discovery_request_timeout,
    },
    coroutine::{Discovery, DiscoveryOutput, DiscoveryYield},
};

/// The size the read buffers start at, in octets.
const READ_BUFFER_SIZE: usize = 16 * 1024;

/// The size a read buffer may grow to, in octets: past the largest
/// HTTP head and the largest DNS message.
const READ_BUFFER_LIMIT: usize = 16 * HTTP_DEFAULT_MAX_HEADERS_LEN;

/// The network vocabulary token the layer runs with.
const NET: Io<Net> = Io::new();

/// The network of one discovery mechanism, as the CLI runs it.
pub struct DiscoveryCliHost {
    net: NetHost,
    buffers: ReadBuffers,
    layer: HttpLayer,
    resolver: Url,
    secure_only: bool,
}

impl DiscoveryCliHost {
    /// A host asking `resolver`, its `https` connections secured with
    /// `tls`, offering `http/1.1` when `tls` names no ALPN protocol.
    /// Nothing is sent yet.
    pub fn new(resolver: Url, tls: Tls, secure_only: bool) -> Self {
        let mut layer = HttpLayer::default();
        if !tls.rustls.alpn.is_empty() {
            layer.alpn = tls.rustls.alpn.clone();
        }

        let mut net = NetHost::new(tls, Proxy::default());
        net.set_profile(DISCOVERY_DNS_PROFILE, Tls::default(), Proxy::None);
        net.set_read_timeout(Some(DISCOVERY_READ_TIMEOUT));

        Self {
            net,
            buffers: ReadBuffers::new(READ_BUFFER_SIZE, READ_BUFFER_LIMIT),
            layer,
            resolver,
            secure_only,
        }
    }

    /// Runs a coroutine over [`Discovery`] to completion. A network
    /// request outside the layer is a DNS-over-TCP one: its connect, its
    /// write and a read asking no timeout of its own wait
    /// [`DISCOVERY_DNS_READ_TIMEOUT`].
    fn pump<O>(&mut self, coroutine: Pin<&mut dyn Future<Output = O>>) -> O {
        let Self {
            net,
            buffers,
            layer,
            secure_only,
            ..
        } = self;

        let mut pump = Pump::<Discovery, _, _>::new(coroutine, &mut *buffers);

        loop {
            let (request, mut answer) = match pump.resume() {
                PumpState::Yielded { request, answer } => (request, answer),
                PumpState::Complete(output) => break output,
            };

            let read_timeout = Some(DISCOVERY_READ_TIMEOUT);
            let dns_read_timeout = Some(DISCOVERY_DNS_READ_TIMEOUT);
            let timeout = discovery_request_timeout(&request, read_timeout, dns_read_timeout);
            net.set_connect_timeout(timeout);
            net.set_write_timeout(timeout);

            match request {
                DiscoveryYield::Net(NetYield::Connect(mut to)) => {
                    to.profile = DISCOVERY_DNS_PROFILE;
                    net.answer(NetYield::Connect(to), answer);
                }
                DiscoveryYield::Net(NetYield::Read((handle, None))) => {
                    let timeout = Some(DISCOVERY_DNS_READ_TIMEOUT);
                    net.answer(NetYield::Read((handle, timeout)), answer);
                }
                DiscoveryYield::Net(ask) => net.answer(ask, answer),
                DiscoveryYield::Send(params)
                    if *secure_only && params.request.url.scheme() == "http" =>
                {
                    let refused = HttpSendError::UrlUnsupportedScheme(String::from("http"));
                    answer.reply(DiscoveryOutput::Send(Err(refused)));
                }
                DiscoveryYield::Send(params) => {
                    let send = pin!(layer.send(NET, params));
                    let mut pump = Pump::<Net, _, _>::new(send, &mut **answer.buffers());

                    let reply = loop {
                        match pump.resume() {
                            PumpState::Yielded { request, answer } => net.answer(request, answer),
                            PumpState::Complete(reply) => break reply,
                        }
                    };

                    answer.reply(DiscoveryOutput::Send(reply));
                }
                DiscoveryYield::RedirectDecide(params) => {
                    answer.reply(DiscoveryOutput::RedirectDecide(params.proposed));
                }
            }
        }
    }
}

impl DiscoveryClient for DiscoveryCliHost {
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

#[cfg(test)]
mod tests {
    use std::{
        error::Error,
        io::{Read, Write},
        net::TcpListener,
        string::ToString,
        thread,
        time::{Duration, Instant},
    };

    use url::Url;

    use crate::{
        cli::{common::DiscoveryCliCompose, host::DiscoveryCliHost},
        client::{DISCOVERY_DNS_READ_TIMEOUT, DiscoveryClient},
        compose::client::DiscoveryCompose,
    };

    /// The host speaks DNS over TCP to a loopback resolver answering
    /// `NOERROR` to one question.
    #[test]
    fn the_cli_host_answers_a_dns_lookup() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).unwrap();
            let mut query = vec![0; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut query).unwrap();

            let mut answer = vec![query[0], query[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
            answer.extend_from_slice(&query[12..]);
            stream
                .write_all(&(answer.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&answer).unwrap();
        });

        let resolver = Url::parse(&format!("tcp://127.0.0.1:{port}")).unwrap();
        let mut host = DiscoveryCliHost::new(resolver, Default::default(), false);

        assert!(host.dns_probe("example.org").unwrap().is_answer());
    }

    /// The resolver check against a resolver accepting and saying
    /// nothing gives up at the DNS read deadline (10 s), not the HTTP
    /// one (60 s).
    #[test]
    fn the_cli_host_gives_up_on_a_silent_resolver_at_the_dns_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let peer = listener.accept();
            thread::sleep(Duration::from_secs(120));
            drop(peer);
        });

        let resolver: Url = format!("tcp://127.0.0.1:{port}").parse().unwrap();
        let dns = resolver.clone();
        let compose: DiscoveryCliCompose =
            DiscoveryCompose::from_fn(resolver, move |secure_only| {
                DiscoveryCliHost::new(dns.clone(), Default::default(), secure_only)
            });

        let started = Instant::now();
        let err = compose.check_resolver("anna@example.org").unwrap_err();
        let elapsed = started.elapsed();

        let cause = err.source().map(ToString::to_string).unwrap_or_default();
        assert!(cause.contains("did not answer"), "{err:?}");
        assert!(elapsed >= DISCOVERY_DNS_READ_TIMEOUT, "{elapsed:?}");
        assert!(elapsed < DISCOVERY_DNS_READ_TIMEOUT * 2, "{elapsed:?}");
    }
}
