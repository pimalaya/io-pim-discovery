//! # Client surfaces
//!
//! The trait pair over a scripted host, and the blocking client against
//! local servers: deadlines, ALPN, secure-only, redaction, error chains.

#![cfg(all(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8414",
    feature = "rfc8620",
    feature = "rfc9728"
))]

mod scripted;

use core::{future::Future, mem};

use io_free::net::NetError;
use io_http::coroutine::HttpSendError;
use io_pim_discovery::client::{
    DiscoveryClient, DiscoveryClientAsync, error::DiscoveryClientError,
};
use url::Url;

use crate::scripted::*;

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
    use io_pim_discovery::rfc6764::service::DiscoveryDavService;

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
    use io_pim_discovery::rfc6764::service::DiscoveryDavService;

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

    use io_free::net::NetError;
    use io_http::coroutine::HttpSendError;
    use io_pim_discovery::{
        client::{
            DiscoveryClient, IO,
            connect::{DISCOVERY_DNS_READ_TIMEOUT, DISCOVERY_READ_TIMEOUT, DiscoveryClientOptions},
            discovery_request_timeout,
            error::DiscoveryClientError,
            std::DiscoveryClientStd,
        },
        rfc9110::{DiscoveryAuthProbeError, discovery_auth_probe},
        shared::dns::{DiscoveryDnsProbeError, discovery_dns_probe},
    };
    use pimalaya_stream::proxy::Proxy;
    use url::Url;

    use crate::scripted::*;

    fn opts() -> DiscoveryClientOptions {
        DiscoveryClientOptions {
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
        let opts = DiscoveryClientOptions {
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
        let opts = DiscoveryClientOptions {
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
        let opts = DiscoveryClientOptions {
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
            DiscoveryClientOptions::default().dns_read_timeout,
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
        let opts = DiscoveryClientOptions {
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
    use core::error::Error;

    use io_pim_discovery::{
        rfc6186::{discover::DiscoveryMailSrvLookupError, srv::DiscoveryDnsSrvError},
        rfc6764::{
            context::DiscoveryDavContextError, discover::DiscoveryDavSrvLookupError,
            resolve::DiscoveryDavResolveError, well_known::DiscoveryDavWellKnownProbeError,
        },
        rfc8414::DiscoveryOauthServerResolveError,
        rfc8620::{resolve::DiscoveryJmapResolveError, well_known::DiscoveryJmapWellKnownError},
        rfc9110::DiscoveryAuthProbeError,
        rfc9728::DiscoveryOauthResourceResolveError,
        shared::http::DiscoveryHttpGetError,
    };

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
