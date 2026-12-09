//! # Commands
//!
//! The commands of `DiscoveryRun` and `DiscoveryRunAsync` on test
//! catalogues over a fake network: the session's profiles, DNS deadline,
//! secure-only mode and redirect policy, and the error chains of the
//! command error.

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

use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
    time::Duration,
};

use io_free::net::{
    NetError,
    connect::{NetEndpoint, NetProfile},
};
use io_http::coroutine::{HttpRedirectDecision, HttpSendError};
use io_pim_discovery::{
    autoconfig::isp::DiscoveryIspError,
    client::{
        DISCOVERY_DNS_READ_TIMEOUT, DiscoveryRun, DiscoveryRunAsync, DiscoverySession, IO,
        error::DiscoveryClientError,
    },
    rfc9110::{DiscoveryAuthProbeError, discovery_auth_probe},
    shared::{dns::DiscoveryDnsProbeError, http::DiscoveryHttpGetError},
};
use url::Url;

use crate::scripted::{
    net::{NetFakeView, Peer, http, http_with},
    *,
};

/// An autoconfig document naming `imap.example.org`.
const XML: &str = r#"<clientConfig version="1.1"><emailProvider id="example.org"><domain>example.org</domain><incomingServer type="imap"><hostname>imap.example.org</hostname><port>993</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication></incomingServer></emailProvider></clientConfig>"#;

mod blocking {
    io_free::app! {
        net: crate::scripted::net;
    }
}

mod futures {
    io_free::app_async! {
        net: crate::scripted::net;
    }
}

/// A session asking the resolver `1.1.1.1:53` over TCP.
fn tcp_session() -> DiscoverySession {
    DiscoverySession::new(Url::parse("tcp://1.1.1.1:53").unwrap())
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// The error a coroutine ended with, as a command gives it.
fn client_err<T, E>(output: Result<T, E>) -> DiscoveryClientError
where
    DiscoveryClientError: From<E>,
{
    match output {
        Ok(_) => panic!("expected an error"),
        Err(err) => err.into(),
    }
}

/// The four lookups of a command share one connection to the resolver,
/// opened with the session's DNS profile, each read asking its DNS
/// deadline.
#[test]
fn a_command_runs_its_lookups_on_the_catalogue() {
    let view = NetFakeView::new(vec![("1.1.1.1", 53, Peer::Dns(dns_header(0)))]);
    let mut app = blocking::App::new(&view);
    let mut session = tcp_session();
    session.dns_profile = NetProfile(1);

    let report = app
        .discovery_mail_srv_lookup(&mut session, "example.org")
        .unwrap();
    assert!(report.imap.is_none());

    let seen = view.seen();
    assert_eq!(seen.connects.len(), 1);
    assert_eq!(seen.connects[0].profile, NetProfile(1));
    assert_eq!(
        seen.connects[0].endpoint,
        NetEndpoint::Tcp {
            host: "1.1.1.1".into(),
            port: 53
        }
    );
    assert_eq!(seen.reads.len(), 4);
    assert!(
        seen.reads
            .iter()
            .all(|read| *read == Some(DISCOVERY_DNS_READ_TIMEOUT)),
        "{:?}",
        seen.reads
    );
}

/// The futures of the async commands move onto a spawned task, and run
/// to completion as the blocking ones do.
#[test]
fn async_commands_are_send() {
    use io_pim_discovery::rfc6764::service::DiscoveryDavService;

    let view = NetFakeView::new(vec![("1.1.1.1", 53, Peer::Dns(dns_header(0)))]);
    let mut app = futures::App::new(&view);
    let mut session = tcp_session();
    let url: Url = "https://example.org/".parse().unwrap();
    let service = DiscoveryDavService::Caldav;

    fn assert_send<T: Send>(_: T) {}

    assert_send(app.discovery_dns_probe(&mut session, "example.org"));
    assert_send(app.discovery_mx_lookup(&mut session, "example.org"));
    assert_send(app.discovery_isp_main_get(&mut session, "anna", "example.org", true));
    assert_send(app.discovery_pacc_resolve(&mut session, "example.org"));
    assert_send(app.discovery_mail_srv_lookup(&mut session, "example.org"));
    assert_send(app.discovery_dav_resolve(&mut session, "example.org", service, false));
    assert_send(app.discovery_jmap_resolve(&mut session, "example.org"));
    assert_send(app.discovery_auth_probe(&mut session, &url));
    assert_send(app.discovery_oauth_server_resolve(&mut session, &url, &url));
    assert_send(app.discovery_oauth_resource_resolve(&mut session, &url, &url));

    let rcode = block_on(app.discovery_dns_probe(&mut session, "example.org"));
    assert!(rcode.unwrap().is_answer());
}

/// A DNS lookup and an exchange of one session connect with their own
/// profiles, the exchange offering `http/1.1` through ALPN.
#[test]
fn the_lookups_and_the_exchanges_take_their_own_profiles() {
    let view = NetFakeView::new(vec![
        ("1.1.1.1", 53, Peer::Dns(dns_header(0))),
        (
            "example.org",
            443,
            http(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\nContent-Length: 0\r\n\r\n"),
        ),
    ]);
    let mut app = blocking::App::new(&view);
    let mut session = tcp_session();
    session.dns_profile = NetProfile(1);
    session.profile = NetProfile(2);
    let url: Url = "https://example.org/".parse().unwrap();

    let rcode = app.discovery_dns_probe(&mut session, "example.org");
    assert!(rcode.unwrap().is_answer());
    let schemes = app.discovery_auth_probe(&mut session, &url).unwrap();
    assert_eq!(schemes, ["basic"]);

    let seen = view.seen();
    assert_eq!(seen.connects.len(), 2);
    assert_eq!(seen.connects[0].profile, NetProfile(1));
    assert_eq!(seen.connects[1].profile, NetProfile(2));
    assert_eq!(
        seen.connects[1].endpoint,
        NetEndpoint::Tls {
            host: "example.org".into(),
            port: 443,
            alpn: vec!["http/1.1".into()],
        }
    );
}

/// A secure-only session refuses a plain `http` exchange before any
/// connection.
#[test]
fn a_secure_only_session_sends_no_plain_http_request() {
    let ok = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";
    let view = NetFakeView::new(vec![("example.org", 80, http(ok))]);
    let mut app = blocking::App::new(&view);
    let mut session = tcp_session();
    session.secure_only = true;
    let url: Url = "http://example.org/".parse().unwrap();

    let err = app.discovery_auth_probe(&mut session, &url).unwrap_err();

    assert!(
        matches!(
            err,
            DiscoveryClientError::AuthProbe(DiscoveryAuthProbeError::Http(
                HttpSendError::UrlUnsupportedScheme(_)
            ))
        ),
        "{err:?}"
    );
    assert!(view.seen().connects.is_empty());
}

/// The session's DNS deadline bounds a read of a resolver gone silent.
#[test]
fn a_silent_resolver_fails_at_the_dns_deadline() {
    let view = NetFakeView::new(vec![("1.1.1.1", 53, Peer::Silent)]);
    let mut app = blocking::App::new(&view);
    let mut session = tcp_session();
    session.dns_read_timeout = Some(Duration::from_millis(200));

    let err = app
        .discovery_dns_probe(&mut session, "example.org")
        .unwrap_err();

    assert!(
        matches!(
            err,
            DiscoveryClientError::DnsProbe(DiscoveryDnsProbeError::NoAnswer(NetError::TimedOut))
        ),
        "{err:?}"
    );
    assert_eq!(view.seen().reads, [Some(Duration::from_millis(200))]);
}

/// An HTTP read asks no deadline of its own, whatever the DNS one: the
/// catalogue's net module bounds it.
#[test]
fn an_http_read_keeps_the_deadline_of_the_net_module() {
    let view = NetFakeView::new(vec![("example.org", 443, Peer::Silent)]);
    let mut app = blocking::App::new(&view);
    let mut session = tcp_session();
    session.dns_read_timeout = Some(Duration::from_secs(30));
    let url: Url = "https://example.org/".parse().unwrap();

    let err = app.discovery_auth_probe(&mut session, &url).unwrap_err();

    assert!(err.http_send_error().is_some(), "{err:?}");
    assert_eq!(view.seen().reads, [None]);
}

/// A redirect of an autoconfig document is stopped as the coroutine
/// proposes, and followed when the session's policy says so.
#[test]
fn the_session_decides_the_redirects() {
    let peers = || {
        vec![
            (
                "autoconfig.example.org",
                443,
                http(b"HTTP/1.1 302 Found\r\nLocation: https://isp.example/config.xml\r\nContent-Length: 0\r\n\r\n"),
            ),
            (
                "isp.example",
                443,
                http_with(|_| {
                    let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", XML.len());
                    [head.as_bytes(), XML.as_bytes()].concat()
                }),
            ),
        ]
    };

    let view = NetFakeView::new(peers());
    let mut app = blocking::App::new(&view);
    let mut session = tcp_session();

    let err = app
        .discovery_isp_main_get(&mut session, "anna", "example.org", true)
        .unwrap_err();
    assert!(
        matches!(
            err,
            DiscoveryClientError::Isp(DiscoveryIspError::Http(
                DiscoveryHttpGetError::Redirect { .. }
            ))
        ),
        "{err:?}"
    );

    let view = NetFakeView::new(peers());
    let mut app = blocking::App::new(&view);
    let mut session = tcp_session();
    session.redirect = |_| HttpRedirectDecision::FollowWithoutAuth;

    let output = app
        .discovery_isp_main_get(&mut session, "anna", "example.org", true)
        .unwrap();
    assert_eq!(output.url.as_str(), "https://isp.example/config.xml");
}

/// The resolver of a session prints redacted.
#[test]
fn the_debug_of_a_session_redacts_its_resolver() {
    let resolver = Url::parse("https://dns.example/dns-query?token=s3cr3t").unwrap();
    let session = DiscoverySession::new(resolver);

    assert!(!format!("{session:?}").contains("s3cr3t"));
}

/// The same network failure reads the same whatever the command, and
/// a failure of discovery's own reads as none.
#[test]
fn http_send_error_tells_the_network_from_a_refusal() {
    use io_pim_discovery::rfc8414::discovery_oauth_server_resolve;

    let url: Url = "https://example.org/jmap".parse().unwrap();

    let lost = fail(HttpSendError::Net(NetError::Eof));
    let err = client_err(script(discovery_auth_probe(IO, &url), vec![lost]).output);
    assert!(
        matches!(err.http_send_error(), Some(HttpSendError::Net(_))),
        "{err:?}"
    );

    let connect = fail(HttpSendError::Connect(NetError::TimedOut));
    let resolve = discovery_oauth_server_resolve(IO, &url, &url);
    let err = client_err(script(resolve, vec![connect]).output);
    assert!(
        matches!(err.http_send_error(), Some(HttpSendError::Connect(_))),
        "{err:?}"
    );

    let resolve = discovery_oauth_server_resolve(IO, &url, &url);
    let err = client_err(script(resolve, vec![send(500, b"")]).output);
    assert!(err.http_send_error().is_none(), "{err:?}");

    let refused = fail(HttpSendError::UrlUnsupportedScheme("http".into()));
    let err = client_err(script(discovery_auth_probe(IO, &url), vec![refused]).output);
    assert!(err.http_send_error().is_none(), "{err:?}");
}

/// A deep discovery error still finds its exchange failure.
#[test]
fn http_send_error_walks_through_a_resolve() {
    use io_pim_discovery::rfc6764::{resolve::discovery_dav_resolve, service::DiscoveryDavService};

    let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
    let empty = || dns(&dns_header(0));
    let lost = fail(HttpSendError::Net(NetError::Eof));
    let service = DiscoveryDavService::Carddav;
    let resolve = discovery_dav_resolve(IO, &resolver, "example.org", service, false);
    let replies = vec![empty(), empty(), empty(), empty(), lost];
    let err = client_err(script(resolve, replies).output);

    assert!(
        matches!(err.http_send_error(), Some(HttpSendError::Net(_))),
        "{err:?}"
    );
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
        rfc9728::DiscoveryOauthResourceResolveError,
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
