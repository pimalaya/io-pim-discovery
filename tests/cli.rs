//! # CLI
//!
//! The binary's printed output and its catalogue.

#![cfg(feature = "cli")]

mod common {
    use std::{string::ToString, vec};

    use io_pim_discovery::{
        cli::common::ConfigsOutput,
        compose::config::{
            DiscoveryAuthMethod, DiscoveryConfigSource, DiscoveryConfigTrust, DiscoveryEndpoint,
            DiscoverySecurity, DiscoveryService, DiscoveryServiceConfig,
        },
    };

    #[test]
    fn prints_configs_as_columns_with_network_values_sanitized() {
        let configs = vec![
            DiscoveryServiceConfig {
                service: DiscoveryService::Imap,
                endpoint: DiscoveryEndpoint::Tcp {
                    host: "imap.example.org".into(),
                    port: 993,
                    security: DiscoverySecurity::Tls,
                },
                username: Some("a\u{1b}[2Jb".into()),
                auth: vec![DiscoveryAuthMethod::Password],
                source: DiscoveryConfigSource::Srv,
                resolved: false,
                trust: DiscoveryConfigTrust::Unauthenticated,
            },
            DiscoveryServiceConfig {
                service: DiscoveryService::Jmap,
                endpoint: DiscoveryEndpoint::Http("https://example.org/jmap".into()),
                username: None,
                auth: vec![],
                source: DiscoveryConfigSource::Jmap,
                resolved: false,
                trust: DiscoveryConfigTrust::Domain,
            },
        ];

        let expected = "\
SERVICE  ENDPOINT                    USERNAME  SOURCE  TRUST            AUTH
imap     imap.example.org:993 (SSL)  a\u{fffd}[2Jb    srv     unauthenticated  password
jmap     https://example.org/jmap    -         jmap    domain           -
";
        assert_eq!(ConfigsOutput(configs).to_string(), expected);
    }
}

mod host {
    use std::{
        error::Error,
        io::{Read, Write},
        net::TcpListener,
        string::ToString,
        thread,
        time::{Duration, Instant},
    };

    use io_free_hosts::tls::Tls;
    use io_pim_discovery::{
        cli::host::DiscoveryCliRunners,
        client::{DISCOVERY_DNS_READ_TIMEOUT, DiscoveryRun},
        compose::client::{DiscoveryCompose, DiscoveryComposeRunners},
    };
    use url::Url;

    /// The catalogue speaks DNS over TCP to a loopback resolver answering
    /// `NOERROR` to one question.
    #[test]
    fn the_cli_catalogue_answers_a_dns_lookup() {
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
        let runners = DiscoveryCliRunners::new(Tls::default());
        let mut app = runners.runner();
        let mut session = runners.session(resolver);

        let rcode = app.discovery_dns_probe(&mut session, "example.org");
        assert!(rcode.unwrap().is_answer());
    }

    /// The resolver check against a resolver accepting and saying
    /// nothing gives up at the DNS read deadline (10 s), not the HTTP
    /// one (60 s).
    #[test]
    fn the_cli_catalogue_gives_up_on_a_silent_resolver_at_the_dns_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            let peer = listener.accept();
            thread::sleep(Duration::from_secs(120));
            drop(peer);
        });

        let resolver: Url = format!("tcp://127.0.0.1:{port}").parse().unwrap();
        let runners = DiscoveryCliRunners::new(Tls::default());
        let compose = DiscoveryCompose::new(resolver, runners);

        let started = Instant::now();
        let err = compose.check_resolver("anna@example.org").unwrap_err();
        let elapsed = started.elapsed();

        let cause = err.source().map(ToString::to_string).unwrap_or_default();
        assert!(cause.contains("did not answer"), "{err:?}");
        assert!(elapsed >= DISCOVERY_DNS_READ_TIMEOUT, "{elapsed:?}");
        assert!(elapsed < DISCOVERY_DNS_READ_TIMEOUT * 2, "{elapsed:?}");
    }
}
