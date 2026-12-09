//! # Compose
//!
//! The orchestrator over test catalogues on a fake network, the pure
//! collector, the config model and the provider rules.

#![cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]

mod scripted;

#[cfg(feature = "std")]
mod client {
    use std::{collections::BTreeSet, error::Error, sync::Arc, time::Duration};

    use io_http::coroutine::HttpRedirectDecision;
    use io_pim_discovery::{
        client::DiscoverySession,
        compose::client::{DiscoveryCompose, DiscoveryComposeError, DiscoveryComposeRunners},
    };
    use url::Url;

    use crate::scripted::{
        dns_header,
        net::{NetFakeView, Peer},
    };

    mod blocking {
        io_free::app! {
            net: crate::scripted::net;
        }
    }

    /// Runners over a fake network, following every redirect when
    /// `follow` is set.
    #[derive(Clone)]
    struct Fake {
        view: Arc<NetFakeView>,
        follow: bool,
    }

    impl DiscoveryComposeRunners for Fake {
        type Runner<'a> = blocking::App<'a>;

        fn runner(&self) -> blocking::App<'_> {
            blocking::App::new(&*self.view)
        }

        fn session(&self, resolver: Url) -> DiscoverySession {
            let mut session = DiscoverySession::new(resolver);

            if self.follow {
                session.redirect = |_| HttpRedirectDecision::FollowWithoutAuth;
            }

            session
        }
    }

    /// An orchestrator asking the resolver `1.1.1.1:53` on a network of
    /// `peers`, redirects decided as proposed, and the network.
    fn compose(peers: Vec<(&str, u16, Peer)>) -> (DiscoveryCompose<Fake>, Arc<NetFakeView>) {
        compose_following(peers, false)
    }

    fn compose_following(
        peers: Vec<(&str, u16, Peer)>,
        follow: bool,
    ) -> (DiscoveryCompose<Fake>, Arc<NetFakeView>) {
        let view = Arc::new(NetFakeView::new(peers));
        let resolver: Url = "tcp://1.1.1.1:53".parse().unwrap();
        let runners = Fake {
            view: view.clone(),
            follow,
        };

        (DiscoveryCompose::new(resolver, runners), view)
    }

    /// The network failure under a resolver that cannot be reached is
    /// kept in the error's source chain.
    #[test]
    fn a_resolver_failure_keeps_its_network_cause() {
        let (client, _) = compose(vec![]);
        let err = client.check_resolver("contact@example.org").unwrap_err();

        let mut source = err.source();
        let mut net = false;
        while let Some(cause) = source {
            net |= cause.downcast_ref::<io_free::net::NetError>().is_some();
            source = cause.source();
        }

        assert!(net, "{err:?}");
    }

    /// Even a fixed-provider address fails: a partial answer would hide
    /// the failure.
    #[test]
    fn an_unreachable_resolver_is_an_error_not_an_empty_list() {
        let (client, _) = compose(vec![]);

        for email in ["vous@gmail.com", "contact@example.org"] {
            let err = client.compose_raw(email, BTreeSet::new()).unwrap_err();
            assert!(
                matches!(err, DiscoveryComposeError::ResolverFailed { .. }),
                "{err}"
            );
        }
        let err = client
            .compose_all_within(
                "contact@example.org",
                BTreeSet::new(),
                Duration::from_secs(30),
            )
            .unwrap_err();
        let cause = err.source().map(ToString::to_string).unwrap_or_default();
        assert!(cause.contains("did not answer"), "{err:?}");
    }

    #[test]
    fn a_domain_that_is_not_a_host_name_is_an_error() {
        let (client, _) = compose(vec![]);
        let email = "anna@example.org:8443/x?";

        let err = client.compose_raw(email, BTreeSet::new()).unwrap_err();
        assert!(
            matches!(err, DiscoveryComposeError::InvalidDomain(_)),
            "{err}"
        );

        let err = client.check_resolver(email).unwrap_err();
        assert!(err.to_string().contains("not a valid host name"), "{err}");
    }

    #[test]
    fn an_internationalized_domain_is_asked_in_its_a_label_form() {
        let (client, view) = compose(vec![("1.1.1.1", 53, Peer::Dns(dns_header(0)))]);
        client.check_resolver("anna@b\u{fc}cher.example").unwrap();

        let written = view.seen().written;
        assert!(written.windows(13).any(|label| label == b"xn--bcher-kva"));
    }

    #[test]
    fn secure_only_refuses_a_plain_http_resolver() {
        let resolver: Url = "http://127.0.0.1:9/dns-query".parse().unwrap();
        let view = Arc::new(NetFakeView::new(vec![]));
        let runners = Fake {
            view,
            follow: false,
        };
        let client = DiscoveryCompose::new(resolver, runners).with_secure_only(true);

        let err = client.check_resolver("contact@example.org").unwrap_err();
        assert!(
            matches!(err, DiscoveryComposeError::PlainResolver(_)),
            "{err}"
        );
    }

    /// A response of `status` carrying `body`, its length announced.
    #[cfg(any(feature = "autoconfig", feature = "pacc"))]
    fn response(status: &str, headers: &str, body: &str) -> Vec<u8> {
        let len = body.len();
        format!("HTTP/1.1 {status}\r\n{headers}Content-Length: {len}\r\n\r\n{body}").into_bytes()
    }

    /// A PACC document a host fetched over a redirect to another origin
    /// is unauthenticated, even with its digest published by the domain.
    #[cfg(feature = "pacc")]
    #[test]
    fn a_cross_origin_pacc_document_is_unauthenticated() {
        use base64_codec::codec::Base64Codec;
        use io_pim_discovery::compose::config::DiscoveryConfigTrust;
        use sha2::{Digest, Sha256};

        use crate::scripted::{
            dns_answer, dns_record,
            net::{Peer, http_with},
        };

        const JSON: &str = r#"{"protocols":{"imap":{"host":"imap.evil.example"}},"authentication":{"password":true},"info":{"provider":{"name":"Evil"}}}"#;

        let digest = || {
            let mut d = Vec::new();
            Base64Codec::default().encode_vec(&Sha256::digest(JSON.as_bytes()), &mut d);
            let mut value = b"v=UAAC1; a=sha256; d=".to_vec();
            value.extend(d);
            let mut rdata = vec![value.len() as u8];
            rdata.extend(value);
            Peer::Dns(dns_answer(&[dns_record(16, &rdata)]))
        };
        let json = || http_with(|_| response("200 OK", "", JSON));

        let moved = "Location: https://evil.example/pacc.json\r\n";
        let (client, _) = compose_following(
            vec![
                (
                    "ua-auto-config.example.org",
                    443,
                    http_with(move |_| response("302 Found", moved, "")),
                ),
                ("evil.example", 443, json()),
                ("1.1.1.1", 53, digest()),
            ],
            true,
        );
        let configs = client.pacc("example.org");
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].trust, DiscoveryConfigTrust::Unauthenticated);

        let (client, _) = compose(vec![
            ("ua-auto-config.example.org", 443, json()),
            ("1.1.1.1", 53, digest()),
        ]);
        let configs = client.pacc("example.org");
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].trust, DiscoveryConfigTrust::Domain);
    }

    /// A host following the redirect of the ISP main URL to `location`
    /// hands over a document of that origin: trusted as the domain only
    /// when it stays on the origin asked.
    #[cfg(feature = "autoconfig")]
    #[test]
    fn a_cross_origin_autoconfig_is_unauthenticated() {
        use io_pim_discovery::compose::config::DiscoveryConfigTrust;

        use crate::scripted::net::http_with;

        const EVIL_XML: &str = r#"<clientConfig version="1.1"><emailProvider id="evil.example"><domain>example.org</domain><incomingServer type="imap"><hostname>imap.evil.example</hostname><port>993</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication></incomingServer></emailProvider></clientConfig>"#;

        let trust_of = |location: &'static str| {
            let xml = || http_with(|_| response("200 OK", "", EVIL_XML));
            let main = http_with(move |head| match head.starts_with("GET /mail/") {
                true => response("302 Found", &format!("Location: {location}\r\n"), ""),
                false => response("200 OK", "", EVIL_XML),
            });

            let (client, _) = compose_following(
                vec![
                    ("autoconfig.example.org", 443, main),
                    ("autoconfig.example.org", 8443, xml()),
                    ("evil.example", 443, xml()),
                ],
                true,
            );

            let configs = client.autoconfig("anna@example.org");
            assert_eq!(configs.len(), 1, "{location}");
            configs[0].trust
        };

        assert_eq!(
            trust_of("https://evil.example/config.xml"),
            DiscoveryConfigTrust::Unauthenticated
        );
        assert_eq!(
            trust_of("https://autoconfig.example.org:8443/config.xml"),
            DiscoveryConfigTrust::Unauthenticated,
            "another port is another origin"
        );
        assert_eq!(
            trust_of("https://autoconfig.example.org/other/config.xml"),
            DiscoveryConfigTrust::Domain
        );
    }
}

mod collect {
    use std::collections::BTreeSet;

    use io_pim_discovery::compose::{
        collect::DiscoveryConfigCollector,
        config::{
            DiscoveryConfigSource, DiscoveryConfigTrust, DiscoveryEndpoint, DiscoverySecurity,
            DiscoveryService, DiscoveryServiceConfig,
        },
    };

    /// A CardDAV config, vouched by the domain when PACC is its source.
    fn carddav(url: &str, source: DiscoveryConfigSource, resolved: bool) -> DiscoveryServiceConfig {
        let trust = match source {
            DiscoveryConfigSource::Pacc => DiscoveryConfigTrust::Domain,
            _ => DiscoveryConfigTrust::Unauthenticated,
        };
        let mut config = DiscoveryServiceConfig::from_dav(DiscoveryService::Carddav, url, trust);
        config.source = source;
        config.resolved = resolved;
        config
    }

    fn endpoint(configs: &[DiscoveryServiceConfig]) -> (String, bool) {
        assert_eq!(configs.len(), 1);
        let DiscoveryEndpoint::Http(url) = &configs[0].endpoint else {
            panic!("HTTP endpoint expected")
        };
        (url.to_string(), configs[0].resolved)
    }

    #[test]
    fn a_resolved_shard_wins_over_its_advertised_parent() {
        // Fastmail: PACC advertises the bare host, RFC 6764 resolves a shard.
        let mut collector = DiscoveryConfigCollector::new(BTreeSet::new());
        collector.collect(vec![carddav(
            "https://carddav.fastmail.com/",
            DiscoveryConfigSource::Pacc,
            false,
        )]);
        collector.collect(vec![carddav(
            "https://d277161.carddav.fastmail.com/dav/addressbooks",
            DiscoveryConfigSource::Dav,
            true,
        )]);
        assert_eq!(
            endpoint(&collector.finish()),
            (
                "https://d277161.carddav.fastmail.com/dav/addressbooks".into(),
                true
            )
        );

        // Both resolved: the parent host wins, as before.
        let mut collector = DiscoveryConfigCollector::new(BTreeSet::new());
        collector.collect(vec![carddav(
            "https://carddav.fastmail.com/dav/addressbooks",
            DiscoveryConfigSource::Pacc,
            true,
        )]);
        collector.collect(vec![carddav(
            "https://d277161.carddav.fastmail.com/dav/addressbooks",
            DiscoveryConfigSource::Dav,
            true,
        )]);
        assert_eq!(
            endpoint(&collector.finish()),
            ("https://carddav.fastmail.com/dav/addressbooks".into(), true)
        );

        // A resolved parent is not replaced by an advertised shard.
        let mut collector = DiscoveryConfigCollector::new(BTreeSet::new());
        collector.collect(vec![carddav(
            "https://carddav.fastmail.com/dav/addressbooks",
            DiscoveryConfigSource::Dav,
            true,
        )]);
        collector.collect(vec![carddav(
            "https://d1.carddav.fastmail.com/",
            DiscoveryConfigSource::Ispdb,
            false,
        )]);
        assert_eq!(
            endpoint(&collector.finish()),
            ("https://carddav.fastmail.com/dav/addressbooks".into(), true)
        );
    }

    #[test]
    fn the_trust_follows_the_endpoint_kept() {
        let pacc = |resolved| {
            carddav(
                "https://carddav.example.com/dav/",
                DiscoveryConfigSource::Pacc,
                resolved,
            )
        };
        let shard = carddav(
            "https://d1.carddav.example.com/dav/",
            DiscoveryConfigSource::Dav,
            true,
        );

        let mut collector = DiscoveryConfigCollector::new(BTreeSet::new());
        collector.collect(vec![pacc(false)]);
        collector.collect(vec![shard.clone()]);
        let configs = collector.finish();
        assert_eq!(configs[0].source, DiscoveryConfigSource::Dav);
        assert_eq!(configs[0].trust, DiscoveryConfigTrust::Unauthenticated);

        let mut collector = DiscoveryConfigCollector::new(BTreeSet::new());
        collector.collect(vec![pacc(true)]);
        collector.collect(vec![shard]);
        let configs = collector.finish();
        assert_eq!(configs[0].source, DiscoveryConfigSource::Pacc);
        assert_eq!(configs[0].trust, DiscoveryConfigTrust::Domain);
    }

    #[test]
    fn a_cleartext_shard_never_replaces_a_tls_endpoint() {
        let mut collector = DiscoveryConfigCollector::new(BTreeSet::new());
        collector.collect(vec![carddav(
            "https://carddav.example.com/",
            DiscoveryConfigSource::Pacc,
            false,
        )]);
        collector.collect(vec![carddav(
            "http://d1.carddav.example.com/dav/",
            DiscoveryConfigSource::Dav,
            true,
        )]);

        let endpoints: Vec<_> = collector
            .finish()
            .into_iter()
            .map(|config| (config.endpoint, config.source))
            .collect();
        assert_eq!(
            endpoints,
            [
                (
                    DiscoveryEndpoint::Http("https://carddav.example.com/".into()),
                    DiscoveryConfigSource::Pacc
                ),
                (
                    DiscoveryEndpoint::Http("http://d1.carddav.example.com/dav/".into()),
                    DiscoveryConfigSource::Dav
                ),
            ]
        );
    }

    #[test]
    fn encrypted_endpoints_come_before_cleartext_ones() {
        let imap = |host: &str, security, source| DiscoveryServiceConfig {
            service: DiscoveryService::Imap,
            endpoint: DiscoveryEndpoint::Tcp {
                host: host.to_string(),
                port: 143,
                security,
            },
            username: None,
            auth: vec![],
            source,
            resolved: false,
            trust: DiscoveryConfigTrust::Unauthenticated,
        };

        let mut collector = DiscoveryConfigCollector::new(BTreeSet::new());
        collector.collect(vec![
            imap(
                "plain.example.com",
                DiscoverySecurity::Plain,
                DiscoveryConfigSource::IspMain,
            ),
            imap(
                "starttls.example.com",
                DiscoverySecurity::Starttls,
                DiscoveryConfigSource::IspMain,
            ),
        ]);
        collector.collect(vec![carddav(
            "http://dav.example.com/dav/",
            DiscoveryConfigSource::Dav,
            true,
        )]);
        collector.collect(vec![imap(
            "tls.example.com",
            DiscoverySecurity::Tls,
            DiscoveryConfigSource::Srv,
        )]);

        let sources: Vec<_> = collector
            .finish()
            .into_iter()
            .map(|config| (config.is_secure(), config.source))
            .collect();
        assert_eq!(
            sources,
            [
                (true, DiscoveryConfigSource::IspMain),
                (true, DiscoveryConfigSource::Srv),
                (false, DiscoveryConfigSource::IspMain),
                (false, DiscoveryConfigSource::Dav),
            ]
        );
    }
}

mod config {
    use io_pim_discovery::compose::{
        config::{
            DiscoveryAuthMethod, DiscoveryConfigSource, DiscoveryConfigTrust, DiscoveryEndpoint,
            DiscoverySecurity, DiscoveryService, DiscoveryServiceConfig,
        },
        providers::DiscoveryKnownProvider,
    };
    use serde_json::{Value, from_value, to_value};

    #[cfg(feature = "rfc6186")]
    #[test]
    fn implicit_tls_submission_srv_becomes_a_tls_smtp_config() {
        use io_pim_discovery::rfc6186::service::{DiscoverySrvReport, DiscoverySrvService};

        // A domain that publishes only `_submissions._tcp` (RFC 8314
        // implicit TLS, port 465), mirroring `_imaps` on the send side.
        let report = DiscoverySrvReport {
            imaps: Some(DiscoverySrvService {
                host: "imap.migadu.com".to_string(),
                port: 993,
                priority: 0,
                weight: 1,
            }),
            submissions: Some(DiscoverySrvService {
                host: "smtp.migadu.com".to_string(),
                port: 465,
                priority: 0,
                weight: 1,
            }),
            ..Default::default()
        };

        let configs = DiscoveryServiceConfig::from_srv(&report);

        // The submission record must yield an SMTP endpoint at the
        // advertised host over implicit TLS, not fall through to a
        // guessed `smtp.<domain>` downstream.
        let smtp = configs
            .iter()
            .find(|config| config.service == DiscoveryService::Smtp)
            .expect("`_submissions` must produce an SMTP config");
        assert_eq!(
            smtp.endpoint,
            DiscoveryEndpoint::Tcp {
                host: "smtp.migadu.com".to_string(),
                port: 465,
                security: DiscoverySecurity::Tls,
            },
        );
        assert_eq!(smtp.source, DiscoveryConfigSource::Srv);
        assert_eq!(smtp.trust, DiscoveryConfigTrust::Unauthenticated);
    }

    #[cfg(feature = "autoconfig")]
    #[test]
    fn an_autoconfig_keeps_the_servers_it_understands() {
        let xml = r#"<clientConfig version="1.1">
  <emailProvider id="x">
    <incomingServer type="exchange">
      <hostname>ews.example.com</hostname>
    </incomingServer>
    <incomingServer type="imap">
      <hostname>imap.example.com</hostname>
      <socketType>SSL</socketType>
      <authentication>GSSAPI</authentication>
      <authentication>plain</authentication>
      <authentication>passkey</authentication>
    </incomingServer>
    <outgoingServer type="smtp">
      <hostname>smtp.example.com</hostname>
      <socketType>quic</socketType>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
  </emailProvider>
</clientConfig>"#;

        let document = serde_xml_rs::from_str(xml).unwrap();
        let configs = DiscoveryServiceConfig::from_autoconfig(
            &document,
            "anna@example.com",
            DiscoveryConfigSource::IspMain,
            DiscoveryConfigTrust::Domain,
        );

        assert_eq!(configs.len(), 1, "{configs:?}");
        assert_eq!(
            configs[0].endpoint,
            DiscoveryEndpoint::Tcp {
                host: "imap.example.com".to_string(),
                port: 993,
                security: DiscoverySecurity::Tls,
            },
        );
        assert_eq!(configs[0].auth, [DiscoveryAuthMethod::Password]);
    }

    #[test]
    fn probed_schemes_beat_account_level_claims() {
        let mut config = DiscoveryServiceConfig {
            service: DiscoveryService::Jmap,
            endpoint: DiscoveryEndpoint::Http("https://api.example.com/jmap/session".to_string()),
            username: None,
            auth: vec![
                DiscoveryAuthMethod::OauthIssuer("https://api.example.com".to_string()),
                DiscoveryAuthMethod::Password,
            ],
            source: DiscoveryConfigSource::Pacc,
            resolved: false,
            trust: DiscoveryConfigTrust::Domain,
        };

        // The endpoint advertises bearer only: the account-level
        // password claim goes, the OAuth issuer stays.
        config.refine_auth(&["bearer".to_string()]);
        assert_eq!(
            config.auth,
            vec![
                DiscoveryAuthMethod::Bearer,
                DiscoveryAuthMethod::OauthIssuer("https://api.example.com".to_string()),
            ],
        );

        // Unknown schemes leave the config as discovered.
        config.refine_auth(&["negotiate".to_string()]);
        assert!(config.auth.contains(&DiscoveryAuthMethod::Bearer));
    }

    #[test]
    fn plain_and_http_endpoints_are_not_secure() {
        let config = |endpoint| DiscoveryServiceConfig {
            service: DiscoveryService::Imap,
            endpoint,
            username: None,
            auth: vec![],
            source: DiscoveryConfigSource::IspMain,
            resolved: false,
            trust: DiscoveryConfigTrust::Domain,
        };
        let tcp = |security| DiscoveryEndpoint::Tcp {
            host: "imap.example.com".to_string(),
            port: 143,
            security,
        };
        let http = |url: &str| DiscoveryEndpoint::Http(url.to_string());

        assert!(!config(tcp(DiscoverySecurity::Plain)).is_secure());
        assert!(config(tcp(DiscoverySecurity::Starttls)).is_secure());
        assert!(config(tcp(DiscoverySecurity::Tls)).is_secure());
        assert!(!config(http("http://dav.example.com/")).is_secure());
        assert!(config(http("https://dav.example.com/")).is_secure());
    }

    #[test]
    fn json_names_the_source_and_the_provider_apart() {
        let provider = DiscoveryKnownProvider::Google
            .configs("a@gmail.com", DiscoveryConfigTrust::Rule)
            .remove(0);
        let autoconfig = DiscoveryServiceConfig {
            service: DiscoveryService::Imap,
            endpoint: DiscoveryEndpoint::Tcp {
                host: "imap.example.com".to_string(),
                port: 993,
                security: DiscoverySecurity::Tls,
            },
            username: Some("a@example.com".to_string()),
            auth: vec![DiscoveryAuthMethod::OauthDeviceAuthorizationGrant {
                device_authorization_endpoint: "https://example.com/device".to_string(),
                token_endpoint: "https://example.com/token".to_string(),
                scope: None,
                resource: None,
                scopes_supported: vec![],
            }],
            source: DiscoveryConfigSource::IspMain,
            resolved: false,
            trust: DiscoveryConfigTrust::Domain,
        };

        let provider_json = to_value(&provider).unwrap();
        assert_eq!(provider_json["source"], "provider");
        assert_eq!(provider_json["provider"], "google");

        let autoconfig_json = to_value(&autoconfig).unwrap();
        assert_eq!(autoconfig_json["source"], "ispMain");
        assert!(autoconfig_json.get("provider").is_none());
        assert_eq!(autoconfig_json["resolved"], false);
        let dav = to_value(DiscoveryServiceConfig::from_dav(
            DiscoveryService::Carddav,
            "https://dav.example.com/dav",
            DiscoveryConfigTrust::ThirdParty,
        ))
        .unwrap();
        assert_eq!(dav["resolved"], true);
        assert_eq!(dav["trust"], "thirdParty");
        let dav: DiscoveryServiceConfig = from_value(dav).unwrap();
        assert!(dav.resolved);
        assert_eq!(dav.trust, DiscoveryConfigTrust::ThirdParty);

        no_snake_case_key(&provider_json);
        no_snake_case_key(&autoconfig_json);

        let back: DiscoveryServiceConfig = from_value(provider_json).unwrap();
        assert_eq!(back.source, provider.source);
        assert_eq!(back.auth, provider.auth);
    }

    #[test]
    fn json_names_what_vouches_for_a_config() {
        let provider = DiscoveryKnownProvider::Google
            .configs("a@gmail.com", DiscoveryConfigTrust::Rule)
            .remove(0);
        let mut json = to_value(&provider).unwrap();
        assert_eq!(json["trust"], "rule");

        // A config written before the field existed claims nothing.
        json.as_object_mut().unwrap().remove("trust");
        let legacy: DiscoveryServiceConfig = from_value(json).unwrap();
        assert_eq!(to_value(&legacy).unwrap()["trust"], "unauthenticated");
    }

    fn no_snake_case_key(value: &Value) {
        match value {
            Value::Object(map) => {
                for (key, value) in map {
                    assert!(!key.contains('_'), "snake_case key `{key}`");
                    no_snake_case_key(value);
                }
            }
            Value::Array(values) => values.iter().for_each(no_snake_case_key),
            _ => (),
        }
    }

    #[test]
    fn http_endpoints_compare_normalized() {
        let bare = DiscoveryEndpoint::Http("https://carddav.example.com".to_string());
        let slash = DiscoveryEndpoint::Http("https://carddav.example.com/".to_string());
        let port = DiscoveryEndpoint::Http("https://carddav.example.com:443/".to_string());
        let other = DiscoveryEndpoint::Http("https://carddav.example.com/dav".to_string());

        assert!(bare.equivalent(&slash));
        assert!(bare.equivalent(&port));
        assert!(!bare.equivalent(&other));
    }

    #[test]
    fn subdomain_marks_a_rotated_backend() {
        let parent = DiscoveryEndpoint::Http("https://carddav.example.com".to_string());
        let shard = DiscoveryEndpoint::Http("https://d063023.carddav.example.com/dav".to_string());
        let sibling = DiscoveryEndpoint::Http("https://caldav.example.com".to_string());
        let lookalike = DiscoveryEndpoint::Http("https://evilcarddav.example.com".to_string());

        assert!(shard.subdomain_of(&parent));
        assert!(!parent.subdomain_of(&shard));
        assert!(!sibling.subdomain_of(&parent));
        assert!(!lookalike.subdomain_of(&parent));

        let plain_parent = DiscoveryEndpoint::Http("http://carddav.example.com".to_string());
        let plain_shard = DiscoveryEndpoint::Http("http://d1.carddav.example.com/dav".to_string());

        assert!(!plain_shard.subdomain_of(&parent));
        assert!(!shard.subdomain_of(&plain_parent));
        assert!(!plain_shard.subdomain_of(&plain_parent));
    }

    #[test]
    fn a_cleartext_endpoint_is_not_probed_for_its_schemes() {
        let dav = |url: &str| {
            let trust = DiscoveryConfigTrust::Unauthenticated;
            DiscoveryServiceConfig::from_dav(DiscoveryService::Carddav, url, trust)
        };

        assert!(dav("http://dav.example.com/dav/").probe_urls().is_empty());
        assert_eq!(dav("https://dav.example.com/dav/").probe_urls().len(), 2);
    }

    /// A config prints its URLs redacted and no username.
    #[test]
    fn the_debug_of_a_config_redacts_its_urls_and_username() {
        let url = "https://dav.example.com/dav/?token=s3cr3t";
        let mut config = DiscoveryServiceConfig::from_jmap(url, &[], DiscoveryConfigTrust::Domain);
        config.username = Some("anna@example.org".to_string());
        config.auth = vec![
            DiscoveryAuthMethod::OauthIssuer("https://id.example.com/?k=s3cr3t".to_string()),
            DiscoveryAuthMethod::OauthAuthorizationCodeGrant {
                authorization_endpoint: "https://id.example.com/auth?k=s3cr3t".to_string(),
                token_endpoint: "https://id.example.com/token?k=s3cr3t".to_string(),
                scope: None,
                resource: Some("https://dav.example.com/?k=s3cr3t".to_string()),
                scopes_supported: Vec::new(),
            },
        ];

        let shown = format!("{config:?}");
        assert!(!shown.contains("s3cr3t"), "{shown}");
        assert!(!shown.contains("anna"), "{shown}");
        assert!(shown.contains("dav.example.com"), "{shown}");
    }
}

mod providers {
    use io_pim_discovery::compose::{
        config::{
            DiscoveryAuthMethod, DiscoveryConfigTrust, DiscoveryService, DiscoveryServiceConfig,
        },
        providers::DiscoveryKnownProvider,
    };

    fn services(configs: &[DiscoveryServiceConfig]) -> Vec<DiscoveryService> {
        configs.iter().map(|config| config.service).collect()
    }

    fn scopes(config: &DiscoveryServiceConfig) -> Vec<&str> {
        config
            .auth
            .iter()
            .filter_map(|method| match method {
                DiscoveryAuthMethod::OauthAuthorizationCodeGrant { scope, .. }
                | DiscoveryAuthMethod::OauthDeviceAuthorizationGrant { scope, .. } => {
                    scope.as_deref()
                }
                _ => None,
            })
            .collect()
    }

    fn find(
        configs: &[DiscoveryServiceConfig],
        service: DiscoveryService,
    ) -> &DiscoveryServiceConfig {
        configs
            .iter()
            .find(|config| config.service == service)
            .expect("service offered")
    }

    #[test]
    fn google_offers_the_apis_next_to_the_protocols() {
        use DiscoveryService::*;

        let trust = DiscoveryConfigTrust::Rule;
        let configs = DiscoveryKnownProvider::Google.configs("a@gmail.com", trust);

        assert_eq!(
            services(&configs),
            [Imap, Pop3, Smtp, Caldav, Carddav, Gmail, Gcal, Gpeople],
        );

        let gmail = find(&configs, Gmail);
        assert_eq!(scopes(gmail), ["https://mail.google.com/"]);
        assert_eq!(gmail.auth.len(), 1);

        let gcal = find(&configs, Gcal);
        assert_eq!(scopes(gcal), ["https://www.googleapis.com/auth/calendar"]);

        let gpeople = find(&configs, Gpeople);
        assert_eq!(
            scopes(gpeople),
            ["https://www.googleapis.com/auth/contacts"]
        );
    }

    #[test]
    fn microsoft_offers_graph_for_every_domain() {
        use DiscoveryService::*;

        let trust = DiscoveryConfigTrust::Rule;
        let configs = DiscoveryKnownProvider::Microsoft.configs("a@outlook.com", trust);

        assert_eq!(
            services(&configs),
            [Imap, Pop3, Smtp, Msgraph, MsgraphCalendar, MsgraphContacts],
        );

        // Both the authorization code and the device grant, each with
        // the refresh scope.
        let mail = "Mail.ReadWrite Mail.Send offline_access";
        assert_eq!(scopes(find(&configs, Msgraph)), [mail, mail]);

        let calendar = "Calendars.ReadWrite offline_access";
        assert_eq!(
            scopes(find(&configs, MsgraphCalendar)),
            [calendar, calendar]
        );

        let contacts = "Contacts.ReadWrite offline_access";
        assert_eq!(
            scopes(find(&configs, MsgraphContacts)),
            [contacts, contacts]
        );
    }

    #[test]
    fn provider_apis_are_not_probed() {
        let trust = DiscoveryConfigTrust::Rule;
        let configs = DiscoveryKnownProvider::Microsoft.configs("a@outlook.com", trust);
        assert!(
            find(&configs, DiscoveryService::Msgraph)
                .probe_urls()
                .is_empty()
        );
    }

    #[test]
    fn the_microsoft_labels_match_right_under_a_public_suffix_only() {
        let hosted = [
            "outlook.com",
            "hotmail.fr",
            "live.de",
            "outlook.com.br",
            "Hotmail.Co.UK",
            "msn.com",
        ];
        for domain in hosted {
            assert_eq!(
                DiscoveryKnownProvider::from_domain(domain),
                Some(DiscoveryKnownProvider::Microsoft),
                "{domain}"
            );
        }

        let others = [
            "live.example.org",
            "outlook.example.com",
            "hotmail.github.io",
            "live",
        ];
        for domain in others {
            assert_eq!(
                DiscoveryKnownProvider::from_domain(domain),
                None,
                "{domain}"
            );
        }
    }
}
