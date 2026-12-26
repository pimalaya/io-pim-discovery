//! # Mechanisms
//!
//! Each discovery mechanism over a scripted host: autoconfig, PACC, the
//! DAV and JMAP resolutions, the OAuth metadata, the shared HTTP fetch
//! and redirect walk.

#![cfg(feature = "client")]

mod scripted;

#[cfg(feature = "rfc6764")]
mod rfc6764_context {
    use io_pim_discovery::{client::IO, rfc6764::context::discovery_dav_context_check};
    use url::Url;

    use crate::scripted::*;

    /// Checks `https://dav.example.com/dav/` against `reply`, asserting
    /// the request is the bootstrap `PROPFIND`.
    fn check(reply: Reply) -> Option<Url> {
        let url = Url::parse("https://dav.example.com/dav/").unwrap();
        let run = script(discovery_dav_context_check(IO, &url), vec![reply]);

        let request = run.wire();
        assert!(request.starts_with("PROPFIND /dav/ HTTP/1.1\r\n"));
        assert!(request.contains("Depth: 0\r\n"));
        assert!(request.contains("<current-user-principal/>"));

        run.output.unwrap()
    }

    #[test]
    fn multi_status_is_a_dav_server() {
        let multistatus = Reply::Send(Ok(response(
            207,
            &[("Content-Type", "application/xml")],
            br#"<multistatus xmlns="DAV:"/>"#,
        )));

        let root = check(multistatus).unwrap();
        assert_eq!(root.as_str(), "https://dav.example.com/dav/");
    }

    #[test]
    fn challenged_401_is_a_dav_server() {
        let challenge = send_with(401, &[("WWW-Authenticate", "Basic realm=\"sabre/dav\"")]);

        assert!(check(challenge).is_some());
    }

    #[test]
    fn unchallenged_401_is_not_a_dav_server() {
        assert!(check(send(401, b"Unauthorized")).is_none());
    }

    #[test]
    fn web_page_rejecting_propfind_is_not_a_dav_server() {
        let page = Reply::Send(Ok(response(
            405,
            &[("Content-Type", "text/html")],
            b"<html></html>",
        )));

        assert!(check(page).is_none());
    }
}

#[cfg(feature = "rfc6764")]
mod rfc6764_resolve {
    use io_pim_discovery::{
        client::IO,
        rfc6764::{
            resolve::{DiscoveryDavResolveOutput, discovery_dav_resolve},
            service::DiscoveryDavService,
        },
    };
    use url::Url;

    use crate::scripted::*;

    /// A bare DNS answer: one SRV record naming `target` on port 443, or
    /// no record.
    fn srv_answer(target: Option<&str>) -> Vec<u8> {
        let records: Vec<Vec<u8>> = target
            .map(|target| {
                let mut rdata = vec![0, 0, 0, 1, 0x01, 0xBB];
                rdata.extend(dns_wire_name(target));
                dns_record(33, &rdata)
            })
            .into_iter()
            .collect();

        dns_answer(&records)
    }

    /// Resolves CalDAV on `example.com` against `replies`.
    fn resolve(replies: Vec<Reply>) -> DiscoveryDavResolveOutput {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Caldav;
        let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, false);
        script(resolve, replies).output.unwrap()
    }

    fn redirect() -> Reply {
        send_with(301, &[("Location", "/dav/")])
    }

    fn challenge() -> Reply {
        send_with(401, &[("WWW-Authenticate", "Basic realm=\"dav\"")])
    }

    #[test]
    fn the_output_tells_whether_an_srv_record_named_the_origin() {
        let none = || dns(&srv_answer(None));
        let output = resolve(vec![
            none(),
            none(),
            none(),
            none(),
            redirect(),
            challenge(),
        ]);
        assert_eq!(output.root.as_str(), "https://example.com/dav/");
        assert!(!output.srv);

        let named = dns(&srv_answer(Some("dav.example.net")));
        let replies = vec![
            none(),
            named,
            none(),
            none(),
            none(),
            redirect(),
            challenge(),
        ];
        let output = resolve(replies);
        assert_eq!(output.root.as_str(), "https://dav.example.net/dav/");
        assert!(output.srv);
    }

    /// The TXT stream closes unanswered on the kept connection, and on
    /// the new one the lookup is asked again on.
    #[test]
    fn a_failed_txt_lookup_counts_as_no_path() {
        let none = || dns(&srv_answer(None));
        let named = dns(&srv_answer(Some("dav.example.net")));
        let replies = vec![
            none(),
            named,
            none(),
            none(),
            eof(),
            eof(),
            redirect(),
            challenge(),
        ];
        let output = resolve(replies);

        assert_eq!(output.root.as_str(), "https://dav.example.net/dav/");
    }

    #[test]
    fn the_dns_connection_closes_before_the_http_probes() {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Carddav;
        let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, false);
        let none = || dns(&srv_answer(None));
        let run = script(
            resolve,
            vec![none(), none(), none(), none(), redirect(), challenge()],
        );

        assert_eq!(run.connects().len(), 1, "one connection for four lookups");
        assert_eq!(run.closes(), 1);
        assert_eq!(run.requests().len(), 2);
    }

    /// A TXT answer carrying `value`.
    fn txt_answer(value: &str) -> Vec<u8> {
        let mut rdata = vec![value.len() as u8];
        rdata.extend(value.as_bytes());
        dns_answer(&[dns_record(16, &rdata)])
    }

    /// In secure-only mode, a TXT `path` that is no absolute path (an
    /// `http` URL, a network-path reference, a backslash read as one, a
    /// relative path) counts as no path: the resolve probes the TLS
    /// origin's well-known URI, never another origin.
    #[test]
    fn a_txt_path_that_is_no_absolute_path_counts_as_no_path() {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Caldav;
        let none = || dns(&srv_answer(None));

        for path in [
            "http://evil.example/dav/",
            "//evil.example/dav/",
            "/\\evil.example/dav/",
            "dav/",
        ] {
            let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, true);
            let replies = vec![
                none(),
                dns(&srv_answer(Some("dav.example.com"))),
                none(),
                none(),
                dns(&txt_answer(&format!("path={path}"))),
                redirect(),
                challenge(),
            ];
            let run = script(resolve, replies);

            let urls: Vec<_> = run.requests().iter().map(|r| r.url.to_string()).collect();
            assert_eq!(
                urls,
                [
                    "https://dav.example.com/.well-known/caldav",
                    "https://dav.example.com/dav/"
                ],
                "{path}"
            );
            assert_eq!(
                run.output.unwrap().root.as_str(),
                "https://dav.example.com/dav/"
            );
        }
    }

    #[test]
    fn an_absolute_txt_path_is_the_first_candidate() {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let service = DiscoveryDavService::Caldav;
        let resolve = discovery_dav_resolve(IO, &resolver, "example.com", service, true);
        let none = || dns(&srv_answer(None));
        let replies = vec![
            none(),
            dns(&srv_answer(Some("dav.example.com"))),
            none(),
            none(),
            dns(&txt_answer("path=/caldav/")),
            challenge(),
        ];
        let run = script(resolve, replies);

        assert_eq!(
            run.requests()[0].url.as_str(),
            "https://dav.example.com/caldav/"
        );
        assert_eq!(
            run.output.unwrap().root.as_str(),
            "https://dav.example.com/caldav/"
        );
    }
}

#[cfg(feature = "rfc6764")]
mod rfc6764_well_known {
    use io_pim_discovery::{
        client::IO,
        rfc6764::{service::DiscoveryDavService, well_known::discovery_dav_well_known_probe},
    };
    use url::Url;

    use crate::scripted::*;

    /// Probes `.well-known/caldav` on `https://example.com/`, answering
    /// each request of the redirect chain with the next of `replies`.
    fn probe(replies: Vec<Reply>) -> Option<Url> {
        let origin = Url::parse("https://example.com/").unwrap();
        let probe = discovery_dav_well_known_probe(IO, &origin, DiscoveryDavService::Caldav);
        let run = script(probe, replies);

        assert!(
            run.requests()[0]
                .url
                .as_str()
                .ends_with("/.well-known/caldav")
        );
        run.output.unwrap()
    }

    #[test]
    fn redirect_chain_is_followed_to_the_dav_server() {
        let root = probe(vec![
            send_with(
                301,
                &[("Location", "https://dav.example.com/.well-known/caldav")],
            ),
            send_with(
                301,
                &[("Location", "https://dav.example.com/dav/calendars")],
            ),
            send_with(401, &[("WWW-Authenticate", "Basic realm=\"dav\", Bearer")]),
        ]);

        assert_eq!(
            root.unwrap().as_str(),
            "https://dav.example.com/dav/calendars"
        );
    }

    #[test]
    fn redirect_to_a_login_page_is_not_a_context_root() {
        let root = probe(vec![
            send_with(301, &[("Location", "https://login.example.com/login")]),
            Reply::Send(Ok(response(
                405,
                &[("Content-Type", "text/html")],
                b"<html></html>",
            ))),
        ]);

        assert!(root.is_none());
    }

    #[test]
    fn origin_without_redirect_is_not_a_context_root() {
        let root = probe(vec![send_with(
            401,
            &[("WWW-Authenticate", "Basic realm=\"dav\"")],
        )]);

        assert!(root.is_none());
    }
}

#[cfg(feature = "rfc8414")]
mod rfc8414 {
    use io_http::coroutine::HttpRedirectDecision;
    use io_pim_discovery::{
        client::IO,
        rfc8414::{
            DiscoveryOauthServerMetadata, DiscoveryOauthServerResolveError,
            discovery_oauth_server_resolve,
        },
    };
    use url::Url;

    use crate::scripted::*;

    /// Resolves `issuer` at its well-known URL, answered with `body`.
    fn resolve(
        issuer: &str,
        body: &str,
    ) -> Result<DiscoveryOauthServerMetadata, DiscoveryOauthServerResolveError> {
        let issuer: Url = issuer.parse().unwrap();
        let url = DiscoveryOauthServerMetadata::well_known_url(&issuer);
        let resolve = discovery_oauth_server_resolve(IO, &url, &issuer);

        script(resolve, vec![ok(body.as_bytes())]).output
    }

    #[test]
    fn metadata_is_used_only_when_it_names_the_issuer_asked() {
        let body = r#"{
            "issuer": "https://as.example.com",
            "authorization_endpoint": "https://as.example.com/authorize",
            "token_endpoint": "https://as.example.com/token"
        }"#;

        let metadata = resolve("https://as.example.com", body).unwrap();
        assert_eq!(metadata.issuer.as_str(), "https://as.example.com/");

        let err = resolve("https://mail.example.org", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthServerResolveError::Issuer(_)),
            "{err}"
        );
    }

    /// A failure status is the server's refusal, not an exchange failure.
    #[test]
    fn a_failure_status_is_an_error_naming_its_code() {
        let issuer: Url = "https://as.example.com".parse().unwrap();
        let url = DiscoveryOauthServerMetadata::well_known_url(&issuer);
        let resolve = discovery_oauth_server_resolve(IO, &url, &issuer);
        let err = script(resolve, vec![send(500, b"")]).output.unwrap_err();

        assert!(
            matches!(err, DiscoveryOauthServerResolveError::Status { code: 500 }),
            "{err}"
        );
    }

    #[test]
    fn metadata_naming_a_cleartext_endpoint_is_refused() {
        let body = r#"{
            "issuer": "https://as.example.com",
            "authorization_endpoint": "https://as.example.com/authorize",
            "token_endpoint": "http://as.example.com/token"
        }"#;

        let err = resolve("https://as.example.com", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthServerResolveError::NotHttps(_)),
            "{err}"
        );

        let issuer: Url = "http://as.example.com".parse().unwrap();
        let url = DiscoveryOauthServerMetadata::well_known_url(&issuer);
        let run = script(discovery_oauth_server_resolve(IO, &url, &issuer), vec![]);
        assert!(
            matches!(
                run.output,
                Err(DiscoveryOauthServerResolveError::NotHttps(_))
            ),
            "no request leaves for a cleartext issuer"
        );
        assert!(run.asked.is_empty());
    }

    #[test]
    fn a_redirect_is_followed_only_when_the_host_decides_and_only_to_https() {
        let issuer: Url = "https://as.example.com".parse().unwrap();
        let url = DiscoveryOauthServerMetadata::well_known_url(&issuer);
        let location = "https://as.example.com/metadata";
        let redirect = || send_with(307, &[("Location", location)]);

        let run = script(
            discovery_oauth_server_resolve(IO, &url, &issuer),
            vec![redirect()],
        );
        assert_eq!(run.decides()[0].proposed, HttpRedirectDecision::Stop);
        assert!(matches!(
            run.output,
            Err(DiscoveryOauthServerResolveError::Redirect { code: 307, .. })
        ));

        let body = br#"{"issuer": "https://as.example.com"}"#;
        let replies = vec![
            redirect(),
            decide(HttpRedirectDecision::FollowWithoutAuth),
            ok(body),
        ];
        let run = script(discovery_oauth_server_resolve(IO, &url, &issuer), replies);
        assert!(run.output.is_ok());
        assert_eq!(run.requests()[1].url.as_str(), location);

        let cleartext = send_with(301, &[("Location", "http://as.example.com/metadata")]);
        let run = script(
            discovery_oauth_server_resolve(IO, &url, &issuer),
            vec![cleartext],
        );
        assert!(run.decides().is_empty());
        assert!(matches!(
            run.output,
            Err(DiscoveryOauthServerResolveError::Redirect { code: 301, .. })
        ));
    }
}

#[cfg(feature = "rfc8620")]
mod rfc8620_resolve {
    use io_pim_discovery::{
        client::IO,
        rfc8620::resolve::{DiscoveryJmapResolveOutput, discovery_jmap_resolve},
    };
    use url::Url;

    use crate::scripted::*;

    /// A bare DNS answer: one SRV record naming `target` on port 443, or
    /// no record.
    fn srv_answer(target: Option<&str>) -> Vec<u8> {
        let records: Vec<Vec<u8>> = target
            .map(|target| {
                let mut rdata = vec![0, 0, 0, 1, 0x01, 0xBB];
                rdata.extend(dns_wire_name(target));
                dns_record(33, &rdata)
            })
            .into_iter()
            .collect();

        dns_answer(&records)
    }

    /// Resolves JMAP on `example.com`, answering the SRV lookup with
    /// `srv` then the session probe with a challenged 401.
    fn resolve(srv: Vec<u8>) -> DiscoveryJmapResolveOutput {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        let challenge = send_with(401, &[("WWW-Authenticate", "Bearer")]);
        let resolve = discovery_jmap_resolve(IO, &resolver, "example.com");

        script(resolve, vec![dns(&srv), challenge]).output.unwrap()
    }

    #[test]
    fn the_output_tells_whether_an_srv_record_named_the_origin() {
        let output = resolve(srv_answer(None));
        assert_eq!(
            output.session.url.as_str(),
            "https://example.com/.well-known/jmap"
        );
        assert!(!output.srv);

        let output = resolve(srv_answer(Some("jmap.example.net")));
        assert_eq!(
            output.session.url.as_str(),
            "https://jmap.example.net/.well-known/jmap"
        );
        assert!(output.srv);
    }
}

#[cfg(feature = "rfc8620")]
mod rfc8620_well_known {
    use io_pim_discovery::{
        client::IO,
        rfc8620::well_known::{
            DiscoveryJmapSessionResource, DiscoveryJmapWellKnownError,
            discovery_jmap_well_known_probe,
        },
    };
    use url::Url;

    use crate::scripted::*;

    const SESSION: &[u8] = br#"{"capabilities":{"urn:ietf:params:jmap:core":{}},"apiUrl":"https://jmap.example.com/api/"}"#;

    /// Probes `https://example.com/` against `replies`, checking the
    /// request asks for JSON.
    fn probe(
        replies: Vec<Reply>,
    ) -> Run<Result<Option<DiscoveryJmapSessionResource>, DiscoveryJmapWellKnownError>> {
        let origin = Url::parse("https://example.com/").unwrap();
        let run = script(discovery_jmap_well_known_probe(IO, &origin), replies);

        let request = crate::scripted::wire(run.requests()[0]).to_ascii_lowercase();
        assert!(request.contains("accept: application/json\r\n"));

        run
    }

    /// The session of a probe answered with `reply` alone.
    fn resolved(reply: Reply) -> Option<DiscoveryJmapSessionResource> {
        probe(vec![reply]).output.unwrap()
    }

    #[test]
    fn html_login_page_is_not_a_session() {
        let html = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "text/html")],
            b"<html>login</html>",
        )));

        assert!(resolved(html).is_none());
    }

    #[test]
    fn json_without_core_capability_is_not_a_session() {
        let json = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "application/json")],
            br#"{"capabilities":{},"apiUrl":"https://jmap.example.com/api/"}"#,
        )));

        assert!(resolved(json).is_none());
    }

    #[test]
    fn session_object_is_a_session_whatever_its_content_type() {
        let json = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "text/plain")],
            SESSION,
        )));

        let session = resolved(json).unwrap();
        assert_eq!(session.url.as_str(), "https://example.com/.well-known/jmap");
        assert!(session.auth_schemes.is_empty());
    }

    #[test]
    fn unchallenged_401_is_not_a_session() {
        let portal = Reply::Send(Ok(response(
            401,
            &[("Content-Type", "text/plain")],
            b"Unauthorized",
        )));

        assert!(resolved(portal).is_none());
    }

    #[test]
    fn challenged_401_is_a_session() {
        let challenge = Reply::Send(Ok(response(
            401,
            &[
                ("Content-Type", "text/plain"),
                (
                    "WWW-Authenticate",
                    "Bearer resource_metadata=\"https://example.com/meta\"",
                ),
            ],
            b"No Authorization header",
        )));

        let session = resolved(challenge).unwrap();
        assert_eq!(session.auth_schemes, vec![String::from("bearer")]);
    }

    #[test]
    fn session_is_validated_at_the_end_of_the_redirect_chain() {
        let redirect = send_with(301, &[("Location", "https://jmap.example.com/session")]);
        let json = Reply::Send(Ok(response(
            200,
            &[("Content-Type", "application/json")],
            SESSION,
        )));
        let run = probe(vec![redirect, json]);

        assert_eq!(
            run.requests()[1].url.as_str(),
            "https://jmap.example.com/session"
        );
        let session = run.output.unwrap().unwrap();
        assert_eq!(session.url.as_str(), "https://jmap.example.com/session");
    }
}

#[cfg(feature = "rfc9728")]
mod rfc9728 {
    use io_pim_discovery::{
        client::IO,
        rfc9728::{
            DiscoveryOauthResourceMetadata, DiscoveryOauthResourceResolveError,
            discovery_oauth_resource_resolve,
        },
    };
    use url::Url;

    use crate::scripted::*;

    /// Resolves `resource` at its well-known URL, answered with `body`.
    fn resolve(
        resource: &str,
        body: &str,
    ) -> Result<DiscoveryOauthResourceMetadata, DiscoveryOauthResourceResolveError> {
        let resource: Url = resource.parse().unwrap();
        let url = DiscoveryOauthResourceMetadata::well_known_url(&resource);
        let resolve = discovery_oauth_resource_resolve(IO, &url, &resource);

        script(resolve, vec![ok(body.as_bytes())]).output
    }

    #[test]
    fn metadata_is_used_only_when_it_names_the_resource_asked() {
        let body = r#"{
            "resource": "https://api.example.com/jmap/session",
            "authorization_servers": ["https://as.example.com"]
        }"#;

        let metadata = resolve("https://api.example.com/jmap/session", body).unwrap();
        assert_eq!(metadata.authorization_servers.len(), 1);

        let err = resolve("https://jmap.example.org/session", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthResourceResolveError::Resource(_)),
            "{err}"
        );
    }

    #[test]
    fn metadata_naming_a_cleartext_authorization_server_is_refused() {
        let body = r#"{
            "resource": "https://api.example.com/jmap/session",
            "authorization_servers": ["http://as.example.com"]
        }"#;

        let err = resolve("https://api.example.com/jmap/session", body).unwrap_err();
        assert!(
            matches!(err, DiscoveryOauthResourceResolveError::NotHttps(_)),
            "{err}"
        );
    }
}

#[cfg(any(feature = "autoconfig", feature = "pacc"))]
mod http {
    use io_http::coroutine::HttpRedirectDecision;
    use io_pim_discovery::{
        client::IO,
        shared::http::{DiscoveryHttpGetError, discovery_http_get},
    };
    use url::Url;

    use crate::scripted::*;

    fn url() -> Url {
        Url::parse(
            "https://autoconfig.example.org/mail/config-v1.1.xml?emailaddress=a%40example.org",
        )
        .unwrap()
    }

    #[test]
    fn a_redirect_proposes_to_stop_and_fails_naming_its_target() {
        let location = "https://autoconfig.example.net/mail/config-v1.1.xml";
        let run = script(
            discovery_http_get(IO, &url()),
            vec![send_with(302, &[("Location", location)])],
        );

        assert_eq!(run.decides()[0].proposed, HttpRedirectDecision::Stop);
        assert!(matches!(
            &run.output,
            Err(DiscoveryHttpGetError::Redirect { url, code: 302 }) if url.as_str() == location
        ));
        assert_eq!(run.requests().len(), 1);
    }

    #[test]
    fn a_host_deciding_to_follow_gets_the_document_of_the_target() {
        let location = "https://autoconfig.example.net/mail/config-v1.1.xml";
        let replies = vec![
            send_with(302, &[("Location", location)]),
            decide(HttpRedirectDecision::FollowWithoutAuth),
            ok(b"<clientConfig/>"),
        ];
        let run = script(discovery_http_get(IO, &url()), replies);

        let output = run.output.as_ref().unwrap();
        assert_eq!(output.body, b"<clientConfig/>");
        assert_eq!(output.url.as_str(), location, "the document's origin");
        assert_eq!(run.requests()[1].url.as_str(), location);
    }

    #[test]
    fn a_redirect_leaving_tls_fails_whatever_the_host_would_decide() {
        let location = "http://autoconfig.example.org/mail/config-v1.1.xml";
        let run = script(
            discovery_http_get(IO, &url()),
            vec![send_with(301, &[("Location", location)])],
        );

        assert!(matches!(
            run.output,
            Err(DiscoveryHttpGetError::Redirect { .. })
        ));
        assert!(run.decides().is_empty());
    }

    #[test]
    fn a_failure_status_is_an_error() {
        let run = script(discovery_http_get(IO, &url()), vec![send(404, b"")]);

        assert!(matches!(
            run.output,
            Err(DiscoveryHttpGetError::Status(404))
        ));
    }
}

#[cfg(any(feature = "rfc6764", feature = "rfc8620"))]
mod walk {
    use io_http::{coroutine::HttpRedirectDecision, rfc9110::request::HttpRequest};
    use io_pim_discovery::{client::IO, shared::walk::discovery_http_walk};
    use url::Url;

    use crate::scripted::*;

    /// Walks from `from`, answered with a redirect to `to`, then, when
    /// `followed`, with a 204 at the target: the URL the walk ended at,
    /// `None` when it stopped.
    fn redirected(from: &str, to: &str, followed: bool) -> Option<Url> {
        let request = HttpRequest::get(Url::parse(from).unwrap());
        let mut replies = vec![send_with(301, &[("Location", to)])];

        if followed {
            replies.push(send(204, b""));
        }

        let run = script(discovery_http_walk(IO, request), replies);
        run.output.unwrap().map(|output| output.url)
    }

    #[test]
    fn a_redirect_is_followed_over_http_only_and_never_out_of_tls() {
        let https = "https://example.com/.well-known/caldav";
        let http = "http://example.com/.well-known/caldav";

        assert_eq!(redirected(https, "tcp://10.0.0.5:6379/x", false), None);
        assert_eq!(redirected(http, "tcp://10.0.0.5:6379/x", false), None);
        assert_eq!(redirected(https, "http://example.com/dav/", false), None);

        for (from, to) in [
            (https, "https://dav.example.com/dav/"),
            (http, "https://dav.example.com/dav/"),
            (http, "http://dav.example.com/dav/"),
        ] {
            assert_eq!(redirected(from, to, true).unwrap().as_str(), to);
        }
    }

    #[test]
    fn a_redirect_leaving_tls_is_never_asked_whatever_the_host_would_decide() {
        let request = HttpRequest::get(Url::parse("https://example.com/").unwrap());
        let replies = vec![send_with(302, &[("Location", "http://example.com/x")])];
        let run = script(discovery_http_walk(IO, request), replies);

        assert!(run.output.as_ref().unwrap().is_none());
        assert!(run.decides().is_empty());
    }

    #[test]
    fn the_walk_proposes_to_follow_unauthenticated_and_the_host_decides() {
        let redirect = || send_with(302, &[("Location", "https://other.example/x")]);
        let request = || HttpRequest::get(Url::parse("https://example.com/").unwrap());

        let run = script(
            discovery_http_walk(IO, request()),
            vec![redirect(), send(204, b"")],
        );
        let decides = run.decides();
        assert_eq!(decides.len(), 1);
        assert_eq!(decides[0].proposed, HttpRedirectDecision::FollowWithoutAuth);
        assert!(!decides[0].same_origin);
        let output = run.output.as_ref().unwrap().as_ref().unwrap();
        assert_eq!(output.url.as_str(), "https://other.example/x");
        assert_eq!(output.hops, 1);

        let replies = vec![redirect(), decide(HttpRedirectDecision::Stop)];
        let stopped = script(discovery_http_walk(IO, request()), replies);
        assert!(stopped.output.as_ref().unwrap().is_none());
        assert_eq!(stopped.requests().len(), 1);
    }

    #[test]
    fn the_walk_stops_after_five_redirects() {
        let request = HttpRequest::get(Url::parse("https://example.com/").unwrap());
        let replies = (0..6)
            .map(|_| send_with(301, &[("Location", "/again")]))
            .collect();
        let run = script(discovery_http_walk(IO, request), replies);

        assert!(run.output.as_ref().unwrap().is_none());
        assert_eq!(run.requests().len(), 6);
        assert_eq!(run.decides().len(), 5);
    }
}
