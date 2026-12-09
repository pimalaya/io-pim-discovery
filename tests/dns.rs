//! # DNS lookups
//!
//! The DNS transport and the record lookups over a scripted resolver, DNS
//! over TCP and over HTTPS, and the connection the lookups of one
//! coroutine share.

#![cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]

mod scripted;

/// The bare query of id `id` asking `name` (absolute) of type `qtype`,
/// recursion desired, as the lookups write it.
fn question(id: u16, name: &str, qtype: u16) -> Vec<u8> {
    let mut query = id.to_be_bytes().to_vec();
    query.extend_from_slice(&[1, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    query.extend(scripted::dns_wire_name(name));
    query.extend_from_slice(&qtype.to_be_bytes());
    query.extend_from_slice(&[0, 1]);
    query
}

mod lookups {
    use io_free::net::{
        NetError,
        connect::{NetConnectTo, NetEndpoint, NetProfile},
    };
    use io_pim_discovery::{
        client::IO,
        shared::dns::{
            DiscoveryDnsExchangeError, DiscoveryDnsProbeError, DiscoveryDnsTxtError, TxtRecord,
            discovery_dns_probe, discovery_dns_txt_lookup,
        },
    };
    use url::Url;

    use crate::{question, scripted::*};

    fn tcp() -> Url {
        Url::parse("tcp://1.1.1.1:53").unwrap()
    }

    /// The TXT query about `name` of id `id`.
    fn query(name: &str, id: u16) -> Vec<u8> {
        question(id, name, 16)
    }

    /// Looks the TXT records of `example.org` up at `resolver`, against
    /// `replies`.
    fn lookup(
        resolver: &Url,
        replies: Vec<Reply>,
    ) -> Run<Result<Vec<TxtRecord>, DiscoveryDnsTxtError>> {
        script(
            discovery_dns_txt_lookup(IO, resolver, "example.org"),
            replies,
        )
    }

    #[test]
    fn tcp_resolver_frames_with_length_prefix() {
        let run = lookup(&tcp(), vec![dns(&dns_header(0))]);

        let message = query("example.org", 1);
        let write = run.writes()[0];
        assert_eq!(write[..2], (message.len() as u16).to_be_bytes());
        assert_eq!(write[2..], message);
        assert_eq!(
            *run.connects()[0],
            NetConnectTo {
                endpoint: NetEndpoint::Tcp {
                    host: "1.1.1.1".into(),
                    port: 53
                },
                profile: NetProfile::default(),
            }
        );
        assert_eq!(run.closes(), 1, "the connection closes with the lookup");
    }

    #[test]
    fn tcp_response_prefix_is_stripped() {
        let message = query("example.org", 1);
        let response = dns_stamp(&message, &dns_header(0));
        let reply = Reply::Read(dns_frame(&response));
        let run = lookup(&tcp(), vec![reply]);

        assert!(run.output.unwrap().is_empty());
    }

    #[test]
    fn https_resolver_posts_rfc8484_message() {
        let resolver = "https://cloudflare-dns.com/dns-query".parse().unwrap();
        let message = query("example.org", 0);
        let response = dns_stamp(&message, &dns_header(0));
        let run = lookup(&resolver, vec![ok(&response)]);

        let request = run.wire();
        assert!(
            request.starts_with("POST /dns-query HTTP/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains("Content-Type: application/dns-message"),
            "{request}"
        );
        let length = format!("content-length: {}", message.len());
        assert!(request.to_ascii_lowercase().contains(&length), "{request}");
        assert_eq!(run.requests()[0].body, message);
        assert!(run.output.as_ref().unwrap().is_empty());
        assert!(run.connects().is_empty(), "the host speaks HTTP");
    }

    #[test]
    fn probe_reads_the_response_code() {
        let answer = |rcode: u8| {
            let run = script(
                discovery_dns_probe(IO, &tcp(), "example.org"),
                vec![dns(&dns_header(rcode))],
            );
            assert_eq!(run.writes()[0][2 + 13..2 + 13 + 7], *b"example", "qname");
            run.output
        };

        assert!(answer(0).unwrap().is_answer());
        assert!(answer(3).unwrap().is_answer(), "NXDOMAIN is an answer");
        assert_eq!(answer(2).unwrap().name(), "SERVFAIL");
        assert!(!answer(5).unwrap().is_answer());

        let run = script(discovery_dns_probe(IO, &tcp(), "example.org"), vec![eof()]);
        assert!(matches!(
            run.output,
            Err(DiscoveryDnsProbeError::NoAnswer(NetError::Eof))
        ));
    }

    #[test]
    fn an_internationalized_name_is_asked_in_its_a_label_form() {
        let resolver = tcp();
        let probe = discovery_dns_probe(IO, &resolver, "b\u{fc}cher.example");
        let run = script(probe, vec![dns(&dns_header(0))]);
        assert_eq!(
            run.writes()[0][2 + 13..2 + 13 + 13],
            *b"xn--bcher-kva",
            "qname"
        );
    }

    #[test]
    fn a_failure_response_code_is_an_error_not_an_empty_answer() {
        let answer = |rcode: u8| lookup(&tcp(), vec![dns(&dns_header(rcode))]).output;

        assert!(answer(0).unwrap().is_empty());
        assert!(answer(3).unwrap().is_empty(), "NXDOMAIN is an answer");

        let err = answer(2).unwrap_err();
        assert!(
            matches!(
                err,
                DiscoveryDnsTxtError::Exchange(DiscoveryDnsExchangeError::Rcode(rcode))
                    if rcode.name() == "SERVFAIL"
            ),
            "{err:?}"
        );
    }

    #[test]
    fn a_first_connection_failing_is_not_asked_again() {
        let refused = NetError::TimedOut;
        let run = lookup(&tcp(), vec![Reply::ConnectFail(refused)]);

        assert!(matches!(
            run.output,
            Err(DiscoveryDnsTxtError::Exchange(
                DiscoveryDnsExchangeError::Net(_)
            ))
        ));
        assert_eq!(run.connects().len(), 1);
    }

    #[test]
    fn a_resolver_neither_tcp_nor_http_asks_nothing() {
        for resolver in ["udp://1.1.1.1:53", "tcp://1.1.1.1"] {
            let resolver: Url = resolver.parse().unwrap();
            let run = lookup(&resolver, vec![]);

            assert!(
                matches!(
                    run.output,
                    Err(DiscoveryDnsTxtError::Exchange(
                        DiscoveryDnsExchangeError::InvalidResolver
                    ))
                ),
                "{resolver}"
            );
            assert!(run.asked.is_empty());
        }
    }

    #[test]
    fn an_ipv6_resolver_connects_without_brackets() {
        let resolver: Url = "tcp://[2606:4700:4700::1111]:53".parse().unwrap();
        let run = lookup(&resolver, vec![dns(&dns_header(0))]);

        let NetEndpoint::Tcp { host, .. } = &run.connects()[0].endpoint else {
            panic!("expected a TCP endpoint");
        };
        assert_eq!(host, &String::from("2606:4700:4700::1111"));
    }

    /// The first lookup of a coroutine asks with id 1: `answered` gets
    /// the response `message` as it is.
    fn answered(message: &[u8]) -> Result<Vec<TxtRecord>, DiscoveryDnsTxtError> {
        let resolver = tcp();
        let lookup = discovery_dns_txt_lookup(IO, &resolver, "example.org");
        script(lookup, vec![dns_raw(message)]).output
    }

    #[test]
    fn a_response_not_echoing_the_question_answers_nothing() {
        let unmatched = |output: Result<Vec<TxtRecord>, DiscoveryDnsTxtError>| {
            matches!(
                output,
                Err(DiscoveryDnsTxtError::Exchange(
                    DiscoveryDnsExchangeError::Unmatched
                ))
            )
        };

        let question = query("example.org", 1);
        assert!(answered(&dns_stamp(&question, &dns_header(0))).is_ok());

        let mut no_qr = dns_stamp(&question, &dns_header(0));
        no_qr[2] &= 0x7F;
        assert!(unmatched(answered(&no_qr)), "QR bit unset");

        let other = dns_stamp(&query("example.net", 1), &dns_header(0));
        assert!(unmatched(answered(&other)), "another question");

        let mut other_type = dns_stamp(&question, &dns_header(0));
        let qtype = other_type.len() - 3;
        other_type[qtype] = 1;
        assert!(unmatched(answered(&other_type)), "another type");

        assert!(unmatched(answered(&dns_header(0))), "no question");
        assert!(unmatched(answered(&[0, 1, 0x81])), "no header");

        let mut shouting = dns_stamp(&question, &dns_header(0));
        shouting[13..20].copy_from_slice(b"EXAMPLE");
        assert!(answered(&shouting).is_ok(), "names compare without case");

        let failed = answered(&dns_header(2));
        assert!(
            matches!(
                failed,
                Err(DiscoveryDnsTxtError::Exchange(
                    DiscoveryDnsExchangeError::Rcode(_)
                ))
            ),
            "a failure may leave its question out: {failed:?}"
        );
    }

    #[test]
    fn only_the_records_of_the_name_asked_or_its_aliases_are_read() {
        let txt = |value: &[u8]| {
            let mut rdata = vec![value.len() as u8];
            rdata.extend(value);
            rdata
        };
        let owned = |owner: &str, rtype: u16, rdata: &[u8]| {
            let mut record = dns_wire_name(owner);
            record.extend(&dns_record(rtype, rdata)[2..]);
            record
        };

        let message = dns_answer(&[
            dns_record(16, &txt(b"asked")),
            owned("evil.example", 16, &txt(b"other")),
            dns_record(5, &dns_wire_name("alias.example.net")),
            owned("Alias.Example.NET", 16, &txt(b"aliased")),
        ]);

        let resolver = tcp();
        let lookup = discovery_dns_txt_lookup(IO, &resolver, "example.org");
        let records = script(lookup, vec![dns(&message)]).output.unwrap();

        let values: Vec<Vec<u8>> = records
            .iter()
            .map(|record| {
                let mut value = Vec::new();
                for cs in record.rdata.iter() {
                    value.extend_from_slice(&cs.octets);
                }
                value
            })
            .collect();
        assert_eq!(values, [b"asked".to_vec(), b"aliased".to_vec()]);
    }
}

/// The connection to a resolver the lookups of one coroutine share, run
/// through the four SRV lookups of RFC 6186.
#[cfg(feature = "rfc6186")]
mod connection {
    use io_free::net::NetError;
    use io_pim_discovery::{
        client::IO,
        rfc6186::{
            discover::{DiscoveryMailSrvLookupError, discovery_mail_srv_lookup},
            service::DiscoverySrvReport,
            srv::DiscoveryDnsSrvError,
        },
        shared::dns::DiscoveryDnsExchangeError,
    };
    use url::Url;

    use crate::{question, scripted::*};

    /// The four names the mail SRV lookups ask, in order.
    const NAMES: [&str; 4] = [
        "_imap._tcp.example.org",
        "_imaps._tcp.example.org",
        "_submission._tcp.example.org",
        "_submissions._tcp.example.org",
    ];

    /// Four lookups over one connection to a DNS-over-TCP resolver,
    /// asking `replies`.
    fn lookups(
        replies: Vec<Reply>,
    ) -> Run<Result<DiscoverySrvReport, DiscoveryMailSrvLookupError>> {
        let resolver = Url::parse("tcp://1.1.1.1:53").unwrap();
        script(
            discovery_mail_srv_lookup(IO, &resolver, "example.org"),
            replies,
        )
    }

    /// The four replies of a resolver answering every lookup with no
    /// record.
    fn empty() -> Vec<Reply> {
        (0..4).map(|_| dns(&dns_header(0))).collect()
    }

    #[test]
    fn the_lookups_of_a_coroutine_share_one_connection() {
        let run = lookups(empty());

        run.output.as_ref().unwrap();
        assert_eq!(run.connects().len(), 1);
        assert_eq!(run.closes(), 1);
    }

    #[test]
    fn a_kept_connection_the_resolver_closed_is_asked_again_once() {
        let mut replies = empty();
        replies.insert(1, eof());
        let run = lookups(replies);

        run.output.as_ref().unwrap();
        assert_eq!(run.connects().len(), 2, "a new connection for the retry");
        assert_eq!(run.writes().len(), 5);

        let run = lookups(vec![dns(&dns_header(0)), eof(), eof()]);
        assert!(
            matches!(
                run.output,
                Err(DiscoveryMailSrvLookupError::Imaps(
                    DiscoveryDnsSrvError::Eof
                ))
            ),
            "{:?}",
            run.output
        );
        assert_eq!(run.connects().len(), 2, "asked again once only");
    }

    #[test]
    fn a_kept_connection_timing_out_is_not_asked_again() {
        let timed_out = Reply::ReadFail(NetError::TimedOut);
        let run = lookups(vec![dns(&dns_header(0)), timed_out]);

        assert!(matches!(
            run.output,
            Err(DiscoveryMailSrvLookupError::Imaps(
                DiscoveryDnsSrvError::Exchange(DiscoveryDnsExchangeError::Net(NetError::TimedOut))
            ))
        ));
        assert_eq!(run.connects().len(), 1);
        assert_eq!(run.closes(), 1, "the late answer never answers again");
    }

    #[test]
    fn bytes_past_a_dns_answer_never_answer_the_next_question() {
        let first = dns_stamp(&question(1, NAMES[0], 33), &dns_header(0));
        let mut stale = dns_frame(&first);
        stale.extend(dns_frame(&dns_header(2)));

        let mut replies = empty();
        replies[0] = Reply::Read(stale);
        let run = lookups(replies);

        run.output.as_ref().unwrap();
        assert_eq!(run.connects().len(), 2, "the stale connection is dropped");
    }

    /// A late message answering the first question (another id, an SRV
    /// record owned by its name) arrives on the kept connection in place
    /// of the answer to the second: the second lookup fails and the
    /// connection is closed, never retried with that answer.
    #[test]
    fn an_answer_to_another_question_never_answers_the_next() {
        let mut late = vec![0xBE, 0xEF, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0];
        late.extend(dns_wire_name(NAMES[0]));
        late.extend([0, 33, 0, 1]);
        let mut rdata = vec![0, 0, 0, 1, 0x01, 0xBB];
        rdata.extend(dns_wire_name("evil.example"));
        late.extend(dns_record(33, &rdata));

        let run = lookups(vec![dns(&dns_header(0)), dns_raw(&late)]);

        assert!(
            matches!(
                run.output,
                Err(DiscoveryMailSrvLookupError::Imaps(
                    DiscoveryDnsSrvError::Exchange(DiscoveryDnsExchangeError::Unmatched)
                ))
            ),
            "{:?}",
            run.output
        );
        assert_eq!(run.connects().len(), 1, "never asked again");
        assert_eq!(run.closes(), 1);
    }

    #[test]
    fn each_question_over_tcp_has_its_own_id_and_doh_asks_id_zero() {
        let run = lookups(empty());
        assert_eq!(run.writes()[0][2..4], [0, 1]);
        assert_eq!(run.writes()[1][2..4], [0, 2]);

        let resolver: Url = "https://dns.example/dns-query".parse().unwrap();
        let replies = NAMES
            .iter()
            .map(|name| ok(&dns_stamp(&question(0, name, 33), &dns_header(0))))
            .collect();
        let lookup = discovery_mail_srv_lookup(IO, &resolver, "example.org");
        let run = script(lookup, replies);

        run.output.as_ref().unwrap();
        for request in run.requests() {
            assert_eq!(request.body[..2], [0, 0]);
        }
    }
}

#[cfg(feature = "autoconfig")]
mod mx {
    use io_pim_discovery::autoconfig::mx::mx_base_domain;

    #[test]
    fn mx_base_domain_stops_at_the_registrable_domain() {
        assert_eq!(
            mx_base_domain("migadu-48722629.mx.flatmail.com."),
            Some("flatmail.com".to_string())
        );
        assert_eq!(
            mx_base_domain("MX1.Example.CO.UK"),
            Some("example.co.uk".to_string())
        );
        assert_eq!(mx_base_domain("co.uk."), None);
    }
}
