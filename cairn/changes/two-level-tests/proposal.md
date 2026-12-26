---
cairn: change
id: two-level-tests
status: active
created: 2026-12-14
---

# Two levels of tests

## Why

GUIDELINES tests-002 and the owner rulings 1 to 9 of 2026-12-14 (io-free cairn/changes/family-two-level-tests) leave a crate two levels of tests: unit tests in src/ touching no network, a coroutine driven by hand; integration tests in tests/ running production code through the public interface against real implementations (the test accounts, a local container, the OS with a real peer). A hand-written peer or host module is a fake and goes; no test code lives in production files; a failure policy becomes a pure decision. This revision applies the correction of the same day: a helper that resumes a `Pump` in the test and answers each yield in process is a hand driver, not a fake; only a module mounted in an `app!`/`app_async!` catalogue or a host loop, or a peer on a socket, is a fake. The first version of the same day counted 109 rows as D 3, U 53, C 43, P 9, L 1, B 0, K 0.

This revision changes no code. The letter of a row is its destination; the `Via` column says how the test runs today.

## Helpers in tests/

- tests/scripted/mod.rs (354 lines), `script` (lines 119-213) with `Run` (50-117) and the reply and message builders (`send`, `ok`, `send_with`, `fail`, `decide`, `dns`, `dns_raw`, `eof`, `dns_frame`, `dns_stamp`, `dns_record`, `dns_answer`, `dns_wire_name`, `dns_header`, `response`, `wire`, lines 215-354): HAND DRIVER. `script` builds `Pump::<Discovery, _, _>::new(coroutine, &mut buffers)`, loops on `pump.resume()`, and answers each `DiscoveryYield` in process from the canned `Reply` list (`answer.reply(DiscoveryOutput::Net(NetOutput::Connect(Ok(handle))))`, `answer.fail::<NetRead>(err)`, `answer.reply(DiscoveryOutput::Send(reply))`, `answer.reply(DiscoveryOutput::RedirectDecide(decision))`); no socket, no catalogue, no peer. It carries `#![allow(dead_code)]` (line 11).
- tests/scripted/net.rs (262 lines), `NetFake`, `NetFakeView`, `Peer`, `Seen`, `http`, `http_with`: FAKE. `impl<'a> app::Module<'a> for NetFake<'a>` (125-136), `impl<V: NetIo> Serve<Net, V> for NetFake<'_>` (138-230), `impl<V: NetIo> ServeAsync<Net, V>` (232-236), `pub type Module<'a> = NetFake<'a>` and `pub type Slot = NetSlot` (258-262); mounted as `net: crate::scripted::net;` in `io_free::app!` and `io_free::app_async!` in tests/client.rs (51-61) and in `io_free::app!` in tests/compose.rs (32-36). Its peers answer connections by endpoint: an HTTP responder, a DNS responder stamping each framed query, a silent server timing a read out.
- tests/dns.rs wrappers over `script`: `lookup` (55-63, 9 lines), `answered` (218-222, 5), `lookups` (335-343, 9), `empty` (347-349, 3), the query builder `question` (19-26, 8): HAND DRIVER (each calls `script`).
- tests/mechanisms.rs wrappers over `script`: `rfc6764_context::check` (318-328, 11), `rfc6764_resolve::resolve` (395-400, 6), `rfc6764_well_known::probe` (578-590, 13), `rfc8414::resolve` (652-661, 10), `rfc8620_resolve::resolve` (826-832, 7), `rfc8620_well_known::probe` (869-879, 11) and `resolved` (882-884, 3), `rfc9728::resolve` (995-1004, 10), `walk::redirected` (1172-1182, 11), plus the message builders `srv_answer`, `txt_answer`, `redirect`, `challenge`: HAND DRIVER.
- tests/client.rs `client_err` (80-88): turns a hand-driven output into the command error, no I/O. `block_on` (68-77) polls a future of the `futures::App` catalogue over `NetFake` with a no-op waker: part of the FAKE path. `tcp_session` (64-66): a session value.
- tests/compose.rs `Fake` runners, `compose`, `compose_following` (38-82, 45 lines): FAKE. `impl DiscoveryComposeRunners for Fake` hands out a `blocking::App` over `NetFakeView`, so the compose orchestrator runs on the fake network.
- tests/cli.rs `host` module, the two loopback servers written inline: FAKE (a peer on a socket). Lines 76-91 (16 lines) bind a `TcpListener` on 127.0.0.1 and answer one framed DNS query `NOERROR`; lines 107-113 (7 lines) accept and say nothing for 120 s. The catalogue they meet (`DiscoveryCliRunners`, io-net-std) is production.
- src/compose/client.rs test module (not tests/, listed here as it holds fakes): `loopback` (1750-1800, 51 lines) builds runners over io-net-std and io-env-std (real) with a resolver on a closed loopback port; `dav_host` (1874-1933, 60 lines) is a hand-written HTTP server on a loopback socket shaped like Fastmail's DAV hosts: FAKE; the silent server inside `the_auth_and_oauth_passes_stop_at_the_deadline` (2011-2019, 9 lines): FAKE.

## Counts

Rows per destination letter, per test binary (counted by `#[test]` per file, no build):

| Category | client | cli | compose | dns | mechanisms | src/ (lib) | Total |
|---|---|---|---|---|---|---|---|
| D, duplicate | 0 | 0 | 1 | 1 | 0 | 1 | 3 |
| U, unit | 5 | 2 | 22 | 3 | 17 | 2 | 51 |
| H, hand driver in tests/ | 0 | 0 | 0 | 11 | 32 | 0 | 43 |
| F, fake module | 6 | 1 | 0 | 0 | 0 | 0 | 7 |
| C, coroutine by hand needed | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| O, orchestration | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| P, policy | 0 | 0 | 0 | 3 | 0 | 0 | 3 |
| G, global instrument | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| I, integration | 0 | 0 | 2 | 0 | 0 | 0 | 2 |
| K, keep otherwise | 0 | 0 | 0 | 0 | 0 | 0 | 0 |
| Total | 11 | 3 | 25 | 18 | 49 | 3 | 109 |

How they run today: 19 rows through a fake (client 7 on `NetFake`, compose 7 on `NetFake`, cli 2 on loopback stubs, src/ 3 on loopback stubs), 51 through the hand driver `script` (client 2, dns 17, mechanisms 32), 39 on nothing (pure). No test runs against a real implementation today: no account, no container, no real resolver, and no test runs the `pim-discovery` binary.

src/ holds 16 `#[test]`: 13 pure unit tests (src/autoconfig/cname.rs 1, src/compose/client.rs 5, src/compose/config.rs 2, src/rfc6764/resolve.rs 3, src/rfc8620/resolve.rs 1, src/shared/dns.rs 1) that get no row, and the 3 loopback tests of src/compose/client.rs classified in the src/ column. The doctest of src/client.rs is `no_run`. No test installs a global instrument (no `#[global_allocator]`, no `log::set_logger`; `env_logger::init` only in examples/).

First version (same day, old letters): D 3, U 53, C 43, P 9, L 1, B 0, K 0, total 109.

## Integration tests today

None. The two I rows below are new destinations: tests/compose.rs `a_resolver_failure_keeps_its_network_cause` and `an_unreachable_resolver_is_an_error_not_an_empty_list` move from the fake network to the OS, the compose orchestrator on production runners over io-net-std asking a resolver on a closed loopback port, the connection refused by the kernel (no hand-written peer, as src/compose/client.rs `loopback::compose` already does). CI runs the whole suite through pimalaya/nix's shared tests.yml; no test is ignored, none reads an env var, no container script exists in the repository.

## Classification

### tests/client.rs (11)

The F rows target a hand-driven test of the command layer `discovery_layer` (src/client.rs, private), pumped as `Pump::<Net, _, _>` over io-net's vocabulary in the test module of src/client.rs, each `NetYield` answered in process (the DNS bytes, the HTTP response bytes io-http's layer reads), the way io-jmap's `layered` drives io-http's layer.

| Test | Cat | Via | Reason | Target |
|---|---|---|---|---|
| a_command_runs_its_lookups_on_the_catalogue | F | fake: tests/scripted/net.rs `NetFake` | the layer stamps the DNS profile on the connect and the DNS deadline on every read; the shared connection is tests/dns.rs `the_lookups_of_a_coroutine_share_one_connection` | by hand: `discovery_layer` over `discovery_mail_srv_lookup`, `dns_profile` `NetProfile(1)`: one `Connect` with profile 1, four `Read`s asking `DISCOVERY_DNS_READ_TIMEOUT`, each answered with a stamped empty answer |
| async_commands_are_send | U | fake: tests/scripted/net.rs `NetFake` (`app_async!`) | a type property of `DiscoveryRunAsync` (spec coroutine.md, `Send` futures); the run is covered by the H tests of `discovery_dns_probe` | `Send` assertion on the unpolled futures of an io-net-std `app_async!` catalogue (a dev-dependency) in src/client.rs, nothing polled (question 3) |
| the_lookups_and_the_exchanges_take_their_own_profiles | F | fake: tests/scripted/net.rs `NetFake` | the DNS connect takes `dns_profile`, the exchange `profile` with ALPN `http/1.1`; ALPN itself is io-http's | by hand: `discovery_layer` over `discovery_dns_probe` then `discovery_auth_probe`: the DNS `Connect` with profile 1, the exchange's `Connect` to `Tls { example.org, 443, ["http/1.1"] }` with profile 2, a 401 `Basic` answered |
| a_secure_only_session_sends_no_plain_http_request | F | fake: tests/scripted/net.rs `NetFake` | secure-only refusal before any connection | by hand: `discovery_layer` over `discovery_auth_probe` on `http://example.org/`, `secure_only`: completes with `UrlUnsupportedScheme` at the first resume, no `NetYield` asked |
| a_silent_resolver_fails_at_the_dns_deadline | F | fake: tests/scripted/net.rs `NetFake` (`Peer::Silent`) | the read deadline stamp and `TimedOut` read as no answer | by hand: `discovery_layer` over `discovery_dns_probe`, `dns_read_timeout` 200 ms: the `Read` asks 200 ms, answered `NetError::TimedOut`, output `DnsProbe(NoAnswer(TimedOut))` |
| an_http_read_keeps_the_deadline_of_the_net_module | F | fake: tests/scripted/net.rs `NetFake` (`Peer::Silent`) | the DNS deadline never reaches an exchange | by hand: `discovery_layer` over `discovery_auth_probe`, `dns_read_timeout` 30 s: the exchange's `Read` asks `None`, answered `TimedOut`, `http_send_error` is `Some` |
| the_session_decides_the_redirects | F | fake: tests/scripted/net.rs `NetFake` | the layer asks `session.redirect`; stop and follow semantics are mechanisms `http::a_redirect_proposes_to_stop_and_fails_naming_its_target` and `a_host_deciding_to_follow_gets_the_document_of_the_target` | by hand: `discovery_layer` over `discovery_isp_get`: a 302 to `isp.example` answered; default policy ends in `Redirect`; with `FollowWithoutAuth` a second `Connect` to `isp.example:443` gets the XML and `output.url` names it |
| the_debug_of_a_session_redacts_its_resolver | U | - | pure `Debug` | `impl Debug for DiscoverySession` (src/client.rs) |
| http_send_error_tells_the_network_from_a_refusal | U | hand driver: tests/scripted/mod.rs `script` (95 lines) | tests `DiscoveryClientError::http_send_error` on errors coroutines built | `http_send_error` (src/client/error.rs) on errors built with the variants `discovery_auth_probe` and `discovery_oauth_server_resolve` build (`Http(Net(Eof))`, `SendHttpFetch(Connect(TimedOut))`, a 500 status, `UrlUnsupportedScheme`); the 500 mapping also as an H test of `discovery_oauth_server_resolve` |
| http_send_error_walks_through_a_resolve | U | hand driver: tests/scripted/mod.rs `script` (95 lines) | the same accessor through the `DiscoveryDavResolveError` chain | `http_send_error` on a `DiscoveryDavResolveError` wrapping an exchange failure as `discovery_dav_resolve` wraps it |
| no_error_message_repeats_its_source | U | - | pure, errors built by hand | `Display` and `source` of the error types (src/client/error.rs and each mechanism's error) |

### tests/cli.rs (3)

The binary is not run; the tests use the library's CLI catalogue (`DiscoveryCliRunners`, io-net-std) against hand-written loopback servers.

| Test | Cat | Via | Reason | Target |
|---|---|---|---|---|
| common::prints_configs_as_columns_with_network_values_sanitized | U | - | pure rendering | `ConfigsOutput` `Display` (src/cli/common.rs) |
| host::the_cli_catalogue_answers_a_dns_lookup | F | fake: tests/cli.rs loopback DNS stub (lines 76-91) | the CLI catalogue end to end over io-net-std; the framing is tests/dns.rs `tcp_resolver_frames_with_length_prefix` | integration on a real resolver: `DiscoveryCliRunners` asking `discovery_dns_probe` about pimalaya.org of a real DNS-over-TCP resolver (gap 1, question 4) |
| host::the_cli_catalogue_gives_up_on_a_silent_resolver_at_the_dns_deadline | U | fake: tests/cli.rs silent loopback stub (lines 107-113) | 10 s of real waiting to prove the catalogue's DNS settings; the wait is io-net-std's | `DiscoveryCliRunners::new` and `DiscoveryCliRunners::session` (src/cli/host.rs): profile `DISCOVERY_CLI_DNS_PROFILE` has `NetProxy::None` and a 10 s connect, the session names it, the default profile takes `NetProxy::System` |

### tests/compose.rs (25)

| Test | Cat | Via | Reason | Target |
|---|---|---|---|---|
| client::a_resolver_failure_keeps_its_network_cause | I | fake: tests/scripted/net.rs `NetFake` (no peer, connect refused) | the source chain of the resolver check holds the `NetError` | OS: `DiscoveryCompose::check_resolver` on production runners over io-net-std (`DiscoveryCliRunners`, feature `cli`, or a test catalogue naming `io_net_std`) with a resolver on a closed loopback port; the chain holds the kernel's refusal (question 2) |
| client::an_unreachable_resolver_is_an_error_not_an_empty_list | I | fake: tests/scripted/net.rs `NetFake` (no peer) | every `compose_*` entry point runs `check_resolver` first, a fixed provider (gmail.com) included | OS: the same runners, `compose_raw` for `vous@gmail.com` and `contact@example.org` fails `ResolverFailed`, `compose_all_within` says "did not answer"; keeps the ordering the first version left uncovered (old question 5) |
| client::a_domain_that_is_not_a_host_name_is_an_error | U | fake: tests/scripted/net.rs `NetFake` (never reached) | `domain_part` and the `InvalidDomain` message, before any request | `domain_part` (src/compose/client.rs), its test `the_domain_part_is_lowercase_and_in_its_a_label_form` extended with `anna@example.org:8443/x?`, and `DiscoveryComposeError::InvalidDomain` `Display` |
| client::an_internationalized_domain_is_asked_in_its_a_label_form | D | fake: tests/scripted/net.rs `NetFake` | covered by src/compose/client.rs `the_domain_part_is_lowercase_and_in_its_a_label_form` and src/shared/dns.rs `an_internationalized_name_is_made_absolute_in_its_a_label_form`, every query going through `dns_query` | delete |
| client::secure_only_refuses_a_plain_http_resolver | U | fake: tests/scripted/net.rs `NetFake` (never reached) | a guard before any request | extract `fn plain_resolver(resolver: &Url, secure_only: bool) -> Option<DiscoveryComposeError>` from `check_resolver` (src/compose/client.rs:264-266) |
| client::a_cross_origin_pacc_document_is_unauthenticated | U | fake: tests/scripted/net.rs `NetFake` | the trust of PACC configs from the document's served origin; `document_trust` is `a_document_trust_is_never_raised` | extract `fn pacc_configs(domain: &str, output: &DiscoveryPaccOutput) -> Vec<DiscoveryServiceConfig>` from `run_pacc` (src/compose/client.rs:1162-1184); PACC's digest check and redirect get new hand-driven tests of `discovery_pacc_resolve` (question 6) |
| client::a_cross_origin_autoconfig_is_unauthenticated | U | fake: tests/scripted/net.rs `NetFake` | the same for autoconfig; the redirect target as `output.url` is mechanisms `http::a_host_deciding_to_follow_gets_the_document_of_the_target` | extract `fn isp_configs(url: &Url, output: &DiscoveryIspOutput, email: &str, source: DiscoveryConfigSource, trust: DiscoveryConfigTrust) -> Vec<DiscoveryServiceConfig>` from `run_isp` (src/compose/client.rs:1363-1390) |
| collect::a_resolved_shard_wins_over_its_advertised_parent | U | - | pure, in tests/ | `DiscoveryConfigCollector` (src/compose/collect.rs) |
| collect::the_trust_follows_the_endpoint_kept | U | - | pure, in tests/ | `DiscoveryConfigCollector` |
| collect::a_cleartext_shard_never_replaces_a_tls_endpoint | U | - | pure, in tests/ | `DiscoveryConfigCollector` |
| collect::encrypted_endpoints_come_before_cleartext_ones | U | - | pure, in tests/ | `DiscoveryConfigCollector` |
| config::implicit_tls_submission_srv_becomes_a_tls_smtp_config | U | - | pure, in tests/ | `DiscoveryServiceConfig::from_srv` (src/compose/config.rs) |
| config::an_autoconfig_keeps_the_servers_it_understands | U | - | pure, in tests/ | `DiscoveryServiceConfig::from_autoconfig` |
| config::probed_schemes_beat_account_level_claims | U | - | pure, in tests/ | `DiscoveryServiceConfig::refine_auth` |
| config::plain_and_http_endpoints_are_not_secure | U | - | pure, in tests/ | `DiscoveryServiceConfig::is_secure` |
| config::json_names_the_source_and_the_provider_apart | U | - | pure, in tests/ | serde of `DiscoveryServiceConfig` |
| config::json_names_what_vouches_for_a_config | U | - | pure, in tests/ | serde of `DiscoveryConfigTrust` |
| config::http_endpoints_compare_normalized | U | - | pure, in tests/ | `DiscoveryEndpoint` equality |
| config::subdomain_marks_a_rotated_backend | U | - | pure, in tests/ | `DiscoveryServiceConfig::subdomain_of` |
| config::a_cleartext_endpoint_is_not_probed_for_its_schemes | U | - | pure, in tests/ | `DiscoveryServiceConfig::probe_urls` |
| config::the_debug_of_a_config_redacts_its_urls_and_username | U | - | pure, in tests/ | `DiscoveryServiceConfig` `Debug` |
| providers::google_offers_the_apis_next_to_the_protocols | U | - | pure, in tests/ | `DiscoveryKnownProvider::configs` (src/compose/providers.rs) |
| providers::microsoft_offers_graph_for_every_domain | U | - | pure, in tests/ | `DiscoveryKnownProvider::configs` |
| providers::provider_apis_are_not_probed | U | - | pure, in tests/ | `DiscoveryKnownProvider::configs`, `probe_urls` |
| providers::the_microsoft_labels_match_right_under_a_public_suffix_only | U | - | pure, in tests/ | `DiscoveryKnownProvider::from_domain` |

### tests/dns.rs (18)

Helper: tests/scripted/mod.rs `script` (lines 119-213, 95 lines) through the wrappers `lookup`, `answered`, `lookups` and `empty` of tests/dns.rs. Every H row is a unit test whose place is Q6.

| Test | Cat | Via | Reason | Target |
|---|---|---|---|---|
| lookups::tcp_resolver_frames_with_length_prefix | H | hand driver: tests/dns.rs `lookup` over `script` | the bytes written, the connect asked, the close | `script`: `discovery_dns_txt_lookup` (src/shared/dns.rs), one framed answer in |
| lookups::tcp_response_prefix_is_stripped | H | hand driver: `lookup` over `script` | a framed answer read back | `script`: `discovery_dns_txt_lookup`, one `Reply::Read` of a framed answer |
| lookups::https_resolver_posts_rfc8484_message | H | hand driver: `lookup` over `script` | the `HttpSend` asked over DoH | `script`: `discovery_dns_txt_lookup` on an `https` resolver, one `Send` answered 200 |
| lookups::probe_reads_the_response_code | H | hand driver: `script` | rcode reading, end of stream as no answer | `script`: `discovery_dns_probe`, answers of rcode 0, 3, 2, 5, then an empty read |
| lookups::an_internationalized_name_is_asked_in_its_a_label_form | D | hand driver: `script` | covered by src/shared/dns.rs `an_internationalized_name_is_made_absolute_in_its_a_label_form`, every query going through `dns_query` | delete |
| lookups::a_failure_response_code_is_an_error_not_an_empty_answer | H | hand driver: `lookup` over `script` | rcode failure becomes an error | `script`: `discovery_dns_txt_lookup`, SERVFAIL answer in |
| lookups::a_first_connection_failing_is_not_asked_again | P | hand driver: `lookup` over `script` | no retry on a first connection | extract `fn dns_ask_again(reused: bool, err: &NetError) -> bool` from `DiscoveryDns::tcp` (src/shared/dns.rs:354-364): `dns_ask_again(false, &NetError::TimedOut)` is false |
| lookups::a_resolver_neither_tcp_nor_http_asks_nothing | H | hand driver: `lookup` over `script` | the coroutine ends before asking | `script`: `discovery_dns_txt_lookup` on `udp://` and portless `tcp://`, completes at the first resume |
| lookups::an_ipv6_resolver_connects_without_brackets | U | hand driver: `lookup` over `script` | endpoint mapping | `tcp_endpoint` (src/shared/dns.rs:527) |
| lookups::a_response_not_echoing_the_question_answers_nothing | U | hand driver: `answered` over `script` | question matching of a response | `dns_answers` and `answer` (src/shared/dns.rs:541-583) on the same messages |
| lookups::only_the_records_of_the_name_asked_or_its_aliases_are_read | H | hand driver: `script` | record filtering by owner and alias inside the lookup | `script`: `discovery_dns_txt_lookup`, an answer with foreign and aliased records |
| connection::the_lookups_of_a_coroutine_share_one_connection | H | hand driver: `lookups` over `script` | one connect and one close for four lookups | `script`: `discovery_mail_srv_lookup` (src/rfc6186/discover.rs), four empty answers |
| connection::a_kept_connection_the_resolver_closed_is_asked_again_once | P | hand driver: `lookups` over `script` | the reopen policy of a lost kept connection (ruling 3) | `dns_ask_again(true, &NetError::Eof)` is true; one H test keeps the wiring (the second connect, asked again once only) |
| connection::a_kept_connection_timing_out_is_not_asked_again | P | hand driver: `lookups` over `script` | no reopen after a timeout | `dns_ask_again(true, &NetError::TimedOut)` and `Interrupted` are false |
| connection::bytes_past_a_dns_answer_never_answer_the_next_question | H | hand driver: `lookups` over `script` | the stale check on a kept connection needs the peek | `script`: `discovery_mail_srv_lookup`, two frames in the first read |
| connection::an_answer_to_another_question_never_answers_the_next | H | hand driver: `lookups` over `script` | an unmatched answer closes the connection | `script`: `discovery_mail_srv_lookup`, a late answer in |
| connection::each_question_over_tcp_has_its_own_id_and_doh_asks_id_zero | H | hand driver: `lookups` and `script` | query ids written | `script`: `discovery_mail_srv_lookup` over `tcp` and `https` |
| mx::mx_base_domain_stops_at_the_registrable_domain | U | - | pure, in tests/ | `mx_base_domain` (src/autoconfig/mx.rs) |

### tests/mechanisms.rs (49)

Helper: tests/scripted/mod.rs `script` (lines 119-213, 95 lines) through the per-module wrappers listed under Helpers. Every H row is a unit test whose place is Q6.

| Test | Cat | Via | Reason | Target |
|---|---|---|---|---|
| autoconfig_config::parses_full_clientconfig | U | - | pure, in tests/ | autoconfig parsing (src/autoconfig/config.rs) |
| autoconfig_config::parses_minimal_clientconfig | U | - | pure, in tests/ | same |
| autoconfig_config::accepts_camelcase_variants | U | - | pure, in tests/ | same |
| autoconfig_config::unknown_values_do_not_reject_the_document | U | - | pure, in tests/ | same |
| autoconfig_isp::the_address_reaches_the_query_as_one_value | U | - | pure, in tests/ | `discovery_isp_main_url` (src/autoconfig/isp.rs) |
| autoconfig_isp::a_domain_that_is_not_a_host_name_builds_no_url | U | - | pure, in tests/ | the `discovery_isp_*_url` builders |
| pacc::a_domain_that_is_not_a_host_name_builds_no_url | U | - | pure, in tests/ | `discovery_pacc_url` (src/pacc/discover.rs) |
| rfc6764_context::multi_status_is_a_dav_server | H | hand driver: `check` over `script` | PROPFIND asked, 207 in | `script`: `discovery_dav_context_check` (src/rfc6764/context.rs), one `Send` answered 207 |
| rfc6764_context::challenged_401_is_a_dav_server | H | hand driver: `check` over `script` | challenged 401 in | same, 401 with `WWW-Authenticate` |
| rfc6764_context::unchallenged_401_is_not_a_dav_server | H | hand driver: `check` over `script` | bare 401 in | same, bare 401 |
| rfc6764_context::web_page_rejecting_propfind_is_not_a_dav_server | H | hand driver: `check` over `script` | 405 HTML in | same, 405 |
| rfc6764_resolve::the_output_tells_whether_an_srv_record_named_the_origin | H | hand driver: `resolve` over `script` | SRV answers then the probes | `script`: `discovery_dav_resolve` (src/rfc6764/resolve.rs) |
| rfc6764_resolve::a_failed_txt_lookup_counts_as_no_path | H | hand driver: `script` | TXT read ending twice | same |
| rfc6764_resolve::the_dns_connection_closes_before_the_http_probes | H | hand driver: `script` | close before the first `HttpSend` | same |
| rfc6764_resolve::a_txt_path_that_is_no_absolute_path_counts_as_no_path | H | hand driver: `script` | secure-only TXT paths, the URLs asked | same |
| rfc6764_resolve::an_absolute_txt_path_is_the_first_candidate | H | hand driver: `script` | first URL asked | same |
| rfc6764_resolve::the_debug_of_a_resolve_output_redacts_its_root | U | - | pure `Debug` | `DiscoveryDavResolveOutput` (src/rfc6764/resolve.rs) |
| rfc6764_well_known::redirect_chain_is_followed_to_the_dav_server | H | hand driver: `probe` over `script` | two redirects then a challenge | `script`: `discovery_dav_well_known_probe` (src/rfc6764/well_known.rs) |
| rfc6764_well_known::redirect_to_a_login_page_is_not_a_context_root | H | hand driver: `probe` over `script` | redirect then 405 | same |
| rfc6764_well_known::origin_without_redirect_is_not_a_context_root | H | hand driver: `probe` over `script` | no redirect | same |
| rfc8414::metadata_is_used_only_when_it_names_the_issuer_asked | H | hand driver: `resolve` over `script` | 200 body in, issuer check | `script`: `discovery_oauth_server_resolve` (src/rfc8414.rs), one `Send` answered 200 |
| rfc8414::metadata_naming_a_cleartext_endpoint_is_refused | H | hand driver: `resolve` and `script` | body check, no request for a cleartext issuer | same |
| rfc8414::a_redirect_is_followed_only_when_the_host_decides_and_only_to_https | H | hand driver: `script` | the decide asked and its answer | same, a 307 then `Decide` answered |
| rfc8414::well_known_urls_follow_the_transformation_rules | U | - | pure, in tests/ | `DiscoveryOauthServerMetadata::well_known_url`, `openid_well_known_url` |
| rfc8414::metadata_parses_a_minimal_document | U | - | pure, in tests/ | `DiscoveryOauthServerMetadata` `TryFrom<&[u8]>` |
| rfc8414::the_debug_of_the_metadata_redacts_its_urls | U | - | pure, in tests/ | `DiscoveryOauthServerMetadata` `Debug` |
| rfc8620_resolve::the_output_tells_whether_an_srv_record_named_the_origin | H | hand driver: `resolve` over `script` | SRV answer then a challenge | `script`: `discovery_jmap_resolve` (src/rfc8620/resolve.rs) |
| rfc8620_well_known::html_login_page_is_not_a_session | H | hand driver: `resolved` over `probe` | 200 HTML in | `script`: `discovery_jmap_well_known_probe` (src/rfc8620/well_known.rs) |
| rfc8620_well_known::json_without_core_capability_is_not_a_session | H | hand driver: `resolved` over `probe` | 200 JSON in | same |
| rfc8620_well_known::session_object_is_a_session_whatever_its_content_type | H | hand driver: `resolved` over `probe` | 200 text/plain session in | same |
| rfc8620_well_known::unchallenged_401_is_not_a_session | H | hand driver: `resolved` over `probe` | bare 401 in | same |
| rfc8620_well_known::challenged_401_is_a_session | H | hand driver: `probe` over `script` | challenged 401 in | same |
| rfc8620_well_known::session_is_validated_at_the_end_of_the_redirect_chain | H | hand driver: `probe` over `script` | redirect then session | same |
| rfc8620_well_known::the_debug_of_a_session_resource_redacts_its_url | U | - | pure `Debug` | `DiscoveryJmapSessionResource` |
| rfc9728::metadata_is_used_only_when_it_names_the_resource_asked | H | hand driver: `resolve` over `script` | 200 body in, resource check | `script`: `discovery_oauth_resource_resolve` (src/rfc9728.rs) |
| rfc9728::metadata_naming_a_cleartext_authorization_server_is_refused | H | hand driver: `resolve` over `script` | 200 body in, scheme check | same |
| rfc9728::well_known_url_inserts_the_resource_path | U | - | pure, in tests/ | `DiscoveryOauthResourceMetadata::well_known_url` |
| rfc9728::challenge_yields_the_metadata_url | U | - | pure, in tests/ | `challenge_resource_metadata` |
| rfc9728::the_debug_of_the_metadata_redacts_its_urls | U | - | pure, in tests/ | `DiscoveryOauthResourceMetadata` `Debug` |
| http::a_redirect_proposes_to_stop_and_fails_naming_its_target | H | hand driver: `script` | the decide proposed, the error | `script`: `discovery_http_get` (src/shared/http.rs) |
| http::a_host_deciding_to_follow_gets_the_document_of_the_target | H | hand driver: `script` | follow answered, `output.url` | same |
| http::a_redirect_leaving_tls_fails_whatever_the_host_would_decide | H | hand driver: `script` | no decide asked | same |
| http::a_redirect_error_prints_its_url_redacted | U | - | pure `Display` and `Debug` | `DiscoveryHttpGetError` |
| http::a_failure_status_is_an_error | H | hand driver: `script` | 404 in | `script`: `discovery_http_get` |
| walk::a_redirect_is_followed_over_http_only_and_never_out_of_tls | H | hand driver: `redirected` over `script` | redirects by scheme | `script`: `discovery_http_walk` (src/shared/walk.rs) |
| walk::a_redirect_leaving_tls_is_never_asked_whatever_the_host_would_decide | H | hand driver: `script` | no decide asked | same |
| walk::the_walk_proposes_to_follow_unauthenticated_and_the_host_decides | H | hand driver: `script` | decide proposed and answered | same |
| walk::the_walk_stops_after_five_redirects | H | hand driver: `script` | six redirects in | same |
| walk::the_debug_of_a_walk_output_redacts_its_url | U | - | pure `Debug` | `DiscoveryHttpWalkOutput` |

### src/compose/client.rs loopback tests (3)

| Test | Cat | Via | Reason | Target |
|---|---|---|---|---|
| an_advertised_bare_dav_host_is_resolved_through_its_well_known_uri | U | fake: src/compose/client.rs `dav_host` (loopback HTTP stub) on `loopback` runners | the orchestrator's choice of origins to probe and how a root rewrites the configs; the probe is the H tests of `discovery_dav_well_known_probe` | split `resolve_dav_roots` (src/compose/client.rs:959) into `fn dav_root_targets(outputs: &[Vec<DiscoveryServiceConfig>], secure_only: bool) -> Vec<(DiscoveryDavService, Url)>` and `fn dav_roots_apply(outputs: &mut [Vec<DiscoveryServiceConfig>], targets: &[(DiscoveryDavService, Url)], roots: &[Option<Url>], secure_only: bool)`; the real probe is gap 3 |
| a_bare_dav_host_without_redirect_stays_as_advertised | U | fake: `dav_host` on `loopback` runners | no root leaves a config as advertised; secure-only skips a plain origin | `dav_root_targets` and `dav_roots_apply` |
| the_auth_and_oauth_passes_stop_at_the_deadline | D | fake: silent loopback server (src/compose/client.rs:2011-2019) | the deadline is `collect_within`'s, covered by `collect_within_leaves_stragglers_empty_but_keeps_the_fast_ones` (src/compose/client.rs) | delete |

## Test-only code in production files

None. Checked: every `#[cfg(test)]` in src/ gates the test module closing its file (src/autoconfig/cname.rs:155, src/compose/client.rs:1728, src/compose/config.rs:909 as `#[cfg(all(test, feature = "rfc9728"))]`, src/rfc6764/resolve.rs:314, src/rfc8620/resolve.rs:167, src/shared/dns.rs:786); no `#[doc(hidden)]`, no `cfg_attr(test)`, no test-only constructor, constant, variant or trait default. `IO: Io<Discovery>` (src/client.rs:136, 1 item) has no consumer in the crate besides the hand-driven tests, but spec/coroutine.md names it public API (a host pumping a coroutine over `Discovery`), so it stays. The `#[cfg(not(feature = ...))]` no-op passes of src/compose/client.rs are feature stubs, not test code.

## Fakes in tests/

| File | Lines | Count | Used by | Replaced by |
|---|---|---|---|---|
| tests/scripted/net.rs | 1-262 | 262 | tests/client.rs 7 tests (through `blocking` and `futures` catalogues, 51-61, and `block_on`, 68-77), tests/compose.rs `client` 7 tests (through `blocking`, 32-36, and `Fake`) | the hand-driven tests of `discovery_layer` in src/client.rs, the U extractions of src/compose/client.rs, the I tests on the OS |
| tests/compose.rs (`Fake`, `compose`, `compose_following`) | 38-82 | 45 | tests/compose.rs `client` 7 tests | same |
| tests/client.rs (`blocking`, `futures`, `block_on`) | 51-61, 68-77 | 21 | tests/client.rs 7 tests | same |
| tests/cli.rs (`host` module) | 54-128 | 75 (stubs 76-91 and 107-113) | `the_cli_catalogue_answers_a_dns_lookup`, `the_cli_catalogue_gives_up_on_a_silent_resolver_at_the_dns_deadline` | gap 1 integration, U on `DiscoveryCliRunners` |
| src/compose/client.rs test module (`dav_host`) | 1874-1933 | 60 | the two DAV root tests | U on `dav_root_targets` and `dav_roots_apply`, gap 3 |
| src/compose/client.rs test module (silent server) | 2011-2019 | 9 | `the_auth_and_oauth_passes_stop_at_the_deadline` | deleted with the test |
| src/compose/client.rs test module (`loopback`) | 1750-1800 | 51 | the three tests above | not a fake itself (io-net-std and io-env-std, a closed port), deleted with its users or moved to tests/ for the I rows |

tests/scripted/mod.rs (354 lines) is a hand driver, not a fake: its place follows Q6.

## Integration gaps

Discovery sends no credential: it reads public DNS records and public HTTP documents. The gaps need network reach in CI (public DNS and HTTPS) or a container started by a script, as io-jmap's tests/stalwart.sh and its `stalwart-tests` job do.

1. DNS against a real resolver: TCP framing, the response match, SRV, TXT, MX, CNAME and SOA answers as a real server writes them, through `DiscoveryCliRunners` or a test catalogue over io-net-std: `discovery_dns_probe`, `discovery_mail_srv_lookup` and `discovery_dav_srv_lookup` on the Fastmail test account's domain (fastmail.org, or fastmail.com, which publishes RFC 6186 and RFC 6764 SRV records; check with a read-only lookup before writing assertions), `discovery_mx_lookup` on pimalaya.org (Google) and pimalaya.onmicrosoft.com (Microsoft), over DNS over TCP and over DoH. Needs a real resolver: a public one, or a DNS server in a container serving a test zone (question 4). Covers `the_cli_catalogue_answers_a_dns_lookup`.
2. The HTTP mechanisms against Stalwart (container, plain HTTP on its JMAP port as io-jmap's tests/stalwart.sh starts it): `discovery_jmap_well_known_probe` (the `/.well-known/jmap` redirect to the session resource, a challenged 401), `discovery_dav_well_known_probe` and `discovery_dav_context_check` on `/.well-known/caldav` and `/.well-known/carddav`, `discovery_auth_probe` reading the `WWW-Authenticate` schemes, and `discovery_isp_get` on its autoconfig document if the Stalwart version serves one (check first). Needs the container script and a CI job.
3. DAV roots against Radicale (container, io-webdav's tests/radicale.sh): `discovery_dav_well_known_probe` and `discovery_dav_context_check` on a second DAV implementation, PROPFIND answered 207 or a challenged 401 as its config says. With Stalwart, it covers what `dav_host` faked; the bare-host rewrite of the configs stays U.
4. The providers' public endpoints, no account touched: `discovery_jmap_resolve` on the Fastmail domain (the `_jmap._tcp` SRV record, then the session resource's challenged 401), `discovery_dav_resolve` on it (Fastmail's bare DAV hosts, the case `dav_host` imitated), `discovery_oauth_server_resolve` on the issuers of Google (accounts.google.com), Microsoft (the pimalaya.onmicrosoft.com tenant's v2.0 issuer) and Fastmail, `discovery_oauth_resource_resolve` where a resource publishes RFC 9728 metadata (check first). Needs network reach in CI; the endpoints change without notice, so assertions stay on shape (a root found, an issuer echoed), not on exact URLs.
5. The binary end to end: `pim-discovery` run on the test accounts' addresses (pimalaya@fastmail.org, google@pimalaya.org, microsoft@pimalaya.onmicrosoft.com) with `--json`, asserting the services found (IMAP, SMTP, JMAP, CalDAV, CardDAV for Fastmail; the known-provider APIs for Google and Microsoft) and the exit code. Read-only, no credential. Covers the compose orchestrator, `check_resolver` first, the probe and OAuth passes and `collect_within` on real peers, which no test covers today.
6. Not coverable by an account or container: PACC (no test provider publishes `ua-auto-config`) and the silent resolver's deadline (no real peer stays silent on demand). They stay unit-only (question 6).

## Questions for the owner

1. Q6, family-wide (io-free cairn/changes/family-two-level-tests): the 43 H tests and the 3 P wiring tests drive coroutines by hand from tests/ through tests/scripted/mod.rs (`script`, 95 lines, plus 259 lines of builders). Move to src/ (the driver copied per test module or kept once per crate, the DNS builders then in src/shared/dns.rs's test module) or stay in tests/. Not decided here.
2. The two I rows of tests/compose.rs run the compose orchestrator on io-net-std against a closed loopback port, the kernel refusing the connection. No hand-written peer exists, so this reads as "the OS" under ruling 2. Agreed, or rewrite them as U on an extracted `resolver_verdict(resolver: &Url, probed: Result<DiscoveryDnsRcode, DiscoveryClientError>) -> Result<(), DiscoveryComposeError>` (the first version's target), leaving the ordering of `compose_*` to gap 5?
3. `async_commands_are_send` needs a catalogue type to name the futures. Proposed: a unit test in src/client.rs building io-net-std's `app_async!` catalogue (already a dev-dependency) and asserting `Send` on the unpolled futures, nothing run. Acceptable, or a compile-time assertion elsewhere?
4. The real resolver of gap 1: a public resolver (which one, over TCP and DoH) reached from CI, or a DNS server in a local container (CoreDNS, Knot or Unbound serving a test zone that points at the Stalwart and Radicale containers), which the family's container list (Stalwart, Radicale, maddy, 3proxy) does not hold yet? The container makes SRV and TXT answers stable and lets the full compose run offline against Stalwart.
5. Gap 4 reads public documents of the providers (OpenID and RFC 8414 metadata, SRV records of fastmail.com) that are not the test accounts themselves. Allowed as integration targets, or only the accounts' own domains?
6. Behaviour left without a real-implementation test: PACC end to end and the silent-resolver deadline. Accept unit-only coverage? The hand-driven unit coverage of `discovery_pacc_resolve` (the digest TXT check, the redirect), `discovery_isp_get`, `discovery_dns_mx_lookup`, `discovery_dns_cname_lookup` and `discovery_mailconf_lookup` is missing today (not caused by this change): add it in this change (tasks.md does for PACC) or in a separate one?

### Answered by the rulings

- First version question 1, builders shared across test modules: ruling 5 copies helpers in applications; for this library it is part of Q6.
- First version question 2, the DNS reconnect policy: ruling 3, a session's reopen policy becomes a pure decision (`dns_ask_again`), P rows.
- First version question 3, extracting `discovery_layer_route`: superseded by the correction, `discovery_layer` is a coroutine over io-net's `Net` and is driven by hand (F rows), no route extraction.
- First version question 5, orchestrator plumbing: ruling 8, covered by the I rows on the OS and gap 5.
- First version question 6, the CLI catalogue on real sockets: ruling 8, gap 1 (only the choice of resolver is left, question 4).
- First version question 7, the 10 s silent resolver: ruling 2, the silent stub is a fake; U on the values `DiscoveryCliRunners` builds.
- First version question 8, coverage gaps: partly ruling 8 (gaps listed); the unit part stays as question 6.

## Spec

cairn/spec/testing.md moves: "The scripted host" (to be reworded as a hand driver, wherever Q6 places it), "Tests through the public API live in tests/" and "The fake network" (removed) are replaced by the two levels of tests-002, naming the integration tests once they exist.
