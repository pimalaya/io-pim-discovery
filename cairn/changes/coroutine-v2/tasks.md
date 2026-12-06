---
cairn: tasks
change: coroutine-v2
---

# Tasks

- [x] Snapshot: 75 tests, clippy clean, feature builds
- [x] Vocabulary `Discovery`, bounds `DiscoveryDnsIo`, `DiscoveryHttpIo`, `DiscoveryIo`, the redirect step (src/coroutine.rs, src/coroutine/redirect.rs)
- [x] DNS transport over the network requests and `HttpSend`, one connection per coroutine, retry once on a lost kept connection, stale bytes dropping the connection (src/shared/dns.rs)
- [x] HTTP GET and redirect walk on `HttpSend` and `HttpRedirectDecide` (src/shared/http.rs, src/shared/walk.rs)
- [x] Mechanisms as `async fn`s: autoconfig, PACC, RFC 6186, RFC 6764, RFC 8620, RFC 9110 probe, RFC 8414, RFC 9728
- [x] Trait pair, error, `IO`, `DiscoveryClientStd` (src/client.rs)
- [x] Generic compose orchestrator (src/compose/client.rs)
- [x] CLI host and commands (src/cli/host.rs, src/cli/common.rs)
- [x] Scripted test host (src/script.rs); every test of master ported but the two pool tests (below)
- [x] Examples, README, CHANGELOG
- [x] Fresh review of the port (2026-12-06), fixes below
- [x] Review fix: a document fetched over a cross-origin redirect, or in clear, is `Unauthenticated` (`DiscoveryHttpGetOutput`, `DiscoveryIspOutput`, `DiscoveryPaccOutput` carry the final URL; `document_trust` in src/compose/client.rs; documented on `DiscoveryConfigTrust`)
- [x] Review fix: DNS-over-TCP reads stamped with `DISCOVERY_DNS_READ_TIMEOUT` (10 s, `dns_read_timeout`) in `DiscoveryClientStd` and `DiscoveryCliHost`; HTTP keeps 60 s; `CLI_NET_TIMEOUT` gone
- [x] Review fix: DNS ids per question, responses matched by id, QR bit and question section (`DiscoveryDnsExchangeError::Unmatched`), records filtered by owner name along the CNAME chain
- [x] Review fix: RFC 6764 TXT `path` accepted only as an absolute path, the joined root checked to stay on the origin
- [x] Review fix: CHANGELOG and proposal on connection lifetimes and the DoH POST not resent
- [x] Review fix: hand-written `Debug` through `HttpUrlLog` for the results carrying URLs, `DiscoveryServiceConfig`'s username redacted, the compose result logged as counts and hosts
- [x] Review nits: `DiscoveryClientStd`'s `Debug` comment, `DiscoveryCliCompose`, `DiscoveryComposeError`, `DiscoveryCompose::from_fn(resolver, new_client)` (no throwaway client)
- [x] Owner: the DNS-over-TCP connect waits `NetHost`'s global connect timeout (60 s) where master's `tcp` factory waited 10 s; a per-profile connect timeout needs a change in pimalaya-stream (closed by [dns-exchange-deadline](../archive/dns-exchange-deadline/proposal.md), with no change in pimalaya-stream)
- [ ] Owner: `DiscoveryAutoconfig` and `DiscoveryPaccConfig` keep their derived `Debug`, which prints the URLs of the documents (OAuth endpoints, PACC protocol URLs) raw; `DiscoveryIspOutput` and `DiscoveryPaccOutput` print them through it
- [x] Fold the delta into the spec, log, `status: landed` (controller)
- [ ] Consumers: the Android app and the Linux client (proposal, Consumers)

## Tests renamed or removed

- `shared::pool::tests::unregistered_scheme_opens_no_stream`: the pool and its factories are gone; the behaviour it guarded (a secure-only client opens no plain HTTP connection) is `client::tests::std::a_secure_only_client_sends_no_plain_http_request`.
- `shared::pool::tests::the_tcp_stream_gives_up_on_a_silent_peer`: the `tcp` factory is gone; the read deadline is the std client's, `client::tests::std::a_silent_resolver_fails_at_the_read_deadline`.
- `rfc6764::resolve::tests::a_failed_txt_lookup_counts_as_no_path` keeps its name and gains one more end of stream: the TXT lookup runs on the kept connection and is asked again once on a new one.
- `shared::dns::tests::probe_reads_the_response_code` matches `NoAnswer(NetError::Eof)` in place of `Eof`.
- Review fixes: `shared::dns::tests::{tcp_resolver_frames_with_length_prefix, tcp_response_prefix_is_stripped, https_resolver_posts_rfc8484_message, an_ipv6_resolver_connects_without_brackets, bytes_past_a_dns_answer_never_answer_the_next_question}` exchange a real query and its echoed answer (a bare `[0xAB; 5]` no longer passes the question check); the scripted host's `dns` reply answers the last query written (its id and question), `dns_raw` frames a message as is. The loopback resolvers of `cli::host::tests::the_cli_host_answers_a_dns_lookup` and `compose::client::tests::an_internationalized_domain_is_asked_in_its_a_label_form` echo the question. `client::tests::std::a_silent_resolver_fails_at_the_read_deadline` sets `dns_read_timeout` (200 ms) beside a 30 s `read_timeout`.

## Tests added for the port's own risks

- DNS: `the_lookups_of_a_coroutine_share_one_connection`, `a_kept_connection_the_resolver_closed_is_asked_again_once`, `a_kept_connection_timing_out_is_not_asked_again`, `a_first_connection_failing_is_not_asked_again`, `bytes_past_a_dns_answer_never_answer_the_next_question` (fails without the stale-byte check: the second lookup reads the SERVFAIL left behind), `a_resolver_neither_tcp_nor_http_asks_nothing`, `an_ipv6_resolver_connects_without_brackets`, `rfc6764::resolve::tests::the_dns_connection_closes_before_the_http_probes`
- Redirects: `shared::walk::tests::{a_redirect_leaving_tls_is_never_asked_whatever_the_host_would_decide, the_walk_proposes_to_follow_unauthenticated_and_the_host_decides, the_walk_stops_after_five_redirects}`, `shared::http::tests::*`, `rfc8414::tests::a_redirect_is_followed_only_when_the_host_decides_and_only_to_https`
- Client: `client::tests::{a_method_runs_through_run, async_methods_are_send, http_send_error_tells_the_network_from_a_refusal, http_send_error_walks_through_a_resolve}`, `client::tests::std::{the_client_offers_http11_unless_the_options_name_protocols, the_debug_of_a_client_redacts_its_resolver}`, `cli::host::tests::the_cli_host_answers_a_dns_lookup`
- Review fixes, regressions: the review's proofs (`review_*`, on its scratch copy of the pre-fix code), turned into assertions of the right behaviour, fail there: the cross-origin autoconfig comes back `Domain`, the late DNS answer answers the second lookup, the secure-only resolve asks `http://evil.example/dav/`, the CLI's resolver check gives up after 62 s, a config's `Debug` prints `anna@example.org` and a raw `?k=s3cr3t`. Their tests here: `compose::client::tests::{a_cross_origin_autoconfig_is_unauthenticated, a_cross_origin_pacc_document_is_unauthenticated}`, `shared::dns::tests::an_answer_to_another_question_never_answers_the_next`, `rfc6764::resolve::tests::a_txt_path_that_is_no_absolute_path_counts_as_no_path`, `cli::host::tests::the_cli_host_gives_up_on_a_silent_resolver_at_the_dns_deadline` (10 s), `compose::config::tests::the_debug_of_a_config_redacts_its_urls_and_username`.
- Review fixes, guards: `compose::client::tests::{a_document_trust_is_never_raised, the_configs_log_shows_counts_and_hosts_only}`, `shared::dns::tests::{a_response_not_echoing_the_question_answers_nothing, each_question_over_tcp_has_its_own_id_and_doh_asks_id_zero, only_the_records_of_the_name_asked_or_its_aliases_are_read}`, `rfc6764::resolve::tests::{an_absolute_txt_path_is_the_first_candidate, the_debug_of_a_resolve_output_redacts_its_root}`, `client::tests::std::a_silent_http_server_fails_at_the_read_deadline`, `shared::http::tests::a_host_deciding_to_follow_gets_the_document_of_the_target` (now checks the URL), `rfc8414::tests::the_debug_of_the_metadata_redacts_its_urls`, `rfc9728::tests::the_debug_of_the_metadata_redacts_its_urls`, `rfc8620::well_known::tests::the_debug_of_a_session_resource_redacts_its_url`, `shared::walk::tests::the_debug_of_a_walk_output_redacts_its_url`.
