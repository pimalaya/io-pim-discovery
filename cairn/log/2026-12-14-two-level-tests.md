---
cairn: log
change: two-level-tests
landed: 2026-12-14
---

# Two levels of tests, first pass

The rows of change two-level-tests not bound to an open owner question landed; the change stays active. Capability moved: testing.

- U: the pure tests of tests/ moved into the test modules of the files they test: src/compose/collect.rs, config.rs and providers.rs, src/autoconfig/config.rs, isp.rs and mx.rs, src/pacc/discover.rs, src/rfc6764/resolve.rs, src/rfc8414.rs, src/rfc8620/well_known.rs, src/rfc9728.rs, src/shared/http.rs and walk.rs, src/cli/common.rs, src/client.rs and src/client/error.rs (`http_send_error` and the error chains over constructed errors). src/shared/dns.rs tests `tcp_endpoint` on an IPv6 resolver and the answer match; src/cli/host.rs tests the DNS profile and the session naming it in place of a silent loopback resolver waited out for 10 s.
- Extracted, behaviour preserving: `dns_ask_again` from `DiscoveryDns::tcp` (src/shared/dns.rs), and `plain_resolver`, `pacc_configs`, `isp_configs`, `dav_root_targets` and `dav_roots_apply` from the orchestrator (src/compose/client.rs), each unit-tested; the orchestrator's loopback runners, `dav_host` and silent server in src/ are gone.
- F: the six tests of the command layer over the fake network became hand-driven tests of `discovery_layer` in src/client.rs.
- D: tests/compose.rs `an_internationalized_domain_is_asked_in_its_a_label_form`, tests/dns.rs `an_internationalized_name_is_asked_in_its_a_label_form` and src/compose/client.rs `the_auth_and_oauth_passes_stop_at_the_deadline`, each covered by a unit test.
- H: tests/dns.rs and tests/mechanisms.rs stay on the hand driver (ruling 10); the 500 status of `discovery_oauth_server_resolve` gained a hand-driven test.
- Inline-qualified macro and item paths replaced by a `use` and the bare name, the doc example of src/client.rs and the examples included.

Counts with all features: 123 before (lib 16, cli 3, client 11, compose 25, dns 18, mechanisms 49, doctest 1), 120 after (lib 70, cli 1, client 1, compose 2, dns 12, mechanisms 33, doctest 1); none with the defaults, before and after. Left for the owner: questions 2 to 6 and gaps 1 to 5 of the proposal, so tests/scripted/net.rs and the catalogues of tests/client.rs, tests/compose.rs and tests/cli.rs stay.
