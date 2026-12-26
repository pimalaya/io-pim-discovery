---
cairn: delta
change: two-level-tests
---

# Delta: testing

Folded into cairn/spec/testing.md on 2026-12-14 for the rows that landed; "Tests left on the fake network" keeps tests/client.rs, tests/compose.rs and tests/cli.rs until the owner rules on questions 2 to 4.

## ADDED Requirements

### Requirement: Two levels
Tests SHALL live on two levels (GUIDELINES tests-002). Unit tests SHALL live in the `tests` module closing a file of src/ and touch no network: the config model, the collector and the provider rules of src/compose/, the decisions of the orchestrator (`domain_part`, `plain_resolver`, `pacc_configs`, `isp_configs`, `dav_root_targets`, `dav_roots_apply`, `collect_within`), the autoconfig, PACC, RFC 6764, RFC 8414, RFC 8620 and RFC 9728 parsers and URLs, the DNS endpoint, answer match and `dns_ask_again`, the CLI's rendering and DNS profile, and the error chains of src/client/error.rs over constructed errors. The command layer `discovery_layer` SHALL be driven by hand in the test module of src/client.rs, a `Pump` over io-net's vocabulary answering each request in process: the DNS profile and deadline, the exchange's profile and ALPN, the secure-only refusal, a read timed out, the exchange read asking no deadline, the redirect policy. Tests of the public API driving a coroutine by hand SHALL live in tests/dns.rs and tests/mechanisms.rs, sharing the one hand driver of tests/scripted/mod.rs. Integration tests SHALL run the public API against a real resolver or server; none exists yet. Production code SHALL hold no test code: no `#[cfg(test)]` item outside the test modules, no test-only constructor, variant or constant. No item SHALL be made public for a test.

### Requirement: Tests left on the fake network
Until the owner rules on questions 2 to 4 of change two-level-tests, tests/compose.rs SHALL run the orchestrator's resolver check on a test catalogue over the fake network with no peer (the network cause kept, every entry point failing on an unreachable resolver), tests/client.rs SHALL assert the futures of the async commands are `Send` on an `app_async!` test catalogue over it, and tests/cli.rs SHALL run a DNS lookup through the CLI catalogue against a loopback stub.

## REMOVED Requirements

### Requirement: Tests through the public API live in tests/
Replaced by "Two levels": the pure tests of tests/ moved into src/, and the orchestrator's loopback passes in src/ are gone.
