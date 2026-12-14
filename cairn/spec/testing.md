---
cairn: spec
capability: testing
status: current
---

# Testing

The hosts the tests run the coroutines on, and where each test lives.

### Requirement: Two levels
Tests SHALL live on two levels (GUIDELINES tests-002). Unit tests SHALL live in the `tests` module closing a file of src/ and touch no network: the config model, the collector and the provider rules of src/compose/, the decisions of the orchestrator (`domain_part`, `plain_resolver`, `pacc_configs`, `isp_configs`, `dav_root_targets`, `dav_roots_apply`, `collect_within`), the autoconfig, PACC, RFC 6764, RFC 8414, RFC 8620 and RFC 9728 parsers and URLs, the DNS endpoint, answer match and `dns_ask_again`, the CLI's rendering and DNS profile, and the error chains of src/client/error.rs over constructed errors. The command layer `discovery_layer` SHALL be driven by hand in the test module of src/client.rs, a `Pump` over io-net's vocabulary answering each request in process: the DNS profile and deadline, the exchange's profile and ALPN, the secure-only refusal, a read timed out, the exchange read asking no deadline, the redirect policy. Tests of the public API driving a coroutine by hand SHALL live in tests/dns.rs and tests/mechanisms.rs, sharing the one hand driver of tests/scripted/mod.rs. Integration tests SHALL run the public API against a real resolver or server; none exists yet. Production code SHALL hold no test code: no `#[cfg(test)]` item outside the test modules, no test-only constructor, variant or constant. No item SHALL be made public for a test.

### Requirement: The scripted host
The scripted host of tests/scripted/mod.rs SHALL answer each request a coroutine asks with the next canned reply of its kind (`Send`, `Decide`, `Read`, `Dns`, `ReadFail`, `ConnectFail`), a connect, a write and a close succeeding on their own unless a failure is scripted, a redirect left to the coroutine's proposal when no decision is next, and keep every request for the test to look at. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. A run SHALL fail when a reply is never asked.

### Requirement: Tests left on the fake network
Until the owner rules on questions 2 to 4 of change two-level-tests, tests/compose.rs SHALL run the orchestrator's resolver check on a test catalogue over the fake network with no peer (the network cause kept, every entry point failing on an unreachable resolver), tests/client.rs SHALL assert the futures of the async commands are `Send` on an `app_async!` test catalogue over it, and tests/cli.rs SHALL run a DNS lookup through the CLI catalogue against a loopback stub.

### Requirement: The fake network
The fake network of tests/scripted/net.rs SHALL be a net module for test catalogues answering each connection by its endpoint's peer (an HTTP server answering each whole request it reads, a DNS resolver answering each whole framed query stamped with its id and question, a silent server), refusing a connection to no peer, timing out a read finding no byte, and keeping every connect, read deadline and written byte in its view, shared by the modules of every thread.
