---
cairn: log
change: a-resolver-failure-keeps-its-cause
landed: 2026-12-07
---

# A resolver failure keeps its cause

A failed resolver probe is `DiscoveryComposeError::ResolverFailed { resolver, source }`, the probe's `DiscoveryClientError` boxed as its source, where `Resolver { reason }` held the probe error's message alone and lost the network failure under it. The message names the resolver only; `source()` walks to the probe error ("DNS resolver did not answer") and on to the `NetError`. `Resolver { reason }` stays for a response code other than `NOERROR` or `NXDOMAIN` and for no answer within `compose_all_within`'s deadline. Breaking for an exhaustive match on `DiscoveryComposeError` and for a caller reading the cause off the message (the Linux app prints `to_string()` and now shows the resolver alone until it walks the chain).

Regression test `compose::client::tests::a_resolver_failure_keeps_its_network_cause`, seen failing on 5c52295. serde_json moves to 1.0.157 (RUSTSEC-2026-0649, RUSTSEC-2026-0650). Checks: fmt, clippy with every feature set, rustdoc, 121 tests, cargo-deny.

Capabilities moved: [compose](../spec/compose.md) (*Resolver failures are errors* keeps the cause, a scenario added), [coroutine](../spec/coroutine.md) (the hand-written errors' example of an opaque cause).
