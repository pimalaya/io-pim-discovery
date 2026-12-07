---
cairn: tasks
change: a-resolver-failure-keeps-its-cause
---

# Tasks

- [x] Test first: `compose::client::tests::a_resolver_failure_keeps_its_network_cause` walks the source chain of a resolver that refuses connections and finds a `NetError`; it failed on 5c52295 (no source).
- [x] `DiscoveryComposeError::ResolverFailed { resolver, source: Box<DiscoveryClientError> }`, built by `check_resolver` on a failed probe; `Error::source` returns it; `Debug` shows the resolver through `HttpUrlLog`. The box keeps the error small (clippy `result_large_err`).
- [x] Tests reading the cause off the message now read it off `source()`: `an_unreachable_resolver_is_an_error_not_an_empty_list` (and its match on the new variant), `cli::host::tests` probe test.
- [x] serde_json 1.0.157 in Cargo.lock (RUSTSEC-2026-0649, RUSTSEC-2026-0650).
- [x] Gate: fmt; clippy `-D warnings` with all features and with no default features alone and with `client`, `std`, `std` plus each mechanism, `client` plus autoconfig and rfc8620; rustdoc with broken intra-doc links denied; `cargo test --all-features` 121 passed; `cargo deny --locked check` ok.
- [x] Fold into spec (compose.md, coroutine.md), log, CHANGELOG.
