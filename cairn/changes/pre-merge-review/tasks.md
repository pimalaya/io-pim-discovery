---
cairn: tasks
change: pre-merge-review
---

# Tasks

- [x] Errors written by hand in src/autoconfig/{cname,isp,mailconf,mx}.rs, src/client.rs, src/compose/client.rs, src/pacc/discover.rs, src/rfc6186/{discover,srv}.rs, src/rfc6764/{context,discover,resolve,txt,well_known}.rs, src/rfc8414.rs, src/rfc8620/{resolve,well_known}.rs, src/rfc9110.rs, src/rfc9728.rs, src/shared/{dns,http}.rs; thiserror removed from Cargo.toml
- [x] Test `no_error_message_repeats_its_source` (src/client.rs), seen failing on the code before ("DNS SRV lookup for `_imap._tcp` failed: DNS SRV stream reached EOF before a full response" above its cause)
- [x] Five errors and nine variants renamed after their coroutines
- [x] Resend paragraph in the `DiscoveryClient` doc, `DiscoveryClientAsync` naming it; coroutine.md "resends idempotent methods only" corrected to safe methods
- [x] "master" removed from the CHANGELOG `[Unreleased]` (the 0.15 rule and behaviour) and from two test docs (src/client.rs)
- [x] Cargo.lock re-locked (io-free, io-http, io-proxy, pimalaya-stream on their pushed heads)
- [x] `rust-version` raised to 1.92 in Cargo.toml (no other file names the MSRV)
- [x] CHANGELOG `[Unreleased]`: entries for the errors, the renamed variants and the MSRV; every item opening with a past-tense summary
- [x] Spec folded (coroutine.md, packaging.md), log written, change landed

## Left

- [ ] Re-lock io-http once its pre-merge fixes are pushed (the controller).
