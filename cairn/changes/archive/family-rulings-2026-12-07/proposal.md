---
cairn: change
id: family-rulings-2026-12-07
status: landed
created: 2026-12-07
---

# Family rulings of 2026-12-07

## Why

The owner ruled on io-smtp on 2026-12-07 and carried the rulings to the family (io-free cairn/changes/family-migration, section "Owner rulings, 2026-12-07 (io-smtp review)"). io-pim-discovery takes rulings 1, 2, 3 and the guard of 6, io-smtp being the reference.

## What

1. Tests: src/script.rs moves to tests/scripted/mod.rs; every test going through the public API moves to tests/ (client.rs, compose.rs, dns.rs, mechanisms.rs, cli.rs); src/ keeps the unit tests of private items. The transport tests that drove the private `DiscoveryDns` and `txt_lookup` now drive the public TXT lookup and the RFC 6186 mail SRV lookup (four lookups on one connection), so no host stays in src/; the one private test needing canned answers (`run_isp` and a cross-origin redirect) runs on a small client answering canned outputs. No item made public.
2. Naming: `DiscoveryClientStdOptions` becomes `DiscoveryClientOptions`.
3. Split src/client.rs by concern, as io-smtp: client.rs keeps the trait macro, `IO` and `discovery_request_timeout`; client/error.rs `DiscoveryClientError`; client/std.rs `DiscoveryClientStd`; client/connect.rs, behind a new `connect` feature (pimalaya-stream's `std`, not `net`; `std` implies it), the options, `DISCOVERY_READ_TIMEOUT`, `DISCOVERY_DNS_READ_TIMEOUT` and `DISCOVERY_DNS_PROFILE`. Discovery opens no session, so connect.rs holds settings and no `prepare`. No re-export. compose/client.rs stays one file: one concern, the orchestrator, its size the impl of `DiscoveryCompose`.
4. The guard (.github/scripts/check-rust-layout.sh) exits 0: module headers titled, crate-004 import order, crate-010 item order. The crate-internal re-export of coroutine::redirect becomes a `pub(crate) mod`.

Breaking: `client::DiscoveryClientStd` is `client::std::DiscoveryClientStd`, `client::DiscoveryClientError` is `client::error::DiscoveryClientError`, `client::DiscoveryClientStdOptions` is `client::connect::DiscoveryClientOptions`, `client::DISCOVERY_READ_TIMEOUT`, `client::DISCOVERY_DNS_READ_TIMEOUT` and `client::DISCOVERY_DNS_PROFILE` are under `client::connect`. Libraries go to 1.0.0 at the merge, no version bump.
