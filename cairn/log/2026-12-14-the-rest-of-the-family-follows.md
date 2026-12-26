---
cairn: log
change: the-rest-of-the-family-follows
landed: 2026-12-14
---

# The rest of the family follows

io-pim-discovery follows io-free's change the-core-knows-no-request (rulings of 2026-12-13), as io-imap, io-jmap and io-gmail did on 2026-12-13 and io-gcal on 2026-12-14: io-free keeps the coroutine machinery and defines no request, the network requests moving to io-net and the std hosts out of io-free-hosts into one crate per domain. io-free's change the-rest-of-the-family-follows moves the libraries the applications still in production need; the Android bridge needs this one. Nothing io-pim-discovery or its binary does changes; the paths it names moved.

The `Discovery` vocabulary embeds io-net's network group (`Net(group io_net::net_group)`) in place of io-free's, the command layer's private vocabulary takes `NetConnect`, `NetRead`, `NetWrite` and `NetClose` from io-net, and `DiscoveryDnsIo`, `DiscoveryRun` and `DiscoveryRunAsync` are bound by io-net's requests and `io_net::NetIo`. The DNS-over-TCP exchange (src/shared/dns.rs) asks its connect, write, read and close through `io_net::NetAsk` and takes `Handle` from `io_free::buffer`. `DiscoverySession::profile` and `dns_profile` are `io_net::connect::NetProfile`s, and the network errors (`DiscoveryDnsExchangeError::Net`, `DiscoveryDnsProbeError::NoAnswer`, those reaching a caller through io-http's `HttpSendError`) are `io_net::NetError`s.

The `client` feature pulls io-net beside io-free. `cli` enables io-net-std with its `rustls-ring` provider and io-env-std in place of io-free-hosts' `std`, `env` and `rustls-ring`, and `vendored` forwards weakly to io-net-std. The CLI's catalogue (src/cli/host.rs) and the orchestrator's private loopback passes (src/compose/client.rs) name `net: io_net_std;` and `env: io_env_std;`, and take `NetView`, `NetProfileView`, `NetProxy` and `Tls` from io-net-std; so do the binary, examples/autoconfig_mx.rs, examples/pacc_client.rs, the client module's doctest and tests/cli.rs. The dev-dependency on io-free-hosts (`std`, `env`, `rustls-ring`) is replaced by io-net-std (`rustls-ring`) and io-env-std. Each new crate is pinned by git in `[patch.crates-io]` as io-free is, io-env with them since io-net-std takes it.

The fake network (tests/scripted/net.rs) and the scripted host (tests/scripted/mod.rs) take `Handle` from `io_free::buffer`, the network requests and `NetSlot` from `io_net`, and answer reads through `io_net::NetAnswer::filled`. The pump now forgets a stream's buffer as it hands its close out, so neither removes it by hand. tests/client.rs, tests/dns.rs and tests/compose.rs take `NetError`, `NetEndpoint`, `NetConnectTo` and `NetProfile` from io-net.

Tests: unchanged on the 14 feature sets run: 123 passed with all features (16 unit, 3 cli, 11 client, 25 compose, 18 dns, 49 mechanisms, 1 doctest), the same with `cli` alone and with `cli` and `vendored`; none with the defaults, with none, with `client` alone or with `std` alone; 43 with `autoconfig` alone, 35 with `pacc`, 36 with `rfc6186`, 57 with `rfc6764`, 7 with `rfc8414`, 50 with `rfc8620`, 12 with `rfc9728`.

Capabilities moved: coroutine, packaging, cli, testing (paths only).
