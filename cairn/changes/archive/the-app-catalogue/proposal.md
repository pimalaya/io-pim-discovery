---
cairn: change
id: the-app-catalogue
status: landed
created: 2026-12-09
---

# The app catalogue

## Why

io-free's app catalogue (io-free cairn/changes/the-app-catalogue, phase 4) takes the clients out of the protocol libraries: an application declares its modules once with `app!`, and a library extends io-free's runners with its commands instead of shipping a client building its own host. io-pim-discovery still shipped `DiscoveryClientStd` (pimalaya-stream's `NetHost`, its TLS and proxy options, a hand-written pump), the `DiscoveryClient` trait pair an application implemented `run` of, and the CLI's own pump (`DiscoveryCliHost`), all on io-free's old paths.

## What

- Port onto io-free master: request paths by concern (`net::connect`), named `*Params`.
- Remove `client::std` (`DiscoveryClientStd`), `client::connect` (`DiscoveryClientOptions`, `DISCOVERY_READ_TIMEOUT`, `DISCOVERY_DNS_PROFILE`), the trait pair, `discovery_request_timeout`, `DiscoveryClientError::Transport`, the `connect` feature and the pimalaya-stream dependency.
- Generate `DiscoveryRun` and `DiscoveryRunAsync` with `run_traits!`, bounded by `NetIo`, one command per method of the old trait pair, prefixed `discovery_`, each lent a `DiscoverySession`: the resolver, the secure-only mode, the profile of the exchanges and that of the DNS-over-TCP connections, the DNS read deadline, the redirect policy and io-http's layer. A command runs its coroutine over a private vocabulary inside a layer: exchanges through the session's io-http layer, redirects by the session's policy, the DNS-over-TCP requests forwarded to the catalogue with the DNS profile and deadline stamped. No lost flag: discovery keeps no stateful session (io-http's layer reopens a connection left out of step, the DNS connections last one command).
- The compose orchestrator takes a `DiscoveryComposeRunners` (an application's handle to its configuration, building an `App` and a session per command on each thread) in place of a client function.
- The CLI runs on a catalogue of its own (io-free-hosts' net and env modules, `DiscoveryCliRunners`).
- Tests on test catalogues: a fake network module (tests/scripted/net.rs) for the commands and the orchestrator, io-free-hosts' modules over loopback servers for the CLI and the private passes of the orchestrator.

## UDP DNS

The library speaks no DNS over UDP, and never did: a lookup goes over TCP (`tcp://host:port`, RFC 1035 length framing) or over HTTPS (RFC 8484), the resolver URL picking the transport, and a `udp://` resolver is refused before any request. io-free-hosts' `net::std` refusing `NetWait` therefore costs nothing here; nothing is ported to datagrams.

## What is lost

io-free-hosts' `NetView` holds one connect and one write deadline for every profile, where the std client gave each request its own (10 s for a DNS-over-TCP exchange, 60 s for an HTTP one). The DNS read keeps its own deadline (the session's `dns_read_timeout`, stamped on each read); the connect and the writes wait what the catalogue says. The CLI picks the DNS deadline (10 s) as its connect deadline, so that the resolver check fails within 10 s on a network dropping TCP port 53 as before, an HTTP connect and its TLS handshake waiting 10 s too. Per-profile deadlines in io-free-hosts would restore the old split.
