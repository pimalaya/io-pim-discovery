---
cairn: log
change: dns-exchange-deadline
landed: 2026-12-06
---

# The DNS deadline bounds the whole DNS exchange

The coroutine-v2 audit of 2026-12-06 found a regression against 0.15: the connect and the write of a DNS-over-TCP exchange waited the read timeout (60 s) where the `tcp` factory of the stream pool gave them 10 s, since `DiscoveryClientStd` and `DiscoveryCliHost` set the connect and write timeouts of their `NetHost` once, and pimalaya-stream's `NetHost` holds one of each for all its profiles. On a network dropping TCP port 53, the resolver check, which runs before every mechanism, blocked 60 s.

Both pumps now give their host the connect and write timeouts of each request before answering it. `discovery_request_timeout` (src/client.rs, crate-private) says which: a network request, which outside io-http's layer is a DNS-over-TCP one, waits the DNS timeout (`dns_read_timeout`, or the read timeout without one); an exchange, a DNS-over-HTTPS lookup included, waits the read timeout. The hosts no longer set those two timeouts at construction. `DiscoveryClientStd` keeps its read timeout beside its DNS one, and its `Debug` shows both. Nothing changed in pimalaya-stream, whose two setters are plain field writes; this closes the owner line the coroutine-v2 change left open on the DNS-over-TCP connect.

The CHANGELOG gets no entry of its own: the regression never left `[Unreleased]`, whose sentence on the 60 s connect now states the deadlines as they are, those of 0.15.

Capabilities moved: coroutine ("Std client" names the deadlines of each kind of exchange and the per-request rule, two scenarios added), cli ("The binary is a host" names the same deadlines).

Verified by tests: `a_dns_over_tcp_request_waits_the_dns_timeout`, seen failing with the deadlines of before (`Some(60s)` for the connect of a lookup); `an_http_connect_waits_the_read_timeout_after_a_dns_lookup`, on loopback sockets through the real pump, seen failing when every request is given the DNS deadline. No socket test covers the DNS half: a local connect never waits and a DNS query fits the kernel buffers, so neither the connect nor the write can be made to wait without an unroutable address.
