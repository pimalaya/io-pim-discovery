---
cairn: change
id: dns-exchange-deadline
status: landed
created: 2026-12-06
---

# The DNS deadline bounds the whole DNS exchange

Found by the coroutine-v2 audit of 2026-12-06. It closes the owner line the [coroutine-v2](../../coroutine-v2/tasks.md) change left open on the DNS-over-TCP connect.

## Why

Until 0.15 the `tcp` factory of the stream pool gave a DNS-over-TCP exchange 10 s for its connect, its read and its write. On io-free, `DiscoveryClientStd` and `DiscoveryCliHost` set the connect and write timeouts of their `NetHost` once, to the read timeout (60 s), and pimalaya-stream's `NetHost` holds one of each for all its profiles. Only the DNS read kept its 10 s. On a network dropping TCP port 53, the resolver check, which runs before every mechanism, blocked 60 s in place of 10 s.

## What

- A pump already tells a DNS-over-TCP request from an HTTP exchange: a network request asked outside io-http's layer is a DNS-over-TCP one. Before answering each request, it now gives its host the connect and write timeouts of that request: the DNS timeout (`dns_read_timeout`, or the read timeout without one) for a network request, the read timeout for an exchange.
- One function says which timeout a request gets, `discovery_request_timeout` (src/client.rs, crate-private), called by both pumps: `DiscoveryClientStd` and `DiscoveryCliHost`.
- No change in pimalaya-stream: the two setters are plain field writes.
- The options keep their names: `dns_read_timeout` now bounds the connect and the write of a DNS-over-TCP exchange too, as `read_timeout` bounds those of an HTTP exchange.

Capabilities: coroutine, cli.
