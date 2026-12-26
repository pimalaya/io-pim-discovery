---
cairn: tasks
change: dns-exchange-deadline
---

# Tasks

- [x] `discovery_request_timeout` (src/client.rs, crate-private) first written with the deadlines of before (the read timeout for every request) and called by both pumps, which stopped setting the host's connect and write timeouts at construction
- [x] Test `a_dns_over_tcp_request_waits_the_dns_timeout` (src/client.rs), over the requests the real coroutines ask (the connect, the write, the read and the close of `discovery_dns_probe` on a `tcp://` resolver; the exchange of the same on an `https://` resolver and of `discovery_auth_probe`), seen failing on those deadlines: `Some(60s)` where `Some(10s)` is expected
- [x] Fix: a network request waits the DNS timeout, or the read timeout without one; an exchange and a redirect decision wait the read timeout
- [x] Test `an_http_connect_waits_the_read_timeout_after_a_dns_lookup` (src/client.rs), on loopback sockets through the real pump of `DiscoveryClientStd`: it passes on the code before (the HTTP half did not regress) and was seen failing, after 3 s, with every request given the DNS deadline
- [x] `DiscoveryCliHost` (src/cli/host.rs) calls the same function with the default deadlines
- [x] Docs: the two constants, the options, `DiscoveryClientStd`, its pump and its `Debug` (which shows the read timeout too), the header of src/cli/host.rs
- [x] CHANGELOG `[Unreleased]`: the sentence saying the DNS-over-TCP connect now waits 60 s rewritten to the deadlines as they are, the same as in 0.15
- [x] Spec folded (coroutine.md, cli.md), log written, the owner line of coroutine-v2 closed

## Notes

- No test opens a socket for the DNS half. A DNS query is a few dozen octets, which the kernel buffers take whatever the peer reads, so a local write never waits; a local connect is refused or accepted at once. Proving the DNS connect deadline on a socket needs a peer dropping the SYN, which is an unroutable address or a firewall rule.
- The two pumps stay two copies of one loop, as before; each now holds the same three lines (the function call and the two setters).
