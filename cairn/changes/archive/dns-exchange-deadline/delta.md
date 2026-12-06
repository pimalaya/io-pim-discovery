---
cairn: delta
change: dns-exchange-deadline
---

# Delta

## ADDED Requirements

None.

## MODIFIED Requirements

### Requirement: Std client
(coroutine) Under `std`, `DiscoveryClientStd` SHALL implement the trait pair over pimalaya-stream's `NetHost`, io-http's layer answering the HTTP exchanges with one connection per origin, the network requests answered by the host. It SHALL open its DNS-over-TCP connections direct, its HTTP connections with the TLS and the proxy of its options, offer `http/1.1` through ALPN unless the options name protocols, decide each redirect as the coroutine proposes, bound the connect, the write and each read of a DNS-over-TCP exchange by 10 s (`dns_read_timeout`, the read timeout standing for it when the options set none) and the connect, the TLS handshake, each write and each read of an HTTP exchange, a DNS-over-HTTPS lookup included, by 60 s (`read_timeout`) unless the options say otherwise, and, in secure-only mode, refuse every plain `http` exchange before any connection. It SHALL give its host the connect and write deadlines of each request before answering it, so that neither kind of exchange waits the deadline of the other. It SHALL keep its HTTP connections across calls in its layer, one per origin; its DNS-over-TCP connections last one call. Its `Debug` SHALL show the resolver redacted and nothing of the host.

#### Scenario: A secure-only client
- GIVEN a secure-only client
- WHEN a probe asks an `http://` URL
- THEN the exchange fails as an unsupported scheme and no connection is opened

#### Scenario: A silent resolver
- GIVEN a resolver accepting the connection and answering nothing
- WHEN a lookup runs on a client whose DNS read timeout is 200 ms and whose read timeout is 30 s
- THEN it fails with a timeout well within a second

#### Scenario: A silent HTTP server
- GIVEN an HTTP server accepting the connection and answering nothing
- WHEN a probe runs on a client whose read timeout is 200 ms and whose DNS read timeout is 30 s
- THEN it fails well within a second

#### Scenario: The connect and the write of a lookup
- GIVEN a client with its default options
- WHEN a DNS-over-TCP lookup asks its connect, then its write
- THEN each waits 10 s at most, where the exchange of a DNS-over-HTTPS lookup or of a probe waits 60 s

#### Scenario: A TLS handshake after a lookup
- GIVEN a client whose read timeout is 200 ms and whose DNS read timeout is 30 s, which just ran a DNS-over-TCP lookup
- WHEN a probe opens an `https` connection to a server accepting it and answering nothing
- THEN the connect fails with a timeout well within a second

### Requirement: The binary is a host
(cli) The `pim-discovery` binary SHALL run the compose orchestrator on hosts of its own (pimalaya-stream's `NetHost` with io-http's layer), one per mechanism, never on the library's std client, with the std client's default deadlines (10 s for the connect, the write and each read of a DNS-over-TCP exchange, 60 s for the connect, the handshake, each write and each read of an HTTP exchange), and SHALL enable pimalaya-stream's `rustls-ring` provider.

#### Scenario: A silent resolver
- GIVEN a resolver accepting the connection and answering nothing
- WHEN the binary checks it
- THEN it reports the resolver unusable after 10 s, not 60 s

## REMOVED Requirements

None.
