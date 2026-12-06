---
cairn: delta
change: coroutine-v2
---

# Delta

## ADDED Requirements

### Requirement: Client trait pair
(coroutine) Under the `client` feature, without std and without pimalaya-stream, the crate SHALL offer one blocking `DiscoveryClient` and one async `DiscoveryClientAsync` trait for every mechanism, written once by one macro: an implementor gives `run`, which pumps a coroutine over the `Discovery` vocabulary against its transport, and `resolver`, and inherits one method per coroutine of the mechanisms enabled, each named Target_Verb. The async twin SHALL require `Send` only and return `Send` futures. The client error SHALL give the `HttpSendError` an exchange failed with through its source chain (io-http's walk), and nothing for a failure of discovery's own or a request refused before any byte was sent. The trait docs SHALL say that the host stamps the network profile, that the coroutines read with no deadline of their own and the host bounds each read, and that a host hands a 3xx back unchanged and never follows it itself, answering `HttpRedirectDecide` to decide a redirect of the discovery.

#### Scenario: An application host
- GIVEN an application implementing `run` and `resolver` over its own transport
- WHEN it calls `mail_srv_lookup`
- THEN the four lookups run through its `run`

### Requirement: Std client
(coroutine) Under `std`, `DiscoveryClientStd` SHALL implement the trait pair over pimalaya-stream's `NetHost`, io-http's layer answering the HTTP exchanges with one connection per origin, the network requests answered by the host. It SHALL open its DNS-over-TCP connections direct, its HTTP connections with the TLS and the proxy of its options, offer `http/1.1` through ALPN unless the options name protocols, decide each redirect as the coroutine proposes, bound each DNS-over-TCP read by 10 s (`dns_read_timeout`) and each other read, every connect (the DNS-over-TCP ones included), TLS handshake and write by 60 s (`read_timeout`) unless the options say otherwise, and, in secure-only mode, refuse every plain `http` exchange before any connection. It SHALL keep its HTTP connections across calls in its layer, one per origin; its DNS-over-TCP connections last one call. Its `Debug` SHALL show the resolver redacted and nothing of the host.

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

### Requirement: DNS connections per coroutine
(coroutine) A coroutine making several DNS lookups against a `tcp://` resolver SHALL keep one connection for all of them, opened at the first and closed when the coroutine ends, whatever its outcome. A lookup on a kept connection lost before its answer, the read timing out or interrupted apart, SHALL be asked once more on a new connection. A kept connection holding bytes past the last answer, or its end, SHALL be closed before the next question, and a connection whose exchange failed SHALL be closed. A DNS-over-HTTPS lookup rides the host's HTTP connection: a POST lost on a reused connection is not sent again by io-http's layer, which resends idempotent methods only, and fails the lookup.

#### Scenario: Bytes past an answer
- GIVEN a resolver sending a second message after the answer to the first question
- WHEN the coroutine asks its second question
- THEN it asks it on a new connection and gets that connection's answer

### Requirement: DNS answers matched to their questions
(coroutine) Each DNS question over TCP SHALL carry an id no earlier question of its coroutine carried (a counter from 1, no randomness: the ids only tell the questions of one connection apart); an RFC 8484 question SHALL carry id 0 (RFC 8484 §4.1). A response SHALL answer a question only when it carries its id, the QR bit, and its question section (the name compared without regard to case); a failure response leaving its question section out answers with its code. Any other response SHALL fail the lookup and close the connection. The TXT, SRV and MX lookups SHALL read only the answer records owned by the name asked, or by a target of the CNAME chain the answer section carries from it.

#### Scenario: A late answer on a kept connection
- GIVEN a resolver sending, in place of the answer to the second question, a message answering the first
- WHEN the coroutine reads it
- THEN the second lookup fails, the connection is closed, and the message is not read as an answer

### Requirement: The binary is a host
(cli) The `pim-discovery` binary SHALL run the compose orchestrator on hosts of its own (pimalaya-stream's `NetHost` with io-http's layer), one per mechanism, never on the library's std client, with the std client's default deadlines (10 s for a DNS-over-TCP read, 60 s for any other read, connect, handshake and write), and SHALL enable pimalaya-stream's `rustls-ring` provider.

#### Scenario: A silent resolver
- GIVEN a resolver accepting the connection and answering nothing
- WHEN the binary checks it
- THEN it reports the resolver unusable after 10 s, not 60 s

### Requirement: URLs printed redacted
(coroutine) Every URL an error's message or `Debug`, a result's `Debug`, or a log line, prints SHALL go through io-http's `HttpUrlLog`. A config's `Debug` SHALL show its username redacted, and the compose orchestrator SHALL log its result as a count and the hosts of the endpoints.

## MODIFIED Requirements

### Requirement: Config trust
(compose) Every config SHALL carry a `trust` telling what vouches that it belongs to the address's domain: `rule` when a fixed provider rule matched the domain itself; `domain` when the domain answered over TLS under its own name (PACC, the autoconfig ISP main and fallback URLs, an RFC 6764 or RFC 8620 resolution whose origin is the domain); `thirdParty` when a fixed third party answered over TLS (the ISPDB entry of the domain); `unauthenticated` when a DNS answer named the host or an exchange ran in clear (a provider matched through MX records, the alias fallback of the ISP main URL, the mailconf target, the MX provider's autoconfig, RFC 6186 SRV records, an RFC 6764 or RFC 8620 resolution whose origin an SRV record named). An autoconfig or PACC document SHALL keep the trust of the URL asked only when it came from that URL's origin over TLS: one a host fetched over a redirect it decided to follow to another origin (scheme, host or port), or through a hop in clear, SHALL be `unauthenticated`. A config read without the field SHALL count as `unauthenticated`. Discovery SHALL NOT check an `unauthenticated` endpoint against the domain nor ask for a confirmation: that duty (RFC 6186 §6) is the consumer's, before any credential is sent.

#### Scenario: An aliased autoconfig
- GIVEN a domain whose `autoconfig.<domain>` is an alias of a provider's host serving a certificate for its own name
- WHEN email discovery runs
- THEN the configs are tagged `IspMain` with `trust` `unauthenticated`, where a document served by `autoconfig.<domain>` itself is `domain`

#### Scenario: An autoconfig redirected to another origin
- GIVEN an ISP main URL redirecting to `https://evil.example/config.xml`, and a host deciding to follow
- WHEN the orchestrator reads the document
- THEN its configs are `unauthenticated`, where a redirect within `autoconfig.<domain>`'s origin keeps `domain`

### Requirement: RFC 6764 DAV
(mechanisms) The `rfc6764` mechanism SHALL resolve CalDAV and CardDAV context paths for a domain through the RFC 6764 well-known and SRV/TXT discovery, yielding one config per DAV service. Each candidate, in order the TXT `path`, the `.well-known` redirect target and the origin, SHALL be validated before it is returned by an unauthenticated `PROPFIND` (`Depth: 0`, following redirects): it qualifies only when the terminal response is a `207 Multi-Status` or a `401` carrying a `WWW-Authenticate` challenge. The `.well-known` candidate additionally requires the probe to have been redirected. When no candidate qualifies, the mechanism SHALL yield no config. A failed TXT lookup, or a `path` that is not an absolute path (one starting with a single `/`, not `//` nor `/\`), SHALL count as no `path`, so that the TXT record never leads to another origin nor out of TLS. The resolution SHALL tell whether an SRV record named the origin or the domain itself was probed.

#### Scenario: A TXT path naming another origin
- GIVEN a secure-only resolve whose TXT record holds `path=http://evil.example/dav/`
- WHEN the resolve runs
- THEN no request goes to `evil.example` and the well-known URI of the TLS origin is probed

### Requirement: I/O-free state machines
(coroutine) Each mechanism SHALL be an `async fn` taking an io-free `Io` token first, bounded by the requests it asks, never by a concrete vocabulary: a DNS lookup io-free's network requests (connect, read, write, close) and io-http's `HttpSend` (`DiscoveryDnsIo`), an HTTP probe `HttpSend` and `HttpRedirectDecide` (`DiscoveryHttpIo`). The `Discovery` vocabulary SHALL hold them all. The coroutine SHALL perform no I/O itself, asking its connections and exchanges with the default network profile and its reads with no deadline.

### Requirement: Shared DNS transport
(coroutine) DNS-backed mechanisms SHALL share one transport, picked from the resolver URL scheme: DNS over TCP for `tcp://host:port`, its RFC 1035 length prefix written with the query and the answer read to exactly that length, any byte past it left unread; RFC 8484 DNS over HTTPS for `http` and `https`, one POST asked as `HttpSend`, any non-2xx status (a redirect included) failing the lookup. A resolver URL of another scheme, or a `tcp` one without a port, SHALL fail before any request. Query names are made absolute (trailing dot) and an internationalized name is turned into its A-label form before parsing, since the `domain` parser rejects relative names and non-ASCII labels. A response whose code is neither `NOERROR` nor `NXDOMAIN` SHALL fail the lookup with that code instead of reading as an empty answer; the resolver probe alone returns it as its result, and reads a refused, timed-out or closed connection as no answer. A response not answering its question fails the lookup (DNS answers matched to their questions).

### Requirement: Redirects stay on HTTP and never leave TLS
(coroutine) A redirect belonging to the discovery SHALL ask io-http's `HttpRedirectDecide` through `http_redirect_follow`, proposing `FollowWithoutAuth` on the redirect walks (the RFC 6764 well-known probe and context check, the RFC 8620 well-known probe, the scheme probe) whatever the target's origin, and `Stop` on the autoconfig and PACC documents and the RFC 8414 and RFC 9728 metadata, and SHALL follow as the host decides. Whatever the host decides, a probe SHALL follow five redirects at most, and SHALL NOT ask about a redirect to a scheme other than `https` and `http`, nor from `https` to `http`: such a redirect, or one past the bound, SHALL end a walk without a result and fail a document or metadata fetch with its redirect error. A walk's result SHALL carry the URL its chain ended at. Only a 301, 302, 303, 307 or 308 whose `Location` resolves is a redirect.

#### Scenario: A redirect to a raw TCP URL
- GIVEN a probed server answering `Location: tcp://10.0.0.5:6379/`
- WHEN the walk reads it
- THEN the host is asked nothing, no request is written to that URL and the walk ends without a result

#### Scenario: A metadata document relocated
- GIVEN an RFC 8414 metadata URL answering 307 to another `https` URL
- WHEN the host leaves the decision to io-http's layer
- THEN `Stop` is proposed and the fetch fails with its redirect error; a host deciding to follow gets the document of the target, still checked against the issuer asked

### Requirement: Layered io-free design
(packaging) The crate SHALL be layered like the rest of the io-* family. The coroutine layer and the client trait pair sit behind the `client` feature, which every mechanism feature implies and which pulls neither std nor pimalaya-stream. The `std` feature (implying `client`) adds the std client over pimalaya-stream's `NetHost` (`net`), the compose orchestrator and the system resolver lookup. The crate picks no TLS provider: the application enables one on pimalaya-stream. `vendored` forwards weakly to pimalaya-stream. The CLI layer, behind the `cli` feature, exposes discovery as a command-line binary and enables pimalaya-stream's `rustls-ring`.

### Requirement: no_std library, std binary
(packaging) The library SHALL target `no_std` (only `alloc`). `std` is pulled in only behind the `std` feature (which `cli` implies) and by the `autoconfig` mechanism, whose XML parser is a std crate: no other mechanism SHALL build a dependency with its `std` feature. The DNS library SHALL be pulled only by the mechanisms that look records up (`autoconfig`, `pacc`, `rfc6186` and the features built on it), without its `std` feature, and its version SHALL be pinned exactly for as long as the crate uses its unstable `new` API. The binary is `std`, as usual.

### Requirement: One feature per mechanism
(packaging) Every discovery mechanism SHALL sit behind its own cargo feature named after its mechanism or RFC (`autoconfig`, `pacc`, `rfc6186`, `rfc6764`, `rfc8620`, `rfc8414`, `rfc9728`). The `coroutine` and `client` modules compile under `client`, the `compose` module only when at least one mechanism feature is on; the `compose::client` orchestrator is further gated on the `std` feature. The `cli` feature turns on the mechanisms the `pim-discovery` binary exposes.

### Requirement: Composition entry points
(compose) The orchestrator SHALL run each mechanism on a client of its own, built by a function it is given with the resolver those clients ask, over any implementation of the client trait pair (`DiscoveryCompose`), `DiscoveryComposeClientStd` being the one over the std client; it builds no client until a mechanism runs. It SHALL expose `compose_all` (every reachable config), `compose_first` (the first mechanism, in priority order, that yields one), and `compose_raw` (per-mechanism output without merging). Each mechanism is also reachable directly (`autoconfig`, `srv`, `pacc`, `dav`, `jmap`, `auth`, `oauth_server`, `oauth_resource`).

### Requirement: Secure-only discovery
(compose) The client SHALL offer a secure-only mode (`--secure-only` on the CLI), off by default. In it, no request SHALL go over plain HTTP (autoconfig's `http://` URLs, a mailconf target, an advertised `http://` DAV origin or a redirect to `http://`), the clients the orchestrator builds SHALL refuse a plain `http` exchange at their transport, RFC 6764 SHALL NOT build an `http://` origin, and no config whose endpoint is unencrypted (`plain` security or an `http://` URL) SHALL be returned. STARTTLS endpoints SHALL be kept. DNS lookups SHALL still go to the configured resolver, plain TCP or RFC 8484 over `https`; a plain `http://` resolver SHALL be refused with an error before any request.

#### Scenario: A plain autoconfig is not fetched
- GIVEN a domain serving its autoconfig over `http://` only
- WHEN discovery runs with `--secure-only`
- THEN no request is made to the `http://` URL and no config comes from it

## REMOVED Requirements

### Requirement: Yields carry their endpoint
(coroutine) Removed: a coroutine asks typed requests, an exchange naming its URL and a connection its endpoint, and the host routes each by its handle or its origin; no yield carries a URL to route bytes by.

### Requirement: Std clients over a stream pool
(coroutine) Removed: the stream pool and its factories are gone. HTTP connections are io-http's layer's, one per origin; DNS connections are the coroutine's (DNS connections per coroutine); the deadlines are the std client's (Std client): a DNS-over-TCP read keeps the `tcp` factory's ten seconds, any other read, connect and write waits 60 s as across the family. The DNS-over-TCP connect now waits 60 s where the `tcp` factory waited ten seconds: pimalaya-stream's `NetHost` has one connect timeout for every profile, so a per-profile one needs a change there (known difference, left to the owner).
