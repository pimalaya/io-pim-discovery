---
cairn: spec
capability: coroutine
status: current
---

# Coroutine contract

Every mechanism is an I/O-free coroutine, an io-free `async fn` asking typed requests of its host: io-free's network requests for DNS over TCP, io-http's `HttpSend` and `HttpRedirectDecide` for HTTP. The shared module holds the DNS and HTTP plumbing the mechanisms have in common; the client module holds the trait pair a host implements and the std client.

### Requirement: I/O-free state machines
Each mechanism SHALL be an `async fn` taking an io-free `Io` token first, bounded by the requests it asks, never by a concrete vocabulary: a DNS lookup io-free's network requests (connect, read, write, close) and io-http's `HttpSend` (`DiscoveryDnsIo`), an HTTP probe `HttpSend` and `HttpRedirectDecide` (`DiscoveryHttpIo`). The `Discovery` vocabulary SHALL hold them all. The coroutine SHALL perform no I/O itself, asking its connections and exchanges with the default network profile and its reads with no deadline.

### Requirement: Shared DNS transport
DNS-backed mechanisms SHALL share one transport, picked from the resolver URL scheme: DNS over TCP for `tcp://host:port`, its RFC 1035 length prefix written with the query and the answer read to exactly that length, any byte past it left unread; RFC 8484 DNS over HTTPS for `http` and `https`, one POST asked as `HttpSend`, any non-2xx status (a redirect included) failing the lookup. A resolver URL of another scheme, or a `tcp` one without a port, SHALL fail before any request. Query names are made absolute (trailing dot) and an internationalized name is turned into its A-label form before parsing, since the `domain` parser rejects relative names and non-ASCII labels. A response whose code is neither `NOERROR` nor `NXDOMAIN` SHALL fail the lookup with that code instead of reading as an empty answer; the resolver probe alone returns it as its result, and reads a refused, timed-out or closed connection as no answer. A response not answering its question fails the lookup (DNS answers matched to their questions).

### Requirement: Redirects stay on HTTP and never leave TLS
A redirect belonging to the discovery SHALL ask io-http's `HttpRedirectDecide` through `http_redirect_follow`, proposing `FollowWithoutAuth` on the redirect walks (the RFC 6764 well-known probe and context check, the RFC 8620 well-known probe, the scheme probe) whatever the target's origin, and `Stop` on the autoconfig and PACC documents and the RFC 8414 and RFC 9728 metadata, and SHALL follow as the host decides. Whatever the host decides, a probe SHALL follow five redirects at most, and SHALL NOT ask about a redirect to a scheme other than `https` and `http`, nor from `https` to `http`: such a redirect, or one past the bound, SHALL end a walk without a result and fail a document or metadata fetch with its redirect error. A walk's result SHALL carry the URL its chain ended at. Only a 301, 302, 303, 307 or 308 whose `Location` resolves is a redirect.

#### Scenario: A redirect to a raw TCP URL
- GIVEN a probed server answering `Location: tcp://10.0.0.5:6379/`
- WHEN the walk reads it
- THEN the host is asked nothing, no request is written to that URL and the walk ends without a result

#### Scenario: A metadata document relocated
- GIVEN an RFC 8414 metadata URL answering 307 to another `https` URL
- WHEN the host leaves the decision to io-http's layer
- THEN `Stop` is proposed and the fetch fails with its redirect error; a host deciding to follow gets the document of the target, still checked against the issuer asked

### Requirement: Client trait pair
Under the `client` feature, without std and without pimalaya-stream, the crate SHALL offer one blocking `DiscoveryClient` and one async `DiscoveryClientAsync` trait for every mechanism, written once by one macro: an implementor gives `run`, which pumps a coroutine over the `Discovery` vocabulary against its transport, and `resolver`, and inherits one method per coroutine of the mechanisms enabled, each named Target_Verb. The async twin SHALL require `Send` only and return `Send` futures. The client error SHALL give the `HttpSendError` an exchange failed with through its source chain (io-http's walk), and nothing for a failure of discovery's own or a request refused before any byte was sent. The trait docs SHALL say that the host stamps the network profile, that the coroutines read with no deadline of their own and the host bounds each read, that a host hands a 3xx back unchanged and never follows it itself, answering `HttpRedirectDecide` to decide a redirect of the discovery, and that a host resends only a safe request, the POST of a DNS-over-HTTPS lookup lost with a reused connection failing with its network error, sent once. The client module SHALL be split by concern, with no re-export: `client` holds the traits, `IO` and `discovery_request_timeout`; `client::error` the client error; `client::connect` (`connect` feature) the connection settings no runtime changes, `DiscoveryClientOptions` (named after no runtime, since a client on another runtime takes pimalaya-stream's `Tls` and `Proxy` too), the default deadlines and the DNS profile; `client::std` (`std` feature) the std client.

#### Scenario: An application host
- GIVEN an application implementing `run` and `resolver` over its own transport
- WHEN it calls `mail_srv_lookup`
- THEN the four lookups run through its `run`

### Requirement: Std client
Under `std`, `DiscoveryClientStd` SHALL implement the trait pair over pimalaya-stream's `NetHost`, io-http's layer answering the HTTP exchanges with one connection per origin, the network requests answered by the host. It SHALL open its DNS-over-TCP connections direct, its HTTP connections with the TLS and the proxy of its options, offer `http/1.1` through ALPN unless the options name protocols, decide each redirect as the coroutine proposes, bound the connect, the write and each read of a DNS-over-TCP exchange by 10 s (`dns_read_timeout`, the read timeout standing for it when the options set none) and the connect, the TLS handshake, each write and each read of an HTTP exchange, a DNS-over-HTTPS lookup included, by 60 s (`read_timeout`) unless the options say otherwise, and, in secure-only mode, refuse every plain `http` exchange before any connection. It SHALL give its host the connect and write deadlines of each request before answering it, so that neither kind of exchange waits the deadline of the other, the choice `discovery_request_timeout` makes, public under `client` for any host to make it the same way. It SHALL keep its HTTP connections across calls in its layer, one per origin; its DNS-over-TCP connections last one call. Its `Debug` SHALL show the resolver redacted and nothing of the host.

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

### Requirement: DNS connections per coroutine
A coroutine making several DNS lookups against a `tcp://` resolver SHALL keep one connection for all of them, opened at the first and closed when the coroutine ends, whatever its outcome. A lookup on a kept connection lost before its answer, the read timing out or interrupted apart, SHALL be asked once more on a new connection. A kept connection holding bytes past the last answer, or its end, SHALL be closed before the next question, and a connection whose exchange failed SHALL be closed. A DNS-over-HTTPS lookup rides the host's HTTP connection: a POST lost on a reused connection is not sent again by io-http's layer, which resends safe methods only, and fails the lookup with its network error.

#### Scenario: Bytes past an answer
- GIVEN a resolver sending a second message after the answer to the first question
- WHEN the coroutine asks its second question
- THEN it asks it on a new connection and gets that connection's answer

### Requirement: DNS answers matched to their questions
Each DNS question over TCP SHALL carry an id no earlier question of its coroutine carried (a counter from 1, no randomness: the ids only tell the questions of one connection apart); an RFC 8484 question SHALL carry id 0 (RFC 8484 §4.1). A response SHALL answer a question only when it carries its id, the QR bit, and its question section (the name compared without regard to case); a failure response leaving its question section out answers with its code. Any other response SHALL fail the lookup and close the connection. The TXT, SRV and MX lookups SHALL read only the answer records owned by the name asked, or by a target of the CNAME chain the answer section carries from it.

#### Scenario: A late answer on a kept connection
- GIVEN a resolver sending, in place of the answer to the second question, a message answering the first
- WHEN the coroutine reads it
- THEN the second lookup fails, the connection is closed, and the message is not read as an answer

### Requirement: URLs printed redacted
Every URL an error's message or `Debug`, a result's `Debug`, or a log line, prints SHALL go through io-http's `HttpUrlLog`. A config's `Debug` SHALL show its username redacted, and the compose orchestrator SHALL log its result as a count and the hosts of the endpoints.

### Requirement: An error message says its own level once
Every error SHALL be written by hand, with its own `Display` and `Error`, and no derive crate. A `Display` SHALL never print the error it wraps, which `source()` alone returns, so that a chain walked through `source()` says each level once; a variant holding only a cause opaque to the caller (a DNS response that does not parse, a resolver's response code) MAY print it. A variant wrapping a step's error (every `DiscoveryClientError` variant, the step variants of `DiscoveryDavResolveError` and `DiscoveryJmapResolveError`, the HTTP and DNS variants of the autoconfig, mailconf and PACC errors, the parse variant of the metadata errors) SHALL be transparent: it shows its inner error's message and hands on its inner error's source, so that `http_send_error` still finds the exchange's error.

#### Scenario: A lost SRV lookup
- GIVEN the `_imap._tcp` lookup failing because the resolver closed the stream
- WHEN its chain is walked through `source()`
- THEN it reads "DNS SRV lookup for `_imap._tcp` failed", then "DNS SRV stream reached EOF before a full response", the first not repeating the second
