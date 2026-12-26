---
cairn: delta
change: family-rulings-2026-12-07
---

# Delta

## ADDED Requirements

### Requirement: The scripted host
(testing) The scripted host of tests/scripted/mod.rs SHALL answer each request a coroutine asks with the next canned reply of its kind (`Send`, `Decide`, `Read`, `Dns`, `ReadFail`, `ConnectFail`), a connect, a write and a close succeeding on their own unless a failure is scripted, a redirect left to the coroutine's proposal when no decision is next, and keep every request for the test to look at. A canned read larger than the free space of the buffer SHALL be handed over in as many reads as it takes. A run SHALL fail when a reply is never asked.

### Requirement: Tests through the public API live in tests/
(testing) A test going through the public API SHALL live in tests/, grouped by topic into a few test binaries (client, compose, dns, mechanisms, cli); src/ SHALL keep only the unit tests of private items, which never reach the scripted host (one compose test drives a private method through a client answering canned outputs). No item SHALL be made public for a test.

## MODIFIED Requirements

### Requirement: Layered io-free design
(packaging) The crate SHALL be layered like the rest of the io-* family. The coroutine layer and the client trait pair sit behind the `client` feature, which every mechanism feature implies and which pulls neither std nor pimalaya-stream. The `connect` feature (implying `client`) adds the connection settings of a client that no runtime changes, pulling pimalaya-stream's `std` but not `net`. The `std` feature (implying `connect`) adds the std client over pimalaya-stream's `NetHost` (`net`), the compose orchestrator and the system resolver lookup. The crate picks no TLS provider: the application enables one on pimalaya-stream. `vendored` forwards weakly to pimalaya-stream. The CLI layer, behind the `cli` feature, exposes discovery as a command-line binary and enables pimalaya-stream's `rustls-ring`.

### Requirement: Client trait pair
(coroutine) Under the `client` feature, without std and without pimalaya-stream, the crate SHALL offer one blocking `DiscoveryClient` and one async `DiscoveryClientAsync` trait for every mechanism, written once by one macro: an implementor gives `run`, which pumps a coroutine over the `Discovery` vocabulary against its transport, and `resolver`, and inherits one method per coroutine of the mechanisms enabled, each named Target_Verb. The async twin SHALL require `Send` only and return `Send` futures. The client error SHALL give the `HttpSendError` an exchange failed with through its source chain (io-http's walk), and nothing for a failure of discovery's own or a request refused before any byte was sent. The trait docs SHALL say that the host stamps the network profile, that the coroutines read with no deadline of their own and the host bounds each read, that a host hands a 3xx back unchanged and never follows it itself, answering `HttpRedirectDecide` to decide a redirect of the discovery, and that a host resends only a safe request, the POST of a DNS-over-HTTPS lookup lost with a reused connection failing with its network error, sent once. The client module SHALL be split by concern, with no re-export: `client` holds the traits, `IO` and `discovery_request_timeout`; `client::error` the client error; `client::connect` (`connect` feature) the connection settings no runtime changes, `DiscoveryClientOptions` (named after no runtime, since a client on another runtime takes pimalaya-stream's `Tls` and `Proxy` too), the default deadlines and the DNS profile; `client::std` (`std` feature) the std client.

## REMOVED Requirements

None.
