---
cairn: spec
capability: packaging
status: current
---

# Packaging

io-pim-discovery is an I/O-free discovery library for PIM (email, calendar, contacts) services, shipped as both a `no_std` library and an optional `std` CLI binary. Given an email address or a domain, it finds where a user's mail, calendar or contacts live and how to authenticate.

### Requirement: Layered io-free design
The crate SHALL be layered like the rest of the io-* family. The coroutine layer and the client trait pair sit behind the `client` feature, which every mechanism feature implies and which pulls neither std nor pimalaya-stream. The `connect` feature (implying `client`) adds the connection settings of a client that no runtime changes, pulling pimalaya-stream's `std` but not `net`. The `std` feature (implying `connect`) adds the std client over pimalaya-stream's `NetHost` (`net`), the compose orchestrator and the system resolver lookup. The crate picks no TLS provider: the application enables one on pimalaya-stream. `vendored` forwards weakly to pimalaya-stream. The CLI layer, behind the `cli` feature, exposes discovery as a command-line binary and enables pimalaya-stream's `rustls-ring`.

### Requirement: no_std library, std binary
The library SHALL target `no_std` (only `alloc`). `std` is pulled in only behind the `std` feature (which `cli` implies) and by the `autoconfig` mechanism, whose XML parser is a std crate: no other mechanism SHALL build a dependency with its `std` feature. The DNS library SHALL be pulled only by the mechanisms that look records up (`autoconfig`, `pacc`, `rfc6186` and the features built on it), without its `std` feature, and its version SHALL be pinned exactly for as long as the crate uses its unstable `new` API. The binary is `std`, as usual.

### Requirement: One feature per mechanism
Every discovery mechanism SHALL sit behind its own cargo feature named after its mechanism or RFC (`autoconfig`, `pacc`, `rfc6186`, `rfc6764`, `rfc8620`, `rfc8414`, `rfc9728`). The `coroutine` and `client` modules compile under `client`, the `compose` module only when at least one mechanism feature is on; the `compose::client` orchestrator is further gated on the `std` feature. The `cli` feature turns on the mechanisms the `pim-discovery` binary exposes.

### Requirement: Strict Discovery prefix
Every public item SHALL carry the `Discovery` prefix per the Pimalaya naming guidelines (`DiscoveryComposeClientStd`, `DiscoverySrvReport`, `DiscoveryEndpoint`). The error of a coroutine SHALL mirror its name (`discovery_auth_probe` fails with `DiscoveryAuthProbeError`, `discovery_dav_srv_lookup` with `DiscoveryDavSrvLookupError`), and a variant wrapping it SHALL carry its target and verb (`DiscoveryClientError::AuthProbe`). Only the CLI command types keep their unprefixed names.
