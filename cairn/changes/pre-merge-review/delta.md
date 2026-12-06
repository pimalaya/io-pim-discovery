---
cairn: delta
change: pre-merge-review
---

## ADDED Requirements

### Requirement: An error message says its own level once
Every error SHALL be written by hand, with its own `Display` and `Error`, and no derive crate. A `Display` SHALL never print the error it wraps, which `source()` alone returns, so that a chain walked through `source()` says each level once; a variant holding only a cause opaque to the caller (a DNS response that does not parse, a resolver's failure reason) MAY print it. A variant wrapping a step's error (every `DiscoveryClientError` variant, the step variants of `DiscoveryDavResolveError` and `DiscoveryJmapResolveError`, the HTTP and DNS variants of the autoconfig, mailconf and PACC errors, the parse variant of the metadata errors) SHALL be transparent: it shows its inner error's message and hands on its inner error's source, so that `http_send_error` still finds the exchange's error.

#### Scenario: A lost SRV lookup
- GIVEN the `_imap._tcp` lookup failing because the resolver closed the stream
- WHEN its chain is walked through `source()`
- THEN it reads "DNS SRV lookup for `_imap._tcp` failed", then "DNS SRV stream reached EOF before a full response", the first not repeating the second

## MODIFIED Requirements

### Requirement: Client trait pair
Under the `client` feature, without std and without pimalaya-stream, the crate SHALL offer one blocking `DiscoveryClient` and one async `DiscoveryClientAsync` trait for every mechanism, written once by one macro: an implementor gives `run`, which pumps a coroutine over the `Discovery` vocabulary against its transport, and `resolver`, and inherits one method per coroutine of the mechanisms enabled, each named Target_Verb. The async twin SHALL require `Send` only and return `Send` futures. The client error SHALL give the `HttpSendError` an exchange failed with through its source chain (io-http's walk), and nothing for a failure of discovery's own or a request refused before any byte was sent. The trait docs SHALL say that the host stamps the network profile, that the coroutines read with no deadline of their own and the host bounds each read, that a host hands a 3xx back unchanged and never follows it itself, answering `HttpRedirectDecide` to decide a redirect of the discovery, and that a host resends only a safe request, the POST of a DNS-over-HTTPS lookup lost with a reused connection failing with its network error, sent once.

#### Scenario: An application host
- GIVEN an application implementing `run` and `resolver` over its own transport
- WHEN it calls `mail_srv_lookup`
- THEN the four lookups run through its `run`

### Requirement: DNS connections per coroutine
A coroutine making several DNS lookups against a `tcp://` resolver SHALL keep one connection for all of them, opened at the first and closed when the coroutine ends, whatever its outcome. A lookup on a kept connection lost before its answer, the read timing out or interrupted apart, SHALL be asked once more on a new connection. A kept connection holding bytes past the last answer, or its end, SHALL be closed before the next question, and a connection whose exchange failed SHALL be closed. A DNS-over-HTTPS lookup rides the host's HTTP connection: a POST lost on a reused connection is not sent again by io-http's layer, which resends safe methods only, and fails the lookup with its network error.

#### Scenario: Bytes past an answer
- GIVEN a resolver sending a second message after the answer to the first question
- WHEN the coroutine asks its second question
- THEN it asks it on a new connection and gets that connection's answer

### Requirement: Strict Discovery prefix
Every public item SHALL carry the `Discovery` prefix per the Pimalaya naming guidelines (`DiscoveryComposeClientStd`, `DiscoverySrvReport`, `DiscoveryEndpoint`). The error of a coroutine SHALL mirror its name (`discovery_auth_probe` fails with `DiscoveryAuthProbeError`, `discovery_dav_srv_lookup` with `DiscoveryDavSrvLookupError`), and a variant wrapping it SHALL carry its target and verb (`DiscoveryClientError::AuthProbe`). Only the CLI command types keep their unprefixed names.
## REMOVED Requirements
