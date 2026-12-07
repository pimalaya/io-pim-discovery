---
cairn: log
change: request-timeout-public
landed: 2026-12-07
---

# The request deadline rule is public

`client::discovery_request_timeout` is public and builds under `client` alone, no longer only under `std` for the std client and the CLI host. A host of its own (the Linux app's, which restated the rule) now gives each request the connect and write deadline the std client gives it: the DNS deadline for a network request, a DNS-over-TCP lookup outside io-http's layer, the HTTP deadline for any other. Trivial and additive, so no change folder.

Capabilities moved: [coroutine](../spec/coroutine.md), the std client requirement names the function.
