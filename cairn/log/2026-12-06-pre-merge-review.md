---
cairn: log
change: pre-merge-review
landed: 2026-12-06
---

# Pre-merge review fixes

The coherence review of 2026-12-06 found io-pim-discovery deriving its errors with thiserror and eleven variants printing the cause they also returned as `source()`, so a failed SRV lookup read its DNS cause twice. Every error is now written by hand (GUIDELINES crate-008) and says its own level only (crate-009); the variants wrapping a step's error stay transparent, as `DiscoveryClientError::http_send_error` relies on.

The errors of the coroutines the port renamed now follow them (`DiscoveryAuthProbeError`, `DiscoveryDavSrvLookupError`, `DiscoveryDavTxtLookupError`, `DiscoveryDavWellKnownProbeError`, `DiscoveryMailSrvLookupError`), and so do the variants wrapping them. The trait docs say a host resends only a safe request, a DNS-over-HTTPS POST failing once with its network error; coroutine.md no longer says io-http resends idempotent methods. "master" left the CHANGELOG and the test docs. The lock was re-locked on the family's pushed heads and the MSRV rose to 1.92, the family's single one.

Capabilities moved: coroutine ("An error message says its own level once" added; "Client trait pair" names the resend rule; "DNS connections per coroutine" names the safe methods), packaging ("Strict Discovery prefix" names the error companions).

Verified by tests: `no_error_message_repeats_its_source`, seen failing on the code before; every other test passes, none renamed or removed (one test updated for a renamed variant: `DiscoveryClientError::AuthProbe`).
