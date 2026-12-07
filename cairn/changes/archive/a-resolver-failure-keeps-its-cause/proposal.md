---
cairn: change
id: a-resolver-failure-keeps-its-cause
status: landed
created: 2026-12-07
---

# A resolver failure keeps its cause

## Why

`check_resolver` built `DiscoveryComposeError::Resolver { reason }` from the probe error's message alone, so the cause of an unusable resolver ended at "DNS resolver did not answer": the `NetError` (a refused connection, a timeout, a closed stream) and its own source were gone, and no caller walking the source chain could tell them apart. Raised by the wave-4 review of the Linux discovery host (2026-12-07); the owner said yes the same day.

## What

A failed probe is the new variant `DiscoveryComposeError::ResolverFailed { resolver, source }`, the probe's `DiscoveryClientError` boxed as its source: its message names the resolver only, and `source()` walks to the probe error and on to the network failure, by the family rule that no message repeats the error it wraps. `Resolver { reason }` stays for the two cases with no error to keep, a response code other than `NOERROR` or `NXDOMAIN`, and no answer within `compose_all_within`'s deadline. Breaking for an exhaustive match on `DiscoveryComposeError` and for a caller reading the cause off the message.
