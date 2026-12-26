---
cairn: delta
change: a-resolver-failure-keeps-its-cause
---

# Delta

## ADDED Requirements

None.

## MODIFIED Requirements

### compose.md, Requirement: Resolver failures are errors

Before running any mechanism, composition SHALL ask the resolver one question about the address's domain (`check_resolver`). An answer with response code `NOERROR` or `NXDOMAIN` SHALL let discovery proceed; no answer, an unparseable answer or any other response code SHALL fail discovery with an error naming the resolver, instead of an empty or partial list. A failed probe SHALL keep the probe's error as the error's source, so the network failure under it stays reachable through the source chain; a response code SHALL be named in the message. `compose_all_within` SHALL bound the probe by its deadline. Failures of a single mechanism SHALL still be skipped.

Scenario added: A refused resolver keeps its cause. GIVEN a resolver that refuses connections, WHEN `check_resolver` runs, THEN the error names the resolver and its source chain reaches the network failure.

### coroutine.md, Requirement on hand-written errors

The example of a variant that MAY print an opaque cause no longer names a resolver's failure reason: a failed resolver probe is a source now.

## REMOVED Requirements

None.
