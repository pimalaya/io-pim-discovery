---
cairn: change
id: pre-merge-review
status: landed
created: 2026-12-06
---

# Pre-merge review fixes

## Why

The coherence review of 2026-12-06, run before `coroutine-v2` is squashed into master, named io-pim-discovery. Its errors derived thiserror (GUIDELINES crate-008), and eleven of its variants printed the cause they also returned as `source()` (crate-009), so a failed SRV lookup read its DNS cause twice. The port renamed the coroutines but not their errors (`DiscoveryProbeAuthError` for `discovery_auth_probe` and four more) nor the `DiscoveryClientError` variants wrapping them. The CHANGELOG and two test docs said "master", which means nothing once merged. cairn/spec/coroutine.md said io-http resends idempotent methods only: it resends safe methods only. The trait docs did not say which requests a host resends.

## What

- Every error written by hand, thiserror removed; no `Display` prints the error it wraps, transparent variants forwarding as thiserror's `transparent` did, which `DiscoveryClientError::http_send_error` relies on.
- `DiscoveryProbeAuthError` becomes `DiscoveryAuthProbeError`, `DiscoveryWebdavSrvError` `DiscoveryDavSrvLookupError`, `DiscoveryWebdavTxtError` `DiscoveryDavTxtLookupError`, `DiscoveryWellKnownError` `DiscoveryDavWellKnownProbeError`, `DiscoverySrvError` `DiscoveryMailSrvLookupError`; the `DiscoveryClientError` variants `ProbeAuth`, `WebdavSrv`, `WebdavTxt`, `Srv` and `WellKnown` become `AuthProbe`, `DavSrvLookup`, `DavTxtLookup`, `MailSrvLookup` and `DavWellKnownProbe`; the step variants of `DiscoveryDavResolveError` (`Srv`, `Txt`, `DiscoveryWellKnown`) become `SrvLookup`, `TxtLookup` and `WellKnownProbe`, and `DiscoveryJmapResolveError::DiscoveryWellKnown` `WellKnownProbe`. The outputs (`DiscoveryWebdavSrvReport`, `DiscoverySrvReport`) keep their names: they are shared data of the service modules, not companions of one coroutine.
- The resend paragraph in the `DiscoveryClient` doc; coroutine.md's resend sentence corrected.
- No "master" in the CHANGELOG nor the test docs; every CHANGELOG item opens with a past-tense summary.
- io-proxy was already pinned; the lock re-locked on the family's pushed heads.
- The minimum supported Rust version rises from 1.89 to 1.92, one MSRV for the whole family (owner ruling of 2026-12-06).

Capabilities: coroutine, packaging.
