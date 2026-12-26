---
cairn: log
change: the-resource-of-every-server
landed: 2026-12-26
---

# The resource of every server

The owner signed in to Fastmail over IMAP and SMTP from the Android app and got `invalid_target`: the request named no resource. Discovery named one for HTTP endpoints alone, out of their own RFC 9728 metadata, and read nothing of the list the authorization server publishes.

- `DiscoveryOauthServerMetadata` reads `protected_resources`, and gives the resource of a URL or of a host by draft-ietf-mailmaint-oauth-public section 5.2: the entry covering it, as written, else the location itself when no list is published. A list leaving the server out gives none, and its tokens must not be sent there.
- The grants resolved from an issuer carry the resource of their config's endpoint. The endpoint's RFC 9728 metadata only fills one the authorization server left empty: Fastmail's CalDAV names `https://caldav.fastmail.com/dav/calendars` there, while its authorization server lists `https://caldav.fastmail.com`.
- The issuer resolution keeps the metadata, no longer the grants: two endpoints of one issuer have two resources.

- `DiscoveryServiceConfig::dav_origin` and `set_dav_root`, the compose's own step, are public: the Android bridge runs the mechanisms itself and merged Fastmail's advertised `https://caldav.fastmail.com` into the SRV backend `dNNNNNN.caldav.fastmail.com`, which no authorization server lists. Resolved first, the advertised host is the one kept.

Checked against the live metadata of `https://api.fastmail.com` on 2026-12-26. That Fastmail takes several resources in one grant is still to be seen on a device.

Capabilities touched: compose, mechanisms.
