---
cairn: spec
capability: mechanisms
status: current
---

# Discovery mechanisms

One module per mechanism or RFC, each probing a way providers publish their service settings and yielding raw configs. The source tree mirrors this organisation (one module per RFC).

### Requirement: Mozilla autoconfig
The `autoconfig` mechanism SHALL fetch and parse the Mozilla/Thunderbird autoconfig XML from, in order, the ISP main URL, the ISP fallback URL, the mailconf TXT redirect target, the Thunderbird ISPDB, then the MX provider's. When the ISP main URL yields nothing and its host is a CNAME, the last target of the chain SHALL be fetched in its place. The MX provider is the registrable domain, per the Public Suffix List, of each MX host, best record first, other than the address's domain: its ISP main URL (the alias followed likewise), then its ISPDB entry; the first document wins, and a public suffix is never a provider. Each source that yields a document is tagged with its own `DiscoveryConfigSource` (`IspMain`, `IspFallback`, `Mailconf`, `Ispdb`, `Mx`). Placeholders (`%EMAILADDRESS%`, `%EMAILLOCALPART%`, `%EMAILDOMAIN%`) are substituted, and a port omitted by the document is filled from the service/security defaults. A server type, a socket type or an authentication method the library does not know SHALL NOT reject the document: it parses as unknown, a server of unknown type or security is skipped and an unknown method is ignored. The `GSSAPI` method and the deprecated `plain` and `secure` method names SHALL be recognised.

#### Scenario: A domain publishing only its MX records
- GIVEN `test@migadu.net`, whose only record is an MX at `migadu-48722629.mx.flatmail.com`, and `autoconfig.flatmail.com` an alias of `autoconfig.migadu.com` serving a certificate for another name
- WHEN email discovery runs
- THEN it yields `imap.migadu.com:993` and `smtp.migadu.com:465` over TLS, tagged `Mx`

#### Scenario: A document listing a server of another kind
- GIVEN a document with an `<incomingServer type="exchange">` next to its IMAP server
- WHEN it is parsed and flattened
- THEN the IMAP config is returned and the other server is left out

### Requirement: PACC
The `pacc` mechanism SHALL fetch the provider auto-configuration (PACC) JSON document and verify its DNS-TXT digest, yielding one config per advertised protocol with its authentication data (including any OAuth issuer).

### Requirement: RFC 6186 / RFC 8314 SRV
The `rfc6186` mechanism SHALL run four SRV lookups on the domain: `_imap._tcp` (STARTTLS), `_imaps._tcp` (implicit TLS), `_submission._tcp` (STARTTLS, port 587) and `_submissions._tcp` (implicit TLS, port 465, RFC 8314). It picks the best record per service (lowest priority, highest weight on ties), dropping targets of the root name (`.`, "service not available"). SRV records advertise no authentication, so password login is assumed; `_imaps`/`_submissions` map to implicit TLS and `_imap`/`_submission` to STARTTLS. A lookup answered with a failure response code SHALL fail the mechanism rather than read as a missing record.

### Requirement: RFC 6764 DAV
The `rfc6764` mechanism SHALL resolve CalDAV and CardDAV context paths for a domain through the RFC 6764 well-known and SRV/TXT discovery, yielding one config per DAV service. Each candidate, in order the TXT `path`, the `.well-known` redirect target and the origin, SHALL be validated before it is returned by an unauthenticated `PROPFIND` (`Depth: 0`, following redirects): it qualifies only when the terminal response is a `207 Multi-Status` or a `401` carrying a `WWW-Authenticate` challenge. The `.well-known` candidate additionally requires the probe to have been redirected. When no candidate qualifies, the mechanism SHALL yield no config. A failed TXT lookup, or a `path` that is not an absolute path (one starting with a single `/`, not `//` nor `/\`), SHALL count as no `path`, so that the TXT record never leads to another origin nor out of TLS. The resolution SHALL tell whether an SRV record named the origin or the domain itself was probed.

#### Scenario: A TXT path naming another origin
- GIVEN a secure-only resolve whose TXT record holds `path=http://evil.example/dav/`
- WHEN the resolve runs
- THEN no request goes to `evil.example` and the well-known URI of the TLS origin is probed

### Requirement: RFC 8620 JMAP
The `rfc8620` mechanism SHALL resolve the JMAP session resource (`.well-known/jmap`, requested with `Accept: application/json`, following redirects) and yield a JMAP config carrying the session URL and its advertised auth schemes. The terminal response of the walk SHALL be validated before it counts as a session resource: a 2xx qualifies only when its body parses as a JSON object carrying `capabilities` (including `urn:ietf:params:jmap:core`) and `apiUrl`, whatever its content type; a 401 qualifies only when it carries a `WWW-Authenticate` challenge, since discovery runs unauthenticated and the body is not the session. Any other response means no JMAP behind that origin. A session resource that advertised no scheme SHALL report none rather than assuming password or bearer login. The resolution SHALL tell whether an SRV record named the origin or the domain itself was probed.

### Requirement: OAuth metadata
The `rfc8414` and `rfc9728` mechanisms SHALL fetch OAuth 2.0 authorization-server metadata (RFC 8414) for an issuer and protected-resource metadata (RFC 9728) for a resource, exposing the endpoints and supported grants a broker needs. Each SHALL take the identifier asked, the issuer or the resource, next to the URL to fetch, and SHALL refuse a document naming another one (RFC 8414 §3.3, RFC 9728 §3.3), a metadata URL that is not `https` before any request, and a document naming an endpoint, an authorization server or a key set that is not `https`.

The authorization server metadata SHALL give the RFC 8707 resource a token for a server is asked with (draft-ietf-mailmaint-oauth-public section 5.2): the entry of `protected_resources` covering the server, as the document writes it. An entry covers an HTTP endpoint of the same scheme, host and port whose path starts with its own up to a segment boundary, the longest path winning, and a server speaking no HTTP of the same hostname. A document without `protected_resources` SHALL give the endpoint URL less its query and fragment, or the hostname. One listing no such entry SHALL give none: the authorization server's tokens must not be sent to that server.

### Requirement: WWW-Authenticate probe
An HTTP endpoint's advertised schemes MAY be refined by the `discovery_auth_probe` coroutine, which reads the `WWW-Authenticate` challenge, so a config's auth reflects what the server actually challenges for rather than only what a document claimed.

### Requirement: URLs take host names and encoded values
Every URL a mechanism builds from a domain, an SRV target or an alias target SHALL take it as a host name and fail otherwise, so that no port, path, query or user part enters through it: the autoconfig URL helpers, the PACC well-known URL, and the origins of the RFC 6764 and RFC 8620 resolutions. The autoconfig `emailaddress` parameter SHALL carry the address form-encoded, as one value.

#### Scenario: A plus sign in the local part
- GIVEN the address `anna+lists@example.org`
- WHEN the ISP main URL is built
- THEN its `emailaddress` parameter decodes to `anna+lists@example.org`
