# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Added `resource_of_url` and `resource_of_host` to `DiscoveryOauthServerMetadata`: the RFC 8707 resource a token for a server is asked with, by [draft-ietf-mailmaint-oauth-public](https://datatracker.ietf.org/doc/html/draft-ietf-mailmaint-oauth-public#section-5.2).
- Added `dav_origin` and `set_dav_root` to `DiscoveryServiceConfig`, for a caller running the mechanisms itself to resolve an advertised CalDAV or CardDAV origin to its context root, as the compose does.

### Changed

- **BREAKING**: Added `protected_resources` to `DiscoveryOauthServerMetadata`, the resources the authorization server lists.
- Changed the grants resolved from an issuer to carry the `resource` of their endpoint, IMAP and SMTP servers included, which Fastmail refuses to sign in without. The authorization server's list wins over the resource the endpoint's own metadata names.
- **BREAKING**: Kept a failed resolver probe as the error's source: `check_resolver` (and every `compose_*`) fails with the new `DiscoveryComposeError::ResolverFailed { resolver, source }`, the probe's `DiscoveryClientError` boxed, whose message names the resolver alone and whose source chain reaches the network failure. `Resolver { reason }` stays for a refusing response code and for no answer within `compose_all_within`'s deadline.
- **BREAKING**: Ported the crate onto [io-free](https://github.com/pimalaya/io-free). Every coroutine is now an `async fn(io, ..)` bounded by the requests it asks, in place of `DiscoveryCoroutine::resume` with the `WantsRead` and `WantsWrite` yields carrying an endpoint URL: a DNS lookup asks io-free's network requests (connect, read, write, close) for a `tcp://host:port` resolver, with the RFC 1035 length framing read to its exact length, or io-http's `HttpSend` for an RFC 8484 `https://` resolver (`DiscoveryDnsIo`); an HTTP probe asks `HttpSend` and `HttpRedirectDecide` (`DiscoveryHttpIo`). The `coroutine` module now holds the `Discovery` vocabulary (io-free's network group, `HttpSend`, `HttpRedirectDecide`) and those bounds; `DiscoveryCoroutine`, `DiscoveryCoroutineState` and the old `DiscoveryYield` are gone (`DiscoveryYield` is now the vocabulary's request sum).
- **BREAKING**: Turned the coroutine structs into functions taking the resolver URL by reference: `DiscoveryDnsTxt` is `discovery_dns_txt_lookup`, `DiscoveryDnsProbe` `discovery_dns_probe`, `DiscoveryDnsMx` `discovery_dns_mx_lookup`, `DiscoveryDnsCname` `discovery_dns_cname_lookup`, `DiscoveryDnsSrv` `discovery_dns_srv_lookup`, `DiscoveryMailconf` `discovery_mailconf_lookup`, `DiscoveryIsp` `discovery_isp_get` (its URL helpers `discovery_isp_main_url`, `discovery_isp_host_url`, `discovery_isp_fallback_url`, `discovery_isp_db_url`, `discovery_isp_all_urls`), `DiscoveryPacc` `discovery_pacc_resolve` (`DiscoveryPacc::url` is `discovery_pacc_url`), `DiscoverySrv` `discovery_mail_srv_lookup`, `DiscoveryWebdavSrv` `discovery_dav_srv_lookup`, `DiscoveryWebdavTxt` `discovery_dav_txt_lookup`, `DiscoveryWellKnown` `discovery_dav_well_known_probe`, `DiscoveryDavContext` `discovery_dav_context_check`, `DiscoveryDavResolve` `discovery_dav_resolve` (secure-only as an argument), `DiscoveryJmapWellKnown` `discovery_jmap_well_known_probe`, `DiscoveryJmapResolve` `discovery_jmap_resolve`, `DiscoveryProbeAuth` `discovery_auth_probe`, `DiscoveryOauthServerResolve` `discovery_oauth_server_resolve`, `DiscoveryOauthResourceResolve` `discovery_oauth_resource_resolve`, `DiscoveryHttpGet` `discovery_http_get`, `DiscoveryHttpWalk` `discovery_http_walk`, `DiscoveryDnsExchange` an internal of the shared DNS transport. Outputs keep their names, and the errors of the coroutines renamed follow them: `DiscoveryProbeAuthError` is `DiscoveryAuthProbeError`, `DiscoveryWebdavSrvError` `DiscoveryDavSrvLookupError`, `DiscoveryWebdavTxtError` `DiscoveryDavTxtLookupError`, `DiscoveryWellKnownError` `DiscoveryDavWellKnownProbeError` and `DiscoverySrvError` `DiscoveryMailSrvLookupError`; the other errors keep their names.
- **BREAKING**: Changed the errors to embed io-http's `HttpSendError` in place of `Http11SendError` and `Http11WellKnownError`; the variants wrapping it print a message of their own and return it as `source()`, so that `DiscoveryClientError::http_send_error` finds it through any chain. `DiscoveryDnsExchangeError` loses `Eof` (now `Net(NetError::Eof)`) and gains `Net(NetError)` and `InvalidResolver`; `DiscoveryDnsProbeError::Eof` becomes `NoAnswer(NetError)`, a refused, timed-out or closed connection alike.
- **BREAKING**: Handed the decision of a redirect belonging to the discovery to the host: each probe asks io-http's `HttpRedirectDecide`, the coroutine proposing the rule of 0.15 and building the next request itself. The redirect walks (RFC 6764 well-known and context check, the JMAP well-known probe, the scheme probe) propose `FollowWithoutAuth` whatever the origin; the autoconfig and PACC GET and the RFC 8414 and RFC 9728 metadata propose `Stop`, failing with their `Redirect` error as before unless the host decides to follow. Whatever the host decides, a probe follows five redirects at most and never from `https` to `http` nor to another scheme, asking nothing then. A host delegating to io-http's layer sees the behaviour of 0.15. Only a 301, 302, 303, 307 or 308 with a resolvable `Location` is a redirect (io-http's `HttpRedirect`).
- **BREAKING**: Removed the five std clients (`DiscoveryAutoconfigClientStd`, `DiscoveryPaccClientStd`, `DiscoverySrvClientStd`, `DiscoveryWebdavClientStd` and the compose client's stream pool) and `DiscoveryStreamPool`, following io-free's app catalogue: the crate ships no client building its own host. The `client` module (there as soon as one mechanism is) holds `DiscoveryRun` and `DiscoveryRunAsync`, io-free's runners extended by `run_traits!` for any catalogue answering the network requests (`NetIo`), each future of the async one `Send`: `discovery_dns_probe`, `discovery_dns_txt_lookup`, `discovery_mx_lookup`, `discovery_cname_lookup`, `discovery_mailconf_lookup`, `discovery_isp_get`, `discovery_isp_main_get`, `discovery_isp_fallback_get`, `discovery_ispdb_get`, `discovery_pacc_resolve`, `discovery_srv_lookup`, `discovery_mail_srv_lookup`, `discovery_dav_srv_lookup`, `discovery_dav_txt_lookup`, `discovery_dav_well_known_probe`, `discovery_dav_context_check`, `discovery_dav_resolve`, `discovery_jmap_well_known_probe`, `discovery_jmap_resolve`, `discovery_auth_probe`, `discovery_oauth_server_resolve`, `discovery_oauth_resource_resolve`, each taking a `&mut DiscoverySession` first and returning `DiscoveryClientError` (`http_send_error` over io-http's walk). The session holds the resolver, the secure-only mode (a plain `http` exchange refused before any connection), the profile of the exchanges and that of the DNS-over-TCP connections (the default ones), the DNS read deadline (`DISCOVERY_DNS_READ_TIMEOUT`, 10 s), the redirect policy (the coroutine's proposal by default) and io-http's layer keeping one HTTP connection per origin (`http/1.1` by ALPN). A command runs its coroutine over `Discovery` inside a layer forwarding the DNS-over-TCP requests to the catalogue; the connect and write deadlines and the HTTP read deadline are the catalogue's net module's. `IO` stays for a host pumping `Discovery` itself. `isp_get` and its variants return a `DiscoveryIspOutput`, `pacc_resolve` a `DiscoveryPaccOutput` (below).
- **BREAKING**: Changed the compose orchestrator to `DiscoveryCompose<R>`, built with `new(resolver, runners)` in place of `new(dns, tls)`, `R` a `DiscoveryComposeRunners`: an application implements it on a handle to its configuration (an `Arc`), building an `App` of its catalogue per command on each thread and, optionally, the session (defaults of `DiscoverySession::new`); `with_secure_only` sets the secure-only mode of every session. It lives under `std`. `DiscoveryComposeClientStdError` is renamed `DiscoveryComposeError`.
- **BREAKING**: Removed the `stream`, `rustls-ring`, `rustls-aws` and `native-tls` features: an application picks its TLS provider and its proxy in its catalogue's net module (io-free-hosts). `default` is now `["client", "std"]`; `client` pulls io-free and io-http with no std, `std` adds the compose orchestrator and `system_resolver`; `cli` enables io-free-hosts' `std`, `env` and `rustls-ring`. `vendored` forwards to io-free-hosts only. The crate no longer depends on pimalaya-stream.
- Changed a coroutine making several DNS lookups to keep one connection to a `tcp://` resolver for all of them and close it when it ends; a kept connection the resolver closed is asked again once on a new one, and one holding bytes past the last answer is dropped first. A session keeps its HTTP connections in io-http's layer across commands, one per origin, while the DNS-over-TCP connections last one command (the 0.15 pool kept both for the client's life). A DNS-over-HTTPS POST lost on a reused connection is not sent again (io-http resends safe methods only) and fails its lookup, where a `tcp://` lookup is asked once more.
- **BREAKING**: Changed `discovery_http_get` to return a `DiscoveryHttpGetOutput` (the body and the URL it came from), `discovery_isp_get` a `DiscoveryIspOutput` (the document and its URL) in place of a `DiscoveryAutoconfig`, and `discovery_pacc_resolve` a `DiscoveryPaccOutput` in place of a `DiscoveryPaccConfig`. The compose orchestrator trusts an autoconfig or PACC document as `Unauthenticated` when a host followed its redirect to another origin (scheme, host or port), or when it came in clear, whatever its source: a document of `evil.example` no longer reads as the domain's.
- **BREAKING**: Matched DNS answers to their questions. Each question over TCP carries an id of its own (counted per coroutine; RFC 8484 questions carry 0), and a response whose id, QR bit or question section differs fails the lookup with the new `DiscoveryDnsExchangeError::Unmatched` and closes the connection, so that a late answer to an earlier question never answers the next. The TXT, SRV and MX lookups read only the records owned by the name asked or by the targets of the answer's CNAME chain from it. `DiscoveryDnsProbeError::InvalidResponse`, a response too short for a header, is gone: such a response is `Unmatched`.
- Used an RFC 6764 TXT `path` only when it is an absolute path (starting with one `/`, not `//` nor `/\`): any other value, an `http://` URL or a network-path reference that the join would have followed to another origin or out of TLS, counts as no path.
- Changed the results printing URLs (`DiscoveryHttpWalkOutput`, `DiscoveryDavResolveOutput`, `DiscoveryJmapSessionResource`, `DiscoveryOauthServerMetadata`, `DiscoveryOauthResourceMetadata`, `DiscoveryServiceConfig`, `DiscoveryEndpoint`, `DiscoveryAuthMethod` and the new outputs) to show them through io-http's `HttpUrlLog` in their `Debug`; `DiscoveryServiceConfig` shows its username redacted. The compose orchestrator logs its result as a count and the hosts.
- Moved the `pim-discovery` binary onto a catalogue of its own (`cli::host`: io-free-hosts' blocking net and env modules, `DiscoveryCliRunners`): its HTTP connections take the environment's proxy, its DNS-over-TCP ones go direct (`DISCOVERY_CLI_DNS_PROFILE`), a DNS connect or read waits 10 s (the DNS profile's own connect deadline), so that the resolver check still fails within 10 s on a network dropping TCP port 53, and an HTTP connect, read or write 60 s (`DISCOVERY_CLI_READ_TIMEOUT`).
- Changed an error carrying a URL (`Redirect`, `NotFound`, `InvalidOrigin`, `Issuer`, `Resource`, `NotHttps`, `PlainResolver`, `Resolver`) to show it through io-http's `HttpUrlLog` in its message and its `Debug`, as the logs do.
- **BREAKING**: Wrote every error by hand: the crate no longer depends on thiserror, and no error message repeats the message of the error it wraps, which `source()` alone returns, so a caller prints the whole cause by walking the source chain. The RFC 6186 and RFC 6764 SRV lookup errors, the scheme probe, DAV well-known, DAV context and JMAP well-known errors, the HTTP GET error, the metadata fetch failures and the `InvalidOrigin` and `InvalidPath` resolve errors no longer print their cause; the variants wrapping a step's error stay transparent.
- **BREAKING**: Renamed the variants named after the former coroutine names: `DiscoveryClientError::ProbeAuth` is `AuthProbe`, `WebdavSrv` `DavSrvLookup`, `WebdavTxt` `DavTxtLookup`, `Srv` `MailSrvLookup` and `WellKnown` `DavWellKnownProbe`; `DiscoveryDavResolveError::Srv` is `SrvLookup`, `Txt` `TxtLookup` and `DiscoveryWellKnown` `WellKnownProbe`; `DiscoveryJmapResolveError::DiscoveryWellKnown` is `WellKnownProbe`.
- Raised the minimum supported Rust version from 1.89 to 1.92, the family's single MSRV, the threshold io-imap's and io-smtp's async clients need.
- **BREAKING**: Moved onto io-net, io-free holding no request since its split of 2026-12-13: the `Discovery` vocabulary embeds io-net's network group (`io_net::net_group`) in place of io-free's, `DiscoveryDnsIo`, `DiscoveryRun` and `DiscoveryRunAsync` are bound by io-net's requests and `io_net::NetIo` in place of io-free's, `DiscoverySession::profile` and `DiscoverySession::dns_profile` are `io_net::connect::NetProfile`s, and `DiscoveryDnsExchangeError::Net`, `DiscoveryDnsProbeError::NoAnswer` and the network errors carried through io-http's `HttpSendError` are `io_net::NetError`s. A catalogue names io-net-std's net module (`net: io_net_std;`) in place of io-free-hosts' `net::std`. The `client` feature pulls io-net beside io-free; `cli` enables io-net-std (`rustls-ring`) and io-env-std in place of io-free-hosts' `std`, `env` and `rustls-ring`, and `vendored` forwards to io-net-std's. `cli::host` holds io-net-std's and io-env-std's modules, and `DiscoveryCliRunners::new` takes an `io_net_std::tls::Tls`.

## [0.15.0] - 2026-11-21

### Changed

- Moved to io-http 0.9: `client` enables `io-http/client` and `std` enables `io-http/std`.
- **BREAKING**: Removed the `srv` feature, an alias of `rfc6186`: name `rfc6186` instead.
- **BREAKING**: Renamed the `client` feature, which gated the blocking clients, to `std`.

  A consumer naming it moves to the new name:

  ```toml
  # before
  io-pim-discovery = { version = "0.14", default-features = false, features = ["pacc", "client"] }
  # after
  io-pim-discovery = { version = "0.15", default-features = false, features = ["pacc", "std"] }
  ```

- **BREAKING**: Changed the `client` feature to gate the coroutine layer (the `coroutine` module) and the io-http and url dependencies. Every mechanism feature implies it, so a consumer naming a mechanism changes nothing.
- **BREAKING**: Changed the `stream` feature and the TLS features (`rustls-ring`, `rustls-aws`, `native-tls`) to imply `std`.
- Changed the default features to name `client` beside `rustls-ring`.

### Fixed

- Fixed install.sh saving an HTTP error page as the archive and letting `tar` fail on it: it downloads with `curl -fsSLo` and stops on the error.

## [0.14.0] - 2026-11-16

### Changed

- **BREAKING**: Changed the pimalaya-cli dependency of the `cli` feature to 0.6.

  The `cli` commands take its `printer::Printer`, and `cli::common::table` became `cli::common::columns`, returning its `columns::Columns` in place of a comfy-table `Table`.

- Changed the CLI to print a config list as borderless aligned columns instead of a bordered table: `SERVICE`, `ENDPOINT`, `USERNAME`, `SOURCE`, `TRUST`, then `AUTH`, the longest, last.

  The endpoint, the username and the auth methods, read from the network, print with their control characters replaced.

- Changed the CLI to print the failure object coded `usage-invalid` on stdout when it refuses a command line holding `--json`, still exiting 2.
- Changed the CLI to report a logger that fails to start as a failure, exiting 1, instead of panicking.

### Fixed

- Fixed the `auth http`, `auth server` and `auth resource` texts ending without a newline when nothing was found.

## [0.13.0] - 2026-11-15

### Changed

- **BREAKING**: Changed the pimalaya-stream dependency to 0.4.

  Its `tls::Tls` moved the trusted certificate from `cert` to `server`, and gained `client`, the certificate presented when the server asks for one (mutual TLS).

- **BREAKING**: Changed the io-http dependency to 0.8.

## [0.12.0] - 2026-11-13

### Added

- Added `DiscoveryConfigTrust`, what vouches that a config belongs to the address's domain.

  One of `Rule`, `Domain`, `ThirdParty` or `Unauthenticated`, serialized as `trust` and shown by the CLI table.

- Added `DiscoveryDavResolveOutput`, the context root and whether an SRV record named its origin.
- Added `DiscoveryJmapResolveOutput`, the session resource and whether an SRV record named its origin.
- Added `DiscoveryStreamPool::with_tcp_factory`, the `tcp` factory with a timeout of the caller's choice.

### Changed

- **BREAKING**: Changed `DiscoveryServiceConfig` to carry `trust`.

  A config read without the field counts as `unauthenticated`.

- **BREAKING**: Changed `DiscoveryOauthServerResolve::new` to take the issuer asked.
- **BREAKING**: Changed `DiscoveryOauthResourceResolve::new` to take the resource asked.
- **BREAKING**: Changed `DiscoveryOauthServerResolveError` to carry `Issuer` and `NotHttps`.
- **BREAKING**: Changed `DiscoveryOauthResourceResolveError` to carry `Resource` and `NotHttps`.
- **BREAKING**: Changed `DiscoveryDavResolve` to return `DiscoveryDavResolveOutput`.
- **BREAKING**: Changed `DiscoveryJmapResolve` to return `DiscoveryJmapResolveOutput`.
- **BREAKING**: Changed `DiscoveryServiceConfig::from_autoconfig`, `from_dav` and `from_jmap` to take the trust.
- **BREAKING**: Changed `DiscoveryKnownProvider::configs` to take the trust.
- **BREAKING**: Changed `DiscoveryComposeClientStdError` to carry `InvalidDomain`.

  `check_resolver` and every `compose_*` return it for an input whose domain is not a host name, before any request.

- **BREAKING**: Changed `DiscoveryServerType`, `DiscoverySecurityType` and `DiscoveryAuthenticationType` to carry `Unknown`.
- **BREAKING**: Changed `DiscoveryDnsExchangeError` to carry `Rcode`.

  A DNS answer whose response code is neither `NOERROR` nor `NXDOMAIN` fails the lookup instead of reading as no record.

- **BREAKING**: Changed the io-http dependency to 0.7.

  Every probe skips interim 1xx responses, checks chunk terminators and reads trailers.

- Changed `DiscoveryKnownProvider::from_domain` to match a Microsoft label right under a public suffix only.

  `live.example.org` is no longer taken for a Microsoft domain.

- Changed the domain requirement to `=0.12.3`, without its `std` feature, pulled by `autoconfig`, `pacc` and `rfc6186` only.

  The mechanisms other than `autoconfig`, whose XML parser is a std crate, no longer build any dependency with its `std` feature.

- Changed the serde requirement to leave its default features out.
- Changed `pacc` and `rfc6186` to pull psl, for the provider rules.
- Changed the single-mechanism entry points of the compose client to yield nothing for a domain that is not a host name.
- Changed `DiscoveryConfigCollector::finish` to list the encrypted endpoints first.
- Changed `DiscoveryServiceConfig::probe_urls` to return nothing for an endpoint that is not `https`.

  The auth of a cleartext endpoint is no longer refined from its own answer.

### Fixed

- Fixed a cleartext endpoint replacing an encrypted one in `compose_all` and `compose_first`.

  A subdomain merges with its parent host between two `https` endpoints only.

- Fixed OAuth metadata being used whatever issuer or resource it named.

  A document naming another one, or a URL that is not `https`, is refused (RFC 8414 §3.3, RFC 9728 §3.3).

- Fixed the redirect walk following any URL scheme.

  A redirect is followed to `https`, or to `http` from an `http` URL.

- Fixed `compose_all_within` running its auth probe and OAuth resolution past the deadline.

  Both passes get what is left of it, and none starts once nothing is left.

- Fixed the default DNS-over-TCP stream waiting without limit on a silent resolver.

  A connect, a read or a write gives up after ten seconds.

- Fixed `DiscoveryIsp::main_url` writing the address unencoded into the query.

  A `+`, `&` or `#` in the local part reaches the server as written.

- Fixed URLs being built from a domain that is not a host name.

  The `DiscoveryIsp` URL helpers, `DiscoveryPacc::url` and the DAV and JMAP resolutions fail on a domain carrying a port, a path or a query.

- Fixed an internationalized domain failing every DNS lookup.

  Query names go out in their A-label form.

- Fixed one unknown value rejecting a whole autoconfig document.

  An unknown server type or socket type skips that server, an unknown authentication method is ignored.

- Fixed the `GSSAPI` authentication method of autoconfig not being recognised.

  The deprecated `plain` and `secure` names are read as the two password methods.

- Fixed a failed TXT lookup aborting the RFC 6764 resolution.

  It counts as no `path`, and the well-known probe runs.

## [0.11.0] - 2026-11-04

### Added

- Added the RFC 9728 resolution of OAuth grants to every `compose_*`.

  A config whose HTTP endpoint publishes protected resource metadata gets its authorization servers as issuers when it had no OAuth method, and its grants carry the resource.

### Changed

- **BREAKING**: Changed `DiscoveryAuthMethod::OauthAuthorizationCodeGrant` and `OauthDeviceAuthorizationGrant` to carry `resource` and `scopes_supported`.

  The scopes come from the issuer metadata, or from the resource metadata when it lists any.

## [0.10.0] - 2026-11-03

### Added

- Added the resolution of advertised CalDAV and CardDAV roots through their well-known URI (RFC 6764 §5).

  A config with no endpoint path, from PACC, autoconfig or a provider rule, gets its DAV context root, such as `https://caldav.fastmail.com/dav/calendars`.

- Added the MX provider fallback to autoconfig.

  A domain without an autoconfig of its own is tried at the registrable domain of its MX hosts, ISP main URL then ISPDB.

- Added CNAME following to the autoconfig ISP main URL.

  A failing `autoconfig.<domain>` alias is retried on its target, so a domain hosted at Migadu discovers `imap.migadu.com`.

- Added `DiscoveryDnsCname`, the CNAME chain lookup.
- Added `DiscoveryIsp::host_url`.
- Added `mx_base_domain`, the registrable domain of an MX host.

### Changed

- **BREAKING**: Changed `DiscoveryServiceConfig` to carry `resolved`, true when an RFC 6764 resolution produced the endpoint.
- **BREAKING**: Changed `DiscoveryConfigSource` to carry `Mx`, serialized as `mx`.
- **BREAKING**: Changed a DNS resolver that does not answer into an error.

  Every `compose_*` and CLI command first runs `check_resolver`: no answer, `SERVFAIL`, `REFUSED` or a DNS-over-HTTPS HTTP error fails, naming the resolver. `NXDOMAIN` is still an answer.

- Changed `compose_all` and `compose_first` to keep a resolved endpoint over an unresolved one when merging a subdomain with its parent host.
- Changed secure-only mode to refuse a plain `http://` DNS resolver.
- Changed the minimum Rust version to 1.89.
- Replaced the base64 crate with [base64-codec](https://crates.io/crates/base64-codec) for the PACC digest.

  The CLI installs the detected CPU token first, so its base64 runs on SIMD.

- Changed the io-http requirement to 0.6.
- Changed the pimalaya-cli requirement to 0.3.

### Removed

- **BREAKING**: Removed `mx_parent_domain`, replaced by `mx_base_domain`.

  It could reach the parent of a public suffix, such as `autoconfig.co.uk`.

### Fixed

- Fixed discovery probes reading unbounded responses and spinning on a connection closed mid-body.

  io-http 0.6 caps response heads at 64 KiB and bodies at 256 MiB.

### Security

- Raised the pimalaya-stream requirement to 0.3.1, fixing RUSTSEC-2026-0346 to RUSTSEC-2026-0349.

  It requires rustls 0.23.46.

## [0.9.0] - 2026-10-04

### Added

- Added the Gmail API, Google Calendar, Google People and Microsoft Graph service kinds.

  The Google and Microsoft provider rules offer them next to the protocols, so a Microsoft address now has calendars and contacts.

- Added a secure-only mode, `with_secure_only` on the compose client and `--secure-only` on the CLI.

  It makes no plain HTTP request, builds no `http://` CalDAV/CardDAV origin and drops unencrypted endpoints, keeping STARTTLS.

### Changed

- Changed `email is-google` and `email is-microsoft` to list the provider configs of every domain.

- Changed the JSON of a service config. **Breaking.**

  `source` is always a string, a fixed rule's provider moves to a `provider` field, and the OAuth method fields are camelCase.

## [0.8.0] - 2026-09-28

### Added

- Added the `DiscoveryDavContext` coroutine.

  Checks that a URL leads to a CalDAV or CardDAV server with an unauthenticated `PROPFIND`.

- Added the `DiscoveryHttpWalk` coroutine.

  Follows a redirect chain for the `.well-known` and auth probes.

### Changed

- Stopped assuming bearer and password in `DiscoveryServiceConfig::from_jmap` when the session advertised no scheme. **Behaviour change.**

  The auth list stays empty and the consumer decides what to offer.

### Fixed

- Stopped reporting a web page as a JMAP session resource.

  A 2xx now needs a session object with the core capability and an `apiUrl`, and a 401 a `WWW-Authenticate` challenge ([himalaya#745](https://github.com/pimalaya/himalaya/issues/745)).

- Stopped reporting a URL without a DAV server as a CalDAV or CardDAV context root. **Behaviour change.**

  Each candidate must answer a `PROPFIND` with a 207 or a challenged 401, otherwise `DiscoveryDavResolve` fails with the new `NotFound` error.

## [0.7.0] - 2026-08-15

### Changed

- Bumped io-http to 0.5.

  The coroutines take and yield its types, so consumers bump in step.

- Bumped pimalaya-stream to 0.3. **Behaviour change.**

  A stream reporting it is not ready is retried for a minute instead of failing with `os error 35`, and reads time out on a silent server.

## [0.6.0] - 2026-08-15

### Changed

- Bumped io-http to 0.4 and pimalaya-stream to 0.2. **Breaking.**

  The `Tls` type taken by `with_tls` comes from pimalaya-stream 0.2, so consumers bump in step.

- Raised the minimum supported Rust version from 1.87 to 1.88.

## [0.5.0] - 2026-08-07

### Changed

- Bumped pimalaya-cli to 0.2. **Breaking.**

  `cli::common::table` returns a comfy-table 8 `Table`, styled with `load_style(TableStyle)` instead of `load_preset(&str)`.

## [0.4.0] - 2026-08-07

### Added

- Added `compose_all_within`, a deadline-bounded `compose_all`.

  Mechanisms still running at the deadline are abandoned, so one unreachable endpoint no longer stalls an interactive wizard.

### Fixed

- Added the missing `_submissions._tcp` SRV lookup (RFC 8314).

  A domain publishing only implicit-TLS submission now gets its SMTP config.

## [0.3.3] - 2026-07-17

### Fixed

- Corrected the Microsoft IMAP, POP and SMTP OAuth scopes to the `https://outlook.office.com/` resource.

## [0.3.2] - 2026-07-16

### Fixed

- Restored DNS-based discovery (SRV, MX provider detection, PACC digest), broken since 0.3.0.

  Query names are now absolute, as the `domain` 0.12.2 parser requires.

## [0.3.1] - 2026-07-16

### Fixed

- Fixed release builds in CI.

## [0.3.0] - 2026-07-16

### Changed

- Renamed every public type with the `Discovery` prefix. **Breaking.**

  For example `ComposeClientStd` became `DiscoveryComposeClientStd` and `WellKnown` became `DiscoveryWellKnown`; only the CLI command types keep their names.

- Moved the data types out of the `types` modules into named public modules.

  For example `autoconfig::types::EmailProvider` is now `autoconfig::config::EmailProvider`.

- Switched the DNS coroutines to the `domain` 0.12.2 SRV API.

  The owned answer aliases are `TxtRecord`, `SrvRecord` and `MxRecord`, with public fields.

- Bumped io-http to 0.3, pimalaya-stream to 0.1 and pimalaya-cli to 0.1.

- Documented every public item.

### Fixed

- Boxed the oversized HTTP coroutines of the DNS-over-HTTPS and JMAP well-known state machines.

## [0.2.0] - 2026-07-13

### Added

- Added the `compose` orchestrator (`ComposeClientStd`).

  Turns an email or domain into a `ServiceConfig` list by chaining provider rules, PACC, autoconfig, SRV, DAV and JMAP.

- Added RFC 8620 JMAP discovery (requires `rfc8620` feature).

- Added RFC 8484 DNS-over-HTTPS resolvers.

- Added the `ProbeAuth` authentication probe (`rfc9110` module).

  Refines each config's `password` and `bearer` methods from `WWW-Authenticate`.

- Added the `Bearer` authentication method.

- Added the `rfc8414` and `rfc9728` OAuth metadata modules, moved from io-oauth.

- Added OAuth issuer resolution.

  A discovered `OauthIssuer` is upgraded to concrete authorization-code and device grants.

### Changed

- Renamed the crate from `pimconf` to `io-pim-discovery`, and its binary to `pim-discovery`.

- Gated the CLI behind the non-default `cli` feature.

- Made `compose` plain library code instead of a feature.

- Organised the CLI by PIM domain (`all`, `email`, `calendar`, `contact`, `file`, `auth`).

- Replaced the serial `SearchAll` and `SearchFirst` coroutines with `ComposeClientStd`.

- Switched the DNS coroutines to the stable `domain` release.

- Made the DNS coroutines end with an `Eof` error on an empty resume.

- Made the RFC 6764 resolve fall back to the `.well-known` probe when the SRV lookup fails.

### Fixed

- Deduplicated a service reached under two names, such as fastmail's CardDAV shards.

- Fixed the assumed JMAP authentication order when the endpoint advertises no scheme, bearer first.

- Fixed the PACC `oauth-public` and `content-type` keys not deserializing.

## [0.1.0] - 2026-06-06

### Added

- Added Thunderbird Autoconfig support (requires `autoconfig` feature).

- Added [PACC] support (requires `pacc` feature).

  [PACC]: https://www.ietf.org/archive/id/draft-ietf-mailmaint-pacc-02.html

- Added [RFC 6186] SRV-based mail service discovery (requires `rfc6186` feature).

  [RFC 6186]: https://datatracker.ietf.org/doc/html/rfc6186

- Added [RFC 6764] SRV-based CalDAV/CardDAV discovery (requires `rfc6764` feature).

  [RFC 6764]: https://datatracker.ietf.org/doc/html/rfc6764

- Added CLI (requires `cli` feature).

[unreleased]: https://github.com/pimalaya/io-pim-discovery/compare/v0.15.0..HEAD
[0.15.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.14.0..v0.15.0
[0.14.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.13.0..v0.14.0
[0.13.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.12.0..v0.13.0
[0.12.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.11.0..v0.12.0
[0.11.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.10.0..v0.11.0
[0.10.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.9.0..v0.10.0
[0.9.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.8.0..v0.9.0
[0.8.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.7.0..v0.8.0
[0.7.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.6.0..v0.7.0
[0.6.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.5.0..v0.6.0
[0.5.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.4.0..v0.5.0
[0.4.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.3.3..v0.4.0
[0.3.3]: https://github.com/pimalaya/io-pim-discovery/compare/v0.3.2..v0.3.3
[0.3.2]: https://github.com/pimalaya/io-pim-discovery/compare/v0.3.1..v0.3.2
[0.3.1]: https://github.com/pimalaya/io-pim-discovery/compare/v0.3.0..v0.3.1
[0.3.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.2.0..v0.3.0
[0.2.0]: https://github.com/pimalaya/io-pim-discovery/compare/v0.1.0..v0.2.0
[0.1.0]: https://github.com/pimalaya/io-pim-discovery/compare/root..v0.1.0
