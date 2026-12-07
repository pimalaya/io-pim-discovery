//! # Standard, blocking compose orchestrator
//!
//! [`DiscoveryCompose`] orchestrates the discovery mechanisms in
//! parallel: one OS thread per mechanism, each running its coroutines
//! on a client of its own, built by the function the orchestrator was
//! given, the outputs reduced in mechanism-priority order by the pure
//! [`DiscoveryConfigCollector`]. A final probe pass then asks each
//! collected HTTP endpoint which authentication schemes it advertises
//! on its unauthenticated 401 (PACC §5.4.2) and refines the config's
//! password and bearer methods accordingly, one thread per config.
//!
//! The orchestrator runs over any implementation of the
//! [`DiscoveryClient`] trait: [`DiscoveryComposeClientStd`] runs it on
//! [`DiscoveryClientStd`], an application on hosts of its own (the
//! `pim-discovery` binary does). A fresh client per mechanism keeps
//! the mechanisms apart: each opens its own connections.
//!
//! Mechanism failures are logged and skipped: only an invalid email
//! address, a domain that is not a host name or an unusable resolver
//! fails the whole compose. Mechanisms irrelevant to the requested
//! services are never started.
//!
//! [`compose_all`](DiscoveryCompose::compose_all) waits for every
//! mechanism to finish.
//! [`compose_all_within`](DiscoveryCompose::compose_all_within) bounds
//! that wait to a deadline for interactive callers: each mechanism runs
//! on its own detached thread and any still running at the deadline is
//! abandoned, so a single unreachable endpoint cannot stall the whole
//! discovery.

use core::{error::Error, fmt};

use std::{
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "rfc8414")]
use alloc::collections::BTreeMap;
use alloc::{
    boxed::Box,
    collections::BTreeSet,
    format,
    string::{String, ToString},
    vec::Vec,
};

use io_http::rfc3986::redact::HttpUrlLog;
use log::{debug, trace};
use url::{Host, Url};

#[cfg(feature = "autoconfig")]
use crate::autoconfig::{
    isp::{
        discovery_isp_db_url, discovery_isp_fallback_url, discovery_isp_host_url,
        discovery_isp_main_url,
    },
    mx::mx_base_domain,
};
#[cfg(feature = "rfc8414")]
use crate::compose::config::DiscoveryAuthMethod;
#[cfg(feature = "autoconfig")]
use crate::compose::config::DiscoveryConfigSource;
use crate::compose::config::DiscoveryEndpoint;
#[cfg(feature = "pacc")]
use crate::pacc::discover::discovery_pacc_url;
#[cfg(feature = "rfc6764")]
use crate::rfc6764::service::DiscoveryDavService;
#[cfg(feature = "rfc8414")]
use crate::rfc8414::DiscoveryOauthServerMetadata;
#[cfg(feature = "rfc9728")]
use crate::rfc9728::DiscoveryOauthResourceMetadata;
use crate::{
    client::{
        DiscoveryClient, DiscoveryClientError, DiscoveryClientStd, DiscoveryClientStdOptions,
    },
    compose::{
        collect::DiscoveryConfigCollector,
        config::{DiscoveryConfigTrust, DiscoveryService, DiscoveryServiceConfig},
        providers::DiscoveryKnownProvider,
    },
};

/// Errors returned by [`DiscoveryCompose`].
///
/// Its [`Display`](fmt::Display) and [`Debug`](fmt::Debug) show the
/// resolver through io-http's [`HttpUrlLog`].
pub enum DiscoveryComposeError {
    /// The input is not a valid `local@domain` email address.
    InvalidEmail(String),
    /// The domain of the input is not a host name.
    InvalidDomain(String),
    /// Secure-only mode refuses a resolver reached over plain HTTP.
    PlainResolver(Url),
    /// The resolver answered with a failure code, or gave no answer
    /// within the deadline: every DNS-backed mechanism would come back
    /// empty.
    Resolver {
        /// The resolver asked.
        resolver: Url,
        /// Why it cannot be used.
        reason: String,
    },
    /// The probe of the resolver failed (no answer, a connection
    /// refused or closed): every DNS-backed mechanism would come back
    /// empty. The failure is the error's source.
    ResolverFailed {
        /// The resolver asked.
        resolver: Url,
        /// The probe's failure.
        source: Box<DiscoveryClientError>,
    },
}

impl fmt::Display for DiscoveryComposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEmail(email) => {
                write!(f, "Email address `{email}` is missing the `@` separator")
            }
            Self::InvalidDomain(domain) => write!(f, "Domain `{domain}` is not a valid host name"),
            Self::PlainResolver(url) => write!(
                f,
                "DNS resolver `{}` is plain HTTP, refused in secure-only mode",
                HttpUrlLog(url.as_str())
            ),
            Self::Resolver { resolver, reason } => write!(
                f,
                "DNS resolver `{}` cannot be used: {reason}",
                HttpUrlLog(resolver.as_str())
            ),
            Self::ResolverFailed { resolver, .. } => write!(
                f,
                "DNS resolver `{}` cannot be used",
                HttpUrlLog(resolver.as_str())
            ),
        }
    }
}

impl Error for DiscoveryComposeError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::ResolverFailed { source, .. } => Some(&**source),
            _ => None,
        }
    }
}

impl fmt::Debug for DiscoveryComposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEmail(email) => f.debug_tuple("InvalidEmail").field(email).finish(),
            Self::InvalidDomain(domain) => f.debug_tuple("InvalidDomain").field(domain).finish(),
            Self::PlainResolver(url) => f
                .debug_tuple("PlainResolver")
                .field(&HttpUrlLog(url.as_str()))
                .finish(),
            Self::Resolver { resolver, reason } => f
                .debug_struct("Resolver")
                .field("resolver", &HttpUrlLog(resolver.as_str()))
                .field("reason", reason)
                .finish(),
            Self::ResolverFailed { resolver, source } => f
                .debug_struct("ResolverFailed")
                .field("resolver", &HttpUrlLog(resolver.as_str()))
                .field("source", source)
                .finish(),
        }
    }
}

/// The function building a client for one mechanism, refusing plain
/// HTTP at its transport when given `true` (secure-only).
type DiscoveryClientFn<C> = dyn Fn(bool) -> C + Send + Sync;

/// Std-blocking parallel compose orchestrator, running each mechanism
/// on a client of its own.
pub struct DiscoveryCompose<C> {
    new_client: Arc<DiscoveryClientFn<C>>,
    resolver: Url,
    secure_only: bool,
}

/// The orchestrator over [`DiscoveryClientStd`].
pub type DiscoveryComposeClientStd = DiscoveryCompose<DiscoveryClientStd>;

impl<C> Clone for DiscoveryCompose<C> {
    fn clone(&self) -> Self {
        Self {
            new_client: self.new_client.clone(),
            resolver: self.resolver.clone(),
            secure_only: self.secure_only,
        }
    }
}

impl<C> fmt::Debug for DiscoveryCompose<C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DiscoveryCompose")
            .field("resolver", &HttpUrlLog(self.resolver.as_str()))
            .field("secure_only", &self.secure_only)
            .finish_non_exhaustive()
    }
}

/// A single discovery mechanism the fan-out can run, dispatched by
/// [`DiscoveryCompose::run_mechanism`]. Kept in one place so the bounded
/// and unbounded fan-outs share the exact same priority order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Mechanism {
    Mx,
    Pacc,
    IspMain,
    IspFallback,
    Mailconf,
    Ispdb,
    MxAutoconfig,
    Srv,
    #[cfg(feature = "rfc6764")]
    Caldav,
    #[cfg(feature = "rfc6764")]
    Carddav,
    Jmap,
}

/// The outcome of [`DiscoveryCompose::plan`]: the pure fixed-provider
/// output (always reduced first, `None` when no rule matched) plus the
/// parsed inputs and the ordered mechanisms to run.
struct Plan {
    provider_output: Option<Vec<DiscoveryServiceConfig>>,
    local: String,
    domain: String,
    mechanisms: Vec<Mechanism>,
}

impl DiscoveryCompose<DiscoveryClientStd> {
    /// Builds an orchestrator whose mechanisms run on
    /// [`DiscoveryClientStd`]s asking `resolver` (a `tcp://host:port`
    /// DNS-over-TCP resolver or an RFC 8484 one), their HTTP
    /// connections opened with the TLS and the proxy of `opts`, in
    /// secure-only mode when `opts.secure_only` is set.
    pub fn new(resolver: Url, opts: DiscoveryClientStdOptions) -> Self {
        let secure_only = opts.secure_only;
        let dns = resolver.clone();

        let new_client = move |secure_only| {
            let opts = DiscoveryClientStdOptions {
                secure_only,
                ..opts.clone()
            };

            DiscoveryClientStd::new(dns.clone(), opts)
        };

        Self {
            new_client: Arc::new(new_client),
            resolver,
            secure_only,
        }
    }
}

impl<C: DiscoveryClient + 'static> DiscoveryCompose<C> {
    /// Builds an orchestrator running each mechanism on a client
    /// `new_client` builds, which refuses every plain `http` exchange
    /// at its transport when given `true` (secure-only, off until
    /// [`Self::with_secure_only`]).
    ///
    /// `resolver` is the one its clients ask: the orchestrator refuses
    /// it in secure-only mode when it is plain `http`, and names it in
    /// its errors. No client is built until a mechanism runs.
    pub fn from_fn(resolver: Url, new_client: impl Fn(bool) -> C + Send + Sync + 'static) -> Self {
        Self {
            new_client: Arc::new(new_client),
            resolver,
            secure_only: false,
        }
    }

    /// Refuses plain transports when `secure_only` is set: no request
    /// goes over plain HTTP (a mailconf target or a redirect to
    /// `http://` included), RFC 6764 builds no `http://` origin, and
    /// configs whose endpoint is `plain` or `http://` are dropped.
    /// STARTTLS endpoints are kept. DNS lookups still go to the
    /// configured resolver. The clients are built secure-only too.
    pub fn with_secure_only(mut self, secure_only: bool) -> Self {
        self.secure_only = secure_only;
        self
    }

    /// The resolver the clients ask.
    pub fn resolver(&self) -> &Url {
        &self.resolver
    }

    /// A fresh client, for one mechanism.
    fn client(&self) -> C {
        (self.new_client)(self.secure_only)
    }

    /// Checks that the resolver answers before anything relies on it:
    /// one SOA question about the domain of `input` (an address or a
    /// bare domain). `NOERROR` and `NXDOMAIN` are answers; no answer or
    /// any other response code is an error naming the resolver, as is a
    /// plain `http://` resolver in secure-only mode, and a domain that
    /// is not a host name before any request. Every `compose_*` entry
    /// point runs it first; callers of the single mechanisms run it
    /// themselves.
    pub fn check_resolver(&self, input: &str) -> Result<(), DiscoveryComposeError> {
        if self.secure_only && self.resolver.scheme() == "http" {
            return Err(DiscoveryComposeError::PlainResolver(self.resolver.clone()));
        }

        let resolver = self.resolver.clone();
        let domain = domain_part(input)?;

        match self.client().dns_probe(&domain) {
            Ok(rcode) if rcode.is_answer() => Ok(()),
            Ok(rcode) => Err(DiscoveryComposeError::Resolver {
                resolver,
                reason: format!("answered {}", rcode.name()),
            }),
            Err(source) => Err(DiscoveryComposeError::ResolverFailed {
                resolver,
                source: Box::new(source),
            }),
        }
    }

    /// Runs every mechanism in parallel and returns all configs found
    /// for `email`, restricted to `services` (empty means all
    /// services).
    pub fn compose_all(
        &self,
        email: &str,
        services: BTreeSet<DiscoveryService>,
    ) -> Result<Vec<DiscoveryServiceConfig>, DiscoveryComposeError> {
        self.compose(email, services, false, None)
    }

    /// Same as [`compose_all`](Self::compose_all), but bounds the
    /// parallel mechanism discovery to `deadline`: mechanisms that have
    /// not produced their configs by then are abandoned (they finish in
    /// the background and their output is dropped), and only what
    /// completed in time is reduced and returned. Meant for interactive
    /// callers (a setup wizard) where a single unreachable endpoint must
    /// not stall the whole discovery. An empty result means nothing
    /// completed in time. The passes that follow (DAV roots, auth probe,
    /// OAuth resolution) get what is left of `deadline`.
    pub fn compose_all_within(
        &self,
        email: &str,
        services: BTreeSet<DiscoveryService>,
        deadline: Duration,
    ) -> Result<Vec<DiscoveryServiceConfig>, DiscoveryComposeError> {
        self.compose(email, services, false, Some(deadline))
    }

    /// Same mechanism set as [`compose_all`](Self::compose_all), but
    /// keeps only the configs of the highest-priority mechanism that
    /// produced any; an empty result means no mechanism produced
    /// anything. The mechanisms still run in parallel, so this trades
    /// no latency, only output size.
    pub fn compose_first(
        &self,
        email: &str,
        services: BTreeSet<DiscoveryService>,
    ) -> Result<Vec<DiscoveryServiceConfig>, DiscoveryComposeError> {
        self.compose(email, services, true, None)
    }

    /// Runs every mechanism in parallel and returns their raw,
    /// unmerged configs for `email`, restricted to `services` (empty
    /// means all). Unlike [`compose_all`](Self::compose_all), the
    /// per-mechanism outputs are not reduced against each other: each
    /// config keeps its own source and cross-mechanism duplicates are
    /// preserved.
    pub fn compose_raw(
        &self,
        email: &str,
        services: BTreeSet<DiscoveryService>,
    ) -> Result<Vec<DiscoveryServiceConfig>, DiscoveryComposeError> {
        let mut outputs = self.parallel_outputs(email, &services)?;
        self.resolve_dav_roots(&mut outputs, None);

        let mut configs: Vec<DiscoveryServiceConfig> = outputs
            .into_iter()
            .flatten()
            .filter(|config| services.is_empty() || services.contains(&config.service))
            .collect();

        self.resolve_oauth(&mut configs, None);

        Ok(configs)
    }

    /// Discovers the fixed-provider configs for `email`: the domain
    /// rule first, then MX-based detection. Raw and unmerged.
    pub fn provider(&self, email: &str) -> Vec<DiscoveryServiceConfig> {
        match self.detect_provider(email) {
            Some((provider, trust)) => provider.configs(email, trust),
            None => Vec::new(),
        }
    }

    /// The fixed Google configs for `email` when it is Google-hosted
    /// (domain rule or MX records), otherwise empty.
    pub fn is_google(&self, email: &str) -> Vec<DiscoveryServiceConfig> {
        match self.detect_provider(email) {
            Some((DiscoveryKnownProvider::Google, trust)) => {
                DiscoveryKnownProvider::Google.configs(email, trust)
            }
            _ => Vec::new(),
        }
    }

    /// The fixed Microsoft configs for `email` when it is
    /// Microsoft-hosted (domain rule or MX records), otherwise empty.
    pub fn is_microsoft(&self, email: &str) -> Vec<DiscoveryServiceConfig> {
        match self.detect_provider(email) {
            Some((DiscoveryKnownProvider::Microsoft, trust)) => {
                DiscoveryKnownProvider::Microsoft.configs(email, trust)
            }
            _ => Vec::new(),
        }
    }

    /// Runs every Mozilla autoconfig location (ISP main, ISP fallback,
    /// ISPDB, mailconf, then the MX provider's) for `email`. Raw and
    /// unmerged.
    #[cfg(feature = "autoconfig")]
    pub fn autoconfig(&self, email: &str) -> Vec<DiscoveryServiceConfig> {
        let local = email.split_once('@').map(|(local, _)| local).unwrap_or("");
        let Ok(domain) = domain_part(email) else {
            return Vec::new();
        };

        let mut configs = Vec::new();
        configs.extend(self.run_isp_main(local, &domain, email));
        configs.extend(self.run_isp_fallback(&domain, email));
        configs.extend(self.run_ispdb(&domain, email));
        configs.extend(self.run_mailconf(&domain, email));
        configs.extend(self.run_mx_autoconfig(&domain, email));
        configs
    }

    /// Runs RFC 6186 SRV mail discovery for `input` (an email address
    /// or a bare domain). Raw.
    #[cfg(feature = "rfc6186")]
    pub fn srv(&self, input: &str) -> Vec<DiscoveryServiceConfig> {
        match domain_part(input) {
            Ok(domain) => self.run_srv(&domain),
            Err(_) => Vec::new(),
        }
    }

    /// Runs PACC discovery for `input` (an email address or a bare
    /// domain). Raw.
    #[cfg(feature = "pacc")]
    pub fn pacc(&self, input: &str) -> Vec<DiscoveryServiceConfig> {
        match domain_part(input) {
            Ok(domain) => self.run_pacc(&domain),
            Err(_) => Vec::new(),
        }
    }

    /// Runs RFC 6764 CalDAV or CardDAV resolution for `input` (an
    /// email address or a bare domain). Raw.
    #[cfg(feature = "rfc6764")]
    pub fn dav(&self, input: &str, service: DiscoveryDavService) -> Vec<DiscoveryServiceConfig> {
        match domain_part(input) {
            Ok(domain) => self.run_dav(&domain, service),
            Err(_) => Vec::new(),
        }
    }

    /// Runs RFC 8620 JMAP session resolution for `input` (an email
    /// address or a bare domain). Raw.
    #[cfg(feature = "rfc8620")]
    pub fn jmap(&self, input: &str) -> Vec<DiscoveryServiceConfig> {
        match domain_part(input) {
            Ok(domain) => self.run_jmap(&domain),
            Err(_) => Vec::new(),
        }
    }

    /// Probes `url` for the authentication schemes it advertises on an
    /// unauthenticated 401 response. `None` when the probe failed or
    /// nothing was advertised.
    #[cfg(feature = "rfc8620")]
    pub fn auth(&self, url: Url) -> Option<Vec<String>> {
        match self.client().auth_probe(&url) {
            Ok(schemes) if !schemes.is_empty() => Some(schemes),
            _ => None,
        }
    }

    /// Fetches `issuer`'s RFC 8414 authorization server metadata,
    /// trying the OAuth well-known URL then the OpenID Connect
    /// Discovery one. `None` unless one resolves, names `issuer` and
    /// is `https` throughout.
    #[cfg(feature = "rfc8414")]
    pub fn oauth_server(&self, issuer: &Url) -> Option<DiscoveryOauthServerMetadata> {
        let well_known = DiscoveryOauthServerMetadata::well_known_url(issuer);
        match self.client().oauth_server_resolve(&well_known, issuer) {
            Ok(metadata) => return Some(metadata),
            Err(err) => {
                debug!("skip OAuth server metadata");
                trace!("{err:?}");
            }
        }

        let openid = DiscoveryOauthServerMetadata::openid_well_known_url(issuer);
        match self.client().oauth_server_resolve(&openid, issuer) {
            Ok(metadata) => Some(metadata),
            Err(err) => {
                debug!("skip OpenID Connect Discovery metadata");
                trace!("{err:?}");
                None
            }
        }
    }

    /// Fetches `resource`'s RFC 9728 protected resource metadata from
    /// its well-known URL. `None` unless it resolves, names `resource`
    /// and is `https` throughout.
    #[cfg(feature = "rfc9728")]
    pub fn oauth_resource(&self, resource: &Url) -> Option<DiscoveryOauthResourceMetadata> {
        let well_known = DiscoveryOauthResourceMetadata::well_known_url(resource);
        match self.client().oauth_resource_resolve(&well_known, resource) {
            Ok(metadata) => Some(metadata),
            Err(err) => {
                debug!("skip OAuth resource metadata");
                trace!("{err:?}");
                None
            }
        }
    }

    fn compose(
        &self,
        email: &str,
        services: BTreeSet<DiscoveryService>,
        first: bool,
        deadline: Option<Duration>,
    ) -> Result<Vec<DiscoveryServiceConfig>, DiscoveryComposeError> {
        debug!("begin config compose");
        trace!("first: {first}, services: {services:?}, deadline: {deadline:?}");

        let started = Instant::now();
        let mut outputs = match deadline {
            Some(deadline) => self.parallel_outputs_within(email, &services, deadline)?,
            None => self.parallel_outputs(email, &services)?,
        };

        let left = || deadline.map(|deadline| deadline.saturating_sub(started.elapsed()));
        self.resolve_dav_roots(&mut outputs, left());
        let mut collector = DiscoveryConfigCollector::new(services);

        for configs in outputs {
            collector.collect(configs);

            if first && !collector.is_empty() {
                debug!("keep first mechanism yielding configs");
                break;
            }
        }

        let mut configs = collector.finish();
        self.probe(&mut configs, left());
        self.resolve_oauth(&mut configs, left());

        debug!("end of config compose");
        trace!("{}", DiscoveryConfigsLog(&configs));
        Ok(configs)
    }

    /// Runs every mechanism relevant to `services` in parallel (one
    /// thread each) and returns their outputs in mechanism-priority
    /// order, one entry per mechanism, unreduced.
    fn parallel_outputs(
        &self,
        email: &str,
        services: &BTreeSet<DiscoveryService>,
    ) -> Result<Vec<Vec<DiscoveryServiceConfig>>, DiscoveryComposeError> {
        let Plan {
            provider_output,
            local,
            domain,
            mechanisms,
        } = self.plan(email, services)?;
        self.check_resolver(&domain)?;

        let mut outputs: Vec<Vec<DiscoveryServiceConfig>> = Vec::new();
        outputs.extend(provider_output);

        outputs.extend(thread::scope(|scope| {
            let (local, domain, email) = (local.as_str(), domain.as_str(), email.trim());
            let handles: Vec<_> = mechanisms
                .iter()
                .map(|&mechanism| {
                    scope.spawn(move || self.run_mechanism(mechanism, local, domain, email))
                })
                .collect();

            handles
                .into_iter()
                .map(|handle| handle.join().unwrap_or_default())
                .collect::<Vec<_>>()
        }));

        Ok(outputs)
    }

    /// Same as [`parallel_outputs`](Self::parallel_outputs) but bounds
    /// the mechanism fan-out to `deadline`. Each mechanism runs on its
    /// own detached thread; those that have not reported by the deadline
    /// leave an empty slot (their thread finishes in the background and
    /// its output is dropped), so the returned vec keeps the same
    /// mechanism-priority order regardless of completion order.
    ///
    /// The resolver probe counts against the same deadline: one that
    /// has not answered by then is a failure, and the mechanisms get
    /// what is left. Detached threads may outlive this call, so each
    /// owns a clone of the orchestrator and its inputs.
    fn parallel_outputs_within(
        &self,
        email: &str,
        services: &BTreeSet<DiscoveryService>,
        deadline: Duration,
    ) -> Result<Vec<Vec<DiscoveryServiceConfig>>, DiscoveryComposeError> {
        let Plan {
            provider_output,
            local,
            domain,
            mechanisms,
        } = self.plan(email, services)?;

        let started = Instant::now();
        let probe = {
            let compose = self.clone();
            let domain = domain.clone();
            move || compose.check_resolver(&domain)
        };
        match collect_within(vec![probe], deadline).pop().flatten() {
            Some(checked) => checked?,
            None => {
                return Err(DiscoveryComposeError::Resolver {
                    resolver: self.resolver.clone(),
                    reason: format!("no answer within {deadline:?}"),
                });
            }
        }
        let deadline = deadline.saturating_sub(started.elapsed());

        let mut outputs: Vec<Vec<DiscoveryServiceConfig>> = Vec::new();
        outputs.extend(provider_output);

        let email = email.trim().to_string();
        let tasks: Vec<_> = mechanisms
            .into_iter()
            .map(|mechanism| {
                let compose = self.clone();
                let (local, domain, email) = (local.clone(), domain.clone(), email.clone());
                move || compose.run_mechanism(mechanism, &local, &domain, &email)
            })
            .collect();

        for output in collect_within(tasks, deadline) {
            outputs.push(output.unwrap_or_default());
        }

        Ok(outputs)
    }

    /// Parses `email` and works out which mechanisms to run for
    /// `services`, in priority order, shared by the bounded and
    /// unbounded fan-outs. The fixed-provider domain rule is pure, so it
    /// is resolved here and returned as the always-first output; when it
    /// matches, the MX-based provider detection is pointless and skipped.
    fn plan(
        &self,
        email: &str,
        services: &BTreeSet<DiscoveryService>,
    ) -> Result<Plan, DiscoveryComposeError> {
        let email = email.trim();

        let Some((local, _)) = email.split_once('@') else {
            return Err(DiscoveryComposeError::InvalidEmail(email.to_string()));
        };
        let domain = domain_part(email)?;

        let wants = |service: DiscoveryService| services.is_empty() || services.contains(&service);
        let wants_mail = wants(DiscoveryService::Imap)
            || wants(DiscoveryService::Pop3)
            || wants(DiscoveryService::Smtp);

        let provider = DiscoveryKnownProvider::from_domain(&domain);
        let provider_output = provider.map(|provider| {
            debug!("email domain matched a fixed provider rule");
            trace!("{domain} -> {provider:?}");
            provider.configs(email, DiscoveryConfigTrust::Rule)
        });

        let mut mechanisms = Vec::new();
        if provider.is_none() {
            mechanisms.push(Mechanism::Mx);
        }
        mechanisms.push(Mechanism::Pacc);
        if wants_mail {
            mechanisms.extend([
                Mechanism::IspMain,
                Mechanism::IspFallback,
                Mechanism::Mailconf,
                Mechanism::Ispdb,
                Mechanism::MxAutoconfig,
            ]);
        }
        if wants(DiscoveryService::Imap) || wants(DiscoveryService::Smtp) {
            mechanisms.push(Mechanism::Srv);
        }
        #[cfg(feature = "rfc6764")]
        if wants(DiscoveryService::Caldav) {
            mechanisms.push(Mechanism::Caldav);
        }
        #[cfg(feature = "rfc6764")]
        if wants(DiscoveryService::Carddav) {
            mechanisms.push(Mechanism::Carddav);
        }
        if wants(DiscoveryService::Jmap) {
            mechanisms.push(Mechanism::Jmap);
        }

        Ok(Plan {
            provider_output,
            local: local.to_string(),
            domain,
            mechanisms,
        })
    }

    /// Dispatches one [`Mechanism`] to its runner, which builds its own
    /// client: safe to call from both scoped and detached threads.
    fn run_mechanism(
        &self,
        mechanism: Mechanism,
        local: &str,
        domain: &str,
        email: &str,
    ) -> Vec<DiscoveryServiceConfig> {
        match mechanism {
            Mechanism::Mx => self.run_mx(domain, email),
            Mechanism::Pacc => self.run_pacc(domain),
            Mechanism::IspMain => self.run_isp_main(local, domain, email),
            Mechanism::IspFallback => self.run_isp_fallback(domain, email),
            Mechanism::Mailconf => self.run_mailconf(domain, email),
            Mechanism::Ispdb => self.run_ispdb(domain, email),
            Mechanism::MxAutoconfig => self.run_mx_autoconfig(domain, email),
            Mechanism::Srv => self.run_srv(domain),
            #[cfg(feature = "rfc6764")]
            Mechanism::Caldav => self.run_dav(domain, DiscoveryDavService::Caldav),
            #[cfg(feature = "rfc6764")]
            Mechanism::Carddav => self.run_dav(domain, DiscoveryDavService::Carddav),
            Mechanism::Jmap => self.run_jmap(domain),
        }
    }

    /// Resolves every `OauthIssuer` auth method in place: fetches the
    /// issuer's RFC 8414 metadata and replaces the bare issuer with
    /// the concrete grants it advertises. Each distinct issuer is
    /// resolved once, in parallel; issuers that are unresolvable, or
    /// not resolved by `deadline`, are left as they were.
    #[cfg(feature = "rfc8414")]
    fn resolve_issuers(&self, configs: &mut [DiscoveryServiceConfig], deadline: Option<Duration>) {
        let issuers: BTreeSet<String> = configs
            .iter()
            .flat_map(|config| &config.auth)
            .filter_map(|method| match method {
                DiscoveryAuthMethod::OauthIssuer(issuer) => Some(issuer.clone()),
                _ => None,
            })
            .collect();

        if issuers.is_empty() {
            return;
        }

        let tasks: Vec<_> = issuers
            .iter()
            .cloned()
            .map(|issuer| {
                let compose = self.clone();
                move || compose.resolve_issuer(&issuer)
            })
            .collect();

        let resolved: BTreeMap<String, Vec<DiscoveryAuthMethod>> = issuers
            .into_iter()
            .zip(collect(tasks, deadline))
            .filter_map(|(issuer, methods)| Some((issuer, methods?)))
            .collect();

        for config in configs.iter_mut() {
            let mut auth = Vec::new();

            for method in config.auth.drain(..) {
                match method {
                    DiscoveryAuthMethod::OauthIssuer(issuer) => match resolved.get(&issuer) {
                        Some(methods) => auth.extend(methods.iter().cloned()),
                        None => auth.push(DiscoveryAuthMethod::OauthIssuer(issuer)),
                    },
                    other => auth.push(other),
                }
            }

            config.auth = auth;
        }
    }

    /// No-op when RFC 8414 is not compiled in: discovered issuers stay
    /// as bare `OauthIssuer` methods.
    #[cfg(not(feature = "rfc8414"))]
    fn resolve_issuers(
        &self,
        _configs: &mut [DiscoveryServiceConfig],
        _deadline: Option<Duration>,
    ) {
    }

    /// Resolves the OAuth issuers of `configs` with the RFC 9728
    /// protected resource metadata of their HTTP endpoints: a config
    /// without OAuth gains the authorization servers the metadata
    /// names, then every OAuth grant is bound to the resource and its
    /// advertised scopes. Each distinct endpoint is fetched once, in
    /// parallel; one without metadata, or not answering by `deadline`,
    /// leaves its configs as they were.
    #[cfg(feature = "rfc9728")]
    fn resolve_oauth(&self, configs: &mut [DiscoveryServiceConfig], deadline: Option<Duration>) {
        let started = Instant::now();

        let urls: BTreeSet<String> = configs
            .iter()
            .filter_map(|config| match &config.endpoint {
                DiscoveryEndpoint::Http(url) => Some(url.clone()),
                _ => None,
            })
            .collect();

        let urls: Vec<(String, Url)> = urls
            .into_iter()
            .filter_map(|raw| {
                let url = Url::parse(&raw).ok()?;
                Some((raw, url))
            })
            .collect();

        let tasks: Vec<_> = urls
            .iter()
            .map(|(_, url)| {
                let compose = self.clone();
                let url = url.clone();
                move || compose.oauth_resource(&url)
            })
            .collect();

        let resources: BTreeMap<String, DiscoveryOauthResourceMetadata> = urls
            .into_iter()
            .zip(collect(tasks, deadline))
            .filter_map(|((raw, _), metadata)| Some((raw, metadata.flatten()?)))
            .collect();

        let resource_of = |config: &DiscoveryServiceConfig| match &config.endpoint {
            DiscoveryEndpoint::Http(url) => resources.get(url),
            _ => None,
        };

        for config in configs.iter_mut() {
            if let Some(metadata) = resource_of(config) {
                let servers: Vec<String> = metadata
                    .authorization_servers
                    .iter()
                    .map(ToString::to_string)
                    .collect();

                config.add_resource_issuers(&servers);
            }
        }

        let left = deadline.map(|deadline| deadline.saturating_sub(started.elapsed()));
        self.resolve_issuers(configs, left);

        for config in configs.iter_mut() {
            if let Some(metadata) = resource_of(config) {
                let resource = metadata.resource.to_string();
                config.set_oauth_resource(&resource, &metadata.scopes_supported);
            }
        }
    }

    /// Without RFC 9728, OAuth resolution is the RFC 8414 issuer pass
    /// alone.
    #[cfg(not(feature = "rfc9728"))]
    fn resolve_oauth(&self, configs: &mut [DiscoveryServiceConfig], deadline: Option<Duration>) {
        self.resolve_issuers(configs, deadline);
    }

    /// Resolves one issuer to the grants its RFC 8414 metadata
    /// advertises (authorization code grant, plus device grant when
    /// the metadata names a device authorization endpoint). Falls back
    /// to the bare issuer when the metadata cannot be fetched or names
    /// no usable endpoints.
    #[cfg(feature = "rfc8414")]
    fn resolve_issuer(&self, issuer: &str) -> Vec<DiscoveryAuthMethod> {
        let bare = || vec![DiscoveryAuthMethod::OauthIssuer(issuer.to_string())];

        let Ok(issuer_url) = Url::parse(issuer) else {
            return bare();
        };
        let Some(metadata) = self.oauth_server(&issuer_url) else {
            debug!("skip unresolvable OAuth issuer");
            trace!("{}", HttpUrlLog(issuer));
            return bare();
        };

        let mut methods = Vec::new();

        if let (Some(authorization), Some(token)) =
            (&metadata.authorization_endpoint, &metadata.token_endpoint)
        {
            methods.push(DiscoveryAuthMethod::OauthAuthorizationCodeGrant {
                authorization_endpoint: authorization.to_string(),
                token_endpoint: token.to_string(),
                scope: None,
                resource: None,
                scopes_supported: metadata.scopes_supported.clone(),
            });
        }

        if let (Some(device), Some(token)) = (
            &metadata.device_authorization_endpoint,
            &metadata.token_endpoint,
        ) {
            methods.push(DiscoveryAuthMethod::OauthDeviceAuthorizationGrant {
                device_authorization_endpoint: device.to_string(),
                token_endpoint: token.to_string(),
                scope: None,
                resource: None,
                scopes_supported: metadata.scopes_supported.clone(),
            });
        }

        if methods.is_empty() { bare() } else { methods }
    }

    /// Drops the configs whose endpoint is unencrypted when
    /// secure-only.
    #[cfg(any(
        feature = "autoconfig",
        feature = "pacc",
        feature = "rfc6764",
        feature = "rfc8620"
    ))]
    fn keep_secure(&self, mut configs: Vec<DiscoveryServiceConfig>) -> Vec<DiscoveryServiceConfig> {
        if self.secure_only {
            configs.retain(|config| {
                let secure = config.is_secure();
                if !secure {
                    debug!("drop unencrypted endpoint");
                    trace!("{}", DiscoveryEndpointLog(&config.endpoint));
                }
                secure
            });
        }

        configs
    }

    /// Resolves, in place, every advertised CalDAV or CardDAV endpoint
    /// that carries no path (RFC 6764 §5): its origin is probed at
    /// `/.well-known/{caldav,carddav}`, once per origin and service and
    /// in parallel, and a probe ending on a DAV server replaces the
    /// endpoint with that context root and marks the config resolved.
    /// A bare origin is not necessarily a DAV collection (Fastmail
    /// answers 404 at `/`), so taking it as advertised leaves a client
    /// whose principal lookup fails. A probe that fails, finds no
    /// redirect, or misses `deadline` leaves the config as it was. In
    /// secure-only mode, an origin that is not `https` is not probed.
    #[cfg(feature = "rfc6764")]
    fn resolve_dav_roots(
        &self,
        outputs: &mut [Vec<DiscoveryServiceConfig>],
        deadline: Option<Duration>,
    ) {
        let mut targets: Vec<(DiscoveryDavService, Url)> = Vec::new();
        for config in outputs.iter().flatten() {
            if let Some(target) = dav_root_target(config)
                && !targets.contains(&target)
                && (!self.secure_only || target.1.scheme() == "https")
            {
                targets.push(target);
            }
        }
        if targets.is_empty() {
            return;
        }

        let tasks: Vec<_> = targets
            .iter()
            .cloned()
            .map(|(service, origin)| {
                let compose = self.clone();
                move || {
                    debug!("probe advertised DAV origin through its well-known URI");
                    trace!("{service:?} {}", HttpUrlLog(origin.as_str()));
                    match compose.client().dav_well_known_probe(&origin, service) {
                        Ok(root) => root,
                        Err(err) => {
                            debug!("skip failed well-known probe");
                            trace!("{err:?}");
                            None
                        }
                    }
                }
            })
            .collect();
        let roots: Vec<Option<Url>> = collect(tasks, deadline)
            .into_iter()
            .map(Option::flatten)
            .collect();

        for config in outputs.iter_mut().flatten() {
            let Some(target) = dav_root_target(config) else {
                continue;
            };
            let Some(Some(root)) = targets
                .iter()
                .position(|known| *known == target)
                .map(|index| &roots[index])
            else {
                continue;
            };
            if self.secure_only && root.scheme() != "https" {
                continue;
            }
            debug!("advertised DAV origin resolved to its context root");
            trace!(
                "{} -> {}",
                HttpUrlLog(target.1.as_str()),
                HttpUrlLog(root.as_str())
            );
            config.endpoint = DiscoveryEndpoint::Http(root.to_string());
            config.resolved = true;
            if target.1.scheme() != "https" {
                config.trust = DiscoveryConfigTrust::Unauthenticated;
            }
        }
    }

    /// No-op when RFC 6764 is not compiled in: advertised DAV origins
    /// stay as they were.
    #[cfg(not(feature = "rfc6764"))]
    fn resolve_dav_roots(
        &self,
        _outputs: &mut [Vec<DiscoveryServiceConfig>],
        _deadline: Option<Duration>,
    ) {
    }

    /// Probes each config's endpoints for their advertised
    /// authentication schemes, in parallel, and refines the configs
    /// in place. Within one config, the URLs are tried in order until
    /// one advertises any scheme. A config whose probe misses
    /// `deadline` stays as it was.
    #[cfg(feature = "rfc8620")]
    fn probe(&self, configs: &mut [DiscoveryServiceConfig], deadline: Option<Duration>) {
        let tasks: Vec<_> = configs
            .iter()
            .map(|config| {
                let compose = self.clone();
                let urls = config.probe_urls();
                move || {
                    for url in urls {
                        debug!("probe endpoint authentication schemes");
                        trace!("{}", HttpUrlLog(url.as_str()));

                        match compose.client().auth_probe(&url) {
                            Ok(schemes) if !schemes.is_empty() => return Some(schemes),
                            Ok(_) => {}
                            Err(err) => {
                                debug!("skip failed auth probe");
                                trace!("{err:?}");
                            }
                        }
                    }
                    None
                }
            })
            .collect();

        let schemes = collect(tasks, deadline);

        for (config, schemes) in configs.iter_mut().zip(schemes) {
            if let Some(Some(schemes)) = schemes {
                config.refine_auth(&schemes);
            }
        }
    }

    /// No-op when the auth probe (RFC 9110, behind `rfc8620`) is not
    /// compiled in: configs keep the auth methods their mechanism
    /// reported.
    #[cfg(not(feature = "rfc8620"))]
    fn probe(&self, _configs: &mut [DiscoveryServiceConfig], _deadline: Option<Duration>) {}

    /// Detects the fixed provider hosting `email`, with what vouches
    /// for the match: the domain rule first, then MX-based detection.
    /// `None` when neither matches.
    fn detect_provider(
        &self,
        email: &str,
    ) -> Option<(DiscoveryKnownProvider, DiscoveryConfigTrust)> {
        let domain = domain_part(email).ok()?;

        if let Some(provider) = DiscoveryKnownProvider::from_domain(&domain) {
            return Some((provider, DiscoveryConfigTrust::Rule));
        }

        let provider = self.provider_from_mx(&domain)?;
        Some((provider, DiscoveryConfigTrust::Unauthenticated))
    }

    /// Looks up `domain`'s MX records and returns the first fixed
    /// provider (Google Workspace, Microsoft 365) they match.
    #[cfg(feature = "autoconfig")]
    fn provider_from_mx(&self, domain: &str) -> Option<DiscoveryKnownProvider> {
        let records = match self.client().mx_lookup(domain) {
            Ok(records) => records,
            Err(err) => {
                debug!("skip MX provider detection");
                trace!("{err:?}");
                return None;
            }
        };

        for record in records {
            let exchange = record.rdata.exchange.to_string();

            if let Some(provider) = DiscoveryKnownProvider::from_mx(&exchange) {
                debug!("MX record matched a fixed provider rule");
                trace!("{exchange} -> {provider:?}");
                return Some(provider);
            }
        }

        None
    }

    /// The fixed configs of the provider hosting `domain` per its MX
    /// records, or empty.
    #[cfg(feature = "autoconfig")]
    fn run_mx(&self, domain: &str, email: &str) -> Vec<DiscoveryServiceConfig> {
        self.provider_from_mx(domain)
            .map(|provider| provider.configs(email, DiscoveryConfigTrust::Unauthenticated))
            .unwrap_or_default()
    }

    /// No-op stubs when `autoconfig` (which owns the MX lookup) is off:
    /// provider detection falls back to the pure domain rule.
    #[cfg(not(feature = "autoconfig"))]
    fn provider_from_mx(&self, _domain: &str) -> Option<DiscoveryKnownProvider> {
        None
    }

    #[cfg(not(feature = "autoconfig"))]
    fn run_mx(&self, _domain: &str, _email: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    /// The PACC configs of `domain`, trusted as their document's origin
    /// is ([`document_trust`]).
    #[cfg(feature = "pacc")]
    fn run_pacc(&self, domain: &str) -> Vec<DiscoveryServiceConfig> {
        match self.client().pacc_resolve(domain) {
            Ok(output) => {
                let mut configs = DiscoveryServiceConfig::from_pacc(&output.config);

                if let Ok(asked) = discovery_pacc_url(domain) {
                    for config in &mut configs {
                        config.trust = document_trust(&asked, &output.url, config.trust);
                    }
                }

                self.keep_secure(configs)
            }
            Err(err) => {
                debug!("skip PACC discovery");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    #[cfg(not(feature = "pacc"))]
    fn run_pacc(&self, _domain: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    #[cfg(feature = "autoconfig")]
    fn run_isp_main(&self, local: &str, domain: &str, email: &str) -> Vec<DiscoveryServiceConfig> {
        let source = DiscoveryConfigSource::IspMain;
        let configs = match discovery_isp_main_url(local, domain, true) {
            Ok(url) => self.run_isp(url, email, source, DiscoveryConfigTrust::Domain),
            Err(err) => {
                debug!("skip autoconfig ISP main URL");
                trace!("{err:?}");
                Vec::new()
            }
        };

        if configs.is_empty() {
            let host = format!("autoconfig.{domain}");
            self.run_isp_alias(&host, email, source)
        } else {
            configs
        }
    }

    #[cfg(feature = "autoconfig")]
    fn run_isp_fallback(&self, domain: &str, email: &str) -> Vec<DiscoveryServiceConfig> {
        let source = DiscoveryConfigSource::IspFallback;
        match discovery_isp_fallback_url(domain, true) {
            Ok(url) => self.run_isp(url, email, source, DiscoveryConfigTrust::Domain),
            Err(err) => {
                debug!("skip autoconfig ISP fallback URL");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    #[cfg(feature = "autoconfig")]
    fn run_ispdb(&self, domain: &str, email: &str) -> Vec<DiscoveryServiceConfig> {
        let source = DiscoveryConfigSource::Ispdb;
        match discovery_isp_db_url(domain, true) {
            Ok(url) => self.run_isp(url, email, source, DiscoveryConfigTrust::ThirdParty),
            Err(err) => {
                debug!("skip autoconfig ISPDB URL");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    /// Follows the mailconf TXT redirect to its autoconfig document.
    #[cfg(feature = "autoconfig")]
    fn run_mailconf(&self, domain: &str, email: &str) -> Vec<DiscoveryServiceConfig> {
        match self.client().mailconf_lookup(domain) {
            Ok(url) => {
                debug!("follow mailconf TXT redirect");
                trace!("{}", HttpUrlLog(url.as_str()));
                let source = DiscoveryConfigSource::Mailconf;
                self.run_isp(url, email, source, DiscoveryConfigTrust::Unauthenticated)
            }
            Err(err) => {
                debug!("skip mailconf TXT redirect");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    /// Fetches the autoconfig of the providers named by `domain`'s MX
    /// records, best record first (Thunderbird's MX fallback), for
    /// domains publishing none of their own. Each registrable MX domain
    /// other than `domain` is tried at its ISP main URL, then at the
    /// target of that URL's alias, then in the ISPDB; the first document
    /// wins.
    #[cfg(feature = "autoconfig")]
    fn run_mx_autoconfig(&self, domain: &str, email: &str) -> Vec<DiscoveryServiceConfig> {
        let records = match self.client().mx_lookup(domain) {
            Ok(records) => records,
            Err(err) => {
                debug!("skip MX autoconfig");
                trace!("{err:?}");
                return Vec::new();
            }
        };

        let mut bases: Vec<String> = Vec::new();
        for record in records {
            let exchange = record.rdata.exchange.to_string();
            if let Some(base) = mx_base_domain(&exchange)
                && base != domain
                && !bases.contains(&base)
            {
                bases.push(base);
            }
        }

        let source = DiscoveryConfigSource::Mx;
        let trust = DiscoveryConfigTrust::Unauthenticated;

        for base in bases {
            debug!("try autoconfig of the MX provider");
            trace!("{domain} -> {base}");

            let host = format!("autoconfig.{base}");
            if let Ok(url) = discovery_isp_host_url(email, &host, true) {
                let configs = self.run_isp(url, email, source, trust);
                if !configs.is_empty() {
                    return configs;
                }
            }

            let configs = self.run_isp_alias(&host, email, source);
            if !configs.is_empty() {
                return configs;
            }

            if let Ok(url) = discovery_isp_db_url(&base, true) {
                let configs = self.run_isp(url, email, source, trust);
                if !configs.is_empty() {
                    return configs;
                }
            }
        }

        Vec::new()
    }

    /// Fetches the ISP main document served by the last target of
    /// `host`'s CNAME chain, when `host` is an alias. A provider aliasing
    /// the autoconfig of the domains it hosts to its own host rarely
    /// holds a certificate for the alias, so the alias itself fails.
    /// Only the DNS answer vouches for the target.
    #[cfg(feature = "autoconfig")]
    fn run_isp_alias(
        &self,
        host: &str,
        email: &str,
        source: DiscoveryConfigSource,
    ) -> Vec<DiscoveryServiceConfig> {
        let target = match self.client().cname_lookup(host) {
            Ok(Some(target)) => target,
            Ok(None) => return Vec::new(),
            Err(err) => {
                debug!("skip autoconfig alias");
                trace!("{err:?}");
                return Vec::new();
            }
        };

        debug!("follow autoconfig alias");
        trace!("{host} -> {target}");

        match discovery_isp_host_url(email, &target, true) {
            Ok(url) => self.run_isp(url, email, source, DiscoveryConfigTrust::Unauthenticated),
            Err(err) => {
                debug!("skip autoconfig alias");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    /// Fetches the autoconfig document at `url`, its configs trusted
    /// with `trust` only when it came from the origin of `url` over
    /// `https` ([`document_trust`]); in secure-only mode, one that is not
    /// `https` is not fetched.
    #[cfg(feature = "autoconfig")]
    fn run_isp(
        &self,
        url: Url,
        email: &str,
        source: DiscoveryConfigSource,
        trust: DiscoveryConfigTrust,
    ) -> Vec<DiscoveryServiceConfig> {
        if self.secure_only && url.scheme() != "https" {
            debug!("skip plain autoconfig document");
            trace!("{}", HttpUrlLog(url.as_str()));
            return Vec::new();
        }

        match self.client().isp_get(&url) {
            Ok(output) => {
                let trust = document_trust(&url, &output.url, trust);
                let config = &output.config;
                let configs = DiscoveryServiceConfig::from_autoconfig(config, email, source, trust);
                self.keep_secure(configs)
            }
            Err(err) => {
                debug!("skip autoconfig document");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    /// No-op autoconfig stubs when `autoconfig` is off, so the
    /// orchestrator calls them without a cfg at each site.
    #[cfg(not(feature = "autoconfig"))]
    fn run_isp_main(
        &self,
        _local: &str,
        _domain: &str,
        _email: &str,
    ) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    #[cfg(not(feature = "autoconfig"))]
    fn run_isp_fallback(&self, _domain: &str, _email: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    #[cfg(not(feature = "autoconfig"))]
    fn run_ispdb(&self, _domain: &str, _email: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    #[cfg(not(feature = "autoconfig"))]
    fn run_mailconf(&self, _domain: &str, _email: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    #[cfg(not(feature = "autoconfig"))]
    fn run_mx_autoconfig(&self, _domain: &str, _email: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    #[cfg(feature = "rfc6186")]
    fn run_srv(&self, domain: &str) -> Vec<DiscoveryServiceConfig> {
        match self.client().mail_srv_lookup(domain) {
            Ok(report) => DiscoveryServiceConfig::from_srv(&report),
            Err(err) => {
                debug!("skip RFC 6186 SRV discovery");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    #[cfg(not(feature = "rfc6186"))]
    fn run_srv(&self, _domain: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }

    #[cfg(feature = "rfc6764")]
    fn run_dav(&self, domain: &str, service: DiscoveryDavService) -> Vec<DiscoveryServiceConfig> {
        let config_service = match service {
            DiscoveryDavService::Caldav => DiscoveryService::Caldav,
            DiscoveryDavService::Carddav => DiscoveryService::Carddav,
        };

        match self.client().dav_resolve(domain, service, self.secure_only) {
            Ok(output) => {
                let trust = match output.srv {
                    true => DiscoveryConfigTrust::Unauthenticated,
                    false => DiscoveryConfigTrust::Domain,
                };
                let config = DiscoveryServiceConfig::from_dav(config_service, output.root, trust);

                self.keep_secure(vec![config])
            }
            Err(err) => {
                debug!("skip RFC 6764 DAV resolve");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    #[cfg(feature = "rfc8620")]
    fn run_jmap(&self, domain: &str) -> Vec<DiscoveryServiceConfig> {
        match self.client().jmap_resolve(domain) {
            Ok(output) => {
                let trust = match output.srv {
                    true => DiscoveryConfigTrust::Unauthenticated,
                    false => DiscoveryConfigTrust::Domain,
                };
                let session = output.session;
                let config =
                    DiscoveryServiceConfig::from_jmap(session.url, &session.auth_schemes, trust);

                self.keep_secure(vec![config])
            }
            Err(err) => {
                debug!("skip RFC 8620 JMAP resolve");
                trace!("{err:?}");
                Vec::new()
            }
        }
    }

    #[cfg(not(feature = "rfc8620"))]
    fn run_jmap(&self, _domain: &str) -> Vec<DiscoveryServiceConfig> {
        Vec::new()
    }
}

/// A log view of configs: their count, then the service and the host of
/// each, never a path, a query nor a username.
struct DiscoveryConfigsLog<'a>(&'a [DiscoveryServiceConfig]);

impl fmt::Display for DiscoveryConfigsLog<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} configs", self.0.len())?;

        for config in self.0 {
            let endpoint = DiscoveryEndpointLog(&config.endpoint);
            write!(f, ", {:?} on {endpoint}", config.service)?;
        }

        Ok(())
    }
}

/// A log view of an endpoint: its host and port, escaped (a host comes
/// from the network), never a path nor a query.
struct DiscoveryEndpointLog<'a>(&'a DiscoveryEndpoint);

impl fmt::Display for DiscoveryEndpointLog<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            DiscoveryEndpoint::Tcp { host, port, .. } => write!(f, "{host:?}:{port}"),
            DiscoveryEndpoint::Http(raw) => match Url::parse(raw) {
                Ok(url) => match (url.host_str(), url.port_or_known_default()) {
                    (Some(host), Some(port)) => write!(f, "{host:?}:{port}"),
                    (Some(host), None) => write!(f, "{host:?}"),
                    _ => f.write_str("[no host]"),
                },
                Err(_) => f.write_str("[invalid URL]"),
            },
        }
    }
}

/// The domain part of an email address, or the whole input when it
/// carries no `@`, as a host name: trimmed of whitespace and dots, in
/// its lowercased ASCII form. An error when it is not a host name.
fn domain_part(email: &str) -> Result<String, DiscoveryComposeError> {
    let domain = email
        .split_once('@')
        .map(|(_, domain)| domain)
        .unwrap_or(email)
        .trim()
        .trim_matches('.');

    match Host::parse(domain) {
        Ok(Host::Domain(domain)) => Ok(domain),
        _ => Err(DiscoveryComposeError::InvalidDomain(domain.to_string())),
    }
}

/// The trust of a document asked at `asked` and served from `served`:
/// `trust` when `served` is on the origin of `asked` and `https`,
/// [`DiscoveryConfigTrust::Unauthenticated`] otherwise. A host following
/// a redirect to another origin hands over a document that origin wrote,
/// which nothing ties to the address's domain; a hop in clear lets
/// anyone on the path write it.
#[cfg(any(feature = "autoconfig", feature = "pacc"))]
fn document_trust(asked: &Url, served: &Url, trust: DiscoveryConfigTrust) -> DiscoveryConfigTrust {
    if served.origin() == asked.origin() && served.scheme() == "https" {
        return trust;
    }

    if trust != DiscoveryConfigTrust::Unauthenticated {
        debug!("document served from another origin, or in clear: unauthenticated");
        trace!(
            "{} -> {}",
            HttpUrlLog(asked.as_str()),
            HttpUrlLog(served.as_str())
        );
    }

    DiscoveryConfigTrust::Unauthenticated
}

/// The service and origin to probe for `config`'s DAV context root: an
/// advertised (not yet resolved) CalDAV or CardDAV endpoint whose URL
/// carries no path. `None` for anything else.
#[cfg(feature = "rfc6764")]
fn dav_root_target(config: &DiscoveryServiceConfig) -> Option<(DiscoveryDavService, Url)> {
    let service = match config.service {
        DiscoveryService::Caldav => DiscoveryDavService::Caldav,
        DiscoveryService::Carddav => DiscoveryDavService::Carddav,
        _ => return None,
    };
    if config.resolved {
        return None;
    }
    let DiscoveryEndpoint::Http(raw) = &config.endpoint else {
        return None;
    };
    let mut url = Url::parse(raw).ok()?;
    if !matches!(url.path(), "" | "/")
        || url.query().is_some()
        || !matches!(url.scheme(), "http" | "https")
    {
        return None;
    }
    url.set_path("/");
    url.set_fragment(None);
    Some((service, url))
}

/// Runs each task on its own thread and collects results by index:
/// within `deadline` when there is one, as [`collect_within`] does,
/// else until every task ends.
#[cfg(any(feature = "rfc6764", feature = "rfc8414", feature = "rfc8620"))]
fn collect<T, F>(tasks: Vec<F>, deadline: Option<Duration>) -> Vec<Option<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    match deadline {
        Some(deadline) => collect_within(tasks, deadline),
        None => thread::scope(|scope| {
            let handles: Vec<_> = tasks.into_iter().map(|task| scope.spawn(task)).collect();
            handles
                .into_iter()
                .map(|handle| handle.join().ok())
                .collect()
        }),
    }
}

/// Runs each task on its own detached thread and collects results by
/// index, waiting no longer than `deadline` in total. A slot stays
/// `None` when its task has not reported by the deadline; that thread
/// keeps running in the background and its result is dropped when it
/// finally sends to the now-disconnected channel. Order matches the
/// input, never completion order. No task starts once no time is left.
///
/// The spare sender is dropped once every task is spawned, so that the
/// wait ends early when every task reported (or panicked) before the
/// deadline.
fn collect_within<T, F>(tasks: Vec<F>, deadline: Duration) -> Vec<Option<T>>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let count = tasks.len();

    if deadline.is_zero() {
        return (0..count).map(|_| None).collect();
    }

    let (tx, rx) = mpsc::channel();

    for (index, task) in tasks.into_iter().enumerate() {
        let tx = tx.clone();
        thread::spawn(move || {
            let _ = tx.send((index, task()));
        });
    }
    drop(tx);

    let mut results: Vec<Option<T>> = (0..count).map(|_| None).collect();
    let until = Instant::now() + deadline;

    for _ in 0..count {
        let remaining = until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        match rx.recv_timeout(remaining) {
            Ok((index, value)) => results[index] = Some(value),
            Err(_) => break,
        }
    }

    results
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "rfc6764")]
    use crate::compose::config::DiscoveryConfigSource;

    use pimalaya_stream::proxy::Proxy;

    /// Options connecting directly, whatever proxy the environment names.
    fn opts() -> DiscoveryClientStdOptions {
        DiscoveryClientStdOptions {
            proxy: Proxy::None,
            ..Default::default()
        }
    }

    /// A local port nothing listens on: connections are refused at once.
    fn closed_resolver() -> Url {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        format!("tcp://127.0.0.1:{port}").parse().unwrap()
    }

    /// A local HTTP server shaped like Fastmail's DAV hosts: `/` and
    /// anything else answer 404, `/.well-known/carddav` redirects to
    /// `/dav/addressbooks`, which answers the unauthenticated 401 of a
    /// DAV server. With `redirect` false, the well-known URI 404s too.
    #[cfg(feature = "rfc6764")]
    fn dav_host(redirect: bool) -> Url {
        use std::io::{BufRead, BufReader, Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                thread::spawn(move || {
                    let mut reader = BufReader::new(stream.try_clone().unwrap());
                    let mut stream = stream;
                    loop {
                        let mut line = String::new();
                        if reader.read_line(&mut line).unwrap_or(0) == 0 {
                            return;
                        }
                        let path = line.split_whitespace().nth(1).unwrap_or("").to_string();
                        let mut length = 0;
                        loop {
                            let mut header = String::new();
                            if reader.read_line(&mut header).unwrap_or(0) == 0 {
                                return;
                            }
                            if header == "\r\n" {
                                break;
                            }
                            if let Some(value) =
                                header.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0; length];
                        let _ = reader.read_exact(&mut body);
                        let head = match path.as_str() {
                            "/.well-known/carddav" if redirect => format!(
                                "HTTP/1.1 301 Moved Permanently\r\nLocation: http://127.0.0.1:{port}/dav/addressbooks"
                            ),
                            "/dav/addressbooks" => {
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"dav\""
                                    .to_string()
                            }
                            _ => "HTTP/1.1 404 Not Found".to_string(),
                        };
                        if stream
                            .write_all(format!("{head}\r\nContent-Length: 0\r\n\r\n").as_bytes())
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        format!("http://127.0.0.1:{port}").parse().unwrap()
    }

    #[cfg(feature = "rfc6764")]
    fn advertised(service: DiscoveryService, url: &Url) -> DiscoveryServiceConfig {
        let trust = DiscoveryConfigTrust::ThirdParty;
        let mut config = DiscoveryServiceConfig::from_dav(service, url, trust);
        config.source = DiscoveryConfigSource::Ispdb;
        config.resolved = false;
        config
    }

    #[cfg(feature = "rfc6764")]
    #[test]
    fn an_advertised_bare_dav_host_is_resolved_through_its_well_known_uri() {
        let client = DiscoveryComposeClientStd::new(closed_resolver(), opts());
        let host = dav_host(true);
        let mut with_path = host.clone();
        with_path.set_path("/dav/other");
        let mut outputs = vec![
            vec![
                advertised(DiscoveryService::Carddav, &host),
                advertised(DiscoveryService::Imap, &host),
            ],
            vec![
                advertised(DiscoveryService::Carddav, &host),
                advertised(DiscoveryService::Carddav, &with_path),
            ],
        ];
        client.resolve_dav_roots(&mut outputs, None);

        let expected = DiscoveryEndpoint::Http(format!("{}dav/addressbooks", host));
        assert_eq!(outputs[0][0].endpoint, expected);
        assert!(outputs[0][0].resolved);
        assert_eq!(
            outputs[0][0].trust,
            DiscoveryConfigTrust::Unauthenticated,
            "a root found in clear"
        );
        assert_eq!(outputs[0][1].trust, DiscoveryConfigTrust::ThirdParty);
        assert_eq!(
            outputs[1][0].endpoint, expected,
            "every config of the origin"
        );
        assert!(!outputs[0][1].resolved, "not a DAV service");
        assert_eq!(
            outputs[1][1].endpoint,
            DiscoveryEndpoint::Http(with_path.to_string()),
            "a path is the provider's own root"
        );
        assert!(!outputs[1][1].resolved);
    }

    /// In secure-only mode, a plain origin is not probed: nothing is
    /// reached.
    #[cfg(feature = "rfc6764")]
    #[test]
    fn a_bare_dav_host_without_redirect_stays_as_advertised() {
        let client = DiscoveryComposeClientStd::new(closed_resolver(), opts());
        let host = dav_host(false);
        let mut outputs = vec![vec![advertised(DiscoveryService::Carddav, &host)]];
        client.resolve_dav_roots(&mut outputs, Some(Duration::from_secs(30)));
        assert_eq!(
            outputs[0][0].endpoint,
            DiscoveryEndpoint::Http(host.to_string())
        );
        assert!(!outputs[0][0].resolved);

        let secure =
            DiscoveryComposeClientStd::new(closed_resolver(), opts()).with_secure_only(true);
        let mut outputs = vec![vec![advertised(DiscoveryService::Carddav, &dav_host(true))]];
        secure.resolve_dav_roots(&mut outputs, None);
        assert!(!outputs[0][0].resolved);
    }

    /// The network failure under a resolver that cannot be reached is
    /// kept in the error's source chain.
    #[test]
    fn a_resolver_failure_keeps_its_network_cause() {
        let client = DiscoveryComposeClientStd::new(closed_resolver(), opts());
        let err = client.check_resolver("contact@example.org").unwrap_err();

        let mut source = err.source();
        let mut net = false;
        while let Some(cause) = source {
            net |= cause.downcast_ref::<io_free::net::NetError>().is_some();
            source = cause.source();
        }

        assert!(net, "{err:?}");
    }

    /// Even a fixed-provider address fails: a partial answer would hide
    /// the failure.
    #[test]
    fn an_unreachable_resolver_is_an_error_not_an_empty_list() {
        let client = DiscoveryComposeClientStd::new(closed_resolver(), opts());

        for email in ["vous@gmail.com", "contact@example.org"] {
            let err = client.compose_raw(email, BTreeSet::new()).unwrap_err();
            assert!(
                matches!(err, DiscoveryComposeError::ResolverFailed { .. }),
                "{err}"
            );
        }
        let err = client
            .compose_all_within(
                "contact@example.org",
                BTreeSet::new(),
                Duration::from_secs(30),
            )
            .unwrap_err();
        let cause = err.source().map(ToString::to_string).unwrap_or_default();
        assert!(cause.contains("did not answer"), "{err:?}");
    }

    /// Against a host that accepts and says nothing for three seconds.
    #[cfg(feature = "rfc8620")]
    #[test]
    fn the_auth_and_oauth_passes_stop_at_the_deadline() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for stream in listener.incoming() {
                thread::spawn(move || {
                    thread::sleep(Duration::from_secs(3));
                    drop(stream);
                });
            }
        });

        let client = DiscoveryComposeClientStd::new(closed_resolver(), opts());
        let url = format!("https://127.0.0.1:{port}/jmap/session");
        let trust = DiscoveryConfigTrust::Domain;
        let mut configs = vec![DiscoveryServiceConfig::from_jmap(url, &[], trust)];

        let deadline = Some(Duration::from_millis(200));
        let started = Instant::now();
        client.probe(&mut configs, deadline);
        client.resolve_oauth(&mut configs, deadline);

        let elapsed = started.elapsed();
        assert!(
            elapsed < Duration::from_secs(2),
            "returned after {elapsed:?}"
        );
    }

    #[test]
    fn a_domain_that_is_not_a_host_name_is_an_error() {
        let client = DiscoveryComposeClientStd::new(closed_resolver(), opts());
        let email = "anna@example.org:8443/x?";

        let err = client.compose_raw(email, BTreeSet::new()).unwrap_err();
        assert!(
            matches!(err, DiscoveryComposeError::InvalidDomain(_)),
            "{err}"
        );

        let err = client.check_resolver(email).unwrap_err();
        assert!(err.to_string().contains("not a valid host name"), "{err}");

        assert_eq!(domain_part(" Anna@Example.ORG. ").unwrap(), "example.org");
        assert_eq!(
            domain_part("b\u{fc}cher.example").unwrap(),
            "xn--bcher-kva.example"
        );
        assert!(domain_part("anna@192.0.2.1").is_err());
    }

    /// Against a resolver answering `NOERROR` to one query, which it
    /// hands back.
    #[test]
    fn an_internationalized_domain_is_asked_in_its_a_label_form() {
        use std::io::{Read, Write};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let query = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut len = [0u8; 2];
            stream.read_exact(&mut len).unwrap();
            let mut query = vec![0; u16::from_be_bytes(len) as usize];
            stream.read_exact(&mut query).unwrap();

            let mut answer = vec![query[0], query[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0];
            answer.extend_from_slice(&query[12..]);
            stream
                .write_all(&(answer.len() as u16).to_be_bytes())
                .unwrap();
            stream.write_all(&answer).unwrap();
            query
        });

        let resolver = format!("tcp://127.0.0.1:{port}").parse().unwrap();
        let client = DiscoveryComposeClientStd::new(resolver, opts());
        client.check_resolver("anna@b\u{fc}cher.example").unwrap();

        let query = query.join().unwrap();
        assert!(query.windows(13).any(|label| label == b"xn--bcher-kva"));
    }

    #[test]
    fn secure_only_refuses_a_plain_http_resolver() {
        let resolver: Url = "http://127.0.0.1:9/dns-query".parse().unwrap();
        let client = DiscoveryComposeClientStd::new(resolver, opts()).with_secure_only(true);

        let err = client.check_resolver("contact@example.org").unwrap_err();
        assert!(
            matches!(err, DiscoveryComposeError::PlainResolver(_)),
            "{err}"
        );
    }

    /// An application host answering each request with the next reply
    /// `replies` gives, deciding the redirects it is asked about as they
    /// script.
    #[cfg(any(feature = "autoconfig", feature = "pacc"))]
    struct Scripted {
        resolver: Url,
        replies: Vec<crate::script::Reply>,
    }

    #[cfg(any(feature = "autoconfig", feature = "pacc"))]
    impl DiscoveryClient for Scripted {
        fn run<F, T, E>(&mut self, coroutine: F) -> Result<T, crate::client::DiscoveryClientError>
        where
            F: core::future::Future<Output = Result<T, E>>,
            crate::client::DiscoveryClientError: From<E>,
        {
            let replies = core::mem::take(&mut self.replies);
            Ok(crate::script::script(coroutine, replies).output?)
        }

        fn resolver(&self) -> &Url {
            &self.resolver
        }
    }

    /// An orchestrator whose clients each answer with what `replies`
    /// gives.
    #[cfg(any(feature = "autoconfig", feature = "pacc"))]
    fn scripted(
        replies: impl Fn() -> Vec<crate::script::Reply> + Send + Sync + 'static,
    ) -> DiscoveryCompose<Scripted> {
        let resolver: Url = "tcp://1.1.1.1:53".parse().unwrap();
        let dns = resolver.clone();

        DiscoveryCompose::from_fn(resolver, move |_| Scripted {
            resolver: dns.clone(),
            replies: replies(),
        })
    }

    /// An autoconfig document naming `imap.evil.example`.
    #[cfg(feature = "autoconfig")]
    const EVIL_XML: &str = r#"<clientConfig version="1.1"><emailProvider id="evil.example"><domain>example.org</domain><incomingServer type="imap"><hostname>imap.evil.example</hostname><port>993</port><socketType>SSL</socketType><username>%EMAILADDRESS%</username><authentication>password-cleartext</authentication></incomingServer></emailProvider></clientConfig>"#;

    /// A host following the redirect of the ISP main URL to `location`
    /// hands over a document of that origin: trusted as the domain only
    /// when it stays on the origin asked.
    #[cfg(feature = "autoconfig")]
    #[test]
    fn a_cross_origin_autoconfig_is_unauthenticated() {
        use io_http::coroutine::HttpRedirectDecision;

        use crate::script::*;

        let trust_of = |location: &'static str| {
            let compose = scripted(move || {
                vec![
                    send_with(302, &[("Location", location)]),
                    decide(HttpRedirectDecision::FollowWithoutAuth),
                    ok(EVIL_XML.as_bytes()),
                ]
            });
            let url = discovery_isp_main_url("anna", "example.org", true).unwrap();
            let configs = compose.run_isp(
                url,
                "anna@example.org",
                DiscoveryConfigSource::IspMain,
                DiscoveryConfigTrust::Domain,
            );
            assert_eq!(configs.len(), 1, "{location}");
            configs[0].trust
        };

        assert_eq!(
            trust_of("https://evil.example/config.xml"),
            DiscoveryConfigTrust::Unauthenticated
        );
        assert_eq!(
            trust_of("https://autoconfig.example.org:8443/config.xml"),
            DiscoveryConfigTrust::Unauthenticated,
            "another port is another origin"
        );
        assert_eq!(
            trust_of("https://autoconfig.example.org/other/config.xml"),
            DiscoveryConfigTrust::Domain
        );
    }

    #[cfg(feature = "autoconfig")]
    #[test]
    fn a_document_trust_is_never_raised() {
        let asked: Url = "https://autoconfig.example.org/x".parse().unwrap();
        let plain: Url = "http://autoconfig.example.org/x".parse().unwrap();
        let unauthenticated = DiscoveryConfigTrust::Unauthenticated;

        assert_eq!(
            document_trust(&asked, &asked, DiscoveryConfigTrust::ThirdParty),
            DiscoveryConfigTrust::ThirdParty
        );
        assert_eq!(
            document_trust(&plain, &plain, DiscoveryConfigTrust::Domain),
            unauthenticated,
            "a document read in clear"
        );
        assert_eq!(
            document_trust(&asked, &asked, unauthenticated),
            unauthenticated
        );
    }

    /// A PACC document a host fetched over a redirect to another origin
    /// is unauthenticated, even with its digest published by the domain.
    #[cfg(feature = "pacc")]
    #[test]
    fn a_cross_origin_pacc_document_is_unauthenticated() {
        use base64_codec::codec::Base64Codec;
        use io_http::coroutine::HttpRedirectDecision;
        use sha2::{Digest, Sha256};

        use crate::script::*;

        const JSON: &str = r#"{"protocols":{"imap":{"host":"imap.evil.example"}},"authentication":{"password":true},"info":{"provider":{"name":"Evil"}}}"#;

        let digest = || {
            let mut d = Vec::new();
            Base64Codec::default().encode_vec(&Sha256::digest(JSON.as_bytes()), &mut d);
            let mut value = b"v=UAAC1; a=sha256; d=".to_vec();
            value.extend(d);
            let mut rdata = vec![value.len() as u8];
            rdata.extend(value);
            dns(&dns_answer(&[dns_record(16, &rdata)]))
        };

        let compose = scripted(move || {
            vec![
                send_with(302, &[("Location", "https://evil.example/pacc.json")]),
                decide(HttpRedirectDecision::FollowWithoutAuth),
                ok(JSON.as_bytes()),
                digest(),
            ]
        });
        let configs = compose.pacc("example.org");
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].trust, DiscoveryConfigTrust::Unauthenticated);

        let compose = scripted(move || vec![ok(JSON.as_bytes()), digest()]);
        let configs = compose.pacc("example.org");
        assert_eq!(configs.len(), 1);
        assert_eq!(configs[0].trust, DiscoveryConfigTrust::Domain);
    }

    /// The log of a compose result names hosts, never a path, a query
    /// nor a username.
    #[test]
    fn the_configs_log_shows_counts_and_hosts_only() {
        let trust = DiscoveryConfigTrust::Domain;
        let url = "https://jmap.example.org/session?token=s3cr3t";
        let mut config = DiscoveryServiceConfig::from_jmap(url, &[], trust);
        config.username = Some("anna@example.org".to_string());
        let configs = vec![config];

        let log = DiscoveryConfigsLog(&configs).to_string();
        assert_eq!(log, "1 configs, Jmap on \"jmap.example.org\":443");
    }

    #[test]
    fn collect_within_preserves_input_order_when_all_finish() {
        let tasks: Vec<fn() -> usize> = vec![|| 0, || 1, || 2];

        let results = collect_within(tasks, Duration::from_secs(30));

        assert_eq!(results, vec![Some(0), Some(1), Some(2)]);
    }

    /// The slow task's slot stays empty; the others survive in order.
    #[test]
    fn collect_within_leaves_stragglers_empty_but_keeps_the_fast_ones() {
        let tasks: Vec<fn() -> usize> = vec![
            || 10,
            || {
                thread::sleep(Duration::from_secs(30));
                11
            },
            || 12,
        ];

        let results = collect_within(tasks, Duration::from_millis(200));

        assert_eq!(results, vec![Some(10), None, Some(12)]);
    }
}
