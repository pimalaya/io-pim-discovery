//! # The CLI's catalogue
//!
//! The `pim-discovery` binary is an io-free application: its catalogue
//! ([`App`]) holds the blocking net and env modules of io-net-std and
//! io-env-std, and [`DiscoveryCliRunners`] builds one `App` and one session
//! per command of the compose orchestrator, from the network settings of
//! the command line.
//!
//! The HTTP connections take the environment's proxy (profile 0); the DNS
//! ones go direct ([`DISCOVERY_CLI_DNS_PROFILE`]). A DNS-over-TCP read waits
//! [`DISCOVERY_DNS_READ_TIMEOUT`] at most, the reads and writes of an HTTP
//! exchange [`DISCOVERY_CLI_READ_TIMEOUT`]. A DNS connect waits
//! [`DISCOVERY_DNS_READ_TIMEOUT`] too, so that a network dropping TCP port
//! 53 fails the resolver check, which runs before every mechanism, within
//! 10 s; an HTTP connect and its TLS handshake wait
//! [`DISCOVERY_CLI_READ_TIMEOUT`]. The redirects are decided as the
//! coroutines propose.

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use io_free::app;
use io_net::connect::NetProfile;
use io_net_std::{
    proxy::NetProxy,
    tls::Tls,
    view::{NetProfileView, NetView},
};
use url::Url;

use crate::{
    client::{DISCOVERY_DNS_READ_TIMEOUT, DiscoverySession},
    compose::client::DiscoveryComposeRunners,
};

app! {
    net: io_net_std;
    env: io_env_std;
}

/// The profile the CLI's DNS-over-TCP connections open with: direct,
/// whatever proxy the HTTP connections take.
pub const DISCOVERY_CLI_DNS_PROFILE: NetProfile = NetProfile(1);

/// How long a read or a write waits for an HTTP server (a
/// DNS-over-HTTPS resolver included): 60 s, as across the family.
pub const DISCOVERY_CLI_READ_TIMEOUT: Duration = Duration::from_secs(60);

/// The CLI's network settings, shared by the `App` of every command.
#[derive(Clone, Debug)]
pub struct DiscoveryCliRunners(Arc<NetView>);

impl DiscoveryCliRunners {
    /// The settings of a CLI securing its `https` connections with `tls`.
    pub fn new(tls: Tls) -> Self {
        let http = NetProfileView {
            tls,
            proxy: NetProxy::System,
            ..NetProfileView::default()
        };

        let dns = NetProfileView {
            tls: Tls::default(),
            proxy: NetProxy::None,
            connect_timeout: Some(DISCOVERY_DNS_READ_TIMEOUT),
            ..NetProfileView::default()
        };

        let view = NetView {
            profiles: BTreeMap::from([
                (NetProfile::default(), http),
                (DISCOVERY_CLI_DNS_PROFILE, dns),
            ]),
            connect_timeout: Some(DISCOVERY_CLI_READ_TIMEOUT),
            read_timeout: Some(DISCOVERY_CLI_READ_TIMEOUT),
            write_timeout: Some(DISCOVERY_CLI_READ_TIMEOUT),
            tls_accept: None,
        };

        Self(Arc::new(view))
    }
}

/// The configuration of every command's `App`: the shared net view.
impl AsRef<Arc<NetView>> for DiscoveryCliRunners {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

/// One `App` per command, sharing the settings, and a session opening its
/// DNS connections direct.
impl DiscoveryComposeRunners for DiscoveryCliRunners {
    type Runner<'a> = App<'a>;

    fn runner(&self) -> App<'_> {
        App::new(self)
    }

    fn session(&self, resolver: Url) -> DiscoverySession {
        let mut session = DiscoverySession::new(resolver);
        session.dns_profile = DISCOVERY_CLI_DNS_PROFILE;
        session
    }
}

#[cfg(test)]
mod tests {
    use io_net::connect::NetProfile;
    use io_net_std::{proxy::NetProxy, tls::Tls};
    use url::Url;

    use crate::{
        cli::host::{DISCOVERY_CLI_DNS_PROFILE, DISCOVERY_CLI_READ_TIMEOUT, DiscoveryCliRunners},
        client::DISCOVERY_DNS_READ_TIMEOUT,
        compose::client::DiscoveryComposeRunners,
    };

    /// The DNS connections open direct and give up connecting at the DNS
    /// deadline (10 s); the HTTP ones take the system proxy and the
    /// family's 60 s.
    #[test]
    fn the_dns_profile_is_direct_and_bound_by_the_dns_deadline() {
        let runners = DiscoveryCliRunners::new(Tls::default());
        let view = runners.as_ref();

        let dns = &view.profiles[&DISCOVERY_CLI_DNS_PROFILE];
        assert!(matches!(dns.proxy, NetProxy::None), "{:?}", dns.proxy);
        assert_eq!(dns.connect_timeout, Some(DISCOVERY_DNS_READ_TIMEOUT));

        let http = &view.profiles[&NetProfile::default()];
        assert!(matches!(http.proxy, NetProxy::System), "{:?}", http.proxy);
        assert_eq!(view.connect_timeout, Some(DISCOVERY_CLI_READ_TIMEOUT));
        assert_eq!(view.read_timeout, Some(DISCOVERY_CLI_READ_TIMEOUT));
        assert_eq!(view.write_timeout, Some(DISCOVERY_CLI_READ_TIMEOUT));
    }

    /// A session of the CLI opens its DNS connections with the DNS
    /// profile.
    #[test]
    fn a_session_names_the_dns_profile() {
        let runners = DiscoveryCliRunners::new(Tls::default());
        let resolver = Url::parse("tcp://127.0.0.1:53").unwrap();

        assert_eq!(
            runners.session(resolver).dns_profile,
            DISCOVERY_CLI_DNS_PROFILE
        );
    }
}
