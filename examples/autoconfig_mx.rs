//! # Autoconfig MX lookup
//!
//! Runs the autoconfig DNS MX lookup on an application catalogue:
//! io-free-hosts' blocking net and env modules, the DNS-over-TCP
//! connection opened direct, whatever proxy the environment names.
//!
//! ```sh
//! DOMAIN=example.org DNS=1.1.1.1:53 \
//!   cargo run --example autoconfig-mx --features autoconfig
//! ```

use std::{env, sync::Arc};

use io_free_hosts::net::{proxy::NetProxy, view::NetView};
use io_pim_discovery::client::{DiscoveryRun, DiscoverySession};
use url::Url;

io_free::app! {
    net: io_free_hosts::net::std;
    env: io_free_hosts::env::std;
}

/// The application's configuration: the net view alone, shared with the
/// net module.
struct Config(Arc<NetView>);

impl AsRef<Arc<NetView>> for Config {
    fn as_ref(&self) -> &Arc<NetView> {
        &self.0
    }
}

fn main() {
    env_logger::init();

    let domain = env::var("DOMAIN").expect("DOMAIN env var");
    let dns = env::var("DNS").unwrap_or_else(|_| String::from("1.1.1.1:53"));
    let resolver = Url::parse(&format!("tcp://{dns}")).expect("DNS must be `host:port`");

    let mut view = NetView::default();
    for profile in view.profiles.values_mut() {
        profile.proxy = NetProxy::None;
    }

    let mut app = App::new(&Config(Arc::new(view)));
    let mut session = DiscoverySession::new(resolver);
    let records = app.discovery_mx_lookup(&mut session, &domain).unwrap();

    for record in records {
        println!(
            "{} {}",
            record.rdata.preference.get(),
            record.rdata.exchange
        );
    }
}
