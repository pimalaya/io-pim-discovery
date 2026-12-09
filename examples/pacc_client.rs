//! # PACC client
//!
//! Runs the PACC discovery of a domain on an application catalogue:
//! io-free-hosts' blocking net and env modules, the HTTPS and DNS
//! connections opened as the lookups need them; the caller only names the
//! resolver.
//!
//! ```sh
//! DOMAIN=example.org DNS=1.1.1.1:53 \
//!   cargo run --example pacc-client --features pacc
//! ```

use std::{env, sync::Arc};

use io_free_hosts::net::view::NetView;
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

    let config = Config(Arc::new(NetView::default()));
    let mut app = App::new(&config);
    let mut session = DiscoverySession::new(resolver);

    let output = app.discovery_pacc_resolve(&mut session, &domain).unwrap();
    println!("{output:#?}");
}
