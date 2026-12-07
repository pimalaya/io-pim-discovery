//! # PACC client
//!
//! Drives [`DiscoveryClientStd`] end-to-end: the client opens its HTTPS
//! and DNS connections as the lookups need them; the caller only
//! configures the resolver (and optionally the TLS of the options).
//!
//! ```sh
//! DOMAIN=example.org DNS=1.1.1.1:53 \
//!   cargo run --example pacc-client \
//!   --features pacc,std,pimalaya-stream/rustls-ring
//! ```

use std::env;

use io_pim_discovery::client::{DiscoveryClient, std::DiscoveryClientStd};
use url::Url;

fn main() {
    env_logger::init();

    let domain = env::var("DOMAIN").expect("DOMAIN env var");
    let dns = env::var("DNS").unwrap_or_else(|_| String::from("1.1.1.1:53"));
    let resolver = Url::parse(&format!("tcp://{dns}")).expect("DNS must be `host:port`");

    let mut client = DiscoveryClientStd::new(resolver, Default::default());
    let output = client.pacc_resolve(&domain).unwrap();
    println!("{output:#?}");
}
