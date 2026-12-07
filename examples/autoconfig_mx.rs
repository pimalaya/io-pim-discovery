//! # Autoconfig MX lookup
//!
//! Runs the autoconfig DNS MX lookup directly on a host of its own: a
//! pump over the crate's vocabulary answering the network requests
//! with plain `TcpStream`s, no client wrapper, no pimalaya-stream. The
//! lookup asks no HTTP exchange, so the example answers none.
//!
//! ```sh
//! DOMAIN=example.org DNS=1.1.1.1:53 \
//!   cargo run --example autoconfig-mx --features autoconfig
//! ```

use std::{
    collections::HashMap,
    env,
    io::{Read, Write},
    net::TcpStream,
    pin::pin,
};

use io_free::{
    buffer::{HostBuffers, ReadBuffers},
    io::Io,
    net::{Handle, NetEndpoint, NetError, NetOutput, NetYield},
    pump::{Pump, PumpState},
};
use io_pim_discovery::{
    autoconfig::mx::discovery_dns_mx_lookup,
    coroutine::{Discovery, DiscoveryOutput, DiscoveryYield},
};
use url::Url;

fn main() {
    env_logger::init();

    let domain = env::var("DOMAIN").expect("DOMAIN env var");
    let dns = env::var("DNS").unwrap_or_else(|_| String::from("1.1.1.1:53"));
    let resolver = Url::parse(&format!("tcp://{dns}")).expect("DNS must be `host:port`");

    let lookup = pin!(discovery_dns_mx_lookup(
        Io::<Discovery>::new(),
        &resolver,
        &domain
    ));
    let mut buffers = ReadBuffers::new(4096, 64 * 1024);
    let mut pump = Pump::<Discovery, _, _>::new(lookup, &mut buffers);
    let mut streams: HashMap<Handle, TcpStream> = HashMap::new();
    let mut next = 0;

    let records = loop {
        let (request, mut answer) = match pump.resume() {
            PumpState::Yielded { request, answer } => (request, answer),
            PumpState::Complete(records) => break records.unwrap(),
        };

        let DiscoveryYield::Net(ask) = request else {
            panic!("a DNS-over-TCP lookup asks no HTTP exchange");
        };

        match ask {
            NetYield::Connect(to) => {
                let NetEndpoint::Tcp { host, port } = to.endpoint else {
                    panic!("a DNS-over-TCP lookup connects over TCP");
                };
                let stream = TcpStream::connect((host.as_str(), port)).unwrap();
                let handle = Handle(next);
                next += 1;
                streams.insert(handle, stream);
                answer.reply(DiscoveryOutput::Net(NetOutput::Connect(Ok(handle))));
            }
            NetYield::Write((handle, bytes)) => {
                streams.get_mut(&handle).unwrap().write_all(&bytes).unwrap();
                answer.reply(DiscoveryOutput::Net(NetOutput::Write(Ok(()))));
            }
            NetYield::Read((handle, _)) => {
                let spare = answer.spare(handle).unwrap();
                let n = streams.get_mut(&handle).unwrap().read(spare).unwrap();
                answer.filled(handle, n);
            }
            NetYield::Close(handle) => {
                streams.remove(&handle);
                answer.buffers().remove(handle);
                answer.reply(DiscoveryOutput::Net(NetOutput::Close(Ok(()))));
            }
            NetYield::TlsUpgrade(_) => {
                let err = NetError::Failed(std::sync::Arc::new(std::io::Error::other("no TLS")));
                answer.reply(DiscoveryOutput::Net(NetOutput::TlsUpgrade(Err(err))));
            }
        }
    };

    for record in records {
        println!(
            "{} {}",
            record.rdata.preference.get(),
            record.rdata.exchange
        );
    }
}
