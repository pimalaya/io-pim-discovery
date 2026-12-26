//! # CLI
//!
//! The CLI catalogue over io-net-std, against a loopback resolver.

#![cfg(feature = "cli")]

mod host {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        thread,
    };

    use io_net_std::tls::Tls;
    use io_pim_discovery::{
        cli::host::DiscoveryCliRunners, client::DiscoveryRun,
        compose::client::DiscoveryComposeRunners,
    };
    use url::Url;

    /// The catalogue speaks DNS over TCP to a loopback resolver answering
    /// `NOERROR` to one question.
    #[test]
    fn the_cli_catalogue_answers_a_dns_lookup() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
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
        });

        let resolver = Url::parse(&format!("tcp://127.0.0.1:{port}")).unwrap();
        let runners = DiscoveryCliRunners::new(Tls::default());
        let mut app = runners.runner();
        let mut session = runners.session(resolver);

        let rcode = app.discovery_dns_probe(&mut session, "example.org");
        assert!(rcode.unwrap().is_answer());
    }
}
