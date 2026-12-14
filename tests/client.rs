//! # Commands
//!
//! The async commands of `DiscoveryRunAsync` on a test catalogue over a
//! fake network, until the owner rules on their `Send` assertion
//! (cairn/changes/two-level-tests, question 3).

#![cfg(all(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8414",
    feature = "rfc8620",
    feature = "rfc9728"
))]

mod scripted;

use std::{
    future::Future,
    pin::pin,
    task::{Context, Poll, Waker},
};

use io_pim_discovery::{
    client::{DiscoveryRunAsync, DiscoverySession},
    rfc6764::service::DiscoveryDavService,
};
use url::Url;

use crate::scripted::{
    dns_header,
    net::{NetFakeView, Peer},
};

mod futures {
    use io_free::app_async;

    app_async! {
        net: crate::scripted::net;
    }
}

/// A session asking the resolver `1.1.1.1:53` over TCP.
fn tcp_session() -> DiscoverySession {
    DiscoverySession::new(Url::parse("tcp://1.1.1.1:53").unwrap())
}

fn block_on<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut cx = Context::from_waker(Waker::noop());

    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut cx) {
            return output;
        }
    }
}

/// The futures of the async commands move onto a spawned task, and run
/// to completion as the blocking ones do.
#[test]
fn async_commands_are_send() {
    let view = NetFakeView::new(vec![("1.1.1.1", 53, Peer::Dns(dns_header(0)))]);
    let mut app = futures::App::new(&view);
    let mut session = tcp_session();
    let url: Url = "https://example.org/".parse().unwrap();
    let service = DiscoveryDavService::Caldav;

    fn assert_send<T: Send>(_: T) {}

    assert_send(app.discovery_dns_probe(&mut session, "example.org"));
    assert_send(app.discovery_mx_lookup(&mut session, "example.org"));
    assert_send(app.discovery_isp_main_get(&mut session, "anna", "example.org", true));
    assert_send(app.discovery_pacc_resolve(&mut session, "example.org"));
    assert_send(app.discovery_mail_srv_lookup(&mut session, "example.org"));
    assert_send(app.discovery_dav_resolve(&mut session, "example.org", service, false));
    assert_send(app.discovery_jmap_resolve(&mut session, "example.org"));
    assert_send(app.discovery_auth_probe(&mut session, &url));
    assert_send(app.discovery_oauth_server_resolve(&mut session, &url, &url));
    assert_send(app.discovery_oauth_resource_resolve(&mut session, &url, &url));

    let rcode = block_on(app.discovery_dns_probe(&mut session, "example.org"));
    assert!(rcode.unwrap().is_answer());
}
