//! # Compose
//!
//! The orchestrator over a test catalogue on a fake network, until the
//! owner rules on its two tests (cairn/changes/two-level-tests, question
//! 2).

#![cfg(all(
    feature = "std",
    any(
        feature = "autoconfig",
        feature = "pacc",
        feature = "rfc6186",
        feature = "rfc6764",
        feature = "rfc8620"
    )
))]

mod scripted;

use std::{collections::BTreeSet, error::Error, sync::Arc, time::Duration};

use io_net::NetError;
use io_pim_discovery::{
    client::DiscoverySession,
    compose::client::{DiscoveryCompose, DiscoveryComposeError, DiscoveryComposeRunners},
};
use url::Url;

use crate::scripted::net::NetFakeView;

mod blocking {
    use io_free::app;

    app! {
        net: crate::scripted::net;
    }
}

/// Runners over a fake network with no peer.
#[derive(Clone)]
struct Fake {
    view: Arc<NetFakeView>,
}

impl DiscoveryComposeRunners for Fake {
    type Runner<'a> = blocking::App<'a>;

    fn runner(&self) -> blocking::App<'_> {
        blocking::App::new(&*self.view)
    }

    fn session(&self, resolver: Url) -> DiscoverySession {
        DiscoverySession::new(resolver)
    }
}

/// An orchestrator asking the resolver `1.1.1.1:53` on a network where
/// nothing answers.
fn compose() -> DiscoveryCompose<Fake> {
    let view = Arc::new(NetFakeView::new(Vec::new()));
    let resolver: Url = "tcp://1.1.1.1:53".parse().unwrap();

    DiscoveryCompose::new(resolver, Fake { view })
}

/// The network failure under a resolver that cannot be reached is
/// kept in the error's source chain.
#[test]
fn a_resolver_failure_keeps_its_network_cause() {
    let client = compose();
    let err = client.check_resolver("contact@example.org").unwrap_err();

    let mut source = err.source();
    let mut net = false;
    while let Some(cause) = source {
        net |= cause.downcast_ref::<NetError>().is_some();
        source = cause.source();
    }

    assert!(net, "{err:?}");
}

/// Even a fixed-provider address fails: a partial answer would hide
/// the failure.
#[test]
fn an_unreachable_resolver_is_an_error_not_an_empty_list() {
    let client = compose();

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
