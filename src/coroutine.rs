//! # Requests and vocabulary
//!
//! What the discovery coroutines ask their host, and the vocabulary
//! holding it all.
//!
//! A DNS lookup asks io-free's network requests to speak DNS over TCP
//! to a `tcp://host:port` resolver, or io-http's [`HttpSend`] to speak
//! DNS over HTTPS (RFC 8484) to an `https://` one: the resolver URL
//! picks the transport at run time, so a lookup is bounded by both
//! ([`DiscoveryDnsIo`]). An HTTP probe asks [`HttpSend`], and
//! [`HttpRedirectDecide`] where a redirect belongs to the discovery
//! ([`DiscoveryHttpIo`]). [`Discovery`] holds every request of the
//! crate: io-free's network group, [`HttpSend`] and
//! [`HttpRedirectDecide`].
//!
//! A coroutine asks its connections and its exchanges with the
//! default [`NetProfile`](io_free::net::NetProfile): the host stamps the
//! profile of the application's settings, an exchange's with
//! [`HttpYield::set_profile`](io_http::coroutine::HttpYield::set_profile).
//! It reads with no deadline of its own: the host bounds each read.
//!
//! A redirect is decided by the host and executed by the coroutine:
//! where one belongs to the discovery, the coroutine asks
//! [`HttpRedirectDecide`], proposing its own policy, and builds the next
//! request itself. Whatever the host answers, the coroutine follows
//! [`DISCOVERY_MAX_REDIRECTS`] redirects at most, never from `https` to
//! `http` nor to any other scheme: those end the probe without asking.

use io_free::{
    net::{NetClose, NetConnect, NetRead, NetWrite},
    vocab,
    vocab::Yields,
};
use io_http::coroutine::{HttpRedirectDecide, HttpSend};

vocab! {
    Discovery, DiscoveryYield, DiscoveryOutput {
        Net(group io_free::net_group),
        Send(HttpSend),
        RedirectDecide(HttpRedirectDecide),
    }
}

/// What a DNS lookup asks: the network requests of DNS over TCP, and
/// [`HttpSend`] for DNS over HTTPS.
pub trait DiscoveryDnsIo:
    Yields<NetConnect> + Yields<NetRead> + Yields<NetWrite> + Yields<NetClose> + Yields<HttpSend>
{
}

impl<V> DiscoveryDnsIo for V where
    V: Yields<NetConnect>
        + Yields<NetRead>
        + Yields<NetWrite>
        + Yields<NetClose>
        + Yields<HttpSend>
{
}

/// What an HTTP probe asks: [`HttpSend`], and [`HttpRedirectDecide`]
/// for the redirects belonging to the discovery. io-http's `Http`
/// vocabulary holds both.
pub trait DiscoveryHttpIo: Yields<HttpSend> + Yields<HttpRedirectDecide> {}

impl<V> DiscoveryHttpIo for V where V: Yields<HttpSend> + Yields<HttpRedirectDecide> {}

/// What a coroutine both looking records up and probing HTTP asks.
pub trait DiscoveryIo: DiscoveryDnsIo + DiscoveryHttpIo {}

impl<V> DiscoveryIo for V where V: DiscoveryDnsIo + DiscoveryHttpIo {}

/// How many redirects a discovery probe follows at most, whatever its
/// host decides.
pub const DISCOVERY_MAX_REDIRECTS: usize = 5;

#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6764",
    feature = "rfc8414",
    feature = "rfc8620"
))]
mod redirect;

#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6764",
    feature = "rfc8414",
    feature = "rfc8620"
))]
pub(crate) use redirect::{DiscoveryRedirectStep, discovery_redirect_step};
