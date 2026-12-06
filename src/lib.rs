#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

//! I/O-free discovery of PIM (email, calendar, contacts) services.
//!
//! Given an email address or a domain, the coroutines here find where
//! a user's mail, calendar or contacts live and how to authenticate,
//! by probing the mechanisms providers publish: Mozilla autoconfig,
//! PACC, DNS SRV records (RFC 6186), CalDAV and CardDAV well-known and
//! SRV discovery (RFC 6764), the JMAP session resource (RFC 8620) and
//! OAuth 2.0 authorization-server and protected-resource metadata
//! (RFC 8414, RFC 9728).
//!
//! ## The coroutines
//!
//! Every coroutine is an `async fn` taking an [io-free] `Io` token
//! first, written on io-free's core: it performs no I/O, each request
//! it awaits suspending it until its host answers. Each is bounded by
//! the requests it asks, never by a concrete vocabulary:
//!
//! - a DNS lookup asks io-free's network requests (connect, read,
//!   write, close) to speak DNS over TCP to a `tcp://host:port`
//!   resolver, with the RFC 1035 length framing, or io-http's
//!   `HttpSend` to speak DNS over HTTPS (RFC 8484) to an `https://`
//!   one ([`coroutine::DiscoveryDnsIo`]);
//! - an HTTP probe asks io-http's `HttpSend`, and `HttpRedirectDecide`
//!   where a redirect belongs to the discovery (a well-known URI, an
//!   autoconfig or metadata document): the coroutine proposes, the
//!   host decides, and the coroutine alone builds the next request,
//!   never leaving HTTP or TLS whatever the host answers
//!   ([`coroutine::DiscoveryHttpIo`]).
//!
//! [`coroutine::Discovery`] is the vocabulary holding them all. One
//! module per mechanism or RFC holds its coroutines, behind a cargo
//! feature named after it; the `shared` module holds the DNS
//! transport, the HTTP fetch and the redirect walk they have in
//! common.
//!
//! ## The clients
//!
//! The [`client`] module (`client` feature, no std) holds the
//! `DiscoveryClient` and `DiscoveryClientAsync` trait pair: an
//! application implements `run` on its own host and inherits one
//! method per coroutine. Under `std`, `DiscoveryClientStd` implements
//! it over pimalaya-stream's `NetHost` and io-http's layer. The crate
//! picks no TLS provider: the application enables one on
//! pimalaya-stream.
//!
//! The `compose` module reduces the mechanisms into one ranked list
//! of service configurations; under `std`, its orchestrator runs them
//! in parallel, each on a client of its own, over any implementation
//! of the trait pair.
//!
//! The `cli` feature adds the `pim-discovery` binary, an application
//! running the orchestrator on hosts of its own. One mechanism needs
//! std without the `std` feature: autoconfig, whose XML parser is a
//! std crate.
//!
//! [io-free]: io_free

#[allow(unused_imports)]
#[macro_use]
extern crate alloc;
#[cfg(feature = "std")]
extern crate std;

#[cfg(feature = "autoconfig")]
pub mod autoconfig;
#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod client;
#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]
pub mod compose;
#[cfg(feature = "client")]
#[cfg_attr(docsrs, doc(cfg(feature = "client")))]
pub mod coroutine;
#[cfg(feature = "pacc")]
pub mod pacc;
#[cfg(feature = "rfc6186")]
pub mod rfc6186;
#[cfg(feature = "rfc6764")]
pub mod rfc6764;
#[cfg(feature = "rfc8414")]
pub mod rfc8414;
#[cfg(feature = "rfc8620")]
pub mod rfc8620;
#[cfg(feature = "rfc8620")]
pub mod rfc9110;
#[cfg(feature = "rfc9728")]
pub mod rfc9728;
#[cfg(all(test, feature = "client"))]
#[cfg_attr(
    not(all(
        feature = "autoconfig",
        feature = "pacc",
        feature = "rfc6764",
        feature = "rfc8414",
        feature = "rfc8620",
        feature = "std"
    )),
    allow(dead_code)
)]
mod script;
#[cfg(any(
    feature = "autoconfig",
    feature = "pacc",
    feature = "rfc6186",
    feature = "rfc6764",
    feature = "rfc8620"
))]
pub mod shared;
