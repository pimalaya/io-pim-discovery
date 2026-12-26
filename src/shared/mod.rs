//! # Shared plumbing
//!
//! Plumbing shared across the discovery mechanisms: the DNS transport
//! and record lookups, the HTTP fetch and the redirect walk.

pub mod dns;
#[cfg(any(feature = "autoconfig", feature = "pacc"))]
pub mod http;
#[cfg(any(feature = "rfc6764", feature = "rfc8620"))]
pub mod walk;
