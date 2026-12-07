//! # CLI
//!
//! Domain-organised command-line interface.
//!
//! The binary is an application: it runs the compose orchestrator on
//! hosts of its own ([`host`]), not on the library's std client.

pub mod common;
pub mod domain;
pub mod host;
pub mod misc;
