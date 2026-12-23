#![forbid(unsafe_code)]

pub mod client;
pub mod collector;
pub mod config;
pub mod directives;
pub mod spool;

/// Current daemon version reported in heartbeats and HTTP User-Agent.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
