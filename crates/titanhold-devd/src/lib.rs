#![forbid(unsafe_code)]

pub mod client;
pub mod collector;
pub mod config;
pub mod directives;
pub mod mcp_stdio;
pub mod spool;
pub mod tls;

/// Current daemon version reported in HTTP User-Agent and diagnostic snapshots.
pub const AGENT_VERSION: &str = env!("CARGO_PKG_VERSION");
