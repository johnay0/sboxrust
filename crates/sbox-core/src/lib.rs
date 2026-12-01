//! sboxrust's engine: everything except the GUI.
//!
//! sboxrust drives the official, unmodified `sing-box` binary: it turns share links and subscriptions into
//! sing-box outbounds, generates the configuration, runs `sing-box run`, and talks to it through the Clash API.

pub mod api;
pub mod clash;
pub mod config;
pub mod download;
pub mod latency;
pub mod link;
pub mod model;
pub mod paths;
pub mod privilege;
pub mod process;
pub mod selfupdate;
pub mod session;
pub mod settings;
pub mod sub;
pub mod sysproxy;
pub mod util;

pub use util::write_atomic;

/// The sing-box release sboxrust is built and tested against (and bundles).
pub const SING_BOX_VERSION: &str = include_str!("../SING_BOX_VERSION").trim_ascii();
