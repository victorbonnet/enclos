//! enclos: create sandboxes, install agent runtimes in them and run agents
//! there, with policy and an audit log. The `enclos` binary is a thin CLI
//! over this library; every client calls the [`engine::Engine`].

// enclos runs on macOS and Linux. Code that picks between them asks
// [`layout::Os::current`], whose two arms are the whole list, so another
// system is refused here rather than taken for Linux.
#[cfg(not(any(target_os = "macos", target_os = "linux")))]
compile_error!("enclos builds for macOS and Linux only");

pub mod agent_export;
pub mod audit;
pub mod backend;
pub mod bridge;
pub mod build;
pub mod config;
pub mod engine;
pub mod error;
pub mod file_lock;
pub mod host;
#[cfg(test)]
mod host_ports;
pub mod ids;
pub mod layout;
pub mod lifecycle;
pub mod model;
pub mod net;
pub mod notes;
pub mod policy;
pub mod pricing;
pub mod probes;
pub mod proxy;
pub mod relay;
pub mod runtime;
pub mod secrets;
pub mod service;
pub mod signals;
pub mod state;
#[cfg(test)]
mod test_ports;
#[cfg(test)]
mod test_scripts;
pub mod update;

// The binary normally links the library without cfg(test). Compile its
// dispatch here too so only library tests can pair it with the simulated
// transaction. No feature or command-line flag enables simulated effects.
#[cfg(all(test, target_os = "linux"))]
extern crate self as enclos;
#[cfg(all(test, target_os = "linux"))]
include!("main.rs");
