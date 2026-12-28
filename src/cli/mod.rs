//! The CLI's command groups, one file each: the arguments of `enclos <noun>`,
//! the one engine call each verb makes, and how its result prints.

pub mod agent;
pub mod app;
pub mod connect;
pub mod dashboard;
pub mod doctor;
pub mod holder;
pub mod inside;
pub mod launch;
pub mod net;
pub mod output;
pub mod policy;
pub mod prices;
pub mod proxy;
#[cfg(test)]
mod reference;
pub mod relay;
pub mod runtime;
pub mod sandbox;
pub mod secret;
pub mod state;
pub mod status;
pub mod update;
pub mod usage;
pub mod verify_update;
