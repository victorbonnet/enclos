//! The host-update lifecycle: verify the candidate, then stop, install and
//! restart.
//!
//! Linux only. `host` is what the hidden `enclos update` calls: it verifies
//! a downloaded build and applies it through
//! `coordinator::adapters::snapshot::update`.
//! `coordinator` holds the production verifier over the archive
//! preflight, and an earlier run logic whose journal and services adapters
//! no caller constructs; `coordinator::inert`, the hidden
//! `enclos verify-update`, runs that logic with ports that refuse every
//! effect, as a verification-only check.

#[cfg(test)]
mod admission_drain_model;
pub mod coordinator;
pub mod host;
pub(crate) mod offer;
pub mod publication;
pub mod selection;
#[cfg(test)]
mod shared_target_fixture;
#[cfg(test)]
mod target_writer_fence;
