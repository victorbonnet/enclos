//! The host-update lifecycle: verify the candidate, then stop, install,
//! restart, and recover an interrupted run from its journal.
//!
//! Linux only. `host` is what the hidden `enclos update` calls: it verifies
//! a downloaded build and applies it through
//! `coordinator::adapters::snapshot::update`, which restores the host when
//! that fails. `coordinator` holds the production verifier over the archive
//! preflight, and an earlier run logic whose journal and services adapters
//! no caller constructs; `coordinator::inert`, the hidden
//! `enclos verify-update`, runs that logic with ports that refuse every
//! effect, as a verification-only check.

#[cfg(test)]
mod admission_drain_model;
pub mod coordinator;
pub mod host;
#[cfg(test)]
mod shared_target_fixture;
#[cfg(test)]
mod target_writer_fence;
