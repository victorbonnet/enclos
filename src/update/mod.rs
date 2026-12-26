//! The host-update lifecycle: verify the candidate, then stop, install,
//! restart, and recover an interrupted run from its journal.
//!
//! Linux only. No update is applied by anything at this base. `coordinator`
//! holds the production verifier over the archive preflight;
//! `coordinator::adapters` holds the production journal, installer and
//! services adapters, which no caller constructs; `coordinator::inert`, the
//! hidden `enclos verify-update`, runs the coordinator with ports that refuse
//! every effect, as a verification-only check.

#[cfg(test)]
mod admission_drain_model;
pub mod coordinator;
#[cfg(test)]
mod shared_target_fixture;
#[cfg(test)]
mod target_writer_fence;
