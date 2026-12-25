//! The host-update lifecycle: verify the candidate, then stop, install,
//! restart, and recover an interrupted run from its journal.
//!
//! Linux only. Nothing here is wired to a production caller at this base;
//! see `coordinator` for the missing verifier binding.

pub mod coordinator;
