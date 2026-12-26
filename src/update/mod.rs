//! The host-update lifecycle: verify the candidate, then stop, install,
//! restart, and recover an interrupted run from its journal.
//!
//! Linux only. Nothing here is wired to a production caller at this base;
//! `coordinator` holds the production verifier over the archive preflight,
//! and `coordinator::adapters` holds the production journal, installer and
//! services adapters.

pub mod coordinator;
