//! The mobile app's bridge (ADR 0042; `docs/protocol.md`): what
//! stands between a person and an agent's app channel. This part keeps the
//! conversations, talks to an agent's channel plugin over its socket, and
//! serves paired devices over the tailnet (`server`).

pub mod groups;
pub mod keys;
pub mod pace;
pub mod page;
pub mod pausing;
pub mod plugin;
pub mod provisioning;
pub mod push;
pub mod server;
pub mod store;
pub mod text;
pub mod transport;

pub mod portable;

/// What the bridge says before it stops on a poisoned lock.
pub(crate) const POISONED: &str = "enclos app: a thread of the bridge panicked while it held a lock, so what the bridge keeps in memory may be half changed. The bridge stops rather than serve from it: conversations and requests are in its store. Start it again with `enclos app serve`; the panic is in the lines above.";

/// Stops the bridge: a lock was poisoned, so a thread panicked while it
/// changed what the lock guards, and every later thread that takes the lock
/// would panic in turn, leaving a bridge that accepts connections and
/// serves none. Recovering the value instead is not safe in general: several
/// of these locks guard approvals, questions and held tasks, and one left
/// half changed could send a decision to the wrong request. What matters is
/// in the store, which a new bridge reads.
pub(crate) fn stop_on_poison() -> ! {
    eprintln!("{POISONED}");
    std::process::abort()
}

/// For `lock().unwrap_or_else(poisoned)`, and the same after `read()` or
/// `write()`: the guard, or the bridge stops ([`stop_on_poison`]). A lock
/// whose value is safe to take as a panic left it recovers it on its own
/// and says why, as the served agents' watch does.
pub(crate) fn poisoned<G>(_: std::sync::PoisonError<G>) -> G {
    stop_on_poison()
}

#[cfg(test)]
mod poison_tests {
    use std::sync::{Arc, Mutex};

    /// Set for the child process of the test below.
    const CHILD: &str = "ENCLOS_TEST_POISONED_LOCK";

    #[test]
    fn a_poisoned_lock_stops_the_process_and_says_why() {
        let lock = Arc::new(Mutex::new(0));
        if std::env::var_os(CHILD).is_some() {
            let held = Arc::clone(&lock);
            let _ = std::thread::spawn(move || {
                let _guard = held.lock().unwrap();
                panic!("a panic under the lock");
            })
            .join();
            drop(lock.lock().unwrap_or_else(super::poisoned));
            unreachable!("the process stopped");
        }
        // A lock nobody panicked under is taken as before.
        assert_eq!(*lock.lock().unwrap_or_else(super::poisoned), 0);
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "bridge::poison_tests::a_poisoned_lock_stops_the_process_and_says_why",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(!child.status.success(), "{child:?}");
        let said = String::from_utf8_lossy(&child.stderr);
        assert!(said.contains(super::POISONED), "{said}");
        assert!(!said.contains("the process stopped"), "{said}");
    }
}
