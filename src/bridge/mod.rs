//! The mobile app's bridge (ADR 0042; `docs/protocol.md`): what
//! stands between a person and an agent's app channel. This part keeps the
//! conversations, talks to an agent's channel plugin over its socket, and
//! serves paired devices over the tailnet (`server`).

pub mod groups;
pub mod host_updates;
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
pub(crate) const POISONED: &str = "enclos app: a thread of the bridge panicked while it held a lock, so what the bridge keeps in memory may be half changed. The bridge stops rather than serve from it. One that runs as a service is started again on its own; one in a terminal, with `enclos app serve`. The panic is in the lines above.";

/// The exit status of a bridge stopped on a poisoned lock: `EX_SOFTWARE`,
/// an internal error, for a service manager to tell from a refusal to start.
pub(crate) const POISONED_STATUS: i32 = 70;

/// Set by the test of the stop itself; any other test fails where the
/// bridge would stop, so that one failed test does not end the whole run.
#[cfg(test)]
pub(crate) const STOP_IN_TESTS: &str = "ENCLOS_TEST_POISONED_LOCK";

/// Stops the bridge, the next time a poisoned lock is taken. A thread
/// panicked while it changed what the lock guards, and every later thread
/// that takes the lock would panic in turn, leaving a bridge that accepts
/// connections and serves none. This holds for every lock of the bridge
/// taken through [`poisoned`], the narrow ones included (one task board's,
/// one plugin's writer): none is sorted into safe and unsafe here.
/// Recovering the value is not safe in general, since several of these
/// locks guard approvals, questions and held tasks, and one left half
/// changed could send a decision to the wrong request. An exit and not an
/// abort: a core file would hold the keys and tokens the bridge has in
/// memory.
pub(crate) fn stop_on_poison() -> ! {
    #[cfg(test)]
    if std::env::var_os(STOP_IN_TESTS).is_none() {
        panic!("{POISONED}");
    }
    // Not `eprintln!`, which panics when the error stream is closed: the
    // bridge stops either way.
    let _ = std::io::Write::write_all(&mut std::io::stderr(), format!("{POISONED}\n").as_bytes());
    std::process::exit(POISONED_STATUS)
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

    use super::STOP_IN_TESTS as CHILD;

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
        assert_eq!(
            child.status.code(),
            Some(super::POISONED_STATUS),
            "{child:?}"
        );
        let said = String::from_utf8_lossy(&child.stderr);
        assert!(said.contains(super::POISONED), "{said}");
        assert!(!said.contains("the process stopped"), "{said}");
    }
}
