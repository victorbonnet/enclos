//! A signal that ends this process by default, held while it does what must
//! be finished first.
//!
//! `signal-hook` catches a signal for good: once what it registered is
//! unregistered, the handler stays and the signal does nothing, so a process
//! that lives on can be ended only by KILL. A command ends soon after its
//! session. The bridge does not: it runs sessions for as long as it serves,
//! and asks for [`end_when_free`] as it starts.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use signal_hook::consts::{SIGINT, SIGTERM};

/// The signals [`end_when_free`] ends on. Not HUP: `nohup` ignores it for
/// what it starts, which catching it would undo.
const ENDING: [i32; 2] = [SIGTERM, SIGINT];

/// How many [`Held`] live.
static HOLDERS: Mutex<usize> = Mutex::new(0);

/// None until [`end_when_free`].
static ENDS: OnceLock<Ends> = OnceLock::new();

struct Ends {
    /// No [`Held`] lives: a signal ends the process as it comes.
    free: Arc<AtomicBool>,
    /// Each signal, and whether it came while one lived.
    due: [(i32, Arc<AtomicBool>); ENDING.len()],
}

/// From now on TERM and INT end this process, as they do by default: at
/// once, or, while it waits on sessions whose end it is to record, once the
/// last of them is recorded ([`Held`]).
pub fn end_when_free() -> io::Result<()> {
    let holders = HOLDERS.lock().unwrap_or_else(PoisonError::into_inner);
    if ENDS.get().is_some() {
        return Ok(());
    }
    let free = Arc::new(AtomicBool::new(*holders == 0));
    let due = ENDING.map(|signal| (signal, Arc::new(AtomicBool::new(false))));
    for (signal, came) in &due {
        // In this order: noted first, so that one that comes as the last
        // holder goes is seen by the handler or by the holder.
        signal_hook::flag::register(*signal, Arc::clone(came))?;
        signal_hook::flag::register_conditional_default(*signal, Arc::clone(&free))?;
    }
    let _ = ENDS.set(Ends { free, due });
    Ok(())
}

/// Waits until no [`Held`] lives, or `most` passed: for a process about to
/// end for a reason of its own.
pub fn wait_until_free(most: std::time::Duration) {
    let begun = std::time::Instant::now();
    while *HOLDERS.lock().unwrap_or_else(PoisonError::into_inner) > 0 && begun.elapsed() < most {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Whether `signal` came while a [`Held`] lived, in a process that asked for
/// [`end_when_free`]: it ends once the last of them goes.
pub(crate) fn came(signal: i32) -> bool {
    let due = ENDS.get().into_iter().flat_map(|ends| &ends.due);
    due.filter(|(number, _)| *number == signal)
        .any(|(_, came)| came.load(Ordering::SeqCst))
}

/// While one lives, this process is not ended by the signals its holder
/// catches. When the last goes, one that came meanwhile ends a process that
/// asked for [`end_when_free`], and nothing happens in any other.
pub(crate) struct Held(());

impl Held {
    pub(crate) fn new() -> Held {
        let mut holders = HOLDERS.lock().unwrap_or_else(PoisonError::into_inner);
        *holders += 1;
        if let Some(ends) = ENDS.get() {
            ends.free.store(false, Ordering::SeqCst);
        }
        Held(())
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let mut holders = HOLDERS.lock().unwrap_or_else(PoisonError::into_inner);
        *holders -= 1;
        if *holders > 0 {
            return;
        }
        let Some(ends) = ENDS.get() else {
            return;
        };
        ends.free.store(true, Ordering::SeqCst);
        for (signal, came) in &ends.due {
            if came.load(Ordering::SeqCst) {
                let _ = signal_hook::low_level::emulate_default_handler(*signal);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;

    use signal_hook::low_level::raise;

    use super::*;

    const CHILD: &str = "ENCLOS_TEST_SIGNALS";

    /// How a process of its own ended, which runs `case`: a signal that ends
    /// it would end the other tests too. What it said, for a failure.
    fn ended(test: &str, case: &str) -> (Option<i32>, Option<i32>, String) {
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                &format!("signals::tests::{test}"),
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, case)
            .output()
            .unwrap();
        (
            child.status.signal(),
            child.status.code(),
            String::from_utf8_lossy(&child.stderr).into_owned(),
        )
    }

    /// Catches TERM as a session does, until the guard is dropped.
    fn session() -> crate::engine::KeepWaiting {
        crate::engine::KeepWaiting::new().unwrap()
    }

    #[test]
    fn a_process_that_serves_ends_on_term_once_its_sessions_are_recorded() {
        let test = "a_process_that_serves_ends_on_term_once_its_sessions_are_recorded";
        if let Ok(case) = std::env::var(CHILD) {
            end_when_free().unwrap();
            match case.as_str() {
                "none yet" => raise(SIGTERM).unwrap(),
                "after one" => {
                    drop(session());
                    raise(SIGTERM).unwrap();
                }
                "int after one" => {
                    drop(session());
                    raise(SIGINT).unwrap();
                }
                "during two" => {
                    let (first, second) = (session(), session());
                    raise(SIGTERM).unwrap();
                    drop(first);
                    eprintln!("the second is recorded");
                    drop(second);
                }
                other => panic!("no case {other}"),
            }
            eprintln!("it goes on");
            std::process::exit(0);
        }
        for (case, signal) in [
            ("none yet", SIGTERM),
            ("after one", SIGTERM),
            ("int after one", SIGINT),
            ("during two", SIGTERM),
        ] {
            let (by, _, said) = ended(test, case);
            assert_eq!(by, Some(signal), "{case}: {said}");
            assert!(!said.contains("it goes on"), "{case}: {said}");
            assert_eq!(
                said.contains("the second is recorded"),
                case == "during two",
                "{case}: {said}"
            );
        }
    }

    #[test]
    fn a_command_goes_on_after_a_signal_its_session_heard() {
        let test = "a_command_goes_on_after_a_signal_its_session_heard";
        if std::env::var_os(CHILD).is_some() {
            let session = session();
            raise(SIGTERM).unwrap();
            drop(session);
            std::process::exit(7);
        }
        let (by, code, said) = ended(test, "command");
        assert_eq!((by, code), (None, Some(7)), "{said}");
    }
}
