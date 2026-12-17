//! The sandbox's namespace holder lock (ADR 0039): one holder at a time,
//! from before its sockets are bound until it ends.

use super::*;

/// Two `holder run` processes that start at once — each its own engine on
/// the same enclos folder, built in its own thread as a process would build
/// its own — must not both probe and bind the holder's sockets: the lock
/// refuses the second, where the connect probe in `bound_socket` alone
/// cannot see a holder bound but not yet listening, and would let the
/// second remove the first one's sockets and split the sandbox's sessions
/// between two network namespaces.
#[test]
fn two_holder_runs_starting_at_once_are_serialized_by_the_lock() {
    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::at(dir.path().join("enclos"));
    let name: SandboxName = "lab".parse().unwrap();
    let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
    let takers: Vec<_> = (0..2)
        .map(|_| {
            let layout = layout.clone();
            let barrier = std::sync::Arc::clone(&barrier);
            let name = name.clone();
            std::thread::spawn(move || {
                // Each `holder run` is its own process with its own engine.
                let engine = engine_on(Vec::new(), layout);
                barrier.wait();
                engine.hold_holder_lock(&name)
            })
        })
        .collect();
    let results: Vec<_> = takers
        .into_iter()
        .map(|taker| taker.join().unwrap())
        .collect();
    assert_eq!(
        results.iter().filter(|result| result.is_ok()).count(),
        1,
        "exactly one of two concurrent holder runs takes the lock: {results:?}"
    );
    // The winner holds it until it ends: a third run while it lives is
    // refused, and one after it ends takes the lock.
    let file = results
        .into_iter()
        .find(|result| result.is_ok())
        .unwrap()
        .unwrap();
    let third = engine_on(Vec::new(), Layout::at(dir.path().join("enclos")));
    assert!(
        matches!(third.hold_holder_lock(&name), Err(Error::Holder { .. })),
        "a second holder run while one holds the lock must be refused"
    );
    drop(file);
    third.hold_holder_lock(&name).unwrap();
}
