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
    // A concurrent test may fork before the descriptor closes. Release
    // this lock explicitly so a child awaiting exec cannot extend its life.
    file.unlock().unwrap();
    drop(file);
    third.hold_holder_lock(&name).unwrap();
}

/// A second `holder run` while the first is inside `run_holder` itself —
/// not only when the lock is taken by hand — is refused at the lock. The
/// guard lives across the holder's `run`, so a regression that dropped it
/// early there would let the second run probe and bind the first one's
/// sockets and split the sandbox's sessions between two network namespaces.
#[test]
fn a_second_holder_run_is_refused_while_the_first_is_inside_run_holder() {
    use std::sync::Mutex;
    use std::sync::mpsc;

    use crate::backend::{
        Backend, Capabilities, CompileError, Compiled, Launch, NamespaceHolder, Probe,
        SandboxContext, WrapError,
    };
    use crate::model::policy::Policy;
    use crate::probes::OwnProbes;

    /// A namespace holder that blocks inside `run` until the test releases
    /// it, so a second `holder run` can be attempted while the first holds
    /// the lock.
    struct StubHolder {
        entered: mpsc::Sender<()>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl NamespaceHolder for StubHolder {
        fn run(
            &self,
            _ctx: &SandboxContext,
            _stderr: &std::fs::File,
        ) -> std::result::Result<std::process::ExitStatus, WrapError> {
            let _ = self.entered.send(());
            let _ = self.release.lock().unwrap().recv();
            Err(WrapError("the stub holder ends".to_owned()))
        }

        fn ask(
            &self,
            _ctx: &SandboxContext,
        ) -> std::result::Result<crate::backend::HeldNamespace, String> {
            Err("no namespace holder answers".to_owned())
        }

        fn way_in(&self, ctx: &SandboxContext) -> crate::relay::inward::WayIn {
            crate::relay::inward::WayIn::new(&ctx.inward_socket)
        }
    }

    /// The fake backend, but for its namespace holder.
    struct StubBackend {
        fake: FakeBackend,
        holder: StubHolder,
    }

    impl Backend for StubBackend {
        fn kind(&self) -> BackendKind {
            self.fake.kind()
        }
        fn probe(&self) -> Probe {
            self.fake.probe()
        }
        fn try_run(&self) -> Probe {
            self.fake.try_run()
        }
        fn capabilities(&self) -> Capabilities {
            self.fake.capabilities()
        }
        fn compile(
            &self,
            policy: &Policy,
            ctx: &SandboxContext,
        ) -> std::result::Result<Compiled, CompileError> {
            self.fake.compile(policy, ctx)
        }
        fn wrap(
            &self,
            compiled: &std::path::Path,
            ctx: &SandboxContext,
            launch: &Launch,
        ) -> std::result::Result<std::process::Command, WrapError> {
            self.fake.wrap(compiled, ctx, launch)
        }
        fn own_probes(
            &self,
            compiled: Option<&str>,
        ) -> std::result::Result<Box<dyn OwnProbes>, String> {
            self.fake.own_probes(compiled)
        }
        fn namespace_holder(&self) -> Option<&dyn NamespaceHolder> {
            Some(&self.holder)
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let layout = Layout::at(dir.path().join("enclos"));
    let name: SandboxName = "home".parse().unwrap();
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();

    // The first `holder run` is its own process with its own engine, built
    // in its own thread as a process would build its own.
    let first = {
        let layout = layout.clone();
        let name = name.clone();
        let stderr = std::fs::File::create(dir.path().join("first.stderr")).unwrap();
        std::thread::spawn(move || {
            let engine = engine_on(
                vec![Box::new(StubBackend {
                    fake: FakeBackend::available(BackendKind::Seatbelt),
                    holder: StubHolder {
                        entered: entered_tx,
                        release: Mutex::new(release_rx),
                    },
                })],
                layout,
            );
            super::policy::home_sandbox(&engine);
            engine.run_holder(&name, &stderr)
        })
    };

    // Once the first is inside the holder's `run`, the lock is held: a
    // second `holder run`, another process with its own engine, is refused
    // at the lock, not by anything earlier in `run_holder`.
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(60))
        .expect("the first holder run never reached the holder's run");
    let (dummy_tx, dummy_rx) = mpsc::channel();
    let engine = engine_on(
        vec![Box::new(StubBackend {
            fake: FakeBackend::available(BackendKind::Seatbelt),
            holder: StubHolder {
                entered: dummy_tx,
                release: Mutex::new(dummy_rx),
            },
        })],
        layout,
    );
    let stderr = std::fs::File::create(dir.path().join("second.stderr")).unwrap();
    match engine.run_holder(&name, &stderr).unwrap_err() {
        Error::Holder { why } => assert!(
            why.contains("a namespace holder already runs"),
            "the second run was not refused at the lock: {why}"
        ),
        other => panic!("the second run failed before the lock: {other}"),
    }

    // Released, the first ends with the holder's own error, not the lock's:
    // it got past the lock into the holder's `run`.
    release_tx.send(()).unwrap();
    let Err(Error::Holder { why }) = first.join().unwrap() else {
        panic!("the first run did not end with the holder's own error");
    };
    assert_eq!(why, "the stub holder ends");
}
