use super::*;
use std::os::unix::process::ExitStatusExt;

pub(super) trait Target {
    fn identity(&mut self, plan: &Plan) -> io::Result<Process>;
    fn request(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
}

// Pin only the unreaped child returned by spawn. No numeric PID fallback.
#[cfg(not(test))]
pub(super) struct Child {
    child: std::process::Child,
    handle: rustix::io::Result<OwnedFd>,
}

#[cfg(not(test))]
impl Child {
    pub(super) fn new(child: std::process::Child) -> Self {
        use rustix::process::{Pid, PidfdFlags, pidfd_open};
        let handle = pidfd_open(Pid::from_child(&child), PidfdFlags::empty());
        Self { child, handle }
    }
}

#[cfg(not(test))]
impl Target for Child {
    fn identity(&mut self, plan: &Plan) -> io::Result<Process> {
        self.handle.as_ref().map_err(|e| *e)?;
        let actual = process(self.child.id(), &plan.process.sha256)?;
        if actual.parent != std::process::id() {
            return Err(invalid());
        }
        Ok(actual)
    }

    fn request(&mut self) -> io::Result<()> {
        let fd = self.handle.as_ref().map_err(|e| *e)?;
        rustix::process::pidfd_send_signal(fd, rustix::process::Signal::KILL)?;
        Ok(())
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        // A refused or failed request can leave the child rolling back
        // long after the checkpoint hold expires.
        self.child.wait()
    }
}

fn verify(receipt: &File, expected: &[u8]) -> io::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut stored = vec![0; expected.len()];
    receipt.read_exact_at(&mut stored, 0)?;
    if stored != expected || receipt.metadata()?.len() != expected.len() as u64 {
        return Err(invalid());
    }
    Ok(())
}

// The envelope binds the plan and the challenge. Also require the facts
// emitted by the selected hook before permitting an interruption.
fn check_detail(plan: &Plan, d: serde_json::Value) -> io::Result<()> {
    let fields = d.as_object().ok_or_else(invalid)?.len();
    let binary = |key: &str| -> io::Result<BinaryIdentity> {
        let id: BinaryIdentity = serde_json::from_value(d[key].clone())?;
        if !id.path.is_absolute() || !recovery::digest(&id.sha256) {
            return Err(invalid());
        }
        Ok(id)
    };
    let running = || -> io::Result<Vec<String>> {
        let labels: Vec<String> = serde_json::from_value(d["running"].clone())?;
        let unique: std::collections::BTreeSet<_> = labels.iter().collect();
        if labels.iter().any(String::is_empty) || unique.len() != labels.len() {
            return Err(invalid());
        }
        Ok(labels)
    };
    let valid = match plan.case {
        Case::Stop | Case::Start => {
            let labels = running()?;
            let confirmed: Vec<String> = serde_json::from_value(d["confirmed"].clone())?;
            fields == 3
                && d["ordinal"] == 1
                && labels.len() >= 2
                && matches!(&confirmed[..], [label] if labels.contains(label))
        }
        Case::CopyBinary => {
            let source = binary("source")?;
            let written = d["written"].as_u64().ok_or_else(invalid)?;
            fields == 7
                && source.path == plan.binary
                && (1..source.size).contains(&written)
                && d["length"] == written
                && d["synced"] == false
                && d["device"].is_u64()
                && d["inode"].is_u64()
                && d["target"]
                    .as_str()
                    .is_some_and(|p| Path::new(p).is_absolute())
        }
        Case::Replace => {
            let live = binary("live")?;
            fields == 3
                && binary("old")?.path == plan.binary
                && live.path == plan.binary
                && d["candidate"] == live.sha256
        }
        Case::Health => {
            running()?;
            fields == 2 && d["serves"] == true
        }
        Case::RestoreBinary => {
            fields == 4
                && d["synced"] == true
                && binary("live")?.path == plan.binary
                && binary("source")?.sha256 == binary("stage")?.sha256
        }
    };
    if !valid {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn supervise(
    mut stream: UnixStream,
    planned: io::Result<Plan>,
    receipt: &mut File,
    mut expected: Vec<u8>,
    target: &mut impl Target,
    wait: Duration,
    hold: Duration,
) -> io::Result<()> {
    use rustix::net::{RecvFlags, recv};
    let mut attempted = false;
    let result = (|| {
        let plan = planned?;
        // Do not release the plan if the kernel could not pin this child.
        if target.identity(&plan)? != plan.process {
            return Err(invalid());
        }
        let start = Instant::now();
        send(&mut stream, &frame(&plan)?, start + PLAN)?;
        // Allow preparation time, then bound the entire frame, persistence
        // and handshake together, reserving half the coordinator's hold.
        stream.set_read_timeout(Some(wait))?;
        if recv(&stream, &mut [0u8; 1], RecvFlags::PEEK)?.1 == 0 {
            return Err(invalid());
        }
        let deadline = Instant::now() + hold;
        let bytes = receive_until(&mut stream, false, deadline)?;
        let mut marker = None;
        let (stored, detail) = store_marker(&plan, receipt, &mut marker, bytes, start)?;
        expected.extend(stored);
        check_detail(&plan, detail)?;
        let bytes = marker.as_deref().ok_or_else(invalid)?;
        probe(&mut stream, &plan, bytes, deadline)?;
        let actual = target.identity(&plan)?;
        if actual != plan.process {
            return Err(invalid());
        }
        let ready = frame(&(
            SystemTime::now(),
            ("interrupt-ready", actual, start.elapsed()),
        ))?;
        persist(receipt, &ready)?;
        expected.extend(ready);
        verify(receipt, &expected)?;
        // Intent alone leaves the effect unknown. The final checks can
        // still refuse it after this sync.
        let intent = frame(&(SystemTime::now(), "interrupt-requesting"))?;
        persist(receipt, &intent)?;
        expected.extend(intent);
        verify(receipt, &expected)?;
        // Revalidate after potentially slow I/O. EOF, extra bytes and
        // any error other than an empty live socket revoke the hold.
        if target.identity(&plan)? != plan.process
            || !matches!(
                recv(
                    &stream,
                    &mut [0u8; 1],
                    RecvFlags::PEEK | RecvFlags::DONTWAIT
                ),
                Err(rustix::io::Errno::AGAIN)
            )
        {
            return Err(invalid());
        }
        if Instant::now() >= deadline {
            return Err(io::ErrorKind::TimedOut.into());
        }
        attempted = true;
        target.request()
    })();
    drop(stream);

    // A request, syscall return and observed child exit are distinct facts.
    // Always try to reap and record the exit, even after a persistence error.
    let outcome = match &result {
        Ok(()) => frame(&(SystemTime::now(), "effect-accepted")),
        Err(e) => {
            let kind = if attempted {
                "effect-failed"
            } else {
                "interrupt-refused"
            };
            frame(&(
                SystemTime::now(),
                (kind, format!("{:?}", e.kind()), e.raw_os_error()),
            ))
        }
    }
    .and_then(|bytes| {
        expected.extend(&bytes);
        persist(receipt, &bytes)
    });
    let status = target.wait().inspect_err(|e| {
        let _ = failure(receipt, "wait-failed", e);
    })?;
    let exit = frame(&(SystemTime::now(), ("exit", status.code(), status.signal())))?;
    persist(receipt, &exit)?;
    outcome?;
    result?;
    expected.extend(exit);
    verify(receipt, &expected)?;
    if status.signal() != Some(rustix::process::Signal::KILL.as_raw()) {
        return Err(io::Error::other(status.to_string()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHORT_HOLD: Duration = Duration::from_millis(500);

    #[derive(Clone, Copy, PartialEq)]
    enum Fault {
        None,
        Missing,
        Invalid,
        BadDetail,
        BadHold,
        Abort,
        Extra,
        EofAfterHeld,
        Late,
        Identity,
        Lost,
        Timeout,
        Receipt,
        Corrupt,
        Effect,
        Wait,
    }

    struct Fake {
        fault: Fault,
        calls: usize,
        status: i32,
        checks: usize,
        close_after_held: Option<UnixStream>,
        receipt: File,
        waits: usize,
    }

    impl Target for Fake {
        fn identity(&mut self, plan: &Plan) -> io::Result<Process> {
            self.checks += 1;
            if self.checks == 3 {
                if let Some(peer) = self.close_after_held.take() {
                    peer.shutdown(std::net::Shutdown::Write)?;
                }
                match self.fault {
                    Fault::Lost => return Err(invalid()),
                    Fault::Late => std::thread::sleep(SHORT_HOLD),
                    _ => {}
                }
            }
            let mut actual = plan.process.clone();
            if self.fault == Fault::Identity && self.checks == 2 {
                actual.ticks += 1;
            }
            Ok(actual)
        }

        fn request(&mut self) -> io::Result<()> {
            assert_eq!(self.checks, 3);
            self.calls += 1;
            use std::os::unix::fs::FileExt;
            let mut stored = vec![0; self.receipt.metadata()?.len() as usize];
            self.receipt.read_exact_at(&mut stored, 0)?;
            assert!(stored.ends_with(br#""interrupt-requesting"]"#));
            if self.fault == Fault::Effect {
                return Err(invalid());
            }
            Ok(())
        }

        fn wait(&mut self) -> io::Result<ExitStatus> {
            self.waits += 1;
            if self.fault == Fault::Wait {
                return Err(io::ErrorKind::TimedOut.into());
            }
            Ok(ExitStatus::from_raw(self.status))
        }
    }

    fn run(fault: Fault, status: i32, calls: usize, success: bool) -> String {
        let plan = Plan {
            version: VERSION.into(),
            case: Case::Health,
            nonce: "b".repeat(64),
            process: process(std::process::id(), &"c".repeat(64)).unwrap(),
            binary: "/fixture/enclos".into(),
            data: "/fixture/data".into(),
        };
        let mut receipt = tempfile::tempfile().unwrap();
        let request = serde_json::json!([VERSION, "interrupt-requested", plan.nonce]);
        let initial = frame(&(SystemTime::now(), &request)).unwrap();
        persist(&mut receipt, &initial).unwrap();
        if fault == Fault::Corrupt {
            receipt.write_all(b"unexpected").unwrap();
        }
        if fault == Fault::Receipt {
            receipt = File::open(format!("/proc/self/fd/{}", receipt.as_raw_fd())).unwrap();
        }
        let (parent, mut peer) = UnixStream::pair().unwrap();
        let mut fake = Fake {
            fault,
            calls: 0,
            status,
            checks: 0,
            close_after_held: (fault == Fault::EofAfterHeld).then(|| peer.try_clone().unwrap()),
            receipt: receipt.try_clone().unwrap(),
            waits: 0,
        };
        let result = std::thread::scope(|scope| {
            scope.spawn(move || {
                let deadline = Instant::now() + HOLD;
                let sent = receive_until(&mut peer, false, deadline).unwrap();
                let plan = serde_json::from_slice(&sent[4..]).unwrap();
                let session = Session { stream: peer, plan };
                match fault {
                    Fault::Missing => return,
                    Fault::Invalid => return mark(session, |m| m.sequence += 1),
                    _ => {}
                }
                let Session { mut stream, plan } = session;
                let nonce = plan.nonce.clone();
                let bytes = frame(&Marker {
                    plan,
                    sequence: 1,
                    transaction: "a".repeat(64),
                    challenge: "d".repeat(64),
                    detail: serde_json::json!({"serves":fault != Fault::BadDetail,"running":[]}),
                })
                .unwrap();
                send(&mut stream, &bytes, deadline).unwrap();
                if matches!(fault, Fault::Timeout | Fault::BadDetail) {
                    assert!(receive_until(&mut stream, false, deadline).is_err());
                    return;
                }
                if fault == Fault::Receipt {
                    return;
                }
                assert_eq!(
                    receive_until(&mut stream, false, deadline).unwrap(),
                    reply("probe", &nonce, &bytes).unwrap()
                );
                if fault == Fault::Abort {
                    return;
                }
                let kind = if fault == Fault::BadHold {
                    "abort"
                } else {
                    "held"
                };
                let mut held = reply(kind, &nonce, &bytes).unwrap();
                if fault == Fault::Extra {
                    held.push(0);
                }
                send(&mut stream, &held, deadline).unwrap();
                assert!(receive_until(&mut stream, false, deadline).is_err());
            });
            let hold = match fault {
                Fault::Timeout => Duration::ZERO,
                Fault::Late => SHORT_HOLD,
                _ => HOLD,
            };
            supervise(
                parent,
                Ok(plan),
                &mut receipt,
                initial,
                &mut fake,
                HOLD,
                hold,
            )
        });
        assert_eq!(fake.waits, 1);
        assert_eq!(fake.calls, calls);
        if matches!(fault, Fault::EofAfterHeld | Fault::Late) {
            assert_eq!(fake.checks, 3);
        }
        assert_eq!(result.is_ok(), success);
        receipt.rewind().unwrap();
        let mut bytes = vec![];
        receipt.read_to_end(&mut bytes).unwrap();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn held_verified_child_only() {
        let receipt = run(Fault::None, 9, 1, true);
        assert!(receipt.contains("interrupt-requested"));
        assert!(receipt.contains("effect-accepted"));
        assert!(receipt.contains(r#"["exit",null,9]"#));
        assert!(!receipt.contains("continue"));
    }

    #[test]
    fn refuses_before_effect() {
        use Fault::*;
        for fault in [
            Missing, Invalid, Abort, BadHold, BadDetail, Extra, Identity, Lost, Timeout, Receipt,
            Corrupt,
        ] {
            let receipt = run(fault, 9, 0, false);
            if fault != Receipt {
                assert!(receipt.contains("interrupt-refused"));
                assert!(receipt.contains(r#"["exit",null,9]"#));
            }
            if fault == Timeout {
                assert!(receipt.contains("TimedOut"));
            }
        }
    }

    #[test]
    fn refuses_eof_after_held() {
        let receipt = run(Fault::EofAfterHeld, 0, 0, false);
        assert!(receipt.contains("interrupt-refused"));
        assert!(!receipt.contains("TimedOut"));
    }

    #[test]
    fn refuses_expired_final_check() {
        let receipt = run(Fault::Late, 0, 0, false);
        assert!(receipt.contains(r#"["interrupt-refused","TimedOut""#));
    }

    #[test]
    fn effect_and_exit_are_independent() {
        assert!(run(Fault::Effect, 9, 1, false).contains("effect-failed"));
        assert!(run(Fault::Wait, 9, 1, false).contains("wait-failed"));
        for status in [0, 3 << 8, 15] {
            let receipt = run(Fault::None, status, 1, false);
            assert!(receipt.contains("effect-accepted"));
            assert!(receipt.contains("exit"));
        }
    }
}
