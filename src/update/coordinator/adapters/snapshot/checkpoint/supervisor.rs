use super::*;
use clap::Parser;
use std::io::Seek;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, ExitStatus, Stdio};
use std::time::SystemTime;

mod interrupt;

/// Launch a pinned instrumented coordinator and supervise one checkpoint.
/// Supply the update options after --. The supervisor supplies --yes update.
#[derive(Parser)]
struct Control {
    #[arg(long)]
    executable: PathBuf,
    /// Expected SHA-256 of the instrumented executable.
    #[arg(long)]
    sha256: String,
    /// Expected Enclos data directory.
    #[arg(long)]
    data: PathBuf,
    #[arg(long, value_enum)]
    case: Case,
    /// New receipt in an existing private directory.
    #[arg(long)]
    receipt: PathBuf,
    /// Request SIGKILL of the held child instead of continuing it.
    #[arg(long)]
    interrupt: bool,
    /// Installed target when recovering from a separate executable.
    #[arg(long)]
    installed: Option<PathBuf>,
    #[arg(last = true)]
    options: Vec<String>,
}

pub fn supervise() -> io::Result<()> {
    let control = Control::parse();
    control.launch(&control.arguments()?)
}

impl Control {
    fn arguments(&self) -> io::Result<Vec<String>> {
        let mut args = vec!["--yes".to_owned(), "update".to_owned()];
        if self.case == Case::RestoreBinary {
            if !self.options.is_empty() {
                return Err(invalid());
            }
            args.push("--recover".into());
            if let Some(target) = &self.installed {
                args.extend([
                    "--installed".into(),
                    target.to_str().ok_or_else(invalid)?.into(),
                ]);
            }
        } else {
            if self.installed.is_some()
                || self.options.is_empty()
                || self.options.iter().any(|a| a == "--recover")
            {
                return Err(invalid());
            }
            args.extend_from_slice(&self.options);
        }
        Ok(args)
    }
}

pub(super) fn hash(mut file: File) -> io::Result<String> {
    let mut hash = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0; 65536];
    loop {
        match file.read(&mut buf) {
            Ok(0) => return Ok(hex(hash.finish().as_ref())),
            Ok(n) => hash.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn record(file: &mut File, event: impl Serialize) -> io::Result<()> {
    persist(file, &frame(&(SystemTime::now(), event))?)
}

fn persist(file: &mut File, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()
}

fn validate_capability(output: &std::process::Output) -> io::Result<()> {
    if !output.status.success()
        || output.stdout != format!("{VERSION}\n").as_bytes()
        || !output.stderr.is_empty()
    {
        return Err(io::Error::other("checkpoint capability mismatch"));
    }
    Ok(())
}

fn executable(path: &Path, exe: &File) -> Command {
    let mut command = Command::new(format!("/proc/self/fd/{}", exe.as_raw_fd()));
    command.arg0(path);
    command
}

// No exit frame means the receipt is incomplete, including on spawn/wait failure.
fn failure(receipt: &mut File, event: &str, error: &io::Error) -> io::Result<()> {
    record(
        receipt,
        (event, format!("{:?}", error.kind()), error.raw_os_error()),
    )
}

impl Control {
    fn pinned(&self) -> io::Result<(PathBuf, File)> {
        let path = self.executable.canonicalize()?;
        let exe = File::open(&path)?;
        let meta = exe.metadata()?;
        if !meta.is_file() || hash(exe.try_clone()?)? != self.sha256 {
            return Err(io::Error::other("checkpoint executable digest mismatch"));
        }
        Ok((path, exe))
    }

    fn launch(&self, args: &[String]) -> io::Result<()> {
        let (path, exe) = self.pinned()?;
        // Never forward options, the session selector or the plan socket.
        // An ordinary Enclos build rejects the unknown standalone flag.
        let output = executable(&path, &exe)
            .arg(PROBE)
            .env_remove(SELECTOR)
            .stdin(Stdio::null())
            .output()?;
        validate_capability(&output)?;
        self.launch_pinned(path, exe, args)
    }

    fn launch_pinned(&self, path: PathBuf, exe: File, args: &[String]) -> io::Result<()> {
        #[cfg(test)]
        if self.interrupt {
            return Err(invalid());
        }
        let meta = exe.metadata()?;
        let binary = self.installed.clone().unwrap_or_else(|| path.clone());
        if !binary.is_absolute() {
            return Err(invalid());
        }
        let data = self.data.canonicalize()?;
        let mut nonce = [0; 32];
        getrandom::fill(&mut nonce).map_err(|_| invalid())?;
        let nonce = hex(&nonce);
        let mut receipt = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&self.receipt)?;
        let request = serde_json::to_value((
            VERSION,
            if self.interrupt {
                "interrupt-requested"
            } else {
                "requested"
            },
            &path,
            &self.sha256,
            args,
            &data,
            self.case,
            &nonce,
        ))?;
        let initial = frame(&(SystemTime::now(), &request))?;
        persist(&mut receipt, &initial)?;
        File::open(self.receipt.canonicalize()?.parent().ok_or_else(invalid)?)?.sync_all()?;

        let (parent, child) = UnixStream::pair()?;
        // Execute the open file we checked, even if its pathname changes.
        let mut child = executable(&path, &exe)
            .args(args)
            .env(SELECTOR, VERSION)
            .stdin(Stdio::from(OwnedFd::from(child)))
            .spawn()
            .inspect_err(|e| {
                let _ = failure(&mut receipt, "spawn-failed", e);
            })?;
        let planned = (|| {
            let process = process(child.id(), &self.sha256)?;
            if process.parent != std::process::id()
                || (process.device, process.inode) != (meta.dev(), meta.ino())
            {
                return Err(invalid());
            }
            let plan = Plan {
                version: VERSION.into(),
                case: self.case,
                nonce,
                process,
                binary,
                data,
            };
            plan.validate(
                &plan.process,
                &plan.binary,
                &plan.data,
                self.case == Case::RestoreBinary,
            )?;
            Ok(plan)
        })();
        #[cfg(not(test))]
        if self.interrupt {
            return interrupt::supervise(
                parent,
                planned,
                &mut receipt,
                initial,
                &mut interrupt::Child::new(child),
                MARKER,
                HOLD / 2,
            );
        }
        // Always reap the child before returning, even when receipt persistence
        // fails after the checkpoint. The socket is dropped here or by
        // `coordinate`, so a failed exchange cannot leave a hidden hold.
        let mut marker = None;
        let (plan, result) = match planned {
            Ok(plan) => {
                let result = coordinate(parent, &plan, &mut receipt, &mut marker, MARKER);
                (Some(plan), result)
            }
            Err(e) => {
                drop(parent);
                (None, Err(e))
            }
        };
        let status = child.wait().inspect_err(|e| {
            let _ = failure(&mut receipt, "wait-failed", e);
        })?;
        let observed = settle(
            &mut receipt,
            &request,
            plan.as_ref(),
            marker.as_deref(),
            &result,
            status,
        )?;
        result?;
        if !observed.completed() {
            return Err(io::Error::other(status.to_string()));
        }
        Ok(())
    }
}

/// What the supervisor saw of one checkpoint and its child. It does not say
/// whether an update or a recovery succeeded.
#[derive(Debug, PartialEq, Eq)]
struct Observed {
    /// A marker matching the plan was recorded.
    marked: bool,
    /// The coordinator confirmed that it accepted the continue.
    confirmed: bool,
    /// None when the child ended without an exit code.
    code: Option<i32>,
}

impl Observed {
    fn completed(&self) -> bool {
        self.confirmed && self.code == Some(0)
    }
}

// Record the end, then account for it from the stored receipt. An outcome
// counts only if the receipt agrees with what this process observed.
fn settle(
    receipt: &mut File,
    request: &serde_json::Value,
    plan: Option<&Plan>,
    marker: Option<&[u8]>,
    result: &io::Result<()>,
    status: ExitStatus,
) -> io::Result<Observed> {
    let outcome = match result {
        Ok(()) => record(receipt, "continue-confirmed"),
        Err(e) => failure(receipt, "checkpoint-unconfirmed", e),
    };
    let exit = record(receipt, ("exit", status.code(), status.to_string()));
    outcome?;
    exit?;
    receipt.rewind()?;
    let mut bytes = Vec::new();
    receipt.read_to_end(&mut bytes)?;
    let (observed, stored) = account(&bytes, request, plan)?;
    if stored != marker || observed.confirmed != result.is_ok() || observed.code != status.code() {
        return Err(invalid());
    }
    Ok(observed)
}

// Accept only a whole receipt for this request and plan, in order and with
// nothing repeated. A marker without a plan to check it against is refused.
fn account<'a>(
    mut bytes: &'a [u8],
    request: &serde_json::Value,
    plan: Option<&Plan>,
) -> io::Result<(Observed, Option<&'a [u8]>)> {
    let mut frames = Vec::new();
    while !bytes.is_empty() {
        let header = bytes.first_chunk().ok_or_else(invalid)?;
        let len = u32::from_be_bytes(*header) as usize;
        if !(1..=LIMIT).contains(&len) {
            return Err(invalid());
        }
        let (whole, rest) = bytes.split_at_checked(4 + len).ok_or_else(invalid)?;
        frames.push(whole);
        bytes = rest;
    }
    let event = |frame: &[u8]| -> io::Result<serde_json::Value> {
        let (_, event): (SystemTime, _) = serde_json::from_slice(&frame[4..])?;
        Ok(event)
    };
    let [requested, middle @ .., outcome, exit] = frames.as_slice() else {
        return Err(invalid());
    };
    if event(requested)? != *request {
        return Err(invalid());
    }
    let stored = match middle {
        [] => None,
        [marker, recorded] => {
            check_marker(marker, plan.ok_or_else(invalid)?)?;
            let (kind, digest, _): (String, String, Duration) =
                serde_json::from_value(event(recorded)?)?;
            if kind != "marker" || digest != hex(&Sha256::digest(marker)) {
                return Err(invalid());
            }
            Some(*marker)
        }
        _ => return Err(invalid()),
    };
    let outcome = event(outcome)?;
    let confirmed = outcome == "continue-confirmed";
    if confirmed {
        if stored.is_none() {
            return Err(invalid());
        }
    } else {
        let (kind, _, _): (String, String, Option<i32>) = serde_json::from_value(outcome)?;
        if kind != "checkpoint-unconfirmed" {
            return Err(invalid());
        }
    }
    let (kind, code, _): (String, Option<i32>, String) = serde_json::from_value(event(exit)?)?;
    if kind != "exit" {
        return Err(invalid());
    }
    Ok((
        Observed {
            marked: stored.is_some(),
            confirmed,
            code,
        },
        stored,
    ))
}

fn check_marker(bytes: &[u8], plan: &Plan) -> io::Result<serde_json::Value> {
    let marker: Marker = serde_json::from_slice(&bytes[4..])?;
    if marker.plan != *plan
        || marker.sequence != 1
        || !recovery::digest(&marker.transaction)
        || !recovery::digest(&marker.challenge)
        || frame(&marker)? != bytes
    {
        return Err(invalid());
    }
    Ok(marker.detail)
}

fn coordinate(
    mut stream: UnixStream,
    plan: &Plan,
    receipt: &mut File,
    marker: &mut Option<Vec<u8>>,
    wait: Duration,
) -> io::Result<()> {
    let start = Instant::now();
    send(&mut stream, &frame(plan)?, start + PLAN)?;
    let bytes = receive_until(&mut stream, false, Instant::now() + wait)?;
    store_marker(plan, receipt, marker, bytes, start)?;
    let bytes = marker.as_deref().ok_or_else(invalid)?;
    resume(&mut stream, plan, bytes)
}

fn store_marker(
    plan: &Plan,
    receipt: &mut File,
    marker: &mut Option<Vec<u8>>,
    bytes: Vec<u8>,
    start: Instant,
) -> io::Result<(Vec<u8>, serde_json::Value)> {
    let detail = check_marker(&bytes, plan)?;
    // Keep the validated frame even if persistence or the exchange fails.
    let bytes = marker.insert(bytes).as_slice();
    plan.recheck()?;
    let event = ("marker", hex(&Sha256::digest(bytes)), start.elapsed());
    let stored = [bytes, &frame(&(SystemTime::now(), event))?].concat();
    persist(receipt, &stored)?;
    Ok((stored, detail))
}

fn probe(stream: &mut UnixStream, plan: &Plan, bytes: &[u8], deadline: Instant) -> io::Result<()> {
    send(stream, &reply("probe", &plan.nonce, bytes)?, deadline)?;
    if receive_until(stream, false, deadline)? != reply("held", &plan.nonce, bytes)? {
        return Err(invalid());
    }
    plan.recheck()
}

pub(super) fn resume(stream: &mut UnixStream, plan: &Plan, bytes: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + HOLD;
    let message = |kind| reply(kind, &plan.nonce, bytes);
    probe(stream, plan, bytes, deadline)?;
    send(stream, &message("continue")?, deadline)?;
    stream.shutdown(Shutdown::Write)?;
    if receive_until(stream, true, deadline)? != message("continued")? {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
pub(super) fn fixture(
    executable: &Path,
    receipt: PathBuf,
    sha256: String,
    test: &str,
    case: Case,
) -> io::Result<()> {
    let control = Control {
        executable: executable.into(),
        sha256,
        data: executable.parent().unwrap().into(),
        case,
        receipt,
        interrupt: false,
        installed: None,
        options: vec![],
    };
    // libtest has no CLI capability flag. Its only child command is an exact test.
    let (path, exe) = control.pinned()?;
    control.launch_pinned(path, exe, &["--exact".into(), test.into()])
}

#[test]
fn update_and_restore_arguments() {
    let parse = |case, tail: &[&str]| {
        Control::try_parse_from(
            [
                "control",
                "--executable",
                "/fixture/enclos",
                "--sha256",
                "pin",
                "--data",
                "/fixture/data",
                "--receipt",
                "/fixture/receipt",
                "--case",
                case,
            ]
            .into_iter()
            .chain(tail.iter().copied()),
        )
        .unwrap()
        .arguments()
    };
    let options = [
        "--archive",
        "/a",
        "--provenance",
        "/p",
        "--track",
        "dev",
        "--dev",
    ];
    for case in ["stop", "copy-binary", "replace", "start", "health"] {
        let args = parse(case, &[&["--"][..], &options].concat()).unwrap();
        assert_eq!(&args[..2], ["--yes", "update"]);
        assert_eq!(args[2..], options);
    }
    assert_eq!(
        parse("restore-binary", &["--installed", "/fixture/live"]).unwrap(),
        [
            "--yes",
            "update",
            "--recover",
            "--installed",
            "/fixture/live"
        ]
    );
    assert!(parse("health", &["--", "--recover"]).is_err());
    assert!(parse("restore-binary", &["--", "--dev"]).is_err());
}

#[test]
fn capability_requires_exact_success() {
    use std::os::unix::process::ExitStatusExt;
    let mut output = std::process::Output {
        status: std::process::ExitStatus::from_raw(0),
        stdout: format!("{VERSION}\n").into_bytes(),
        stderr: vec![],
    };
    validate_capability(&output).unwrap();
    output.status = std::process::ExitStatus::from_raw(1 << 8);
    assert!(validate_capability(&output).is_err());
    output.status = std::process::ExitStatus::from_raw(0);
    output.stderr.push(b'?');
    assert!(validate_capability(&output).is_err());
    output.stderr.clear();
    for wrong in [
        vec![],
        b"enclos-checkpoint-v1\n".to_vec(),
        output.stdout.repeat(2),
    ] {
        output.stdout = wrong;
        assert!(validate_capability(&output).is_err());
    }
}

#[cfg(test)]
struct Faked {
    receipt: File,
    request: serde_json::Value,
    plan: Plan,
    marker: Option<Vec<u8>>,
    result: io::Result<()>,
}

#[cfg(test)]
fn fake_plan(case: Case) -> Plan {
    Plan {
        version: VERSION.into(),
        case,
        nonce: "b".repeat(64),
        process: process(std::process::id(), &"c".repeat(64)).unwrap(),
        binary: "/fixture/enclos".into(),
        data: "/fixture/data".into(),
    }
}

#[cfg(test)]
fn accept_plan(mut stream: UnixStream) -> Session {
    let sent = receive_until(&mut stream, false, Instant::now() + PLAN).unwrap();
    let plan = serde_json::from_slice(&sent[4..]).unwrap();
    Session { stream, plan }
}

#[cfg(test)]
impl Faked {
    // A thread plays the coordinator on the other end of the socket. No
    // process is started, and every exit status below is a made-up value.
    fn new(coordinator: impl FnOnce(Session) + Send) -> Self {
        Self::with(Case::Health, MARKER, coordinator)
    }

    fn with(case: Case, wait: Duration, coordinator: impl FnOnce(Session) + Send) -> Self {
        let plan = fake_plan(case);
        let request = serde_json::json!([VERSION, "requested", "b".repeat(64)]);
        let mut receipt = tempfile::tempfile().unwrap();
        record(&mut receipt, &request).unwrap();
        let (parent, stream) = UnixStream::pair().unwrap();
        let mut marker = None;
        let result = std::thread::scope(|scope| {
            scope.spawn(move || coordinator(accept_plan(stream)));
            coordinate(parent, &plan, &mut receipt, &mut marker, wait)
        });
        Self {
            receipt,
            request,
            plan,
            marker,
            result,
        }
    }

    fn settle(&mut self, wait_status: i32) -> io::Result<Observed> {
        use std::os::unix::process::ExitStatusExt;
        settle(
            &mut self.receipt,
            &self.request,
            Some(&self.plan),
            self.marker.as_deref(),
            &self.result,
            ExitStatus::from_raw(wait_status),
        )
    }

    fn bytes(&mut self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.receipt.rewind().unwrap();
        self.receipt.read_to_end(&mut bytes).unwrap();
        bytes
    }

    fn remove_marker(&mut self) -> Vec<u8> {
        let bytes = self.bytes();
        let start = 4 + u32::from_be_bytes(*bytes.first_chunk().unwrap()) as usize;
        let len = 4 + u32::from_be_bytes(*bytes[start..].first_chunk().unwrap()) as usize;
        let marker = bytes[start..start + len].to_vec();
        check_marker(&marker, &self.plan).unwrap();
        self.receipt.set_len(start as u64).unwrap();
        self.receipt.seek(io::SeekFrom::End(0)).unwrap();
        marker
    }
}

#[cfg(test)]
fn pause(session: Session) {
    session
        .pause(&"a".repeat(64), serde_json::json!({}))
        .unwrap();
}

// Send a marker, then leave without answering the probe.
#[cfg(test)]
fn mark(session: Session, change: impl FnOnce(&mut Marker)) {
    drop(send_marker(session, change));
}

#[cfg(test)]
fn send_marker(mut session: Session, change: impl FnOnce(&mut Marker)) -> UnixStream {
    let mut marker = Marker {
        plan: session.plan,
        sequence: 1,
        transaction: "a".repeat(64),
        challenge: "d".repeat(64),
        detail: serde_json::json!({}),
    };
    change(&mut marker);
    let bytes = frame(&marker).unwrap();
    send(&mut session.stream, &bytes, Instant::now() + HOLD).unwrap();
    session.stream
}

#[test]
fn accounts_for_confirmation_and_exit_separately() {
    for (wait_status, code, completed) in [(0, Some(0), true), (3 << 8, Some(3), false)] {
        let mut faked = Faked::new(pause);
        let observed = faked.settle(wait_status).unwrap();
        assert_eq!(
            observed,
            Observed {
                marked: true,
                confirmed: true,
                code,
            }
        );
        assert_eq!(observed.completed(), completed);
    }
}

#[test]
fn lost_or_misidentified_coordinator_is_unconfirmed() {
    type Fake = fn(Session);
    let fakes: [(Fake, bool); 6] = [
        (|session| drop(session), false),
        (|session| mark(session, |_| ()), true),
        (|s| mark(s, |m| m.plan.nonce = "e".repeat(64)), false),
        (|s| mark(s, |m| m.plan.process.ticks += 1), false),
        (|s| mark(s, |m| m.plan.case = Case::Start), false),
        (|s| mark(s, |m| m.sequence = 2), false),
    ];
    for (fake, marked) in fakes {
        // Exit zero must not hide the missing confirmation. The other value
        // has no exit code, as when a child is interrupted.
        for (wait_status, code) in [(0, Some(0)), (9, None)] {
            let mut faked = Faked::new(fake);
            assert!(faked.result.is_err());
            let observed = faked.settle(wait_status).unwrap();
            assert_eq!(
                observed,
                Observed {
                    marked,
                    confirmed: false,
                    code,
                }
            );
            assert!(!observed.completed());
        }
    }
}

#[test]
fn substituted_same_plan_marker_is_refused() {
    for substitute in [false, true] {
        let mut faked = Faked::new(pause);
        assert!(faked.result.is_ok());
        let mut bytes = faked.remove_marker();
        if substitute {
            let mut marker: Marker = serde_json::from_slice(&bytes[4..]).unwrap();
            marker.transaction = "e".repeat(64);
            bytes = frame(&marker).unwrap();
            check_marker(&bytes, &faked.plan).unwrap();
        }
        faked.receipt.write_all(&bytes).unwrap();
        record(
            &mut faked.receipt,
            ("marker", hex(&Sha256::digest(&bytes)), Duration::ZERO),
        )
        .unwrap();
        if substitute {
            faked.settle(0).unwrap_err();
        } else {
            assert!(faked.settle(0).unwrap().completed());
        }
    }
}

#[test]
fn unconfirmed_exchange_requires_observed_marker() {
    for remove in [false, true] {
        let mut faked = Faked::new(|session| mark(session, |_| ()));
        assert!(faked.result.is_err());
        if remove {
            faked.remove_marker();
            faked.settle(0).unwrap_err();
        } else {
            let observed = faked.settle(0).unwrap();
            assert!(observed.marked && !observed.confirmed);
        }
    }
}

#[test]
fn incomplete_or_foreign_receipt_is_refused() {
    let mut faked = Faked::new(pause);
    faked.settle(0).unwrap();
    let bytes = faked.bytes();
    let (request, plan) = (faked.request.clone(), &mut faked.plan);
    account(&bytes, &request, Some(plan)).unwrap();
    for len in 0..bytes.len() {
        assert!(account(&bytes[..len], &request, Some(plan)).is_err());
    }
    assert!(account(&bytes, &request, None).is_err());
    assert!(account(&bytes, &serde_json::json!([VERSION]), Some(plan)).is_err());
    plan.process.inode += 1;
    assert!(account(&bytes, &request, Some(plan)).is_err());
    plan.process.inode -= 1;

    let mut frames = Vec::new();
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let len = u32::from_be_bytes(*rest.first_chunk().unwrap()) as usize;
        let (whole, tail) = rest.split_at(4 + len);
        frames.push(whole);
        rest = tail;
    }
    // Request, marker, its digest, outcome, exit.
    for order in [
        &[0, 1, 2, 3][..],
        &[0, 1, 2, 4],
        &[0, 1, 3, 4],
        &[0, 2, 3, 4],
        &[0, 3, 4],
        &[1, 2, 3, 4],
        &[0, 1, 2, 4, 3],
        &[0, 2, 1, 3, 4],
        &[0, 1, 2, 3, 3, 4],
        &[0, 1, 2, 3, 4, 4],
    ] {
        let changed: Vec<_> = order.iter().flat_map(|i| frames[*i]).copied().collect();
        assert!(
            account(&changed, &request, Some(plan)).is_err(),
            "{order:?}"
        );
    }
    let wrong = frame(&(
        SystemTime::now(),
        ("marker", "f".repeat(64), Duration::ZERO),
    ));
    let changed = [frames[0], frames[1], &wrong.unwrap(), frames[3], frames[4]].concat();
    assert!(account(&changed, &request, Some(plan)).is_err());

    // A second end cannot be added to a receipt that already has one.
    faked.receipt.seek(io::SeekFrom::End(0)).unwrap();
    assert!(faked.settle(0).is_err());
}

#[test]
fn refusal_precedes_receipt_and_dispatch() {
    let dir = tempfile::tempdir().unwrap();
    // libtest rejects the standalone flag. Even a regression can only
    // request a nonexistent exact test here.
    let mut control = Control {
        executable: std::env::current_exe().unwrap(),
        sha256: "0".repeat(64),
        data: dir.path().into(),
        case: Case::RestoreBinary,
        receipt: dir.path().join("receipt"),
        interrupt: false,
        installed: None,
        options: vec![],
    };
    let args = ["--exact".into(), "nonexistent".into()];
    assert_eq!(
        control.launch(&args).unwrap_err().to_string(),
        "checkpoint executable digest mismatch"
    );
    assert!(!control.receipt.exists());
    control.sha256 = hash(File::open(&control.executable).unwrap()).unwrap();
    assert_eq!(
        control.launch(&args).unwrap_err().to_string(),
        "checkpoint capability mismatch"
    );
    assert!(!control.receipt.exists());

    // A non-executable fixture forces spawn failure after receipt creation.
    let path = dir.path().join("inert");
    fs::write(&path, b"inert").unwrap();
    control
        .launch_pinned(path.clone(), File::open(&path).unwrap(), &args)
        .unwrap_err();
    let bytes = fs::read(&control.receipt).unwrap();
    let events = super::tests::receipt_events(&control.receipt);
    assert_eq!(events.len(), 2);
    assert_eq!(events[0][1][1], "requested");
    assert_eq!(events[1][1][0], "spawn-failed");
    assert_eq!(events[1][1][1], "PermissionDenied");
    assert_eq!(
        control
            .launch_pinned(path.clone(), File::open(&path).unwrap(), &args)
            .unwrap_err()
            .kind(),
        io::ErrorKind::AlreadyExists
    );
    assert_eq!(fs::read(&control.receipt).unwrap(), bytes);
}

/// Fake effects only. No updater, child process or signal is involved, so
/// these say nothing about a real interruption or its recovery.
#[cfg(test)]
mod fake_effects {
    use super::*;
    use clap::ValueEnum;
    use serde_json::{Value, json};

    const SHORT: Duration = Duration::from_millis(250);

    type Identity = fn(&Plan) -> io::Result<Process>;

    // Counts requests and waits in place of a child.
    struct Inert {
        identity: Identity,
        checks: usize,
        requests: usize,
        waits: usize,
    }

    impl interrupt::Target for Inert {
        fn identity(&mut self, plan: &Plan) -> io::Result<Process> {
            self.checks += 1;
            (self.identity)(plan)
        }

        fn request(&mut self) -> io::Result<()> {
            self.requests += 1;
            Ok(())
        }

        fn wait(&mut self) -> io::Result<ExitStatus> {
            use std::os::unix::process::ExitStatusExt;
            self.waits += 1;
            Ok(ExitStatus::from_raw(9))
        }
    }

    fn same(plan: &Plan) -> io::Result<Process> {
        Ok(plan.process.clone())
    }

    struct Interrupted {
        result: io::Result<()>,
        target: Inert,
        /// What the receipt holds after the request, in order.
        events: Vec<Value>,
        kinds: Vec<String>,
    }

    impl Interrupted {
        fn new(
            planned: io::Result<Plan>,
            identity: Identity,
            wait: Duration,
            hold: Duration,
            coordinator: impl FnOnce(UnixStream) + Send,
        ) -> Self {
            let mut receipt = tempfile::NamedTempFile::new().unwrap();
            let initial = frame(&(SystemTime::now(), "interrupt-requested")).unwrap();
            persist(receipt.as_file_mut(), &initial).unwrap();
            let mut target = Inert {
                identity,
                checks: 0,
                requests: 0,
                waits: 0,
            };
            let (parent, stream) = UnixStream::pair().unwrap();
            let result = std::thread::scope(|scope| {
                scope.spawn(move || coordinator(stream));
                let file = receipt.as_file_mut();
                interrupt::supervise(parent, planned, file, initial, &mut target, wait, hold)
            });
            let mut events = super::super::tests::receipt_events(receipt.path());
            events.remove(0);
            Self {
                result,
                target,
                kinds: events.iter().map(kind).collect(),
                events,
            }
        }

        fn assert_refused(&self, checks: usize, marker: &[&str]) {
            assert!(self.result.is_err());
            assert_eq!(self.target.requests, 0);
            assert_eq!(self.target.checks, checks);
            assert_eq!(self.target.waits, 1);
            assert_eq!(
                self.kinds,
                [marker, &["interrupt-refused", "exit"]].concat()
            );
        }
    }

    // The marker itself is the only frame that is not a timed event.
    fn kind(event: &Value) -> String {
        if event.is_object() {
            return "frame".into();
        }
        let event = &event[1];
        event
            .as_str()
            .or_else(|| event[0].as_str())
            .unwrap()
            .to_owned()
    }

    // The supervisor must close its end without sending anything more. It must
    // also have read all we sent, or closing would reset the stream instead.
    fn silent(mut stream: UnixStream) {
        let mut rest = Vec::new();
        stream.set_read_timeout(Some(HOLD)).unwrap();
        stream.read_to_end(&mut rest).unwrap();
        assert!(rest.is_empty());
    }

    /// The payload that `host.rs` builds for each case.
    fn detail(case: Case) -> Value {
        let labels = ["enclos.bridge", "enclos.home.proxy"];
        let (old, new) = ("1".repeat(64), "2".repeat(64));
        let id = |path: &str, sha256: &String| BinaryIdentity {
            path: path.into(),
            device: 1,
            inode: 2,
            size: 3,
            modified_ns: 4,
            sha256: sha256.clone(),
        };
        let live = "/fixture/enclos";
        match case {
            Case::Stop => json!({"ordinal": 1, "confirmed": [labels[0]], "running": labels}),
            Case::Start => json!({"ordinal": 1, "confirmed": [labels[1]], "running": labels}),
            Case::CopyBinary => json!({
                "source": id(live, &old), "written": 2, "synced": false,
                "target": "/fixture/backup/enclos", "device": 1,
                "inode": 5, "length": 2
            }),
            Case::Replace => json!({
                "old": id(live, &old), "candidate": new, "live": id(live, &new)
            }),
            Case::Health => json!({"serves": true, "running": labels}),
            Case::RestoreBinary => json!({
                "source": id("/fixture/backup/enclos", &old),
                "stage": id("/fixture/stage", &old),
                "live": id(live, &new), "synced": true
            }),
        }
    }

    #[test]
    fn every_case_detail_is_stored_as_sent() {
        for &case in Case::value_variants() {
            let sent = detail(case);
            for confirmed in [true, false] {
                let mut faked = Faked::with(case, MARKER, |session| {
                    if confirmed {
                        session.pause(&"a".repeat(64), sent.clone()).unwrap();
                    } else {
                        mark(session, |m| m.detail = sent.clone());
                    }
                });
                assert_eq!(faked.result.is_ok(), confirmed, "{sent}");
                let observed = faked.settle(0).unwrap();
                assert!(observed.marked);
                assert_eq!(observed.completed(), confirmed);
                let stored = faked.remove_marker();
                assert_eq!(check_marker(&stored, &faked.plan).unwrap(), sent);
            }
        }
    }

    #[test]
    fn every_case_detail_permits_one_fake_request() {
        for &case in Case::value_variants() {
            let run = Interrupted::new(Ok(fake_plan(case)), same, HOLD, HOLD, |stream| {
                hold_without_continue(accept_plan(stream), detail(case));
            });
            run.result.unwrap();
            assert_eq!((run.target.requests, run.target.waits), (1, 1));
            assert_eq!(
                run.kinds,
                [
                    "frame",
                    "marker",
                    "interrupt-ready",
                    "interrupt-requesting",
                    "effect-accepted",
                    "exit"
                ]
            );
        }
    }

    // Answer the probe, then require the end of the stream, not a continue.
    fn hold_without_continue(mut session: Session, detail: Value) {
        let marker = Marker {
            plan: session.plan,
            sequence: 1,
            transaction: "a".repeat(64),
            challenge: "d".repeat(64),
            detail,
        };
        let bytes = frame(&marker).unwrap();
        let deadline = Instant::now() + HOLD;
        send(&mut session.stream, &bytes, deadline).unwrap();
        assert_eq!(
            receive_until(&mut session.stream, false, deadline).unwrap(),
            reply("probe", &marker.plan.nonce, &bytes).unwrap()
        );
        send(
            &mut session.stream,
            &reply("held", &marker.plan.nonce, &bytes).unwrap(),
            deadline,
        )
        .unwrap();
        silent(session.stream);
    }

    #[test]
    fn altered_case_detail_is_refused_before_probe() {
        let other = "3".repeat(64);
        let changes = [
            (Case::Stop, "/ordinal", json!(2)),
            (Case::Stop, "/confirmed", json!([])),
            (
                Case::Stop,
                "/confirmed",
                detail(Case::Stop)["running"].clone(),
            ),
            (Case::Stop, "/confirmed/0", json!("enclos.other")),
            (Case::Stop, "/running", json!(["enclos.bridge"])),
            (Case::Start, "/confirmed", json!("enclos.home.proxy")),
            (Case::Start, "/running/0", json!("enclos.home.proxy")),
            (Case::Start, "/running/0", json!("")),
            (Case::CopyBinary, "/written", json!(0)),
            (Case::CopyBinary, "/source/size", json!(2)),
            (Case::CopyBinary, "/source/path", json!("/fixture/other")),
            (Case::CopyBinary, "/source/sha256", json!("1")),
            (Case::CopyBinary, "/length", json!(1)),
            (Case::CopyBinary, "/synced", json!(true)),
            (Case::CopyBinary, "/target", json!("backup/enclos")),
            (Case::CopyBinary, "/device", json!("1")),
            (Case::CopyBinary, "/inode", json!(-1)),
            (Case::Replace, "/candidate", json!(other)),
            (Case::Replace, "/live/sha256", json!(other)),
            (Case::Replace, "/live/path", json!("/fixture/other")),
            (Case::Replace, "/old/path", json!("/fixture/other")),
            (Case::Health, "/serves", json!(false)),
            (Case::Health, "/running/1", json!("enclos.bridge")),
            (Case::RestoreBinary, "/synced", json!(false)),
            (Case::RestoreBinary, "/stage/sha256", json!(other)),
            (Case::RestoreBinary, "/source/path", json!("enclos")),
            (Case::RestoreBinary, "/live/path", json!("/fixture/other")),
        ];
        let mut altered: Vec<_> = changes
            .into_iter()
            .map(|(case, pointer, value)| {
                let mut detail = detail(case);
                *detail.pointer_mut(pointer).unwrap() = value;
                (case, detail)
            })
            .collect();
        for &case in Case::value_variants() {
            let whole = detail(case);
            for key in whole.as_object().unwrap().keys() {
                let mut missing = whole.clone();
                missing.as_object_mut().unwrap().remove(key);
                altered.push((case, missing));
            }
            let mut extra = whole;
            extra["extra"] = json!(true);
            altered.push((case, extra));
        }
        for (case, detail) in altered {
            Interrupted::new(Ok(fake_plan(case)), same, HOLD, HOLD, |stream| {
                silent(send_marker(accept_plan(stream), |m| m.detail = detail));
            })
            .assert_refused(1, &["frame", "marker"]);
        }
    }

    #[test]
    fn invalid_plan_is_never_sent() {
        // Whether the expected values change along with the plan. If they do,
        // the value itself is refused rather than the mismatch.
        type Change = fn(&mut Plan);
        let changes: [(bool, Change); 18] = [
            (true, |p| p.version = "enclos-checkpoint-v1".into()),
            (true, |p| p.nonce = "0".repeat(64)),
            (true, |p| p.nonce = "b".repeat(63)),
            (true, |p| p.case = Case::RestoreBinary),
            (true, |p| p.process.boot.clear()),
            (true, |p| p.process.ticks = 0),
            (true, |p| p.process.uid ^= 1),
            (true, |p| p.binary = "enclos".into()),
            (true, |p| p.data = "data".into()),
            (false, |p| p.process.pid ^= 1),
            (false, |p| p.process.parent ^= 1),
            (false, |p| p.process.boot.push('0')),
            (false, |p| p.process.ticks += 1),
            (false, |p| p.process.device ^= 1),
            (false, |p| p.process.inode ^= 1),
            (false, |p| p.process.sha256 = "d".repeat(64)),
            (false, |p| p.binary = "/fixture/other".into()),
            (false, |p| p.data = "/fixture/other".into()),
        ];
        let planned = |both: bool, change: Change| {
            let mut plan = fake_plan(Case::Health);
            let mut expected = fake_plan(Case::Health);
            change(&mut plan);
            if both {
                change(&mut expected);
            }
            plan.validate(&expected.process, &expected.binary, &expected.data, false)
                .map(|()| plan)
        };
        assert!(planned(true, |_| ()).is_ok());
        for (both, change) in changes {
            let run = Interrupted::new(planned(both, change), same, HOLD, HOLD, silent);
            run.assert_refused(0, &[]);
            assert_eq!(
                run.result.unwrap_err().to_string(),
                "invalid updater checkpoint"
            );
        }

        // Without an interruption, exit zero is still not a completion.
        use std::os::unix::process::ExitStatusExt;
        let request = json!([VERSION, "requested"]);
        let mut receipt = tempfile::tempfile().unwrap();
        record(&mut receipt, &request).unwrap();
        let result = planned(false, |p| p.process.ticks += 1).map(drop);
        let status = ExitStatus::from_raw(0);
        let observed = settle(&mut receipt, &request, None, None, &result, status).unwrap();
        assert_eq!(
            observed,
            Observed {
                marked: false,
                confirmed: false,
                code: Some(0),
            }
        );
        assert!(!observed.completed());
    }

    #[test]
    fn unverified_child_never_receives_the_plan() {
        let identities: [Identity; 4] = [
            |_| Err(io::ErrorKind::PermissionDenied.into()),
            |p| {
                let mut actual = p.process.clone();
                actual.ticks += 1;
                Ok(actual)
            },
            |p| {
                let mut actual = p.process.clone();
                actual.parent ^= 1;
                Ok(actual)
            },
            |p| {
                let mut actual = p.process.clone();
                actual.inode ^= 1;
                Ok(actual)
            },
        ];
        for identity in identities {
            let plan = fake_plan(Case::Health);
            Interrupted::new(Ok(plan), identity, HOLD, HOLD, silent).assert_refused(1, &[]);
        }
    }

    #[test]
    fn unusable_paths_precede_receipt_and_spawn() {
        let dir = tempfile::tempdir().unwrap();
        // Not executable, so even a regression could not start it.
        let path = dir.path().join("inert");
        fs::write(&path, b"inert").unwrap();
        let mut control = Control {
            executable: path.clone(),
            sha256: "0".repeat(64),
            data: dir.path().into(),
            case: Case::RestoreBinary,
            receipt: dir.path().join("receipt"),
            interrupt: false,
            installed: Some("enclos".into()),
            options: vec![],
        };
        let launch = |control: &Control| {
            control
                .launch_pinned(path.clone(), File::open(&path).unwrap(), &[])
                .unwrap_err()
        };
        assert_eq!(launch(&control).to_string(), "invalid updater checkpoint");
        assert!(!control.receipt.exists());
        control.installed = None;
        control.data = dir.path().join("missing");
        assert_eq!(launch(&control).kind(), io::ErrorKind::NotFound);
        assert!(!control.receipt.exists());
    }

    // A read that blocks until the deadline reports WouldBlock on Linux. One
    // that starts after it is refused with TimedOut. An early close is neither.
    fn assert_expired(result: &io::Result<()>) {
        let kind = result.as_ref().unwrap_err().kind();
        assert!(
            matches!(kind, io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut),
            "{kind:?}"
        );
    }

    #[test]
    fn marker_timeout_is_unconfirmed() {
        // Send nothing. The wait can end before this thread reads the plan, so
        // a write here could find the stream closed. The buffered plan and the
        // end of the stream can still be read then. Partial frames are covered
        // by `partial_marker_timeout_requests_nothing`.
        let mut faked = Faked::with(Case::Health, SHORT, |session| silent(session.stream));
        assert_expired(&faked.result);
        assert!(faked.marker.is_none());
        let observed = faked.settle(0).unwrap();
        assert_eq!(
            observed,
            Observed {
                marked: false,
                confirmed: false,
                code: Some(0),
            }
        );
        assert!(!observed.completed());
    }

    #[test]
    fn absent_marker_timeout_requests_nothing() {
        let plan = fake_plan(Case::Health);
        let run = Interrupted::new(Ok(plan), same, SHORT, HOLD, |stream| {
            silent(accept_plan(stream).stream);
        });
        // No marker is stored, and the child is not identified again.
        run.assert_refused(1, &[]);
        let expired = rustix::io::Errno::AGAIN.raw_os_error();
        assert_eq!(
            run.events[0][1],
            json!(["interrupt-refused", "WouldBlock", expired])
        );
        assert_eq!(run.events[1][1], json!(["exit", null, 9]));
    }

    #[test]
    fn partial_marker_timeout_requests_nothing() {
        // The hold starts at the first byte, so send at least one. The wait
        // for that byte is long enough that this write cannot race it.
        for sent in [&[0][..], &[0, 0, 0, 9, b'{']] {
            let plan = fake_plan(Case::Health);
            let run = Interrupted::new(Ok(plan), same, HOLD, SHORT, |stream| {
                let mut session = accept_plan(stream);
                session.stream.write_all(sent).unwrap();
                silent(session.stream);
            });
            run.assert_refused(1, &[]);
            assert_expired(&run.result);
        }
    }
}
