use super::*;
use clap::Parser;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::SystemTime;

/// Launch a pinned instrumented coordinator and continue one checkpoint.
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
    file.write_all(&frame(&(SystemTime::now(), event))?)?;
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
            .write(true)
            .mode(0o600)
            .open(&self.receipt)?;
        record(
            &mut receipt,
            (
                VERSION,
                "requested",
                &path,
                &self.sha256,
                args,
                &data,
                self.case,
                &nonce,
            ),
        )?;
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
        let result = (|| {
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
            coordinate(parent, &plan, &mut receipt)
        })();
        // Always reap the child before returning, even when receipt persistence
        // fails after the checkpoint. The socket is dropped by `coordinate` on
        // every outcome, so a failed exchange cannot leave a hidden hold.
        let status = child.wait().inspect_err(|e| {
            let _ = failure(&mut receipt, "wait-failed", e);
        })?;
        let outcome_record = match &result {
            Ok(()) => record(&mut receipt, "continue-confirmed"),
            Err(e) => failure(&mut receipt, "checkpoint-unconfirmed", e),
        };
        let exit_record = record(&mut receipt, ("exit", status.to_string()));
        result?;
        outcome_record?;
        exit_record?;
        if !status.success() {
            return Err(io::Error::other(status.to_string()));
        }
        Ok(())
    }
}

fn coordinate(mut stream: UnixStream, plan: &Plan, receipt: &mut File) -> io::Result<()> {
    let start = Instant::now();
    send(&mut stream, &frame(plan)?, start + PLAN)?;
    let bytes = receive_until(&mut stream, false, Instant::now() + MARKER)?;
    let marker: Marker = serde_json::from_slice(&bytes[4..])?;
    if marker.plan != *plan
        || marker.sequence != 1
        || !recovery::digest(&marker.transaction)
        || !recovery::digest(&marker.challenge)
        || frame(&marker)? != bytes
    {
        return Err(invalid());
    }
    plan.recheck()?;
    receipt.write_all(&bytes)?;
    record(
        receipt,
        ("marker", hex(&Sha256::digest(&bytes)), start.elapsed()),
    )?;
    resume(&mut stream, plan, &bytes)
}

pub(super) fn resume(stream: &mut UnixStream, plan: &Plan, bytes: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + HOLD;
    let message = |kind| reply(kind, &plan.nonce, bytes);
    send(stream, &message("probe")?, deadline)?;
    if receive_until(stream, false, deadline)? != message("held")? {
        return Err(invalid());
    }
    plan.recheck()?;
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
