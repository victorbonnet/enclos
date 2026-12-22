//! What bounds a service's log. The service manager opens the file once,
//! for appending, and the service and all it starts write to that one open
//! file for as long as they run: a file renamed away would go on growing
//! under its new name. So the service itself looks at its log's size now and
//! then, copies the end of a log grown too long to the file beside it
//! ([`older`]), and empties the log in place. What is written between the
//! copy and the emptying is lost.

use std::fs::{File, OpenOptions, Permissions};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;

/// The most a log holds before its end is moved to [`older`]. That one
/// keeps this much too, and what was written while it was copied, up to as
/// much again.
const MAX_BYTES: u64 = 10 * 1024 * 1024;

/// How often a service looks at its log's size. Between two looks the log
/// grows as fast as the service writes; the look itself reads no file.
const LOOK_EVERY: Duration = Duration::from_secs(2);

/// Where the end of a log grown too long is kept: `proxy.log.1` for
/// `proxy.log`. Its name begins with the log's, so what hides the log from
/// a sandbox hides it too.
pub fn older(log: &Path) -> PathBuf {
    beside(log, ".1")
}

fn beside(log: &Path, suffix: &str) -> PathBuf {
    let mut name = log.as_os_str().to_owned();
    name.push(suffix);
    name.into()
}

/// Whether `log` holds fewer than `lines` lines; one that cannot be read,
/// or of more than 64 KiB, counts as holding them.
pub fn holds_fewer(log: &Path, lines: usize) -> bool {
    const LOOKED_AT: u64 = 64 * 1024;
    let mut text = Vec::new();
    match File::open(log).and_then(|file| file.take(LOOKED_AT).read_to_end(&mut text)) {
        Ok(read) => {
            (read as u64) < LOOKED_AT && text.iter().filter(|b| **b == b'\n').count() < lines
        }
        Err(_) => false,
    }
}

/// Makes the log the user's alone before the service manager, which would
/// make it with its own mode, opens it. A link in its place is the user's
/// own doing: left as it is, with what it points to.
pub fn make_private(log: &Path) -> io::Result<()> {
    let opened = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(log);
    match opened {
        Ok(file) => tighten(&file),
        Err(e) if is_link(&e) => Ok(()),
        Err(e) => Err(e),
    }
}

fn is_link(e: &io::Error) -> bool {
    e.raw_os_error() == Some(Errno::LOOP.raw_os_error())
}

fn tighten(file: &File) -> io::Result<()> {
    let found = file.metadata()?;
    if found.is_file() && found.mode() & 0o077 != 0 {
        file.set_permissions(Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// Keeps `log` bounded for as long as this process runs, when it is what
/// this process writes its standard error to, as a service does; else does
/// nothing. Never fails: a log that cannot be bounded stops no service.
pub fn keep_bounded(log: PathBuf) {
    if !matches!(open(&log), Ok(Some(file)) if is_stderr(&file)) {
        return;
    }
    keep(log, true);
}

/// [`keep_bounded`] for a log a program this process started writes to.
pub fn keep_bounded_for_a_child(log: PathBuf) {
    keep(log, false);
}

fn keep(log: PathBuf, own: bool) {
    let looking = std::thread::Builder::new()
        .name("enclos-log-size".into())
        .spawn(move || {
            // Said once until it works again: said each time, it would be
            // the repeated line that fills the log.
            let mut said = false;
            loop {
                match bound(&log, MAX_BYTES, own) {
                    Ok(_) => said = false,
                    Err(e) if !said => {
                        eprintln!("enclos: cannot keep {} from growing: {e}", log.display());
                        said = true;
                    }
                    Err(_) => {}
                }
                std::thread::sleep(LOOK_EVERY);
            }
        });
    if let Err(e) = looking {
        eprintln!("enclos: cannot start a thread to watch the log's size: {e}");
    }
}

/// The log, open to read and empty it; none where there is no regular file
/// of its own name: a link is never followed, nor a pipe waited on.
fn open(log: &Path) -> io::Result<Option<File>> {
    let opened = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags((OFlags::NOFOLLOW | OFlags::NONBLOCK).bits() as i32)
        .open(log);
    match opened {
        Ok(file) => Ok(file.metadata()?.is_file().then_some(file)),
        Err(e) if e.kind() == io::ErrorKind::NotFound || is_link(&e) => Ok(None),
        Err(e) => Err(e),
    }
}

fn is_stderr(file: &File) -> bool {
    let own = rustix::fs::fstat(io::stderr().as_fd());
    let Ok(log) = rustix::fs::fstat(file) else {
        return false;
    };
    own.is_ok_and(|own| (own.st_dev, own.st_ino) == (log.st_dev, log.st_ino))
}

/// Moves the last `max` bytes of `log` to [`older`], from a line's start,
/// and empties it, when it holds more than `max`: whether it did. With
/// `own`, the log is this process's standard error.
fn bound(log: &Path, max: u64, own: bool) -> io::Result<bool> {
    let Some(mut file) = open(log)? else {
        return Ok(false);
    };
    tighten(&file)?;
    let size = file.metadata()?.len();
    if size <= max {
        return Ok(false);
    }
    // Two processes of one service, as one takes over from another, do not
    // both do it: the other's turn is enough.
    if file.try_lock().is_err() {
        return Ok(false);
    }
    // Emptied, a log not opened for appending would be written on from
    // where it was. The flag is the open file's, which every process that
    // writes to it shares, so one of them could have cleared it.
    if own {
        append(io::stderr().as_fd())?;
        append(io::stdout().as_fd())?;
    }
    let kept = keep_end(&mut file, log, size - max);
    // Emptied even when its end could not be kept, as on a full disk, where
    // it matters most.
    file.set_len(0)?;
    kept?;
    Ok(true)
}

fn append(to: std::os::fd::BorrowedFd<'_>) -> io::Result<()> {
    let flags = fcntl_getfl(to)?;
    if !flags.contains(OFlags::APPEND) && rustix::fs::fstat(to)?.st_size > 0 {
        fcntl_setfl(to, flags | OFlags::APPEND)?;
    }
    Ok(())
}

/// Puts what `file` holds after `from`, but the line it falls in, in the
/// file beside `log`, whole or not at all, in place of the one there. What
/// is written meanwhile is taken too, up to as much again.
fn keep_end(file: &mut File, log: &Path, from: u64) -> io::Result<()> {
    let (new, kept) = (beside(log, ".1.new"), older(log));
    // Left by a process that ended halfway; a link is removed, not followed.
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut to = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&new)?;
    let most = file.metadata()?.len().saturating_sub(from) * 2;
    file.seek(SeekFrom::Start(from))?;
    let mut rest = BufReader::new(file.take(most));
    // One line without an end is cut rather than read whole in memory.
    let mut cut = Vec::new();
    (&mut rest).take(64 * 1024).read_until(b'\n', &mut cut)?;
    let copied = io::copy(&mut rest, &mut to).and_then(|_| std::fs::rename(&new, &kept));
    if copied.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    copied
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::fs::symlink;

    use super::*;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o777
    }

    fn log_of(lines: usize) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("proxy.log");
        let text: String = (0..lines).map(|i| format!("line {i:05}\n")).collect();
        std::fs::write(&log, text).unwrap();
        std::fs::set_permissions(&log, Permissions::from_mode(0o664)).unwrap();
        (dir, log)
    }

    #[test]
    fn a_log_grown_too_long_keeps_its_end_beside_it_and_goes_on_from_nothing() {
        let (_dir, log) = log_of(1000);
        // As the service manager opened it, once, before the log grew.
        let mut service = OpenOptions::new().append(true).open(&log).unwrap();
        assert!(!bound(&log, 11_000, false).unwrap(), "not too long");
        assert_eq!(mode(&log), 0o600);
        assert!(!older(&log).exists());

        assert!(bound(&log, 1100, false).unwrap());
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
        let kept = std::fs::read_to_string(older(&log)).unwrap();
        assert!(kept.starts_with("line 00901\n"), "{kept:.40}");
        assert!(kept.ends_with("line 00999\n"));
        assert_eq!(mode(&older(&log)), 0o600);

        service.write_all(b"after\n").unwrap();
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "after\n");
        // The one kept is replaced, so there are never more than two.
        service.write_all(&b"more\n".repeat(1000)).unwrap();
        assert!(bound(&log, 1100, false).unwrap());
        let kept = std::fs::read_to_string(older(&log)).unwrap();
        assert!(kept.len() <= 1100 && kept.lines().all(|l| l == "more"));
        assert_eq!(std::fs::read_dir(log.parent().unwrap()).unwrap().count(), 2);
    }

    #[test]
    fn no_link_is_followed() {
        let (dir, real) = log_of(1000);
        std::fs::rename(&real, dir.path().join("other")).unwrap();
        let other = dir.path().join("other");
        symlink(&other, &real).unwrap();
        assert!(!bound(&real, 100, false).unwrap());
        make_private(&real).unwrap();
        assert_eq!(std::fs::metadata(&other).unwrap().len(), 11_000);
        assert_eq!(mode(&other), 0o664);

        // Nor one put where the end is kept, or made.
        let (dir, log) = log_of(1000);
        let victim = dir.path().join("victim");
        std::fs::write(&victim, "mine").unwrap();
        symlink(&victim, older(&log)).unwrap();
        symlink(&victim, beside(&log, ".1.new")).unwrap();
        assert!(bound(&log, 100, false).unwrap());
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "mine");
        assert!(older(&log).symlink_metadata().unwrap().is_file());
    }

    #[test]
    fn a_log_whose_end_cannot_be_kept_is_emptied_all_the_same() {
        let (_dir, log) = log_of(1000);
        std::fs::create_dir(beside(&log, ".1.new")).unwrap();
        assert!(bound(&log, 100, false).is_err());
        assert_eq!(std::fs::metadata(&log).unwrap().len(), 0);
    }

    #[test]
    fn a_log_is_made_and_kept_private() {
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("proxy.log");
        make_private(&log).unwrap();
        assert_eq!(mode(&log), 0o600);
        std::fs::write(&log, "kept\n").unwrap();
        std::fs::set_permissions(&log, Permissions::from_mode(0o664)).unwrap();
        make_private(&log).unwrap();
        assert_eq!(mode(&log), 0o600);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "kept\n");
    }

    const CHILD: &str = "ENCLOS_TEST_LOG";

    /// A service bounds the log its standard error goes to, though it was
    /// not opened for appending, and no other file.
    #[test]
    fn a_service_bounds_its_own_log_as_it_writes() {
        if let Some(log) = std::env::var_os(CHILD) {
            keep_bounded(PathBuf::from(&log));
            let other = PathBuf::from(&log).with_file_name("other.log");
            keep_bounded(other);
            for _ in 0..100 {
                let _ = io::stderr().write_all(&b"the same warning\n".repeat(20_000));
                std::thread::sleep(Duration::from_millis(50));
            }
            std::process::exit(0);
        }
        let dir = tempfile::tempdir().unwrap();
        let log = dir.path().join("proxy.log");
        let other = dir.path().join("other.log");
        File::create(&other)
            .unwrap()
            .set_len(MAX_BYTES + 1)
            .unwrap();
        let mut service = std::process::Command::new(std::env::current_exe().unwrap());
        service
            .args([
                "--exact",
                "service::log::tests::a_service_bounds_its_own_log_as_it_writes",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, &log)
            .stdout(std::process::Stdio::null())
            .stderr(File::create(&log).unwrap());
        // It lives for seconds: with another test's marker, it would be
        // taken for a member of that test's session, and ended.
        let mut service = crate::lifecycle::marker::spawn_unmarked(&mut service).unwrap();
        let status = service.wait().unwrap();
        assert!(status.success(), "{status}");
        // 34 MB written.
        let kept = std::fs::metadata(older(&log)).unwrap().len();
        assert!(kept <= 2 * MAX_BYTES, "{kept}");
        let left = std::fs::read(&log).unwrap();
        assert!(!left.contains(&0), "written on from where it was");
        assert!(left.len() < 33_000_000, "{}", left.len());
        assert_eq!(std::fs::metadata(&other).unwrap().len(), MAX_BYTES + 1);
    }
}
