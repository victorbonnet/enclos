//! Service recovery against the fake manager: no host service is read,
//! stopped or started here.

use std::cell::{Cell, RefCell};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::Duration;

use super::*;
use crate::service::fake::FakeServices;
use crate::service::{Owner, ServiceStatus};

const SCOPE: &str = "enclos.aaaa1111.";
const PROXY: &str = "enclos.aaaa1111.home.proxy";
const RUNTIME: &str = "enclos.aaaa1111.home.runtime";
const IDLE: &str = "enclos.aaaa1111.idle.proxy";
const WORK: &str = "enclos.aaaa1111.work.proxy";
/// Kept out of the scope, as the update's own service would be.
const UPDATE: &str = "enclos.aaaa1111.update";
/// Another install's.
const OTHER: &str = "enclos.bbbb2222.home.proxy";
/// What ran in the fixture, in label order.
const RUNNING: [&str; 3] = [PROXY, RUNTIME, WORK];
const SEEDED: &str = "/usr/local/bin/enclos";
const RESTORED: &str = "/opt/restored/enclos";

fn label(text: &str) -> ServiceLabel {
    ServiceLabel::parse(text).unwrap()
}

fn labels(texts: &[&str]) -> Vec<ServiceLabel> {
    texts.iter().map(|t| label(t)).collect()
}

/// Three services that run, one stopped by hand, the kept one and another
/// install's.
fn fixture() -> FakeServices {
    let fake = FakeServices::default();
    for l in [PROXY, RUNTIME, IDLE, WORK, UPDATE, OTHER] {
        fake.seed(l);
    }
    fake.unloaded.borrow_mut().push(label(IDLE));
    fake
}

fn scope() -> Scope {
    Scope::new(SCOPE, &[label(UPDATE)]).unwrap()
}

/// A definition with details that must never reach the journal.
fn unit(label: &ServiceLabel) -> Option<ServiceUnit> {
    Some(ServiceUnit {
        label: label.clone(),
        program: RESTORED.into(),
        args: vec!["launch".into(), "--not-journaled-arg".into()],
        log: "/var/log/not-journaled.log".into(),
        env: vec![("NOT_JOURNALED_VAR".into(), "not-journaled-value".into())],
        stop_timeout: Duration::from_secs(5),
        owner: Owner::Sandbox,
    })
}

/// Every call the recovery made of the manager, in order.
struct Logged<'f> {
    fake: &'f FakeServices,
    log: RefCell<Vec<String>>,
}

impl<'f> Logged<'f> {
    fn new(fake: &'f FakeServices) -> Self {
        Logged {
            fake,
            log: RefCell::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<String> {
        self.log.borrow().clone()
    }

    fn note(&self, call: String) {
        self.log.borrow_mut().push(call);
    }
}

impl ServiceManager for Logged<'_> {
    fn available(&self) -> Result<(), ServiceError> {
        self.note("available".into());
        self.fake.available()
    }
    fn can_list(&self) -> Result<(), ServiceError> {
        self.note("can_list".into());
        self.fake.can_list()
    }
    fn start(&self, unit: &ServiceUnit) -> Result<(), ServiceError> {
        self.note(format!("start {}", unit.label));
        self.fake.start(unit)
    }
    fn stop(&self, label: &ServiceLabel) -> Result<(), ServiceError> {
        self.note(format!("stop {label}"));
        self.fake.stop(label)
    }
    fn status(&self, label: &ServiceLabel) -> Result<ServiceStatus, ServiceError> {
        self.note(format!("status {label}"));
        self.fake.status(label)
    }
    fn installed(&self, prefix: &str) -> Result<Vec<ServiceLabel>, ServiceError> {
        self.note(format!("installed {prefix}"));
        self.fake.installed(prefix)
    }
    fn stopped_by_hand(&self, label: &ServiceLabel) -> Result<bool, ServiceError> {
        self.note(format!("stopped_by_hand {label}"));
        self.fake.stopped_by_hand(label)
    }
    fn run_state(&self, label: &ServiceLabel) -> Result<RunState, ServiceError> {
        self.note(format!("run_state {label}"));
        self.fake.run_state(label)
    }
    fn unset_env_command(&self, var: &str) -> String {
        self.fake.unset_env_command(var)
    }
}

fn program_of(fake: &FakeServices, text: &str) -> Option<PathBuf> {
    fake.started
        .borrow()
        .iter()
        .find(|u| u.label.as_str() == text)
        .map(|u| u.program.clone())
}

/// The stopped one, the kept one and another install's are as seeded: never
/// stopped, never started again.
fn assert_untouched(fake: &FakeServices) {
    for l in [IDLE, UPDATE, OTHER] {
        assert_eq!(program_of(fake, l), Some(SEEDED.into()), "{l}");
        assert!(
            !fake.stopped.borrow().contains(&label(l)),
            "{l} was stopped"
        );
    }
    assert!(fake.unloaded.borrow().contains(&label(IDLE)));
    assert_eq!(fake.run_state(&label(IDLE)).unwrap(), RunState::Stopped);
}

/// Every service that ran runs.
fn assert_running(fake: &FakeServices) {
    let installed = fake.installed(SCOPE).unwrap();
    for l in RUNNING {
        assert!(installed.contains(&label(l)), "{l} is not installed");
        assert_eq!(fake.run_state(&label(l)).unwrap(), RunState::Runs, "{l}");
    }
}

/// A recovery folder: a temporary folder for this user alone, whatever the
/// umask gave it.
fn private_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

fn journal_path(root: &Path) -> PathBuf {
    root.join(JOURNAL_FILE)
}

fn temp_path(root: &Path) -> PathBuf {
    root.join(TEMP_FILE)
}

/// Replaces whatever is at the journal's name with a 0600 file of `bytes`.
fn put_journal(root: &Path, bytes: &[u8]) {
    remove_any(&journal_path(root));
    write_private(&journal_path(root), bytes);
}

fn write_private(path: &Path, bytes: &[u8]) {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    std::io::Write::write_all(&mut file, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn remove_any(path: &Path) {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(path).unwrap(),
        Ok(_) => std::fs::remove_file(path).unwrap(),
        Err(_) => {}
    }
}

/// The boundaries an uninterrupted begin and restore of the fixture pass.
fn every_boundary() -> Vec<Boundary> {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let record = seen.clone();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged)
        .unwrap()
        .with_hook(move |b| {
            record.borrow_mut().push(b.clone());
            false
        });
    recovery.begin(&scope(), &unit).unwrap();
    recovery.restore(&unit).unwrap();
    seen.take()
}

#[test]
fn begin_journals_the_inventory_and_stops_only_what_ran() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let journal = recovery.begin(&scope(), &unit).unwrap();

    assert_eq!(journal.phase, Phase::Stopped);
    let entries: Vec<(&str, Prior)> = journal
        .entries
        .iter()
        .map(|e| (e.label.as_str(), e.prior))
        .collect();
    assert_eq!(
        entries,
        [
            (PROXY, Prior::Runs),
            (RUNTIME, Prior::Runs),
            (IDLE, Prior::Stopped),
            (WORK, Prior::Runs),
        ]
    );
    assert_eq!(*fake.stopped.borrow(), labels(&RUNNING));
    assert_untouched(&fake);
    for call in logged.calls() {
        assert!(
            !call.contains(UPDATE) && !call.contains(OTHER),
            "{call} reached a service outside the scope"
        );
        assert_ne!(call, format!("stop {IDLE}"));
    }
    assert_eq!(recovery.inspect().unwrap(), Some(journal));
    assert!(!temp_path(dir.path()).exists());
}

#[test]
fn restore_starts_again_only_what_ran_then_does_nothing() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();
    // Installed after the inventory, by another command: not the journal's.
    let late = "enclos.aaaa1111.late.proxy";
    fake.seed(late);

    let restored = recovery.restore(&unit).unwrap();

    assert_eq!(restored.started, labels(&RUNNING));
    assert!(restored.already_running.is_empty());
    assert!(!restored.earlier);
    assert_running(&fake);
    for l in RUNNING {
        assert_eq!(program_of(&fake, l), Some(RESTORED.into()), "{l}");
    }
    assert_untouched(&fake);
    assert_eq!(program_of(&fake, late), Some(SEEDED.into()));
    assert!(
        !logged
            .calls()
            .iter()
            .any(|c| c == &format!("start {late}") || c == &format!("stop {late}"))
    );
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Restored);

    logged.log.borrow_mut().clear();
    let again = recovery.restore(&unit).unwrap();
    assert!(again.earlier);
    assert!(again.started.is_empty() && again.already_running.is_empty());
    assert_eq!(logged.calls(), Vec::<String>::new());
}

#[test]
fn the_journal_holds_labels_and_states_only_in_one_spelling() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();

    let path = journal_path(dir.path());
    let bytes = std::fs::read(&path).unwrap();
    let text = String::from_utf8(bytes.clone()).unwrap();
    let expected_head = concat!(
        r#"{"version":1,"scope":"enclos.aaaa1111.","keep":["enclos.aaaa1111.update"],"#,
        r#""phase":"stopped","entries":["#,
        r#"{"label":"enclos.aaaa1111.home.proxy","prior":"runs"},"#,
        r#"{"label":"enclos.aaaa1111.home.runtime","prior":"runs"},"#,
        r#"{"label":"enclos.aaaa1111.idle.proxy","prior":"stopped"},"#,
        r#"{"label":"enclos.aaaa1111.work.proxy","prior":"runs"}],"checksum":""#,
    );
    let checksum = text
        .strip_prefix(expected_head)
        .and_then(|rest| rest.strip_suffix("\"}"))
        .unwrap_or_else(|| panic!("unexpected journal: {text}"));
    assert_eq!(checksum.len(), 64);
    assert!(
        checksum
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    );
    let unsigned = format!("{expected_head}\"}}");
    assert_eq!(checksum, hex_sha256(unsigned.as_bytes()));

    for secretish in [
        RESTORED,
        "not-journaled",
        "NOT_JOURNALED",
        "/var/log",
        SEEDED,
    ] {
        assert!(
            !text.contains(secretish),
            "excluded fixture value reached the journal"
        );
    }
    let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
    assert_eq!(mode, 0o600);
}

#[test]
fn the_largest_journal_fits_the_read_limit() {
    let prefix = format!("enclos.{}.", "a".repeat(MAX_SCOPE_LEN - "enclos..".len()));
    assert_eq!(prefix.len(), MAX_SCOPE_LEN);
    let long = |kind: char, i: usize| {
        let mut text = format!("{prefix}{kind}{i:03}");
        text.extend(std::iter::repeat_n('x', MAX_LABEL_LEN - text.len()));
        label(&text)
    };
    let keep: Vec<ServiceLabel> = (0..MAX_KEEP).map(|i| long('k', i)).collect();
    let entries = (0..MAX_ENTRIES)
        .map(|i| Entry {
            label: long('e', i),
            prior: Prior::Stopped,
        })
        .collect();
    let journal = Journal {
        scope: Scope::new(&prefix, &keep).unwrap(),
        phase: Phase::Restoring,
        entries,
    };
    let bytes = encode(&journal);
    assert!(
        bytes.len() <= MAX_JOURNAL_BYTES,
        "{} > {MAX_JOURNAL_BYTES}",
        bytes.len()
    );
    assert_eq!(decode(&bytes).unwrap(), journal);
}

#[test]
fn a_scope_names_services_under_enclos_and_keeps_out_its_own() {
    for bad in [
        "enclos.",
        "enclos.aaaa1111",
        "other.aaaa1111.",
        "enclos.AAAA1111.",
        "enclos.aaaa1111..",
        "enclos.aa aa.",
    ] {
        assert!(
            matches!(Scope::new(bad, &[]), Err(RecoveryError::Scope { .. })),
            "{bad:?}"
        );
    }
    let too_long = format!("enclos.{}.", "a".repeat(MAX_SCOPE_LEN));
    assert!(Scope::new(&too_long, &[]).is_err());
    assert!(Scope::new(SCOPE, &[label(OTHER)]).is_err());
    assert!(Scope::new(SCOPE, &[label(UPDATE), label(UPDATE)]).is_err());
    let many: Vec<ServiceLabel> = (0..=MAX_KEEP)
        .map(|i| label(&format!("{SCOPE}k{i}")))
        .collect();
    assert!(Scope::new(SCOPE, &many).is_err());
    let scope = Scope::new(SCOPE, &[label(WORK), label(UPDATE)]).unwrap();
    assert_eq!(scope.keep(), labels(&[UPDATE, WORK]));
}

/// `begin` refused before writing or stopping anything.
fn assert_refused_cleanly(fake: &FakeServices, root: &Path, logged: &Logged) {
    assert!(fake.stopped.borrow().is_empty());
    assert!(!logged.calls().iter().any(|c| c.starts_with("stop ")));
    assert!(!journal_path(root).exists());
    assert!(!temp_path(root).exists());
}

#[test]
fn begin_refuses_a_service_being_stopped() {
    let fake = fixture();
    fake.stopping.borrow_mut().push(label(RUNTIME));
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::Inventory { .. }), "{err}");
    assert!(err.to_string().contains(RUNTIME), "{err}");
    assert_refused_cleanly(&fake, dir.path(), &logged);
}

#[test]
fn begin_refuses_a_state_the_manager_cannot_give() {
    let fake = fixture();
    *fake.refuse_status.borrow_mut() = true;
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::Inventory { .. }), "{err}");
    assert_refused_cleanly(&fake, dir.path(), &logged);
}

#[test]
fn begin_refuses_a_list_the_manager_cannot_vouch_for() {
    let fake = fixture();
    *fake.refuse_list.borrow_mut() = true;
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::Inventory { .. }), "{err}");
    assert_eq!(logged.calls(), ["can_list"]);
    assert_refused_cleanly(&fake, dir.path(), &logged);
}

#[test]
fn begin_refuses_a_listing_that_changes_while_read() {
    let fake = Rc::new(fixture());
    let weak = Rc::downgrade(&fake);
    let listings = Cell::new(0);
    *fake.on_installed.borrow_mut() = Some(Box::new(move || {
        listings.set(listings.get() + 1);
        if listings.get() == 2 {
            weak.upgrade().unwrap().seed("enclos.aaaa1111.new.proxy");
        }
    }));
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::Inventory { .. }), "{err}");
    assert!(err.to_string().contains("changed"), "{err}");
    assert_refused_cleanly(&fake, dir.path(), &logged);
    *fake.on_installed.borrow_mut() = None;
}

#[test]
fn begin_refuses_more_services_than_a_journal_holds() {
    let fake = fixture();
    for i in 0..MAX_ENTRIES {
        fake.seed(&format!("{SCOPE}many{i}"));
    }
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::Inventory { .. }), "{err}");
    assert!(!logged.calls().iter().any(|c| c.starts_with("run_state ")));
    assert_refused_cleanly(&fake, dir.path(), &logged);
}

#[test]
fn begin_refuses_a_label_longer_than_a_journal_holds() {
    let fake = fixture();
    let long = format!("{SCOPE}{}", "x".repeat(MAX_LABEL_LEN));
    fake.seed(&long);
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::Inventory { .. }), "{err}");
    assert_refused_cleanly(&fake, dir.path(), &logged);
}

#[test]
fn begin_refuses_without_a_definition_for_each_service_that_runs() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let none_for_runtime = |l: &ServiceLabel| (l.as_str() != RUNTIME).then(|| unit(l)).flatten();
    let err = recovery.begin(&scope(), &none_for_runtime).unwrap_err();
    assert!(
        matches!(&err, RecoveryError::MissingUnit { label, .. } if label.as_str() == RUNTIME),
        "{err}"
    );
    assert_refused_cleanly(&fake, dir.path(), &logged);

    let all_as_proxy = |_: &ServiceLabel| unit(&label(PROXY));
    let err = recovery.begin(&scope(), &all_as_proxy).unwrap_err();
    assert!(
        matches!(&err, RecoveryError::WrongUnit { label, .. } if label.as_str() == RUNTIME),
        "{err}"
    );
    assert_refused_cleanly(&fake, dir.path(), &logged);
}

#[test]
fn begin_refuses_while_a_journal_is_kept_until_it_is_cleared() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();

    logged.log.borrow_mut().clear();
    let err = recovery.begin(&scope(), &unit).unwrap_err();
    assert!(
        matches!(
            err,
            RecoveryError::JournalPresent {
                phase: Phase::Stopped
            }
        ),
        "{err}"
    );
    assert_eq!(logged.calls(), Vec::<String>::new());

    recovery.restore(&unit).unwrap();
    logged.log.borrow_mut().clear();
    let err = recovery.begin(&scope(), &unit).unwrap_err();
    assert!(
        matches!(
            err,
            RecoveryError::JournalPresent {
                phase: Phase::Restored
            }
        ),
        "{err}"
    );
    assert_eq!(logged.calls(), Vec::<String>::new());

    recovery.clear().unwrap();
    assert_eq!(recovery.inspect().unwrap(), None);
    let journal = recovery.begin(&scope(), &unit).unwrap();
    assert_eq!(journal.phase, Phase::Stopped);
}

#[test]
fn clear_removes_only_a_restored_journal() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    assert!(matches!(recovery.clear(), Err(RecoveryError::NoJournal)));
    recovery.begin(&scope(), &unit).unwrap();

    let err = recovery.clear().unwrap_err();
    assert!(
        matches!(
            err,
            RecoveryError::JournalPresent {
                phase: Phase::Stopped
            }
        ),
        "{err}"
    );
    assert!(journal_path(dir.path()).exists());

    recovery.restore(&unit).unwrap();
    let cut = Rc::new(Cell::new(false));
    let seen = cut.clone();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged)
        .unwrap()
        .with_hook(move |b| {
            seen.set(*b == Boundary::Cleared);
            seen.get()
        });
    let err = recovery.clear().unwrap_err();
    assert!(
        matches!(
            err,
            RecoveryError::Interrupted {
                at: Boundary::Cleared
            }
        ),
        "{err}"
    );
    assert!(cut.get());
    assert!(!journal_path(dir.path()).exists());
    assert!(matches!(recovery.clear(), Err(RecoveryError::NoJournal)));
}

#[test]
fn a_stop_that_fails_leaves_the_journal_for_restore() {
    let fake = fixture();
    *fake.refuse_stop.borrow_mut() = Some("home.runtime".into());
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(
        matches!(&err, RecoveryError::Stop { label, .. } if label.as_str() == RUNTIME),
        "{err}"
    );
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Stopping);
    assert_eq!(*fake.stopped.borrow(), labels(&[PROXY]));
    assert!(!logged.calls().contains(&format!("stop {WORK}")));

    let restored = recovery.restore(&unit).unwrap();
    assert_eq!(restored.started, labels(&[PROXY]));
    assert_eq!(restored.already_running, labels(&[RUNTIME, WORK]));
    assert_running(&fake);
    assert_untouched(&fake);
}

#[test]
fn a_service_installed_again_after_its_stop_is_not_counted_stopped() {
    let fake = Rc::new(fixture());
    let weak = Rc::downgrade(&fake);
    // Another command installs it again as soon as it is stopped.
    *fake.on_stop.borrow_mut() = Some(Box::new(move |l: &ServiceLabel| {
        if l.as_str() == RUNTIME {
            weak.upgrade().unwrap().seed(RUNTIME);
        }
    }));
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::NotStopped { .. }), "{err}");
    assert!(err.to_string().contains(RUNTIME), "{err}");
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Stopping);

    *fake.on_stop.borrow_mut() = None;
    let restored = recovery.restore(&unit).unwrap();
    assert_eq!(restored.started, labels(&[PROXY, WORK]));
    assert_eq!(restored.already_running, labels(&[RUNTIME]));
    assert_running(&fake);
    assert_untouched(&fake);
}

#[test]
fn a_stop_left_unfinished_makes_restore_refuse_until_it_ends() {
    let fake = fixture();
    *fake.unfinished.borrow_mut() = Some("home.runtime".into());
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    assert!(matches!(
        recovery.begin(&scope(), &unit),
        Err(RecoveryError::Stop { .. })
    ));

    logged.log.borrow_mut().clear();
    let err = recovery.restore(&unit).unwrap_err();
    assert!(matches!(err, RecoveryError::Ambiguous { .. }), "{err}");
    assert!(err.to_string().contains(RUNTIME), "{err}");
    assert!(!logged.calls().iter().any(|c| c.starts_with("start ")));
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Restoring);

    // The manager finished that stop: the job ended and the unit is gone.
    fake.stopping.borrow_mut().clear();
    fake.started
        .borrow_mut()
        .retain(|u| u.label.as_str() != RUNTIME);
    let restored = recovery.restore(&unit).unwrap();
    assert_eq!(restored.started, labels(&[PROXY, RUNTIME]));
    assert_eq!(restored.already_running, labels(&[WORK]));
    assert_running(&fake);
    assert_untouched(&fake);
}

#[test]
fn restore_refuses_without_a_definition_before_any_start() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();

    logged.log.borrow_mut().clear();
    let none_for_work = |l: &ServiceLabel| (l.as_str() != WORK).then(|| unit(l)).flatten();
    let err = recovery.restore(&none_for_work).unwrap_err();
    assert!(
        matches!(&err, RecoveryError::MissingUnit { label, .. } if label.as_str() == WORK),
        "{err}"
    );
    assert!(!logged.calls().iter().any(|c| c.starts_with("start ")));
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Restoring);

    let all_as_proxy = |_: &ServiceLabel| unit(&label(PROXY));
    let err = recovery.restore(&all_as_proxy).unwrap_err();
    assert!(matches!(err, RecoveryError::WrongUnit { .. }), "{err}");
    assert!(!logged.calls().iter().any(|c| c.starts_with("start ")));

    recovery.restore(&unit).unwrap();
    assert_running(&fake);
}

#[test]
fn a_start_that_fails_is_tried_again_alone() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();
    *fake.refuse.borrow_mut() = Some("work.proxy".into());

    let err = recovery.restore(&unit).unwrap_err();
    assert!(
        matches!(&err, RecoveryError::Start { failures } if failures.len() == 1 && failures[0].0.as_str() == WORK),
        "{err}"
    );
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Restoring);

    *fake.refuse.borrow_mut() = None;
    logged.log.borrow_mut().clear();
    let restored = recovery.restore(&unit).unwrap();
    assert_eq!(restored.started, labels(&[WORK]));
    assert_eq!(restored.already_running, labels(&[PROXY, RUNTIME]));
    let starts: Vec<String> = logged
        .calls()
        .into_iter()
        .filter(|c| c.starts_with("start "))
        .collect();
    assert_eq!(starts, [format!("start {WORK}")]);
    assert_running(&fake);
    assert_untouched(&fake);
}

#[test]
fn a_service_that_does_not_run_after_its_start_is_not_restored() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();
    // Installed by the start, yet the manager does not have it loaded.
    fake.unloaded.borrow_mut().push(label(PROXY));

    let err = recovery.restore(&unit).unwrap_err();
    assert!(matches!(err, RecoveryError::NotRestored { .. }), "{err}");
    assert!(err.to_string().contains(PROXY), "{err}");
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Restoring);

    fake.unloaded.borrow_mut().retain(|l| l.as_str() != PROXY);
    let restored = recovery.restore(&unit).unwrap();
    assert!(restored.started.is_empty());
    assert_eq!(restored.already_running, labels(&RUNNING));
    assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Restored);
}

#[test]
fn stale_temp_evidence_blocks_restore_and_is_preserved() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();
    let journal_before = std::fs::read(journal_path(dir.path())).unwrap();
    write_private(&temp_path(dir.path()), b"untrusted leftover");
    logged.log.borrow_mut().clear();

    let result = recovery.restore(&unit);

    assert!(matches!(result, Err(RecoveryError::Leftover)));
    assert_eq!(
        std::fs::read(journal_path(dir.path())).unwrap(),
        journal_before
    );
    assert_eq!(
        std::fs::read(temp_path(dir.path())).unwrap(),
        b"untrusted leftover"
    );
    assert!(logged.calls().is_empty());
}

/// The message of temporary evidence is neutral: it says the evidence is
/// retained and recovery refuses, never what the services do.
fn assert_neutral_leftover(err: &RecoveryError) {
    assert!(matches!(err, RecoveryError::Leftover), "{err}");
    let text = err.to_string();
    assert!(text.contains(TEMP_FILE), "{text}");
    assert!(text.contains("retained"), "{text}");
    assert!(text.contains("refuses"), "{text}");
    for claim in [
        "no service action",
        "nothing was stopped",
        "nothing was done",
    ] {
        assert!(!text.contains(claim), "{text}");
    }
}

#[test]
fn inspect_reports_a_first_write_left_without_a_journal() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    // The first write's file, never renamed: no journal beside it.
    write_private(&temp_path(dir.path()), b"partial first write");

    let err = recovery.inspect().unwrap_err();

    assert_neutral_leftover(&err);
    assert!(!journal_path(dir.path()).exists());
    assert_eq!(
        std::fs::read(temp_path(dir.path())).unwrap(),
        b"partial first write"
    );
    assert_eq!(logged.calls(), Vec::<String>::new());
    assert!(fake.stopped.borrow().is_empty());
}

#[test]
fn inspect_reports_a_later_write_left_beside_a_valid_journal() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();
    let journal_before = std::fs::read(journal_path(dir.path())).unwrap();
    // A later phase's write, synced but never renamed, while the services
    // that ran are stopped.
    let mut later = decode(&journal_before).unwrap();
    later.phase = Phase::Restoring;
    let temp_before = encode(&later);
    write_private(&temp_path(dir.path()), &temp_before);
    let stopped_before = fake.stopped.borrow().clone();
    logged.log.borrow_mut().clear();

    let err = recovery.inspect().unwrap_err();

    assert_neutral_leftover(&err);
    assert_eq!(
        std::fs::read(journal_path(dir.path())).unwrap(),
        journal_before
    );
    assert_eq!(std::fs::read(temp_path(dir.path())).unwrap(), temp_before);
    assert_eq!(logged.calls(), Vec::<String>::new());
    assert_eq!(*fake.stopped.borrow(), stopped_before);
    for l in RUNNING {
        assert!(!fake.installed(SCOPE).unwrap().contains(&label(l)), "{l}");
    }
}

#[test]
fn begin_reports_temp_evidence_before_an_existing_journal() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
    recovery.begin(&scope(), &unit).unwrap();
    let journal_before = std::fs::read(journal_path(dir.path())).unwrap();
    let mut later = decode(&journal_before).unwrap();
    later.phase = Phase::Restoring;
    let temp_before = encode(&later);
    write_private(&temp_path(dir.path()), &temp_before);
    let stopped_before = fake.stopped.borrow().clone();
    logged.log.borrow_mut().clear();

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert_neutral_leftover(&err);
    assert_eq!(logged.calls(), Vec::<String>::new());
    assert_eq!(
        std::fs::read(journal_path(dir.path())).unwrap(),
        journal_before
    );
    assert_eq!(std::fs::read(temp_path(dir.path())).unwrap(), temp_before);
    assert_eq!(*fake.stopped.borrow(), stopped_before);
}

#[test]
fn restore_without_a_journal_does_nothing() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();

    assert!(matches!(
        recovery.restore(&unit),
        Err(RecoveryError::NoJournal)
    ));
    assert_eq!(recovery.inspect().unwrap(), None);

    // A first write that never got its rename.
    write_private(&temp_path(dir.path()), b"partial");
    assert!(matches!(
        recovery.restore(&unit),
        Err(RecoveryError::Leftover)
    ));
    let err = recovery.begin(&scope(), &unit).unwrap_err();
    assert!(matches!(err, RecoveryError::Leftover), "{err}");
    assert_eq!(logged.calls(), Vec::<String>::new());
    assert_eq!(std::fs::read(temp_path(dir.path())).unwrap(), b"partial");
    assert!(fake.stopped.borrow().is_empty());
}

/// A valid journal's wire form, to spoil one way and sign again.
fn wire_of(bytes: &[u8]) -> Wire {
    serde_json::from_slice(bytes).unwrap()
}

fn signed(mut wire: Wire) -> Vec<u8> {
    wire.checksum = checksum_of(&wire);
    serde_json::to_vec(&wire).unwrap()
}

#[test]
fn a_journal_that_cannot_be_trusted_is_kept_and_nothing_is_done() {
    let fake = fixture();
    let dir = private_dir();
    let root = dir.path();
    {
        let logged = Logged::new(&fake);
        let mut recovery = ServiceRecovery::open(root, &logged).unwrap();
        recovery.begin(&scope(), &unit).unwrap();
    }
    let good = std::fs::read(journal_path(root)).unwrap();
    let good_text = String::from_utf8(good.clone()).unwrap();
    let stopped_before = fake.stopped.borrow().clone();

    let mut spoiled: Vec<(&str, Vec<u8>)> = vec![
        ("empty", Vec::new()),
        ("truncated", good[..good.len() - 1].to_vec()),
        ("trailing newline", [good.as_slice(), b"\n"].concat()),
        ("space", good_text.replacen("{", "{ ", 1).into_bytes()),
        (
            "edited label",
            good_text
                .replacen("home.proxy", "home.proxz", 1)
                .into_bytes(),
        ),
        (
            "unknown field",
            good_text.replacen("{", r#"{"extra":1,"#, 1).into_bytes(),
        ),
        (
            "duplicate field",
            good_text.replacen("{", r#"{"version":1,"#, 1).into_bytes(),
        ),
        (
            "escaped spelling",
            good_text
                .replacen("\"phase\"", "\"ph\\u0061se\"", 1)
                .into_bytes(),
        ),
        ("not json", b"not a journal".to_vec()),
    ];
    let mut w = wire_of(&good);
    w.version = 2;
    spoiled.push(("version 2", signed(w)));
    let mut w = wire_of(&good);
    w.entries.swap(0, 1);
    spoiled.push(("unsorted", signed(w)));
    let mut w = wire_of(&good);
    let first = w.entries[0].clone();
    w.entries.insert(0, first);
    spoiled.push(("duplicate entry", signed(w)));
    let mut w = wire_of(&good);
    w.entries[0].label = OTHER.into();
    spoiled.push(("label out of scope", signed(w)));
    let mut w = wire_of(&good);
    w.entries[0].label = "enclos.aaaa1111.Home.proxy".into();
    spoiled.push(("not a label", signed(w)));
    let mut w = wire_of(&good);
    w.entries[0].label = format!("{SCOPE}{}", "x".repeat(MAX_LABEL_LEN));
    spoiled.push(("label too long", signed(w)));
    let mut w = wire_of(&good);
    // In label order, so that only its being kept is wrong.
    w.entries.insert(
        3,
        WireEntry {
            label: UPDATE.into(),
            prior: Prior::Runs,
        },
    );
    spoiled.push(("kept label as entry", signed(w)));
    let mut w = wire_of(&good);
    w.scope = "enclos.".into();
    spoiled.push(("bad scope", signed(w)));
    let mut w = wire_of(&good);
    w.entries = (0..=MAX_ENTRIES)
        .map(|i| WireEntry {
            label: format!("{SCOPE}e{i:04}"),
            prior: Prior::Stopped,
        })
        .collect();
    spoiled.push(("too many entries", signed(w)));
    spoiled.push(("too large", vec![b' '; MAX_JOURNAL_BYTES + 1]));

    let check = |what: &str| {
        let logged = Logged::new(&fake);
        let mut recovery = ServiceRecovery::open(root, &logged).unwrap();
        let before = std::fs::symlink_metadata(journal_path(root)).ok();
        let bytes = std::fs::read(journal_path(root)).ok();
        for (call, result) in [
            ("restore", recovery.restore(&unit).map(|_| ())),
            ("begin", recovery.begin(&scope(), &unit).map(|_| ())),
            ("clear", recovery.clear()),
            ("inspect", recovery.inspect().map(|_| ())),
        ] {
            assert!(
                matches!(result, Err(RecoveryError::Corrupt { .. })),
                "{what}: {call} gave {result:?}"
            );
        }
        assert_eq!(logged.calls(), Vec::<String>::new(), "{what}");
        assert_eq!(std::fs::read(journal_path(root)).ok(), bytes, "{what}");
        let after = std::fs::symlink_metadata(journal_path(root)).ok();
        assert_eq!(
            before.map(|m| (m.len(), m.permissions().mode())),
            after.map(|m| (m.len(), m.permissions().mode())),
            "{what}"
        );
        assert!(!temp_path(root).exists(), "{what}");
    };

    for (what, bytes) in &spoiled {
        put_journal(root, bytes);
        check(what);
    }

    put_journal(root, &good);
    std::fs::set_permissions(journal_path(root), std::fs::Permissions::from_mode(0o644)).unwrap();
    check("mode 0644");

    put_journal(root, &good);
    let other = tempfile::tempdir().unwrap();
    std::fs::hard_link(journal_path(root), other.path().join("link")).unwrap();
    check("two names");
    std::fs::remove_file(other.path().join("link")).unwrap();

    remove_any(&journal_path(root));
    write_private(&other.path().join("real"), &good);
    std::os::unix::fs::symlink(other.path().join("real"), journal_path(root)).unwrap();
    check("symbolic link");

    remove_any(&journal_path(root));
    std::fs::create_dir(journal_path(root)).unwrap();
    check("folder");

    // Nothing that ran was stopped or started again by any of it.
    assert_eq!(*fake.stopped.borrow(), stopped_before);
    for l in RUNNING {
        assert!(!fake.installed(SCOPE).unwrap().contains(&label(l)), "{l}");
    }
    assert_untouched(&fake);
}

#[test]
fn the_recovery_folder_must_be_private_and_real() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();

    let refused = |path: &Path| {
        matches!(
            ServiceRecovery::open(path, &logged),
            Err(RecoveryError::Root { .. })
        )
    };
    assert!(refused(Path::new("relative/folder")));
    assert!(refused(&dir.path().join("missing")));

    let file = dir.path().join("file");
    write_private(&file, b"");
    assert!(refused(&file));

    let open = dir.path().join("open");
    std::fs::create_dir(&open).unwrap();
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(refused(&open));

    let private = dir.path().join("private");
    std::fs::create_dir(&private).unwrap();
    std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o700)).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&private, &link).unwrap();
    assert!(refused(&link));
    assert!(ServiceRecovery::open(&private, &logged).is_ok());
    assert_eq!(logged.calls(), Vec::<String>::new());
}

#[test]
fn begin_never_replaces_a_journal_that_appears_meanwhile() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let root = dir.path().to_owned();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged)
        .unwrap()
        .with_hook(move |b| {
            if *b == Boundary::JournalTemp(Phase::Stopping) {
                write_private(&journal_path(&root), b"another writer's");
            }
            false
        });

    let err = recovery.begin(&scope(), &unit).unwrap_err();

    assert!(matches!(err, RecoveryError::Raced), "{err}");
    assert_eq!(
        std::fs::read(journal_path(dir.path())).unwrap(),
        b"another writer's"
    );
    assert!(!temp_path(dir.path()).exists());
    assert!(fake.stopped.borrow().is_empty());
    assert!(!logged.calls().iter().any(|c| c.starts_with("stop ")));
}

#[test]
fn each_write_syncs_its_file_renames_it_then_syncs_the_folder_before_acting() {
    let fake = fixture();
    let logged = Logged::new(&fake);
    let dir = private_dir();
    let root = dir.path().to_owned();
    let seen = Rc::new(RefCell::new(Vec::new()));
    let record = seen.clone();
    let mut recovery = ServiceRecovery::open(dir.path(), &logged)
        .unwrap()
        .with_hook(move |b| {
            match b {
                Boundary::JournalTemp(phase) => {
                    let temp = std::fs::read(temp_path(&root)).unwrap();
                    assert_eq!(decode(&temp).unwrap().phase, *phase);
                    let kept = std::fs::read(journal_path(&root)).ok();
                    assert!(kept.is_none_or(|k| decode(&k).unwrap().phase != *phase));
                }
                Boundary::JournalRenamed(phase) | Boundary::JournalSynced(phase) => {
                    assert!(!temp_path(&root).exists());
                    let journal = std::fs::read(journal_path(&root)).unwrap();
                    assert_eq!(decode(&journal).unwrap().phase, *phase);
                }
                _ => {}
            }
            record.borrow_mut().push(b.clone());
            false
        });

    recovery.begin(&scope(), &unit).unwrap();
    recovery.restore(&unit).unwrap();
    recovery.clear().unwrap();

    let writes = |phase| {
        [
            Boundary::JournalTemp(phase),
            Boundary::JournalRenamed(phase),
            Boundary::JournalSynced(phase),
        ]
    };
    let mut expected = writes(Phase::Stopping).to_vec();
    for l in RUNNING {
        expected.extend([Boundary::BeforeStop(label(l)), Boundary::Stopped(label(l))]);
    }
    expected.extend(writes(Phase::Stopped));
    expected.extend(writes(Phase::Restoring));
    for l in RUNNING {
        expected.extend([Boundary::BeforeStart(label(l)), Boundary::Started(label(l))]);
    }
    expected.extend(writes(Phase::Restored));
    expected.push(Boundary::Cleared);
    assert_eq!(*seen.borrow(), expected);
}

/// Simulated interruptions recover when journal evidence is unambiguous and
/// preserve temporary-file evidence without acting when it is not.
#[test]
fn interruptions_recover_or_preserve_ambiguous_temp_evidence() {
    let boundaries = every_boundary();
    assert_eq!(boundaries.len(), 24);
    let mut blocked_boundaries = 0;
    for (i, at) in boundaries.iter().enumerate() {
        let fake = fixture();
        let dir = private_dir();
        {
            let logged = Logged::new(&fake);
            let passed = Rc::new(Cell::new(0));
            let count = passed.clone();
            let mut recovery = ServiceRecovery::open(dir.path(), &logged)
                .unwrap()
                .with_hook(move |_| {
                    let n = count.get();
                    count.set(n + 1);
                    n == i
                });
            let result = match recovery.begin(&scope(), &unit) {
                Ok(_) => recovery.restore(&unit).map(|_| ()),
                Err(e) => Err(e),
            };
            assert!(
                matches!(&result, Err(RecoveryError::Interrupted { at: got }) if got == at),
                "{at:?}: {result:?}"
            );
        }
        assert_untouched(&fake);

        // A new process finds what the one that died left.
        let logged = Logged::new(&fake);
        let mut recovery = ServiceRecovery::open(dir.path(), &logged).unwrap();
        if matches!(at, Boundary::JournalTemp(_)) {
            blocked_boundaries += 1;
            let journal_before = std::fs::read(journal_path(dir.path())).ok();
            let temp_before = std::fs::read(temp_path(dir.path())).unwrap();
            assert!(matches!(
                recovery.restore(&unit),
                Err(RecoveryError::Leftover)
            ));
            assert!(matches!(recovery.inspect(), Err(RecoveryError::Leftover)));
            assert_eq!(std::fs::read(journal_path(dir.path())).ok(), journal_before);
            assert_eq!(std::fs::read(temp_path(dir.path())).unwrap(), temp_before);
            assert_eq!(logged.calls(), Vec::<String>::new(), "{at:?}");
            continue;
        }
        if recovery.inspect().unwrap().is_none() {
            panic!("expected a journal after non-temp boundary {at:?}");
        }
        let ran_before = fake.installed(SCOPE).unwrap();
        let restored = recovery.restore(&unit).unwrap();
        // Past the rename of `restored`, the journal already says so.
        let was_restored = matches!(
            at,
            Boundary::JournalRenamed(Phase::Restored) | Boundary::JournalSynced(Phase::Restored)
        );
        assert_eq!(restored.earlier, was_restored, "{at:?}");
        for l in &restored.started {
            assert!(!ran_before.contains(l), "{at:?}: {l} started twice");
        }
        assert_running(&fake);
        assert_untouched(&fake);
        assert_eq!(recovery.inspect().unwrap().unwrap().phase, Phase::Restored);
        assert!(!temp_path(dir.path()).exists(), "{at:?}");

        logged.log.borrow_mut().clear();
        assert!(recovery.restore(&unit).unwrap().earlier, "{at:?}");
        assert_eq!(logged.calls(), Vec::<String>::new(), "{at:?}");
    }
    assert_eq!(blocked_boundaries, 4);
    assert_eq!(boundaries.len() - blocked_boundaries, 20);
}
