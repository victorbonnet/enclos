//! Secrets in the Secret Service (GNOME Keyring, KWallet) through libsecret's
//! `secret-tool`: items whose attribute `service` names the enclos install
//! and whose `account` is `<sandbox>/<name>`, as in the Keychain.
//!
//! The session bus is the one `DBUS_SESSION_BUS_ADDRESS` names, never a
//! default: with none set, no Secret Service answers and nothing runs.
//!
//! A value goes to `secret-tool` on its input, never as an argument, which
//! other processes could list, and comes back as it went: the tool ends a
//! value with a line break only at a terminal. `lookup` and `clear` exit 1
//! both when they fail, with words on standard error, and when they find or
//! remove nothing, with none (libsecret 0.21.4's source), which a locked
//! collection also gives, so only an unlocked one shows there is nothing.
//!
//! Nothing here may ask anything: a service has nobody to answer. Reading a
//! locked collection would ask to unlock it, so [`Libsecret::readable`]
//! looks at its `Locked` property, which asks nothing, with `dbus-send`, and
//! every call is ended after a set wait. Whether a Secret Service is unlocked
//! when systemd starts a service at login is to verify (design §14).

use std::process::{Command, Output};
use std::time::Duration;

use zeroize::Zeroizing;

use super::tool::{run, run_for, stderr};
use super::{Barrier, Prober, SecretError, SecretStore, Unreadable};
use crate::model::secret::{SecretRef, SecretValue, StoreName};

const SECRET_TOOL: &str = "/usr/bin/secret-tool";
const DBUS_SEND: &str = "/usr/bin/dbus-send";
/// Names the session bus.
const BUS_VAR: &str = "DBUS_SESSION_BUS_ADDRESS";
/// How long the looks at whether a Secret Service answers and whether it is
/// locked may take: every enclos command that uses a secret waits on the
/// first, and a service on the second.
const LOOK_WAIT: Duration = Duration::from_secs(5);
/// An attribute no item has, so looking for it finds nothing, and so unlocks
/// nothing, whatever the service holds.
const NO_ITEM: [&str; 2] = ["enclos-probe", "answers"];
/// The longest value `secret-tool` reads whole from its input (libsecret
/// 0.21.4, `read_password_stdin`).
const MAX_VALUE: usize = 8191;

pub struct Libsecret {
    /// The attribute `service` of every item: `enclos.<install>`.
    service: String,
    bus: Option<String>,
    /// Where systemd keeps the user's bus: `XDG_RUNTIME_DIR`.
    runtime_dir: Option<String>,
    secret_tool: String,
    dbus_send: String,
}

impl Libsecret {
    pub fn new(service: String, bus: Option<String>, runtime_dir: Option<String>) -> Libsecret {
        Libsecret {
            service,
            bus,
            runtime_dir,
            secret_tool: SECRET_TOOL.to_owned(),
            dbus_send: DBUS_SEND.to_owned(),
        }
    }

    /// A store running `secret_tool` and `dbus_send`, a test's stand-ins.
    #[cfg(test)]
    pub fn with_tools(service: String, secret_tool: String, dbus_send: String) -> Libsecret {
        Libsecret {
            secret_tool,
            dbus_send,
            ..Libsecret::new(
                service,
                Some("unix:path=/nowhere/bus".to_owned()),
                Some("/nowhere".to_owned()),
            )
        }
    }

    /// On the session bus the environment names.
    pub fn from_env(service: String) -> Libsecret {
        let bus = std::env::var(BUS_VAR).ok().filter(|v| !v.is_empty());
        Libsecret::new(service, bus, std::env::var("XDG_RUNTIME_DIR").ok())
    }

    fn fail(&self, what: &str, secret: &SecretRef, why: impl std::fmt::Display) -> SecretError {
        SecretError {
            what: format!("cannot {what} secret {secret} in the Secret Service: {why}"),
            untouched: false,
        }
    }

    /// A call of `program` on the bus the environment named. With none,
    /// there is no call: left to find its own, it would reach a bus nobody
    /// named.
    fn on_bus(&self, program: &str) -> Result<Command, String> {
        let bus = self
            .bus
            .as_ref()
            .ok_or_else(|| format!("no session bus: {BUS_VAR} is not set"))?;
        let mut command = Command::new(program);
        command.env(BUS_VAR, bus);
        Ok(command)
    }

    fn attributes(&self, secret: &SecretRef) -> [String; 4] {
        [
            "service".to_owned(),
            self.service.clone(),
            "account".to_owned(),
            secret.to_string(),
        ]
    }

    fn lookup(&self, secret: &SecretRef) -> Result<Output, String> {
        run(
            self.on_bus(&self.secret_tool)?
                .arg("lookup")
                .args(self.attributes(secret)),
            None,
        )
    }

    /// Whether finding nothing means there is nothing: the tool sees only
    /// unlocked items, so only an unlocked collection shows it.
    fn nothing_there(&self, what: &str, secret: &SecretRef) -> Result<(), SecretError> {
        match self.locked() {
            Ok(false) => Ok(()),
            Ok(true) => Err(self.fail(
                what,
                secret,
                "its default collection is locked, so it may still be there",
            )),
            Err(e) => Err(self.fail(
                what,
                secret,
                format!("it may still be there: cannot tell whether it is locked ({e})"),
            )),
        }
    }

    /// `why`, saying so when the collection is locked: that is what to act
    /// on, whatever the tool said.
    fn with_lock(&self, why: String) -> String {
        match self.locked() {
            Ok(true) => format!("{why}; its default collection is locked"),
            _ => why,
        }
    }

    /// The collection's `Locked` property, as `dbus-send` printed it.
    fn locked(&self) -> Result<bool, String> {
        let out = run_for(
            self.on_bus(&self.dbus_send)?.args([
                "--session",
                "--print-reply",
                "--reply-timeout=4000",
                "--dest=org.freedesktop.secrets",
                "/org/freedesktop/secrets/aliases/default",
                "org.freedesktop.DBus.Properties.Get",
                "string:org.freedesktop.Secret.Collection",
                "string:Locked",
            ]),
            None,
            LOOK_WAIT,
        )?;
        if !out.status.success() {
            return Err(stderr(&out.stderr, out.status));
        }
        parse_locked(&String::from_utf8_lossy(&out.stdout))
            .ok_or_else(|| "its answer does not say".to_owned())
    }
}

/// Whether `bus` is systemd's, at the path it has at every login.
fn lasts(bus: &str, runtime_dir: Option<&str>) -> bool {
    runtime_dir.is_some_and(|dir| bus == format!("unix:path={dir}/bus"))
}

/// Whether `lookup` or `clear` found nothing, as far as it knows: exit 1 with
/// no words. Killed, or any other exit, it did not get to look.
fn found_nothing(out: &Output) -> bool {
    out.status.code() == Some(1) && out.stderr.is_empty()
}

/// Whether what `dbus-send --print-reply` printed says locked.
fn parse_locked(printed: &str) -> Option<bool> {
    match (
        printed.contains("boolean true"),
        printed.contains("boolean false"),
    ) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

impl SecretStore for Libsecret {
    fn name(&self) -> StoreName {
        StoreName::Libsecret
    }

    fn set(&self, secret: &SecretRef, value: &SecretValue) -> Result<(), SecretError> {
        if value.expose().len() > MAX_VALUE {
            return Err(SecretError {
                untouched: true,
                ..self.fail(
                    "store",
                    secret,
                    format!(
                        "its value is {} bytes; `secret-tool` takes at most {MAX_VALUE}",
                        value.expose().len()
                    ),
                )
            });
        }
        let mut command = self.on_bus(&self.secret_tool).map_err(|e| SecretError {
            untouched: true,
            ..self.fail("store", secret, e)
        })?;
        command
            .arg("store")
            .arg(format!("--label=enclos secret {secret}"))
            .args(self.attributes(secret));
        let out = run(&mut command, Some(value.expose().as_bytes()))
            .map_err(|e| self.fail("store", secret, e))?;
        if !out.status.success() {
            return Err(SecretError {
                // It refused, as on a locked collection, and wrote nothing.
                untouched: out.status.code() == Some(1),
                ..self.fail("store", secret, stderr(&out.stderr, out.status))
            });
        }
        // Only reading the value back shows it was stored whole.
        match self.get(secret)? {
            Some(stored) if stored == *value => Ok(()),
            _ => Err(self.fail("store", secret, "it did not read back the same")),
        }
    }

    fn get(&self, secret: &SecretRef) -> Result<Option<SecretValue>, SecretError> {
        let out = self
            .lookup(secret)
            .map_err(|e| self.fail("read", secret, self.with_lock(e)))?;
        if !out.status.success() {
            return match found_nothing(&out) {
                true => self.nothing_there("read", secret).map(|()| None),
                false => Err(self.fail(
                    "read",
                    secret,
                    self.with_lock(stderr(&out.stderr, out.status)),
                )),
            };
        }
        // The value comes back as it went; its bytes are kept zeroized,
        // and the text moves into `SecretValue`, which zeroizes itself on
        // drop. The UTF-8 check borrows, so a failure holds no copy of it.
        let bytes = Zeroizing::new(out.stdout);
        let text = std::str::from_utf8(&bytes)
            .map_err(|_| self.fail("read", secret, "its value is not text"))?
            .to_owned();
        SecretValue::new(text)
            .map(Some)
            .map_err(|e| self.fail("read", secret, e))
    }

    fn remove(&self, secret: &SecretRef) -> Result<bool, SecretError> {
        let out = run(
            self.on_bus(&self.secret_tool)
                .map_err(|e| self.fail("remove", secret, e))?
                .arg("clear")
                .args(self.attributes(secret)),
            None,
        )
        .map_err(|e| self.fail("remove", secret, self.with_lock(e)))?;
        if out.status.success() {
            return Ok(true);
        }
        match found_nothing(&out) {
            true => self.nothing_there("remove", secret).map(|()| false),
            false => Err(self.fail(
                "remove",
                secret,
                self.with_lock(stderr(&out.stderr, out.status)),
            )),
        }
    }

    fn whereabouts(&self, secret: &SecretRef) -> String {
        format!(
            "the Secret Service item of service {} and account {secret}; remove it with `secret-tool clear service {} account {secret}`",
            self.service, self.service
        )
    }

    fn removed_before_record(&self) -> bool {
        true
    }

    /// Only systemd's own bus, whose address never changes: a unit outlives
    /// a login, and a bus that came with one would stay named in it, dead,
    /// over the manager's own. A service then takes the manager's.
    fn env(&self) -> Vec<(String, String)> {
        self.bus
            .iter()
            .filter(|bus| lasts(bus, self.runtime_dir.as_deref()))
            .map(|bus| (BUS_VAR.to_owned(), bus.clone()))
            .collect()
    }

    fn readable(&self) -> Result<(), Unreadable> {
        let fail = |why: Barrier, said: String| Unreadable {
            what: format!("the Secret Service cannot be read without asking: {said}"),
            why,
        };
        match self.locked() {
            Ok(false) => Ok(()),
            Ok(true) => Err(fail(
                Barrier::Locked,
                "its default collection is locked".to_owned(),
            )),
            Err(e) => Err(fail(
                Barrier::Unknown,
                format!("cannot tell whether it is locked ({e})"),
            )),
        }
    }
}

impl Prober for Libsecret {
    /// Whether anything answers for the Secret Service: a lookup that finds
    /// nothing says nothing, where one nobody served fails with words. No
    /// bus, no `secret-tool` or no answer in time all count as none.
    fn answers(&self) -> bool {
        let Ok(mut command) = self.on_bus(&self.secret_tool) else {
            return false;
        };
        match run_for(command.arg("lookup").args(NO_ITEM), None, LOOK_WAIT) {
            Ok(out) => out.status.success() || found_nothing(&out),
            Err(_) => false,
        }
    }

    /// An empty bus address: then nothing answers, whatever runs.
    fn not_answering_with(&self) -> String {
        format!("{BUS_VAR}=")
    }

    fn to_answer(&self) -> String {
        format!(
            "run a Secret Service, such as GNOME Keyring, on your session bus ({BUS_VAR}), with {SECRET_TOOL} installed (the libsecret-tools package)"
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::file::FileStore;
    use super::super::tool::ANSWER_WAIT;
    use super::super::{Picked, Stores};
    use super::*;
    use std::path::Path;

    fn v(text: &str) -> SecretValue {
        SecretValue::new(text.to_owned()).unwrap()
    }

    fn secret() -> SecretRef {
        "home/telegram".parse().unwrap()
    }

    const UNLOCKED: &str = "echo '   variant       boolean false'";
    const LOCKED: &str = "echo '   variant       boolean true'";

    /// A stand-in for `secret-tool` and `dbus-send`, in a folder of the
    /// test's own: nothing here reaches any bus, the address being made up.
    struct Stub {
        dir: tempfile::TempDir,
        store: Libsecret,
    }

    impl Stub {
        fn new(secret_tool: &str, dbus_send: &str) -> Stub {
            let dir = tempfile::tempdir().unwrap();
            let script = |name: &str, text: &str| {
                let path = dir.path().join(name);
                crate::test_scripts::write_script(&path, text);
                path.display().to_string()
            };
            let store = Libsecret {
                service: "enclos.test".to_owned(),
                bus: Some("unix:path=/nowhere/bus".to_owned()),
                runtime_dir: None,
                secret_tool: script("secret-tool", secret_tool),
                dbus_send: script("dbus-send", dbus_send),
            };
            Stub { dir, store }
        }

        /// A `secret-tool` keeping one value in a file; it records its
        /// arguments and bus, and its value's bytes as it read them.
        fn keeping() -> Stub {
            Stub::new(
                r#"here=$(dirname "$0")
echo "$*" >>"$here/calls"
echo "$DBUS_SESSION_BUS_ADDRESS" >"$here/bus"
case "$1" in
store) cat >"$here/value" ;;
lookup) [ -f "$here/value" ] || exit 1; cat "$here/value" ;;
clear) [ -f "$here/value" ] || exit 1; rm "$here/value" ;;
esac"#,
                UNLOCKED,
            )
        }

        fn file(&self, name: &str) -> String {
            std::fs::read_to_string(self.dir.path().join(name)).unwrap()
        }

        fn exists(&self, name: &str) -> bool {
            Path::exists(&self.dir.path().join(name))
        }
    }

    #[test]
    fn a_secret_is_stored_read_replaced_and_removed() {
        let stub = Stub::keeping();
        let store = &stub.store;
        assert_eq!(store.get(&secret()).unwrap(), None);
        assert!(!store.remove(&secret()).unwrap());
        let value = "123:abc \"é\"\nnext\n";
        store.set(&secret(), &v(value)).unwrap();
        assert_eq!(store.get(&secret()).unwrap(), Some(v(value)));
        store.set(&secret(), &v("456")).unwrap();
        assert_eq!(store.get(&secret()).unwrap(), Some(v("456")));
        assert!(store.remove(&secret()).unwrap());
        assert!(!stub.exists("value"));
    }

    #[test]
    fn a_value_goes_on_the_input_and_never_as_an_argument() {
        let stub = Stub::keeping();
        stub.store.set(&secret(), &v("tok-123")).unwrap();
        assert_eq!(stub.file("value"), "tok-123");
        let calls = stub.file("calls");
        assert!(
            calls.contains(
                "store --label=enclos secret home/telegram service enclos.test account home/telegram"
            ),
            "{calls}"
        );
        assert!(!calls.contains("tok-123"), "{calls}");
    }

    #[test]
    fn every_call_uses_the_bus_the_environment_named() {
        let stub = Stub::keeping();
        stub.store.get(&secret()).unwrap();
        assert_eq!(stub.file("bus").trim(), "unix:path=/nowhere/bus");
    }

    /// With no bus named, nothing runs: not even a look.
    #[test]
    fn no_bus_means_nothing_runs() {
        let mut stub = Stub::keeping();
        stub.store.bus = None;
        assert!(!stub.store.answers());
        assert!(stub.store.get(&secret()).is_err());
        let err = stub.store.set(&secret(), &v("a")).unwrap_err();
        assert!(err.untouched, "{err}");
        assert!(err.what.contains("DBUS_SESSION_BUS_ADDRESS"), "{err}");
        assert!(!stub.exists("calls"));
        assert!(stub.store.env().is_empty());
    }

    #[test]
    fn a_failure_is_not_taken_for_a_secret_with_no_value() {
        let stub = Stub::new("echo 'secret-tool: the service broke' >&2; exit 1", "");
        let err = stub.store.get(&secret()).unwrap_err();
        assert!(err.what.contains("the service broke"), "{err}");
    }

    /// As libsecret 0.21.4's `secret-tool`: `clear` exits 1 with no words
    /// when it removed nothing, as on an empty keyring.
    #[test]
    fn clearing_nothing_is_no_removal_and_no_failure() {
        let stub = Stub::new("exit 1", UNLOCKED);
        assert!(!stub.store.remove(&secret()).unwrap());
    }

    #[test]
    fn a_failed_removal_is_not_taken_for_nothing_to_remove() {
        let stub = Stub::new("echo 'secret-tool: the service broke' >&2; exit 1", "");
        let err = stub.store.remove(&secret()).unwrap_err();
        assert!(err.what.contains("the service broke"), "{err}");
    }

    /// A lookup in a locked collection whose unlock was dismissed says
    /// nothing, as one that finds nothing does.
    #[test]
    fn a_locked_collection_is_not_taken_for_a_secret_with_no_value() {
        let stub = Stub::new("exit 1", LOCKED);
        let err = stub.store.get(&secret()).unwrap_err();
        assert!(err.what.contains("locked"), "{err}");
    }

    #[test]
    fn a_collection_that_cannot_be_looked_at_is_not_taken_for_no_value() {
        let stub = Stub::new("exit 1", "echo 'Error: No such object' >&2; exit 1");
        let err = stub.store.get(&secret()).unwrap_err();
        assert!(err.what.contains("No such object"), "{err}");
    }

    /// Whatever stopped it, a locked collection is said: it is what to act on.
    #[test]
    fn a_failure_on_a_locked_collection_says_it_is_locked() {
        let stub = Stub::new("echo 'secret-tool: Cannot prompt' >&2; exit 1", LOCKED);
        for err in [
            stub.store.get(&secret()).unwrap_err(),
            stub.store.remove(&secret()).unwrap_err(),
        ] {
            assert!(err.what.contains("Cannot prompt"), "{err}");
            assert!(err.what.contains("locked"), "{err}");
        }
    }

    /// Killed, it said nothing because it did not get to say.
    #[test]
    fn a_tool_killed_by_a_signal_is_no_answer() {
        let stub = Stub::new("kill -9 $$", UNLOCKED);
        assert!(stub.store.get(&secret()).is_err());
        assert!(stub.store.remove(&secret()).is_err());
        assert!(!stub.store.answers());
    }

    /// Any exit but 1 is no finding nothing either.
    #[test]
    fn a_tool_that_exits_otherwise_is_no_answer() {
        let stub = Stub::new("exit 2", UNLOCKED);
        assert!(stub.store.get(&secret()).is_err());
        assert!(stub.store.remove(&secret()).is_err());
        assert!(!stub.store.answers());
    }

    /// `clear` removes unlocked items only, so finding none in a locked
    /// collection says nothing: the value may still be there.
    #[test]
    fn a_locked_collection_is_not_taken_for_nothing_to_remove() {
        let stub = Stub::new("exit 1", LOCKED);
        let err = stub.store.remove(&secret()).unwrap_err();
        assert!(err.what.contains("locked"), "{err}");
    }

    /// `secret-tool` reads 8192 bytes at most and only warns: a longer value
    /// would replace the one stored with its first part.
    #[test]
    fn a_value_too_long_for_secret_tool_is_refused_before_anything_runs() {
        let stub = Stub::keeping();
        stub.store
            .set(&secret(), &v(&"k".repeat(MAX_VALUE)))
            .unwrap();
        stub.store.remove(&secret()).unwrap();
        std::fs::remove_file(stub.dir.path().join("calls")).unwrap();
        let err = stub
            .store
            .set(&secret(), &v(&"k".repeat(MAX_VALUE + 1)))
            .unwrap_err();
        assert!(err.untouched, "{err}");
        assert!(err.what.contains("at most 8191"), "{err}");
        assert!(!stub.exists("calls"));
    }

    #[test]
    fn a_value_that_does_not_read_back_the_same_is_not_stored() {
        let stub = Stub::new(
            r#"case "$1" in store) cat >/dev/null ;; lookup) printf other ;; esac"#,
            "",
        );
        let err = stub.store.set(&secret(), &v("a")).unwrap_err();
        assert!(!err.untouched, "{err}");
        assert!(err.what.contains("did not read back"), "{err}");
    }

    /// A host that answers but never unlocks has a way forward, and it is
    /// the one that works: no bus named, nothing answers, and a new secret
    /// goes to the file. The host's stores give it once the store failed,
    /// refused or out of time.
    #[test]
    fn a_failed_store_says_how_a_new_secret_goes_to_the_file() {
        for (secret_tool, why) in [
            ("exit 1", "exit status: 1"),
            (
                r#"case "$1" in lookup) exit 1 ;; *) exec sleep 60 ;; esac"#,
                "did not answer",
            ),
        ] {
            let Stub { dir, store } = Stub::new(secret_tool, LOCKED);
            let stores = Picked::new(
                Box::new(store),
                Box::new(FileStore::new(dir.path().join("secrets.json"))),
            );
            let store = stores.for_new().unwrap();
            assert_eq!(store.name(), StoreName::Libsecret);
            let err = store.set(&secret(), &v("a")).unwrap_err();
            assert!(err.what.contains(why), "{err}");
            let other = stores.new_secret_alternative(&secret()).unwrap();
            assert!(
                other.contains("DBUS_SESSION_BUS_ADDRESS= enclos secret set home/telegram"),
                "{other}"
            );
            assert!(other.contains("the file store"), "{other}");
        }
    }

    /// A store refused, as on a locked collection, wrote nothing; one that
    /// ran out of time or did not read back may have.
    #[test]
    fn a_store_that_exits_1_changed_nothing() {
        let stub = Stub::new("exit 1", LOCKED);
        let err = stub.store.set(&secret(), &v("a")).unwrap_err();
        assert!(err.untouched, "{err}");
        let stub = Stub::new("exit 2", LOCKED);
        let err = stub.store.set(&secret(), &v("a")).unwrap_err();
        assert!(!err.untouched, "{err}");
    }

    /// `secret-tool` can refuse before it reads the value: its refusal is
    /// the answer, and it wrote nothing. Whether the value meets the pipe
    /// open or closed is a race; either way the answer is the same.
    #[test]
    fn a_store_refused_before_the_value_is_read_is_the_tools_refusal() {
        let stub = Stub::new(
            "exec 0<&-; echo 'secret-tool: Cannot create an item in a locked collection' >&2; exit 1",
            LOCKED,
        );
        let err = stub
            .store
            .set(&secret(), &v(&"k".repeat(MAX_VALUE)))
            .unwrap_err();
        assert!(err.untouched, "{err}");
        assert!(err.what.contains("in a locked collection"), "{err}");
        assert!(!err.what.contains("Broken pipe"), "{err}");
        assert!(!err.what.contains("its input"), "{err}");
    }

    #[test]
    fn a_lookup_that_finds_nothing_is_a_service_that_answers() {
        assert!(Stub::new("exit 1", "").store.answers());
    }

    #[test]
    fn a_lookup_failing_with_words_is_no_service() {
        let stub = Stub::new(
            "echo 'secret-tool: The name is not activatable' >&2; exit 1",
            "",
        );
        assert!(!stub.store.answers());
    }

    #[test]
    fn no_secret_tool_is_no_service() {
        let mut stub = Stub::new("", "");
        stub.store.secret_tool = "/nowhere/secret-tool".to_owned();
        assert!(!stub.store.answers());
    }

    #[test]
    fn a_service_that_does_not_answer_in_time_is_no_service() {
        let begun = std::time::Instant::now();
        assert!(!Stub::new("exec sleep 30", "").store.answers());
        assert!(begun.elapsed() < LOOK_WAIT + Duration::from_secs(5));
    }

    #[test]
    fn readable_says_what_the_collection_says() {
        let reply = |value: &str| {
            format!(
                "echo 'method return time=1 sender=:1.3 -> destination=:1.4 serial=9 reply_serial=2'; echo '   variant       boolean {value}'"
            )
        };
        assert!(Stub::new("", &reply("false")).store.readable().is_ok());
        let err = Stub::new("", &reply("true")).store.readable().unwrap_err();
        assert_eq!(err.why, Barrier::Locked, "{err}");
        assert!(err.what.contains("locked"), "{err}");
    }

    /// Unable to tell is refused too: reading on would ask.
    #[test]
    fn a_collection_that_cannot_be_looked_at_is_not_readable() {
        let stub = Stub::new("", "echo 'Error: No such object' >&2; exit 1");
        let err = stub.store.readable().unwrap_err();
        assert!(err.what.contains("No such object"), "{err}");
        assert_eq!(err.why, Barrier::Unknown, "not taken for locked: {err}");
    }

    #[test]
    fn services_reach_the_same_bus() {
        let bus = "unix:path=/run/user/1000/bus".to_owned();
        assert_eq!(
            Libsecret::new(
                "enclos.t".into(),
                Some(bus.clone()),
                Some("/run/user/1000".into())
            )
            .env(),
            [(BUS_VAR.to_owned(), bus)]
        );
    }

    /// A bus that came with this login, as from `dbus-launch`: named in a
    /// unit it would outlive itself, so the unit takes the manager's.
    #[test]
    fn a_bus_of_one_login_is_not_handed_on() {
        let run = Some("/run/user/1000".to_owned());
        for bus in ["unix:path=/tmp/dbus-x", "unix:abstract=/tmp/dbus-y,guid=1"] {
            let store = Libsecret::new("enclos.t".into(), Some(bus.into()), run.clone());
            assert!(store.env().is_empty(), "{bus}");
        }
        let store = Libsecret::new(
            "enclos.t".into(),
            Some("unix:path=/run/user/1000/bus".into()),
            None,
        );
        assert!(store.env().is_empty());
    }

    /// Whether to run the tests below, which write to a Secret Service or
    /// the bus's lack of one, so only in CI's `libsecret` job, on a private
    /// bus with a throwaway keyring or none:
    /// it sets `ENCLOS_LIBSECRET_TESTS`, and they refuse anywhere else, for
    /// any other bus is a user's real one.
    fn on_a_runner() -> bool {
        if std::env::var("ENCLOS_LIBSECRET_TESTS").as_deref() != Ok("1") {
            eprintln!("libsecret tests not run: CI's libsecret job runs them");
            return false;
        }
        let var = |name: &str| std::env::var(name).unwrap_or_default();
        assert!(
            var("GITHUB_ACTIONS") == "true" && var("RUNNER_ENVIRONMENT") == "github-hosted",
            "these tests write to a Secret Service: they run only on a GitHub-hosted runner"
        );
        true
    }

    fn on_the_runners_bus() -> Libsecret {
        Libsecret::from_env(format!("enclos.ci-{}", std::process::id()))
    }

    #[test]
    fn on_a_runner_a_secret_is_stored_read_replaced_and_removed() {
        if !on_a_runner() {
            return;
        }
        let store = on_the_runners_bus();
        assert!(store.answers());
        store.readable().unwrap();
        assert_eq!(store.get(&secret()).unwrap(), None);
        assert!(!store.remove(&secret()).unwrap());
        // Quotes, accents and line breaks come back as they went.
        let value = "123:abc \"é\"\nnext\n";
        store.set(&secret(), &v(value)).unwrap();
        assert_eq!(store.get(&secret()).unwrap(), Some(v(value)));
        store.set(&secret(), &v("456")).unwrap();
        assert_eq!(store.get(&secret()).unwrap(), Some(v("456")));
        assert!(store.remove(&secret()).unwrap());
        assert_eq!(store.get(&secret()).unwrap(), None);
    }

    /// Run by CI on a bus nothing can start a Secret Service on: the real
    /// tool, where the tests above use a stand-in, gives the cue to the file.
    #[test]
    fn on_a_runner_a_bus_with_no_secret_service_uses_the_file() {
        if !on_a_runner() {
            return;
        }
        let store = on_the_runners_bus();
        assert!(!store.answers());
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("secrets.json");
        let picked = Picked::new(Box::new(store), Box::new(FileStore::new(file.clone())));
        let chosen = picked.for_new().unwrap();
        assert_eq!(chosen.name(), StoreName::File);
        chosen.set(&secret(), &v("tok-123")).unwrap();
        assert!(std::fs::read_to_string(&file).unwrap().contains("tok-123"));
    }

    /// Run on a bus of its own by CI: a locked collection stays locked.
    #[test]
    fn on_a_runner_a_locked_collection_is_told_without_asking() {
        if !on_a_runner() {
            return;
        }
        let store = on_the_runners_bus();
        store.readable().unwrap();
        store.set(&secret(), &v("kept")).unwrap();
        let locked = Command::new(DBUS_SEND)
            .args([
                "--session",
                "--print-reply",
                "--dest=org.freedesktop.secrets",
                "/org/freedesktop/secrets",
                "org.freedesktop.Secret.Service.Lock",
                "array:objpath:/org/freedesktop/secrets/collection/login",
            ])
            .status()
            .unwrap();
        assert!(locked.success());
        let begun = std::time::Instant::now();
        let err = store.readable().unwrap_err();
        assert!(begun.elapsed() < LOOK_WAIT, "{:?}", begun.elapsed());
        assert!(err.what.contains("locked"), "{err}");
        // The item is there and out of reach: neither call takes that for no
        // value, and each ends, past a dialog nobody answers at the latest.
        let refused = |call: &dyn Fn() -> Result<(), SecretError>| {
            let begun = std::time::Instant::now();
            let err = call().unwrap_err();
            assert!(
                begun.elapsed() < ANSWER_WAIT + LOOK_WAIT,
                "{:?}",
                begun.elapsed()
            );
            assert!(err.what.contains("locked"), "{err}");
        };
        refused(&|| store.get(&secret()).map(|_| ()));
        refused(&|| store.remove(&secret()).map(|_| ()));
    }
}
