//! The engine's secret calls (design §12, ADR 0022): store a sandbox's
//! secret, list and remove them, and give the secrets a policy grants to a
//! session as it starts.

use std::path::Path;

use super::Engine;
use crate::error::{Error, Result};
use crate::layout::LayoutError;
use crate::model::audit::Actor;
use crate::model::plan::{Confirm, Plan, Planned};
use crate::model::policy::Policy;
use crate::model::runtime::RuntimeKind;
use crate::model::sandbox::SandboxName;
use crate::model::secret::{SecretRecord, SecretRef, SecretValue, StoreName};
use crate::runtime::{SecretFileFormat, adapter};
use crate::secrets::{Barrier, SecretError, SecretStore, Unreadable};

/// One way a policy gives a secret: as `variable`, to the whole sandbox,
/// or to `agent` alone (ADR 0036).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Grant {
    pub variable: String,
    pub agent: Option<crate::model::agent::AgentName>,
}

impl std::fmt::Display for Grant {
    /// `$VAR`, or `$VAR for agent main`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.agent {
            None => write!(f, "${}", self.variable),
            Some(agent) => write!(f, "${} for agent {agent}", self.variable),
        }
    }
}

/// What `secret set` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretSet {
    /// False when it replaced the value of a secret already set.
    pub new: bool,
    /// The store that holds it.
    pub store: StoreName,
    /// How the active policy gives it.
    pub granted_as: Vec<Grant>,
    /// How the pending policy gives it, if one waits.
    pub pending_as: Vec<Grant>,
    /// How many sessions run with the value it had: they keep it until they
    /// restart.
    pub running: usize,
}

/// A secret of a sandbox, as `secret list` prints it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretView {
    pub record: SecretRecord,
    /// How the active policy gives it.
    pub granted_as: Vec<Grant>,
    /// How the pending policy gives it, when one waits.
    pub pending_as: Option<Vec<Grant>>,
}

/// A secret `sandbox rm` could not remove from the secret store, which no
/// enclos command reaches once the sandbox's record is gone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecretLeft {
    pub secret: SecretRef,
    /// Why it could not be removed, where it is, and how to remove it.
    pub why: String,
}

impl Engine {
    /// Stores `value` as `secret`, in the secret store, and records that
    /// the sandbox has it; its value goes nowhere else. A session receives
    /// it only once its policy grants it, from its next start. A dry run
    /// needs no value: it stores nothing.
    pub fn secret_set(
        &self,
        by: &Actor,
        secret: &SecretRef,
        value: Option<&SecretValue>,
        confirm: Confirm,
    ) -> Result<Planned<SecretSet>> {
        self.require_sandbox(&secret.sandbox)?;
        let value = match (confirm, value) {
            (Confirm::DryRun, _) => {
                let what = match self.has_secret(secret)? {
                    true => format!("replace the value of secret {secret} in the secret store"),
                    false => format!("store secret {secret} in the secret store"),
                };
                return Ok(Planned::DryRun(Plan {
                    changes: vec![what],
                    ..Plan::default()
                }));
            }
            (_, Some(value)) => value,
            (_, None) => {
                return Err(Error::Session {
                    what: format!("no value was given for secret {secret}"),
                });
            }
        };
        let set = self.write(
            by,
            "secret set",
            Some(secret.to_string()),
            |s: &SecretSet| match s.new {
                true => "stored in the secret store".to_owned(),
                false => "value replaced in the secret store".to_owned(),
            },
            |lock| {
                // Again under the lock: a `sandbox rm` may have run meanwhile.
                self.require_sandbox(&secret.sandbox)?;
                let record = self.record_of(secret)?;
                let known = record.is_some();
                // What it reports is worked out first: once the value is
                // stored, only recording it may fail.
                let view = self.policy(&secret.sandbox)?;
                let pending_as = view
                    .pending
                    .as_ref()
                    .map(|(_, p)| granted_as(&p.policy, secret))
                    .unwrap_or_default();
                let granted_as = granted_as(&view.snapshot.policy, secret);
                // Only sessions take a secret granted to the whole sandbox.
                let running = match granted_as.iter().all(|g| g.agent.is_some()) {
                    true => 0,
                    false => self.sessions_under_rules(&secret.sandbox)?.len(),
                };
                // A secret stays in the store it first went to.
                let store = match &record {
                    Some(record) => self.store_of(record)?,
                    None => self.secrets.for_new()?,
                };
                if let Err(mut error) = store.set(secret, value) {
                    if !known && let Some(other) = self.secrets.new_secret_alternative(secret) {
                        error.what = format!("{}. {other}", error.what);
                    }
                    // A store can fail after it wrote, as when reading the
                    // value back does not answer: a new value it may have
                    // left goes again, as no record would lead to it.
                    return Err(match known || error.untouched {
                        true => error.into(),
                        false => self.unrecorded_value(store, secret, false, error.into()),
                    });
                }
                if let Err(error) = self.state.put_secret(lock, secret, store.name()) {
                    return Err(self.unrecorded_value(store, secret, known, error.into()));
                }
                Ok(SecretSet {
                    new: !known,
                    store: store.name(),
                    granted_as,
                    pending_as,
                    running,
                })
            },
        )?;
        Ok(Planned::Done(set))
    }

    /// The error of a `secret set` whose value may be stored but is not
    /// recorded: a new value is removed again, since no enclos command
    /// would reach it without its record; a replaced one stays, recorded.
    fn unrecorded_value(
        &self,
        store: &dyn SecretStore,
        secret: &SecretRef,
        known: bool,
        error: Error,
    ) -> Error {
        if known {
            return Error::FailedAfter {
                error: Box::new(error),
                done: format!("replacing the value of secret {secret} in the secret store"),
            };
        }
        match store.remove(secret) {
            Ok(_) => error,
            Err(e) => Error::CleanupFailed {
                error: Box::new(error),
                left: format!(
                    "secret {secret}'s value in the secret store with no record of it ({e}): it is {}",
                    store.whereabouts(secret)
                ),
            },
        }
    }

    /// The sandbox's secrets, and the variables its policies give each as.
    pub fn secret_list(&self, sandbox: &SandboxName) -> Result<Vec<SecretView>> {
        let view = self.policy(sandbox)?;
        Ok(self
            .state
            .secrets(sandbox)?
            .into_iter()
            .map(|record| SecretView {
                granted_as: granted_as(&view.snapshot.policy, &record.secret),
                pending_as: view
                    .pending
                    .as_ref()
                    .map(|(_, p)| granted_as(&p.policy, &record.secret)),
                record,
            })
            .collect())
    }

    /// Removes `secret` from the secret store and from enclos's records.
    /// Refused while the active or the pending policy grants it: a session
    /// starting then would find it missing.
    pub fn secret_rm(
        &self,
        by: &Actor,
        secret: &SecretRef,
        confirm: Confirm,
    ) -> Result<Planned<()>> {
        self.refuse_granted(secret)?;
        self.require_secret(secret)?;
        match confirm {
            Confirm::DryRun => {
                return Ok(Planned::DryRun(Plan {
                    changes: vec![format!("remove secret {secret} from the secret store")],
                    ..Plan::default()
                }));
            }
            Confirm::Ask => {
                return Err(Error::NeedsConfirmation {
                    what: format!(
                        "removing secret {secret}, whose value is not kept anywhere else"
                    ),
                });
            }
            Confirm::Yes => {}
        }
        self.write(
            by,
            "secret rm",
            Some(secret.to_string()),
            |_| "removed from the secret store".to_owned(),
            |lock| {
                self.refuse_granted(secret)?;
                let record = self.require_secret(secret)?;
                // The value first: should removing the record then fail, the
                // record is left with no value, which `secret rm` run again
                // removes. The other way round would leave a value with no
                // record, which no enclos command reaches.
                self.store_of(&record)?.remove(secret)?;
                self.state.remove_secret(lock, secret)?;
                Ok(())
            },
        )?;
        Ok(Planned::Done(()))
    }

    fn record_of(&self, secret: &SecretRef) -> Result<Option<SecretRecord>> {
        Ok(self
            .state
            .secrets(&secret.sandbox)?
            .into_iter()
            .find(|s| s.secret == *secret))
    }

    fn has_secret(&self, secret: &SecretRef) -> Result<bool> {
        Ok(self.record_of(secret)?.is_some())
    }

    fn require_secret(&self, secret: &SecretRef) -> Result<SecretRecord> {
        self.record_of(secret)?.ok_or_else(|| Error::SecretUnknown {
            secret: secret.clone(),
        })
    }

    /// The store `record` names, or why it cannot be reached: never another.
    fn store_of(
        &self,
        record: &SecretRecord,
    ) -> std::result::Result<&dyn SecretStore, SecretError> {
        self.secrets
            .recorded(record.store)
            .map_err(|e| SecretError {
                what: format!("secret {}: {}", record.secret, e.what),
                untouched: true,
            })
    }

    fn refuse_granted(&self, secret: &SecretRef) -> Result<()> {
        let view = self.policy(&secret.sandbox)?;
        let active = granted_as(&view.snapshot.policy, secret);
        let pending = view
            .pending
            .as_ref()
            .map(|(_, p)| granted_as(&p.policy, secret))
            .unwrap_or_default();
        let sandbox = &secret.sandbox;
        let (by, advice) = match (active.is_empty(), pending.is_empty()) {
            (true, true) => return Ok(()),
            (false, true) => (
                "the policy in force",
                format!("take the grant out with `enclos policy edit {sandbox}` first"),
            ),
            (true, false) => (
                "the pending policy",
                format!(
                    "take the grant out with `enclos policy edit {sandbox}`, or drop that policy with `enclos policy discard {sandbox}`, first"
                ),
            ),
            (false, false) => (
                "the policy in force and the pending one",
                format!("take the grant out with `enclos policy edit {sandbox}` first"),
            ),
        };
        let mut variables: Vec<String> = active
            .into_iter()
            .chain(pending)
            .map(|g| g.to_string())
            .collect();
        variables.sort();
        variables.dedup();
        Err(Error::SecretGranted {
            secret: secret.clone(),
            variables: variables.join(", "),
            by: by.to_owned(),
            advice,
        })
    }

    /// Refuses a policy granting a secret the sandbox does not have: every
    /// session would then fail to start.
    pub(super) fn check_secrets_set(&self, name: &SandboxName, policy: &Policy) -> Result<()> {
        if policy.secrets.is_empty() && policy.agent_secrets.is_empty() {
            return Ok(());
        }
        let set = self.state.secrets(name)?;
        let grants = policy
            .secrets
            .values()
            .chain(policy.agent_secrets.values().flat_map(|g| g.values()));
        for grant in grants {
            if !set.iter().any(|s| s.secret == grant.0) {
                return Err(Error::NoSuchSecret {
                    secret: grant.0.clone(),
                });
            }
        }
        Ok(())
    }

    /// The variables a session of the sandbox starts with: each secret
    /// `policy` grants the whole sandbox, read from the secret store now, on
    /// the host; none an agent is granted (ADR 0036).
    pub(super) fn secret_env(&self, policy: &Policy) -> Result<Vec<(String, SecretValue)>> {
        self.granted_values(&policy.secrets)
    }

    /// The values of `grants`, by variable, read from the secret store now.
    pub(super) fn granted_values(
        &self,
        grants: &crate::model::policy::SecretGrants,
    ) -> Result<Vec<(String, SecretValue)>> {
        let mut env = Vec::new();
        for (variable, grant) in grants {
            let value = match self.record_of(&grant.0)? {
                Some(record) => self.store_of(&record)?.get(&grant.0)?,
                None => None,
            };
            match value {
                Some(value) => env.push((variable.clone(), value)),
                None => {
                    return Err(Error::SecretMissing {
                        secret: grant.0.clone(),
                        variable: variable.clone(),
                    });
                }
            }
        }
        Ok(env)
    }

    /// What a service of `kind` gets of the secrets `policy` grants: for a
    /// runtime that reads them from a folder, the variable naming that
    /// folder, where they are written, so that they are never in the
    /// service's environment, which any process of the user can read (ADR
    /// 0034); else the secrets themselves, as variables. Each agent's own
    /// go to a file of its own in that folder (ADR 0036), and a runtime
    /// with no such folder refuses them. A store that could only be read
    /// through a dialog nobody sees, or that does not answer, refuses the
    /// start.
    pub(super) fn service_secrets(
        &self,
        name: &SandboxName,
        kind: RuntimeKind,
        service: &str,
        policy: &Policy,
    ) -> Result<Vec<(String, SecretValue)>> {
        if policy.secrets.is_empty() && policy.agent_secrets.is_empty() {
            self.remove_secrets_file(name)?;
            return Ok(Vec::new());
        }
        if let Some(Unreadable { what, why }) = self.secrets_barrier(policy)? {
            let (sandbox, service) = (name.to_string(), service.to_owned());
            return Err(match why {
                Barrier::Unknown => Error::SecretsUnreadable {
                    sandbox,
                    service,
                    why: what,
                },
                Barrier::Locked | Barrier::LockedAsks => Error::SecretsLocked {
                    sandbox,
                    service,
                    why: what,
                    watched: why == Barrier::Locked,
                },
            });
        }
        let values = self.secret_env(policy)?;
        let Some(delivery) = adapter(kind).secret_files() else {
            if !policy.agent_secrets.is_empty() {
                return Err(Error::SecretsFileRefused {
                    sandbox: name.to_string(),
                    why: format!(
                        "{} reads no secrets of one agent's own, which the policy grants under [secrets.agents]; grant them under [secrets] instead",
                        kind.display_name()
                    ),
                });
            }
            return Ok(values);
        };
        let folder = self.layout.sandbox_secrets_dir(name.as_str());
        let mut files = vec![(SANDBOX_SECRETS_FILE.to_owned(), values, delivery.sandbox)];
        for (agent, grants) in &policy.agent_secrets {
            let file = format!("{agent}{}", crate::layout::AGENT_SECRETS_SUFFIX);
            files.push((file, self.granted_values(grants)?, delivery.agent));
        }
        write_service_secret_files(name, &folder, &files, delivery.folder_variable)
    }

    /// What keeps a store that `policy` grants from from being read now
    /// without asking anyone, if anything does.
    pub(super) fn secrets_barrier(&self, policy: &Policy) -> Result<Option<Unreadable>> {
        for record in self.granted_stores(policy)? {
            let read = match self.secrets.recorded(record.store) {
                Ok(store) => store.readable(),
                Err(e) => Err(Unreadable {
                    what: format!("secret {}: {}", record.secret, e.what),
                    ..e
                }),
            };
            if let Err(e) = read {
                return Ok(Some(e));
            }
        }
        Ok(None)
    }

    /// The variables with which a service reaches the stores `policy`
    /// grants from. Nothing here looks at a store, so a start reaches no
    /// bus for them.
    pub(super) fn service_store_env(&self, policy: &Policy) -> Result<Vec<(String, String)>> {
        let granted: Vec<StoreName> = self
            .granted_stores(policy)?
            .iter()
            .map(|r| r.store)
            .collect();
        Ok(self.secrets.service_env(&granted))
    }

    /// One record of what `policy` grants per store holding any of it.
    fn granted_stores(&self, policy: &Policy) -> Result<Vec<SecretRecord>> {
        let mut stores: Vec<SecretRecord> = Vec::new();
        let grants = policy
            .secrets
            .values()
            .chain(policy.agent_secrets.values().flat_map(|g| g.values()));
        for grant in grants {
            if let Some(record) = self.record_of(&grant.0)?
                && !stores.iter().any(|s| s.store == record.store)
            {
                stores.push(record);
            }
        }
        Ok(stores)
    }

    /// Removes the file a runtime read its secrets from, as the sandbox
    /// stops or its services start with none.
    pub(super) fn remove_secrets_file(&self, name: &SandboxName) -> Result<()> {
        let folder = self.layout.sandbox_secrets_dir(name.as_str());
        match std::fs::remove_dir_all(&folder) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(source) => Err(LayoutError::Io {
                path: folder,
                source,
            }
            .into()),
        }
    }

    /// Removes each secret from the store its record names; returns those
    /// it could not remove.
    pub(super) fn forget_secrets(&self, records: &[SecretRecord]) -> Vec<SecretLeft> {
        records
            .iter()
            .filter_map(|r| {
                let left = |why: String| {
                    Some(SecretLeft {
                        secret: r.secret.clone(),
                        why,
                    })
                };
                match self.store_of(r) {
                    Ok(store) => match store.remove(&r.secret) {
                        Ok(_) => None,
                        Err(e) => left(format!("{e}; it is {}", store.whereabouts(&r.secret))),
                    },
                    Err(e) => left(e.to_string()),
                }
            })
            .collect()
    }
}

/// The file of the secrets folder holding what the sandbox's grants give
/// every agent (ADR 0034).
const SANDBOX_SECRETS_FILE: &str = ".env";

type SecretFileValues = (String, Vec<(String, SecretValue)>, SecretFileFormat);

/// Publishes a declared protected-file plan. A plan without a folder
/// variable returns no startup variables, never its values as a fallback.
fn write_service_secret_files(
    name: &SandboxName,
    folder: &Path,
    files: &[SecretFileValues],
    folder_variable: Option<&str>,
) -> Result<Vec<(String, SecretValue)>> {
    // Validate the whole plan before replacing any existing file.
    for (_, values, format) in files {
        check_writable(name, values, *format)?;
    }
    let mut written = Vec::new();
    for (file, values, format) in files {
        write_secrets_file(name, folder, file, values, *format)?;
        written.push(file.clone());
    }
    remove_files_but(folder, &written)?;
    Ok(folder_variable
        .into_iter()
        .map(|var| {
            let named = SecretValue::new(folder.display().to_string())
                .expect("a folder's path is text with no NUL");
            (var.to_owned(), named)
        })
        .collect())
}

/// Removes the files of `folder` not named in `kept`.
fn remove_files_but(folder: &Path, kept: &[String]) -> Result<()> {
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::from(LayoutError::Io { path, source })
    };
    for entry in std::fs::read_dir(folder).map_err(io(folder))? {
        let path = entry.map_err(io(folder))?.path();
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if !kept.iter().any(|k| k == name) {
            std::fs::remove_file(&path).map_err(io(&path))?;
        }
    }
    Ok(())
}

/// How `policy` gives `secret`: to the whole sandbox, then to each agent
/// (ADR 0036).
fn granted_as(policy: &Policy, secret: &SecretRef) -> Vec<Grant> {
    let sandbox = policy
        .secrets
        .iter()
        .filter(|(_, g)| g.0 == *secret)
        .map(|(v, _)| Grant {
            variable: v.clone(),
            agent: None,
        });
    let agents = policy.agent_secrets.iter().flat_map(|(agent, grants)| {
        grants
            .iter()
            .filter(|(_, g)| g.0 == *secret)
            .map(move |(v, _)| Grant {
                variable: v.clone(),
                agent: Some(agent.clone()),
            })
    });
    sandbox.chain(agents).collect()
}

/// Refuses a value holding a line break or `${`: every reader splits lines,
/// and python-dotenv expands `${…}` with no escape for it, so the readers
/// would take different values.
fn check_writable(
    name: &SandboxName,
    values: &[(String, SecretValue)],
    format: SecretFileFormat,
) -> Result<()> {
    if format == SecretFileFormat::Json {
        return Ok(());
    }
    let unreadable = |v: &SecretValue| {
        let v = v.expose();
        v.contains('\n') || v.contains('\r') || v.contains("${")
    };
    match values.iter().find(|(_, v)| unreadable(v)) {
        Some((variable, _)) => Err(Error::SecretsFileRefused {
            sandbox: name.to_string(),
            why: format!(
                "the secret given as ${variable} holds a line break or `${{`, which its secrets file cannot hold as it is; set a value without them with `enclos secret set`"
            ),
        }),
        None => Ok(()),
    }
}

/// Writes `values` as `file` of `folder`, which only the user reads:
/// the folder 0700, the file 0600, written whole beside it and then renamed
/// over it, each value as `format` takes it back. Refused, before anything
/// is written: a value [`check_writable`] refuses, and a folder that is a
/// link, never followed.
pub(super) fn write_secrets_file(
    name: &SandboxName,
    folder: &Path,
    file: &str,
    values: &[(String, SecretValue)],
    format: SecretFileFormat,
) -> Result<()> {
    let refused = |why: String| Error::SecretsFileRefused {
        sandbox: name.to_string(),
        why,
    };
    check_writable(name, values, format)?;
    if std::fs::symlink_metadata(folder).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(refused(format!(
            "{} is a link, which secrets are never written through; remove it",
            folder.display()
        )));
    }
    use std::io::Write as _;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
    let io = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::from(LayoutError::Io { path, source })
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(folder)
        .map_err(io(folder))?;
    std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700)).map_err(io(folder))?;
    let mut text = zeroize::Zeroizing::new(String::new());
    if format == SecretFileFormat::Json {
        // The map borrows values; the only serialized buffer is zeroed on
        // drop, as with dotenv. JSON preserves newlines and `${` literally.
        let values: std::collections::BTreeMap<&str, &str> = values
            .iter()
            .map(|(name, value)| (name.as_str(), value.expose()))
            .collect();
        *text = serde_json::to_string(&values).expect("string values serialize as JSON");
        text.push('\n');
    } else {
        for (variable, value) in values {
            text.push_str(variable);
            text.push_str("=\"");
            for c in value.expose().chars() {
                if format == SecretFileFormat::EscapedDotenv && (c == '\\' || c == '"') {
                    text.push('\\');
                }
                text.push(c);
            }
            text.push_str("\"\n");
        }
    }
    let new = folder.join(format!("{file}.new"));
    let file = folder.join(file);
    match std::fs::remove_file(&new) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => return Err(io(&new)(source)),
    }
    let result = (|| {
        let mut out = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&new)
            .map_err(io(&new))?;
        out.write_all(text.as_bytes()).map_err(io(&new))?;
        out.sync_all().map_err(io(&new))?;
        std::fs::rename(&new, &file).map_err(io(&file))
    })();
    if result.is_err()
        && let Err(cleanup) = std::fs::remove_file(&new)
        && cleanup.kind() != std::io::ErrorKind::NotFound
    {
        return Err(refused(format!(
            "credential write failed and temporary file {} could not be removed: {cleanup}",
            new.display()
        )));
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> SecretValue {
        SecretValue::new(text.to_owned()).unwrap()
    }

    fn home() -> SandboxName {
        "home".parse().unwrap()
    }

    #[test]
    fn a_failed_credential_publish_removes_its_plaintext_temporary_file() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("credentials")).unwrap();
        let values = vec![("API_KEY".to_owned(), value("private-fixture"))];
        assert!(
            write_secrets_file(
                &home(),
                dir.path(),
                "credentials",
                &values,
                SecretFileFormat::Json
            )
            .is_err()
        );
        assert!(dir.path().join("credentials").is_dir());
        assert!(!dir.path().join("credentials.new").exists());
    }

    /// Each value double-quoted, `\` and `"` escaped, as both of Hermes's
    /// readers read them back; written in place of the file there was.
    #[test]
    fn a_secrets_file_holds_each_value_escaped() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        let values = vec![
            ("A".to_owned(), value("plain")),
            ("B".to_owned(), value("a'b\\c\"d$HOME #e")),
        ];
        write_secrets_file(
            &home(),
            &folder,
            SANDBOX_SECRETS_FILE,
            &values,
            SecretFileFormat::EscapedDotenv,
        )
        .unwrap();
        write_secrets_file(
            &home(),
            &folder,
            SANDBOX_SECRETS_FILE,
            &values,
            SecretFileFormat::EscapedDotenv,
        )
        .unwrap();
        let text = std::fs::read_to_string(folder.join(".env")).unwrap();
        assert_eq!(text, "A=\"plain\"\nB=\"a'b\\\\c\\\"d$HOME #e\"\n");
        assert!(!folder.join(".env.new").exists());
    }

    /// An agent's file is read through Hermes's `secrets.command`, which
    /// strips one surrounding pair of quotes and undoes no escape: each
    /// value is written as it is, so what it reads is the value.
    #[test]
    fn an_agents_secrets_file_holds_each_value_as_it_is() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        let values = vec![("B".to_owned(), value("a'b\\c\"d$HOME #e"))];
        write_secrets_file(
            &home(),
            &folder,
            "main.env",
            &values,
            SecretFileFormat::QuotedDotenv,
        )
        .unwrap();
        let text = std::fs::read_to_string(folder.join("main.env")).unwrap();
        assert_eq!(text, "B=\"a'b\\c\"d$HOME #e\"\n");
        // Hermes's rule (`unquote_dotenv_value`): one surrounding pair off.
        let (_, raw) = text.trim_end().split_once('=').unwrap();
        assert_eq!(&raw[1..raw.len() - 1], "a'b\\c\"d$HOME #e");
    }

    #[test]
    fn json_secret_files_preserve_exact_strings_with_private_atomic_writes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        let raw = "a'b\\c\"d\n${HOME}\r\t🦞";
        write_secrets_file(
            &home(),
            &folder,
            "main.env",
            &[("TOKEN".to_owned(), value(raw))],
            SecretFileFormat::Json,
        )
        .unwrap();
        let file = folder.join("main.env");
        let parsed: std::collections::BTreeMap<String, String> =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(parsed.get("TOKEN").unwrap(), raw);
        assert_eq!(
            std::fs::metadata(&folder).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(!folder.join("main.env.new").exists());
        write_secrets_file(&home(), &folder, "main.env", &[], SecretFileFormat::Json).unwrap();
        assert_eq!(std::fs::read_to_string(file).unwrap(), "{}\n");
    }

    #[test]
    fn declared_json_delivery_has_no_startup_secret_fallback_and_removes_old_files() {
        let dir = tempfile::tempdir().unwrap();
        let folder = dir.path().join("secrets");
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("removed.env"), "obsolete").unwrap();
        let files = vec![
            (
                ".env".into(),
                vec![("API_KEY".into(), value("sandbox"))],
                SecretFileFormat::Json,
            ),
            (
                "main.env".into(),
                vec![("BOT_TOKEN".into(), value("agent"))],
                SecretFileFormat::Json,
            ),
        ];
        let startup = write_service_secret_files(&home(), &folder, &files, None).unwrap();
        assert!(
            startup.is_empty(),
            "a file consumer received startup variables"
        );
        assert!(!folder.join("removed.env").exists());
        for (file, field, expected) in [
            (".env", "API_KEY", "sandbox"),
            ("main.env", "BOT_TOKEN", "agent"),
        ] {
            let parsed: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(folder.join(file)).unwrap()).unwrap();
            assert_eq!(parsed[field].as_str(), Some(expected));
        }
    }

    /// A line break or `${` would be read differently by Hermes's two
    /// readers: refused, and nothing written.
    #[test]
    fn a_value_the_runtime_would_read_otherwise_is_refused() {
        for bad in ["a${HOME}b", "line\nnext", "cr\rhere"] {
            let dir = tempfile::tempdir().unwrap();
            let folder = dir.path().join("secrets");
            let err = write_secrets_file(
                &home(),
                &folder,
                SANDBOX_SECRETS_FILE,
                &[("T".to_owned(), value(bad))],
                SecretFileFormat::EscapedDotenv,
            )
            .unwrap_err();
            assert!(matches!(err, Error::SecretsFileRefused { .. }), "{err}");
            assert!(
                err.to_string().contains("$T holds a line break or `${`"),
                "{err}"
            );
            assert!(!folder.exists());
        }
    }

    /// A folder that is a link is never written through.
    #[test]
    fn a_secrets_folder_that_is_a_link_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        let folder = dir.path().join("secrets");
        std::os::unix::fs::symlink(&elsewhere, &folder).unwrap();
        let err = write_secrets_file(
            &home(),
            &folder,
            SANDBOX_SECRETS_FILE,
            &[("T".to_owned(), value("v"))],
            SecretFileFormat::EscapedDotenv,
        )
        .unwrap_err();
        assert!(matches!(err, Error::SecretsFileRefused { .. }), "{err}");
        assert!(!elsewhere.join(".env").exists());
    }
}
