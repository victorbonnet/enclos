//! Runtime updates asked from a paired device (ADR 0074): the previews the
//! bridge holds while the person decides, the receipt it writes before an
//! update starts, and what it says became of one. The engine, in a process
//! of its own, holds the update to the preview and runs it
//! ([`super::Host::update`]).

use super::*;
use crate::model::sandbox::SandboxName;
use enclos_protocol::device::{
    RuntimeUpdatePreviewed, RuntimeUpdateProgress, RuntimeUpdateState, UpdateReason, UpdateState,
};

/// How long a preview may be confirmed.
const PREVIEW_KEPT: Duration = Duration::from_secs(10 * 60);
/// How many previews the bridge holds, the oldest dropped for a new one.
const PREVIEWS_KEPT: usize = 32;
/// How long a receipt can report progress, in seconds since admission.
const RECEIPT_VISIBILITY: i64 = 30 * 24 * 60 * 60;

/// A preview a device was sent: the token names it, and only that device's
/// confirmation, for that sandbox, uses it, once.
struct Previewed {
    token: String,
    device: String,
    person: String,
    sandbox: String,
    digest: String,
    at: Instant,
}

#[derive(Default)]
pub(super) struct RuntimeUpdates {
    previews: Vec<Previewed>,
    /// The operations this bridge process runs now, by device and message.
    /// A receipt with no result and not here is of a bridge that ended
    /// first: what became of its update is not known.
    running: HashSet<(String, String)>,
}

impl RuntimeUpdates {
    fn hold(&mut self, previewed: Previewed) {
        self.previews.retain(|p| p.at.elapsed() < PREVIEW_KEPT);
        if self.previews.len() >= PREVIEWS_KEPT {
            self.previews.remove(0);
        }
        self.previews.push(previewed);
    }

    /// A preview sent to a device `ago`, as if it had been read.
    #[cfg(test)]
    pub(super) fn hold_read(
        &mut self,
        [token, device, person, sandbox, digest]: [&str; 5],
        ago: Duration,
    ) {
        self.previews.push(Previewed {
            token: token.into(),
            device: device.into(),
            person: person.into(),
            sandbox: sandbox.into(),
            digest: digest.into(),
            at: Instant::now() - ago,
        });
    }

    /// The digest of the preview `token` names, for `device` of `person`
    /// and `sandbox` alone.
    fn digest(&mut self, token: &str, device: &str, person: &str, sandbox: &str) -> Option<String> {
        self.previews.retain(|p| p.at.elapsed() < PREVIEW_KEPT);
        let held = self.previews.iter().find(|p| {
            p.token == token && p.device == device && p.person == person && p.sandbox == sandbox
        })?;
        Some(held.digest.clone())
    }

    /// A preview is good for one update.
    fn used(&mut self, token: &str) {
        self.previews.retain(|p| p.token != token);
    }
}

/// A sandbox taken for one request, and the update it runs, if any: both
/// let go when dropped, however the request ends, a panic included.
struct Taken {
    hub: Arc<Hub>,
    sandbox: SandboxName,
    running: Option<(String, String)>,
}

impl Taken {
    /// Takes `sandbox` for one operation asked from a device, an install or
    /// a creation included.
    fn new(hub: &Arc<Hub>, sandbox: &SandboxName, of: &MessageId) -> Result<Taken, ErrorBody> {
        let mut busy = hub
            .provisioning_busy
            .lock()
            .unwrap_or_else(crate::bridge::poisoned);
        match busy.insert(sandbox.to_string()) {
            true => Ok(Taken {
                hub: Arc::clone(hub),
                sandbox: sandbox.clone(),
                running: None,
            }),
            false => Err(refusal(
                of,
                ErrorCode::Busy,
                format!("an operation is already running in sandbox {sandbox}"),
            )),
        }
    }

    fn runs(&mut self, device: &Device, operation: &MessageId) {
        let key = (device.id.clone(), operation.to_string());
        self.hub.updates().running.insert(key.clone());
        self.running = Some(key);
    }
}

impl Drop for Taken {
    fn drop(&mut self) {
        if let Some(key) = self.running.take() {
            self.hub.updates().running.remove(&key);
        }
        self.hub
            .provisioning_busy
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
            .remove(self.sandbox.as_str());
    }
}

/// A receipt, as the store keeps it.
struct Receipt {
    sandbox: String,
    preview: String,
    result: Option<String>,
    at: i64,
}

impl Receipt {
    fn is_fresh(&self, now: i64) -> bool {
        self.at > now - RECEIPT_VISIBILITY
    }
}

impl Store {
    fn update_receipt(
        &self,
        person: &str,
        device: &str,
        operation: &MessageId,
    ) -> rusqlite::Result<Option<Receipt>> {
        use rusqlite::OptionalExtension;
        self.db
            .query_row(
                "SELECT sandbox, preview, result, at FROM runtime_updates WHERE person = ?1 AND device = ?2 AND operation = ?3",
                [person, device, operation.as_str()],
                |row| {
                    Ok(Receipt {
                        sandbox: row.get(0)?,
                        preview: row.get(1)?,
                        result: row.get(2)?,
                        at: row.get(3)?,
                    })
                },
            )
            .optional()
    }

    fn add_update_receipt(
        &self,
        person: &str,
        device: &str,
        operation: &MessageId,
        sandbox: &str,
        preview: &str,
    ) -> rusqlite::Result<()> {
        let at = super::super::store::now();
        // Keep expired rows as admission records so their IDs cannot run again.
        self.db.execute(
            "INSERT INTO runtime_updates (person, device, operation, sandbox, preview, at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            rusqlite::params![person, device, operation.as_str(), sandbox, preview, at],
        )?;
        Ok(())
    }

    fn end_update_receipt(
        &self,
        person: &str,
        device: &str,
        operation: &MessageId,
        progress: &RuntimeUpdateProgress,
    ) -> rusqlite::Result<()> {
        let result = serde_json::to_string(progress)
            .map_err(|e| rusqlite::Error::ToSqlConversionFailure(Box::new(e)))?;
        self.db
            .execute(
                "UPDATE runtime_updates SET result = ?4 WHERE person = ?1 AND device = ?2 AND operation = ?3",
                [person, device, operation.as_str(), &result],
            )?;
        Ok(())
    }
}

fn refusal(of: &MessageId, code: ErrorCode, message: impl Into<String>) -> ErrorBody {
    ErrorBody {
        of: Some(of.clone()),
        code,
        message: message.into(),
    }
}

impl Hub {
    fn updates(&self) -> std::sync::MutexGuard<'_, RuntimeUpdates> {
        self.runtime_updates
            .lock()
            .unwrap_or_else(crate::bridge::poisoned)
    }

    /// Who asks may, and names a sandbox as enclos does.
    fn update_asked(
        &self,
        store: &Store,
        sandbox: &str,
        of: &MessageId,
        device: &Device,
        person: &str,
    ) -> Result<SandboxName, ErrorBody> {
        if self.provisioning.is_none() {
            return Err(refusal(
                of,
                ErrorCode::NotAllowed,
                "This bridge does not offer runtime updates.",
            ));
        }
        self.host_authority(store, device, person)
            .map_err(|(code, message)| refusal(of, code, message))?;
        sandbox
            .parse::<SandboxName>()
            .map_err(|e| refusal(of, ErrorCode::BadMessage, e.to_string()))
    }

    /// Sends `device` what it asked, if it may still have it: who the host's
    /// person is, or the device's pairing, may have changed meanwhile.
    fn answer_updater(&self, device: &Device, person: &str, message: ToDevice) {
        let Ok(store) = self.store() else {
            return;
        };
        if self.host_authority(&store, device, person).is_ok() {
            self.deliver_device(&device.id, message);
        }
    }

    /// Reads what updating `sandbox`'s runtime would interrupt, on a thread
    /// of its own as it may wait for the sandbox's other commands, and sends
    /// it to `device`.
    pub(super) fn begin_update_preview(
        self: &Arc<Self>,
        store: &Store,
        sandbox: &str,
        of: MessageId,
        device: &Device,
        person: &str,
    ) -> Result<(), ErrorBody> {
        let name = self.update_asked(store, sandbox, &of, device, person)?;
        let token = crate::ids::new_id().map_err(|e| {
            eprintln!("enclos app: no id for a runtime update's preview: {e}");
            refusal(&of, ErrorCode::Internal, "Try again later.")
        })?;
        let taken = Taken::new(self, &name, &of)?;
        let (hub, device, person) = (Arc::clone(self), device.clone(), person.to_owned());
        let asked = of.clone();
        let spawned = std::thread::Builder::new().spawn(move || {
            let host = hub.provisioning.as_ref().expect("checked when asked");
            let read = host.preview_update(&name);
            // Let go before answering: the confirmation may follow at once.
            drop(taken);
            let answer = match read {
                Ok(read) => {
                    hub.updates().hold(Previewed {
                        token: token.clone(),
                        device: device.id.clone(),
                        person: person.clone(),
                        sandbox: name.to_string(),
                        digest: read.digest,
                        at: Instant::now(),
                    });
                    ToDevice::RuntimeUpdatePreviewed(RuntimeUpdatePreviewed {
                        of,
                        sandbox: name.to_string(),
                        preview: token,
                        runtime: read.runtime,
                        runtime_version: read.version,
                        runtime_release: read.release,
                        activity: read.activity,
                        policy_missing: read.policy_missing,
                    })
                }
                Err(no) => {
                    if let Ok(store) = hub.store() {
                        let _ = store.log(
                            Some(&device.id),
                            Some(&person),
                            "runtime.update.preview failed",
                            Some(&format!("{name}: {}", no.why)),
                        );
                    }
                    operation_failed(of, &no.said)
                }
            };
            hub.answer_updater(&device, &person, answer);
        });
        match spawned {
            Ok(_) => Ok(()),
            Err(why) => {
                eprintln!("enclos app: no thread for a runtime update's preview: {why}");
                Err(refusal(&asked, ErrorCode::Internal, "Try again later."))
            }
        }
    }

    /// Starts the update `preview` showed, once its receipt is written: the
    /// device's right to ask is read in the transaction that writes it, so
    /// an unpaired device starts nothing. A message already taken is
    /// answered with where its update stands, and starts nothing. `None`
    /// once started: the states follow through the device's outbox, in
    /// order.
    pub(super) fn begin_update(
        self: &Arc<Self>,
        store: &Store,
        sandbox: &str,
        preview: &str,
        of: MessageId,
        device: &Device,
        person: &str,
    ) -> Result<Option<RuntimeUpdateState>, ErrorBody> {
        let unsaved = |why: rusqlite::Error| {
            eprintln!("enclos app: a runtime update's receipt could not be written: {why}");
            refusal(
                &of,
                ErrorCode::Internal,
                "The host could not record this update, so it did not start. Try again later.",
            )
        };
        let transaction = rusqlite::Transaction::new_unchecked(
            &store.db,
            rusqlite::TransactionBehavior::Immediate,
        )
        .map_err(unsaved)?;
        let name = self.update_asked(store, sandbox, &of, device, person)?;
        let running = self.update_runs(device, &of);
        if let Some(receipt) = store
            .update_receipt(person, &device.id, &of)
            .map_err(unsaved)?
        {
            if receipt.sandbox != name.as_str() || receipt.preview != preview {
                return Err(refusal(
                    &of,
                    ErrorCode::Conflict,
                    "This request was already used for another update.",
                ));
            }
            return Ok(Some(stands(of.clone(), of, &name, running, Some(receipt))));
        }
        let mut taken = Taken::new(self, &name, &of)?;
        let held = self
            .updates()
            .digest(preview, &device.id, person, name.as_str());
        store
            .add_update_receipt(person, &device.id, &of, name.as_str(), preview)
            .map_err(unsaved)?;
        let Some(digest) = held else {
            // Recorded too, so a lost answer is not told as unknown later.
            let progress = RuntimeUpdateProgress::only(
                UpdateState::Refused,
                Some(UpdateReason::PreviewExpired),
            );
            store
                .end_update_receipt(person, &device.id, &of, &progress)
                .and_then(|()| transaction.commit())
                .map_err(unsaved)?;
            return Ok(Some(RuntimeUpdateState {
                of: of.clone(),
                operation: of,
                sandbox: name.to_string(),
                progress,
            }));
        };
        // Before the receipt can be read: one with no result and not
        // running is told as unknown.
        taken.runs(device, &of);
        transaction.commit().map_err(unsaved)?;
        self.updates().used(preview);
        let state = |progress| {
            ToDevice::RuntimeUpdateState(RuntimeUpdateState {
                of: of.clone(),
                operation: of.clone(),
                sandbox: name.to_string(),
                progress,
            })
        };
        let (asked_by, asked_from) = (person, device.id.as_str());
        self.deliver_device(
            &device.id,
            state(RuntimeUpdateProgress::only(UpdateState::Running, None)),
        );
        let (hub, device, person) = (Arc::clone(self), device.clone(), person.to_owned());
        let by = authority::device_actor(&person, &device.id, Some(of.as_str()));
        let worker = (of.clone(), name.clone());
        let spawned = std::thread::Builder::new().spawn(move || {
            let (of, name) = worker;
            let log = |event: &str, why: Option<&str>| {
                if let Ok(store) = hub.store() {
                    let reason = match why {
                        Some(why) => format!("{name}: {why}"),
                        None => name.to_string(),
                    };
                    let _ = store.log(
                        Some(&device.id),
                        Some(&person),
                        &format!("runtime.update {event}"),
                        Some(&reason),
                    );
                }
            };
            log("started", None);
            let host = hub.provisioning.as_ref().expect("checked when asked");
            let (progress, why) = host.update(&name, &digest, &by);
            let kept = hub.store().and_then(|store| {
                store
                    .end_update_receipt(&person, &device.id, &of, &progress)
                    .map_err(|e| e.to_string())
            });
            if let Err(why) = kept {
                eprintln!(
                    "enclos app: how a runtime update ended could not be recorded, so a device that asks later is told it is unknown: {why}"
                );
            }
            log(
                match progress.state {
                    UpdateState::Finished => "finished",
                    UpdateState::Failed => "failed",
                    UpdateState::Cancelled => "cancelled",
                    UpdateState::Refused => "refused",
                    UpdateState::Running | UpdateState::Unknown => "ended, its result unknown",
                },
                why.as_deref(),
            );
            // Let go before answering: a next request may follow at once.
            drop(taken);
            hub.answer_updater(
                &device,
                &person,
                ToDevice::RuntimeUpdateState(RuntimeUpdateState {
                    of: of.clone(),
                    operation: of,
                    sandbox: name.to_string(),
                    progress,
                }),
            );
            if let Ok(listed) = host.sandboxes() {
                let sandboxes = listed.sandboxes;
                if let Some(host_person) =
                    hub.deliver_host_fitting(ToDevice::SandboxesList { sandboxes })
                {
                    hub.log_release_notes(&host_person, &listed.notes);
                }
            }
        });
        if let Err(why) = spawned {
            eprintln!("enclos app: no thread for a runtime update, which did not start: {why}");
            let progress =
                RuntimeUpdateProgress::only(UpdateState::Refused, Some(UpdateReason::NotStarted));
            store
                .end_update_receipt(asked_by, asked_from, &of, &progress)
                .map_err(unsaved)?;
            return Ok(Some(RuntimeUpdateState {
                of: of.clone(),
                operation: of,
                sandbox: name.to_string(),
                progress,
            }));
        }
        Ok(None)
    }

    /// Where the update `device` started with message `operation` stands.
    pub(super) fn update_status(
        &self,
        store: &Store,
        sandbox: &str,
        operation: MessageId,
        of: MessageId,
        device: &Device,
        person: &str,
    ) -> Result<RuntimeUpdateState, ErrorBody> {
        let name = self.update_asked(store, sandbox, &of, device, person)?;
        // Read first: an update that ends in between has its result in the
        // receipt before it stops running here.
        let running = self.update_runs(device, &operation);
        let receipt = store
            .update_receipt(person, &device.id, &operation)
            .unwrap_or_else(|e| {
                eprintln!("enclos app: a runtime update's receipt could not be read: {e}");
                None
            })
            .filter(|receipt| receipt.sandbox == name.as_str());
        Ok(stands(of, operation, &name, running, receipt))
    }

    /// Whether this bridge process runs the update `device` started with
    /// message `operation`.
    fn update_runs(&self, device: &Device, operation: &MessageId) -> bool {
        self.updates()
            .running
            .contains(&(device.id.clone(), operation.to_string()))
    }
}

/// What `receipt` says of `operation`: its result; running, when this
/// process runs it; else unknown, as without a receipt or with one that
/// cannot be read. Never that it did not start.
fn stands(
    of: MessageId,
    operation: MessageId,
    name: &SandboxName,
    running: bool,
    receipt: Option<Receipt>,
) -> RuntimeUpdateState {
    let now = super::super::store::now();
    let progress = match receipt {
        Some(receipt) if receipt.is_fresh(now) => match receipt.result {
            Some(result) => serde_json::from_str(&result).ok(),
            None if running => Some(RuntimeUpdateProgress::only(UpdateState::Running, None)),
            _ => None,
        },
        Some(receipt) if running && !receipt.is_fresh(now) => {
            Some(RuntimeUpdateProgress::only(UpdateState::Running, None))
        }
        _ => None,
    };
    RuntimeUpdateState {
        of,
        operation,
        sandbox: name.to_string(),
        progress: progress
            .unwrap_or_else(|| RuntimeUpdateProgress::only(UpdateState::Unknown, None)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn receipt_visibility_ends_at_thirty_days() {
        let receipt = Receipt {
            sandbox: "lab".into(),
            preview: "p-1".into(),
            result: None,
            at: 100,
        };
        let cutoff = receipt.at + 30 * 24 * 60 * 60;
        assert!(receipt.is_fresh(cutoff - 1));
        assert!(!receipt.is_fresh(cutoff));
        assert!(!receipt.is_fresh(cutoff + 1));
    }
}
