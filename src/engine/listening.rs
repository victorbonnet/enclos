//! What in a sandbox listens beyond loopback, and ending it (ADR 0084).
//!
//! Where a sandbox's sessions share the host's network, nothing holds a
//! listener to loopback (ADR 0028), so the host's network reaches what a
//! member binds on another address. `status` names those members; the
//! sandbox's proxy looks for them while it runs and ends each one. That is
//! detection with a delay, not enforcement: a listener serves the network
//! from its bind until the next look.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use super::Engine;
use super::status::printable;
use crate::error::{Error, Result};
use crate::lifecycle::listeners::tcp_listeners_of;
use crate::lifecycle::look::Look;
use crate::lifecycle::process::{Signal, Signalled, is_same, signal_process};
use crate::model::audit::Actor;
use crate::model::sandbox::{BackendKind, SandboxName};
use crate::model::session::{ProcessRef, SessionKind, SessionRecord};

/// How long the proxy waits between two looks. A listener beyond loopback
/// serves the network for at most about this long, plus the look itself.
pub(super) const LOOK_EVERY: Duration = Duration::from_secs(5);

/// A member listening where the host's network can reach it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct NetworkHolder {
    pub at: ProcessRef,
    /// Whether enclos may signal it (`members::Found::sure`).
    pub sure: bool,
    /// Its command, as the sandbox names it: escape it before showing it.
    pub command: String,
    /// Each address once: `*:8000` for every address (`0.0.0.0` or `[::]`),
    /// or the address it names.
    pub addresses: BTreeSet<String>,
}

/// Members of the `running` sessions that run in the sandbox (the proxy runs
/// outside it) listening beyond loopback, by pid. A member is given only
/// while it is still the process `look` listed, checked after the look at
/// its sockets, so a pid reused meanwhile is not.
pub(super) fn network_holders(
    look: &Look,
    running: &[SessionRecord],
) -> std::result::Result<Vec<NetworkHolder>, String> {
    let mut members: BTreeMap<u32, NetworkHolder> = BTreeMap::new();
    for session in running.iter().filter(|s| s.kind != SessionKind::Proxy) {
        for found in look.members(session) {
            let member = found.member;
            let holder = members.entry(member.pid).or_insert(NetworkHolder {
                at: ProcessRef {
                    pid: member.pid,
                    started: member.started,
                },
                sure: false,
                command: member.command,
                addresses: BTreeSet::new(),
            });
            holder.sure |= found.sure;
        }
    }
    let pids: Vec<u32> = members.keys().copied().collect();
    for (pid, addr) in tcp_listeners_of(&pids).map_err(|e| e.to_string())? {
        // A v4-mapped address is the IPv4 one (`::ffff:127.0.0.1`).
        let ip = addr.ip().to_canonical();
        if ip.is_loopback() {
            continue;
        }
        let address = match ip.is_unspecified() {
            true => format!("*:{}", addr.port()),
            false => addr.to_string(),
        };
        let Some(holder) = members.get_mut(&pid) else {
            return Err(format!(
                "a look answered for pid {pid}, which was not asked"
            ));
        };
        holder.addresses.insert(address);
    }
    let mut holders = Vec::new();
    for holder in members.into_values() {
        if holder.addresses.is_empty() {
            continue;
        }
        // Gone, or another process now: not the member's listener.
        if is_same(&holder.at).map_err(|e| e.to_string())? {
            holders.push(holder);
        }
    }
    Ok(holders)
}

/// What became of one member found listening beyond loopback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkListenerEnded {
    pub pid: u32,
    /// Its command, escaped: the sandbox names it.
    pub command: String,
    pub addresses: Vec<String>,
    /// Why it was not ended, when it was not.
    pub left: Option<String>,
}

impl NetworkListenerEnded {
    /// `ended pid N command listening on …`, or `left …` with why.
    pub fn describe(&self) -> String {
        let what = format!(
            "pid {} {} listening on {}",
            self.pid,
            self.command,
            self.addresses.join(", ")
        );
        match &self.left {
            None => format!("ended {what}"),
            Some(why) => format!("left {what}: {why}"),
        }
    }
}

fn describe(ended: &[NetworkListenerEnded]) -> String {
    ended
        .iter()
        .map(NetworkListenerEnded::describe)
        .collect::<Vec<_>>()
        .join("; ")
}

/// The members left running that the audit log already holds, so that each
/// is recorded once and not at every look.
#[derive(Debug, Default)]
pub struct Told(Vec<ProcessRef>);

impl Engine {
    /// Whether the host's network reaches what listens in a sandbox of
    /// `backend`: its sessions share the host's network, with no network
    /// namespace of their own (ADR 0039).
    pub(super) fn shares_the_hosts_network(&self, backend: BackendKind) -> bool {
        self.holder_of(backend).is_none()
    }

    /// One look: ends (KILL) each member of the sandbox's running sessions
    /// that listens beyond loopback, then records what it did in the audit
    /// log as `listener end`. Nothing is looked at while no session but the
    /// proxy is open, and nothing is recorded when nothing was found.
    ///
    /// The signal goes first: a state lock held by another command, or a
    /// damaged audit log, delays or loses the record and not the end of the
    /// listener. A member enclos cannot prove is the session's is never
    /// signalled (design §8); it is recorded once, as `told` remembers, and
    /// the entry is then a failed one.
    pub fn end_network_listeners(
        &self,
        by: &Actor,
        name: &SandboxName,
        told: &mut Told,
    ) -> Result<Vec<NetworkListenerEnded>> {
        let mut open = self.state.sessions(name, true)?;
        open.retain(|s| s.kind != SessionKind::Proxy);
        if open.is_empty() {
            told.0.clear();
            return Ok(Vec::new());
        }
        let look = self.look_open(name, &open)?;
        let running: Vec<_> = open
            .iter()
            .map(|s| look.marked(s))
            .filter(|s| !look.is_gone(s))
            .collect();
        let holders = network_holders(&look, &running).map_err(|what| Error::Session { what })?;
        told.0.retain(|t| holders.iter().any(|h| h.at == *t));
        let fresh: Vec<_> = holders
            .into_iter()
            .filter(|h| !told.0.contains(&h.at))
            .collect();
        let ended: Vec<_> = fresh
            .into_iter()
            .map(|holder| {
                let left = match holder.sure {
                    false => {
                        Some("not signalled: enclos cannot prove it is the session's".to_owned())
                    }
                    true => match signal_process(&holder.at, Signal::Kill) {
                        Ok(Signalled::Sent | Signalled::Gone) => None,
                        Ok(Signalled::NotLeader) => Some("not signalled".to_owned()),
                        Ok(Signalled::Failed(why)) => {
                            Some(format!("could not be signalled: {why}"))
                        }
                        Err(e) => Some(format!("could not be signalled: {e}")),
                    },
                };
                if left.is_some() {
                    told.0.push(holder.at.clone());
                }
                NetworkListenerEnded {
                    pid: holder.at.pid,
                    command: printable(&holder.command),
                    addresses: holder.addresses.into_iter().collect(),
                    left,
                }
            })
            .collect();
        if ended.is_empty() {
            return Ok(ended);
        }
        // Ended only by a signal, which ends the process.
        let never = AtomicBool::new(false);
        let recorded = self.write_in_background(
            &never,
            by,
            "listener end",
            Some(name.to_string()),
            |ended: &Vec<NetworkListenerEnded>| describe(ended),
            |_lock| match ended.iter().any(|e| e.left.is_some()) {
                false => Ok(ended.clone()),
                true => Err(Error::Session {
                    what: describe(&ended),
                }),
            },
        );
        match recorded {
            Ok(_) => Ok(ended),
            // The entry is written, as a failed one, when a member was left.
            Err(Error::Session { .. }) => Ok(ended),
            Err(e) => {
                eprintln!(
                    "enclos proxy: sandbox {name}: {}, which the audit log does not hold: {e}",
                    describe(&ended)
                );
                Err(e)
            }
        }
    }
}
