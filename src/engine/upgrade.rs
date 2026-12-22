//! What runs when `enclos init` is about to upgrade `state.db`. Programs of
//! the earlier enclos cannot use the upgraded database: proxies then refuse
//! every connection until they end (`outgrown`), and what `enclos launch`
//! would record of the agents' work is lost. So an upgrade under them is
//! made only when the user asks for it knowing what runs.

use std::os::unix::net::UnixStream;

use super::Engine;
use super::service::Unit;
use crate::error::{Error, Result};
use crate::model::sandbox::SandboxName;
use crate::service::{LABEL_PREFIX, RunState, ServiceLabel};
use crate::state::Migration;

/// What of this install runs as its database is about to be upgraded.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunningAtUpgrade {
    /// The services, the proxies last: what waits for a proxy ends first.
    pub services: Vec<ServiceLabel>,
    /// Programs no service runs, one description each.
    pub others: Vec<String>,
    /// The sandboxes with a service that runs.
    pub sandboxes: Vec<String>,
    /// The command that starts the bridge again, when its service runs.
    pub bridge: Option<String>,
    /// Why it cannot be told whether more runs.
    pub unsure: Option<String>,
}

impl RunningAtUpgrade {
    fn is_empty(&self) -> bool {
        *self == RunningAtUpgrade::default()
    }

    /// Each thing that runs, one line each.
    pub fn lines(&self) -> Vec<String> {
        let services = self.services.iter().map(ToString::to_string);
        let unsure = self
            .unsure
            .iter()
            .map(|why| format!("perhaps others: enclos cannot tell what services run ({why})"));
        services
            .chain(self.others.iter().cloned())
            .chain(unsure)
            .collect()
    }

    /// The commands that put what ran on this enclos, once the database is
    /// upgraded: `restart` for sandboxes that still run, `start` for those
    /// stopped first.
    pub fn afterwards(&self, verb: &str) -> Vec<String> {
        let sandboxes = (!self.sandboxes.is_empty())
            .then(|| format!("enclos sandbox {verb} {}", self.sandboxes.join(" ")));
        sandboxes.into_iter().chain(self.bridge.clone()).collect()
    }
}

impl Engine {
    /// What runs, when `init` would upgrade an existing database, with the
    /// upgrade; none when it would not, or nothing does.
    pub(super) fn running_at_upgrade(&self) -> Result<Option<(Migration, RunningAtUpgrade)>> {
        // One that cannot be read is `migrate`'s to refuse.
        let Ok(schema) = self.state.schema() else {
            return Ok(None);
        };
        if schema.from == 0 || schema.from >= schema.to {
            return Ok(None);
        }
        let mut running = RunningAtUpgrade::default();
        let prefix = format!("{LABEL_PREFIX}{}.", self.layout.install_id()?);
        match self.services.installed(&prefix) {
            Err(e) => running.unsure = Some(e.to_string()),
            Ok(labels) => {
                if labels.is_empty() {
                    running.unsure = self.services.can_list().err().map(|e| e.to_string());
                }
                // One whose state cannot be told may run.
                running.services = labels;
                running
                    .services
                    .retain(|l| !matches!(self.services.run_state(l), Ok(RunState::Stopped)));
            }
        }
        running
            .services
            .sort_by_key(|l| (l.service() == Unit::Proxy.as_str(), l.clone()));
        let bridge = self.bridge_label()?;
        for label in running.services.iter().filter(|l| **l != bridge) {
            let sandbox = label
                .as_str()
                .strip_prefix(&prefix)
                .and_then(|rest| rest.split('.').next());
            if let Some(name) = sandbox
                && !running.sandboxes.iter().any(|s| s == name)
            {
                running.sandboxes.push(name.to_owned());
            }
        }
        if running.services.contains(&bridge) {
            running.bridge = Some(self.bridge_start_command());
        } else {
            match self.bridge_running() {
                Ok(Some(said)) => running.others.push(said),
                Ok(None) => {}
                // Held with nothing readable in it, or not to be opened or
                // locked: a bridge may run.
                Err(e) => running.others.push(format!(
                    "perhaps a bridge: enclos cannot tell whether one runs ({e})"
                )),
            }
        }
        for name in self.proxies_answering() {
            if !running.services.contains(&self.label(&name, Unit::Proxy)?) {
                running.others.push(format!(
                    "the proxy of sandbox {name}, which an open session uses"
                ));
            }
        }
        Ok((!running.is_empty()).then_some((schema, running)))
    }

    /// The sandboxes whose proxy answers now, whoever started it: read from
    /// their folders, as the database cannot be read before its upgrade.
    fn proxies_answering(&self) -> Vec<SandboxName> {
        let Ok(entries) = std::fs::read_dir(self.layout.sandboxes_dir()) else {
            return Vec::new();
        };
        let mut names: Vec<SandboxName> = entries
            .flatten()
            .filter_map(|e| e.file_name().to_str()?.parse().ok())
            .filter(|name: &SandboxName| {
                UnixStream::connect(self.layout.proxy_socket(name.as_str())).is_ok()
            })
            .collect();
        names.sort_by(|a, b| a.as_str().cmp(b.as_str()));
        names
    }

    /// The refusal to upgrade under `running`, with both ways to go on.
    pub(super) fn upgrade_refused(&self, schema: Migration, running: &RunningAtUpgrade) -> Error {
        let mut first = Vec::new();
        if !running.services.is_empty() {
            first.push(format!(
                "  {}",
                self.services.stop_command(&running.services)
            ));
        }
        if !running.others.is_empty() {
            first.push("  (and end the sessions or the bridge in your terminals)".to_owned());
        }
        first.push("  enclos init".to_owned());
        first.extend(running.afterwards("start").iter().map(|c| format!("  {c}")));
        Error::UpgradeWhileRunning {
            from: schema.from,
            to: schema.to,
            running: running
                .lines()
                .iter()
                .map(|l| format!("  {l}"))
                .collect::<Vec<_>>()
                .join("\n"),
            first: first.join("\n"),
        }
    }
}
