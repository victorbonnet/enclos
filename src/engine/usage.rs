//! `enclos usage` (issue #282, design §11, Usage): what each agent used of
//! its model providers, as its runtime recorded it.
//!
//! The record is the same for every runtime. Each runtime adapter supplies
//! a command that reads the runtime's own records inside the sandbox and
//! writes them as a usage report (format 1, below); enclos runs it as an
//! exec session and reads the report on the host, bounded, as it reads
//! anything the sandbox wrote (ADR 0023). A field the runtime does not
//! count is `null` (not provided), never 0.
//!
//! The numbers come from inside the sandbox, which the agent can change:
//! usage is advisory, for finding an agent that uses a lot, not an
//! account of what a provider bills.

use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize, Serializer};

use super::Engine;
use super::import::opened_path;
use super::status::{Fact, printable};
use crate::error::{Error, Result};
use crate::ids::new_id;
use crate::model::Timestamp;
use crate::model::audit::Actor;
use crate::model::runtime::RuntimeKind;
use crate::model::sandbox::{SandboxName, SandboxState};
use crate::pricing::{Counts, OverrideRead, PriceList, UsageCost};
use crate::runtime::{RuntimeAgentName, adapter};

/// The usage report's format, which every adapter's command writes.
pub const REPORT_FORMAT: u32 = 1;
/// The most bytes of a report enclos reads.
const MAX_REPORT_BYTES: u64 = 1 << 20;
/// The most models listed for one agent, and native chats in its top list.
const MAX_MODELS: usize = 50;
const MAX_TOP: usize = 5;
/// The most hours listed for one agent (the reader's `MAX_HOURS`).
const MAX_HOURS: usize = 2000;

/// Token counts, each `None` when the runtime does not count it. `input`
/// is input not read from or written to the provider's cache.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tokens {
    #[serde(default)]
    pub input: Option<u64>,
    #[serde(default)]
    pub output: Option<u64>,
    #[serde(default)]
    pub cache_read: Option<u64>,
    #[serde(default)]
    pub cache_write: Option<u64>,
    #[serde(default)]
    pub reasoning: Option<u64>,
}

impl Tokens {
    /// What the model was sent: input, cache reads and cache writes.
    pub fn prompt(&self) -> u64 {
        [self.input, self.cache_read, self.cache_write]
            .into_iter()
            .flatten()
            .fold(0, u64::saturating_add)
    }

    /// Every token sent or received. Reasoning tokens are a part of
    /// output, as providers count them, so they are not added again.
    pub fn total(&self) -> u64 {
        self.prompt().saturating_add(self.output.unwrap_or(0))
    }

    /// The sum of both: a count either keeps is kept, one neither keeps
    /// stays `None`.
    pub fn plus(self, other: Tokens) -> Tokens {
        let sum = |a: Option<u64>, b: Option<u64>| match (a, b) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
        };
        Tokens {
            input: sum(self.input, other.input),
            output: sum(self.output, other.output),
            cache_read: sum(self.cache_read, other.cache_read),
            cache_write: sum(self.cache_write, other.cache_write),
            reasoning: sum(self.reasoning, other.reasoning),
        }
    }

    /// The counts a price applies to: reasoning is part of output.
    pub fn counts(&self) -> Counts {
        Counts {
            input: self.input,
            output: self.output,
            cache_read: self.cache_read,
            cache_write: self.cache_write,
        }
    }

    /// The share of the prompt read from the cache, when the runtime
    /// counts both input and cache reads and something was sent: without
    /// input, the share would leave out what was not cached.
    pub fn cache_hit(&self) -> Option<f64> {
        self.input?;
        let read = self.cache_read?;
        let prompt = self.prompt();
        if prompt == 0 {
            return None;
        }
        Some(read as f64 / prompt as f64)
    }
}

/// How a cost was arrived at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CostKind {
    /// What the provider reported.
    Actual,
    /// Worked out by the runtime from its price list.
    Estimated,
    /// Covered by a subscription: tokens still count against its limits.
    Included,
    Unknown,
    /// Native chats of more than one kind.
    Mixed,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct Cost {
    /// In US dollars, when the runtime knows it.
    pub usd: Option<f64>,
    pub kind: CostKind,
}

/// The counts a usage report names: native chats, requests, then each kind
/// of token.
pub const COUNTS: [&str; 7] = [
    "chats",
    "calls",
    "input",
    "output",
    "cache_read",
    "cache_write",
    "reasoning",
];

/// What one agent used with one model, through one model provider.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ModelUsage {
    pub model: Option<String>,
    /// The model provider that served it, as the runtime names it; none
    /// when the runtime does not say.
    pub model_provider: Option<String>,
    /// The native chats that used it.
    pub chats: u64,
    /// Requests to the provider.
    pub calls: Option<u64>,
    pub tokens: Tokens,
    /// What the runtime says it cost.
    pub cost: Cost,
    /// What enclos estimates it cost, from its price list (issue #343).
    pub estimate: UsageCost,
    /// The counts (of [`COUNTS`]) that only some of the runtime's records
    /// held: each is at least what is shown.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub incomplete: Vec<&'static str>,
}

impl ModelUsage {
    /// Tokens per request, which grows with the context: when the runtime
    /// counts requests, input and output, all of them.
    pub fn per_call(&self) -> Option<u64> {
        if self.tokens.input.is_none()
            || self.tokens.output.is_none()
            || ["calls", "input", "output"]
                .iter()
                .any(|c| self.incomplete.contains(c))
        {
            return None;
        }
        self.calls
            .filter(|&c| c > 0)
            .map(|c| self.tokens.total() / c)
    }

    /// Whether `count` (of [`COUNTS`]) is at least what is shown.
    pub fn at_least(&self, count: &str) -> bool {
        self.incomplete.contains(&count)
    }
}

/// One of an agent's native chats that used the most.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ChatUsage {
    pub chat: Option<String>,
    /// Where it came from, in the runtime's words (Hermes: `enclos` for the
    /// app's channel, `cli`, `cron`, ...).
    pub source: Option<String>,
    pub title: Option<String>,
    pub started_at: Option<Timestamp>,
    pub model: Option<String>,
    pub calls: Option<u64>,
    pub tokens: Tokens,
}

/// What an agent used in the native chats last active in one hour, or a
/// sum of folded hours. A chat counts whole at its last activity (issue #366).
#[derive(Debug, Clone, PartialEq)]
pub struct HourUsage {
    /// The hour's start, Unix seconds. A folded row uses the latest hour it covers.
    pub at: i64,
    /// Earliest possible hour in a folded row, in Unix seconds.
    pub folded_from: Option<i64>,
    /// None when the reader folded the row or did not know the model.
    pub model: Option<String>,
    pub model_provider: Option<String>,
    pub calls: Option<u64>,
    pub tokens: Tokens,
}

/// What an agent's runtime recorded.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentRecords {
    pub models: Vec<ModelUsage>,
    /// Its native chats that used the most tokens, most first.
    pub top: Vec<ChatUsage>,
    /// The same usage by hour, for the app's bridge: none from a reader
    /// that does not list hours. Not part of `enclos usage`'s output.
    #[serde(skip)]
    pub hours: Option<Vec<HourUsage>>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AgentUsage {
    pub agent: String,
    /// Absent: the runtime has no records for it, as for an agent never used.
    pub usage: Fact<AgentRecords>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SandboxUsage {
    #[serde(serialize_with = "as_text")]
    pub name: SandboxName,
    pub runtime: Option<&'static str>,
    /// Absent: no runtime is installed. Not provided: its adapter reads no
    /// usage.
    pub agents: Fact<Vec<AgentUsage>>,
    /// What its agents whose usage is known used, summed; none when no
    /// agent's is.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<Total>,
}

/// What some agents used, summed: a sandbox's, or the host's.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Total {
    /// Requests, of the models whose runtime counts them.
    pub calls: Option<u64>,
    pub tokens: Tokens,
    /// What enclos estimates it cost.
    pub estimate: UsageCost,
}

impl Total {
    fn add_model(&mut self, m: &ModelUsage) {
        self.calls = match (self.calls, m.calls) {
            (None, None) => None,
            (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
        };
        self.tokens = self.tokens.plus(m.tokens);
        self.estimate = self.estimate.plus(m.estimate);
    }

    fn plus(self, other: Total) -> Total {
        Total {
            calls: match (self.calls, other.calls) {
                (None, None) => None,
                (a, b) => Some(a.unwrap_or(0).saturating_add(b.unwrap_or(0))),
            },
            tokens: self.tokens.plus(other.tokens),
            estimate: self.estimate.plus(other.estimate),
        }
    }
}

/// The price list the estimates come from: whether the user's override
/// file was read.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PricesRead {
    pub override_file: PathBuf,
    pub override_read: OverrideRead,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct UsageView {
    /// Native chats active since then are counted, each whole.
    pub since: Timestamp,
    pub sandboxes: Vec<SandboxUsage>,
    /// Every sandbox's total, summed.
    pub total: Total,
    pub prices: PricesRead,
}

fn as_text<S: Serializer>(
    value: &impl std::fmt::Display,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    s.collect_str(value)
}

impl Engine {
    /// What each agent of one sandbox, or of every running one, used of its
    /// model providers in native chats active since `since`. Named, a sandbox
    /// is read whatever its state, as `exec` would run in it; listed with
    /// the others, a sandbox that is not running is left unread, so that
    /// reading usage starts no proxy the user did not ask for.
    pub fn usage(
        &self,
        by: &Actor,
        only: Option<&SandboxName>,
        since: Timestamp,
    ) -> Result<UsageView> {
        self.usage_read(by, only, since, None)
    }

    /// [`Engine::usage`] of every running sandbox, for the app's bridge
    /// (issue #366): each sandbox's reader is stopped past `limit`, and
    /// that sandbox is "cannot tell", so a reader that does not end holds
    /// no device up; and a signal the bridge receives meanwhile ends it
    /// once the reader is stopped, as it would have without the read.
    pub fn usage_of_running(
        &self,
        by: &Actor,
        since: Timestamp,
        limit: std::time::Duration,
    ) -> Result<UsageView> {
        self.usage_read(by, None, since, Some(limit))
    }

    fn usage_read(
        &self,
        by: &Actor,
        only: Option<&SandboxName>,
        since: Timestamp,
        limit: Option<std::time::Duration>,
    ) -> Result<UsageView> {
        let records = match only {
            Some(name) => vec![self.state.get(name)?.ok_or_else(|| Error::NoSuchSandbox {
                name: name.to_string(),
            })?],
            None => self.state.list()?,
        };
        let mut sandboxes = Vec::new();
        for record in records {
            let name = record.name.clone();
            let runtime = record.runtime;
            let agents = match runtime {
                None => Fact::Absent,
                Some(_) if only.is_none() && record.state != SandboxState::Running => {
                    Fact::CannotTell(format!(
                        "not running; `enclos usage {name}` reads it, starting its proxy"
                    ))
                }
                Some(kind) => match self.sandbox_usage(by, &name, kind, since, limit) {
                    Ok(agents) => agents,
                    Err(e) if only.is_none() => Fact::CannotTell(e.to_string()),
                    Err(e) => return Err(e),
                },
            };
            sandboxes.push(SandboxUsage {
                name,
                runtime: runtime.map(RuntimeKind::display_name),
                agents,
                total: None,
            });
        }
        let loaded = PriceList::load(&self.prices_path());
        let total = priced(&mut sandboxes, &loaded.list);
        Ok(UsageView {
            since,
            sandboxes,
            total,
            prices: PricesRead {
                override_file: loaded.override_file,
                override_read: loaded.override_read,
            },
        })
    }

    /// The user's price list, which overrides the bundled one (issue #343).
    pub fn prices_path(&self) -> PathBuf {
        self.layout.prices_file()
    }

    fn sandbox_usage(
        &self,
        by: &Actor,
        name: &SandboxName,
        kind: RuntimeKind,
        since: Timestamp,
        limit: Option<std::time::Duration>,
    ) -> Result<Fact<Vec<AgentUsage>>> {
        let runtime = adapter(kind);
        let home = self.sandbox_home(name);
        let mut agents: Vec<RuntimeAgentName> = runtime
            .builtin_agent()
            .map(|b| b.runtime_name())
            .into_iter()
            .collect();
        match runtime.agents_in(&home) {
            Ok(found) => agents.extend(found),
            Err(why) => return Ok(Fact::CannotTell(why.to_string())),
        }
        let id = new_id().map_err(|e| Error::Session {
            what: format!("cannot name the usage report: {e}"),
        })?;
        let report = home.join(format!(".enclos-usage-{id}.json"));
        let Some(command) = runtime.usage(&agents, since.as_second(), &report) else {
            return Ok(Fact::NotProvided);
        };
        let _remove = Removed(report.clone());
        let ended = match limit {
            None => self.run_exec_in_sandbox(by, name, command, "usage session")?,
            Some(limit) => {
                let deadline = std::time::Instant::now() + limit;
                let (ended, stopped) = self.run_exec_in_sandbox_then_signalled(
                    by,
                    name,
                    command,
                    "usage session",
                    deadline,
                )?;
                if stopped {
                    return Ok(Fact::CannotTell(format!(
                        "{}'s usage reader did not end within {} and was stopped",
                        kind.display_name(),
                        super::session::spoken(limit)
                    )));
                }
                ended
            }
        };
        if ended.exit != 0 {
            let how = match ended.signal {
                Some(signal) => format!("was ended by signal {signal}"),
                None => format!("exited with {}", ended.exit),
            };
            return Ok(Fact::CannotTell(format!(
                "{}'s usage reader {how}",
                kind.display_name()
            )));
        }
        Ok(
            match read_report(&report, &home).and_then(|t| parse(&t, &agents)) {
                Ok(Parsed::Agents(agents)) => Fact::Known(agents),
                Ok(Parsed::Unread(why)) => Fact::CannotTell(format!(
                    "{}'s usage reader could not read: {why}",
                    kind.display_name()
                )),
                Err(why) => Fact::CannotTell(format!("the usage report {why}")),
            },
        )
    }
}

/// Sets each model's estimate from `list`, and each sandbox's total, and
/// returns the host's.
fn priced(sandboxes: &mut [SandboxUsage], list: &PriceList) -> Total {
    let mut host = Total::default();
    for s in sandboxes {
        let Fact::Known(agents) = &mut s.agents else {
            continue;
        };
        let mut total = None::<Total>;
        for a in agents {
            let Fact::Known(records) = &mut a.usage else {
                continue;
            };
            let sum = total.get_or_insert_default();
            for m in &mut records.models {
                m.estimate = list.cost(
                    m.model_provider.as_deref(),
                    m.model.as_deref(),
                    m.tokens.counts(),
                );
                sum.add_model(m);
            }
        }
        if let Some(total) = total {
            host = host.plus(total);
        }
        s.total = total;
    }
    host
}

/// Removes the report once read, or when the read failed.
pub(super) struct Removed(pub(super) PathBuf);

impl Drop for Removed {
    fn drop(&mut self) {
        match std::fs::remove_file(&self.0) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("enclos: remove {}: {e}", self.0.display()),
        }
    }
}

/// The report's text: a plain file in the sandbox home, not a link, of at
/// most `MAX_REPORT_BYTES`.
pub(super) fn read_report(path: &Path, home: &Path) -> std::result::Result<String, String> {
    let flags = (rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits();
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags as i32)
        .open(path)
        .map_err(|e| format!("cannot be opened: {e}"))?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let home = home.canonicalize().map_err(|e| e.to_string())?;
    // One name only: a hard link the sandbox made to another file would
    // have the host read that file, and its path could be either name.
    if !meta.is_file()
        || std::os::unix::fs::MetadataExt::nlink(&meta) != 1
        || !opened_path(&file).is_ok_and(|p| p.starts_with(&home))
    {
        return Err("is not a plain file in the sandbox home".into());
    }
    let mut text = String::new();
    file.take(MAX_REPORT_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot be read: {e}"))?;
    if text.len() as u64 > MAX_REPORT_BYTES {
        return Err(format!("is larger than {MAX_REPORT_BYTES} bytes"));
    }
    Ok(text)
}

// Format 1, as an adapter's command writes it.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    format: u32,
    agents: Vec<ReportAgent>,
    /// Why the reader could not read at all.
    #[serde(default)]
    error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportAgent {
    agent: String,
    /// False: the runtime has no records for the agent.
    #[serde(default)]
    found: Option<bool>,
    /// Why its records could not be read.
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    models: Vec<ReportModel>,
    #[serde(default)]
    top: Vec<ReportChat>,
    /// Absent from a reader that does not list hours.
    #[serde(default)]
    hours: Option<Vec<ReportHour>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportHour {
    at: i64,
    model: Option<String>,
    #[serde(default)]
    model_provider: Option<String>,
    /// A sum with no model attribution, produced to fit the row or byte limit.
    #[serde(default)]
    folded: bool,
    #[serde(default)]
    folded_from: Option<i64>,
    calls: Option<u64>,
    tokens: Tokens,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportModel {
    model: Option<String>,
    /// The model provider that served it, as the runtime names it.
    #[serde(default)]
    model_provider: Option<String>,
    chats: u64,
    calls: Option<u64>,
    tokens: Tokens,
    cost: ReportCost,
    #[serde(default)]
    incomplete: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportCost {
    usd: Option<f64>,
    kind: CostKind,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportChat {
    chat: Option<String>,
    source: Option<String>,
    title: Option<String>,
    started_at: Option<f64>,
    model: Option<String>,
    calls: Option<u64>,
    tokens: Tokens,
}

/// What a report says: each agent's usage, or why the reader could not
/// read at all.
enum Parsed {
    Agents(Vec<AgentUsage>),
    Unread(String),
}

#[cfg(test)]
pub(crate) fn parse_usage_fixture(text: &str, names: &[&str]) -> Vec<AgentUsage> {
    let names = names
        .iter()
        .map(|name| RuntimeAgentName::new(name).unwrap())
        .collect::<Vec<_>>();
    match parse(text, &names) {
        Ok(Parsed::Agents(agents)) => agents,
        _ => panic!("expected a valid fixture with agents"),
    }
}

/// The report, checked: format 1, each agent asked for at most once and
/// nothing else, lists within their bounds, costs finite and not negative,
/// and every text the sandbox wrote made printable.
fn parse(text: &str, asked: &[RuntimeAgentName]) -> std::result::Result<Parsed, String> {
    let report: Report = serde_json::from_str(text).map_err(|e| format!("is not valid: {e}"))?;
    if report.format != REPORT_FORMAT {
        return Err(format!("has format {}, not {REPORT_FORMAT}", report.format));
    }
    if let Some(why) = report.error {
        return Ok(Parsed::Unread(printable(&why)));
    }
    let mut seen = Vec::new();
    let mut agents = Vec::new();
    for a in report.agents {
        let Some(name) = asked.iter().find(|n| n.as_str() == a.agent) else {
            return Err("names an agent enclos did not ask for".into());
        };
        if seen.contains(&name) {
            return Err(format!("names agent {name} twice"));
        }
        seen.push(name);
        if a.models.len() > MAX_MODELS
            || a.top.len() > MAX_TOP
            || a.hours.as_ref().is_some_and(|h| h.len() > MAX_HOURS)
        {
            return Err(format!("lists too much for agent {name}"));
        }
        let usage = match (a.error, a.found) {
            (Some(why), _) => Fact::CannotTell(printable(&why)),
            (None, Some(false)) => Fact::Absent,
            (None, _) => Fact::Known(AgentRecords {
                models: a
                    .models
                    .into_iter()
                    .map(model)
                    .collect::<std::result::Result<_, _>>()?,
                top: a
                    .top
                    .into_iter()
                    .map(chat)
                    .collect::<std::result::Result<_, _>>()?,
                hours: a
                    .hours
                    .map(|h| h.into_iter().map(hour).collect())
                    .transpose()?,
            }),
        };
        agents.push(AgentUsage {
            agent: name.to_string(),
            usage,
        });
    }
    // An agent asked for and left out: the reader said nothing of it.
    for name in asked.iter().filter(|n| !seen.contains(n)) {
        agents.push(AgentUsage {
            agent: name.to_string(),
            usage: Fact::CannotTell("the runtime's usage reader left it out".into()),
        });
    }
    Ok(Parsed::Agents(agents))
}

fn shown(text: Option<String>) -> Option<String> {
    text.map(|t| printable(&t))
}

fn model(m: ReportModel) -> std::result::Result<ModelUsage, String> {
    if m.cost.usd.is_some_and(|usd| !usd.is_finite() || usd < 0.0) {
        return Err("has a cost that is not a sum of money".into());
    }
    let mut incomplete = Vec::new();
    for name in &m.incomplete {
        let Some(count) = COUNTS.iter().find(|c| *c == name) else {
            return Err("names a count it does not have".into());
        };
        if !incomplete.contains(count) {
            incomplete.push(*count);
        }
    }
    Ok(ModelUsage {
        model: shown(m.model),
        model_provider: shown(m.model_provider),
        chats: m.chats,
        calls: m.calls,
        tokens: m.tokens,
        cost: Cost {
            usd: m.cost.usd,
            kind: m.cost.kind,
        },
        // Set once the whole view is read ([`priced`]).
        estimate: UsageCost::default(),
        incomplete,
    })
}

fn hour(h: ReportHour) -> std::result::Result<HourUsage, String> {
    if h.folded && (h.model.is_some() || h.model_provider.is_some()) {
        return Err("names a model or provider in a folded hour".into());
    }
    if h.at < 0 || h.at % 3600 != 0 {
        return Err("has an hour that does not start on the hour".into());
    }
    if Timestamp::from_second(h.at).is_err() {
        return Err("has an hour out of range".into());
    }
    if let Some(from) = h.folded_from
        && (!h.folded || from < 0 || from > h.at || from % 3600 != 0)
    {
        return Err("has an invalid folded hour start".into());
    }
    Ok(HourUsage {
        at: h.at,
        // Without a recorded start, assume the widest possible span.
        folded_from: h.folded.then(|| h.folded_from.unwrap_or(0)),
        model: shown(h.model),
        model_provider: shown(h.model_provider),
        calls: h.calls,
        tokens: h.tokens,
    })
}

fn chat(s: ReportChat) -> std::result::Result<ChatUsage, String> {
    let started_at = match s.started_at {
        None => None,
        Some(t) if t.is_finite() => Some(
            Timestamp::from_second(t as i64)
                .map_err(|_| "has a start time out of range".to_owned())?,
        ),
        Some(_) => return Err("has a start time that is not a time".into()),
    };
    Ok(ChatUsage {
        chat: shown(s.chat),
        source: shown(s.source),
        title: shown(s.title),
        started_at,
        model: shown(s.model),
        calls: s.calls,
        tokens: s.tokens,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<RuntimeAgentName> {
        list.iter()
            .map(|n| RuntimeAgentName::new(n).unwrap())
            .collect()
    }

    fn agents(text: &str, asked: &[&str]) -> Vec<AgentUsage> {
        match parse(text, &names(asked)).unwrap() {
            Parsed::Agents(agents) => agents,
            Parsed::Unread(why) => panic!("unread: {why}"),
        }
    }

    fn refused(text: &str) -> String {
        match parse(text, &names(&["default"])) {
            Err(why) => why,
            Ok(_) => panic!("taken: {text}"),
        }
    }

    const REPORT: &str = r#"{"format": 1, "agents": [
        {"agent": "default", "found": true, "models": [
            {"model": "gpt-6.1-sol", "chats": 1, "calls": 26,
             "tokens": {"input": 83087, "output": 6084, "cache_read": 762752, "cache_write": 0, "reasoning": null},
             "cost": {"usd": 0.0, "kind": "included"}}],
         "top": [{"chat": "s1", "source": "enclos", "title": "Weather\u001b[31m", "started_at": 1763164800.5,
                  "model": "gpt-6.1-sol", "calls": 26,
                  "tokens": {"input": 83087, "output": 6084, "cache_read": 762752, "cache_write": 0, "reasoning": null}}]},
        {"agent": "scout", "found": false, "models": [], "top": []}
    ]}"#;

    /// One model row, with `fields` spliced in.
    fn model_row(fields: &str) -> String {
        format!(
            r#"{{"model":"m","chats":1,"calls":1,"tokens":{{"input":1}},"cost":{{"usd":null,"kind":"unknown"}}{fields}}}"#
        )
    }

    fn with_models(rows: &[String]) -> String {
        format!(
            r#"{{"format":1,"agents":[{{"agent":"default","found":true,"models":[{}],"top":[]}}]}}"#,
            rows.join(",")
        )
    }

    #[test]
    fn a_readers_hours_are_kept_for_the_bridge_and_one_off_the_hour_is_refused() {
        let text = r#"{"format":1,"agents":[{"agent":"default","found":true,"models":[],"top":[],
            "hours":[{"at":7200,"model":"gpt","model_provider":"openai","calls":3,"tokens":{"input":10}},
                     {"at":10800,"model":null,"folded":true,"calls":7,"tokens":{"input":27}},
                     {"at":14400,"model":null,"calls":null,"tokens":{}}]}]}"#;
        let Fact::Known(records) = &agents(text, &["default"])[0].usage else {
            panic!("not known");
        };
        let hours = records.hours.as_ref().unwrap();
        assert_eq!(hours.len(), 3);
        assert_eq!(
            (hours[0].at, hours[0].model.as_deref(), hours[0].calls),
            (7200, Some("gpt"), Some(3))
        );
        assert_eq!(hours[0].model_provider.as_deref(), Some("openai"));
        assert_eq!(hours[1].model, None);
        assert_eq!(hours[1].folded_from, Some(0));
        assert_eq!(hours[1].calls, Some(7));
        assert_eq!(hours[1].tokens.input, Some(27));
        assert_eq!(hours[2].model, None);
        assert_eq!(hours[2].folded_from, None);
        for invalid in [-3600, 7201, 14400] {
            let invalid_span = text.replace(
                "\"folded\":true",
                &format!("\"folded\":true,\"folded_from\":{invalid}"),
            );
            assert!(refused(&invalid_span).contains("invalid folded hour start"));
        }
        let attributed = text.replace("\"model\":null,\"folded\"", "\"model\":\"gpt\",\"folded\"");
        assert!(refused(&attributed).contains("in a folded hour"));
        // A reader that lists no hours: none, which the bridge does not use.
        let Fact::Known(records) = &agents(REPORT, &["default", "scout"])[0].usage else {
            panic!("not known");
        };
        assert_eq!(records.hours, None);
        // An hour that does not start on the hour.
        let off = text.replace("\"at\":7200", "\"at\":7201");
        assert!(refused(&off).contains("on the hour"));
    }

    #[test]
    fn a_report_becomes_each_agents_usage_with_what_the_runtime_does_not_count_left_unknown() {
        let agents = agents(REPORT, &["default", "scout", "writer"]);
        assert_eq!(agents.len(), 3);
        let Fact::Known(records) = &agents[0].usage else {
            panic!("{agents:?}")
        };
        let m = &records.models[0];
        assert_eq!(m.tokens.reasoning, None);
        assert_eq!(m.tokens.prompt(), 83087 + 762752);
        assert_eq!(m.tokens.total(), 83087 + 762752 + 6084);
        assert_eq!(m.per_call(), Some((83087 + 762752 + 6084) / 26));
        let hit = m.tokens.cache_hit().unwrap();
        assert!((hit - 762752.0 / 845839.0).abs() < 1e-9, "{hit}");
        assert_eq!(m.cost.kind, CostKind::Included);
        // Text the sandbox wrote is shown escaped.
        assert_eq!(records.top[0].title.as_deref(), Some("Weather\\u{1b}[31m"));
        assert_eq!(
            records.top[0].started_at,
            Some(Timestamp::from_second(1763164800).unwrap())
        );
        assert_eq!(agents[1].usage, Fact::Absent);
        assert!(matches!(agents[2].usage, Fact::CannotTell(_)));
    }

    /// The OpenClaw reader's report, as `usage.test.mjs` checks the reader
    /// writes it, is taken whole (#348).
    #[test]
    fn the_openclaw_readers_report_is_taken() {
        let agents = agents(
            include_str!("../runtime/openclaw/usage-report.json"),
            &["main", "scout", "writer"],
        );
        let Fact::Known(main) = &agents[0].usage else {
            panic!("{agents:?}")
        };
        assert_eq!(main.models.len(), 2);
        assert_eq!(main.models[0].model_provider.as_deref(), Some("anthropic"));
        assert_eq!(main.models[0].tokens.reasoning, None);
        assert_eq!(main.models[0].cost.kind, CostKind::Estimated);
        assert_eq!(main.models[1].cost.kind, CostKind::Unknown);
        assert_eq!(main.top.len(), 2);
        assert!(
            matches!(&agents[1].usage, Fact::CannotTell(why) if why.contains("INVALID_REQUEST"))
        );
        let Fact::Known(writer) = &agents[2].usage else {
            panic!("{agents:?}")
        };
        assert_eq!(writer.models[0].cost.kind, CostKind::Mixed);
        assert_eq!(
            writer.models[0].incomplete,
            ["calls", "input", "output", "cache_read", "cache_write"]
        );
    }

    #[test]
    fn a_report_naming_an_agent_not_asked_for_is_refused() {
        let other = REPORT.replace("\"scout\"", "\"intruder\"");
        let why = parse(&other, &names(&["default", "scout"])).err().unwrap();
        assert!(why.contains("did not ask for"), "{why}");
    }

    #[test]
    fn a_report_naming_an_agent_twice_is_refused() {
        let twice = r#"{"format":1,"agents":[{"agent":"default","found":false},{"agent":"default","found":false}]}"#;
        assert!(refused(twice).contains("twice"));
    }

    #[test]
    fn a_report_in_another_format_or_with_a_field_it_does_not_have_is_refused() {
        assert!(refused(r#"{"format":2,"agents":[]}"#).contains("format 2"));
        let why = refused(r#"{"format":1,"agents":[],"more":1}"#);
        assert!(why.contains("unknown field"), "{why}");
    }

    #[test]
    fn a_cost_that_is_not_a_sum_of_money_is_refused() {
        let negative = with_models(&[r#"{"model":null,"chats":1,"calls":null,"tokens":{},"cost":{"usd":-1.0,"kind":"actual"}}"#.into()]);
        assert!(refused(&negative).contains("sum of money"));
    }

    #[test]
    fn a_report_listing_more_than_it_may_is_refused() {
        let models: Vec<String> = (0..=MAX_MODELS).map(|_| model_row("")).collect();
        assert!(refused(&with_models(&models)).contains("too much"));
        let chat = r#"{"chat":"c","source":null,"title":null,"started_at":null,"model":null,"calls":1,"tokens":{}}"#;
        let top = [chat; MAX_TOP + 1].join(",");
        let text = format!(
            r#"{{"format":1,"agents":[{{"agent":"default","found":true,"models":[],"top":[{top}]}}]}}"#
        );
        assert!(refused(&text).contains("too much"));
        let models: Vec<String> = (0..MAX_MODELS).map(|_| model_row("")).collect();
        assert!(parse(&with_models(&models), &names(&["default"])).is_ok());
    }

    #[test]
    fn an_agents_read_error_and_a_readers_own_error_say_why() {
        let error = r#"{"format":1,"agents":[{"agent":"default","error":"state.db: locked"}]}"#;
        assert_eq!(
            agents(error, &["default"])[0].usage,
            Fact::CannotTell("state.db: locked".into())
        );
        let whole = r#"{"format":1,"agents":[],"error":"Traceback\u001b[2J"}"#;
        match parse(whole, &names(&["default"])).unwrap() {
            Parsed::Unread(why) => assert_eq!(why, "Traceback\\u{1b}[2J"),
            Parsed::Agents(a) => panic!("{a:?}"),
        }
    }

    #[test]
    fn a_count_some_records_lacked_is_at_least_what_is_shown_and_its_derived_columns_are_not_given()
    {
        let row = model_row(r#","incomplete":["input","calls","input"]"#);
        let agents = agents(&with_models(&[row]), &["default"]);
        let Fact::Known(records) = &agents[0].usage else {
            panic!("{agents:?}")
        };
        let m = &records.models[0];
        assert_eq!(m.incomplete, ["input", "calls"]);
        assert!(m.at_least("input") && !m.at_least("output"));
        assert_eq!(m.per_call(), None);
        // A runtime that counts chats among those it lists says so.
        let row = model_row(r#","incomplete":["chats"]"#);
        let listed = super::tests::agents(&with_models(&[row]), &["default"]);
        let Fact::Known(records) = &listed[0].usage else {
            panic!("{listed:?}")
        };
        assert!(records.models[0].at_least("chats") && !records.models[0].at_least("calls"));
        let unknown = model_row(r#","incomplete":["joules"]"#);
        assert!(refused(&with_models(&[unknown])).contains("does not have"));
    }

    #[test]
    fn an_empty_prompt_has_no_cache_share() {
        let tokens = Tokens {
            input: Some(0),
            cache_read: Some(0),
            ..Tokens::default()
        };
        assert_eq!(tokens.cache_hit(), None);
    }

    #[test]
    fn without_input_neither_the_cache_share_nor_tokens_per_call_is_given() {
        let tokens = Tokens {
            cache_read: Some(90),
            cache_write: Some(10),
            output: Some(5),
            ..Tokens::default()
        };
        assert_eq!(tokens.cache_hit(), None);
        let m = ModelUsage {
            model: None,
            model_provider: None,
            chats: 1,
            calls: Some(2),
            tokens,
            cost: Cost {
                usd: None,
                kind: CostKind::Unknown,
            },
            estimate: UsageCost::default(),
            incomplete: Vec::new(),
        };
        assert_eq!(m.per_call(), None);
        assert_eq!(Tokens::default().cache_hit(), None);
    }

    #[test]
    fn a_start_time_out_of_range_is_refused_not_dropped() {
        let chat = r#"{"chat":"c","source":null,"title":null,"started_at":1e300,"model":null,"calls":1,"tokens":{}}"#;
        let text = format!(
            r#"{{"format":1,"agents":[{{"agent":"default","found":true,"models":[],"top":[{chat}]}}]}}"#
        );
        assert!(refused(&text).contains("out of range"));
    }

    fn home() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("home");
        std::fs::create_dir(&home).unwrap();
        (dir, home)
    }

    #[test]
    fn a_report_is_read_whole_up_to_its_bound() {
        let (_dir, home) = home();
        let at = home.join("report.json");
        std::fs::write(&at, vec![b' '; MAX_REPORT_BYTES as usize]).unwrap();
        assert_eq!(
            read_report(&at, &home).unwrap().len() as u64,
            MAX_REPORT_BYTES
        );
        std::fs::write(&at, vec![b' '; MAX_REPORT_BYTES as usize + 1]).unwrap();
        assert!(read_report(&at, &home).unwrap_err().contains("larger than"));
    }

    #[test]
    fn a_report_that_is_a_link_or_not_a_plain_file_in_the_home_is_not_read() {
        let (dir, home) = home();
        let outside = dir.path().join("secret.json");
        std::fs::write(&outside, "{}").unwrap();
        // A link the sandbox put in the report's place.
        let link = home.join("link.json");
        std::os::unix::fs::symlink(&outside, &link).unwrap();
        assert!(
            read_report(&link, &home)
                .unwrap_err()
                .contains("cannot be opened")
        );
        // A second name for a file elsewhere.
        let hard = home.join("hard.json");
        std::fs::hard_link(&outside, &hard).unwrap();
        assert!(
            read_report(&hard, &home)
                .unwrap_err()
                .contains("not a plain file")
        );
        // A folder, and a FIFO, which must not hold the read up.
        let folder = home.join("folder.json");
        std::fs::create_dir(&folder).unwrap();
        assert!(
            read_report(&folder, &home)
                .unwrap_err()
                .contains("not a plain file")
        );
        let fifo = home.join("fifo.json");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        assert!(
            read_report(&fifo, &home)
                .unwrap_err()
                .contains("not a plain file")
        );
        // A plain file outside the home.
        assert!(
            read_report(&outside, &home)
                .unwrap_err()
                .contains("not a plain file in the sandbox home")
        );
    }

    #[test]
    fn a_known_read_is_json_with_counts_not_kept_as_null() {
        let agents = agents(REPORT, &["default", "scout"]);
        let mut sandboxes = vec![SandboxUsage {
            name: "lab".parse().unwrap(),
            runtime: Some("Hermes"),
            agents: Fact::Known(agents),
            total: None,
        }];
        let total = priced(&mut sandboxes, &PriceList::bundled());
        let view = UsageView {
            since: Timestamp::from_second(0).unwrap(),
            sandboxes,
            total,
            prices: PricesRead {
                override_file: PathBuf::from("/c/prices.toml"),
                override_read: OverrideRead::Absent,
            },
        };
        let json = serde_json::to_value(&view).unwrap();
        assert_eq!(json["prices"]["override_read"], "absent");
        assert_eq!(json["total"]["tokens"]["input"], 83087);
        let sandbox = &json["sandboxes"][0];
        assert_eq!(sandbox["name"], "lab");
        let model = &sandbox["agents"]["known"][0]["usage"]["known"]["models"][0];
        assert_eq!(model["tokens"]["reasoning"], serde_json::Value::Null);
        assert_eq!(model["tokens"]["input"], 83087);
        assert_eq!(model["cost"]["kind"], "included");
        assert!(model.get("incomplete").is_none());
        assert_eq!(sandbox["agents"]["known"][1]["usage"], "absent");
    }

    fn records(models: Vec<(Option<&str>, Option<&str>, u64)>) -> AgentRecords {
        AgentRecords {
            models: models
                .into_iter()
                .map(|(model_provider, model, input)| ModelUsage {
                    model: model.map(str::to_owned),
                    model_provider: model_provider.map(str::to_owned),
                    chats: 1,
                    calls: Some(2),
                    tokens: Tokens {
                        input: Some(input),
                        output: Some(0),
                        ..Tokens::default()
                    },
                    cost: Cost {
                        usd: None,
                        kind: CostKind::Unknown,
                    },
                    estimate: UsageCost::default(),
                    incomplete: Vec::new(),
                })
                .collect(),
            top: Vec::new(),
            hours: None,
        }
    }

    #[test]
    fn each_model_is_priced_by_its_provider_and_sandboxes_and_the_host_sum_them() {
        let known = |name: &str, models| AgentUsage {
            agent: name.into(),
            usage: Fact::Known(records(models)),
        };
        let mut sandboxes = vec![
            SandboxUsage {
                name: "lab".parse().unwrap(),
                runtime: Some("Hermes"),
                agents: Fact::Known(vec![
                    known(
                        "default",
                        vec![
                            (Some("anthropic"), Some("claude-opus-5-5"), 1_000_000),
                            (Some("openai-codex"), Some("gpt-5.5"), 500),
                        ],
                    ),
                    known("scout", vec![(Some("nous"), Some("hermes-9"), 70)]),
                    AgentUsage {
                        agent: "idle".into(),
                        usage: Fact::Absent,
                    },
                ]),
                total: None,
            },
            SandboxUsage {
                name: "spare".parse().unwrap(),
                runtime: Some("Hermes"),
                agents: Fact::CannotTell("not running".into()),
                total: None,
            },
        ];
        let list = PriceList::bundled();
        let host = priced(&mut sandboxes, &list);
        let Fact::Known(agents) = &sandboxes[0].agents else {
            panic!()
        };
        let Fact::Known(default) = &agents[0].usage else {
            panic!()
        };
        let opus = list.cost(
            Some("anthropic"),
            Some("claude-opus-5-5"),
            default.models[0].tokens.counts(),
        );
        assert!(opus.usd_micros > 0);
        assert_eq!(default.models[0].estimate, opus);
        assert_eq!(default.models[1].estimate.included, 500);
        let lab = sandboxes[0].total.unwrap();
        assert_eq!(lab.estimate.usd_micros, opus.usd_micros);
        assert_eq!((lab.estimate.included, lab.estimate.unpriced), (500, 70));
        assert_eq!(lab.tokens.input, Some(1_000_570));
        assert_eq!(lab.calls, Some(6));
        // A sandbox whose usage is not known has no total.
        assert_eq!(sandboxes[1].total, None);
        assert_eq!(host, lab);
    }
}
