//! The agents' usage as their runtimes recorded it, for the host's person
//! (issue #366).
//!
//! A plugin reports the calls made in its runtime's gateway alone: Hermes's
//! board workers are processes of their own that it never sees, and
//! whether a talk in the sandbox runs its calls there is to verify (design
//! §14). `enclos usage` reads each agent's own records instead,
//! with the runtime's usage reader run in the sandbox. The bridge reads the
//! same, so that the app shows what the CLI does: once at a time, kept for
//! [`FRESH`], each sandbox's reader stopped past [`READ_LIMIT`], of the
//! running sandboxes only, so that opening a usage page starts no proxy the
//! user did not ask for. While one device's window reads, another's is
//! served the last read, or its plugins' reports, rather than wait.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use enclos_protocol::usage::{UsageTokens, UsageTotal};

use super::{Device, ErrorBody, ErrorCode, Hub, Link, MessageId, Store, ToDevice};
use crate::bridge::store::{AGENT_USAGE_DAYS, HourRow, RuntimeHours};
use crate::engine::{Fact, UsageView};
use crate::model::audit::Actor;

/// How long a read serves usage windows before the next one reads again.
const FRESH: Duration = Duration::from_secs(120);
/// How long one sandbox's reader may run before it is stopped.
const READ_LIMIT: Duration = Duration::from_secs(30);

/// The last read, when it was made, and whether one is under way.
#[derive(Default)]
pub(super) struct RuntimeUsage {
    state: Mutex<Reads>,
}

#[derive(Default)]
struct Reads {
    last: Option<(Instant, Arc<RuntimeHours>)>,
    reading: bool,
}

impl RuntimeUsage {
    #[cfg(test)]
    pub(super) fn seed(&self, view: &UsageView) {
        self.get(|| Some(runtime_hours(view)));
    }

    /// The last read while it is fresh; otherwise a new one, made by
    /// `read` without the lock held. While another caller reads, the last
    /// read, if any, at once. A read that fails gives the last one too.
    fn get(&self, read: impl FnOnce() -> Option<RuntimeHours>) -> Option<Arc<RuntimeHours>> {
        let last = {
            let mut state = self.state.lock().unwrap_or_else(crate::bridge::poisoned);
            let last = state.last.as_ref().map(|(at, h)| (*at, Arc::clone(h)));
            match &last {
                Some((at, hours)) if at.elapsed() < FRESH => return Some(Arc::clone(hours)),
                _ if state.reading => return last.map(|(_, h)| h),
                _ => state.reading = true,
            }
            last.map(|(_, h)| h)
        };
        // Cleared however the read ends, a panic included.
        struct Done<'a>(&'a Mutex<Reads>);
        impl Drop for Done<'_> {
            fn drop(&mut self) {
                if let Ok(mut state) = self.0.lock() {
                    state.reading = false;
                }
            }
        }
        let _done = Done(&self.state);
        match read() {
            Some(hours) => {
                let hours = Arc::new(hours);
                let mut state = self.state.lock().unwrap_or_else(crate::bridge::poisoned);
                state.last = Some((Instant::now(), Arc::clone(&hours)));
                Some(hours)
            }
            None => last,
        }
    }
}

/// What a usage view holds of each agent whose records list hours, by
/// hour, model and model provider. An agent the runtime has no records of
/// is read too, and used nothing; one whose records could not be read, or
/// whose reader lists no hours, is left out, and its plugin's reports
/// count for it.
pub(super) fn runtime_hours(view: &UsageView) -> RuntimeHours {
    let mut agents = BTreeSet::new();
    let mut hours = Vec::new();
    // The sandbox writes its records: an hour past the current one is
    // counted in the current one, so it neither reads as future usage
    // nor pushes a series' real points out.
    let this_hour = crate::bridge::store::now().div_euclid(3600);
    for sandbox in &view.sandboxes {
        let Fact::Known(listed) = &sandbox.agents else {
            continue;
        };
        for a in listed {
            let name = format!("{}/{}", sandbox.name, a.agent);
            match &a.usage {
                Fact::Known(records) => {
                    let Some(rows) = &records.hours else {
                        continue;
                    };
                    for h in rows {
                        let t = h.tokens;
                        hours.push(HourRow {
                            agent: name.clone(),
                            hour: h.at.div_euclid(3600).min(this_hour),
                            folded_from: h.folded_from.map(|at| at.div_euclid(3600).min(this_hour)),
                            model: h.model.clone().unwrap_or_default(),
                            model_provider: h.model_provider.clone().unwrap_or_default(),
                            counts: UsageTotal {
                                // A Hermes too old to count calls (no
                                // `api_call_count`) says none: the bridge's
                                // totals keep a count of calls, never an
                                // unknown one, as for a plugin's report
                                // that names none; its tokens still count.
                                calls: h.calls.unwrap_or(0),
                                tokens: UsageTokens {
                                    input: t.input,
                                    output: t.output,
                                    cache_read: t.cache_read,
                                    cache_write: t.cache_write,
                                    reasoning: t.reasoning,
                                },
                            },
                        });
                    }
                }
                Fact::Absent => {}
                Fact::CannotTell(_) | Fact::NotProvided => continue,
            }
            agents.insert(name);
        }
    }
    RuntimeHours { agents, hours }
}

impl Hub {
    /// What the runtimes of the running sandboxes recorded over the
    /// longest window a device asks for, read as `by`, or the last read
    /// while it is fresh: none when enclos's state cannot be read.
    pub(super) fn runtime_hours(&self, by: &Actor) -> Option<Arc<RuntimeHours>> {
        self.runtime_usage.get(|| {
            let since = crate::bridge::store::now() - AGENT_USAGE_DAYS * 86_400;
            let since = crate::model::Timestamp::from_second(since).ok()?;
            let engine = self.engine(crate::state::Wait::Background);
            match engine.usage_of_running(by, since, READ_LIMIT) {
                Ok(view) => Some(runtime_hours(&view)),
                Err(e) => {
                    eprintln!("enclos app: the runtimes' usage could not be read: {e}");
                    None
                }
            }
        })
    }
}

/// What a device asked of a usage window (`usage.get`), as it wrote it.
pub(super) struct Asked {
    pub since: u64,
    pub bucket: Option<u32>,
    pub offset: Option<i32>,
    pub sandbox: Option<String>,
    pub agent: Option<String>,
    pub cost: bool,
}

/// Answers a device's `usage.get`: a refusal for a window it may not ask,
/// else the report, read from the store and, for the host's person, from
/// the runtimes' own records.
pub(super) fn usage_get(
    hub: &Hub,
    store: &Store,
    link: &mut Link,
    device: &Device,
    person: &str,
    of: MessageId,
    asked: Asked,
) -> Result<(), String> {
    let Asked {
        since,
        bucket,
        offset,
        sandbox,
        agent,
        cost,
    } = asked;
    let since = i64::try_from(since).unwrap_or(i64::MAX);
    let max = enclos_protocol::usage::MAX_OFFSET;
    let offset = offset.unwrap_or(0);
    // A series of more buckets than it holds would leave the
    // window's start blank: refused, as a wrong bucket is.
    let now = crate::bridge::store::now();
    let refused = match bucket {
        Some(b) if !enclos_protocol::usage::BUCKETS.contains(&b) => {
            Some("A usage bucket is an hour (3600) or a day (86400).".to_owned())
        }
        Some(b)
            if (now - since.min(now)) / i64::from(b) + 1
                > i64::try_from(enclos_protocol::usage::MAX_POINTS).unwrap_or(i64::MAX) =>
        {
            Some(format!(
                "A usage series holds at most {} buckets: ask for days over a longer window.",
                enclos_protocol::usage::MAX_POINTS
            ))
        }
        _ if offset.abs() > max => {
            Some("A device's offset from UTC is at most 14 hours.".to_owned())
        }
        _ if agent.is_some() && sandbox.is_none() => {
            Some("A usage window of one agent names its sandbox too.".to_owned())
        }
        _ if [&sandbox, &agent].iter().any(|name| {
            name.as_deref()
                .is_some_and(|n| n.is_empty() || n.chars().count() > super::MAX_SCOPE_CHARS)
        }) =>
        {
            Some("A usage window names a sandbox or an agent of at most 128 characters.".to_owned())
        }
        _ => None,
    };
    let scope = match (sandbox.as_deref(), agent.as_deref()) {
        (Some(sandbox), Some(agent)) => crate::bridge::store::Scope::Agent { sandbox, agent },
        (Some(sandbox), None) => crate::bridge::store::Scope::Sandbox(sandbox),
        _ => crate::bridge::store::Scope::Host,
    };
    // The agents' calls outside app conversations are the
    // host's person's to see, as the host is.
    let outside = store.host_person().map_err(|e| e.to_string())?.as_deref() == Some(person);
    let read = match refused {
        Some(_) => Ok((Default::default(), Vec::new())),
        None => {
            // Read each time, so a price the user corrects
            // applies without a restart; the bundled list is
            // read once.
            let prices = crate::pricing::PriceList::load(&hub.layout.prices_file());
            if let Some(line) = super::prices_refusal_to_log(&prices.override_read) {
                eprintln!(
                    "enclos app: {} was not read ({line}): the bundled prices alone are used",
                    prices.override_file.display()
                );
            }
            // For the host's person, every call the agents'
            // runtimes recorded, as `enclos usage` shows them
            // (issue #366): board work too, which no plugin
            // reports.
            let runtime = match outside {
                true => hub.runtime_hours(&super::authority::device_actor(
                    person,
                    &device.id,
                    Some(&of.to_string()),
                )),
                false => None,
            };
            let ask = crate::bridge::store::WindowAsk {
                owner: Some(person),
                since,
                outside,
                series: bucket.map(|b| (b, offset)),
                scope,
                sum: scope != crate::bridge::store::Scope::Host,
            };
            if let Some(why) = runtime.as_ref().and_then(|r| r.window_refusal(&ask)) {
                link.send(ToDevice::Error(ErrorBody {
                    of: Some(of),
                    code: ErrorCode::OperationFailed,
                    message: why.into(),
                }))?;
                return Ok(());
            }
            store
                .usage_report_with(&ask, &prices.list, runtime.as_deref())
                .and_then(|window| {
                    let mut reporters = match outside {
                        true => store.outside_reporters()?,
                        false => Vec::new(),
                    };
                    // Read from its records: every call counted.
                    if let Some(runtime) = &runtime {
                        reporters.extend(runtime.agents.iter().cloned());
                    }
                    Ok((window, reporters))
                })
        }
    };
    match (refused, read) {
        (Some(why), _) => link.send(ToDevice::Error(ErrorBody {
            of: Some(of),
            code: ErrorCode::BadMessage,
            message: why,
        }))?,
        (None, Ok((window, reporters))) => {
            let crate::bridge::store::Window {
                mut agents,
                mut sandboxes,
                series,
                mut sum,
            } = window;
            // Costs, and the sandboxes' totals, to a device that
            // asks for them: its rows are the fewer for it. A
            // window of one sandbox or agent always has them.
            let costed = cost || scope != crate::bridge::store::Scope::Host;
            let cap = match (bucket, costed) {
                (Some(_), false) => enclos_protocol::usage::MAX_REPORT_AGENTS_WITH_SERIES,
                (None, false) => enclos_protocol::usage::MAX_REPORT_AGENTS,
                (Some(_), true) => enclos_protocol::usage::MAX_COSTED_AGENTS_WITH_SERIES,
                (None, true) => enclos_protocol::usage::MAX_COSTED_AGENTS,
            };
            if !costed {
                sandboxes.clear();
            }
            if agents.len() > cap {
                // The heaviest, then back in name order; a stable
                // sort keeps names in order among equals.
                agents.sort_by_key(|(_, total, _)| std::cmp::Reverse(total.tokens.total()));
                agents.truncate(cap);
                agents.sort_by(|a, b| a.0.cmp(&b.0));
            }
            let most = enclos_protocol::usage::MAX_REPORT_SANDBOXES;
            if sandboxes.len() > most {
                sandboxes.sort_by_key(|s| std::cmp::Reverse(s.total.tokens.total()));
                sandboxes.truncate(most);
                sandboxes.sort_by(|a, b| a.sandbox.cmp(&b.sandbox));
            }
            // The window holds at most this many buckets
            // (refused past them): the latest, should a clock
            // have moved.
            let cut = sum.len().saturating_sub(enclos_protocol::usage::MAX_POINTS);
            sum.drain(..cut);
            link.send(ToDevice::UsageReport {
                of,
                // The hour that holds `since`, where the sums start.
                since: u64::try_from(since.max(0) / 3600 * 3600).unwrap_or(0),
                agents: agents
                    .into_iter()
                    .map(|(agent, total, cost)| enclos_protocol::usage::AgentUsage {
                        // Its calls outside the app counted, as
                        // its plugin said it reports them.
                        outside: reporters.contains(&agent),
                        agent,
                        total,
                        cost: costed.then_some(cost),
                    })
                    .collect(),
                outside,
                bucket,
                series,
                sandboxes,
                sum,
            })?;
        }
        (None, Err(e)) => {
            eprintln!("enclos app: usage could not be read: {e}");
            link.send(ToDevice::Error(ErrorBody {
                of: Some(of),
                code: ErrorCode::Internal,
                message: "The bridge could not read usage.".into(),
            }))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::{AgentRecords, AgentUsage, HourUsage, PricesRead, SandboxUsage, Tokens};

    fn view(agents: Vec<AgentUsage>) -> UsageView {
        UsageView {
            since: crate::model::Timestamp::UNIX_EPOCH,
            sandboxes: vec![
                SandboxUsage {
                    name: "lab".parse().unwrap(),
                    runtime: Some("Hermes"),
                    agents: Fact::Known(agents),
                    total: None,
                },
                SandboxUsage {
                    name: "off".parse().unwrap(),
                    runtime: Some("Hermes"),
                    agents: Fact::CannotTell("not running".into()),
                    total: None,
                },
            ],
            total: Default::default(),
            prices: PricesRead {
                override_file: "prices.toml".into(),
                override_read: crate::pricing::OverrideRead::Absent,
            },
        }
    }

    fn known(agent: &str, hours: Option<Vec<HourUsage>>) -> AgentUsage {
        AgentUsage {
            agent: agent.into(),
            usage: Fact::Known(AgentRecords {
                models: Vec::new(),
                top: Vec::new(),
                hours,
            }),
        }
    }

    #[test]
    fn agents_whose_records_list_hours_or_that_have_none_are_read_and_the_others_left_to_plugins() {
        let hour = HourUsage {
            folded_from: None,
            at: 7200,
            model: Some("gpt".into()),
            model_provider: None,
            calls: Some(3),
            tokens: Tokens {
                input: Some(10),
                ..Tokens::default()
            },
        };
        let read = runtime_hours(&view(vec![
            known("engineer", Some(vec![hour])),
            // A reader that lists no hours (OpenClaw's).
            known("other", None),
            AgentUsage {
                agent: "new".into(),
                usage: Fact::Absent,
            },
            AgentUsage {
                agent: "broken".into(),
                usage: Fact::CannotTell("state.db: locked".into()),
            },
        ]));
        assert_eq!(
            read.agents.iter().map(String::as_str).collect::<Vec<_>>(),
            ["lab/engineer", "lab/new"]
        );
        assert_eq!(read.hours.len(), 1);
        let row = &read.hours[0];
        assert_eq!((row.agent.as_str(), row.hour), ("lab/engineer", 2));
        assert_eq!(
            (row.model.as_str(), row.model_provider.as_str()),
            ("gpt", "")
        );
        assert_eq!(row.counts.calls, 3);
        assert_eq!(row.counts.tokens.input, Some(10));
    }

    #[test]
    fn a_fresh_read_serves_again_and_a_failed_one_gives_the_last() {
        let usage = RuntimeUsage::default();
        let mut reads = 0;
        let first = usage.get(|| {
            reads += 1;
            Some(RuntimeHours::default())
        });
        assert!(first.is_some());
        let again = usage.get(|| {
            reads += 1;
            None
        });
        assert!(again.is_some());
        assert_eq!(reads, 1);
        // Stale: read again; failed, the last is given.
        let stale = || {
            usage.state.lock().unwrap().last = Some((
                Instant::now() - FRESH - Duration::from_secs(1),
                Arc::new(RuntimeHours::default()),
            ))
        };
        stale();
        assert!(usage.get(|| None).is_some());
        assert!(RuntimeUsage::default().get(|| None).is_none());
        // While a read is under way, another caller is not held up: it
        // gets the last read without reading.
        stale();
        let inner = usage.get(|| {
            let during = usage.get(|| panic!("a second read while one runs"));
            assert!(during.is_some());
            None
        });
        assert!(inner.is_some());
        assert!(!usage.state.lock().unwrap().reading);
    }
}
