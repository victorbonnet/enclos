//! What a runtime is working on, looked at before enclos restarts it on its
//! own or for a routine change, so that a running task is not cut (ADR 0097).

use std::io::Write;
use std::time::{Duration, Instant};

use enclos_protocol::task::{Activity, Doing};

use super::Engine;
use super::session::spoken;
use super::status::bridge_activity;
use crate::error::{Error, Result};
use crate::model::sandbox::SandboxName;

/// How long a settings restart waits for running work to end.
pub(super) const SETTINGS_WAIT: Duration = Duration::from_secs(2 * 60 * 60);
/// How long it waits while enclos cannot tell what runs: longer than a
/// bridge takes to start again.
pub(super) const UNKNOWN_WAIT: Duration = Duration::from_secs(10 * 60);
/// How long a policy change approved from the phone waits.
pub(super) const POLICY_WAIT: Duration = Duration::from_secs(60 * 60);
/// How long `agent add` and `agent import` wait.
const COMMAND_WAIT: Duration = Duration::from_secs(30 * 60);
/// How long a bridge that starts takes to hear what every agent is doing.
const BRIDGE_HEARS: Duration = Duration::from_secs(30);
const LOOK_EVERY: Duration = Duration::from_secs(2);

/// What a sandbox's runtime is doing, as far as enclos can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Work {
    Idle,
    /// This host never ran an app bridge, which is what reports the work.
    NotReported,
    Busy(Vec<AtWork>),
    /// It could not be read, and why: never taken for idle.
    Unknown(String),
}

/// One agent at work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AtWork {
    /// `<sandbox>/<agent>`.
    pub agent: String,
    /// `answering` or `routine`, when it does either.
    pub kinds: Vec<&'static str>,
    /// Its running tasks, by id, with the title when the bridge has it.
    pub tasks: Vec<(String, Option<String>)>,
}

impl AtWork {
    fn say(&self, titles: bool) -> String {
        let tasks = self.tasks.iter().map(|(id, title)| match title {
            Some(title) if titles => format!("task {id}: {title}"),
            _ => format!("task {id}"),
        });
        let doing: Vec<String> = self
            .kinds
            .iter()
            .map(ToString::to_string)
            .chain(tasks)
            .collect();
        format!("{} ({})", self.agent, doing.join(", "))
    }
}

impl Work {
    /// Whether a restart now cuts nothing enclos can see.
    pub fn lets_restart(&self) -> bool {
        matches!(self, Work::Idle | Work::NotReported)
    }

    /// For the person: agents, and tasks by title.
    pub fn told(&self) -> String {
        self.say(true)
    }

    /// For the audit log, which holds no task's text: agents and task ids.
    pub fn recorded(&self) -> String {
        self.say(false)
    }

    fn say(&self, titles: bool) -> String {
        match self {
            Work::Idle => "no running work".to_owned(),
            Work::NotReported => {
                "running work not known, as this host has no app bridge to report it".to_owned()
            }
            Work::Busy(agents) => {
                let agents: Vec<String> = agents.iter().map(|a| a.say(titles)).collect();
                format!("running work: {}", agents.join("; "))
            }
            Work::Unknown(why) => format!("running work that cannot be read ({why})"),
        }
    }
}

/// What a command that restarts a runtime does with its running work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum OnWork {
    WaitUpTo(Duration),
    /// `--restart-now`.
    Cut,
}

impl Default for OnWork {
    fn default() -> Self {
        OnWork::WaitUpTo(COMMAND_WAIT)
    }
}

/// How long a settings restart has been held back, from the first look that
/// held it.
#[derive(Debug, Default)]
pub(super) struct Hold {
    since: Option<Instant>,
}

/// What to do with a settings restart now.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Gate {
    /// Restart; the text, for the audit log, says what the wait came to.
    Restart(Option<String>),
    /// Hold it back; the text, for the log, says for what.
    Hold(String),
}

impl Hold {
    /// `narrows`: the change may take an access away, so it never waits.
    pub(super) fn gate(&mut self, work: &Work, narrows: bool, now: Instant) -> Gate {
        if narrows {
            return Gate::Restart(match work.lets_restart() {
                true => None,
                false => Some(format!(
                    "at once, as the change may take an access away, with {}",
                    work.recorded()
                )),
            });
        }
        let bound = match work {
            Work::Idle | Work::NotReported => {
                let waited = self
                    .since
                    .map(|since| format!("after waiting {}", waited(now.duration_since(since))));
                return Gate::Restart(match (work, waited) {
                    (Work::NotReported, None) => Some(work.recorded()),
                    (_, waited) => waited,
                });
            }
            Work::Busy(_) => SETTINGS_WAIT,
            Work::Unknown(_) => UNKNOWN_WAIT,
        };
        let since = *self.since.get_or_insert(now);
        match now.duration_since(since) >= bound {
            true => Gate::Restart(Some(format!(
                "after waiting {}, the most it waits, with {}",
                waited(now.duration_since(since)),
                work.recorded()
            ))),
            false => Gate::Hold(work.recorded()),
        }
    }

    pub(super) fn forget(&mut self) {
        self.since = None;
    }
}

/// A wait in whole minutes once it lasted one.
pub(super) fn waited(time: Duration) -> String {
    let seconds = time.as_secs();
    spoken(Duration::from_secs(match seconds {
        s if s >= 60 => s - s % 60,
        s => s,
    }))
}

impl Engine {
    /// The same engine, whose `agent add` and `agent import` restart the
    /// runtime at once, cutting its running work (`--restart-now`).
    pub fn restarting_now(mut self, now: bool) -> Engine {
        if now {
            self.on_work = OnWork::Cut;
        }
        self
    }

    #[cfg(test)]
    pub(crate) fn wait_for_work_up_to(&mut self, limit: Duration) {
        self.on_work = OnWork::WaitUpTo(limit);
    }

    /// The agents of `name` that are doing something, as the bridge says.
    pub(super) fn at_work(
        &self,
        name: &SandboxName,
    ) -> std::result::Result<Vec<(String, Activity)>, String> {
        let (activity, unreadable) = bridge_activity(&self.layout.app_store());
        if let Some(why) = unreadable {
            return Err(why);
        }
        let prefix = format!("{name}/");
        let mut agents: Vec<(String, Activity)> = activity
            .into_iter()
            .filter(|(agent, a)| agent.starts_with(&prefix) && !a.kinds().is_empty())
            .collect();
        agents.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(agents)
    }

    /// What `name`'s runtime is doing now. Only its agents connected to the
    /// app report it (ADR 0068), so idle means none of those is at work.
    pub fn work_now(&self, name: &SandboxName) -> Work {
        let store = self.layout.app_store();
        match store.try_exists() {
            Ok(false) => return Work::NotReported,
            Ok(true) => {}
            Err(e) => return Work::Unknown(e.to_string()),
        }
        match crate::bridge::store::bridge_runs(&store) {
            Ok(true) => {}
            Ok(false) => {
                return Work::Unknown("the app bridge, which reports it, does not run".to_owned());
            }
            Err(e) => return Work::Unknown(e.to_string()),
        }
        let agents = match self.at_work(name) {
            Ok(agents) if agents.is_empty() => {
                return match crate::bridge::store::bridge_started_within(&store, BRIDGE_HEARS) {
                    Ok(false) => Work::Idle,
                    Ok(true) => Work::Unknown(
                        "the app bridge, which reports it, has just started".to_owned(),
                    ),
                    Err(e) => Work::Unknown(e.to_string()),
                };
            }
            Ok(agents) => agents,
            Err(why) => return Work::Unknown(why),
        };
        // Only words the message: a title that cannot be read is left out.
        let titles = crate::bridge::store::Store::read_task_titles(&store, name.as_str())
            .unwrap_or_default();
        Work::Busy(
            agents
                .into_iter()
                .map(|(agent, activity)| AtWork {
                    agent,
                    kinds: activity
                        .kinds()
                        .into_iter()
                        .filter(|k| *k != "task")
                        .collect(),
                    tasks: activity
                        .doing
                        .into_iter()
                        .filter_map(|d| match d {
                            Doing::Task { task } => {
                                let title = titles.get(&task).cloned();
                                Some((task, title))
                            }
                            _ => None,
                        })
                        .collect(),
                })
                .collect(),
        )
    }

    /// What a command that restarts `name`'s runtime would do with its
    /// running work, for the question it asks first; `None` when it sees
    /// none.
    pub(super) fn work_on_restart(&self, name: &SandboxName) -> Option<String> {
        let work = self.work_now(name);
        if work.lets_restart() {
            return None;
        }
        Some(match self.on_work {
            OnWork::Cut => format!("and cuts its {}", work.told()),
            OnWork::WaitUpTo(limit) => format!(
                "after waiting up to {} for its {} (--restart-now does not wait)",
                waited(limit),
                work.told()
            ),
        })
    }

    /// When a command that starts to wait now gives up.
    pub(super) fn work_deadline(&self) -> Instant {
        match self.on_work {
            OnWork::WaitUpTo(limit) => Instant::now() + limit,
            OnWork::Cut => Instant::now(),
        }
    }

    /// Waits until `name`'s runtime can be restarted without cutting work
    /// enclos sees, saying so once on stderr; fails at `deadline`. Returns at
    /// once with `--restart-now`.
    pub(super) fn wait_for_work(&self, name: &SandboxName, deadline: Instant) -> Result<()> {
        if self.on_work == OnWork::Cut {
            return Ok(());
        }
        let mut said = None;
        loop {
            let work = self.work_now(name);
            if work.lets_restart() {
                return Ok(());
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Err(Error::Session {
                    what: format!(
                        "sandbox {name} still has {}, which restarting its runtime would cut",
                        work.told()
                    ),
                });
            }
            if said.as_ref() != Some(&work) {
                // Never fails the command, as `eprintln!` would on a closed
                // stderr.
                let _ = writeln!(
                    std::io::stderr(),
                    "enclos: waiting up to {} for sandbox {name}: it has {}. --restart-now restarts its runtime without waiting.",
                    waited(left),
                    work.told()
                );
                said = Some(work);
            }
            std::thread::sleep(LOOK_EVERY.min(left));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn busy() -> Work {
        Work::Busy(vec![AtWork {
            agent: "lab/engineer".into(),
            kinds: vec!["answering"],
            tasks: vec![("t_1".into(), Some("Fix the login".into()))],
        }])
    }

    #[test]
    fn a_settings_restart_waits_for_work_up_to_its_bound() {
        let (mut hold, t) = (Hold::default(), Instant::now());
        let Gate::Hold(why) = hold.gate(&busy(), false, t) else {
            panic!("not held")
        };
        assert!(why.contains("lab/engineer (answering, task t_1)"), "{why}");
        assert!(!why.contains("login"), "{why}");
        let last = t + SETTINGS_WAIT - Duration::from_secs(1);
        assert!(matches!(hold.gate(&busy(), false, last), Gate::Hold(_)));
        let Gate::Restart(Some(why)) = hold.gate(&busy(), false, t + SETTINGS_WAIT) else {
            panic!("held past its bound")
        };
        assert!(why.contains("120 minutes") && why.contains("t_1"), "{why}");
    }

    #[test]
    fn a_settings_restart_goes_ahead_once_the_work_ends() {
        let (mut hold, t) = (Hold::default(), Instant::now());
        assert!(matches!(hold.gate(&busy(), false, t), Gate::Hold(_)));
        assert_eq!(
            hold.gate(&Work::Idle, false, t + Duration::from_secs(185)),
            Gate::Restart(Some("after waiting 3 minutes".into()))
        );
        assert_eq!(
            Hold::default().gate(&Work::Idle, false, t),
            Gate::Restart(None)
        );
    }

    #[test]
    fn work_that_cannot_be_read_is_waited_for_less_and_never_taken_for_idle() {
        let unknown = Work::Unknown("no bridge".into());
        let (mut hold, t) = (Hold::default(), Instant::now());
        assert!(matches!(hold.gate(&unknown, false, t), Gate::Hold(_)));
        let Gate::Restart(Some(why)) = hold.gate(&unknown, false, t + UNKNOWN_WAIT) else {
            panic!("held past its bound")
        };
        assert!(why.contains("cannot be read (no bridge)"), "{why}");
        assert!(!unknown.lets_restart());
        // A host with no bridge at all restarts as before, and says it could
        // not look.
        let Gate::Restart(Some(why)) = Hold::default().gate(&Work::NotReported, false, t) else {
            panic!("held")
        };
        assert!(why.contains("not known"), "{why}");
    }

    #[test]
    fn a_change_that_may_take_an_access_away_never_waits() {
        let Gate::Restart(Some(why)) = Hold::default().gate(&busy(), true, Instant::now()) else {
            panic!("held")
        };
        assert!(why.contains("at once") && why.contains("t_1"), "{why}");
    }
}
