//! `enclos runtime`: install a runtime in a sandbox, and set up its bot on
//! a messaging channel. Logging it in is the runtime's own command, through
//! `enclos connect` (ADR 0024).

use std::io::{IsTerminal, Write};
use std::os::fd::AsFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::str::FromStr;
use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::json;

use super::output;
use enclos::engine::{
    ChannelRequest, ChannelSet, Engine, RunningWork, ServicesAfter, Setting, UpdateEnd,
};
use enclos::error::{Result, exit};
use enclos::layout::Layout;
use enclos::model::agent::AgentName;
use enclos::model::audit::Actor;
use enclos::model::channel::{Channel, ChannelUser};
use enclos::model::count;
use enclos::model::plan::{Confirm, Planned};
use enclos::model::runtime::{RuntimeKind, RuntimeVersion};
use enclos::model::sandbox::SandboxName;

#[derive(Args)]
pub struct RuntimeArgs {
    #[command(subcommand)]
    verb: RuntimeVerb,
}

#[derive(Subcommand)]
enum RuntimeVerb {
    /// Install a runtime in a sandbox with its own installer, run inside the sandbox.
    Install {
        runtime: RuntimeKind,
        #[arg(long)]
        sandbox: SandboxName,
        /// Stop the installer, and every process it started, once it has
        /// run this many seconds, and fail the install: for the mobile
        /// app's bridge, which runs this command with nobody watching.
        #[arg(long, hide = true, value_name = "SECONDS")]
        time_limit: Option<u64>,
        /// Who asked for the install, as the audit log names them: the
        /// mobile app's bridge, which runs this command for a paired
        /// device, names its person and device.
        #[arg(long, hide = true, value_name = "WHO")]
        requested_by: Option<String>,
    },
    /// Set an agent up with the runtime's own commands: it reads the
    /// secrets the policy grants it under [secrets.agents.<agent>], then
    /// each --set, then, with --channel, a bot (ADR 0036)
    Configure {
        /// The agent: a sandbox, such as `home`, for its built-in agent, or
        /// one of its agents, such as `home/main`.
        target: ChannelTarget,
        /// A setting of the agent, as the runtime names it, such as
        /// `platforms.discord.token=${DISCORD_BOT_TOKEN}`: a secret only as
        /// `${VAR}`, which the policy grants the agent or the sandbox;
        /// repeat it for each setting.
        #[arg(long = "set", value_name = "KEY=VALUE")]
        set: Vec<Setting>,
        /// A bot on this messaging channel, its token a secret the policy
        /// grants the agent; or `app`, the enclos mobile app's channel,
        /// which enclos's bridge connects to.
        #[arg(long)]
        channel: Option<Channel>,
        /// With --channel: the variable the policy grants the bot's token
        /// as; the channel's usual one (TELEGRAM_BOT_TOKEN) when left out.
        /// Hermes keeps only the usual one from the agents' commands.
        #[arg(long, value_name = "VAR", requires = "channel")]
        token_env: Option<String>,
        /// With --channel: someone the bot answers, a Telegram user's
        /// numeric id; repeat it for each person.
        #[arg(long = "allow-user", value_name = "ID", requires = "channel")]
        allow_user: Vec<ChannelUser>,
    },
    /// Update the sandbox's runtime with its own updater, restarting its services around it.
    Update {
        sandbox: SandboxName,
        /// Stop the updater, and every process it started, once it has
        /// run this many seconds, and fail the update: for the mobile
        /// app's bridge, which runs this command with nobody watching.
        #[arg(long, hide = true, value_name = "SECONDS")]
        time_limit: Option<u64>,
        /// Who asked for the update, as the audit log names them: the
        /// mobile app's bridge, which runs this command for a paired
        /// device, names its person and device.
        #[arg(long, hide = true, value_name = "WHO")]
        requested_by: Option<String>,
        /// Update only if the sandbox still reads as the preview with this
        /// digest, and change nothing otherwise: the mobile app's bridge
        /// showed that preview, and the person confirmed it.
        #[arg(long, hide = true, value_name = "DIGEST", requires = "time_limit")]
        previewed: Option<String>,
    },
}

pub fn run(
    engine: &Engine,
    layout: &Layout,
    by: &Actor,
    confirm: Confirm,
    args: RuntimeArgs,
) -> Result<u8> {
    let (runtime, sandbox, limit, requested_by) = match args.verb {
        RuntimeVerb::Install {
            runtime,
            sandbox,
            time_limit,
            requested_by,
        } => (
            runtime,
            sandbox,
            time_limit.map(Duration::from_secs),
            requested_by,
        ),
        RuntimeVerb::Configure {
            target,
            set,
            channel,
            token_env,
            allow_user,
        } => {
            let channel = channel.map(|channel| ChannelRequest {
                channel,
                token: token_env,
                answers: allow_user,
            });
            return configure(engine, by, confirm, target, channel, &set);
        }
        RuntimeVerb::Update {
            sandbox,
            time_limit,
            requested_by,
            previewed,
        } => {
            let by = &requester(by, requested_by);
            let limit = time_limit.map(Duration::from_secs);
            return update(engine, layout, by, confirm, sandbox, limit, previewed);
        }
    };
    let by = &requester(by, requested_by);
    let installed = match limit {
        None => engine.install_runtime(by, &sandbox, runtime, confirm)?,
        Some(limit) => engine.install_runtime_within(by, &sandbox, runtime, confirm, limit)?,
    };
    let end = match installed {
        Planned::DryRun(plan) => {
            output::show_plan(&plan);
            return Ok(exit::OK);
        }
        Planned::Done(end) => end,
    };
    let shown = runtime.display_name();
    if output::json() {
        let (doc, code) = install_conclude_json(&sandbox, runtime, &end);
        output::emit(&doc);
        return Ok(code);
    }
    super::connect::report_end(&sandbox, &end.end);
    if !end.installed {
        eprintln!("{}", install_failure_text(&sandbox, runtime, &end));
        return Ok(exit::ERROR);
    }
    let installed = match &end.version {
        Some(Ok(version)) => format!("{shown} {version}"),
        _ => shown.to_owned(),
    };
    println!(
        "{installed} is installed in sandbox {sandbox} (policy v{}). Log it in and set it up with its own command: `enclos connect {sandbox} -- {}`.",
        end.policy, end.login
    );
    if let Some(Err(why)) = &end.version {
        eprintln!(
            "enclos: {shown}'s version is not recorded, so `enclos status` cannot say whether it is outdated until the next install records it: {why}."
        );
    }
    if let Some(what) = end.kept() {
        eprintln!(
            "enclos: warning: {what} in sandbox {sandbox}: enclos created {shown}'s settings with its fresh-install default before the installer ran, and they no longer hold it. enclos does not write it back; `enclos runtime configure` changes it."
        );
    }
    if let Some(why) = end.unread() {
        eprintln!(
            "enclos: warning: in sandbox {sandbox}, {why}: enclos created {shown}'s settings with its fresh-install default before the installer ran, and cannot say whether they still hold it. enclos does not write it back; `enclos runtime configure` sets it."
        );
    }
    Ok(exit::OK)
}

/// Who the audit log names for an install: the user running enclos, or
/// the one `--requested-by` names, on this host.
fn requester(by: &Actor, requested_by: Option<String>) -> Actor {
    match requested_by {
        Some(user) => Actor {
            user,
            host: by.host.clone(),
        },
        None => by.clone(),
    }
}

/// What `runtime configure` sets up: the bot of the sandbox's built-in
/// agent, or of the agent named (ADR 0036).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct ChannelTarget {
    pub(super) sandbox: SandboxName,
    pub(super) agent: Option<AgentName>,
}

impl FromStr for ChannelTarget {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let (sandbox, agent) = match s.split_once('/') {
            Some((sandbox, agent)) => (sandbox, Some(agent)),
            None => (s, None),
        };
        let sandbox = sandbox
            .parse()
            .map_err(|e| format!("{e}; name the sandbox, such as `home`"))?;
        let agent = agent
            .map(|a| a.parse().map_err(|e| format!("{e}")))
            .transpose()?;
        Ok(ChannelTarget { sandbox, agent })
    }
}

fn configure(
    engine: &Engine,
    by: &Actor,
    confirm: Confirm,
    target: ChannelTarget,
    channel: Option<ChannelRequest>,
    settings: &[Setting],
) -> Result<u8> {
    let ChannelTarget { sandbox, agent } = target;
    let done =
        match engine.configure_agent(by, &sandbox, agent.as_ref(), channel, settings, confirm)? {
            Planned::DryRun(plan) => {
                output::show_plan(&plan);
                return Ok(exit::OK);
            }
            Planned::Done(done) => done,
        };
    let agent = &done.agent;
    if output::json() {
        output::emit(&json!({
            "sandbox": sandbox.to_string(),
            "agent": agent.to_string(),
            "settings": done.settings,
            "channel": done.channel.as_ref().map(|set| match set {
                ChannelSet::Bot { channel, token, answers, reachable } => json!({
                    "channel": channel.to_string(),
                    "token_variable": token,
                    "answers": answers.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "reachable": reachable,
                    "host": channel.host(),
                    "socket": null,
                }),
                ChannelSet::App { token, socket } => json!({
                    "channel": Channel::App.to_string(),
                    "token_variable": token,
                    "answers": [],
                    "reachable": true,
                    "host": null,
                    "socket": socket.display().to_string(),
                }),
            }),
        }));
        return Ok(exit::OK);
    }
    println!(
        "Agent {sandbox}/{agent} reads the secrets the policy grants it under [secrets.agents.{agent}], from its services' next start."
    );
    if !done.settings.is_empty() {
        println!("Set: {}.", done.settings.join(", "));
    }
    match &done.channel {
        None => {}
        Some(ChannelSet::App { token, socket }) => println!(
            "Its app channel is set up: it listens at {}, for enclos's bridge, which presents ${token}. A running bridge serves it within seconds, with no restart.",
            socket.display()
        ),
        Some(ChannelSet::Bot {
            channel,
            token,
            answers,
            reachable,
        }) => {
            println!(
                "Its {} bot is set up: its token is read from ${token}, and it answers {} user(s).",
                channel.display_name(),
                answers.len()
            );
            if let (false, Some(host)) = (*reachable, channel.host()) {
                println!(
                    "Its policy does not let it reach {host}: `enclos policy allow {sandbox} {host}`."
                );
            }
        }
    }
    println!(
        "A running service restarts with it; if the sandbox is not started, start it with `enclos sandbox start {sandbox}`."
    );
    Ok(exit::OK)
}

/// What `runtime install --json` prints once its installer session ended:
/// also after an installer that failed, which is where the record of the
/// settings enclos created is given as `fresh_install_record_left`, and
/// after a success, where `fresh_default_kept` says what enclos read when
/// those settings no longer hold their default, and
/// `fresh_default_unreadable` why it could not read whether they do, which
/// says nothing of whether they do. An install that fails before or after that
/// (settings it could not create, a session that exited 0 without the
/// attempt's receipt, a refused record) is an error, whose message names
/// any record it kept.
fn install_failure_guidance(
    sandbox: &SandboxName,
    runtime: RuntimeKind,
    end: &enclos::engine::InstallEnd,
) -> String {
    if end.is_interrupted() {
        enclos::engine::interrupted_install_guidance(sandbox, runtime)
    } else {
        format!(
            "Fix the cause, then run `enclos runtime install {runtime} --sandbox {sandbox}` again"
        )
    }
}

fn install_failure_parts(
    sandbox: &SandboxName,
    runtime: RuntimeKind,
    end: &enclos::engine::InstallEnd,
) -> (String, String, String, String) {
    let shown = runtime.display_name();
    let ended = end.ended();
    let after = match end.recorded {
        Some(kept) => format!(
            "{} is still recorded as installed, and policy v{} still allows its destinations; its files may be incomplete",
            kept.display_name(),
            end.policy
        ),
        None => format!(
            "Nothing is recorded as installed, and policy v{} is in force, with nothing this install allowed for {shown}",
            end.policy
        ),
    };
    let left = end
        .record_left_note(sandbox)
        .map(|note| format!(". {note}"))
        .unwrap_or_default();
    let guidance = install_failure_guidance(sandbox, runtime, end);
    (ended, after, left, guidance)
}

fn install_failure_message(
    sandbox: &SandboxName,
    runtime: RuntimeKind,
    end: &enclos::engine::InstallEnd,
) -> String {
    let shown = runtime.display_name();
    let (ended, after, left, guidance) = install_failure_parts(sandbox, runtime, end);
    format!("the {shown} installer {ended} in sandbox {sandbox}. {after}{left}. {guidance}")
}

fn install_failure_text(
    sandbox: &SandboxName,
    runtime: RuntimeKind,
    end: &enclos::engine::InstallEnd,
) -> String {
    let shown = runtime.display_name();
    let (ended, after, left, guidance) = install_failure_parts(sandbox, runtime, end);
    let end_punct = if guidance.ends_with('.') { "" } else { "." };
    format!(
        "enclos: the {shown} installer {ended} in sandbox {sandbox}; its output above says why. {after}{left}. {guidance}{end_punct}"
    )
}

fn install_conclude_json(
    sandbox: &SandboxName,
    runtime: RuntimeKind,
    end: &enclos::engine::InstallEnd,
) -> (serde_json::Value, u8) {
    let code = match end.installed {
        true => exit::OK,
        false => exit::ERROR,
    };
    let doc = output::with_error(install_json(sandbox, runtime, end), code, || {
        install_failure_message(sandbox, runtime, end)
    });
    (doc, code)
}

fn install_json(
    sandbox: &SandboxName,
    runtime: RuntimeKind,
    end: &enclos::engine::InstallEnd,
) -> serde_json::Value {
    json!({
        "sandbox": sandbox.to_string(),
        "runtime": runtime.to_string(),
        "installed": end.installed,
        "session": output::session(&end.end),
        "recorded": end.recorded.map(|k| k.to_string()),
        "runtime_version": end.version.as_ref().and_then(|v| v.as_ref().ok()).map(|v| v.to_string()),
        "runtime_version_unrecorded": end.version.as_ref().and_then(|v| v.as_ref().err()),
        "policy_version": end.policy,
        "login": format!("enclos connect {sandbox} -- {}", end.login),
        "fresh_default_kept": end.kept(),
        "fresh_default_unreadable": end.unread(),
        "fresh_install_record_left": end.record_left.as_ref().map(|p| p.display().to_string()),
    })
}

/// Whether `enclos runtime update` asks before it works: in a terminal, when
/// nobody said `--yes`, and when the call is the person's own rather than the
/// bridge's (the bridge passes `--time-limit`, and reads no answer anyway).
fn asks_before_updating(confirm: Confirm, limit: Option<Duration>, terminal: bool) -> bool {
    confirm == Confirm::Ask && limit.is_none() && terminal
}

/// Why what is written to `to` reaches no one, if it does not: `to` is the
/// null device, as `>/dev/null` makes it and as Rust makes a descriptor 0, 1
/// or 2 closed when the program started, before `main`, or it cannot be
/// read at all. Every write to the null device succeeds, so only this tells
/// a question asked of no one from one asked of the person.
fn unread_at(to: impl AsFd) -> Option<std::io::Error> {
    let at = match to
        .as_fd()
        .try_clone_to_owned()
        .and_then(|fd| std::fs::File::from(fd).metadata())
    {
        Ok(at) => at,
        Err(why) => return Some(why),
    };
    // No null device to compare with: none to be.
    let null = std::fs::metadata("/dev/null").ok()?;
    let is_null = at.file_type().is_char_device()
        && null.file_type().is_char_device()
        && at.rdev() == null.rdev();
    is_null.then(|| std::io::Error::other("it is the null device, which no one reads"))
}

/// Whether an answer to the question says yes. Only `y` or `yes` does, in any
/// case; a bare Enter, `n`, anything else and end-of-input say no.
fn answered_yes(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

/// The failure message for `enclos runtime update`, worded from the services
/// outcome recorded at step 9 of the update (F2).
fn update_failure_message(
    shown: &str,
    ended: &str,
    sandbox: &SandboxName,
    log_shown: &str,
    before: Option<&RuntimeVersion>,
    services: ServicesAfter,
) -> String {
    let services_clause = match services {
        ServicesAfter::StartedAgain => {
            "the sandbox's services are running again on what the updater left"
        }
        ServicesAfter::StartedMeanwhile => {
            "the services a `sandbox start` installed during the update are running again on what the updater left"
        }
        // A sandbox recorded running with nothing installed — after
        // `runtime install` or a `connect` — is not stopped (F2).
        ServicesAfter::NotInstalledRunning => {
            "no service was installed (the sandbox runs without services)"
        }
        ServicesAfter::NotInstalled => "no service was installed (the sandbox was stopped)",
        ServicesAfter::NotReconciled => "its services could not be put back as planned",
    };
    let state_sentence = match before {
        Some(v) => format!("{shown} {v} stays recorded, and {services_clause}."),
        None => match services {
            ServicesAfter::StartedAgain => {
                "The sandbox's services are running again on what the updater left.".to_owned()
            }
            ServicesAfter::StartedMeanwhile => {
                "The services a `sandbox start` installed during the update are running again on what the updater left.".to_owned()
            }
            ServicesAfter::NotInstalledRunning => {
                "No service was installed (the sandbox runs without services).".to_owned()
            }
            ServicesAfter::NotInstalled => {
                "No service was installed (the sandbox was stopped).".to_owned()
            }
            ServicesAfter::NotReconciled => {
                "Its services could not be put back as planned.".to_owned()
            }
        },
    };
    format!(
        "the {shown} updater {ended} in sandbox {sandbox}. Its log is {log_shown} (`enclos logs {sandbox}`). {state_sentence} There is no rollback: fix the cause, then run `enclos runtime update {sandbox}` again. For an existing sandbox with a runtime or agents, a new sandbox is not a replacement; restoring an existing sandbox is designed separately."
    )
}

fn update(
    engine: &Engine,
    layout: &Layout,
    by: &Actor,
    confirm: Confirm,
    sandbox: SandboxName,
    limit: Option<Duration>,
    previewed: Option<String>,
) -> Result<u8> {
    // Prompting before stopping services is enabled only when stdin is a
    // terminal, no `--time-limit` is set, and confirmation is `Confirm::Ask`.
    // `--yes` and `--dry-run` also avoid prompting, and earlier failure paths
    // (such as an unreadable output stream or a preflight/plan error) may
    // abort before any prompt is shown.
    //
    // With JSON (`--json`, or stdout piped), what is said to the person at
    // the terminal — the preflight's warnings, the plan, the question and
    // its answer — goes to stderr: stdout holds one document, the run's
    // result, as a script reads it (design §10): the plan's document then
    // the result's would be two documents, which no reader takes.
    let json = output::json();
    let asks = asks_before_updating(confirm, limit, std::io::stdin().is_terminal());
    // A write that fails (stderr a pipe whose reader left) is an error, not
    // a panic: the warnings and the question were not read, so the update
    // does not go ahead, and with JSON the result's document still says so.
    let say = |text: &str| -> std::io::Result<()> {
        match json {
            true => {
                let mut err = std::io::stderr().lock();
                // A question ends with no newline: what is said on stderr
                // after it starts a line of its own.
                output::said_on_stderr(text);
                err.write_all(text.as_bytes())?;
                err.flush()
            }
            false => {
                let mut out = std::io::stdout().lock();
                out.write_all(text.as_bytes())?;
                out.flush()
            }
        }
    };
    let unsaid = |why: std::io::Error| -> Result<u8> {
        let shown = match json {
            true => "stderr",
            false => "stdout",
        };
        let without_asking = match asks {
            true => ", or with --yes to update without asking",
            false => "",
        };
        let what = format!(
            "what `enclos runtime update {sandbox}` says before it starts could not be written to {shown} ({why}), so sandbox {sandbox} was not updated and nothing was changed. Run it again where it can be read{without_asking}."
        );
        match json {
            true => Ok(output::conclude(
                json!({
                    "sandbox": sandbox.to_string(),
                    "updated": false,
                }),
                exit::ERROR,
                || what,
            )),
            false => Err(enclos::error::Error::Session { what }),
        }
    };
    // With JSON the run's result is its document, and one sent where no one
    // reads would leave whoever runs it not knowing what the update did, or
    // with `--dry-run` what it would do: a stdout closed when enclos started
    // is the null device open both ways by `main`, where every write
    // succeeds. So nothing is asked, planned or changed, and the failure is
    // said on stderr as the command ends, as for a document whose write
    // failed. A stdout given as the null device open both ways on purpose
    // looks the same and is refused the same, in words that say what is
    // seen. A stdout sent to `/dev/null` for writing (`>/dev/null`) drops the
    // document by choice, and the update goes ahead; with the question, its
    // stderr still has to be read, below.
    if json && let Some(why) = output::document_unread() {
        let what = format!(
            "the JSON document of `enclos runtime update {sandbox}` would reach no one ({why}), so sandbox {sandbox} was not updated and nothing was changed. Run it again with stdout open, or with --text."
        );
        return Ok(output::conclude_unread(
            json!({
                "sandbox": sandbox.to_string(),
                "updated": false,
            }),
            exit::ERROR,
            || what,
            &why,
        ));
    }
    // Asked where no one reads, the question would be answered by whatever
    // waits on stdin, a "y" typed ahead among it: a write to the null device
    // succeeds, and a descriptor closed when enclos started is that device
    // by `main`. So it is not asked, and nothing is said before it either.
    if asks {
        let unread = match json {
            true => unread_at(std::io::stderr()),
            false => unread_at(std::io::stdout()),
        };
        if let Some(why) = unread {
            return unsaid(why);
        }
    }
    // The preflight's warnings, what the update interrupts among them (ADR
    // 0074): in text before the update goes ahead, and, asked at a terminal,
    // before the question whatever the output, so the person answering has
    // read them. With JSON and no question, the
    // result's document holds them.
    if (!json && confirm != Confirm::DryRun) || asks {
        let pre = engine.update_preflight(&sandbox)?;
        let shown = pre.kind.display_name();
        let mut warned = String::new();
        match &pre.running_work {
            RunningWork::Count { count: n, agents } if *n > 0 => {
                warned.push_str(&format!(
                    "This interrupts {} ({}).\n",
                    count(*n, "running task", "running tasks"),
                    agents.join(", ")
                ));
            }
            RunningWork::Count { .. } => {}
            RunningWork::Unknown(why) => {
                warned.push_str(&format!(
                    "Cannot tell how many running tasks this interrupts: {why}.\n"
                ));
            }
        }
        if !pre.policy_missing.is_empty() {
            let allow_cmds: Vec<String> = pre
                .policy_missing
                .iter()
                .map(|d| format!("`enclos policy allow {sandbox} {d}`"))
                .collect();
            warned.push_str(&format!(
                "The policy of sandbox {sandbox} does not allow {}, which the {shown} updater may need: {}. The update goes ahead.\n",
                pre.policy_missing.join(", "),
                allow_cmds.join(", ")
            ));
        }
        if let Some(rel) = &pre.release
            && !rel.checked
        {
            warned.push_str(&format!(
                "{shown} {} is out, not checked with this enclos yet; the update goes ahead.\n",
                rel.version
            ));
        }
        if !warned.is_empty()
            && let Err(why) = say(&warned)
        {
            return unsaid(why);
        }
    }
    // What the question showed, read once with its plan: the answer holds
    // for that, and the update is refused, nothing changed, if the sandbox
    // is no longer as shown when it begins.
    let mut shown = None;
    if asks {
        let mut question = String::new();
        let (plan, seen) = engine.update_plan(&sandbox)?;
        for change in &plan.changes {
            question.push_str(&format!("Would {change}.\n"));
        }
        question.push_str(&format!("Update sandbox {sandbox} now? [y/N] "));
        // Not asked is not answered: an answer typed ahead is not read.
        if let Err(why) = say(&question) {
            return unsaid(why);
        }
        let mut answer = String::new();
        if std::io::stdin().read_line(&mut answer).is_err() || !answered_yes(&answer) {
            // Declined either way: the result says so even if this cannot
            // be written.
            let _ = say("Nothing was changed.\n");
            if json {
                return Ok(output::conclude(
                    json!({
                        "sandbox": sandbox.to_string(),
                        "updated": false,
                        "declined": true,
                    }),
                    exit::OK,
                    String::new,
                ));
            }
            return Ok(exit::OK);
        }
        // The person answered the question the command asked; the engine is
        // told what they were shown rather than asked again.
        shown = Some(seen);
    }
    let updated = match (&previewed, &shown, limit) {
        // A dry run changes nothing whatever was previewed.
        (Some(digest), _, limit) if confirm != Confirm::DryRun => {
            match engine.update_runtime_previewed(by, &sandbox, digest, limit) {
                Ok(updated) => updated,
                Err(error) => match update_refused(&error) {
                    Some(how) if json => {
                        return Ok(output::conclude(
                            json!({
                                "sandbox": sandbox.to_string(),
                                "updated": false,
                                "ended": how,
                            }),
                            exit::ERROR,
                            || error.to_string(),
                        ));
                    }
                    _ => return Err(error),
                },
            }
        }
        (_, Some(seen), limit) => engine.update_runtime_confirmed(by, &sandbox, seen, limit)?,
        (_, None, None) => engine.update_runtime(by, &sandbox, confirm)?,
        (_, None, Some(limit)) => engine.update_runtime_within(by, &sandbox, confirm, limit)?,
    };
    let end = match updated {
        Planned::DryRun(plan) => {
            output::show_plan(&plan);
            return Ok(exit::OK);
        }
        Planned::Done(end) => end,
    };
    let shown = end.kind.display_name();
    let user_home = std::env::var("HOME").ok();
    // The log's path is the layout's, not the engine's: the engine holds the
    // policy's secrets, and CodeQL's cleartext-logging analysis follows every
    // value that comes back out of it into a log.
    let log_shown =
        super::status::tilde(&layout.update_log(sandbox.as_str()), user_home.as_deref());
    let failure_message = || update_error_message(&end, shown, &sandbox, &log_shown);
    if output::json() {
        return Ok(output::conclude(
            update_document(
                &end,
                &sandbox,
                // Looked at for the bridge alone, as it takes a moment.
                previewed.map(|_| services_state(engine, &end, &sandbox)),
            ),
            update_code(&end),
            failure_message,
        ));
    }
    if !end.succeeded {
        // Text output and the JSON `error.message` use the same failure
        // message. It describes how the updater ended, including a time
        // limit or signal, gives the log path, and includes the recorded
        // prior version when available.
        //
        // The log path comes from the layout and the validated sandbox name,
        // keeping the path lookup independent of the secret-bearing engine.
        eprintln!("enclos: {}", failure_message());
        return Ok(exit::ERROR);
    }
    let services_semi = match end.services {
        ServicesAfter::StartedAgain => "its services are running again.",
        ServicesAfter::StartedMeanwhile => {
            "the services a `sandbox start` installed during the update are running again."
        }
        ServicesAfter::NotInstalledRunning => {
            "its services were not installed (the sandbox runs without services)."
        }
        ServicesAfter::NotInstalled => "its services were not installed (the sandbox was stopped).",
        ServicesAfter::NotReconciled => "its services could not be put back as planned (below).",
    };
    let services_sentence = match end.services {
        ServicesAfter::StartedAgain => "Its services are running again.",
        ServicesAfter::StartedMeanwhile => {
            "The services a `sandbox start` installed during the update are running again."
        }
        ServicesAfter::NotInstalledRunning => {
            "Its services were not installed (the sandbox runs without services)."
        }
        ServicesAfter::NotInstalled => "Its services were not installed (the sandbox was stopped).",
        ServicesAfter::NotReconciled => "Its services could not be put back as planned (below).",
    };
    if end.updated {
        match (&end.before, &end.after) {
            (Some(before), Some(Ok(after))) => println!(
                "{shown} {after} now runs in sandbox {sandbox} (was {before}); {services_semi}"
            ),
            (None, Some(Ok(after))) => {
                println!("{shown} {after} now runs in sandbox {sandbox}; {services_semi}")
            }
            _ => println!("{shown} updater finished in sandbox {sandbox}. {services_sentence}"),
        }
    } else if let Some(Ok(after)) = &end.after {
        println!(
            "{shown} is already at {after} in sandbox {sandbox}: its own update found no newer release. {services_sentence}"
        );
    } else {
        println!("{shown} updater finished in sandbox {sandbox}. {services_sentence}");
        if let Some(Err(why)) = &end.after {
            eprintln!(
                "enclos: {shown}'s version could not be read after the update, so `enclos status` cannot say whether it moved: {why}. The version recorded before is kept."
            );
        }
    }
    // What the update did is said above; services not put back as planned,
    // a stop that cancelled it, or an audit log that may not record it,
    // each fails the command, said after it.
    let after = after_update_sentences(&end, &sandbox, &log_shown);
    if !after.is_empty() {
        eprintln!("enclos: {}", after.join(" "));
        return Ok(exit::ERROR);
    }
    Ok(exit::OK)
}

/// What `enclos runtime update` says when the run's final audit entry
/// could not be written (`why`), after the update ran: what it did stands,
/// and its log is at `log_shown`.
fn unrecorded_sentence(sandbox: &SandboxName, why: &str, log_shown: &str) -> String {
    format!(
        "the update of sandbox {sandbox} ran, and what it did stands as said, but its `runtime update` audit entry could not be written ({why}), so the audit log may not record this run. Its log is {log_shown} (`enclos logs {sandbox}`). Fix the cause before the next change to sandbox {sandbox}."
    )
}

/// What fails a finished update whose updater succeeded, each said after
/// what it did: a stop that cancelled it, services that step 9 could not
/// put back as planned, and its audit entry not written.
fn after_update_sentences(end: &UpdateEnd, sandbox: &SandboxName, log_shown: &str) -> Vec<String> {
    let mut said = Vec::new();
    if end.cancelled {
        said.push(format!(
            "a `sandbox stop` of sandbox {sandbox} cancelled the update while it ran: no updater command started after it, and the sandbox stays as that stop left it."
        ));
    }
    if let Some(why) = &end.services_error {
        said.push(format!(
            "the update of sandbox {sandbox} ran, but {why}. Its log is {log_shown}; `enclos status {sandbox}` shows what is installed."
        ));
    }
    if let Some(why) = &end.unrecorded {
        said.push(unrecorded_sentence(sandbox, why, log_shown));
    }
    said
}

/// The error message of a finished `enclos runtime update` that failed: the
/// updater's, then the audit entry's when that failed too; or the audit
/// entry's alone after an updater that succeeded.
fn update_error_message(
    end: &UpdateEnd,
    shown: &str,
    sandbox: &SandboxName,
    log_shown: &str,
) -> String {
    let after = after_update_sentences(end, sandbox, log_shown);
    match end.succeeded {
        true => after.join(" "),
        false => {
            let mut message = update_failure_message(
                shown,
                &end.ended(),
                sandbox,
                log_shown,
                end.before.as_ref(),
                end.services,
            );
            for sentence in after {
                message.push_str(&format!(" Also, {sentence}"));
            }
            message
        }
    }
}

/// The exit code of a finished `enclos runtime update`: an error when the
/// updater failed, when a stop cancelled it, when step 9 could not put the
/// services back as planned, or when its run's audit entry could not be
/// written.
fn update_code(end: &UpdateEnd) -> u8 {
    match end.succeeded
        && !end.cancelled
        && end.services_error.is_none()
        && end.unrecorded.is_none()
    {
        true => exit::OK,
        false => exit::ERROR,
    }
}

/// How an update held to a preview ended, in one word for the bridge, when
/// it changed nothing or a stop cancelled it before its updater ran: never
/// read from the message. `None` for any other failure.
fn update_refused(error: &enclos::error::Error) -> Option<&'static str> {
    use enclos::error::Error;
    match error {
        Error::UpdatePreviewChanged { .. } => Some("preview_changed"),
        Error::UpdateNotStarted { .. } => Some("not_started"),
        Error::UpdateCancelled { .. } => Some("cancelled"),
        _ => None,
    }
}

/// How long each service must run as the same process to be said to run,
/// and how long they are waited for.
const SERVICES_SETTLE: Duration = Duration::from_secs(5);
const SERVICES_WAIT: Duration = Duration::from_secs(30);

/// The services after the update in one word, for a program: `running` when
/// the service manager was seen to keep them running, `paused` when a pause
/// in force keeps the runtime's down, `none` when the sandbox has none
/// installed, and `unknown`, one that does not stay up among them.
fn services_state(engine: &Engine, end: &UpdateEnd, sandbox: &SandboxName) -> &'static str {
    match end.services {
        ServicesAfter::StartedAgain | ServicesAfter::StartedMeanwhile => {
            match engine.held_down_by_pause(sandbox) {
                Ok(true) => "paused",
                Ok(false) => {
                    match engine.services_keep_running(sandbox, SERVICES_SETTLE, SERVICES_WAIT) {
                        Ok(true) => "running",
                        Ok(false) | Err(_) => "unknown",
                    }
                }
                Err(_) => "unknown",
            }
        }
        ServicesAfter::NotInstalledRunning | ServicesAfter::NotInstalled => "none",
        ServicesAfter::NotReconciled => "unknown",
    }
}

/// The JSON document of a finished `enclos runtime update`, whatever its
/// code: the version, the log and the services are said even when the
/// run's audit entry could not be written (`audit_unrecorded`).
fn update_document(
    end: &UpdateEnd,
    sandbox: &SandboxName,
    services_state: Option<&str>,
) -> serde_json::Value {
    let running_work = match &end.running_work {
        RunningWork::Count { count: n, agents } => json!({
            "count": n,
            "agents": agents,
        }),
        RunningWork::Unknown(why) => json!({
            "unknown": why,
        }),
    };
    json!({
        "sandbox": sandbox.to_string(),
        "runtime": end.kind.to_string(),
        "updated": end.updated,
        "succeeded": end.succeeded,
        "version_before": end.before.as_ref().map(|v| v.to_string()),
        "version_after": end.after.as_ref().and_then(|v| v.as_ref().ok()).map(|v| v.to_string()),
        "version_unreadable": end.after.as_ref().and_then(|v| v.as_ref().err()),
        "session": output::session(&end.session),
        "release": end.release.as_ref().map(|r| json!({
            "version": r.version,
            "checked": r.checked,
        })),
        "policy_version": end.policy,
        "policy_missing": end.policy_missing,
        "running_work": running_work,
        "stopped_after": end.stopped_after.map(|d| d.as_secs()),
        "log": end.log.display().to_string(),
        "services": end.services.as_str(),
        "services_state": services_state,
        "services_error": end.services_error,
        "cancelled": end.cancelled,
        "audit_unrecorded": end.unrecorded,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The null device reaches no one; a file, a pipe and a terminal do,
    /// even a pipe whose reader has left, whose write fails instead.
    #[test]
    fn only_the_null_device_is_where_no_one_reads() {
        let null = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .unwrap();
        let why = unread_at(&null).expect("the null device");
        assert!(why.to_string().contains("null device"), "{why}");

        let dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(dir.path().join("said")).unwrap();
        assert!(unread_at(&file).is_none());
        let (reader, writer) = std::io::pipe().unwrap();
        assert!(unread_at(&writer).is_none());
        drop(reader);
        assert!(unread_at(&writer).is_none());
        let pty =
            rustix::pty::openpt(rustix::pty::OpenptFlags::RDWR | rustix::pty::OpenptFlags::NOCTTY)
                .unwrap();
        assert!(unread_at(&pty).is_none());
    }

    #[test]
    fn an_install_is_audited_as_who_asked_for_it_on_this_host() {
        let by = Actor {
            user: "victor".into(),
            host: "mac".into(),
        };
        assert_eq!(requester(&by, None), by);
        assert_eq!(
            requester(&by, Some("alice@example.com (device d-1)".into())),
            Actor {
                user: "alice@example.com (device d-1)".into(),
                host: "mac".into(),
            }
        );
    }

    #[test]
    fn who_asked_may_start_with_a_dash_when_given_with_an_equals_sign() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: RuntimeArgs,
        }
        let parsed = Cli::try_parse_from([
            "enclos",
            "install",
            "hermes",
            "--sandbox",
            "lab",
            "--requested-by=-alice (device d-1)",
        ])
        .unwrap();
        let RuntimeVerb::Install { requested_by, .. } = parsed.args.verb else {
            panic!("not an install");
        };
        assert_eq!(requested_by.as_deref(), Some("-alice (device d-1)"));
    }

    #[test]
    fn an_install_may_be_given_a_time_limit_in_seconds() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: RuntimeArgs,
        }
        let limit = |args: &[&str]| {
            let parsed = Cli::try_parse_from(
                ["enclos", "install", "hermes", "--sandbox", "lab"]
                    .iter()
                    .chain(args),
            )
            .unwrap();
            let RuntimeVerb::Install { time_limit, .. } = parsed.args.verb else {
                panic!("not an install");
            };
            time_limit
        };
        assert_eq!(limit(&[]), None);
        assert_eq!(limit(&["--time-limit=3600"]), Some(3600));
    }

    #[test]
    fn a_failed_install_gives_the_record_it_kept_and_a_kept_default_in_json() {
        use enclos::engine::{FreshDefaultSeen, InstallEnd, Left, SessionEnd};
        use enclos::model::session::SessionId;
        let sandbox: SandboxName = "claw".parse().unwrap();
        let record = std::path::PathBuf::from("/e/sandboxes/claw/fresh-install-init");
        let mut end = InstallEnd {
            kind: RuntimeKind::OpenClaw,
            end: SessionEnd {
                session: SessionId(7),
                exit: 3,
                signal: None,
                left: Left::Nothing,
                notes: Vec::new(),
                restarting: false,
            },
            installed: false,
            recorded: None,
            policy: 4,
            login: "openclaw login".into(),
            stopped_after: None,
            version: None,
            fresh_default: None,
            record_left: Some(record.clone()),
        };
        let shown = install_json(&sandbox, RuntimeKind::OpenClaw, &end);
        assert_eq!(shown["installed"], json!(false));
        assert_eq!(
            shown["fresh_install_record_left"],
            json!(record.display().to_string())
        );
        assert_eq!(shown["fresh_default_kept"], serde_json::Value::Null);
        assert_eq!(shown["fresh_default_unreadable"], serde_json::Value::Null);
        assert!(end.record_left_note(&sandbox).is_some_and(|note| {
            note.contains(&record.display().to_string())
                && note.contains("runs the installer again without creating or changing them")
        }));

        end.installed = true;
        end.recorded = Some(RuntimeKind::OpenClaw);
        end.end.exit = 0;
        end.record_left = None;
        end.fresh_default = Some(FreshDefaultSeen::NotInForce(
            "browser.extensionRelay.allowLegacyAuth is true".into(),
        ));
        let shown = install_json(&sandbox, RuntimeKind::OpenClaw, &end);
        assert_eq!(shown["fresh_install_record_left"], serde_json::Value::Null);
        assert_eq!(
            shown["fresh_default_kept"],
            json!("browser.extensionRelay.allowLegacyAuth is true")
        );
        assert_eq!(shown["fresh_default_unreadable"], serde_json::Value::Null);

        // Settings enclos cannot read are not said to have lost the
        // default: only that it cannot tell.
        end.fresh_default = Some(FreshDefaultSeen::Unreadable(
            "enclos cannot read whether browser.extensionRelay.allowLegacyAuth is still false (~/.openclaw/openclaw.json: not text)".into(),
        ));
        let shown = install_json(&sandbox, RuntimeKind::OpenClaw, &end);
        assert_eq!(shown["installed"], json!(true));
        assert_eq!(shown["recorded"], json!("openclaw"));
        assert_eq!(shown["fresh_default_kept"], serde_json::Value::Null);
        assert!(
            shown["fresh_default_unreadable"]
                .as_str()
                .is_some_and(|why| why.contains("cannot read whether"))
        );
    }

    /// An install that fails after its installer session exited 0, whose
    /// cleanup then fails too, is an error: `--json` gives its whole text as
    /// `error.message`, the install's failure with the record it kept and
    /// the cleanup's failure, shaped as the engine returns it
    /// (`a_missing_receipt_and_a_failed_cleanup_are_both_said_with_the_record`).
    #[test]
    fn a_failed_install_whose_cleanup_failed_too_keeps_both_and_the_record_in_json() {
        use enclos::error::Error;
        let record = "/e/sandboxes/claw/fresh-install-init";
        let failed = Error::WithContext {
            what: format!(
                "the openclaw installer session in sandbox claw exited 0, but its installer receipt is not there, so enclos cannot tell whether the installer ran. Nothing was recorded as installed. openclaw's initial settings, which enclos created in the sandbox home before the installer ran, stay as the installer left them, with the fresh-install record {record} that says enclos created them"
            ),
            error: Box::new(Error::Session {
                what: "the receipt is not there".into(),
            }),
        };
        let err = Error::CleanupFailed {
            error: Box::new(failed),
            left: "enclos could not finish ending the openclaw install in sandbox claw (disk full). A first install allows no destination before its runtime is recorded, so none was allowed for this one; a runtime recorded before keeps its own".into(),
        };
        let shown = output::error(&err, exit::ERROR);
        let message = shown["error"]["message"].as_str().unwrap();
        assert_eq!(message, err.to_string());
        assert!(message.contains("cannot tell whether the installer ran"));
        assert!(message.contains(record));
        assert!(
            message.contains(
                "could not finish ending the openclaw install in sandbox claw (disk full)"
            )
        );
    }

    /// An install that refuses an `intent` record, left by an attempt that
    /// began creating the settings and never recorded that it did, is an
    /// error, not an install end: `--json` gives no
    /// `fresh_install_record_left`, and its `error.message` names the record
    /// and what a person does, shaped as the engine returns it
    /// (`a_failure_or_another_writer_after_the_folder_is_made_leaves_the_intent_for_inspection`).
    #[test]
    fn a_refused_intent_record_is_named_with_what_to_do_in_json() {
        use enclos::error::Error;
        let record = "/e/sandboxes/claw/fresh-install-init";
        let err = Error::Session {
            what: format!(
                "the fresh-install record {record} says an earlier install of openclaw in sandbox claw was about to create its initial settings, and enclos never recorded that it did, so it cannot tell what is at ~/.openclaw now, nor whose it is. It is kept as it is, and nothing was changed. Inspect ~/.openclaw with `enclos connect claw`, then remove {record} before installing again: an install that then finds ~/.openclaw treats it as openclaw's own and creates nothing there"
            ),
        };
        let shown = output::error(&err, exit::ERROR);
        let message = shown["error"]["message"].as_str().unwrap();
        assert_eq!(message, err.to_string());
        assert!(message.contains("was about to create its initial settings"));
        assert!(message.contains(&format!("then remove {record}")));
        assert!(shown.get("fresh_install_record_left").is_none());
    }

    #[test]
    fn interrupted_install_guidance_matches_across_text_json_and_update_cases() {
        use enclos::engine::{
            InstallEnd, Left, ServicesAfter, SessionEnd, UpdateEnd, interrupted_install_guidance,
        };
        use enclos::error::Error;
        use std::path::PathBuf;
        use std::time::Duration;

        let sandbox: SandboxName = "claw".parse().unwrap();
        let expected = interrupted_install_guidance(&sandbox, RuntimeKind::OpenClaw);
        let record_path = PathBuf::from("/tmp/enclos/sandboxes/claw/fresh-install-init");

        // Signal-ended and timed-out installers exercise the production JSON
        // (`install_conclude_json`) and text (`install_failure_text`) paths,
        // including when a fresh-install record was left, and must never emit
        // contradictory in-place retry promises.
        for (signal, stopped_after) in [(Some(9), None), (None, Some(Duration::from_secs(60)))] {
            let end = InstallEnd {
                kind: RuntimeKind::OpenClaw,
                end: SessionEnd {
                    session: enclos::model::session::SessionId(9),
                    exit: 137,
                    signal,
                    left: Left::Nothing,
                    notes: Vec::new(),
                    restarting: false,
                },
                installed: false,
                recorded: None,
                policy: 1,
                login: "openclaw".into(),
                stopped_after,
                version: None,
                fresh_default: None,
                record_left: Some(record_path.clone()),
            };
            let (doc, code) = install_conclude_json(&sandbox, RuntimeKind::OpenClaw, &end);
            assert_eq!(code, exit::ERROR);
            let json_msg = doc["error"]["message"].as_str().unwrap();
            let text_msg = install_failure_text(&sandbox, RuntimeKind::OpenClaw, &end);

            for msg in [json_msg, text_msg.as_str()] {
                assert!(msg.contains(&expected), "{msg}");
                assert!(msg.contains(&record_path.display().to_string()), "{msg}");
                assert!(
                    !msg.contains("runs the installer again"),
                    "interrupted install must not promise in-place retry: {msg}"
                );
                assert!(
                    !msg.contains("Fix the cause, then run"),
                    "interrupted install must not promise in-place retry: {msg}"
                );
                assert!(!msg.contains("sandbox rm"), "{msg}");
                assert!(!msg.contains("--yes"), "{msg}");
                assert!(msg.contains("`enclos sandbox show claw`"), "{msg}");
                assert!(msg.contains("`enclos policy show claw`"), "{msg}");
                assert!(
                    msg.contains("carries over none of claw's policy, secrets, or files"),
                    "{msg}"
                );
                assert!(
                    msg.contains("`enclos sandbox create <new-sandbox> --template <template>`"),
                    "{msg}"
                );
                assert!(
                    msg.contains("`enclos runtime install openclaw --sandbox <new-sandbox>`"),
                    "{msg}"
                );
                assert!(msg.contains("not a replacement"), "{msg}");
                assert!(msg.contains("designed separately"), "{msg}");
            }
        }

        // JSON error output carries the exact same guidance text.
        let err = Error::Session {
            what: format!(
                "an earlier runtime install in sandbox claw was interrupted or did not finish cleanly, so enclos cannot tell what state sandbox claw is in. Nothing was changed. {expected}"
            ),
        };
        let shown = output::error(&err, exit::ERROR);
        let message = shown["error"]["message"].as_str().unwrap();
        assert_eq!(message, err.to_string());
        assert!(message.contains(&expected));

        // Runtime update failures exercise the production JSON path and state a
        // new sandbox is not a replacement for an existing sandbox with a
        // runtime or agents (not implying only agents).
        let update_end = UpdateEnd {
            kind: RuntimeKind::Hermes,
            updated: false,
            succeeded: false,
            before: None,
            after: None,
            session: SessionEnd {
                session: enclos::model::session::SessionId(9),
                exit: 137,
                signal: Some(9),
                left: Left::Nothing,
                notes: Vec::new(),
                restarting: false,
            },
            release: None,
            policy: 2,
            policy_missing: Vec::new(),
            services: ServicesAfter::NotInstalled,
            running_work: RunningWork::Count {
                count: 0,
                agents: Vec::new(),
            },
            stopped_after: None,
            log: PathBuf::from("/e/logs/claw"),
            unrecorded: None,
            services_error: None,
            cancelled: false,
        };
        let update_doc = output::with_error(
            json!({ "sandbox": "claw", "succeeded": false }),
            update_code(&update_end),
            || update_error_message(&update_end, "Hermes", &sandbox, "/e/logs/claw"),
        );
        let update_msg = update_doc["error"]["message"].as_str().unwrap();
        assert!(update_msg.contains(
            "There is no rollback: fix the cause, then run `enclos runtime update claw` again."
        ));
        assert!(update_msg.contains(
            "For an existing sandbox with a runtime or agents, a new sandbox is not a replacement; restoring an existing sandbox is designed separately."
        ));
        assert!(!update_msg.contains("with agents,"));
        assert!(!update_msg.contains("sandbox rm"));
        assert!(!update_msg.contains("--yes"));
    }

    #[test]
    fn an_update_parses_sandbox_and_hidden_flags() {
        use clap::Parser;
        #[derive(Parser)]
        struct Cli {
            #[command(flatten)]
            args: RuntimeArgs,
        }
        let parsed = Cli::try_parse_from([
            "enclos",
            "update",
            "lab",
            "--requested-by=-alice (device d-1)",
            "--time-limit=3600",
            "--previewed=ab12",
        ])
        .unwrap();
        let RuntimeVerb::Update {
            sandbox,
            time_limit,
            requested_by,
            previewed,
        } = parsed.args.verb
        else {
            panic!("not an update");
        };
        assert_eq!(sandbox.as_str(), "lab");
        assert_eq!(time_limit, Some(3600));
        assert_eq!(requested_by.as_deref(), Some("-alice (device d-1)"));
        assert_eq!(previewed.as_deref(), Some("ab12"));
        // Only the bridge's call holds an update to a preview.
        assert!(Cli::try_parse_from(["enclos", "update", "lab", "--previewed=ab12"]).is_err());
        // One runtime per sandbox: no --runtime flag.
        assert!(Cli::try_parse_from(["enclos", "update", "lab", "--runtime", "hermes"]).is_err());
    }

    #[test]
    fn an_update_asks_in_a_terminal_and_never_on_the_bridge_call() {
        // Note 6: the person's own call in a terminal asks; `--yes` answers it
        // and `--dry-run` ends before it. The bridge's install call is
        // time-limited (`runtime install --time-limit`) and reads no answer, so
        // it cannot reach a prompt. No bridge update caller is established here.
        let terminal = true;
        assert!(asks_before_updating(Confirm::Ask, None, terminal));
        assert!(!asks_before_updating(Confirm::Yes, None, terminal));
        assert!(!asks_before_updating(Confirm::DryRun, None, terminal));
        assert!(!asks_before_updating(
            Confirm::Ask,
            Some(Duration::from_secs(3600)),
            terminal
        ));
        // Not a terminal: a pipe or a service manager's stdin says no.
        assert!(!asks_before_updating(Confirm::Ask, None, false));
    }

    #[test]
    fn only_an_explicit_yes_answers_the_question() {
        for yes in ["y", "Y", "yes", "YES", " yes \n"] {
            assert!(answered_yes(yes), "{yes:?}");
        }
        for no in ["", "\n", "n", "no", "yeah", "sure", "1"] {
            assert!(!answered_yes(no), "{no:?}");
        }
    }

    #[test]
    fn a_target_is_a_sandbox_or_one_of_its_agents() {
        let target: ChannelTarget = "home".parse().unwrap();
        assert_eq!((target.sandbox.as_str(), target.agent), ("home", None));
        let target: ChannelTarget = "home/main".parse().unwrap();
        assert_eq!(target.agent.unwrap().as_str(), "main");
        for bad in ["home/", "/main", "home/main/x", "Home"] {
            assert!(bad.parse::<ChannelTarget>().is_err(), "{bad}");
        }
    }

    /// A finished update whose `runtime update` audit entry could not be
    /// written, `succeeded` or not, its services as `services` left them.
    fn update_unrecorded(succeeded: bool, services: ServicesAfter) -> UpdateEnd {
        UpdateEnd {
            kind: RuntimeKind::Hermes,
            updated: succeeded,
            succeeded,
            before: RuntimeVersion::new("0.23.1"),
            after: succeeded.then(|| Ok(RuntimeVersion::new("0.23.2").unwrap())),
            session: enclos::engine::SessionEnd {
                session: enclos::model::session::SessionId(7),
                exit: if succeeded { 0 } else { 1 },
                signal: None,
                left: enclos::engine::Left::Nothing,
                notes: Vec::new(),
                restarting: false,
            },
            release: None,
            policy: 3,
            policy_missing: Vec::new(),
            services,
            running_work: RunningWork::Count {
                count: 0,
                agents: Vec::new(),
            },
            stopped_after: None,
            log: "/data/enclos/sandboxes/lab/logs/update.log".into(),
            unrecorded: Some("disk full".to_owned()),
            services_error: None,
            cancelled: false,
        }
    }

    /// The run's final audit entry could not be written after the updater
    /// ran, its version was recorded and its services were started again:
    /// the document still says the version, the log and the services, with
    /// why the entry is missing, and the command fails. The updater's own
    /// failure is said first when it failed too.
    #[test]
    fn an_update_whose_audit_entry_is_lost_still_says_what_it_did() {
        let sandbox: SandboxName = "lab".parse().unwrap();
        let log_shown = "~/sandboxes/lab/logs/update.log";
        let end = update_unrecorded(true, ServicesAfter::StartedAgain);
        assert_eq!(update_code(&end), exit::ERROR);
        let message = update_error_message(&end, "Hermes", &sandbox, log_shown);
        let document = output::with_error(
            update_document(&end, &sandbox, None),
            update_code(&end),
            || message.clone(),
        );
        assert_eq!(document["updated"], true);
        assert_eq!(document["version_before"], "0.23.1");
        assert_eq!(document["version_after"], "0.23.2");
        assert_eq!(document["services"], "started again");
        assert_eq!(
            document["log"],
            "/data/enclos/sandboxes/lab/logs/update.log"
        );
        assert_eq!(document["audit_unrecorded"], "disk full");
        let said = document["error"]["message"].as_str().unwrap();
        assert!(said.contains("the update of sandbox lab ran"), "{said}");
        assert!(said.contains("could not be written (disk full)"), "{said}");
        assert!(!said.contains("There is no rollback"), "{said}");

        let end = update_unrecorded(false, ServicesAfter::StartedMeanwhile);
        let said = update_error_message(&end, "Hermes", &sandbox, log_shown);
        assert!(
            said.starts_with("the Hermes updater exited with 1"),
            "{said}"
        );
        assert!(
            said.contains("installed during the update are running again"),
            "{said}"
        );
        assert!(
            said.contains("Also, the update of sandbox lab ran"),
            "{said}"
        );

        // Written, the code is the updater's alone, and nothing is added.
        let mut end = update_unrecorded(true, ServicesAfter::StartedAgain);
        end.unrecorded = None;
        assert_eq!(update_code(&end), exit::OK);
        assert_eq!(
            update_document(&end, &sandbox, None)["audit_unrecorded"],
            json!(null)
        );
    }

    /// After an updater that succeeded, a step 9 that could not put the
    /// services back, or a stop that cancelled the update, fails the command
    /// while the document keeps the versions, the log and the services; the
    /// text names the log too, also when only the final audit entry failed.
    #[test]
    fn an_update_whose_services_or_stop_got_in_the_way_still_says_what_it_did() {
        let sandbox: SandboxName = "lab".parse().unwrap();
        let log_shown = "~/sandboxes/lab/logs/update.log";
        let mut end = update_unrecorded(true, ServicesAfter::NotReconciled);
        end.unrecorded = None;
        end.services_error =
            Some("its services were not started again (would not install gateway)".to_owned());
        assert_eq!(update_code(&end), exit::ERROR);
        let message = update_error_message(&end, "Hermes", &sandbox, log_shown);
        let document = output::with_error(
            update_document(&end, &sandbox, None),
            update_code(&end),
            || message.clone(),
        );
        assert_eq!(document["version_after"], "0.23.2");
        assert_eq!(document["services"], ServicesAfter::NotReconciled.as_str());
        assert_eq!(
            document["services_error"],
            "its services were not started again (would not install gateway)"
        );
        assert_eq!(document["cancelled"], false);
        let said = document["error"]["message"].as_str().unwrap();
        assert!(
            said.contains("the update of sandbox lab ran, but its services were not started again"),
            "{said}"
        );
        assert!(said.contains(log_shown), "{said}");

        let mut end = update_unrecorded(false, ServicesAfter::NotInstalled);
        end.unrecorded = None;
        end.cancelled = true;
        assert_eq!(update_code(&end), exit::ERROR);
        let said = update_error_message(&end, "Hermes", &sandbox, log_shown);
        assert!(
            said.starts_with("the Hermes updater exited with 1"),
            "{said}"
        );
        assert!(
            said.contains("Also, a `sandbox stop` of sandbox lab cancelled the update"),
            "{said}"
        );
        assert_eq!(update_document(&end, &sandbox, None)["cancelled"], true);

        // Only the final entry lost: the log is named all the same.
        let end = update_unrecorded(true, ServicesAfter::StartedAgain);
        let said = update_error_message(&end, "Hermes", &sandbox, log_shown);
        assert!(said.contains(&format!("Its log is {log_shown}")), "{said}");
    }

    #[test]
    fn a_failed_update_is_worded_from_the_services_it_recorded() {
        struct Row {
            name: &'static str,
            services: ServicesAfter,
            before: Option<&'static str>,
            must_contain: &'static str,
            must_not_contain: &'static [&'static str],
        }

        let rows = [
            Row {
                name: "started again with prior version",
                services: ServicesAfter::StartedAgain,
                before: Some("0.23.1"),
                must_contain: "services are running again",
                must_not_contain: &["stopped", "without services"],
            },
            Row {
                name: "started again without prior version",
                services: ServicesAfter::StartedAgain,
                before: None,
                must_contain: "services are running again",
                must_not_contain: &["stopped", "without services"],
            },
            Row {
                name: "running without services with prior version",
                services: ServicesAfter::NotInstalledRunning,
                before: Some("0.23.1"),
                must_contain: "the sandbox runs without services",
                must_not_contain: &["stopped", "running again"],
            },
            Row {
                name: "running without services without prior version",
                services: ServicesAfter::NotInstalledRunning,
                before: None,
                must_contain: "the sandbox runs without services",
                must_not_contain: &["stopped", "running again"],
            },
            Row {
                name: "stopped with prior version",
                services: ServicesAfter::NotInstalled,
                before: Some("0.23.1"),
                must_contain: "the sandbox was stopped",
                must_not_contain: &["running again", "runs without services"],
            },
            Row {
                name: "stopped without prior version",
                services: ServicesAfter::NotInstalled,
                before: None,
                must_contain: "the sandbox was stopped",
                must_not_contain: &["running again", "runs without services"],
            },
        ];

        let sandbox: SandboxName = "lab".parse().unwrap();
        let log_shown = "~/sandboxes/lab/logs/update.log";

        for row in rows {
            let before = row.before.map(|v| RuntimeVersion::new(v).unwrap());
            let msg = update_failure_message(
                "Hermes",
                "exited with 1",
                &sandbox,
                log_shown,
                before.as_ref(),
                row.services,
            );
            assert!(
                msg.contains(row.must_contain),
                "{}: expected {:?} in {:?}",
                row.name,
                row.must_contain,
                msg
            );
            for forbidden in row.must_not_contain {
                assert!(
                    !msg.contains(forbidden),
                    "{}: did not expect {:?} in {:?}",
                    row.name,
                    forbidden,
                    msg
                );
            }
            assert!(
                msg.contains(log_shown),
                "{}: expected log path {:?} in {:?}",
                row.name,
                log_shown,
                msg
            );
            assert!(
                msg.contains("There is no rollback"),
                "{}: expected rollback notice in {:?}",
                row.name,
                msg
            );
            if row.before.is_some() {
                assert!(
                    msg.contains("Hermes 0.23.1 stays recorded"),
                    "{}: expected recorded version in {:?}",
                    row.name,
                    msg
                );
            }
        }
    }
}
