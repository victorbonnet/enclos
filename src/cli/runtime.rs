//! `enclos runtime`: install a runtime in a sandbox, and set up its bot on
//! a messaging channel. Logging it in is the runtime's own command, through
//! `enclos connect` (ADR 0024).

use std::str::FromStr;
use std::time::Duration;

use clap::{Args, Subcommand};
use serde_json::json;

use super::output;
use enclos::engine::{ChannelRequest, ChannelSet, Engine, Setting};
use enclos::error::{Result, exit};
use enclos::model::agent::AgentName;
use enclos::model::audit::Actor;
use enclos::model::channel::{Channel, ChannelUser};
use enclos::model::plan::{Confirm, Planned};
use enclos::model::runtime::RuntimeKind;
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
}

pub fn run(engine: &Engine, by: &Actor, confirm: Confirm, args: RuntimeArgs) -> Result<u8> {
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
    // How the installer ended, and what that leaves recorded: the same in
    // text and in JSON, since a policy left wider must be said.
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
    // A failed fresh install keeps the settings enclos created, and their
    // record, which the next install relies on: say so before "run it again".
    let left = end
        .record_left_note(&sandbox)
        .map(|note| format!(". {note}"))
        .unwrap_or_default();
    if output::json() {
        let code = match end.installed {
            true => exit::OK,
            false => exit::ERROR,
        };
        return Ok(output::conclude(
            install_json(&sandbox, runtime, &end),
            code,
            || {
                format!(
                    "the {shown} installer {ended} in sandbox {sandbox}. {after}{left}. Fix the cause, then run `enclos runtime install {runtime} --sandbox {sandbox}` again"
                )
            },
        ));
    }
    super::connect::report_end(&sandbox, &end.end);
    if !end.installed {
        eprintln!(
            "enclos: the {shown} installer {ended} in sandbox {sandbox}; its output above says why. {after}{left}. Fix the cause, then run `enclos runtime install {runtime} --sandbox {sandbox}` again."
        );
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

#[cfg(test)]
mod tests {
    use super::*;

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
    fn a_target_is_a_sandbox_or_one_of_its_agents() {
        let target: ChannelTarget = "home".parse().unwrap();
        assert_eq!((target.sandbox.as_str(), target.agent), ("home", None));
        let target: ChannelTarget = "home/main".parse().unwrap();
        assert_eq!(target.agent.unwrap().as_str(), "main");
        for bad in ["home/", "/main", "home/main/x", "Home"] {
            assert!(bad.parse::<ChannelTarget>().is_err(), "{bad}");
        }
    }
}
