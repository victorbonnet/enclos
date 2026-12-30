//! `enclos sandbox`: create, list, show, start, stop, restart and remove
//! sandboxes.

use clap::{Args, Subcommand};
use serde_json::{Value, json};

use super::output;
use enclos::engine::{
    Engine, HostPauseRead, HostPauseWord, PROXY_WAIT, PauseOutcome, PauseReport, PauseScope,
    ResumeOutcome, ResumeReport, SandboxPauseRead, SandboxSpec, SandboxStarted, SandboxView,
    ServiceLine, StopReport, printable_line,
};
use enclos::error::{Result, exit};
use enclos::model::audit::Actor;
use enclos::model::count;
use enclos::model::plan::{Confirm, Plan, Planned};
use enclos::model::policy::TemplateName;
use enclos::model::sandbox::{BackendKind, SandboxName, SandboxState};
use enclos::model::session::SessionKind;
use enclos::model::unenforced::UnenforcedField;
use enclos::service::{ServiceLabel, ServiceStatus};

#[derive(Args)]
pub struct SandboxArgs {
    #[command(subcommand)]
    verb: SandboxVerb,
}

#[derive(Subcommand)]
enum SandboxVerb {
    /// Create a sandbox with its own home, policy and proxy port.
    Create {
        name: SandboxName,
        /// The isolation technology: seatbelt (macOS) or bubblewrap
        /// (Linux). Without it, the default backend `enclos init` wrote to
        /// config.toml for this host.
        #[arg(long)]
        backend: Option<BackendKind>,
        /// The policy it starts from, required so the widest is never
        /// picked by leaving it out: minimal (only what is listed; from
        /// `runtime install` on, the runtime's hosts), assistant (the
        /// public web) or autonomous (Seatbelt only: writes
        /// everywhere but keys, enclos's files and program and the shell's
        /// startup files, any port; higher risk) (design §7, ADR 0058).
        #[arg(long)]
        template: TemplateName,
        /// Run with this field not applied where this host does not enforce
        /// it, such as `memory` without the memory controller; recorded in
        /// the audit log, and kept until the field's value changes.
        #[arg(long, value_name = "FIELD")]
        accept_unenforced: Vec<UnenforcedField>,
    },
    /// List sandboxes.
    List,
    /// Show a sandbox: its state, policy version, sessions and their processes.
    Show { name: SandboxName },
    /// Run each sandbox's proxy and its runtime's services in the background, now and at each login.
    Start {
        #[arg(required = true)]
        names: Vec<SandboxName>,
        /// Run with this field not applied where this host does not enforce
        /// it, such as `memory` without the memory controller; recorded in
        /// the audit log, and kept until the field's value changes.
        #[arg(long, value_name = "FIELD")]
        accept_unenforced: Vec<UnenforcedField>,
    },
    /// Stop every service, session and process of each sandbox.
    Stop {
        #[arg(required = true)]
        names: Vec<SandboxName>,
    },
    /// Stop each sandbox, then start its services again under the active policy.
    Restart {
        #[arg(required = true)]
        names: Vec<SandboxName>,
        /// Run with this field not applied where this host does not enforce
        /// it, such as `memory` without the memory controller; recorded in
        /// the audit log, and kept until the field's value changes.
        #[arg(long, value_name = "FIELD")]
        accept_unenforced: Vec<UnenforcedField>,
    },
    /// Pause runtime services so agents stop running, keeping sandboxes and open sessions in place.
    Pause {
        /// Pause every sandbox on this host.
        #[arg(long, conflicts_with = "names", required_unless_present = "names")]
        all: bool,
        /// Sandboxes to pause.
        #[arg(conflicts_with = "all", required_unless_present = "all")]
        names: Vec<SandboxName>,
    },
    /// Resume runtime services stopped by `sandbox pause`.
    Resume {
        /// Resume every paused sandbox on this host.
        #[arg(long, conflicts_with = "names", required_unless_present = "names")]
        all: bool,
        /// Sandboxes to resume.
        #[arg(conflicts_with = "all", required_unless_present = "all")]
        names: Vec<SandboxName>,
    },
    /// Remove a stopped sandbox and its secrets, and its home unless
    /// --keep-data.
    Rm {
        name: SandboxName,
        /// Keep the sandbox's folder and home on disk; its secrets go
        /// still.
        #[arg(long)]
        keep_data: bool,
    },
}

/// The fields `args` accepts running not enforced (ADR 0038).
pub fn accepted_unenforced(args: &SandboxArgs) -> Vec<UnenforcedField> {
    match &args.verb {
        SandboxVerb::Create {
            accept_unenforced, ..
        }
        | SandboxVerb::Start {
            accept_unenforced, ..
        }
        | SandboxVerb::Restart {
            accept_unenforced, ..
        } => accept_unenforced.clone(),
        _ => Vec::new(),
    }
}

pub fn run(engine: &Engine, by: &Actor, confirm: Confirm, args: SandboxArgs) -> Result<u8> {
    match args.verb {
        SandboxVerb::Create {
            name,
            backend,
            template,
            ..
        } => {
            let backend = match backend {
                Some(kind) => kind,
                None => engine.default_backend()?,
            };
            let autonomous = template.to_string() == "autonomous";
            if autonomous {
                eprintln!("{AUTONOMOUS_WARNING}");
            }
            let planned = engine.create_sandbox(
                by,
                SandboxSpec {
                    name,
                    backend,
                    template,
                },
                confirm,
            )?;
            match (planned, output::json()) {
                (Planned::DryRun(plan), _) => output::show_plan(&plan),
                (Planned::Done(r), true) => output::emit(&json!({
                    "sandbox": r.name.to_string(),
                    "backend": r.backend.to_string(),
                    "template": r.created_from.to_string(),
                    "policy_version": 1,
                    "proxy_port": r.proxy_port,
                })),
                (Planned::Done(r), false) => println!(
                    "Created sandbox {} ({}, template {}), policy v1, proxy port {}.\nConnect with `enclos connect {}`.",
                    r.name, r.backend, r.created_from, r.proxy_port, r.name
                ),
            }
        }
        SandboxVerb::List => {
            let views = engine.list_sandboxes()?;
            let host_pause = engine.read_host_pause();
            match output::json() {
                true => output::emit(&json!({
                    "sandboxes": views.iter().map(list_json).collect::<Vec<_>>(),
                    "pause": host_pause,
                })),
                false => print_list(&views, &host_pause),
            }
        }
        SandboxVerb::Show { name } => {
            let view = engine.show_sandbox(&name)?;
            let host_pause = engine.read_host_pause();
            // The view first: what follows can fail, and the view is what
            // is read when state is broken. In JSON, such a failure is an
            // `error` beside the view, what was read kept and the rest left
            // null.
            if !output::json() {
                print_show(&view, &host_pause);
            }
            // Agents are the runtime's: nothing to list without one.
            let agents = || -> Result<_> {
                Ok(match engine.runtime(&name)?.is_some() {
                    true => Some((
                        engine.agents(&name)?,
                        super::agent::check_notes(engine, &name, true)?,
                    )),
                    false => None,
                })
            };
            if output::json() {
                let mut shown = show_json(&view);
                for field in ["services", "agents", "notes"] {
                    shown[field] = Value::Null;
                }
                let read = engine.service_status(&name).and_then(|services| {
                    shown["services"] = json!(
                        services
                            .iter()
                            .map(|(label, status)| ServiceLine::new(label, status.clone()))
                            .collect::<Vec<_>>()
                    );
                    agents()
                });
                let (code, shown) = match read {
                    Ok(agents) => {
                        shown["agents"] = match &agents {
                            Some((agents, _)) => {
                                agents.iter().map(|a| json!(a.name.to_string())).collect()
                            }
                            None => Value::Null,
                        };
                        shown["notes"] = agents
                            .as_ref()
                            .map_or_else(Vec::new, |(_, notes)| notes.clone())
                            .into();
                        (exit::OK, shown)
                    }
                    Err(e) => output::with_failure(shown, &e),
                };
                output::emit(&shown);
                return Ok(code);
            }
            // Each part printed before the next is read, which can fail.
            for (label, status) in engine.service_status(&name)? {
                let state = match status {
                    ServiceStatus::Running { pid } => format!("running (pid {pid})"),
                    ServiceStatus::Loaded => "loaded, not running".to_owned(),
                    ServiceStatus::NotLoaded => "not loaded".to_owned(),
                };
                println!("  service {label}: {state}");
            }
            if let Some((agents, notes)) = agents()? {
                let list: Vec<String> = agents.iter().map(|a| a.name.to_string()).collect();
                println!(
                    "  agents: {}",
                    if list.is_empty() {
                        "none".to_owned()
                    } else {
                        list.join(", ")
                    }
                );
                for note in notes {
                    println!("  {note}");
                }
            }
        }
        SandboxVerb::Start { names, .. } => {
            return each(
                &names,
                |n| engine.require_sandbox(n),
                |name| start(engine, by, name, confirm),
            );
        }
        SandboxVerb::Stop { names } => {
            return each(
                &names,
                |n| engine.require_sandbox(n),
                |name| stop(engine, by, name, confirm),
            );
        }
        SandboxVerb::Restart { names, .. } => {
            return each(
                &names,
                |n| engine.require_sandbox(n),
                |name| restart(engine, by, name, confirm),
            );
        }
        SandboxVerb::Pause { all, names } => {
            let scope = match all {
                true => PauseScope::All,
                false => PauseScope::Names(names),
            };
            let report = engine.pause_sandboxes(by, scope, None)?;
            return Ok(emit_pause(&report));
        }
        SandboxVerb::Resume { all, names } => {
            let scope = match all {
                true => PauseScope::All,
                false => PauseScope::Names(names),
            };
            let report = engine.resume_sandboxes(by, scope.clone(), None)?;
            return Ok(emit_resume(&scope, &report));
        }
        SandboxVerb::Rm { name, keep_data } => {
            match engine.remove_sandbox(by, &name, keep_data, confirm)? {
                Planned::DryRun(plan) => output::show_plan(&plan),
                Planned::Done(left) => {
                    // Removed, but not all of it: a script must see that.
                    let code = match left.is_empty() {
                        true => exit::OK,
                        false => exit::ERROR,
                    };
                    if output::json() {
                        output::emit(&output::with_error(
                            json!({
                                "sandbox": name.to_string(),
                                "removed": true,
                                "secrets_left": left.iter().map(|l| json!({
                                    "secret": l.secret.to_string(),
                                    "why": l.why,
                                })).collect::<Vec<_>>(),
                            }),
                            code,
                            || {
                                format!(
                                    "sandbox {name} is removed, but {} of its secrets stay, and no enclos command reaches them any more",
                                    left.len()
                                )
                            },
                        ));
                    } else {
                        println!("Removed sandbox {name}.");
                        for left in &left {
                            eprintln!(
                                "error: secret {} stays, and no enclos command reaches it any more: {}",
                                left.secret, left.why
                            );
                        }
                    }
                    return Ok(code);
                }
            }
        }
    }
    Ok(exit::OK)
}

fn state(s: &SandboxState) -> String {
    match s {
        SandboxState::Created => "created".into(),
        SandboxState::Running => "running".into(),
        SandboxState::Stopped => "stopped".into(),
        SandboxState::Failed { reason } => format!("failed: {reason}"),
    }
}

/// A state as JSON: its word, and why for a failed one, as in `status`.
fn state_json(s: &SandboxState) -> Value {
    json!(s)
}

fn list_json(v: &SandboxView) -> Value {
    let running = v.sessions.iter().filter(|s| !s.gone()).count();
    let mut obj = json!({
        "name": v.record.name.to_string(),
        "backend": v.record.backend.to_string(),
        "template": v.template.to_string(),
        "policy_version": v.policy.as_ref().map(|p| p.version),
        "state": state_json(&v.record.state),
        "sessions_running": running,
        "sessions_gone": v.sessions.len() - running,
    });
    match &v.pause {
        SandboxPauseRead::Readable { paused, why } => {
            obj["paused"] = json!(paused);
            if !paused && let Some(why) = why {
                obj["why"] = json!(why);
            }
        }
        SandboxPauseRead::Unreadable(reason) => {
            obj["paused"] = Value::Null;
            obj["pause_unreadable"] = json!(reason);
        }
    }
    obj
}

fn show_json(v: &SandboxView) -> Value {
    let r = &v.record;
    let mut obj = json!({
        "name": r.name.to_string(),
        "state": state_json(&r.state),
        "backend": r.backend.to_string(),
        "template": v.template.to_string(),
        "proxy_port": r.proxy_port,
        "active_policy": v.policy.as_ref().map(|p| json!({
            "version": p.version,
            "snapshot": p.snapshot.0,
        })),
        "pending_policy": v.pending.as_ref().map(|p| json!({"snapshot": p.snapshot.0})),
        "policy_refused": v.policy_refused,
        "sessions": v.sessions.iter().map(|view| {
            let s = &view.session;
            json!({
                "id": s.id.0,
                "kind": s.kind.as_str(),
                "service": s.service,
                "gone": view.gone(),
                "version": s.version,
                "needs_restart": view.needs_restart,
                "members": view.members.iter().map(|m| output::member(m.pid, &m.command)).collect::<Vec<_>>(),
            })
        }).collect::<Vec<_>>(),
    });
    match &v.pause {
        SandboxPauseRead::Readable { paused, why } => {
            obj["paused"] = json!(paused);
            if !paused && let Some(why) = why {
                obj["why"] = json!(why);
            }
        }
        SandboxPauseRead::Unreadable(reason) => {
            obj["paused"] = Value::Null;
            obj["pause_unreadable"] = json!(reason);
        }
    }
    obj
}

/// What `sandbox create --template autonomous` says first (ADR 0058), on
/// standard error so that it reaches a person whatever the output format.
const AUTONOMOUS_WARNING: &str = "warning: the autonomous template lets the sandbox write wherever you can, your own files included: nothing stops it changing or removing them, and commands are not filtered, so keep backups. Anything the host later runs from a file it wrote, such as a program on your PATH, a Git hook or an app, runs outside the sandbox. It reaches any public address on any port. It still cannot read or write the sensitive paths (keys, credentials, browsers, password managers), enclos's own files or program, change your shell's startup files, or use host services. Only the Seatbelt backend builds it. Narrow it in the sandbox's policy.toml.";

fn print_list(views: &[SandboxView], host_pause: &HostPauseRead) {
    if let Some(line) = host_pause.summary_line() {
        println!("{line}");
    }
    if views.is_empty() {
        // `autonomous` left out on purpose: the hint should not lead a new
        // user to the template that may change their files (ADR 0058).
        println!(
            "No sandboxes yet. Create one with `enclos sandbox create <name> --template minimal|assistant`."
        );
        return;
    }
    let widest = |header: &str, cell: fn(&SandboxView) -> &str| {
        views
            .iter()
            .map(|v| cell(v).len())
            .fold(header.len(), usize::max)
    };
    let name = widest("NAME", |v| v.record.name.as_str());
    let template = widest("TEMPLATE", |v| v.template.as_str());
    let pause_in_force = host_pause.in_force();
    println!(
        "{:<name$}  {:<10}  {:<template$}  {:<8}  STATE",
        "NAME", "BACKEND", "TEMPLATE", "POLICY"
    );
    for v in views {
        let policy = v
            .policy
            .as_ref()
            .map_or("-".to_owned(), |p| format!("v{}", p.version));
        let running = v.sessions.iter().filter(|s| !s.gone()).count();
        let gone = v.sessions.len() - running;
        let sessions = match (running, gone) {
            (0, 0) => String::new(),
            (n, 0) => format!(" ({})", count(n, "session", "sessions")),
            (n, g) => format!(
                " ({}, {g} gone, not recorded)",
                count(n, "session", "sessions")
            ),
        };
        let state_col = match &v.pause {
            SandboxPauseRead::Readable { paused: true, .. } => {
                format!("paused (resume: `enclos sandbox resume {}`)", v.record.name)
            }
            SandboxPauseRead::Readable {
                paused: false,
                why: Some(why),
            } if pause_in_force => {
                format!("{} (not paused: {})", state(&v.record.state), why.plain())
            }
            SandboxPauseRead::Readable { .. } => state(&v.record.state),
            SandboxPauseRead::Unreadable(why) => {
                format!("{} (pause state unreadable: {why})", state(&v.record.state))
            }
        };
        println!(
            "{:<name$}  {:<10}  {:<template$}  {:<8}  {state_col}{sessions}",
            v.record.name, v.record.backend, v.template, policy
        );
    }
}

fn print_show(v: &SandboxView, host_pause: &HostPauseRead) {
    let r = &v.record;
    if v.pause.is_paused() {
        println!(
            "Sandbox {}: paused (resume with `enclos sandbox resume {}` or `--all`)",
            r.name, r.name
        );
    } else {
        println!("Sandbox {}: {}", r.name, state(&r.state));
    }
    if let Some(why) = v.pause.unreadable() {
        println!("  pause state unreadable: {why}");
    } else {
        match host_pause {
            HostPauseRead::Unreadable(why) => println!("  pause state unreadable: {why}"),
            HostPauseRead::Readable(h) if h.word != HostPauseWord::Running => {
                if !v.pause.is_paused()
                    && let Some(why) = v.pause.why()
                {
                    println!("  not paused: {}", why.plain());
                }
                if let Some(line) = h.summary_line() {
                    println!("  host: {line}");
                }
            }
            _ => {}
        }
    }
    println!(
        "  backend {}, template {}, proxy port {}",
        r.backend, v.template, r.proxy_port
    );
    if let Some(p) = &v.policy {
        println!(
            "  active policy v{} (snapshot {})",
            p.version,
            p.snapshot.short()
        );
    }
    if let Some(p) = &v.pending {
        println!(
            "  pending policy (snapshot {}), waiting for `enclos policy apply {}`, which restarts the sandbox into it; `enclos policy show {} --pending` shows it",
            p.snapshot.short(),
            r.name,
            r.name
        );
    }
    if let Some(why) = &v.policy_refused {
        println!("  nothing new starts here, and what runs keeps its policy: {why}");
    }
    let all_gone = v.sessions.iter().all(|s| s.gone());
    if all_gone {
        println!("  no sessions running");
    }
    // `stop` also ends the sessions still running: said, since it asks
    // nothing first.
    let records = match all_gone {
        true => format!("`enclos sandbox stop {}` records its end", r.name),
        false => format!(
            "`enclos sandbox stop {}` records its end, and also stops the sessions still running",
            r.name
        ),
    };
    let active = v.policy.as_ref().map_or(0, |p| p.version);
    for view in &v.sessions {
        let s = &view.session;
        if view.gone() {
            // Nothing ran to record its end (a crash, a restart of the Mac,
            // `enclos` killed): a read records nothing.
            println!(
                "  session {} {}: gone, not recorded; {records}",
                s.id,
                s.kind.as_str(),
            );
        } else if s.kind == SessionKind::Proxy {
            // Outside the sandbox, with the network policy, which is live.
            println!(
                "  proxy, session {}: port {}, network v{active} (live)",
                s.id, r.proxy_port
            );
        } else {
            let restart = session_restart_notice(view.needs_restart);
            println!(
                "  session {} {}: network v{active} (live)  files, programs, resources v{} (at launch){restart}",
                s.id,
                s.kind.as_str(),
                s.version
            );
        }
        // A member's command is the sandbox's to write: shown escaped.
        for m in &view.members {
            println!("{}", member_line(m.pid, &m.command));
        }
    }
}

/// Runs `verb` on each sandbox named, in order, once `known` accepted every
/// name, so a mistyped name changes nothing. A sandbox named twice is done
/// once. A sandbox that fails is said, as for a single one, and the next
/// one is still done: one that cannot stop does not keep the others
/// running. The exit code is the highest of theirs. In JSON, each one's
/// result, or error, is one element of `sandboxes`, and an `error` beside
/// them says that it failed, or how many of them did.
fn each(
    names: &[SandboxName],
    known: impl Fn(&SandboxName) -> Result<()>,
    verb: impl FnMut(&SandboxName) -> Result<(u8, Value)>,
) -> Result<u8> {
    let (code, document) = each_into(names, known, verb, output::json())?;
    if output::json() {
        output::emit(&document);
    }
    Ok(code)
}

/// [`each`] without emitting the document: returns the code and the
/// document; with `json` false, each failure of `verb` is said on stderr as
/// it happens.
fn each_into(
    names: &[SandboxName],
    known: impl Fn(&SandboxName) -> Result<()>,
    mut verb: impl FnMut(&SandboxName) -> Result<(u8, Value)>,
    json: bool,
) -> Result<(u8, Value)> {
    let mut seen = Vec::new();
    for name in names {
        if !seen.contains(&name) {
            known(name)?;
            seen.push(name);
        }
    }
    let mut code = exit::OK;
    let mut failed = 0;
    let mut results = Vec::new();
    let count = seen.len();
    for name in seen {
        let one = match verb(name) {
            Ok((code, result)) => {
                results.push(result);
                code
            }
            Err(e) => {
                let (code, failed) = output::with_failure(json!({"sandbox": name.to_string()}), &e);
                results.push(failed);
                if !json {
                    eprintln!("error: {e}");
                }
                code
            }
        };
        failed += usize::from(one != exit::OK);
        code = code.max(one);
    }
    let document = output::with_error(json!({ "sandboxes": results }), code, || match count {
        1 => "the sandbox failed: see its error".to_owned(),
        count => format!("{failed} of the {count} sandboxes failed: see each one's error"),
    });
    Ok((code, document))
}

fn start(engine: &Engine, by: &Actor, name: &SandboxName, confirm: Confirm) -> Result<(u8, Value)> {
    if confirm == Confirm::DryRun {
        let labels = engine.service_labels(name)?;
        let plan = Plan {
            changes: would_start(name, &labels),
            ..Plan::default()
        };
        return Ok((exit::OK, planned_start(name, &plan, &labels)));
    }
    print_started(engine, name, &engine.start_sandbox(by, name)?)
}

fn stop(engine: &Engine, by: &Actor, name: &SandboxName, confirm: Confirm) -> Result<(u8, Value)> {
    Ok(match engine.stop_sandbox(by, name, confirm)? {
        Planned::DryRun(plan) => {
            if !output::json() {
                plan.changes.iter().for_each(|c| println!("Would {c}."));
            }
            let mut planned = output::plan(&plan);
            planned["sandbox"] = json!(name.to_string());
            (exit::OK, planned)
        }
        Planned::Done(report) => print_stop(name, &report),
    })
}

fn restart(
    engine: &Engine,
    by: &Actor,
    name: &SandboxName,
    confirm: Confirm,
) -> Result<(u8, Value)> {
    // Before anything stops: a policy whose limits enclos could not set
    // would stop the sandbox and then not start it again.
    if confirm != Confirm::DryRun {
        engine.check_start_limits(name)?;
    }
    match engine.stop_sandbox(by, name, confirm)? {
        Planned::DryRun(mut plan) => {
            // One plan: the stop's changes, then the start's.
            let labels = engine.service_labels(name)?;
            plan.changes.extend(would_start(name, &labels));
            Ok((exit::OK, planned_start(name, &plan, &labels)))
        }
        Planned::Done(report) => match print_stop(name, &report) {
            (exit::OK, stopped) => {
                let started = engine
                    .start_sandbox(by, name)
                    .and_then(|started| print_started(engine, name, &started));
                match started {
                    Ok((code, started)) => {
                        let mut out = std::io::stdout().lock();
                        Ok(finish_restart_with(
                            name,
                            &report,
                            code,
                            stopped,
                            started,
                            output::json(),
                            &mut out,
                        ))
                    }
                    // Stopped, then not started: in JSON, both are said.
                    Err(e) if output::json() => Ok(output::with_failure(
                        json!({"sandbox": name.to_string(), "stop": stopped}),
                        &e,
                    )),
                    Err(e) => Err(e),
                }
            }
            (code, stopped) => Ok((code, not_restarted(name, code, stopped))),
        },
    }
}

/// The notice `enclos sandbox show` prints beside a session whose launch-time
/// rules differ from the active policy's (ADR 0019).
fn session_restart_notice(needs_restart: bool) -> &'static str {
    match needs_restart {
        true => "  (restart to apply the active policy's file, program or resource rules)",
        false => "",
    }
}

/// The reconnect instruction printed by `enclos sandbox restart` when it ended
/// one or more interactive sessions, matching `enclos policy apply` (ADR 0019).
fn reconnect_hint(name: &SandboxName, report: &StopReport) -> Option<String> {
    (!report.stopped_interactive.is_empty())
        .then(|| format!("To use it in a terminal again: `enclos connect {name}`."))
}

fn finish_restart_with(
    name: &SandboxName,
    report: &StopReport,
    code: u8,
    stopped: Value,
    mut started: Value,
    json_mode: bool,
    out: &mut impl std::io::Write,
) -> (u8, Value) {
    if !json_mode && let Some(hint) = reconnect_hint(name, report) {
        let _ = writeln!(out, "{hint}");
    }
    started["stop"] = stopped;
    (code, started)
}

/// A restart whose stop failed, shaped as one whose start failed: the stop
/// under `stop`, and why the sandbox was not started again beside it.
fn not_restarted(name: &SandboxName, code: u8, stopped: Value) -> Value {
    output::with_error(
        json!({"sandbox": name.to_string(), "stop": stopped}),
        code,
        || format!("sandbox {name} did not stop, so it was not started again: see `stop`"),
    )
}

/// The line a stop that ended everything prints, and what a stop that left
/// processes running says it ended, each count agreeing with its noun.
fn stop_lines(name: &SandboxName, report: &StopReport) -> (String, String) {
    let gone = match report.gone.len() {
        0 => String::new(),
        n => format!(", {n} found gone and recorded"),
    };
    let ended = format!(
        "{} ended{gone}",
        count(report.stopped.len(), "session", "sessions")
    );
    let stopped = format!(
        "Stopped sandbox {name}: {} removed, {ended}.",
        count(report.services.len(), "service", "services")
    );
    (stopped, ended)
}

/// Says how a stop went, in text; returns its code and, for JSON, its
/// report.
pub(super) fn print_stop(name: &SandboxName, report: &StopReport) -> (u8, Value) {
    let code = match report.survivors.is_empty() {
        true => exit::OK,
        false => exit::ERROR,
    };
    let value = json!({
        "sandbox": name.to_string(),
        "stopped": report.survivors.is_empty(),
        "services_removed": report.services.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "sessions_ended": report.stopped.iter().map(|s| s.0).collect::<Vec<_>>(),
        "sessions_gone": report.gone.iter().map(|s| s.0).collect::<Vec<_>>(),
        "survivors": report.survivors.iter().flat_map(|(session, survivors)| {
            survivors.iter().map(move |s| json!({
                "session": session.0,
                "pid": s.member.pid,
                "command": s.member.command,
                "why": s.why.describe(),
            }))
        }).collect::<Vec<_>>(),
    });
    // The same words in text and in JSON.
    let what_now = format!(
        "End them, then run `enclos sandbox stop {name}` again; until then `enclos sandbox rm {name}` refuses."
    );
    let survivors = report.survivors.iter().map(|(_, s)| s.len()).sum::<usize>();
    let value = output::with_error(value, code, || {
        format!(
            "sandbox {name} is marked failed: {} survived stop. {what_now}",
            count(survivors, "process", "processes")
        )
    });
    if output::json() {
        return (code, value);
    }
    let (stopped, ended) = stop_lines(name, report);
    if report.survivors.is_empty() {
        println!("{stopped}");
        return (code, value);
    }
    eprintln!("error: sandbox {name} is marked failed: some processes survived stop ({ended}):");
    for (session, survivors) in &report.survivors {
        for s in survivors {
            eprintln!(
                "  session {session}: pid {} {}: {}",
                s.member.pid,
                printable_line(&s.member.command),
                s.why.describe()
            );
        }
    }
    eprintln!("{what_now}");
    (code, value)
}

/// The services a start would install and start, as sentences.
fn would_start(name: &SandboxName, labels: &[ServiceLabel]) -> Vec<String> {
    labels
        .iter()
        .map(|label| format!("install and start the service {label} of sandbox {name}"))
        .collect()
}

/// A dry run of a start or a restart: in text, its `Would …` lines; for
/// JSON, the plan with the sandbox and the services it would start.
fn planned_start(name: &SandboxName, plan: &Plan, labels: &[ServiceLabel]) -> Value {
    if !output::json() {
        plan.changes.iter().for_each(|c| println!("Would {c}."));
    }
    let mut planned = output::plan(plan);
    planned["sandbox"] = json!(name.to_string());
    planned["would_start"] = labels.iter().map(ToString::to_string).collect();
    planned
}

/// Reports the services installed, once the proxy runs: the services start
/// on their own, and a proxy whose port is taken never does. Returns its
/// code and, for JSON, the start; the services are said installed even
/// when whether the proxy started cannot be checked.
pub(super) fn print_started(
    engine: &Engine,
    name: &SandboxName,
    started: &SandboxStarted,
) -> Result<(u8, Value)> {
    let labels = &started.labels;
    // Said in text as the start installed the services.
    let mut value = json!({
        "sandbox": name.to_string(),
        "services": labels.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "not_enforced": output::not_enforced(&started.not_enforced),
        "proxy_started": null,
    });
    let shown = labels
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let started = match engine.proxy_started(name, PROXY_WAIT) {
        Ok(started) => started,
        Err(e) => {
            let e = enclos::error::Error::WithContext {
                what: format!(
                    "the services of sandbox {name} are installed, and are tried again at each login until `enclos sandbox stop {name}`; whether its proxy started could not be checked: {e}"
                ),
                error: Box::new(e),
            };
            if output::json() {
                return Ok(output::with_failure(value, &e));
            }
            println!("Installed the services of sandbox {name}: {shown}.");
            return Err(e);
        }
    };
    value["proxy_started"] = json!(started);
    let code = match started {
        true => exit::OK,
        false => exit::ERROR,
    };
    // The same words in text and in JSON.
    let not_started = format!(
        "the proxy of sandbox {name} has not started after {} seconds. See `enclos logs {name}` and `enclos sandbox show {name}`; the services stay installed and are tried again until `enclos sandbox stop {name}`",
        PROXY_WAIT.as_secs()
    );
    let value = output::with_error(value, code, || not_started.clone());
    if output::json() {
        return Ok((code, value));
    }
    let labels = shown;
    if started {
        println!("Started sandbox {name} in the background: {labels}.");
        println!(
            "It starts again at each login until `enclos sandbox stop {name}`. Logs: `enclos logs {name}`."
        );
        return Ok((code, value));
    }
    println!("Installed the services of sandbox {name}: {labels}.");
    eprintln!("error: {not_started}.");
    Ok((code, value))
}

/// A member of a session, as `sandbox show` lists it: its command is the
/// sandbox's to write, so shown escaped.
fn member_line(pid: u32, command: &str) -> String {
    format!("    pid {pid:<7} {}", printable_line(command))
}

fn emit_pause(report: &PauseReport) -> u8 {
    let code = if report.any_failed() || report.host_unreadable() {
        exit::ERROR
    } else {
        exit::OK
    };
    if output::json() {
        let items: Vec<Value> = report
            .sandboxes
            .iter()
            .map(|s| {
                let mut item = json!({
                    "sandbox": s.sandbox.to_string(),
                    "outcome": s.outcome,
                    "services": s.services,
                    "agents": s.agents,
                });
                if let Some(err) = &s.error {
                    item["error"] = json!({
                        "kind": "error",
                        "exit_code": exit::ERROR,
                        "message": err,
                    });
                }
                item
            })
            .collect();
        let failed = report
            .sandboxes
            .iter()
            .filter(|s| s.outcome == PauseOutcome::WouldNotStop)
            .count();
        let (paused, partly) = match &report.host {
            HostPauseRead::Readable(h) => (
                json!(h.word == HostPauseWord::Paused),
                json!(h.word == HostPauseWord::PartlyPaused),
            ),
            HostPauseRead::Unreadable(_) => (Value::Null, Value::Null),
        };
        let doc = output::with_error(
            json!({
                "sandboxes": items,
                "paused": paused,
                "partly": partly,
                "host": &report.host,
            }),
            code,
            || {
                if failed > 0 {
                    format!(
                        "{} could not stop: see each one's error",
                        count(failed, "sandbox", "sandboxes")
                    )
                } else if let HostPauseRead::Unreadable(why) = &report.host {
                    format!("pause state unreadable: {why}")
                } else {
                    "pause failed".to_owned()
                }
            },
        );
        output::emit(&doc);
        return code;
    }

    for s in &report.sandboxes {
        let agents_note = match s.agents.is_empty() {
            true => String::new(),
            false => format!(" (agents: {})", s.agents.join(", ")),
        };
        match s.outcome {
            PauseOutcome::Paused => {
                if s.services.is_empty() {
                    println!("Paused sandbox {}{agents_note}.", s.sandbox);
                } else {
                    println!(
                        "Paused sandbox {}: stopped {}{agents_note}.",
                        s.sandbox,
                        s.services.join(", ")
                    );
                }
            }
            PauseOutcome::NothingToPause => {
                println!(
                    "Sandbox {}: nothing to pause (no runtime services installed){agents_note}.",
                    s.sandbox
                );
            }
            PauseOutcome::WouldNotStop => {
                let err = s.error.as_deref().unwrap_or("could not stop");
                eprintln!("error: sandbox {}: would not stop: {err}", s.sandbox);
            }
        }
    }
    match &report.host {
        HostPauseRead::Readable(h) => match h.summary_line() {
            Some(line) => println!("{line}."),
            None => println!("Running."),
        },
        HostPauseRead::Unreadable(why) => {
            eprintln!("error: pause state unreadable: {why}.");
        }
    }
    code
}

fn resume_exit_code(report: &ResumeReport) -> u8 {
    if report.any_failed() || report.host_unreadable() || report.cleanup_failed() {
        exit::ERROR
    } else {
        exit::OK
    }
}

fn resume_cleanup_prefix(report: &ResumeReport) -> &'static str {
    if report
        .sandboxes
        .iter()
        .any(|s| s.outcome == ResumeOutcome::Resumed)
    {
        "the services were resumed"
    } else {
        "the resume ran"
    }
}

fn resume_cleanup_notice(scope: &PauseScope, report: &ResumeReport, err: &str) -> String {
    let args = match scope {
        PauseScope::All => "--all".to_owned(),
        PauseScope::Names(names) => names
            .iter()
            .map(SandboxName::as_str)
            .collect::<Vec<_>>()
            .join(" "),
    };
    format!(
        "error: {} but the pause record could not be cleaned up: {err}. Run `enclos sandbox resume {args}` again.",
        resume_cleanup_prefix(report)
    )
}

fn resume_json_error_message(report: &ResumeReport) -> String {
    let failed = report
        .sandboxes
        .iter()
        .filter(|s| s.outcome == ResumeOutcome::WouldNotStart)
        .count();
    if failed > 0 {
        format!(
            "{} could not start: see each one's error",
            count(failed, "sandbox", "sandboxes")
        )
    } else if let HostPauseRead::Unreadable(why) = &report.host {
        format!("pause state unreadable: {why}")
    } else if let Some(err) = &report.cleanup_error {
        format!(
            "{} but the pause record could not be cleaned up: {err}",
            resume_cleanup_prefix(report)
        )
    } else {
        "resume failed".to_owned()
    }
}

fn emit_resume(scope: &PauseScope, report: &ResumeReport) -> u8 {
    let mut out = std::io::stdout().lock();
    let mut err_out = std::io::stderr().lock();
    emit_resume_with(
        scope,
        report,
        output::json(),
        |doc| output::emit(&doc),
        &mut out,
        &mut err_out,
    )
}

fn emit_resume_with(
    scope: &PauseScope,
    report: &ResumeReport,
    json_mode: bool,
    emit_json: impl FnOnce(Value),
    out: &mut impl std::io::Write,
    err_out: &mut impl std::io::Write,
) -> u8 {
    let code = resume_exit_code(report);
    if json_mode {
        let items: Vec<Value> = report
            .sandboxes
            .iter()
            .map(|s| {
                let mut item = json!({
                    "sandbox": s.sandbox.to_string(),
                    "outcome": s.outcome,
                    "services": s.services,
                    "agents": s.agents,
                });
                if let Some(err) = &s.error {
                    item["error"] = json!({
                        "kind": "error",
                        "exit_code": exit::ERROR,
                        "message": err,
                    });
                }
                item
            })
            .collect();
        let (paused, partly) = match &report.host {
            HostPauseRead::Readable(h) => (
                json!(h.word == HostPauseWord::Paused),
                json!(h.word == HostPauseWord::PartlyPaused),
            ),
            HostPauseRead::Unreadable(_) => (Value::Null, Value::Null),
        };
        let doc = output::with_error(
            json!({
                "sandboxes": items,
                "paused": paused,
                "partly": partly,
                "host": &report.host,
                "cleanup_error": &report.cleanup_error,
            }),
            code,
            || resume_json_error_message(report),
        );
        emit_json(doc);
        return code;
    }

    if report.no_record {
        let _ = writeln!(out, "No pause in force: nothing to resume.");
        if let HostPauseRead::Unreadable(why) = &report.host {
            let _ = writeln!(err_out, "error: pause state unreadable: {why}.");
        }
        return code;
    }
    for s in &report.sandboxes {
        let agents_note = match s.agents.is_empty() {
            true => String::new(),
            false => format!(" (agents: {})", s.agents.join(", ")),
        };
        match s.outcome {
            ResumeOutcome::Resumed => {
                if s.services.is_empty() {
                    let _ = writeln!(out, "Resumed sandbox {}{agents_note}.", s.sandbox);
                } else {
                    let _ = writeln!(
                        out,
                        "Resumed sandbox {}: installed {}{agents_note}.",
                        s.sandbox,
                        s.services.join(", ")
                    );
                }
            }
            ResumeOutcome::NothingToResume => {
                let _ = writeln!(
                    out,
                    "Sandbox {}: nothing to resume{agents_note}.",
                    s.sandbox
                );
            }
            ResumeOutcome::LeftAsItWas => {
                let _ = writeln!(out, "Sandbox {}: left as it was{agents_note}.", s.sandbox);
            }
            ResumeOutcome::WouldNotStart => {
                let err = s.error.as_deref().unwrap_or("could not start");
                let _ = writeln!(err_out, "error: sandbox {}: {err}", s.sandbox);
            }
        }
    }
    if let Some(err) = &report.cleanup_error {
        let _ = writeln!(err_out, "{}", resume_cleanup_notice(scope, report, err));
    }
    match &report.host {
        HostPauseRead::Readable(h) => match h.summary_line() {
            Some(line) => {
                let _ = writeln!(out, "{line}.");
            }
            None => {
                let _ = writeln!(out, "Running.");
            }
        },
        HostPauseRead::Unreadable(why) => {
            let _ = writeln!(err_out, "error: pause state unreadable: {why}.");
        }
    }
    code
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_members_command_is_shown_escaped() {
        let line = member_line(42, "a\u{1b}[31mb\u{202e}c\u{9b}d");
        assert!(!line.contains(['\u{1b}', '\u{202e}', '\u{9b}']), "{line:?}");
        assert!(line.starts_with("    pid 42 "), "{line:?}");
    }
    use enclos::error::Error;

    fn names(list: &[&str]) -> Vec<SandboxName> {
        list.iter().map(|n| n.parse().unwrap()).collect()
    }

    fn known(name: &SandboxName) -> Result<()> {
        match name.as_str() {
            "nope" => Err(Error::NoSuchSandbox {
                name: name.to_string(),
            }),
            _ => Ok(()),
        }
    }

    #[test]
    fn each_sandbox_is_done_once_in_order() {
        let mut done = Vec::new();
        let code = each(&names(&["home", "lab", "home"]), known, |n| {
            done.push(n.to_string());
            Ok((exit::OK, Value::Null))
        });
        assert_eq!(code.unwrap(), exit::OK);
        assert_eq!(done, ["home", "lab"]);
    }

    #[test]
    fn a_name_that_is_no_sandbox_does_nothing() {
        let mut done = Vec::new();
        let got = each(&names(&["home", "nope"]), known, |n| {
            done.push(n.to_string());
            Ok((exit::OK, Value::Null))
        });
        assert!(matches!(got, Err(Error::NoSuchSandbox { .. })), "{got:?}");
        assert!(done.is_empty(), "{done:?}");
    }

    #[test]
    fn one_that_fails_does_not_stop_the_others_and_sets_the_code() {
        let mut done = Vec::new();
        let code = each(&names(&["home", "lab", "work"]), known, |n| {
            done.push(n.to_string());
            match n.as_str() {
                "home" => Err(Error::NoSuchSandbox {
                    name: n.to_string(),
                }),
                "lab" => Ok((exit::ERROR, Value::Null)),
                _ => Ok((exit::OK, Value::Null)),
            }
        });
        assert_eq!(code.unwrap(), exit::ERROR);
        assert_eq!(done, ["home", "lab", "work"]);
    }

    /// A stop that leaves processes running is said in its value whatever
    /// the output: not stopped, each survivor, and an `error` with code 1.
    #[test]
    fn a_stop_that_leaves_processes_says_so_with_an_error() {
        use enclos::lifecycle::stop::{Survivor, Why};
        use enclos::model::session::{Member, SessionId};
        let report = StopReport {
            services: Vec::new(),
            stopped: vec![SessionId(3)],
            stopped_interactive: Vec::new(),
            gone: Vec::new(),
            survivors: vec![(
                SessionId(3),
                vec![Survivor {
                    member: Member {
                        pid: 4242,
                        started: "x".into(),
                        command: "sleep".into(),
                    },
                    why: Why::Survived,
                }],
            )],
        };
        let (code, value) = print_stop(&"home".parse().unwrap(), &report);
        // A restart whose stop failed keeps the stop where a restart puts it.
        let restart = not_restarted(&"home".parse().unwrap(), code, value.clone());
        assert_eq!(restart["stop"]["stopped"], false);
        assert_eq!(restart["stop"]["survivors"][0]["pid"], 4242);
        assert_eq!(restart["error"]["exit_code"], 1);
        assert!(
            restart["error"]["message"]
                .as_str()
                .unwrap()
                .contains("was not started again"),
            "{restart}"
        );
        assert_eq!(code, exit::ERROR);
        assert_eq!(value["stopped"], false);
        assert_eq!(value["survivors"][0]["pid"], 4242);
        assert_eq!(value["survivors"][0]["session"], 3);
        assert_eq!(value["error"]["exit_code"], 1);
        assert!(
            value["error"]["message"]
                .as_str()
                .unwrap()
                .contains("1 process survived stop"),
            "{value}"
        );
    }

    /// A stop's line says "1 session", "1 service", not "1 sessions".
    #[test]
    fn a_stops_counts_agree_with_their_nouns() {
        use enclos::model::session::SessionId;
        let name: SandboxName = "home".parse().unwrap();
        let label = |s: &str| ServiceLabel::parse(s).unwrap();
        let one = StopReport {
            services: vec![label("enclos.home.proxy")],
            stopped: vec![SessionId(3)],
            stopped_interactive: Vec::new(),
            gone: vec![SessionId(4)],
            survivors: Vec::new(),
        };
        let (stopped, ended) = stop_lines(&name, &one);
        assert_eq!(
            stopped,
            "Stopped sandbox home: 1 service removed, 1 session ended, 1 found gone and recorded."
        );
        assert_eq!(ended, "1 session ended, 1 found gone and recorded");
        let none = StopReport {
            services: Vec::new(),
            stopped: Vec::new(),
            stopped_interactive: Vec::new(),
            gone: Vec::new(),
            survivors: Vec::new(),
        };
        assert_eq!(
            stop_lines(&name, &none).0,
            "Stopped sandbox home: 0 services removed, 0 sessions ended."
        );
        let two = StopReport {
            services: vec![label("enclos.home.proxy"), label("enclos.home.gateway")],
            stopped: vec![SessionId(3), SessionId(5)],
            stopped_interactive: Vec::new(),
            gone: Vec::new(),
            survivors: Vec::new(),
        };
        assert_eq!(
            stop_lines(&name, &two).0,
            "Stopped sandbox home: 2 services removed, 2 sessions ended."
        );
    }

    /// One sandbox named: its failure is not counted as one of one.
    #[test]
    fn one_sandbox_that_fails_is_said_as_one() {
        let (_, document) = each_into(
            &names(&["home"]),
            known,
            |_| Ok((exit::ERROR, json!({"sandbox": "home"}))),
            true,
        )
        .unwrap();
        assert_eq!(
            document["error"]["message"],
            "the sandbox failed: see its error"
        );
    }

    /// In JSON, each one's result or error is an element, in order, and an
    /// `error` beside them says that one failed, or how many did.
    #[test]
    fn in_json_each_one_is_an_element_and_the_failures_are_counted() {
        let (code, document) = each_into(
            &names(&["home", "lab", "work"]),
            known,
            |n| match n.as_str() {
                "home" => Err(Error::NoSuchSandbox {
                    name: n.to_string(),
                }),
                "lab" => Ok((exit::ERROR, json!({"sandbox": "lab", "stopped": false}))),
                _ => Ok((exit::OK, json!({"sandbox": "work", "stopped": true}))),
            },
            true,
        )
        .unwrap();
        assert_eq!(code, exit::ERROR);
        let elements = document["sandboxes"].as_array().unwrap();
        assert_eq!(elements[0]["sandbox"], "home");
        assert_eq!(elements[0]["error"]["kind"], "error");
        assert_eq!(elements[1]["stopped"], false);
        assert!(elements[2].get("error").is_none());
        assert_eq!(
            document["error"]["message"],
            "2 of the 3 sandboxes failed: see each one's error"
        );
        assert_eq!(document["error"]["exit_code"], 1);
    }

    #[test]
    fn pause_and_resume_require_all_or_names_and_never_both() {
        use clap::Parser;

        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            args: SandboxArgs,
        }

        // Valid forms: --all alone, or one or more names.
        let parsed = Wrapper::try_parse_from(["sandbox", "pause", "--all"]).unwrap();
        assert!(matches!(
            parsed.args.verb,
            SandboxVerb::Pause {
                all: true,
                ref names
            } if names.is_empty()
        ));
        let parsed = Wrapper::try_parse_from(["sandbox", "pause", "alpha", "beta"]).unwrap();
        assert!(matches!(
            parsed.args.verb,
            SandboxVerb::Pause {
                all: false,
                ref names
            } if names.len() == 2
        ));
        let parsed = Wrapper::try_parse_from(["sandbox", "resume", "--all"]).unwrap();
        assert!(matches!(
            parsed.args.verb,
            SandboxVerb::Resume {
                all: true,
                ref names
            } if names.is_empty()
        ));
        let parsed = Wrapper::try_parse_from(["sandbox", "resume", "alpha"]).unwrap();
        assert!(matches!(
            parsed.args.verb,
            SandboxVerb::Resume {
                all: false,
                ref names
            } if names.len() == 1
        ));

        // Usage errors: neither given, or both forms together.
        for bad in [
            vec!["sandbox", "pause"],
            vec!["sandbox", "pause", "--all", "alpha"],
            vec!["sandbox", "resume"],
            vec!["sandbox", "resume", "--all", "alpha"],
        ] {
            let err = Wrapper::try_parse_from(bad.clone())
                .err()
                .expect("should fail");
            assert_eq!(err.exit_code(), 2, "expected usage exit code 2 for {bad:?}");
        }
    }

    #[test]
    fn emit_resume_cleanup_failure_exits_nonzero_prints_notice_and_emits_json() {
        use enclos::engine::SandboxResumeResult;
        use enclos::engine::pause_state::HostPauseView;

        let alpha: SandboxName = "alpha".parse().unwrap();
        let beta: SandboxName = "beta".parse().unwrap();
        let base_host = HostPauseRead::Readable(HostPauseView {
            word: HostPauseWord::Running,
            revision: 42,
            since: None,
            by: None,
            pause_all: false,
            runs: Vec::new(),
            owed: Vec::new(),
            nothing_to_pause_all: false,
        });

        // 1. Clean resume without cleanup_error exits 0 and emits no notice.
        let ok_report = ResumeReport {
            no_record: false,
            sandboxes: vec![SandboxResumeResult {
                sandbox: alpha.clone(),
                outcome: ResumeOutcome::LeftAsItWas,
                services: Vec::new(),
                agents: Vec::new(),
                error: None,
            }],
            host: base_host.clone(),
            cleanup_error: None,
        };
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        let code = emit_resume_with(
            &PauseScope::Names(vec![alpha.clone()]),
            &ok_report,
            false,
            |_| unreachable!(),
            &mut out,
            &mut err_out,
        );
        assert_eq!(code, exit::OK);
        assert!(err_out.is_empty());

        // 2. Clean-up failure when nothing was resumed (LeftAsItWas only) says
        //    "the resume ran", exits non-zero, and carries cleanup_error in --json.
        let mut no_services_report = ok_report;
        no_services_report.cleanup_error = Some("state lock busy".into());
        let scope_names = PauseScope::Names(vec![alpha.clone(), beta]);
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        let code = emit_resume_with(
            &scope_names,
            &no_services_report,
            false,
            |_| unreachable!(),
            &mut out,
            &mut err_out,
        );
        assert_eq!(code, exit::ERROR);
        let stderr = String::from_utf8(err_out).unwrap();
        assert!(
            stderr.contains(
                "error: the resume ran but the pause record could not be cleaned up: state lock busy. Run `enclos sandbox resume alpha beta` again."
            ),
            "unexpected stderr: {stderr:?}"
        );

        let mut captured = None;
        let json_code = emit_resume_with(
            &scope_names,
            &no_services_report,
            true,
            |doc| captured = Some(doc),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(json_code, exit::ERROR);
        let doc = captured.expect("json doc emitted");
        assert_eq!(doc["cleanup_error"], "state lock busy");
        assert_eq!(
            doc["error"]["message"],
            "the resume ran but the pause record could not be cleaned up: state lock busy"
        );

        // 3. Clean-up failure when at least one sandbox was Resumed keeps
        //    "the services were resumed" in both text and --json.
        let resumed_report = ResumeReport {
            no_record: false,
            sandboxes: vec![SandboxResumeResult {
                sandbox: alpha,
                outcome: ResumeOutcome::Resumed,
                services: vec!["enclos.alpha.gateway".into()],
                agents: Vec::new(),
                error: None,
            }],
            host: base_host,
            cleanup_error: Some("state lock busy".into()),
        };
        let mut out = Vec::new();
        let mut err_out = Vec::new();
        let code = emit_resume_with(
            &PauseScope::All,
            &resumed_report,
            false,
            |_| unreachable!(),
            &mut out,
            &mut err_out,
        );
        assert_eq!(code, exit::ERROR);
        let stderr = String::from_utf8(err_out).unwrap();
        assert!(
            stderr.contains(
                "error: the services were resumed but the pause record could not be cleaned up: state lock busy. Run `enclos sandbox resume --all` again."
            ),
            "unexpected stderr: {stderr:?}"
        );

        let mut captured = None;
        let json_code = emit_resume_with(
            &PauseScope::All,
            &resumed_report,
            true,
            |doc| captured = Some(doc),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert_eq!(json_code, exit::ERROR);
        let doc = captured.expect("json doc emitted");
        assert_eq!(doc["cleanup_error"], "state lock busy");
        assert_eq!(
            doc["error"]["message"],
            "the services were resumed but the pause record could not be cleaned up: state lock busy"
        );
    }

    #[test]
    fn show_restart_notice_mentions_file_program_and_resource_rules() {
        assert_eq!(session_restart_notice(false), "");
        let notice = session_restart_notice(true);
        assert!(
            notice.contains("file, program or resource rules"),
            "{notice:?}"
        );
    }

    #[test]
    fn restart_prints_reconnect_hint_only_when_interactive_session_ended() {
        use enclos::model::session::SessionId;

        let name: SandboxName = "home".parse().unwrap();

        // No sessions stopped -> no reconnect hint.
        let empty = StopReport {
            services: Vec::new(),
            stopped: Vec::new(),
            stopped_interactive: Vec::new(),
            gone: Vec::new(),
            survivors: Vec::new(),
        };
        let mut out = Vec::new();
        finish_restart_with(
            &name,
            &empty,
            exit::OK,
            json!({}),
            json!({}),
            false,
            &mut out,
        );
        assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));

        // Only non-interactive sessions stopped (e.g. proxy/service) -> no hint.
        let non_interactive = StopReport {
            services: Vec::new(),
            stopped: vec![SessionId(1), SessionId(2)],
            stopped_interactive: Vec::new(),
            gone: vec![SessionId(3)],
            survivors: Vec::new(),
        };
        let mut out = Vec::new();
        finish_restart_with(
            &name,
            &non_interactive,
            exit::OK,
            json!({}),
            json!({}),
            false,
            &mut out,
        );
        assert!(out.is_empty(), "{:?}", String::from_utf8_lossy(&out));

        // Interactive session stopped in text mode -> prints reconnect hint.
        let with_interactive = StopReport {
            services: Vec::new(),
            stopped: vec![SessionId(1), SessionId(4)],
            stopped_interactive: vec![SessionId(4)],
            gone: Vec::new(),
            survivors: Vec::new(),
        };
        let mut out = Vec::new();
        finish_restart_with(
            &name,
            &with_interactive,
            exit::OK,
            json!({"stopped": true}),
            json!({"sandbox": "home"}),
            false,
            &mut out,
        );
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "To use it in a terminal again: `enclos connect home`.\n"
        );

        // JSON mode -> never prints text to stdout, preserves `stop` field.
        let mut out = Vec::new();
        let (code, doc) = finish_restart_with(
            &name,
            &with_interactive,
            exit::OK,
            json!({"stopped": true}),
            json!({"sandbox": "home"}),
            true,
            &mut out,
        );
        assert_eq!(code, exit::OK);
        assert!(out.is_empty());
        assert_eq!(doc["stop"]["stopped"], true);
    }

    #[test]
    fn create_and_restart_accept_unenforced_memory_and_help_drops_proposed_autonomous() {
        use clap::{CommandFactory, Parser};

        #[derive(Parser)]
        struct Wrapper {
            #[command(flatten)]
            args: SandboxArgs,
        }

        let created = Wrapper::try_parse_from([
            "sandbox",
            "create",
            "home",
            "--template",
            "assistant",
            "--accept-unenforced",
            "memory",
        ])
        .unwrap();
        assert_eq!(
            accepted_unenforced(&created.args),
            vec![UnenforcedField::Memory]
        );

        let restarted = Wrapper::try_parse_from([
            "sandbox",
            "restart",
            "home",
            "--accept-unenforced",
            "memory",
        ])
        .unwrap();
        assert_eq!(
            accepted_unenforced(&restarted.args),
            vec![UnenforcedField::Memory]
        );

        // `--accept-unenforced exec` stays rejected while `[exec]` is deferred.
        for bad in [
            vec![
                "sandbox",
                "create",
                "home",
                "--template",
                "assistant",
                "--accept-unenforced",
                "exec",
            ],
            vec!["sandbox", "restart", "home", "--accept-unenforced", "exec"],
        ] {
            let err = Wrapper::try_parse_from(bad.clone()).err().unwrap();
            assert_eq!(err.exit_code(), 2, "{bad:?}");
        }

        // `sandbox create --help` no longer labels `autonomous` as `proposed` (ADR 0058).
        let mut cmd = Wrapper::command();
        let create = cmd.find_subcommand_mut("create").unwrap();
        let help = create.render_long_help().to_string();
        assert!(help.contains("autonomous (Seatbelt only:"), "{help}");
        assert!(!help.contains("proposed"), "{help}");
    }
}
