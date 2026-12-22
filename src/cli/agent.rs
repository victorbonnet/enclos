//! `enclos agent`: the runtime's agents in a sandbox.

use std::path::PathBuf;
use std::str::FromStr;

use clap::{Args, Subcommand};
use serde_json::json;

use super::output;

use enclos::engine::{Added, AgentCheck, AgentRemoved, Engine, FilesKept, Leftover};
use enclos::error::{Result, exit};
use enclos::model::agent::AgentName;
use enclos::model::audit::Actor;
use enclos::model::plan::{Confirm, Planned};
use enclos::model::sandbox::SandboxName;

#[derive(Args)]
pub struct AgentArgs {
    #[command(subcommand)]
    verb: AgentVerb,
}

impl AgentArgs {
    /// Whether the verb runs none of the runtime's programs: only `list`,
    /// which reads the runtime's agents from the sandbox's files.
    pub fn runs_no_program(&self) -> bool {
        matches!(self.verb, AgentVerb::List { .. })
    }

    /// Whether `--restart-now` was given.
    pub fn restart_now(&self) -> bool {
        match &self.verb {
            AgentVerb::Add { restart, .. } | AgentVerb::Import { restart, .. } => {
                restart.restart_now
            }
            _ => false,
        }
    }
}

#[derive(Subcommand)]
enum AgentVerb {
    /// Add an agent, such as `lab/main`: the runtime creates it in the
    /// sandbox, imports it with --from, or enclos tracks one the runtime
    /// already has there.
    Add {
        agent: AgentTarget,
        /// An export the runtime's own command made on the host (for Hermes, `hermes profile export`); the runtime imports it inside the sandbox.
        #[arg(long, value_name = "ARCHIVE")]
        from: Option<PathBuf>,
        #[command(flatten)]
        restart: RestartArgs,
    },
    /// Export complete agent data, credentials, presentation and app history to a private file.
    Export {
        agent: AgentTarget,
        #[arg(long, value_name = "FILE")]
        to: PathBuf,
    },
    /// Import an Enclos export: runtime data, credentials, presentation and app history.
    Import {
        agent: AgentTarget,
        #[arg(long, value_name = "FILE")]
        from: PathBuf,
        /// Restore only the name and image of an existing agent.
        #[arg(long)]
        metadata_only: bool,
        /// Authorize this exact npm package and its declared capabilities during import.
        #[arg(
            long = "accept-plugin",
            value_name = "PACKAGE@VERSION",
            conflicts_with = "metadata_only"
        )]
        approved_plugins: Vec<String>,
        #[command(flatten)]
        restart: RestartArgs,
    },
    /// List a sandbox's agents, and report the ones made inside it that
    /// enclos does not track.
    List { sandbox: SandboxName },
    /// Remove an agent and its files, with the runtime's own command; `--keep-data` keeps the files.
    Rm {
        agent: AgentTarget,
        /// Keep the agent's files in the sandbox home; remove only the record.
        #[arg(long)]
        keep_data: bool,
    },
}

#[derive(Args)]
struct RestartArgs {
    /// Restart the sandbox's runtime at once, cutting the tasks its agents
    /// run, instead of waiting for them up to 30 minutes.
    #[arg(long)]
    restart_now: bool,
}

/// An agent of a sandbox, as the agent commands name it: `lab/main`.
#[derive(Debug, Clone)]
struct AgentTarget {
    sandbox: SandboxName,
    agent: AgentName,
}

impl FromStr for AgentTarget {
    type Err = String;

    fn from_str(s: &str) -> std::result::Result<Self, Self::Err> {
        let (sandbox, agent) = s.split_once('/').ok_or_else(|| {
            format!("`{s}`: name the agent as <sandbox>/<agent>, such as lab/main")
        })?;
        Ok(AgentTarget {
            sandbox: sandbox.parse().map_err(|e| format!("{e}"))?,
            agent: agent.parse().map_err(|e| format!("{e}"))?,
        })
    }
}

pub fn run(engine: &Engine, by: &Actor, confirm: Confirm, args: AgentArgs) -> Result<u8> {
    match args.verb {
        AgentVerb::Export {
            agent: AgentTarget { sandbox, agent },
            to,
        } => match engine.export_agent(by, &sandbox, &agent, &to, confirm)? {
            Planned::DryRun(plan) => output::show_plan(&plan),
            Planned::Done(archive) if output::json() => output::emit(&json!({
                "agent": format!("{sandbox}/{agent}"), "path": output::path(&archive.path), "sha256": archive.sha256, "contains_credentials": true,
            })),
            Planned::Done(archive) => println!(
                "Exported complete data for {sandbox}/{agent} to {}. This file contains credentials; keep it private.",
                archive.path.display()
            ),
        },
        AgentVerb::Import {
            agent: AgentTarget { sandbox, agent },
            from,
            metadata_only,
            approved_plugins,
            restart: _,
        } => {
            match engine.import_agent_export_with_options(
                by,
                &sandbox,
                agent.clone(),
                &from,
                enclos::engine::AgentImportOptions {
                    metadata_only,
                    approved_plugins: &approved_plugins,
                },
                confirm,
            )? {
                Planned::DryRun(plan) => output::show_plan(&plan),
                Planned::Done(imported) => {
                    let manifest = &imported.manifest;
                    let added = imported.added.as_ref();
                    let (session, copy_left) = match added.map(|a| &a.how) {
                        Some(Added::Imported { end, copy_left, .. }) => (
                            Some(output::session(end)),
                            copy_left.as_ref().map(ToString::to_string),
                        ),
                        _ => (None, None),
                    };
                    if output::json() {
                        output::emit(&json!({
                            "agent":format!("{sandbox}/{agent}"), "metadata_only":metadata_only,
                            "display_name":manifest.presentation.display_name,"has_photo":manifest.presentation.photo.is_some(),"has_image":manifest.presentation.photo.is_some(),"format_version":manifest.schema_version,
                            "session":session,"copy_left":copy_left,
                            "archive":{"path":output::path(&imported.archive.path),"sha256":imported.archive.sha256},
                            "talk":added.map(|a|format!("enclos connect {sandbox} -- {}",a.talk)),
                            "choose_provider":added.and_then(|a|a.choose_provider.as_ref()).map(|c|format!("enclos connect {sandbox} -- {c}")),
                        }));
                    } else {
                        if let Some(added) = added {
                            if let Added::Imported { end, .. } = &added.how {
                                super::connect::report_end(&sandbox, end);
                            }
                            if let Some(left) = copy_left {
                                eprintln!("enclos: {left}.");
                            }
                            println!(
                                "Talk to the agent: enclos connect {sandbox} -- {}",
                                added.talk
                            );
                            if let Some(choose) = &added.choose_provider {
                                println!(
                                    "Choose its provider and model: enclos connect {sandbox} -- {choose}"
                                );
                            }
                        }
                        println!(
                            "Imported {}for {sandbox}/{agent} from {}.",
                            if metadata_only {
                                "name and photo "
                            } else {
                                "agent data, credentials, presentation and app history "
                            },
                            from.display()
                        );
                    }
                }
            }
        }
        AgentVerb::Add { agent, from, .. } => {
            let AgentTarget { sandbox, agent } = agent;
            let planned = match &from {
                Some(archive) => engine.import_agent(by, &sandbox, agent, archive, confirm)?,
                None => engine.add_agent(by, &sandbox, agent, confirm)?,
            };
            let added = match planned {
                Planned::DryRun(plan) => {
                    output::show_plan(&plan);
                    return Ok(exit::OK);
                }
                Planned::Done(added) => added,
            };
            let name = &added.agent.name;
            let kind = added.kind.display_name();
            if output::json() {
                let (how, session, archive, copy_left) = match &added.how {
                    Added::Adopted => ("adopted", None, None, None),
                    Added::Created(end) => ("created", Some(output::session(end)), None, None),
                    Added::Imported {
                        end,
                        archive,
                        copy_left,
                    } => (
                        "imported",
                        Some(output::session(end)),
                        Some(json!({
                            "path": output::path(&archive.path),
                            "sha256": archive.sha256,
                        })),
                        copy_left.as_ref().map(ToString::to_string),
                    ),
                };
                output::emit(&json!({
                    "agent": format!("{sandbox}/{name}"),
                    "runtime": added.kind.to_string(),
                    "how": how,
                    "session": session,
                    "archive": archive,
                    "copy_left": copy_left,
                    "talk": format!("enclos connect {sandbox} -- {}", added.talk),
                    "home": output::path(&engine.sandbox_home(&sandbox)),
                    "choose_provider": added
                        .choose_provider
                        .as_ref()
                        .map(|c| format!("enclos connect {sandbox} -- {c}")),
                }));
                return Ok(exit::OK);
            }
            let login = format!("`enclos connect {sandbox} -- {}`", added.login);
            // Its settings name no provider: the runtime picks one on its
            // own, and may find none.
            let no_provider = added.choose_provider.as_ref().map(|choose| {
                format!(
                    "Its settings name no provider: {kind} picks one on its own and may find none, as when the sandbox's built-in agent had none chosen when it was added. Once {kind} is logged in with {login}, choose its provider and model with `enclos connect {sandbox} -- {choose}`."
                )
            });
            match &added.how {
                Added::Adopted => {
                    println!(
                        "Tracked agent {sandbox}/{name}, which {kind} already had. Talk to it with `enclos connect {sandbox} -- {}`.",
                        added.talk
                    );
                    no_provider.iter().for_each(|n| println!("{n}"));
                    return Ok(exit::OK);
                }
                Added::Created(end) => {
                    super::connect::report_end(&sandbox, end);
                    println!("\nAdded agent {sandbox}/{name}.\n");
                }
                Added::Imported {
                    end,
                    archive,
                    copy_left,
                } => {
                    super::connect::report_end(&sandbox, end);
                    println!(
                        "\nImported agent {sandbox}/{name} from {} (sha256 {}).\n",
                        archive.path.display(),
                        archive.sha256
                    );
                    if let Some(copy) = copy_left {
                        eprintln!("enclos: {copy}.\n");
                    }
                }
            }
            let imported = matches!(added.how, Added::Imported { .. });
            let shell = format!("enclos connect {sandbox}");
            let talk = format!("{shell} -- {}", added.talk);
            let w = talk.len() + 3;
            if imported {
                println!("Commands to run inside the sandbox:");
            } else {
                // The runtime's own output above, after creating an agent,
                // suggests commands and `~` paths that only work inside the
                // sandbox.
                println!("{kind}'s next steps above are commands to run inside the sandbox:");
            }
            println!("  {talk:<w$}talk to the agent");
            println!("  {shell:<w$}a shell in the sandbox, for {kind}'s own commands");
            println!(
                "There, ~ is the sandbox's home: {}",
                engine.sandbox_home(&sandbox).display()
            );
            if imported {
                // That an imported agent uses the sandbox's login is still
                // to verify (design §14).
                println!(
                    "enclos copied no login in: the agent should use the sandbox's {kind} login, made with {login}. If it asks for one of its own, its configuration names another provider: change it with {kind}'s own commands inside the sandbox."
                );
                println!(
                    "Its secrets, such as a bot token, are granted with `enclos policy edit {sandbox}`, under [secrets.agents.{name}], and reach it once `enclos runtime configure {sandbox}/{name}` has set it up (ADR 0036), not kept in its files."
                );
                println!(
                    "Nothing in the archive widened the sandbox's policy: what the agent reaches shows in `enclos net log {sandbox}`, and what was refused in `enclos net denied {sandbox}`."
                );
                no_provider.iter().for_each(|n| println!("{n}"));
            } else {
                match no_provider {
                    Some(n) => println!("{n}"),
                    // The login is shared; the provider and model are the
                    // agent's own settings, copied when it was made.
                    None => println!(
                        "The agent uses the sandbox's {kind} login, made with {login}, and starts on the provider and model the sandbox's built-in agent had: they are its own settings from now on, which changing the built-in agent's leaves as they are."
                    ),
                }
            }
        }
        AgentVerb::List { sandbox } => {
            let agents = engine.agents(&sandbox)?;
            let notes = check_notes(engine, &sandbox, true)?;
            let builtin = engine.builtin_agent(&sandbox)?;
            if output::json() {
                output::emit(&json!({
                    "sandbox": sandbox.to_string(),
                    "builtin": builtin.map(|b| b.to_string()),
                    "agents": agents.iter().map(|a| a.name.to_string()).collect::<Vec<_>>(),
                    "notes": notes,
                }));
                return Ok(exit::OK);
            }
            if let Some(b) = builtin {
                println!("{sandbox}/{b}  built in");
            }
            if builtin.is_none() && agents.is_empty() && notes.is_empty() {
                println!(
                    "Sandbox {sandbox} has no agents yet. Add one with `enclos agent add {sandbox}/main`."
                );
            }
            for p in &agents {
                println!("{sandbox}/{}", p.name);
            }
            if !agents.is_empty() && !notes.is_empty() {
                println!();
            }
            notes.iter().for_each(|n| println!("{n}"));
        }
        AgentVerb::Rm { agent, keep_data } => {
            let AgentTarget { sandbox, agent } = agent;
            let removed = match engine.remove_agent(by, &sandbox, &agent, keep_data, confirm)? {
                Planned::DryRun(plan) => {
                    output::show_plan(&plan);
                    return Ok(exit::OK);
                }
                Planned::Done(removed) => removed,
            };
            if output::json() {
                let (files_removed, files, kept_because) = match &removed {
                    AgentRemoved::Deleted { .. } => (true, None, None),
                    AgentRemoved::RecordOnly { files, why, .. } => (
                        false,
                        Some(files.to_string()),
                        Some(match why {
                            FilesKept::Asked { .. } => "asked",
                            FilesKept::RuntimeLacksIt => "runtime_lacks_it",
                            FilesKept::NoDeleteCommand => "no_delete_command",
                        }),
                    ),
                };
                // What `--keep-data` left, as enclos read it.
                let files_left = match &removed {
                    AgentRemoved::RecordOnly {
                        why: FilesKept::Asked { left },
                        ..
                    } => Some(match left {
                        Ok(Leftover::Agent) => "agent",
                        Ok(Leftover::Folder) => "folder",
                        Ok(Leftover::Nothing) => "nothing",
                        Err(_) => "cannot_tell",
                    }),
                    _ => None,
                };
                output::emit(&json!({
                    "agent": format!("{sandbox}/{agent}"),
                    "removed": true,
                    "files_removed": files_removed,
                    "files": files,
                    "files_kept_because": kept_because,
                    "files_left": files_left,
                }));
                return Ok(exit::OK);
            }
            match removed {
                AgentRemoved::Deleted { .. } => {
                    println!("Removed agent {sandbox}/{agent} and its files.")
                }
                AgentRemoved::RecordOnly { kind, files, why } => {
                    let runtime = kind.display_name();
                    match why {
                        FilesKept::Asked { left } => match left {
                            Ok(Leftover::Agent) => println!(
                                "Removed the record of agent {sandbox}/{agent}. Its files stay in the sandbox home ({files}), so {runtime} still has the agent and enclos reports it as one it does not track; `enclos agent add {sandbox}/{agent}` tracks it again."
                            ),
                            Ok(Leftover::Folder) => println!(
                                "Removed the record of agent {sandbox}/{agent}. {runtime} no longer lists it, but its folder is still in the sandbox home ({files}), and {runtime} refuses to make an agent of that name until it goes: remove it with {runtime}'s own commands in `enclos connect {sandbox}`."
                            ),
                            Ok(Leftover::Nothing) => println!(
                                "Removed the record of agent {sandbox}/{agent}. Nothing of it was left in the sandbox home: {runtime} no longer had it."
                            ),
                            Err(why) => println!(
                                "Removed the record of agent {sandbox}/{agent}. enclos cannot tell what is left of it in the sandbox home ({why}): look with {runtime}'s own commands in `enclos connect {sandbox}`."
                            ),
                        },
                        FilesKept::RuntimeLacksIt => println!(
                            "Removed the record of agent {sandbox}/{agent}, which {runtime} no longer had."
                        ),
                        FilesKept::NoDeleteCommand => println!(
                            "Removed the record of agent {sandbox}/{agent}. {runtime} has no command enclos can run to delete an agent, so its files stay in the sandbox home ({files}); remove them with {runtime}'s own commands in `enclos connect {sandbox}`."
                        ),
                    }
                }
            }
        }
    }
    Ok(exit::OK)
}

/// What differs between the agents the runtime has in the sandbox and the
/// ones enclos tracks, one line each, with what to do about it, or the one
/// line saying the runtime's list could not be read (ADR 0023). Empty for a
/// sandbox without a runtime. `show_untrackable` adds the agents enclos
/// cannot track by name, which only a rename inside the sandbox changes.
pub fn check_notes(
    engine: &Engine,
    sandbox: &SandboxName,
    show_untrackable: bool,
) -> Result<Vec<String>> {
    let Some(kind) = engine.runtime(sandbox)? else {
        return Ok(Vec::new());
    };
    let runtime = kind.display_name();
    let diff = match engine.check_agents(sandbox)? {
        AgentCheck::Compared(diff) => diff,
        AgentCheck::Unreadable(why) => {
            return Ok(vec![format!(
                "enclos cannot read {runtime}'s agents in sandbox {sandbox}: {why}. Agents made inside the sandbox are not reported."
            )]);
        }
    };
    let untracked = diff.untracked.iter().map(|a| {
        format!("{sandbox}/{a}: {runtime} has this agent; enclos does not track it. Track it with `enclos agent add {sandbox}/{a}`.")
    });
    let untrackable = diff
        .untrackable
        .iter()
        .filter(|_| show_untrackable)
        .map(|n| {
            let why = n
                .as_str()
                .parse::<AgentName>()
                .expect_err("untrackable: not an agent name");
            format!("{runtime} has an agent enclos cannot track: {why}.")
        });
    let missing = diff.missing.iter().map(|a| {
        format!("{sandbox}/{a}: {runtime} no longer has this agent. Remove its record with `enclos agent rm {sandbox}/{a}`.")
    });
    Ok(untracked.chain(untrackable).chain(missing).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_agent_is_named_sandbox_slash_agent_and_both_parts_follow_the_rule() {
        let target: AgentTarget = "lab/main".parse().unwrap();
        assert_eq!(
            (target.sandbox.as_str(), target.agent.as_str()),
            ("lab", "main")
        );
        for bad in [
            "main",
            "lab/",
            "/main",
            "lab/main/extra",
            "lab/../x",
            "lab/a;b",
            "lab/$(x)",
            "Lab/main",
            "lab/-x",
        ] {
            assert!(bad.parse::<AgentTarget>().is_err(), "{bad}");
        }
    }
}
