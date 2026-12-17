//! Checking a resolved policy before it is stored (design §5, §7).
//!
//! Refused: a write to enclos's own folders except the sandbox's own home,
//! also through a broad path or a symlink, short of the whole filesystem on
//! a backend that keeps paths unchanged inside a grant (ADR 0058); the
//! whole filesystem, a read-only path inside a folder the sandbox writes,
//! and a grant holding enclos's own program on any other backend; a
//! workspace inside the home or inside another workspace, or one reached
//! through a symlink the sandbox can change; a workspace that would put the
//! host's back over a place the backend gives each session of its own, as
//! written or through a symlink; a dropped built-in read-deny entry; a path
//! the compiled policy cannot hold; a destination the proxy never lets a
//! sandbox reach.
//! Malformed: a path or destination that does not parse, a
//! `network.private` opt-in for a host not in `network.allow`, or a write
//! grant at or inside a deny-list or read-only path. A policy exits 2 only
//! when every problem is a refusal (design §10).

use std::path::{Path, PathBuf};

use super::file::PolicyFile;
use super::own_places::OwnPlaces;
use super::paths::{
    PathContext, is_whole_filesystem, is_within, links_on_the_way, program_paths, real_path,
};
use super::{PolicyError, Problem};
use crate::model::policy::Policy;
use crate::model::sandbox::{BackendKind, SandboxName};
use crate::model::secret::{is_variable_name, reserved_variable};
use crate::net::addr::{AddrClass, classify};
use crate::net::host::{AllowEntry, HostPattern, canonical_private, listed_host};

/// What a policy is checked against.
#[derive(Debug, Clone)]
pub struct ValidationContext {
    pub paths: PathContext,
    /// The enclos data and config folders.
    pub protected: Vec<PathBuf>,
    /// The places the sandbox's backend gives each session of its own.
    pub own_places: OwnPlaces,
    /// The sandbox's backend: whether it keeps a path unchanged inside a
    /// folder the sandbox writes (ADR 0058).
    pub backend: BackendKind,
    /// enclos's own program, as it was started; `None` when enclos cannot
    /// tell where it is. A backend that cannot keep it unchanged inside a
    /// folder the sandbox writes refuses a grant holding it.
    pub program: Option<Vec<PathBuf>>,
}

pub fn validate(policy: &Policy, ctx: &ValidationContext) -> Result<(), PolicyError> {
    let mut problems = Vec::new();
    check_writes(policy, ctx, &mut problems);
    for entry in &policy.fs.read_deny {
        match ctx.paths.expand(entry) {
            Ok(path) => check_holdable_in_a_compiled_policy(
                "read_deny",
                entry,
                &real_path(&path),
                &mut problems,
            ),
            Err(e) => problems.push(Problem::Malformed(format!("filesystem.read_deny: {e}"))),
        }
    }
    for entry in &policy.fs.read_only {
        match ctx.paths.expand(entry) {
            Ok(path) => check_holdable_in_a_compiled_policy(
                "read_only",
                entry,
                &real_path(&path),
                &mut problems,
            ),
            Err(e) => problems.push(Problem::Malformed(format!("filesystem.read_only: {e}"))),
        }
    }
    check_default_denies(policy, &mut problems);
    check_network(policy, &mut problems);
    invalid_if_any(problems)
}

/// Checks the secrets a policy grants `sandbox` (ADR 0022): each is set as
/// a variable a shell reads and enclos neither sets nor passes on itself,
/// and is one of that sandbox's own, since secrets are granted per sandbox.
/// Whether each is stored is the engine's to check, as the store holds the
/// values.
pub fn validate_secrets(policy: &Policy, sandbox: &SandboxName) -> Result<(), PolicyError> {
    let mut problems = Vec::new();
    check_grants("secrets.env", &policy.secrets, sandbox, &mut problems);
    // A bot's token goes to the agent whose bot it is (ADR 0036): granted
    // to the whole sandbox, it would reach every agent and win over each
    // one's own, and the runtime would refuse the duplicates.
    for channel in crate::model::channel::Channel::ALL {
        let variable = channel.token_variable();
        if policy.secrets.contains_key(variable) {
            problems.push(Problem::Refused(format!(
                "secrets.env.{variable}: a {} bot's token goes to the agent whose bot it is, under [secrets.agents.<agent>] (the built-in agent's: [secrets.agents.default]), not to the whole sandbox, which every agent receives (ADR 0036)",
                channel.display_name()
            )));
        }
    }
    for (agent, grants) in &policy.agent_secrets {
        let at = format!("secrets.agents.{agent}.env");
        check_grants(&at, grants, sandbox, &mut problems);
        // The sandbox's own grants reach every agent and win over an
        // agent's (ADR 0036): one variable cannot be both.
        for variable in grants.keys().filter(|v| policy.secrets.contains_key(*v)) {
            problems.push(Problem::Refused(format!(
                "{at}.{variable}: `{variable}` is also granted to the whole sandbox under secrets.env, which every agent receives and which wins over an agent's own; grant it in one place (ADR 0036)"
            )));
        }
    }
    invalid_if_any(problems)
}

/// Checks the grants of one `env` table, named `at` in what it says.
fn check_grants(
    at: &str,
    grants: &crate::model::policy::SecretGrants,
    sandbox: &SandboxName,
    problems: &mut Vec<Problem>,
) {
    for (variable, grant) in grants {
        if !is_variable_name(variable) {
            problems.push(Problem::Malformed(format!(
                "{at}: `{variable}` is not a variable name: use letters, digits and `_`, not starting with a digit"
            )));
        } else if reserved_variable(variable) {
            problems.push(Problem::Refused(format!(
                "{at}: `{variable}` is a variable enclos sets or passes on itself, or that changes how the sandbox runs; name the secret's variable otherwise"
            )));
        }
        if grant.0.sandbox != *sandbox {
            problems.push(Problem::Refused(format!(
                "{at}.{variable}: `{grant}` is a secret of sandbox {}; a sandbox is granted only its own (ADR 0022)",
                grant.0.sandbox
            )));
        }
    }
}

/// Checks the limits a policy sets against what `backend` enforces (ADR
/// 0033): one it cannot enforce as written is refused outright,
/// never stored and ignored. Seatbelt holds a process to one of the limits
/// macOS keeps for each process, open files; a process may ignore SIGXCPU
/// and run past its CPU time, macOS refuses a memory limit, does not hold
/// appends to a file size limit, and enclos has no means for a CPU share.
/// bubblewrap holds `open_files` as Seatbelt does, and `memory` and `cpu` on
/// the sandbox's slice; whether this host's cgroups hold `memory` is
/// checked apart, as it depends on the host (ADR 0038).
///
/// `most_open_files` is the host's own ceiling on the files one process
/// holds (macOS's `kern.maxfilesperproc`), when it is known: a value above
/// it is refused when the policy is stored, not first found at launch.
/// A limit the backend refuses is only refused, never also called written
/// wrong: no value of it would be accepted.
pub fn validate_resources(
    policy: &Policy,
    backend: BackendKind,
    most_open_files: Option<u64>,
) -> Result<(), PolicyError> {
    let r = &policy.resources;
    // Every field named, so one added is decided on here.
    let crate::model::policy::Resources {
        open_files: _,
        file_size: _,
        cpu_seconds: _,
        memory: _,
        cpu: _,
    } = r;
    let mut problems = Vec::new();
    let refused = refusals(r, backend, most_open_files);
    let accepted = |name: &str| {
        !refused
            .iter()
            .any(|(field, _)| *field == name || *field == "resources")
    };
    for (name, value) in [
        ("open_files", r.open_files),
        ("file_size", r.file_size.map(|s| s.0)),
        ("cpu_seconds", r.cpu_seconds),
    ] {
        if accepted(name) && value == Some(0) {
            problems.push(Problem::Malformed(format!(
                "resources.{name}: 0 would leave the sandbox unusable; set at least 1, or leave it out"
            )));
        }
    }
    // enclos's own bounds: a floor that leaves `sandbox-exec` room to open
    // the compiled policy and the program to start; far past the most, a
    // value is no limit at all (macOS's "infinity", which `ulimit` reads as
    // `unlimited`) or a size macOS refuses to set.
    for (name, value, least, most) in [
        ("open_files", r.open_files, 16, 1 << 20),
        ("cpu_seconds", r.cpu_seconds, 1, 10 * 365 * 24 * 3600),
        ("file_size", r.file_size.map(|s| s.0), 1024, 1 << 50),
    ] {
        if let Some(value) = value
            && accepted(name)
            && value != 0
            && !(least..=most).contains(&value)
        {
            let shown = |v: u64| match name {
                "file_size" => crate::model::policy::ByteSize(v).to_string(),
                _ => v.to_string(),
            };
            problems.push(Problem::Malformed(format!(
                "resources.{name} = {}: set it from {} to {}",
                shown(value),
                shown(least),
                shown(most)
            )));
        }
    }
    // The limits a sandbox's slice holds, kept as written for a backend
    // that refuses them, read here for one that holds them.
    if let Some(memory) = &r.memory
        && accepted("memory")
        && let Err(why) = crate::model::limits::memory(memory)
    {
        problems.push(Problem::Malformed(why));
    }
    if let Some(cpu) = &r.cpu
        && accepted("cpu")
        && let Err(why) = cpu.parse::<crate::model::limits::CpuShare>()
    {
        problems.push(Problem::Malformed(why));
    }
    // A whole number of KiB, the unit of `ulimit -f`, for a backend that
    // sets it that way: a size of no whole KiB could only be cut, and one
    // under 1K would become `ulimit -f 0`, stopping every write.
    if accepted("file_size")
        && r.file_size
            .is_some_and(|s| s.0 != 0 && !s.0.is_multiple_of(1024))
    {
        problems.push(Problem::Malformed(format!(
            "resources.file_size = {}: write a whole number of KiB, such as `512K` or `1G`",
            r.file_size.expect("set")
        )));
    }
    problems.extend(refused.into_iter().map(|(_, why)| Problem::Refused(why)));
    invalid_if_any(problems)
}

/// The limits `backend` refuses, each with the field it is about (or
/// `resources` for all of them) and why: one it cannot enforce as written,
/// or above the host's own ceiling.
fn refusals(
    r: &crate::model::policy::Resources,
    backend: BackendKind,
    most_open_files: Option<u64>,
) -> Vec<(&'static str, String)> {
    let mut refused = Vec::new();
    // Which limits the backend holds comes from its table; the words for
    // each one it does not are below.
    let holds = backend.limits();
    match backend {
        BackendKind::Seatbelt => {
            if let (Some(files), Some(most)) = (r.open_files, most_open_files)
                && files > most
            {
                refused.push((
                    "open_files",
                    format!(
                        "resources.open_files = {files}: above the {most} files macOS lets any process hold (kern.maxfilesperproc), so a process would be stopped there, not where the policy says; lower it to {most} or less"
                    ),
                ));
            }
            if !holds.file_size
                && let Some(size) = r.file_size
            {
                refused.push(("file_size", format!(
                    "resources.file_size = {size}: the Seatbelt backend cannot hold a file to a size, since macOS checks the limit against the start of a file opened to append, so each new process may append past it; leave it out"
                )));
            }
            if !holds.memory
                && let Some(memory) = &r.memory
            {
                refused.push(("memory", format!(
                    "resources.memory = {memory}: the Seatbelt backend cannot enforce a memory limit, since macOS refuses to set one on a process; leave it out. The bubblewrap backend, on Linux, holds one"
                )));
            }
            if !holds.cpu_seconds
                && let Some(seconds) = r.cpu_seconds
            {
                refused.push(("cpu_seconds", format!(
                    "resources.cpu_seconds = {seconds}: the Seatbelt backend cannot hold a process to its CPU time, since macOS sends SIGXCPU, which a process may ignore and then run on; leave it out"
                )));
            }
            if !holds.cpu
                && let Some(cpu) = &r.cpu
            {
                refused.push(("cpu", format!(
                    "resources.cpu = {cpu}: the Seatbelt backend cannot hold a sandbox to a share of the CPU, for which enclos has no means on macOS; leave it out"
                )));
            }
        }
        // `open_files` as on Seatbelt, and `memory` and `cpu` on each
        // sandbox's slice; the per-process limits it does not set yet.
        BackendKind::Bubblewrap => {
            if !holds.file_size
                && let Some(size) = r.file_size
            {
                refused.push(("file_size", format!(
                    "resources.file_size = {size}: the bubblewrap backend does not set a file size limit yet; leave it out"
                )));
            }
            if !holds.cpu_seconds
                && let Some(seconds) = r.cpu_seconds
            {
                refused.push(("cpu_seconds", format!(
                    "resources.cpu_seconds = {seconds}: the bubblewrap backend does not set a CPU time limit yet; leave it out, or hold the sandbox to a share of the CPU with `cpu`"
                )));
            }
        }
        other if !r.is_unset() => refused.push((
            "resources",
            format!("resources: the {other} backend enforces no limit yet; leave [resources] out"),
        )),
        _ => {}
    }
    refused
}

/// The write checks of [`validate`] alone (read-only paths and enclos's
/// program against the grants included), on the paths as they are now: run
/// again each time a stored policy is compiled, since a symlink on the way
/// to a workspace may have changed since the policy was stored. The other
/// checks are not repeated there: the active policy is used as stored
/// (ADR 0018).
pub fn validate_writes(policy: &Policy, ctx: &ValidationContext) -> Result<(), PolicyError> {
    let mut problems = Vec::new();
    check_writes(policy, ctx, &mut problems);
    invalid_if_any(problems)
}

fn invalid_if_any(problems: Vec<Problem>) -> Result<(), PolicyError> {
    if problems.is_empty() {
        Ok(())
    } else {
        Err(PolicyError::Invalid { problems })
    }
}

/// Paths are resolved before this check. Whole-filesystem grants have their
/// own validation because some backends can keep protected paths under them.
pub(crate) fn overlaps_protected_write(path: &Path, root: &Path, own_home: &Path) -> bool {
    is_within(root, path) || (is_within(path, root) && !is_within(path, own_home))
}

fn check_writes(policy: &Policy, ctx: &ValidationContext, problems: &mut Vec<Problem>) {
    let own_home = real_path(&ctx.paths.sandbox_home);
    let protected: Vec<PathBuf> = ctx.protected.iter().map(|p| real_path(p)).collect();
    let mut granted = Vec::new();
    for entry in &policy.fs.write {
        let expanded = match ctx.paths.expand(entry) {
            Ok(path) => path,
            Err(e) => {
                problems.push(Problem::Malformed(format!("filesystem.write: {e}")));
                continue;
            }
        };
        let path = real_path(&expanded);
        check_holdable_in_a_compiled_policy("write", entry, &path, problems);
        // The whole filesystem (ADR 0058): the compiled policy denies
        // enclos's own files after every write allow, so the grant holds
        // them without reaching them, on a backend that can.
        if is_whole_filesystem(&path) {
            if !ctx.backend.keeps_paths_under_a_grant() {
                problems.push(Problem::Refused(format!(
                    "filesystem.write: `{entry}` (the whole filesystem, as the `autonomous` template grants) is not built on the {} backend yet; list the folders the sandbox may write instead",
                    ctx.backend
                )));
            }
            granted.push(Granted {
                entry,
                expanded,
                path,
            });
            continue;
        }
        for root in &protected {
            if overlaps_protected_write(&path, root, &own_home) {
                problems.push(Problem::Refused(format!(
                    "filesystem.write: `{entry}` ({}) would let the sandbox write enclos's own files in {}; only the sandbox's home is writable there",
                    path.display(),
                    root.display()
                )));
            }
        }
        granted.push(Granted {
            entry,
            expanded,
            path,
        });
    }
    check_nesting(&granted, &own_home, problems);
    check_links(&granted, &own_home, problems);
    check_hidden(&granted, policy, ctx, &own_home, problems);
    // The whole filesystem holds every place of the backend's own; only a
    // backend without any takes it.
    let not_whole: Vec<&Granted> = granted
        .iter()
        .filter(|g| !is_whole_filesystem(&g.path))
        .collect();
    check_own_places(&not_whole, ctx.own_places, &own_home, problems);
    check_read_only(&granted, policy, ctx, &own_home, problems);
    check_program(&granted, ctx, &own_home, problems);
}

/// Read-only paths and the grants (ADR 0058). A grant at or inside a
/// read-only path is malformed, as one inside a deny-list path is: the
/// sandbox could change nothing there. A read-only path inside a folder the
/// sandbox writes needs a backend that keeps it unchanged there; elsewhere
/// it is refused. One no grant covers is read-only already. An entry that
/// does not expand is said by `validate`, and refused by the compiler.
fn check_read_only(
    granted: &[Granted],
    policy: &Policy,
    ctx: &ValidationContext,
    own_home: &Path,
    problems: &mut Vec<Problem>,
) {
    for entry in &policy.fs.read_only {
        let Ok(expanded) = ctx.paths.expand(entry) else {
            continue;
        };
        let path = real_path(&expanded);
        for g in granted.iter().filter(|g| g.path != own_home) {
            if is_within(&g.path, &path) {
                problems.push(Problem::Malformed(format!(
                    "filesystem.write: `{}` ({}) is `{entry}` or inside it, which is read-only, so the sandbox could change nothing there; take it out of read_only, or grant a folder outside it",
                    g.entry,
                    g.path.display()
                )));
            }
        }
        if ctx.backend.keeps_paths_under_a_grant() {
            continue;
        }
        if let Some(outer) = writable_folder_holding(&path, own_home, granted, |_| false) {
            problems.push(Problem::Refused(format!(
                "filesystem.read_only: `{entry}` ({}) is inside {outer}, and the {} backend cannot keep a path read-only inside a folder the sandbox writes yet; take it out of read_only, or the folder out of write",
                path.display(),
                ctx.backend
            )));
        }
    }
}

/// enclos's own program, which the services run outside every sandbox
/// (ADR 0058): a backend that cannot keep it unchanged inside a folder the
/// sandbox writes refuses a grant holding it, by any path that leads to
/// it, and every grant beyond the home when enclos cannot tell where it
/// is. Seatbelt's compiler denies writes to it instead.
fn check_program(
    granted: &[Granted],
    ctx: &ValidationContext,
    own_home: &Path,
    problems: &mut Vec<Problem>,
) {
    if ctx.backend.keeps_paths_under_a_grant() {
        return;
    }
    let beyond_home = || granted.iter().filter(move |g| g.path != own_home);
    let Some(program) = &ctx.program else {
        if let Some(g) = beyond_home().next() {
            problems.push(Problem::Refused(format!(
                "filesystem.write: `{}` ({}) could hold enclos's own program, which the services run outside every sandbox, and enclos cannot tell where that program is; run enclos from where it is installed",
                g.entry,
                g.path.display()
            )));
        }
        return;
    };
    for path in program.iter().flat_map(|p| program_paths(p)) {
        if let Some(g) = beyond_home().find(|g| is_within(&path, &g.path)) {
            problems.push(Problem::Refused(format!(
                "filesystem.write: `{}` ({}) holds enclos's own program, {}, which the services run outside every sandbox, and the {} backend cannot keep it unchanged there; grant another folder",
                g.entry,
                g.path.display(),
                path.display(),
                ctx.backend
            )));
            return;
        }
    }
}

/// A workspace at, holding or inside a place the backend gives each session
/// of its own, as written or where a symlink the user made leads: its bind
/// comes after that place is made, so the host's would replace the
/// sandbox's (`~/alias -> ../../run`). The sandbox home is left out, as the
/// compiler binds it as its own, and so is the whole filesystem, which only
/// a backend without places of its own takes.
fn check_own_places(
    granted: &[&Granted],
    own_places: OwnPlaces,
    own_home: &Path,
    problems: &mut Vec<Problem>,
) {
    for g in granted.iter().filter(|g| !is_within(&g.path, own_home)) {
        let undone = own_places
            .undone_by(&g.expanded)
            .or_else(|| own_places.undone_by(&g.path));
        if let Some(place) = undone {
            problems.push(Problem::Refused(format!(
                "filesystem.write: `{}` ({}) would bring back the host's {place}, which the sandbox has its own of; grant another folder",
                g.entry,
                g.path.display()
            )));
        }
    }
}

/// A folder granted at or inside a path the deny list hides: the deny list wins
/// over every write grant (design §5), so the sandbox could write nothing
/// there, and the grant only reads as if it could. A grant that holds a
/// hidden path, such as a workspace with a denied file in it, is fine. The
/// sandbox home is left out, as the compiler leaves it out of a denial that
/// holds it.
fn check_hidden(
    granted: &[Granted],
    policy: &Policy,
    ctx: &ValidationContext,
    own_home: &Path,
    problems: &mut Vec<Problem>,
) {
    for g in granted.iter().filter(|g| g.path != own_home) {
        // An entry that does not expand is said by `validate`, and refused
        // by the compiler.
        let hidden = policy.fs.read_deny.iter().find(|entry| {
            ctx.paths
                .expand(entry)
                .is_ok_and(|denied| is_within(&g.path, &real_path(&denied)))
        });
        if let Some(entry) = hidden {
            problems.push(Problem::Malformed(format!(
                "filesystem.write: `{}` ({}) is `{entry}` or inside it, which the deny list hides, so the sandbox could write nothing there; grant a folder outside it",
                g.entry,
                g.path.display()
            )));
        }
    }
}

/// A write entry, as written, expanded, and resolved.
struct Granted<'a> {
    entry: &'a str,
    expanded: PathBuf,
    path: PathBuf,
}

/// The folder the sandbox writes that holds `path`, as a problem names it:
/// its home, or a granted folder other than those `skip` leaves out.
fn writable_folder_holding(
    path: &Path,
    own_home: &Path,
    granted: &[Granted],
    skip: impl Fn(&Granted) -> bool,
) -> Option<String> {
    match is_within(path, own_home) {
        true => Some("the sandbox home".to_owned()),
        false => granted
            .iter()
            .find(|g| !skip(g) && is_within(path, &g.path))
            .map(|g| format!("`{}` ({})", g.entry, g.path.display())),
    }
}

/// A workspace is a folder of its own: never inside the sandbox home, which
/// the sandbox always writes, nor inside another workspace. The compiled
/// policy keeps only each granted folder's own path in place (design §5),
/// so a workspace inside another writable folder would not be kept there.
fn check_nesting(granted: &[Granted], own_home: &Path, problems: &mut Vec<Problem>) {
    for g in granted.iter().filter(|g| g.path != own_home) {
        let outer = writable_folder_holding(&g.path, own_home, granted, |o| o.path == g.path);
        if let Some(outer) = outer {
            problems.push(Problem::Refused(format!(
                "filesystem.write: `{}` ({}) is inside {outer}, which the sandbox can already write; a workspace must be a folder of its own, so list only the outer one",
                g.entry,
                g.path.display()
            )));
        }
    }
}

/// A symlink on the way to a granted folder must sit where the sandbox
/// cannot write: one inside its home or a granted folder, the sandbox could
/// point elsewhere, and the next compile would follow it there.
fn check_links(granted: &[Granted], own_home: &Path, problems: &mut Vec<Problem>) {
    for g in granted {
        for link in links_on_the_way(&g.expanded) {
            let at = real_path(link.parent().unwrap_or(&link));
            if let Some(outer) = writable_folder_holding(&at, own_home, granted, |_| false) {
                problems.push(Problem::Refused(format!(
                    "filesystem.write: `{}` ({}) goes through a link at {} inside {outer}, which the sandbox can change; grant the folder it points to directly",
                    g.entry,
                    g.path.display(),
                    link.display()
                )));
                break;
            }
        }
    }
}

/// A path the compiled policy can hold as is: a double quote or a backslash
/// would change a Seatbelt rule, so the compiler refuses them, and a policy
/// that holds one could never start its sandbox. The backend cannot enforce
/// such a path, so it is refused (ADR 0009).
fn check_holdable_in_a_compiled_policy(
    list: &str,
    entry: &str,
    path: &std::path::Path,
    problems: &mut Vec<Problem>,
) {
    match path.to_str() {
        Some(text) if !text.contains(['"', '\\']) => {}
        Some(text) => problems.push(Problem::Refused(format!(
            "filesystem.{list}: `{entry}` ({text}) holds a double quote or a backslash, which enclos cannot put in a compiled policy; rename it or pick another path"
        ))),
        None => problems.push(Problem::Refused(format!(
            "filesystem.{list}: `{entry}` ({}) is not valid UTF-8",
            path.display()
        ))),
    }
}

/// A layer that writes `read_deny = [...]` replaces the list below it; it may
/// not leave out what the built-in defaults hide (design §5).
fn check_default_denies(policy: &Policy, problems: &mut Vec<Problem>) {
    let mut defaults = Policy::default();
    PolicyFile::parse("built-in defaults", super::DEFAULTS)
        .expect("the built-in defaults parse")
        .apply(&mut defaults);
    let dropped: Vec<&str> = defaults
        .fs
        .read_deny
        .iter()
        .filter(|entry| !policy.fs.read_deny.contains(entry))
        .map(String::as_str)
        .collect();
    if !dropped.is_empty() {
        problems.push(Problem::Refused(format!(
            "filesystem.read_deny leaves out paths enclos always hides: {}; add your own with read_deny_add instead",
            dropped.join(", ")
        )));
    }
}

fn check_network(policy: &Policy, problems: &mut Vec<Problem>) {
    let mut allowed = Vec::new();
    // Every host the list names, refused ones too: opting in a refused
    // address is not a second problem.
    let listed: Vec<String> = policy
        .net
        .allow
        .iter()
        .filter_map(|e| listed_host(e))
        .collect();
    for entry in &policy.net.allow {
        match AllowEntry::parse(entry) {
            Ok(parsed) => allowed.push(parsed),
            Err(e) => problems.push(Problem::entry(format!("network.allow: `{entry}`"), e)),
        }
    }
    let mut private = Vec::new();
    for entry in &policy.net.private {
        let host = match canonical_private(entry) {
            Ok(host) => host,
            Err(e) => {
                problems.push(Problem::entry(format!("network.private: `{entry}`"), e));
                continue;
            }
        };
        // An opt-in that unlocks nothing: a mistake in how the policy is
        // written, not a grant enclos refuses.
        if !listed.contains(&host) {
            problems.push(Problem::Malformed(format!(
                "network.private: `{entry}` must also be in network.allow; the opt-in only unlocks private addresses for allowed hosts"
            )));
        }
        private.push(host);
    }
    for entry in &allowed {
        if let HostPattern::Ip(ip) = entry.host
            && classify(ip) == AddrClass::Private
            && !private.contains(&ip.to_string())
        {
            problems.push(Problem::Refused(format!(
                "network.allow: {ip} is a private address; add it to network.private as well to opt in"
            )));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_limit_is_refused_exactly_when_the_backends_table_does_not_hold_it() {
        use crate::model::policy::Resources;
        let one = |field: &str| {
            let mut r = Resources::default();
            match field {
                "open_files" => r.open_files = Some(256),
                "file_size" => r.file_size = Some("1M".parse().unwrap()),
                "cpu_seconds" => r.cpu_seconds = Some(60),
                "memory" => r.memory = Some("512M".into()),
                "cpu" => r.cpu = Some("1".into()),
                other => panic!("{other}"),
            }
            r
        };
        // The table, written out: a cell that changes there without a
        // decision fails here, whichever way it changes.
        use crate::model::sandbox::Limits;
        let none = Limits {
            open_files: false,
            file_size: false,
            cpu_seconds: false,
            memory: false,
            cpu: false,
        };
        let expected = |backend| match backend {
            BackendKind::Seatbelt => Limits {
                open_files: true,
                ..none
            },
            BackendKind::Bubblewrap => Limits {
                open_files: true,
                memory: true,
                cpu: true,
                ..none
            },
            BackendKind::OpenShell | BackendKind::Libkrun => none,
        };
        for backend in BackendKind::ALL {
            let holds = backend.limits();
            assert_eq!(holds, expected(backend), "{backend}");
            for (field, held) in [
                ("open_files", holds.open_files),
                ("file_size", holds.file_size),
                ("cpu_seconds", holds.cpu_seconds),
                ("memory", holds.memory),
                ("cpu", holds.cpu),
            ] {
                let refused = refusals(&one(field), backend, None);
                assert_eq!(
                    refused.is_empty(),
                    held,
                    "{backend}: {field} is refused unless the table holds it: {refused:?}"
                );
                // A backend with a table of its own names the field; one
                // that holds nothing refuses the whole section.
                if let Some((about, _)) = refused.first() {
                    assert!(*about == field || *about == "resources", "{about}");
                }
            }
        }
    }

    #[test]
    fn a_limit_seatbelt_cannot_enforce_is_refused() {
        let mut policy = Policy::default();
        policy.resources.open_files = Some(256);
        assert!(validate_resources(&policy, BackendKind::Seatbelt, None).is_ok());
        // A process may ignore SIGXCPU and run on: refused.
        policy.resources.cpu_seconds = Some(3600);
        let err = validate_resources(&policy, BackendKind::Seatbelt, None).unwrap_err();
        assert!(
            err.is_refused() && err.to_string().contains("SIGXCPU"),
            "{err}"
        );
        policy.resources.cpu_seconds = None;
        // macOS does not hold appends to a file size: refused.
        policy.resources.file_size = Some("1G".parse().unwrap());
        let err = validate_resources(&policy, BackendKind::Seatbelt, None).unwrap_err();
        assert!(
            err.is_refused() && err.to_string().contains("append"),
            "{err}"
        );
        policy.resources.file_size = None;
        policy.resources.open_files = Some(0);
        let zero = validate_resources(&policy, BackendKind::Seatbelt, None).unwrap_err();
        assert!(!zero.is_refused(), "{zero}");
        policy.resources.open_files = None;
        // A limit the backend refuses is only refused, whatever its value:
        // no advice to fix a field no value of which is accepted.
        for bytes in [0, 1500, 512] {
            policy.resources.file_size = Some(crate::model::policy::ByteSize(bytes));
            let err = validate_resources(&policy, BackendKind::Seatbelt, None).unwrap_err();
            assert!(err.is_refused(), "{err}");
            assert!(!err.to_string().contains("whole number of KiB"), "{err}");
            assert!(!err.to_string().contains("set at least"), "{err}");
        }
        policy.resources.file_size = None;
        policy.resources.cpu_seconds = Some(0);
        let err = validate_resources(&policy, BackendKind::Seatbelt, None).unwrap_err();
        assert!(
            err.is_refused() && !err.to_string().contains("set at least"),
            "{err}"
        );
        policy.resources.cpu_seconds = None;
        // Above the host's own ceiling: refused when the policy is stored.
        policy.resources.open_files = Some(70_000);
        let err = validate_resources(&policy, BackendKind::Seatbelt, Some(61_440)).unwrap_err();
        assert!(
            err.is_refused() && err.to_string().contains("kern.maxfilesperproc"),
            "{err}"
        );
        policy.resources.open_files = Some(61_440);
        assert!(validate_resources(&policy, BackendKind::Seatbelt, Some(61_440)).is_ok());
        policy.resources.open_files = None;
        // Bounds: too few files to start, a value macOS reads as no limit,
        // a size it refuses to set.
        let bounded = |r: crate::model::policy::Resources| {
            let p = Policy {
                resources: r,
                ..Default::default()
            };
            validate_resources(&p, BackendKind::Seatbelt, None)
        };
        let files = |n| crate::model::policy::Resources {
            open_files: Some(n),
            ..Default::default()
        };
        assert!(bounded(files(15)).is_err());
        assert!(bounded(files(16)).is_ok());
        assert!(bounded(files(1 << 20)).is_ok());
        assert!(bounded(files((1 << 20) + 1)).is_err());
        assert!(bounded(files(i64::MAX as u64)).is_err());
        // A size past the bounds: refused, as any size is on Seatbelt.
        let big = crate::model::policy::Resources {
            file_size: Some(crate::model::policy::ByteSize(1 << 51)),
            ..Default::default()
        };
        assert!(bounded(big).unwrap_err().is_refused());
        let cpu = crate::model::policy::Resources {
            cpu_seconds: Some(i64::MAX as u64),
            ..Default::default()
        };
        assert!(bounded(cpu).is_err());
        let zero = crate::model::policy::Resources {
            cpu_seconds: Some(0),
            ..Default::default()
        };
        assert!(bounded(zero).is_err());
        // A backend not built yet enforces none, and refuses any.
        let mut some = Policy::default();
        some.resources.open_files = Some(256);
        assert!(
            validate_resources(&some, BackendKind::Libkrun, None)
                .unwrap_err()
                .is_refused()
        );
        assert!(validate_resources(&Policy::default(), BackendKind::Libkrun, None).is_ok());
        for (memory, cpu) in [(Some("2G"), None), (None, Some("2.0"))] {
            policy.resources.memory = memory.map(str::to_owned);
            policy.resources.cpu = cpu.map(str::to_owned);
            let err = validate_resources(&policy, BackendKind::Seatbelt, None).unwrap_err();
            assert!(err.is_refused(), "{err}");
            assert!(err.to_string().contains("Seatbelt"), "{err}");
        }
    }

    /// `open_files` as on Seatbelt, and the limits of a sandbox's slice.
    #[test]
    fn bubblewrap_accepts_open_files_memory_and_cpu() {
        let mut policy = Policy::default();
        policy.resources.open_files = Some(256);
        policy.resources.memory = Some("512M".to_owned());
        policy.resources.cpu = Some("0.5".to_owned());
        validate_resources(&policy, BackendKind::Bubblewrap, None).unwrap();
        // Written wrong is malformed there, not refused.
        for (memory, cpu, said) in [
            ("lots", "1", "not a size"),
            ("1M", "1", "from 64M"),
            ("1G", "50%", "number of cores"),
            ("1G", "0", "from 0.01"),
        ] {
            policy.resources.memory = Some(memory.to_owned());
            policy.resources.cpu = Some(cpu.to_owned());
            let err = validate_resources(&policy, BackendKind::Bubblewrap, None).unwrap_err();
            assert!(!err.is_refused(), "{err}");
            assert!(err.to_string().contains(said), "{err}");
        }
    }

    /// The per-process limits it does not set are refused, as on Seatbelt.
    #[test]
    fn bubblewrap_refuses_the_limits_it_does_not_set() {
        let mut policy = Policy::default();
        policy.resources.cpu_seconds = Some(60);
        let err = validate_resources(&policy, BackendKind::Bubblewrap, None).unwrap_err();
        assert!(err.is_refused(), "{err}");
        assert!(err.to_string().contains("cpu_seconds"), "{err}");
        policy.resources.cpu_seconds = None;
        policy.resources.file_size = Some("1M".parse().unwrap());
        let err = validate_resources(&policy, BackendKind::Bubblewrap, None).unwrap_err();
        assert!(err.is_refused(), "{err}");
        assert!(err.to_string().contains("file_size"), "{err}");
    }

    #[test]
    fn a_sandbox_is_granted_only_its_own_secrets_as_plain_variables() {
        let home: SandboxName = "home".parse().unwrap();
        let grant = |pairs: &[(&str, &str)]| {
            let mut policy = Policy::default();
            for (k, v) in pairs {
                policy.secrets.insert((*k).into(), v.parse().unwrap());
            }
            validate_secrets(&policy, &home)
        };
        assert!(grant(&[("OPENAI_API_KEY", "secret:home/openai")]).is_ok());
        // A bot's token goes to an agent, never to the whole sandbox.
        let bot = grant(&[("TELEGRAM_BOT_TOKEN", "secret:home/telegram")]).unwrap_err();
        assert!(bot.is_refused(), "{bot}");
        assert!(
            bot.to_string().contains("[secrets.agents.default]"),
            "{bot}"
        );
        let other = grant(&[("TOKEN", "secret:lab/telegram")]).unwrap_err();
        assert!(other.is_refused(), "{other}");
        assert!(other.to_string().contains("sandbox lab"), "{other}");
        let reserved = grant(&[("HOME", "secret:home/xy")]).unwrap_err();
        assert!(reserved.is_refused(), "{reserved}");
        let malformed = grant(&[("1X", "secret:home/xy")]).unwrap_err();
        assert!(!malformed.is_refused(), "{malformed}");
    }

    /// An agent's grants follow the same rules, under an agent's name, and
    /// a variable granted to the whole sandbox cannot be an agent's too,
    /// since the sandbox's wins over the agent's (ADR 0036).
    #[test]
    fn an_agent_is_granted_its_sandboxs_secrets_under_a_variable_of_its_own() {
        let home: SandboxName = "home".parse().unwrap();
        let grant = |sandbox: &[(&str, &str)], agent: &str, own: &[(&str, &str)]| {
            let mut policy = Policy::default();
            for (k, v) in sandbox {
                policy.secrets.insert((*k).into(), v.parse().unwrap());
            }
            let grants = policy
                .agent_secrets
                .entry(agent.parse().unwrap())
                .or_default();
            for (k, v) in own {
                grants.insert((*k).into(), v.parse().unwrap());
            }
            validate_secrets(&policy, &home)
        };
        let bot = [("TELEGRAM_BOT_TOKEN", "secret:home/main-bot")];
        assert!(grant(&[("OPENAI_API_KEY", "secret:home/openai")], "main", &bot).is_ok());
        let both = grant(
            &[("TELEGRAM_BOT_TOKEN", "secret:home/telegram")],
            "main",
            &bot,
        )
        .unwrap_err();
        assert!(both.is_refused(), "{both}");
        assert!(
            both.to_string()
                .contains("secrets.agents.main.env.TELEGRAM_BOT_TOKEN"),
            "{both}"
        );
        let other = grant(&[], "main", &[("T", "secret:lab/bot")]).unwrap_err();
        assert!(other.is_refused(), "{other}");
        let reserved = grant(&[], "main", &[("PATH", "secret:home/xy")]).unwrap_err();
        assert!(reserved.is_refused(), "{reserved}");
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        ctx: ValidationContext,
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let base = dir.path().canonicalize().unwrap();
        let enclos = base.join("alice/.enclos");
        let sandbox_home = enclos.join("sandboxes/home/home");
        std::fs::create_dir_all(&sandbox_home).unwrap();
        std::fs::create_dir_all(base.join("alice/work")).unwrap();
        let ctx = ValidationContext {
            paths: PathContext {
                user_home: base.join("alice"),
                sandbox_home,
            },
            protected: vec![enclos],
            own_places: OwnPlaces::NONE,
            backend: BackendKind::Seatbelt,
            program: Some(Vec::new()),
        };
        Fixture { _dir: dir, ctx }
    }

    fn policy(write: &[&str], allow: &[&str], private: &[&str]) -> Policy {
        let mut p = Policy::default();
        PolicyFile::parse("built-in defaults", crate::policy::DEFAULTS)
            .unwrap()
            .apply(&mut p);
        p.fs.write = write.iter().map(|s| s.to_string()).collect();
        p.net.allow = allow.iter().map(|s| s.to_string()).collect();
        p.net.private = private.iter().map(|s| s.to_string()).collect();
        p
    }

    fn checked(p: &Policy, f: &Fixture) -> Vec<Problem> {
        match validate(p, &f.ctx) {
            Ok(()) => Vec::new(),
            Err(PolicyError::Invalid { problems }) => problems,
            Err(e) => panic!("{e}"),
        }
    }

    fn problems(p: &Policy, f: &Fixture) -> Vec<String> {
        checked(p, f).iter().map(Problem::to_string).collect()
    }

    #[test]
    fn the_sandbox_home_and_a_workspace_are_writable() {
        let f = fixture();
        assert!(problems(&policy(&["{home}", "~/work"], &[], &[]), &f).is_empty());
        // The same folder twice is still one workspace.
        assert!(problems(&policy(&["~/work", "~/work/"], &[], &[]), &f).is_empty());
    }

    /// A folder granted inside a denied path could never be written, as
    /// the deny list wins: said as a policy written wrong, whether the
    /// denial is a default or the policy's own. One that holds a denied
    /// path is fine.
    #[test]
    fn a_workspace_the_deny_list_hides_is_an_error() {
        let f = fixture();
        std::fs::create_dir_all(f.ctx.paths.user_home.join(".claude/work")).unwrap();
        let found = checked(&policy(&["{home}", "~/.claude/work"], &[], &[]), &f);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(!found[0].is_refused(), "{found:?}");
        assert!(
            found[0].to_string().contains("`~/.claude/work` ("),
            "{found:?}"
        );
        assert!(
            found[0].to_string().contains("is `~/.claude` or inside it"),
            "{found:?}"
        );
        assert!(validate_writes(&policy(&["~/.claude/work"], &[], &[]), &f.ctx).is_err());

        let mut own = policy(&["~/work"], &[], &[]);
        own.fs.read_deny.push("~/work".into());
        let found = problems(&own, &f);
        assert!(
            found.iter().any(|p| p.contains("is `~/work` or inside it")),
            "{found:?}"
        );

        let mut holds = policy(&["~/work"], &[], &[]);
        holds.fs.read_deny.push("~/work/.env".into());
        assert!(
            problems(&holds, &f).is_empty(),
            "{:?}",
            problems(&holds, &f)
        );

        // The sandbox home is left out of a denial that holds it, as the
        // compiler leaves it out.
        let mut home_hidden = policy(&["{home}", "~/work"], &[], &[]);
        home_hidden.fs.read_deny.push("~/.enclos".into());
        let found = problems(&home_hidden, &f);
        assert!(
            !found
                .iter()
                .any(|p| p.contains("which the deny list hides")),
            "{found:?}"
        );
    }

    /// Compared by real paths, as the compiler denies: a grant reached
    /// through a link into a denied folder, and a denied entry that is
    /// itself a link, are both found.
    #[test]
    fn a_workspace_hidden_through_a_link_is_an_error() {
        let f = fixture();
        let user = &f.ctx.paths.user_home;
        std::fs::create_dir_all(user.join(".claude/work")).unwrap();
        std::os::unix::fs::symlink(user.join(".claude/work"), user.join("proj")).unwrap();
        let found = problems(&policy(&["~/proj"], &[], &[]), &f);
        assert!(
            found
                .iter()
                .any(|p| p.contains("is `~/.claude` or inside it")),
            "{found:?}"
        );

        let g = fixture();
        let user = &g.ctx.paths.user_home;
        std::fs::create_dir_all(user.join("dotfiles/claude/work")).unwrap();
        std::os::unix::fs::symlink(user.join("dotfiles/claude"), user.join(".claude")).unwrap();
        let found = problems(&policy(&["~/dotfiles/claude/work"], &[], &[]), &g);
        assert!(
            found
                .iter()
                .any(|p| p.contains("is `~/.claude` or inside it")),
            "{found:?}"
        );
    }

    #[test]
    fn a_workspace_inside_the_home_or_another_workspace_is_refused() {
        let f = fixture();
        let home = f.ctx.paths.sandbox_home.clone();
        let work = f.ctx.paths.user_home.join("work");
        std::fs::create_dir_all(home.join("projects")).unwrap();
        // Reached through a link that sits outside both.
        std::os::unix::fs::symlink(&work, f.ctx.paths.user_home.join("work-link")).unwrap();
        for (entries, outer) in [
            (&["{home}", "{tmp}"][..], "the sandbox home"),
            (&["{home}/projects"], "the sandbox home"),
            (&["~/work", "~/work/sub"], "`~/work`"),
            (&["~/work/sub", "~/work"], "`~/work`"),
            (&["~/work", "~/work-link/sub"], "`~/work`"),
        ] {
            let found = problems(&policy(entries, &[], &[]), &f);
            assert_eq!(found.len(), 1, "{entries:?}: {found:?}");
            assert!(
                found[0].contains(&format!("is inside {outer}")),
                "{entries:?}: {found:?}"
            );
        }
        let found = problems(&policy(&["~/work", "~/work/sub"], &[], &[]), &f);
        assert!(
            found[0].starts_with("filesystem.write: `~/work/sub`"),
            "{found:?}"
        );
        assert!(validate_writes(&policy(&["~/work/sub", "~/work"], &[], &[]), &f.ctx).is_err());
        assert!(validate_writes(&policy(&["{home}", "~/work"], &[], &[]), &f.ctx).is_ok());
    }

    #[test]
    fn a_workspace_reached_through_a_link_the_sandbox_can_change_is_refused() {
        let f = fixture();
        let user = f.ctx.paths.user_home.clone();
        let home = f.ctx.paths.sandbox_home.clone();
        let link = |target: &Path, at: &Path| std::os::unix::fs::symlink(target, at).unwrap();
        std::fs::create_dir(user.join("docs")).unwrap();
        // Links in folders the sandbox writes: its home, and `~/work`.
        link(&user.join("docs"), &home.join("out"));
        link(&user.join("not-yet"), &home.join("dangling"));
        link(&user.join("docs"), &user.join("work/out"));
        // A link the sandbox cannot change, on the way to one it can.
        link(&user.join("work/out"), &user.join("via-work"));
        for (entries, at) in [
            (&["{home}", "{home}/out"][..], "the sandbox home"),
            (&["{home}/out"], "the sandbox home"),
            (&["{home}/dangling"], "the sandbox home"),
            (&["~/work", "~/work/out"], "`~/work`"),
            (&["~/work/out", "~/work"], "`~/work`"),
            (&["~/work", "~/via-work"], "`~/work`"),
        ] {
            let found = problems(&policy(entries, &[], &[]), &f);
            assert!(
                found
                    .iter()
                    .any(|p| p.contains("through a link") && p.contains(&format!("inside {at}"))),
                "{entries:?}: {found:?}"
            );
            assert!(validate_writes(&policy(entries, &[], &[]), &f.ctx).is_err());
        }
        // A link outside every folder the sandbox writes is the user's own.
        link(&user.join("docs"), &user.join("docs-link"));
        assert!(problems(&policy(&["{home}", "~/work", "~/docs-link"], &[], &[]), &f).is_empty());
        // `~/work/out` is not granted, so the sandbox cannot change it.
        assert!(problems(&policy(&["{home}", "~/via-work"], &[], &[]), &f).is_empty());
    }

    #[test]
    fn what_a_policy_grants_or_reaches_is_refused_and_what_does_not_parse_is_malformed() {
        let f = fixture();
        let mut dropped = policy(&[], &[], &[]);
        dropped.fs.read_deny.retain(|e| e != "~/.ssh");
        let mut quoted_deny = policy(&[], &[], &[]);
        quoted_deny.fs.read_deny.push("~/a\"b".into());
        for (case, p) in [
            ("loopback", policy(&[], &["127.0.0.1"], &[])),
            ("link-local", policy(&[], &["169.254.169.254"], &[])),
            ("localhost", policy(&[], &["localhost"], &[])),
            ("private without opt-in", policy(&[], &["10.0.0.5"], &[])),
            ("public suffix", policy(&[], &["*.co.uk"], &[])),
            ("enclos's own files", policy(&["~/.enclos"], &[], &[])),
            ("not enforceable", policy(&["~/work/a\\b"], &[], &[])),
            (
                "refused opt-in",
                policy(&[], &["api.example.com"], &["localhost"]),
            ),
            // The opt-in names an entry that is in allow but refused: only
            // the refusal is a problem.
            (
                "loopback opted in",
                policy(&[], &["127.0.0.1"], &["127.0.0.1"]),
            ),
            (
                "link-local opted in",
                policy(&[], &["169.254.169.254"], &["169.254.169.254"]),
            ),
            (
                "IPv6 loopback opted in",
                policy(&[], &["[::1]:8443"], &["::1"]),
            ),
            ("not enforceable deny", quoted_deny),
            ("default deny dropped", dropped),
        ] {
            let found = checked(&p, &f);
            assert_eq!(found.len(), 1, "{case}: {found:?}");
            assert!(found[0].is_refused(), "{case}: {found:?}");
            let err = validate(&p, &f.ctx).unwrap_err();
            assert!(err.is_refused(), "{case}: {err}");
            assert!(
                err.to_string().starts_with("refused by policy:"),
                "{case}: {err}"
            );
        }
        for (case, p) in [
            ("bad destination", policy(&[], &["exa mple.com"], &[])),
            ("bad port", policy(&[], &["example.com:0"], &[])),
            ("relative path", policy(&["work"], &[], &[])),
            ("opt-in for nothing", policy(&[], &[], &["printer.lan"])),
        ] {
            let found = checked(&p, &f);
            assert_eq!(found.len(), 1, "{case}: {found:?}");
            assert!(!found[0].is_refused(), "{case}: {found:?}");
            assert!(!validate(&p, &f.ctx).unwrap_err().is_refused(), "{case}");
        }
        // Both spellings of a local service are refused, as allowed and as
        // opted in.
        let local = policy(&[], &["localhost"], &["localhost"]);
        assert!(validate(&local, &f.ctx).unwrap_err().is_refused());
        // One malformed entry makes the whole list an error: what it means is
        // not known until it is fixed.
        let mixed = policy(&[], &["127.0.0.1", "exa mple.com"], &[]);
        let err = validate(&mixed, &f.ctx).unwrap_err();
        assert!(!err.is_refused(), "{err}");
        assert!(
            err.to_string().starts_with("the policy is not valid:"),
            "{err}"
        );
    }

    #[test]
    fn writes_to_enclos_files_are_refused_however_written() {
        let f = fixture();
        std::os::unix::fs::symlink(
            f.ctx.protected[0].clone(),
            f.ctx.paths.user_home.join("work/link"),
        )
        .unwrap();
        // A link to a sandbox folder that does not exist yet.
        std::os::unix::fs::symlink(
            f.ctx.protected[0].join("sandboxes/later"),
            f.ctx.paths.user_home.join("work/dangling"),
        )
        .unwrap();
        for entry in [
            "~",
            "~/.enclos",
            "~/.enclos/state.db",
            "~/.enclos/sandboxes/other",
            "~/work/link",
            "~/work/dangling",
            "~/work/dangling/inner",
            "~/work/../.enclos",
        ] {
            let found = problems(&policy(&[entry], &[], &[]), &f);
            assert_eq!(found.len(), 1, "{entry}: {found:?}");
            assert!(
                found[0].contains("enclos's own files"),
                "{entry}: {found:?}"
            );
        }
    }

    /// A grant of the whole filesystem holds enclos's files without reaching
    /// them, as the compiled policy denies them after every allow, so
    /// Seatbelt takes it (ADR 0058); bubblewrap does not build it yet, nor a
    /// read-only path inside a folder the sandbox writes.
    #[test]
    fn the_whole_filesystem_is_writable_on_seatbelt_and_refused_elsewhere() {
        let mut f = fixture();
        let mut p = policy(&["/"], &[], &[]);
        p.fs.read_only = vec!["~/.zshrc".into()];
        assert!(problems(&p, &f).is_empty(), "{:?}", problems(&p, &f));
        // Another workspace inside it is said to be inside it.
        let both = policy(&["/", "~/work"], &[], &[]);
        let found = problems(&both, &f);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("inside `/`"), "{found:?}");

        f.ctx.backend = BackendKind::Bubblewrap;
        let found = problems(&p, &f);
        assert_eq!(found.len(), 2, "{found:?}");
        assert!(
            found[0].contains("`/` (the whole filesystem")
                && found[0].contains("not built on the bubblewrap backend"),
            "{found:?}"
        );
        assert!(
            found[1].contains("filesystem.read_only: `~/.zshrc`")
                && found[1].contains("inside `/`"),
            "{found:?}"
        );
        let mut inside = policy(&["~/work"], &[], &[]);
        inside.fs.read_only = vec!["~/work/notes".into(), "~/.zshrc".into()];
        let found = problems(&inside, &f);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("filesystem.read_only: `~/work/notes`"),
            "{found:?}"
        );
        assert!(
            checked(&inside, &f)
                .iter()
                .all(|e| matches!(e, Problem::Refused(_)))
        );
    }

    /// A grant at or inside a read-only path could change nothing there,
    /// on every backend, as one inside a deny-list path (ADR 0058).
    #[test]
    fn a_grant_inside_a_read_only_path_is_malformed() {
        let mut f = fixture();
        for backend in [BackendKind::Seatbelt, BackendKind::Bubblewrap] {
            f.ctx.backend = backend;
            let mut p = policy(&["~/work"], &[], &[]);
            p.fs.read_only = vec!["~".into()];
            let found = checked(&p, &f);
            assert!(
                found.iter().any(|e| matches!(e, Problem::Malformed(m)
                    if m.contains("`~/work`") && m.contains("which is read-only"))),
                "{backend}: {found:?}"
            );
        }
        // Read-only entries are held to what a compiled policy can hold.
        let mut p = policy(&["{home}"], &[], &[]);
        p.fs.read_only = vec!["~/\"rc\"".into(), "work".into()];
        let found = problems(&p, &f);
        assert!(
            found
                .iter()
                .any(|e| e.contains("filesystem.read_only: `~/\"rc\"`")),
            "{found:?}"
        );
        assert!(
            found
                .iter()
                .any(|e| e.starts_with("filesystem.read_only:") && e.contains("work")),
            "{found:?}"
        );
    }

    /// enclos's program, which the services run outside every sandbox: a
    /// backend that cannot keep it unchanged under a grant refuses a grant
    /// holding it, by any path, and any grant beyond the home when enclos
    /// cannot tell where it is; Seatbelt denies writes to it instead.
    #[test]
    fn a_grant_holding_enclos_program_is_refused_where_it_cannot_be_kept() {
        let mut f = fixture();
        let bin = f.ctx.paths.user_home.join("work/bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::fs::write(bin.join("enclos"), "p").unwrap();
        f.ctx.program = Some(vec![bin.join("enclos")]);
        let p = policy(&["{home}", "~/work"], &[], &[]);
        assert!(problems(&p, &f).is_empty());
        f.ctx.backend = BackendKind::Bubblewrap;
        let found = problems(&p, &f);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("holds enclos's own program"), "{found:?}");
        // Only the home: nothing to hold it.
        assert!(problems(&policy(&["{home}"], &[], &[]), &f).is_empty());

        f.ctx.program = None;
        let found = problems(&p, &f);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("cannot tell where that program is"),
            "{found:?}"
        );
        assert!(problems(&policy(&["{home}"], &[], &[]), &f).is_empty());
    }

    #[test]
    fn paths_a_compiled_policy_cannot_hold_are_refused_when_stored() {
        let f = fixture();
        let found = problems(&policy(&["~/work/\"Q3\" report"], &[], &[]), &f);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("double quote"), "{found:?}");
        let mut p = policy(&[], &[], &[]);
        p.fs.read_deny.push("~/back\\slash".into());
        let found = problems(&p, &f);
        assert!(found[0].starts_with("filesystem.read_deny"), "{found:?}");
    }

    #[test]
    fn network_entries_are_checked_and_private_needs_its_opt_in() {
        let f = fixture();
        assert!(
            problems(
                &policy(&[], &["api.openai.com", "printer.lan"], &["printer.lan"]),
                &f
            )
            .is_empty()
        );
        assert_eq!(problems(&policy(&[], &["*.com"], &[]), &f).len(), 1);
        assert_eq!(
            problems(&policy(&[], &["a.example.com"], &["printer.lan"]), &f).len(),
            1
        );
        assert_eq!(problems(&policy(&[], &["192.168.1.5"], &[]), &f).len(), 1);
        assert!(problems(&policy(&[], &["192.168.1.5"], &["192.168.1.5"]), &f).is_empty());
    }

    #[test]
    fn a_policy_may_add_to_the_built_in_read_denies_but_not_drop_them() {
        let f = fixture();
        let mut p = policy(&[], &[], &[]);
        p.fs.read_deny.push("~/dev/work".into());
        assert!(problems(&p, &f).is_empty());
        p.fs.read_deny.retain(|e| e != "~/.ssh");
        let found = problems(&p, &f);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("~/.ssh"), "{found:?}");
    }

    mod own_places;
}
