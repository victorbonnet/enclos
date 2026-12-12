//! Compiling a policy for Seatbelt (design §5): `(deny default)` and what
//! a sandbox may do on that baseline (ADR 0006), then writes only where
//! granted (the whole filesystem without `/dev`, ADR 0058), no terminal
//! device but the session's own and those the sandbox opens, reads of the
//! sandbox home, the sensitive deny list for reads and writes and the
//! read-only paths for writes (after those allows, so no grant covers
//! them), the writable folders that cannot move or be made as a symlink
//! (so no rename, clone or link carries a kept path elsewhere), the links
//! on the way to a kept path, network only over TCP to the sandbox's proxy
//! port on loopback and to Unix sockets in its home, the host-service
//! denials, and last, so no rule above can override them, enclos's
//! protected paths and program and the home and workspaces themselves,
//! which stay where they are.
//!
//! Seatbelt matches real paths, so every path is resolved first (`/tmp` is
//! `/private/tmp` on macOS). Every denial carries the sandbox's tag, which
//! the unified log repeats, to tell sandboxes apart.

use std::path::Path;

use super::super::{CompileError, Compiled, SandboxContext};
use crate::model::policy::Policy;
use crate::model::sandbox::{BRIDGE_PORT, BackendKind, PORT_FIRST, PORT_LAST};
use crate::policy::paths::{FsPaths, Kept, PathContext, is_whole_filesystem, is_within, real_path};

const HOST_SERVICES: &str = include_str!("host-services.sb");

/// What a sandbox may do under `(deny default)` (ADR 0006).
pub(super) const DENY_DEFAULT: &str = include_str!("deny-default.sb");

/// How a compiled policy's first line starts, which [`Baseline::of_compiled`]
/// reads as [`compile`] writes it.
const HEADER: &str = ";; enclos compiled policy";
/// The line of the `(allow default)` baseline.
const ALLOW_DEFAULT_LINE: &str = "(allow default)";
/// How the line of the `(deny default)` baseline starts, before the rest of
/// its tag (see [`tag`]).
const DENY_DEFAULT_START: &str = "(deny default (with message \"enclos:";

/// The variable that compiles a policy from `(allow default)` instead, as
/// before ADR 0006 was accepted: `allow-default`. Only so tests can compare
/// the two baselines, not a setting: see [`Baseline::parse`].
pub const BASELINE_VAR: &str = "ENCLOS_SEATBELT_BASELINE";

/// What a compiled policy does with an operation none of its rules names
/// (ADR 0006).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Baseline {
    /// `(deny default)`, then the reviewed allowances of `deny-default.sb`.
    #[default]
    DenyDefault,
    /// `(allow default)`, as before ADR 0006: only for comparing the two.
    AllowDefault,
}

impl Baseline {
    /// What [`BASELINE_VAR`] asks for: [`Baseline::parse`] of its value,
    /// with `debug` set to whether this build has debug assertions. A service never runs on
    /// `allow-default`: `enclos launch` refuses to start one while anything
    /// but `deny-default` is asked for.
    pub fn from_env() -> Result<Baseline, String> {
        Baseline::parse(std::env::var(BASELINE_VAR), cfg!(debug_assertions))
    }

    /// The baseline `value` asks for. Unset is `(deny default)`, and
    /// `deny-default` or `allow-default` names one; any other value is an
    /// error, so a mistyped one is taken for neither. Only a debug build
    /// (`debug`, as `cargo build` and `cargo test` make) takes
    /// `allow-default`: a release refuses it.
    pub fn parse(
        value: Result<String, std::env::VarError>,
        debug: bool,
    ) -> Result<Baseline, String> {
        let takes = "it takes `deny-default` or `allow-default`, or is unset";
        match value {
            Err(std::env::VarError::NotPresent) => Ok(Baseline::DenyDefault),
            Ok(v) if v == "deny-default" => Ok(Baseline::DenyDefault),
            Ok(v) if v == "allow-default" && debug => Ok(Baseline::AllowDefault),
            Ok(v) if v == "allow-default" => Err(format!(
                "{BASELINE_VAR}=allow-default is only for comparing the baselines in a debug build of enclos, never a release; unset it"
            )),
            Ok(v) => Err(format!("{BASELINE_VAR} is {v:?}: {takes}")),
            Err(std::env::VarError::NotUnicode(v)) => {
                Err(format!("{BASELINE_VAR} is {v:?}: {takes}"))
            }
        }
    }

    /// What a policy on this baseline starts with, after `(version 1)`, its
    /// denials tagged `tag` (see [`tag`]).
    pub(crate) fn text(self, tag: &str) -> String {
        debug_assert!(tag.starts_with("enclos:"), "{tag}");
        match self {
            Baseline::AllowDefault => ALLOW_DEFAULT_LINE.to_owned(),
            Baseline::DenyDefault => format!(
                "(deny default (with message \"{tag}\"))\n{}",
                DENY_DEFAULT.trim_end()
            ),
        }
    }

    /// The baseline a compiled policy's text is on, as [`compile`] writes it:
    /// its third line, after the header comment and `(version 1)`, which no
    /// path in the policy can reach. None for a text it did not write.
    pub fn of_compiled(text: &str) -> Option<Baseline> {
        let mut lines = text.lines();
        match (lines.next(), lines.next(), lines.next()) {
            (Some(c), Some("(version 1)"), Some(b)) if c.starts_with(HEADER) => match b {
                ALLOW_DEFAULT_LINE => Some(Baseline::AllowDefault),
                b if b.starts_with(DENY_DEFAULT_START) => Some(Baseline::DenyDefault),
                _ => None,
            },
            _ => None,
        }
    }
}

/// Device files every runtime writes to (shells, Python, Node and Hermes
/// each do). `/dev/tty` is the terminal a session runs in,
/// whatever its name; terminal devices by name are in [`TERMINALS`].
const DEVICES: &[&str] = &[
    "(literal \"/dev/null\")",
    "(literal \"/dev/zero\")",
    "(literal \"/dev/random\")",
    "(literal \"/dev/urandom\")",
    "(literal \"/dev/tty\")",
    "(literal \"/dev/ptmx\")",
    "(literal \"/dev/dtracehelper\")",
    "(regex #\"^/dev/fd/[0-9]+$\")",
];

/// Every terminal device: one per terminal tab or window, the user's other
/// sessions included. `wrap` checks a name it passes against the same form.
const TERMINALS: &str = "(regex #\"^/dev/ttys[0-9]+$\")";

/// The `sandbox-exec` parameter that names the terminal a session runs in,
/// set by `wrap`. Unset, as for a service, no terminal opens by name but
/// those the sandbox opens itself.
pub const TERMINAL_PARAM: &str = "ENCLOS_TERMINAL";

/// The `sandbox-exec` parameter that names, as `localhost:<port>`, the
/// port where the sandbox's runtime service listens, set by `wrap` for a
/// session started while it listens (ADR 0028). Unset (for the service
/// itself, a probe, or a session started while the service does not
/// listen), the program reaches its proxy alone.
pub const SERVICE_PARAM: &str = "ENCLOS_SERVICE";

/// What macOS grants a process for a pseudo-terminal it opens through
/// `/dev/ptmx`, which Apple's own `application.sb` allows the same way.
const PTY_EXTENSION: &str = "com.apple.sandbox.pty";

/// The tag a sandbox's denials carry in the unified log.
pub fn tag(ctx: &SandboxContext) -> String {
    format!("enclos:{}", ctx.name)
}

pub fn compile(
    policy: &Policy,
    ctx: &SandboxContext,
    baseline: Baseline,
) -> Result<Compiled, CompileError> {
    let tag = tag(ctx);
    let paths = PathContext {
        user_home: ctx.user_home.clone(),
        sandbox_home: ctx.home.clone(),
    };
    // enclos's program is named only where a grant holds it (ADR 0058), so
    // a compiled policy does not change with where enclos is installed;
    // not knowing where it is, a grant beyond the home could hold it.
    let program = match &ctx.program {
        Some(program) => program.as_slice(),
        None if policy.fs.write.iter().any(|w| w != "{home}") => {
            return Err(unsupported(
                "enclos cannot tell where its own program is, and a write grant could hold it: the services run it outside every sandbox, so it must be kept unchanged; run enclos from where it is installed".into(),
            ));
        }
        None => &[],
    };
    let kept = Kept {
        protected: &ctx.protected,
        program,
    };
    let fs = FsPaths::of(&policy.fs, &paths, kept).map_err(unsupported)?;
    let FsPaths {
        home,
        writes,
        read_deny,
        read_only,
        protected: _,
        program,
        links,
    } = &fs;

    let mut sb = String::new();
    let mut line = |text: String| {
        sb.push_str(&text);
        sb.push('\n');
    };
    line(format!(
        "{HEADER} for sandbox {}. Generated: edit policy.toml instead.",
        ctx.name
    ));
    line("(version 1)".into());
    line(baseline.text(&tag));

    line("\n;; ---- Writes: the sandbox home, granted workspaces and device files".into());
    line(format!("(deny file-write* (with message \"{tag}\"))"));
    let mut allowed = vec![subpath(home)?];
    for path in writes {
        // The whole filesystem but `/dev`, whose devices keep the rules
        // below (ADR 0058).
        allowed.push(if is_whole_filesystem(path) {
            format!(
                "(require-all {} (require-not {}))",
                subpath(path)?,
                subpath(Path::new("/dev"))?
            )
        } else {
            subpath(path)?
        });
    }
    allowed.extend(DEVICES.iter().map(|d| d.to_string()));
    line(format!("(allow file-write*\n  {})", allowed.join("\n  ")));

    line("\n;; ---- Terminals: the session's own and those the sandbox opens, no other".into());
    line(format!(
        "(deny file-read* file-write* (with message \"{tag}\") {TERMINALS})"
    ));
    // Under `(deny default)` a sandbox cannot issue extensions, since
    // nothing allows `file-issue-extension` (as in Apple's `application.sb`);
    // this rule keeps it from granting itself this one for another terminal
    // under `(allow default)` too, which the tests' comparison still
    // compiles. A backend test shows both.
    line(format!(
        "(deny file-issue-extension (with message \"{tag}\") (extension-class \"{PTY_EXTENSION}\"))"
    ));
    line(format!(
        "(allow file-read* file-write* (require-all {TERMINALS} (extension \"{PTY_EXTENSION}\")))"
    ));
    line(format!(
        "(if (param \"{TERMINAL_PARAM}\")\n  (allow file-read* file-write* (require-all {TERMINALS} (literal (param \"{TERMINAL_PARAM}\")))))"
    ));

    line(format!("(allow file-read* {})", subpath(home)?));

    line(
        "\n;; ---- Sensitive paths: neither read nor written, whatever a grant covers (ADR 0015)"
            .into(),
    );
    if !read_deny.is_empty() {
        let denied = read_deny
            .iter()
            .map(|p| {
                // An entry holding the home leaves the home out: later rules
                // win, and the sandbox must keep its home.
                if is_within(home, p) {
                    Ok(format!(
                        "(require-all {} (require-not {}))",
                        subpath(p)?,
                        subpath(home)?
                    ))
                } else {
                    subpath(p)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        line(format!(
            "(deny file-read* file-write* (with message \"{tag}\")\n  {})",
            denied.join("\n  ")
        ));
    }

    if !read_only.is_empty() {
        line(
            "\n;; ---- Read-only paths: read, never changed, whatever a grant covers (ADR 0058)"
                .into(),
        );
        let kept = read_only
            .iter()
            .map(|p| {
                // As for the deny list: one holding the home leaves the home
                // out, since the sandbox must keep writing there.
                if is_within(home, p) {
                    Ok(format!(
                        "(require-all {} (require-not {}))",
                        subpath(p)?,
                        subpath(home)?
                    ))
                } else {
                    subpath(p)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        line(format!(
            "(deny file-write* (with message \"{tag}\")\n  {})",
            kept.join("\n  ")
        ));
    }

    line(
        "\n;; ---- Writable folders that cannot move, so no rename or clone carries a denied path elsewhere"
            .into(),
    );
    line(unmovable_rule(&fs, &tag)?);
    line(unlinkable_rule(&fs, &tag)?);
    if !links.is_empty() {
        line(
            "\n;; ---- Links on the way to a kept path: never removed or replaced (ADR 0058)"
                .into(),
        );
        let literals = links
            .iter()
            .map(|p| literal(p))
            .collect::<Result<Vec<_>, _>>()?;
        line(format!(
            "(deny file-write* (with message \"{tag}\")\n  {})",
            literals.join("\n  ")
        ));
    }

    // A sandbox that listens binds no port of the proxy range (below): one
    // whose proxy port is elsewhere could have it taken by another sandbox.
    if !(PORT_FIRST..=PORT_LAST).contains(&ctx.proxy_port) {
        return Err(CompileError::Unsupported {
            backend: BackendKind::Seatbelt,
            reason: format!(
                "sandbox {name} has proxy port {port}, outside enclos's proxy range {PORT_FIRST} to {PORT_LAST}, which sandboxes that listen are kept from binding (ADR 0028); make it again with `enclos sandbox rm {name}`, then `enclos sandbox create {name}` with the `--template` it was made from",
                name = ctx.name,
                port = ctx.proxy_port,
            ),
        });
    }
    line(
        "\n;; ---- Network: only the sandbox's proxy, and Unix sockets in its home (ADR 0007)"
            .into(),
    );
    line(format!("(deny network* (with message \"{tag}\"))"));
    // `tcp`: TCP only, since the proxy holds no UDP socket at the port
    // (`ip` let UDP through too on macOS 26.5.2). On that version `tcp`
    // opens the port on `[::1]` as well as 127.0.0.1, so the proxy listens
    // on both (`proxy::listen`). `tcp4` or `ip4` would leave only 127.0.0.1
    // open on macOS 26.5.2, but on CI's macOS 14 runner `ip4` did not let
    // the sandbox reach 127.0.0.1 at all.
    line(format!(
        "(allow network-outbound (remote tcp \"localhost:{}\"))",
        ctx.proxy_port
    ));
    line(format!(
        "(allow network-bind network-inbound (local unix-socket {}))",
        subpath(home)?
    ));
    line(format!(
        "(allow network-outbound (remote unix-socket {}))",
        subpath(home)?
    ));
    // The host binds this listener in a folder no sandbox can access and
    // passes its descriptor to this dashboard alone. Never fall back to
    // TCP, even if the runtime changes how it builds its HTTP server.
    line(format!(
        "(if (param \"ENCLOS_DASHBOARD\")\n  (begin\n    (deny network-bind (local tcp))\n    (allow network-inbound (local unix-socket {}))))",
        literal(&ctx.dashboard_socket)?
    ));
    if policy.net.listen {
        // A runtime's own listener (ADR 0028). Seatbelt refuses `localhost:0`
        // and `localhost` does not hold a bind to loopback (a bind on 0.0.0.0
        // passes too, macOS 26.5.2), so this opens every port on every
        // address. Then each port of the proxy range is closed again, every
        // install's, reserved before this policy was compiled or after, so
        // no sandbox takes another's proxy port while that proxy is not
        // running: an exact-port deny after the allow holds on 127.0.0.1,
        // 0.0.0.0, [::1] and [::] (backend tests), and Seatbelt refuses
        // before the port is found in use. It has no port ranges, hence one
        // rule a port.
        line("(if (not (param \"ENCLOS_DASHBOARD\"))\n  (allow network-bind network-inbound (local tcp \"localhost:*\")))".into());
        // The bridge's own port is closed the same way: a sandbox must not
        // take it while the bridge is down (`BRIDGE_PORT`).
        for port in (PORT_FIRST..=PORT_LAST).chain([BRIDGE_PORT]) {
            line(format!(
                "(deny network-bind (local tcp \"*:{port}\") (with message \"{tag}\"))"
            ));
        }
        // And a session started while the runtime's service listens reaches
        // that one port, which `wrap` names: the port it held when the
        // session started, so every agent's client finds it and gets its own
        // ticket, as outside enclos. `tcp4` opens it on 127.0.0.1 alone,
        // where the service listens, not on [::1], which any other program, on
        // the host or in another sandbox, could hold at that port (`tcp` opens
        // both, checked by hand on macOS 26.5.2).
        // A parameter, so every session runs under this one compiled policy.
        line(format!(
            "(if (param \"{SERVICE_PARAM}\")\n  (allow network-outbound (remote tcp4 (param \"{SERVICE_PARAM}\"))))"
        ));
    }

    line(String::new());
    line(HOST_SERVICES.replace("{tag}", &tag).trim_end().to_owned());

    line("\n;; ---- enclos's own files, whatever the policy says (ADR 0010)".into());
    for root in &ctx.protected {
        line(format!(
            "(deny file-write* (with message \"{tag}\")\n  (require-all {} (require-not {})))",
            subpath(&real_path(root))?,
            subpath(home)?
        ));
    }
    if !program.is_empty() {
        let literals = program
            .iter()
            .map(|p| literal(p))
            .collect::<Result<Vec<_>, _>>()?;
        line(format!(
            "(deny file-write* (with message \"{tag}\")\n  {})",
            literals.join("\n  ")
        ));
    }
    let mut hidden = Vec::new();
    for file in &ctx.hidden_files {
        hidden.push(prefix_regex(&real_path(file))?);
    }
    for dir in &ctx.hidden_dirs {
        hidden.push(subpath(&real_path(dir))?);
    }
    line(format!(
        "(deny file-read* (with message \"{tag}\")\n  {})",
        hidden.join("\n  ")
    ));
    // Other sandboxes' folders, not the folder holding them: walking up from
    // the home (`mkdir -p`) must still see that it exists.
    let sandboxes = real_path(&ctx.sandboxes);
    line(format!(
        "(deny file-read* (with message \"{tag}\")\n  (require-all {} (require-not {}) (require-not {})))",
        subpath(&sandboxes)?,
        literal(&sandboxes)?,
        subpath(&real_path(&ctx.dir))?
    ));
    // The sandbox writes inside its home and each workspace, but may not
    // remove, rename or create the folder itself (a rename checks
    // `file-write-unlink` on the old path): each stays the folder this
    // policy was compiled for, and never becomes a link elsewhere.
    line(
        "\n;; ---- The home and each workspace themselves: never removed, renamed or replaced"
            .into(),
    );
    let mut roots = vec![literal(home)?];
    for path in writes.iter().filter(|w| !is_whole_filesystem(w)) {
        let root = literal(path)?;
        if !roots.contains(&root) {
            roots.push(root);
        }
    }
    line(format!(
        "(deny file-write-unlink file-write-create (with message \"{tag}\")\n  {})",
        roots.join("\n  ")
    ));
    Ok(Compiled {
        text: sb,
        extension: "sb",
    })
}

/// The writable folders that must not move (design §5): deny rules match
/// paths, so a folder holding a denied path, renamed, would carry it to a
/// path no rule names, and a workspace could be moved into the home. A
/// rename needs `file-write-unlink` on its source, and on its destination
/// when that exists, and so does a removal, so denying it on these folders
/// alone stops them moving while the other files and folders inside them
/// are still made, renamed and removed. `file-clone` is denied on them too:
/// cloning a folder copies everything under it in one call, so it would
/// copy denied paths with it.
///
/// A folder of them not made yet cannot be made as a symlink either (nor
/// moved there as one): the paths inside it would then lead wherever the
/// link points, past every rule naming them.
fn unlinkable_rule(fs: &FsPaths, tag: &str) -> Result<String, CompileError> {
    let folders = fs
        .unmovable()
        .iter()
        .map(|f| literal(f))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!(
        "(deny file-write-create (with message \"{tag}\")\n  (require-all (vnode-type SYMLINK)\n    (require-any\n      {})))",
        folders.join("\n      ")
    ))
}

fn unmovable_rule(fs: &FsPaths, tag: &str) -> Result<String, CompileError> {
    let folders = fs
        .unmovable()
        .iter()
        .map(|f| literal(f))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(format!(
        "(deny file-write-unlink file-clone (with message \"{tag}\")\n  {})",
        folders.join("\n  ")
    ))
}

fn unsupported(reason: String) -> CompileError {
    CompileError::Unsupported {
        backend: BackendKind::Seatbelt,
        reason,
    }
}

/// A path as an SBPL string. Paths with a double quote or a backslash are
/// refused rather than escaped: a mistake there would change the rule.
fn quoted(path: &Path) -> Result<String, CompileError> {
    let text = path
        .to_str()
        .ok_or_else(|| unsupported(format!("{} is not valid UTF-8", path.display())))?;
    if text.contains('"') || text.contains('\\') {
        return Err(unsupported(format!(
            "the path {text} holds a quote or backslash"
        )));
    }
    Ok(format!("\"{text}\""))
}

fn subpath(path: &Path) -> Result<String, CompileError> {
    Ok(format!("(subpath {})", quoted(path)?))
}

fn literal(path: &Path) -> Result<String, CompileError> {
    Ok(format!("(literal {})", quoted(path)?))
}

/// Every path that starts with `path`, as a regex: `state.db` covers its
/// journal; `audit.jsonl` covers its moved-aside files.
fn prefix_regex(path: &Path) -> Result<String, CompileError> {
    quoted(path)?;
    let text = path.to_str().unwrap_or_default();
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if ".^$*+?()[]{}|".contains(c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    Ok(format!("(regex #\"^{escaped}\")"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layout::Layout;

    fn ctx(base: &Path) -> SandboxContext {
        let layout = Layout::at(base.join("alice/.enclos"));
        SandboxContext::new(&layout, &"home".parse().unwrap(), 41001)
    }

    fn policy() -> Policy {
        let mut p = Policy::default();
        p.fs.write = vec!["{home}".into(), "~/work".into()];
        p.fs.read_deny = vec!["~/.ssh".into(), "~/.netrc".into()];
        p
    }

    #[test]
    fn a_proxy_port_outside_the_range_is_refused() {
        let layout = Layout::at(Path::new("/nonexistent-enclos-test/alice/.enclos"));
        let ctx = SandboxContext::new(&layout, &"home".parse().unwrap(), 45000);
        let err = compile(&policy(), &ctx, Baseline::DenyDefault)
            .unwrap_err()
            .to_string();
        assert!(err.contains("proxy port 45000, outside"), "{err}");
        assert!(err.contains("enclos sandbox rm home"), "{err}");
    }

    #[test]
    fn a_policy_that_does_not_listen_binds_only_unix_sockets_in_the_home() {
        let base = Path::new("/nonexistent-enclos-test");
        let text = compile(&policy(), &ctx(base), Baseline::DenyDefault)
            .unwrap()
            .text;
        // The dashboard's TCP deny is present even without an allowance.
        assert_eq!(text.matches("(local tcp").count(), 1, "{text}");
        assert!(text.contains("(deny network-bind (local tcp))"));
        assert_eq!(text.matches("(allow network-bind").count(), 1, "{text}");
        assert!(text.contains("(allow network-bind network-inbound (local unix-socket"));
        // Nor reaches a service of its runtime: it has none that listens.
        assert!(!text.contains("ENCLOS_SERVICE"), "{text}");
    }

    #[test]
    fn a_policy_that_listens_lets_a_session_reach_the_service_port_it_is_given() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut p = policy();
        p.net.listen = true;
        let text = compile(&p, &ctx(base), Baseline::DenyDefault).unwrap().text;
        // A parameter, so every session runs under the same file.
        assert!(text.contains(
            "(if (param \"ENCLOS_SERVICE\")\n  (allow network-outbound (remote tcp4 (param \"ENCLOS_SERVICE\"))))"
        ));
        assert!(!text.contains("61374"));
    }

    #[test]
    fn a_policy_that_listens_binds_tcp_but_no_proxy_port_of_any_install() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut p = policy();
        p.net.listen = true;
        let text = compile(&p, &ctx(base), Baseline::DenyDefault).unwrap().text;
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("missing {needle}:\n{text}"))
        };
        let allow = at("(allow network-bind network-inbound (local tcp \"localhost:*\"))");
        // Later rules win: each deny comes after the allow, on every address,
        // for the whole range, not only the ports reserved now.
        // The dashboard's all-TCP deny, the 1,000 reserved ports and the
        // bridge's.
        assert_eq!(text.matches("(deny network-bind (local tcp").count(), 1002);
        for port in [PORT_FIRST, 41001, 41500, PORT_LAST, BRIDGE_PORT] {
            let deny = at(&format!(
                "(deny network-bind (local tcp \"*:{port}\") (with message \"enclos:home\"))"
            ));
            assert!(allow < deny, "{port}");
        }
        // Outbound: the proxy port, and the service port a session is given.
        assert_eq!(text.matches("(remote tcp").count(), 2);
        assert!(text.contains("(remote tcp \"localhost:41001\")"));
        assert!(text.contains("(remote tcp4 (param \"ENCLOS_SERVICE\"))"));
        assert!(at("(deny network*") < allow);
    }

    #[test]
    fn the_compiled_policy_has_every_section_in_order() {
        let base = Path::new("/nonexistent-enclos-test");
        let text = compile(&policy(), &ctx(base), Baseline::DenyDefault)
            .unwrap()
            .text;
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("missing {needle}:\n{text}"))
        };
        assert!(
            at("\n(deny default (with message \"enclos:home\"))\n")
                < at("(deny file-write* (with message \"enclos:home\"))")
        );
        // No rule allows everything, however it is written; comments may
        // name that baseline.
        assert!(!allows_everything(&text), "{text}");
        assert!(text.contains("(subpath \"/nonexistent-enclos-test/alice/work\")"));
        assert!(text.contains("(subpath \"/nonexistent-enclos-test/alice/.ssh\")"));
        // One rule, `tcp`: not `ip`, which lets UDP through, nor `ip4`,
        // which did not reach 127.0.0.1 on macOS 14. The proxy holds the
        // port on both loopbacks.
        assert_eq!(text.matches("(remote ip").count(), 0);
        assert_eq!(text.matches("(remote tcp").count(), 1);
        assert!(text.contains("(allow network-outbound (remote tcp \"localhost:41001\"))"));
        assert!(at("(deny network*") < at("(deny lsopen"));
        // The protected paths come after every allow, so nothing overrides them.
        let protected = at(";; ---- enclos's own files");
        assert!(text.rfind("(allow ").unwrap() < protected);
        for hidden in [
            "state\\.db",
            "state\\.lock",
            "audit\\.jsonl",
            "config\\.toml",
        ] {
            assert!(
                text[protected..].contains(&format!(
                    "(regex #\"^/nonexistent-enclos-test/alice/\\.enclos/{hidden}\")"
                )),
                "{hidden}: {text}"
            );
        }
        assert!(
            text[protected..].contains("(subpath \"/nonexistent-enclos-test/alice/.enclos/run\")")
        );
        assert!(text.contains(
            "(require-not (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home\"))"
        ));
    }

    /// A grant of the whole filesystem (ADR 0058) leaves `/dev` to the
    /// device rules, and read-only paths and enclos's program are denied
    /// after every allow; `/` itself gets no literal rule against moving.
    #[test]
    fn the_whole_filesystem_leaves_dev_out_and_keeps_read_only_paths() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut p = policy();
        p.fs.write = vec!["/".into()];
        p.fs.read_only = vec!["~/.zshrc".into()];
        let mut c = ctx(base);
        c.program = Some(vec![base.join("bin/enclos")]);
        let text = compile(&p, &c, Baseline::DenyDefault).unwrap().text;
        assert!(
            text.contains("(require-all (subpath \"/\") (require-not (subpath \"/dev\")))"),
            "{text}"
        );
        let last_write_allow = text.rfind("(allow file-write*").unwrap();
        let last_allow = text.rfind("(allow ").unwrap();
        let read_only = text
            .find("(deny file-write* (with message \"enclos:home\")\n  (subpath \"/nonexistent-enclos-test/alice/.zshrc\")")
            .unwrap_or_else(|| panic!("{text}"));
        assert!(last_write_allow < read_only, "{text}");
        assert!(text.contains(
            "(deny file-write* (with message \"enclos:home\")\n  (literal \"/nonexistent-enclos-test/bin/enclos\")"
        ));
        assert!(
            last_allow
                < text
                    .find("(literal \"/nonexistent-enclos-test/bin/enclos\")")
                    .unwrap()
        );
        // The folders holding the program and enclos's files cannot move;
        // `/` is never named as one.
        let unmovable = &text[text
            .find(";; ---- Writable folders that cannot move")
            .unwrap()..];
        assert!(unmovable.contains("(literal \"/nonexistent-enclos-test/bin\")"));
        assert!(unmovable.contains("(literal \"/nonexistent-enclos-test/alice\")"));
        assert!(!text.contains("(literal \"/\")"), "{text}");
        // No folder of them is made as a symlink, nor moved there as one.
        assert!(text.contains(
            "(deny file-write-create (with message \"enclos:home\")\n  (require-all (vnode-type SYMLINK)"
        ));

        // Without a grant covering it, the program is not named, so a
        // compiled policy does not change with where enclos is installed.
        let text = compile(&policy(), &c, Baseline::DenyDefault).unwrap().text;
        assert!(!text.contains("bin/enclos"), "{text}");
        assert!(!text.contains(";; ---- Read-only paths"), "{text}");
    }

    /// Not knowing where enclos's program is, a grant beyond the home could
    /// hold it: refused rather than compiled without it (ADR 0009, 0058).
    #[test]
    fn a_grant_beyond_the_home_is_refused_when_enclos_program_is_unknown() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut c = ctx(base);
        c.program = None;
        let err = compile(&policy(), &c, Baseline::DenyDefault)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("cannot tell where its own program is"),
            "{err}"
        );
        let mut home_only = policy();
        home_only.fs.write = vec!["{home}".into()];
        assert!(compile(&home_only, &c, Baseline::DenyDefault).is_ok());
    }

    /// A read-only path holding the home leaves the home out, as the deny
    /// list does: the sandbox keeps writing there.
    #[test]
    fn a_read_only_path_holding_the_home_leaves_the_home_out() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut p = policy();
        p.fs.read_only = vec!["~".into()];
        p.fs.write = vec!["{home}".into()];
        let text = compile(&p, &ctx(base), Baseline::DenyDefault).unwrap().text;
        assert!(text.contains(
            "(require-all (subpath \"/nonexistent-enclos-test/alice\") (require-not (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\")))"
        ), "{text}");
    }

    #[test]
    fn hidden_paths_come_after_every_grant_and_spare_the_home() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut p = policy();
        p.fs.read_deny.push("{home}/private".into());
        p.fs.read_deny.push("~".into());
        let text = compile(&p, &ctx(base), Baseline::DenyDefault).unwrap().text;
        let sensitive = text
            .find(";; ---- Sensitive paths")
            .unwrap_or_else(|| panic!("no sensitive paths:\n{text}"));
        let hidden = text[sensitive..]
            .find("(deny file-read* file-write*")
            .map(|at| sensitive + at)
            .unwrap_or_else(|| panic!("no hidden paths:\n{text}"));
        // Later rules win: no allow for files may follow the hidden paths.
        let last_allow = ["(allow file-write*", "(allow file-read*"]
            .iter()
            .filter_map(|a| text.rfind(a))
            .max()
            .unwrap();
        assert!(last_allow < hidden, "{text}");
        assert!(text[hidden..].contains(
            "(subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home/private\")"
        ));
        assert!(text[hidden..].contains(
            "(require-all (subpath \"/nonexistent-enclos-test/alice\") (require-not (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\")))"
        ), "{text}");
    }

    #[test]
    fn the_home_and_each_workspace_cannot_be_removed_renamed_or_created() {
        let base = Path::new("/nonexistent-enclos-test");
        let text = compile(&policy(), &ctx(base), Baseline::DenyDefault)
            .unwrap()
            .text;
        let rule = text
            .find("(deny file-write-unlink file-write-create")
            .unwrap_or_else(|| panic!("no rule for the folders themselves:\n{text}"));
        // After every allow, so no grant reopens it.
        assert!(text.rfind("(allow ").unwrap() < rule, "{text}");
        let roots = &text[rule..];
        let roots = &roots[..roots.find("))").unwrap() + 1];
        let home = "(literal \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\")";
        assert!(roots.contains(home), "{text}");
        assert!(
            roots.contains("(literal \"/nonexistent-enclos-test/alice/work\")"),
            "{text}"
        );
        // `{home}` is in the policy too: listed once.
        assert_eq!(roots.matches(home).count(), 1, "{text}");

        // A policy that leaves `{home}` out still writes the home, so it
        // keeps the home in place too.
        let mut p = policy();
        p.fs.write = vec!["~/work".into()];
        let text = compile(&p, &ctx(base), Baseline::DenyDefault).unwrap().text;
        let rule = text
            .find("(deny file-write-unlink file-write-create")
            .unwrap();
        let roots = &text[rule..];
        assert!(roots[..roots.find("))").unwrap()].contains(home), "{text}");
    }

    #[test]
    fn writable_folders_holding_a_hidden_path_cannot_move() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut p = policy();
        p.fs.read_deny.push("~/work/project/private".into());
        p.fs.read_deny.push("{home}/a/private".into());
        let text = compile(&p, &ctx(base), Baseline::DenyDefault).unwrap().text;
        let rule = text
            .find("(deny file-write-unlink")
            .unwrap_or_else(|| panic!("no unmovable folders:\n{text}"));
        let home = "/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home";
        let folders: Vec<&str> = text[rule..]
            .lines()
            .skip(1)
            .take_while(|l| l.starts_with("  (literal "))
            .filter_map(|l| l.split('"').nth(1))
            .collect();
        assert_eq!(
            folders,
            [
                home.to_owned(),
                format!("{home}/a"),
                "/nonexistent-enclos-test/alice/work".to_owned(),
                "/nonexistent-enclos-test/alice/work/project".to_owned(),
            ],
            "{text}"
        );
        assert!(
            text[rule..]
                .starts_with("(deny file-write-unlink file-clone (with message \"enclos:home\")")
        );
        // A deny rule: after every allow for files, before the protected paths.
        let last_allow = ["(allow file-write*", "(allow file-read*"]
            .iter()
            .filter_map(|a| text.rfind(a))
            .max()
            .unwrap();
        assert!(last_allow < rule, "{text}");
        assert!(
            rule < text.find(";; ---- enclos's own files").unwrap(),
            "{text}"
        );
    }

    #[test]
    fn terminal_devices_are_open_only_for_the_session_and_ptys_the_sandbox_makes() {
        let text = compile(&policy(), &ctx(Path::new("/x")), Baseline::DenyDefault)
            .unwrap()
            .text;
        // No rule allows every terminal device: each allow narrows it.
        let ttys = "(regex #\"^/dev/ttys[0-9]+$\")";
        let allowed = text
            .lines()
            .filter(|l| l.contains(ttys) && l.contains("(allow "))
            .collect::<Vec<_>>();
        assert_eq!(allowed.len(), 2, "{text}");
        assert!(
            allowed
                .iter()
                .all(|l| l.contains(&format!("(require-all {ttys} "))),
            "{text}"
        );
        assert!(!text.contains(&format!("\n  {ttys}")), "{text}");
        let terminals = text
            .find(";; ---- Terminals")
            .unwrap_or_else(|| panic!("no terminals section:\n{text}"));
        let deny = text
            .find(&format!(
                "(deny file-read* file-write* (with message \"enclos:home\") {ttys})"
            ))
            .unwrap_or_else(|| panic!("no terminal deny:\n{text}"));
        assert!(deny > terminals, "{text}");
        assert!(text.contains(
            "(deny file-issue-extension (with message \"enclos:home\") (extension-class \"com.apple.sandbox.pty\"))"
        ), "{text}");
        assert!(
            text.contains(&format!(
                "(require-all {ttys} (extension \"com.apple.sandbox.pty\"))"
            )),
            "{text}"
        );
        assert!(text.contains(&format!(
            "(if (param \"ENCLOS_TERMINAL\")\n  (allow file-read* file-write* (require-all {ttys} (literal (param \"ENCLOS_TERMINAL\")))))"
        )), "{text}");
        // The allows come after the deny, so they win for what they match.
        let first_allow = text.find(&format!("(require-all {ttys} ")).unwrap();
        assert!(first_allow > deny, "{text}");
    }

    /// The list ADR 0006 was accepted on, rule by rule: a change to it is a
    /// change to review.
    #[test]
    fn the_deny_by_default_block_is_the_reviewed_list() {
        // Every line that is not a comment, so nothing can widen it unseen.
        let rules: Vec<&str> = DENY_DEFAULT
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with(";;"))
            .collect();
        assert_eq!(
            rules,
            [
                "(allow process-fork)",
                "(allow process-exec*)",
                "(allow file-read*)",
                "(allow sysctl-read)",
                "(allow process-info* (target same-sandbox))",
                "(allow file-ioctl)",
                "(allow pseudo-tty)",
                "(allow mach-lookup",
                "(global-name \"com.apple.system.opendirectoryd.membership\")",
                "(global-name \"com.apple.system.opendirectoryd.libinfo\")",
                "(global-name \"com.apple.logd\")",
                "(global-name \"com.apple.bsd.dirhelper\")",
                "(global-name \"com.apple.SystemConfiguration.configd\")",
                "(global-name \"com.apple.trustd.agent\")",
                "(global-name \"com.apple.TrustEvaluationAgent\"))",
                "(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))",
            ]
        );
        // Each broad allow comes before the denies that narrow it.
        let text = compile(
            &policy(),
            &ctx(Path::new("/nonexistent-enclos-test")),
            Baseline::DenyDefault,
        )
        .unwrap()
        .text;
        let at = |needle: &str| {
            text.find(needle)
                .unwrap_or_else(|| panic!("missing {needle}:\n{text}"))
        };
        assert!(at("(allow file-ioctl)") < at("(deny file-ioctl"));
        // Reads, before the first sensitive path denied and before the
        // other sandboxes' folders.
        let reads = at("(allow file-read*)\n");
        assert!(reads < at("(subpath \"/nonexistent-enclos-test/alice/.ssh\")"));
        assert!(reads < at("(require-not (subpath"));
        // Lookups: the allowed ones before every lookup denied, and none of
        // them among those the host-service rules deny.
        let lookups = at("(allow mach-lookup");
        assert!(
            text.match_indices("(deny mach-lookup")
                .all(|(i, _)| lookups < i),
            "{text}"
        );
        let allowed = global_names(DENY_DEFAULT);
        let denied = global_names(HOST_SERVICES);
        assert_eq!(allowed.len(), 7);
        // The probes count what a refused lookup makes `open` and
        // `osascript` say as closed on this baseline: none of the services
        // they are known or thought to look up may be allowed (traced for
        // launchservicesd, through Node; not for `open` and `osascript`).
        for needed in [
            "com.apple.coreservices.launchservicesd",
            "com.apple.lsd.mapdb",
            "com.apple.lsd.modifydb",
            "com.apple.coreservices.appleevents",
        ] {
            assert!(!allowed.contains(&needed), "{needed} is allowed");
        }
        assert!(!denied.is_empty());
        assert!(
            allowed.iter().all(|name| !denied.contains(name)),
            "{allowed:?} {denied:?}"
        );
    }

    /// Each `(allow …)` of a compiled text, whole however many lines it
    /// takes, nested ones too, comments left out and its spaces and line
    /// breaks made one space: a clause added anywhere in one changes it.
    fn allowances(text: &str) -> Vec<String> {
        let code: Vec<char> = text
            .lines()
            .map(|l| l.split(";;").next().unwrap_or(""))
            .collect::<Vec<_>>()
            .join("\n")
            .chars()
            .collect();
        let starts_allow = |i: usize| {
            let word: String = code[i + 1..].iter().take(6).collect();
            word.starts_with("allow")
                && word
                    .chars()
                    .nth(5)
                    .is_none_or(|c| c.is_whitespace() || c == '(' || c == ')')
        };
        let mut found = Vec::new();
        let mut i = 0;
        while i < code.len() {
            if code[i] == '"' {
                i = string_end(&code, i) + 1;
                continue;
            }
            if code[i] == '(' && starts_allow(i) {
                let (mut depth, mut j) = (0, i);
                while j < code.len() {
                    match code[j] {
                        '"' => j = string_end(&code, j),
                        '(' => depth += 1,
                        ')' => {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        _ => {}
                    }
                    j += 1;
                }
                let whole: String = code[i..=j.min(code.len() - 1)].iter().collect();
                found.push(whole.split_whitespace().collect::<Vec<_>>().join(" "));
                // Its nested allowances are found too.
                i += 1;
                continue;
            }
            i += 1;
        }
        found
    }

    /// Where the string starting at `start`, a `"`, ends: its closing `"`.
    fn string_end(code: &[char], start: usize) -> usize {
        let mut j = start + 1;
        while j < code.len() && code[j] != '"' {
            if code[j] == '\\' {
                j += 1;
            }
            j += 1;
        }
        j
    }

    /// Whether a compiled text, its comments left out, allows everything:
    /// an allowance whose operation, among its words outside strings, is
    /// `default`, however it is spaced or split.
    fn allows_everything(text: &str) -> bool {
        allowances(text).iter().any(|allow| {
            let mut words = String::new();
            let mut in_string = false;
            for c in allow.chars() {
                match c {
                    '"' => in_string = !in_string,
                    '(' | ')' if !in_string => words.push(' '),
                    c if !in_string => words.push(c),
                    _ => {}
                }
            }
            words.split_whitespace().any(|w| w == "default")
        })
    }

    #[test]
    fn allowances_are_found_whole_however_written() {
        let text = "(version 1)\n(allow\n  default)\n;; (allow nothing)\n(if (param \"P\")\n  (allow file-read* (subpath \"/a (b)\")\n    (subpath \"/c\")))\n(deny file-write*)\n";
        assert_eq!(
            allowances(text),
            [
                "(allow default)",
                "(allow file-read* (subpath \"/a (b)\") (subpath \"/c\"))"
            ]
        );
        assert!(allows_everything(text));
        assert!(allows_everything("(allow (with report) default)"));
        assert!(!allows_everything(
            "(allow file-read* (subpath \"/default\"))"
        ));
    }

    /// The Mach service names a policy text names.
    fn global_names(text: &str) -> Vec<&str> {
        text.split("(global-name \"")
            .skip(1)
            .filter_map(|rest| rest.split('"').next())
            .collect()
    }

    /// What the variable asks for, in a debug build and in a release.
    #[test]
    fn the_baseline_is_one_of_two_values_and_allow_default_only_in_a_debug_build() {
        use std::env::VarError;
        let given = |v: &str| Ok(v.to_owned());
        for debug in [true, false] {
            assert_eq!(
                Baseline::parse(Err(VarError::NotPresent), debug),
                Ok(Baseline::DenyDefault)
            );
            assert_eq!(
                Baseline::parse(given("deny-default"), debug),
                Ok(Baseline::DenyDefault)
            );
            for bad in ["", "1", "Allow-Default", " allow-default", "allow_default"] {
                let err = Baseline::parse(given(bad), debug).unwrap_err();
                assert!(
                    err.contains("it takes `deny-default` or `allow-default`"),
                    "{bad:?}: {err}"
                );
            }
            let not_text = Baseline::parse(
                Err(VarError::NotUnicode(std::ffi::OsString::from("x"))),
                debug,
            );
            assert!(not_text.is_err());
        }
        assert_eq!(
            Baseline::parse(given("allow-default"), true),
            Ok(Baseline::AllowDefault)
        );
        let release = Baseline::parse(given("allow-default"), false).unwrap_err();
        assert!(release.contains("never a release"), "{release}");
    }

    /// A compiled text says its baseline on its third line, and only there.
    #[test]
    fn a_compiled_text_says_its_baseline() {
        let base = Path::new("/nonexistent-enclos-test");
        for baseline in [Baseline::DenyDefault, Baseline::AllowDefault] {
            let text = compile(&policy(), &ctx(base), baseline).unwrap().text;
            assert_eq!(Baseline::of_compiled(&text), Some(baseline));
        }
        assert_eq!(
            Baseline::of_compiled("(version 1)\n(allow default)\n"),
            None
        );
        assert_eq!(Baseline::of_compiled(""), None);
    }

    #[test]
    fn an_allowance_written_another_way_is_still_seen() {
        assert!(allows_everything("(version 1)(allow default)"));
        assert!(allows_everything("(allow   default )"));
        assert!(!allows_everything(";; (allow default) was the baseline"));
    }

    /// The comparison baseline is the deny-default text with its header and
    /// block replaced by `(allow default)`, and nothing else changed.
    #[test]
    fn allow_default_differs_only_in_its_baseline() {
        let base = Path::new("/nonexistent-enclos-test");
        let deny = compile(&policy(), &ctx(base), Baseline::DenyDefault)
            .unwrap()
            .text;
        let allow = compile(&policy(), &ctx(base), Baseline::AllowDefault)
            .unwrap()
            .text;
        let block = format!(
            "(deny default (with message \"enclos:home\"))\n{}\n",
            DENY_DEFAULT.trim_end()
        );
        assert!(deny.contains(&block));
        assert_eq!(allow, deny.replace(&block, "(allow default)\n"));
    }

    /// Every allowance a policy using every feature compiles to, whole: one
    /// added anywhere in the compiled text, not only in `deny-default.sb`,
    /// or a clause added to one, is a change to this list.
    #[test]
    fn every_allowance_of_a_compiled_policy_is_reviewed() {
        let base = Path::new("/nonexistent-enclos-test");
        let mut p = policy();
        p.net.listen = true;
        let text = compile(&p, &ctx(base), Baseline::DenyDefault).unwrap().text;
        assert_eq!(allowances(&text), REVIEWED_ALLOWANCES, "{text}");
        // Nothing the list above cannot see: an `(import "system.sb")`
        // would bring Apple's allowances, a macro hidden ones.
        for form in ["(import", "(define", "(debug", "(macro"] {
            assert!(!text.contains(form), "{form} in:\n{text}");
        }
    }

    /// The deny-default block, then writes, terminals, the home's reads,
    /// the network, a listening runtime's ports, and signals to its own
    /// processes.
    const REVIEWED_ALLOWANCES: &[&str] = &[
        "(allow process-fork)",
        "(allow process-exec*)",
        "(allow file-read*)",
        "(allow sysctl-read)",
        "(allow process-info* (target same-sandbox))",
        "(allow file-ioctl)",
        "(allow pseudo-tty)",
        "(allow mach-lookup (global-name \"com.apple.system.opendirectoryd.membership\") (global-name \"com.apple.system.opendirectoryd.libinfo\") (global-name \"com.apple.logd\") (global-name \"com.apple.bsd.dirhelper\") (global-name \"com.apple.SystemConfiguration.configd\") (global-name \"com.apple.trustd.agent\") (global-name \"com.apple.TrustEvaluationAgent\"))",
        "(allow ipc-posix-shm-read-data (ipc-posix-name \"apple.shm.notification_center\"))",
        "(allow file-write* (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\") (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\") (subpath \"/nonexistent-enclos-test/alice/work\") (literal \"/dev/null\") (literal \"/dev/zero\") (literal \"/dev/random\") (literal \"/dev/urandom\") (literal \"/dev/tty\") (literal \"/dev/ptmx\") (literal \"/dev/dtracehelper\") (regex #\"^/dev/fd/[0-9]+$\"))",
        "(allow file-read* file-write* (require-all (regex #\"^/dev/ttys[0-9]+$\") (extension \"com.apple.sandbox.pty\")))",
        "(allow file-read* file-write* (require-all (regex #\"^/dev/ttys[0-9]+$\") (literal (param \"ENCLOS_TERMINAL\"))))",
        "(allow file-read* (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\"))",
        "(allow network-outbound (remote tcp \"localhost:41001\"))",
        "(allow network-bind network-inbound (local unix-socket (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\")))",
        "(allow network-outbound (remote unix-socket (subpath \"/nonexistent-enclos-test/alice/.enclos/sandboxes/home/home\")))",
        "(allow network-inbound (local unix-socket (literal \"/nonexistent-enclos-test/alice/.enclos/run/home/dashboard.sock\")))",
        "(allow network-bind network-inbound (local tcp \"localhost:*\"))",
        "(allow network-outbound (remote tcp4 (param \"ENCLOS_SERVICE\")))",
        "(allow signal (target same-sandbox))",
    ];

    #[test]
    fn paths_that_would_change_a_rule_are_refused() {
        let mut p = policy();
        p.fs.write.push("/tmp/evil\") (allow default".into());
        let err = compile(&p, &ctx(Path::new("/x")), Baseline::DenyDefault).unwrap_err();
        assert!(err.to_string().contains("quote"), "{err}");
    }

    #[test]
    fn the_dashboard_allowance_uses_the_contexts_socket_path() {
        let mut context = ctx(Path::new("/nonexistent-enclos-test"));
        context.dashboard_socket = "/private/dashboard-location.sock".into();
        let text = compile(&policy(), &context, Baseline::DenyDefault)
            .unwrap()
            .text;
        assert!(
            text.contains("(local unix-socket (literal \"/private/dashboard-location.sock\"))")
        );
        assert!(!text.contains("/run/home/dashboard.sock"));
    }
}
