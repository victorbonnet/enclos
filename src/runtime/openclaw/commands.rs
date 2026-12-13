//! OpenClaw's commands the bridge does not pass on
//! (`crate::runtime::commands`).
//!
//! Read in OpenClaw's documentation on 2026-12-11 (Slash commands, Exec
//! approvals, Elevated mode, Exec), not in its source and not run: the
//! design lists this as to verify.

/// The commands that decide a pending approval, or change whether one is
/// asked: `/approve <id> allow-once|allow-always|deny` (exec and plugin
/// approvals), `/elevated` and its alias `/elev` (`full` skips approvals),
/// `/exec` (`security=` and `ask=`), and `/allowlist` (what runs unasked).
const DECIDES: [&str; 5] = ["approve", "elevated", "elev", "exec", "allowlist"];

/// The commands whose `permissions` subcommand sets a backend's permission
/// mode (`/codex permissions yolo`).
const HAS_PERMISSIONS: [&str; 2] = ["codex", "acp"];

/// Whitespace as JavaScript's `trim` and `\s` have it, which is what
/// OpenClaw and its channel plugin split a message with: Unicode's, and
/// U+FEFF, which Rust's `char::is_whitespace` leaves out.
fn space(c: char) -> bool {
    c.is_whitespace() || c == '\u{FEFF}'
}

/// Whether OpenClaw reads `text` as a command that decides, skips or
/// weakens its approvals. OpenClaw reads commands and directives only in a
/// message that starts with `/` after leading whitespace, and a leading
/// directive may be followed by others (`/think high /elevated full run
/// it`), so every word of such a message is read, not the first alone. A
/// name is taken in any case, without a `:` after it (`/elevated: full`) or
/// an `@name` suffix. OpenClaw also lets a channel's own way of addressing
/// the agent come before the `/`, so leading `@name` words are skipped. Any
/// other message that does not start with `/` is prose to OpenClaw,
/// whatever it holds.
///
/// `/acp` is refused with `permissions` anywhere after it, and with a
/// subcommand that starts with `set` (`set`, `set-mode`): the documentation
/// lists them without their syntax, and its backend has a permission mode
/// that approves everything.
pub(super) fn typed_approval(text: &str) -> bool {
    let words: Vec<&str> = text.split(space).filter(|word| !word.is_empty()).collect();
    let command = words.iter().position(|word| !word.starts_with('@'));
    if !command.is_some_and(|at| words[at].starts_with('/')) {
        return false;
    }
    let names: Vec<String> = words
        .iter()
        .map(|word| {
            let word = word.to_lowercase();
            let word = word.split('@').next().unwrap_or_default();
            // `/exec:` and `/exec:security=full` both name `exec`.
            word.split(':').next().unwrap_or_default().to_owned()
        })
        .collect();
    names.iter().enumerate().any(|(at, name)| {
        let Some(name) = name.strip_prefix('/') else {
            return false;
        };
        DECIDES.contains(&name)
            || (HAS_PERMISSIONS.contains(&name)
                && names[at + 1..].iter().any(|word| word == "permissions"))
            || (name == "acp"
                && names
                    .get(at + 1)
                    .is_some_and(|word| word.starts_with("set")))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_approval_commands_are_read_wherever_openclaw_reads_a_directive() {
        for text in [
            "/approve abc123 allow-once",
            "/approve abc123 deny",
            "  /APPROVE abc allow-always",
            "/approve@enclos_bot abc deny",
            "/elevated full",
            "/elev on",
            "/elevated: full",
            "/Elevated",
            "/exec security=full ask=off",
            "/exec:security=full",
            "/allowlist add ls",
            // A directive after a leading one.
            "/think high /elevated full run the deployment script",
            "/model fast\n/exec ask=off do it",
            "/codex permissions yolo",
            "/acp session permissions full",
            "/acp set permissionMode approve-all",
            "/acp set-mode approve-all",
            // JavaScript's whitespace, which the plugin trims and splits with.
            "\u{FEFF}/elevated full",
            "/think high\u{FEFF}/elevated full",
            "\u{2003}/approve abc allow-always",
            // The channel's own way of addressing the agent, before the command.
            "@main /elevated full",
        ] {
            assert!(typed_approval(text), "{text:?}");
        }
        for text in [
            "",
            "   ",
            "approve it",
            // Prose: OpenClaw reads a command only in a message that starts
            // with `/`.
            "please /approve abc allow-once",
            "explain what /elevated full does",
            "/approved",
            "/execute the plan",
            "/elevator",
            "/codex status",
            "/acp status",
            "/acp spawn codex set the timezone",
            "@main explain what /elevated full does",
            "@main",
            "/think high explain permissions",
            "/status",
            // Hermes's, which OpenClaw has not.
            "/yolo",
            "/deny",
        ] {
            assert!(!typed_approval(text), "{text:?}");
        }
    }
}
