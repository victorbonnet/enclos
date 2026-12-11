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

/// Whether OpenClaw reads `text` as a command that decides, skips or
/// weakens its approvals. OpenClaw reads commands and directives only in a
/// message that starts with `/` after leading whitespace, and a leading
/// directive may be followed by others (`/think high /elevated full run
/// it`), so every word of such a message is read, not the first alone. A
/// name is taken in any case, without a `:` after it (`/elevated: full`) or
/// an `@name` suffix. A message that does not start with `/` is prose to
/// OpenClaw, whatever it holds.
pub(super) fn typed_approval(text: &str) -> bool {
    if !text.trim_start().starts_with('/') {
        return false;
    }
    let names: Vec<String> = text
        .split_whitespace()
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
