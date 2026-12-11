//! Hermes's commands the bridge does not pass on (`crate::runtime::commands`).

/// Whether a character is whitespace to Python's `str.split` and `lstrip`,
/// which Hermes parses commands with: Unicode's whitespace and also the
/// separators U+001C to U+001F, which Rust's `char::is_whitespace` is not.
fn python_space(c: char) -> bool {
    c.is_whitespace() || ('\u{1C}'..='\u{1F}').contains(&c)
}

/// Whether Hermes reads `text` as one of its commands that decide or skip
/// approvals: `/approve`, `/deny`, `/yolo` (no approval for the rest of the
/// session) or `/approvals` (sets the approval mode, `off` included), in any
/// case, with or without arguments or an `@name` suffix, after any leading
/// `@image:`, `@file:` or `@url:` lines (Hermes's own parsing of a command
/// message, `MessageEvent.get_command`). The channel answers them itself
/// too, read with Hermes's own parser and aliases; this is the bridge's own
/// line, for a channel that does not.
pub(super) fn typed_approval(text: &str) -> bool {
    let mut rest = text.trim_start_matches(python_space);
    while ["@image:", "@file:", "@url:"].iter().any(|prefix| {
        rest.get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
    }) {
        rest = rest.split_once('\n').map_or("", |(_, after)| after);
        rest = rest.trim_start_matches(python_space);
    }
    let Some(name) = rest
        .split(python_space)
        .find(|word| !word.is_empty())
        .and_then(|word| word.strip_prefix('/'))
    else {
        return false;
    };
    let name = name.to_lowercase();
    matches!(
        name.split('@').next(),
        Some("approve" | "deny" | "yolo" | "approvals")
    )
}

/// Whether `text` is `/sethome` (or `/set-home`), which the plugin answers
/// without giving it to Hermes (ADR 0044).
pub(super) fn home_command(text: &str) -> bool {
    let first = text.split_whitespace().next().unwrap_or_default();
    ["/sethome", "/set-home"]
        .iter()
        .any(|c| first.eq_ignore_ascii_case(c))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_approval_commands_are_read_as_hermes_reads_them() {
        for text in [
            "/approve",
            "  /approve always",
            "/APPROVE session",
            "/approve@enclos_bot all",
            "/deny",
            "/Deny because no",
            "@file:/tmp/x.txt\n/approve always",
            "@IMAGE:/tmp/a.png\n@url:https://example.com\n  /deny all",
            "\n\t/approve",
            // Python's `lstrip` and `split`, which Hermes uses, take U+001C
            // to U+001F for whitespace.
            "\u{1F}/approve always",
            "/approve\u{1F}always",
            "\u{1C}\u{1D}\u{1E}/deny",
            "@file:/tmp/x\n\u{1F}/approve",
            // No approval for the rest of the session, or none at all.
            "/yolo",
            "/YOLO@enclos_bot",
            "/approvals off",
        ] {
            assert!(typed_approval(text), "{text:?}");
        }
        for text in [
            "approve",
            "please /approve",
            "/approved",
            "/approve/x",
            "/denyall",
            "",
            "   ",
            "\u{200B}/approve",
            "/sethome",
        ] {
            assert!(!typed_approval(text), "{text:?}");
        }
    }

    #[test]
    fn the_home_command_is_the_first_word_in_any_case() {
        for text in ["/sethome", "/SetHome here", "  /set-home", "/sethome\nmore"] {
            assert!(home_command(text), "{text:?}");
        }
        for text in ["", "sethome", "please /sethome", "/sethomes"] {
            assert!(!home_command(text), "{text:?}");
        }
    }
}
