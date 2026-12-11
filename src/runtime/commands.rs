//! What a runtime reads in a person's message as a command the bridge does
//! not pass on. Each runtime's adapter says it for its own grammar
//! ([`RuntimeAdapter::typed_approval`], [`RuntimeAdapter::plugin_answers`]);
//! the bridge asks here, by the runtime a sandbox records, and never holds a
//! runtime's command names itself.

use super::{RuntimeAdapter, RuntimeKind, adapter};

/// Asks the adapter of the runtime named `runtime`. A name that is no
/// runtime's (an agent the bridge does not serve now, so its runtime is not
/// known) asks every adapter: a command any runtime would read is refused.
fn asks(runtime: &str, reads: impl Fn(&dyn RuntimeAdapter) -> bool) -> bool {
    match runtime.parse::<RuntimeKind>() {
        Ok(kind) => reads(adapter(kind).as_ref()),
        Err(_) => RuntimeKind::ALL
            .into_iter()
            .any(|kind| reads(adapter(kind).as_ref())),
    }
}

/// Whether the runtime named `runtime` reads `text` as a command that
/// decides, skips or weakens its approvals (ADR 0060). The bridge passes
/// none on, whoever types it: a message carries no proof of its person the
/// plugin could check, so a runtime approval is decided with the app's
/// buttons, whose decisions the bridge signs.
pub fn typed_approval(runtime: &str, text: &str) -> bool {
    asks(runtime, |adapter| adapter.typed_approval(text))
}

/// Whether the plugin of the runtime named `runtime` answers `text` itself
/// and gives it to no agent, so files sent with it would be lost.
pub fn plugin_answers(runtime: &str, text: &str) -> bool {
    asks(runtime, |adapter| adapter.plugin_answers(text))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_runtime_is_asked_for_its_own_commands_and_an_unknown_one_for_them_all() {
        // Hermes's alone.
        assert!(typed_approval("hermes", "/yolo"));
        assert!(!typed_approval("openclaw", "/yolo"));
        // OpenClaw's alone.
        assert!(typed_approval("openclaw", "/elevated full"));
        assert!(!typed_approval("hermes", "/elevated full"));
        // Both read it.
        assert!(typed_approval("hermes", "/approve"));
        assert!(typed_approval("openclaw", "/approve abc allow-once"));
        // A runtime the bridge cannot name: whatever any of them reads.
        for unknown in ["", "Hermes", "other"] {
            assert!(typed_approval(unknown, "/yolo"), "{unknown:?}");
            assert!(typed_approval(unknown, "/elevated full"), "{unknown:?}");
            assert!(!typed_approval(unknown, "hello"), "{unknown:?}");
        }
        assert!(plugin_answers("hermes", "/sethome"));
        assert!(!plugin_answers("openclaw", "/sethome"));
        assert!(plugin_answers("", "/sethome"));
    }
}
