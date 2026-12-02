---
status: accepted
---

# Held-task answers stay in conversations

Victor approved Option A on 2026-12-02 for #392. This amends
[ADR 0080](0080-quiet-held-decisions-and-reported-progress.md) on answer
dispatch and reconciliation. The bridge sends held-task answers as the
person's messages to the agent, following
[ADR 0073](0073-the-person-answers-a-held-task-from-its-card.md).
Conditional answer forms are unavailable for every source.

A decision snapshot describes the source's observed state. Its revision
or episode cannot settle the outcome of an earlier answer. During
reconciliation of development builds, the bridge retains existing
unresolved records and declines further card answers and resumes on
those records. Disposition of those records and runtime-specific
recovery are deferred.

## Runtimes

- **Hermes** continues to receive held-task answers as conversation
  messages and report held decisions independently.
- **OpenClaw** exposes no held-task projection through its integration.
