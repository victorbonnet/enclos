# Supervising agents from the app

Check what the connected plugin and bridge advertise before offering an action.
A disconnected source with no report is unknown. A connected source without a capability is unsupported.

## Runtimes

| What the person sees | Hermes | OpenClaw | Evidence |
| --- | --- | --- | --- |
| Questions during a turn | Supported | Native text and Control UI, no enclos question controls | [Hermes tests](../channels/hermes/tests/test_questions.py), [OpenClaw contract](../channels/openclaw/NATIVE_QUESTIONS.md) |
| Scheduled routines | Read and manage as advertised | List and inspect only | [Hermes](../channels/hermes/tests/test_routines.py), [OpenClaw](../channels/openclaw/tests/routines.test.js) |
| Task | Reports assigned tasks | No task list | [Task reports](../channels/hermes/tests/test_tasks.py), [storage](../src/bridge/task_store.rs) |
| Held task | Up to 32 per agent | No held tasks | [Adapter tests](../channels/hermes/tests/test_held_tasks.py), [ADR 0080](adr/0080-quiet-held-decisions-and-reported-progress.md) |
| Answer from a held card | Conversation message to the agent | Unavailable | [Answer contract](adr/0081-held-task-answers-stay-in-conversations.md) |
| Resume from a held card | Legacy path only, when resumable | Unavailable | [Bridge tests](../src/bridge/held_tasks.rs) |
| Needs you · held task reminders | Immediate fallback for eligible explicit decisions. No timed episode reminders today | No held decision alerts | [Reminder rules](adr/0080-quiet-held-decisions-and-reported-progress.md) |

The bridge keeps up to 100 tasks per sandbox across all agents.
See also the [multi-agent operations guide](https://github.com/victorbonnet/enclos/pull/490).

## How to interpret silence

A team wait stays out of Needs you. Unknown ownership can be visible without a push.
A [snapshot](protocol.md#negotiated-decision-snapshots) can be stale or truncated.
A task omitted from a truncated snapshot may still need someone.
A conversation answer alone cannot establish that the agent acted on it.

Check the [app specification](https://github.com/victorbonnet/enclos-app/blob/main/docs/spec.md)
for device coverage and [push setup](push-setup.md) for delivery prerequisites.
