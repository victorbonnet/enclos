---
status: accepted
---

# An agent's held task is the team's until it asks the person

[ADR 0080](0080-quiet-held-decisions-and-reported-progress.md) kept a hold whose owner the source cannot establish in Needs you, with no reminder, and Hermes reported every input hold of an agent's task that way: its block kind (`needs_input`) does not say who should answer. In practice those holds are mostly agents waiting on each other. On 2026-12-16 a trading-research sandbox's reviewing agent paused its own replay task with `needs_input` while its coordinating agent amended the design. The person got a Needs you card offering no answer and no Resume. The coordinating agent then replaced the task, and the card stayed with nothing anyone could do.

Decision, approved by the person on 2026-12-16, amending ADR 0080 and the third point of [ADR 0072](0072-a-held-task-asks-the-person-only-when-its-agent-says-so.md) ("a hold no agent will hear of is the person's at once"):

- **A hold of a task an agent created is the team's until that agent asks the person**, whatever the runtime says about its kind. Asking (Hermes: `enclos_ask_person`) is the only way a hold becomes the person's decision. A team hold stays out of Needs you, and the task stays on its assignee's task list ([ADR 0068](0068-tasks-and-agent-activity-are-reported-not-controlled.md)).
- **Unknown ownership remains** only for a source that cannot tell whether a team agent made the hold. That is a task the person made or a blocked status that no hold event began. Under ADR 0080, those stay visible.
- **A Needs you item the person cannot act on can always be set aside.** Where a held item offers no answer and no Resume, the app shows **View task** and **Dismiss reminder** directly, not under Details.

Reason: the agent that made a task is the one told to judge whether its hold needs the person, and the ask tool is how it says so (ADR 0072). Reading a bare input hold as possibly the person's put agents' waits on each other in front of the person, as dead ends. The cost: a hold that really needs the person, but whose agent never asks, shows only on the task list. The per-turn hint that tells the agent about the ask tool is what keeps that rare.

## Runtimes

- **Generic:** a held task is the person's only when its agent asks. Otherwise it is the team's, or of unknown ownership where the source cannot tell whether an agent made it.
- **Hermes:** the channel reports every hold of a task its profile created as the team's (`decision_owner: team`, and `waits_on: team` on legacy lists) until the agent asks. Blocked, given up and loop-breaker holds are all treated this way. The `default` profile's display-only CLI hold, and a blocked status with no hold event, are unknown.
- **OpenClaw:** not supported, because the channel reports no held tasks. Nothing changes for the person there.
