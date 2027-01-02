---
status: proposed
---

# The host's person controls tasks and goals from a paired phone

[ADR 0068](0068-tasks-and-agent-activity-are-reported-not-controlled.md) made tasks read-only: the app could show what an agent was doing and open a task's detail, while cancelling, retrying, unblocking, unlinking a stuck dependency or steering a task still required SSH to the host. Running autonomous teams on a host makes that gap costly: one stalled task can freeze a whole chain while the person can only watch it on their phone.

Decision (proposed), amending the "Nothing here carries authority" rule of [ADR 0068](0068-tasks-and-agent-activity-are-reported-not-controlled.md) while keeping [ADR 0066](0066-held-tasks-stay-with-the-runtime.md) and every approval and policy boundary intact:

- **The host's person may steer and control tasks from a paired device** through optional, runtime-neutral `task_control` channel capabilities announced by the bridge and the runtime's channel plugin. Supported actions are bounded, explicit operations: create a task, unblock or retry, cancel or archive, unlink a dependency, reprioritize, and post a steering comment.
- **Authority belongs strictly to the host's person.** The bridge verifies the paired device, its signature and current host-person identity on every request, as for policy management ([ADR 0047](0047-the-hosts-person-manages-sandbox-policy-from-the-phone.md)) and pause ([ADR 0079](0079-a-paused-host-is-a-recorded-state-and-the-hosts-person-may-set-it.md)). Shared people and sandboxed agents gain no task-control authority from this decision. Every mutation is audited on the host with device and person identity and fenced against stale revisions.
- **Task control never widens grants or bypasses security gates.** Retrying, unblocking or steering a task runs under the sandbox's existing policy and never approves a policy request ([ADR 0046](0046-the-hosts-person-approves-sandbox-policy-scopes-from-the-phone.md)), satisfies a runtime approval ([ADR 0053](0053-runtime-approvals-use-exact-native-requests-and-explicit-scopes.md), [ADR 0060](0060-the-bridge-signs-runtime-approval-decisions.md)) or resolves an agent's decision question ([ADR 0072](0072-a-held-task-asks-the-person-only-when-its-agent-says-so.md), [ADR 0095](0095-an-agents-held-task-is-the-teams-until-it-asks.md)). Agents still escalate product decisions, releases and security risks through their existing gates.
- **The runtime still owns its task state.** enclos keeps no second scheduler; the bridge forwards validated, correlated control intents to the channel plugin, which executes the runtime's own operation and reports the resulting state.

## Runtimes

- **Generic:** optional, versioned `task_control` capability listing which actions the runtime supports (`create`, `unblock`, `cancel`, `unlink`, `reprioritize`, `comment`), audited on the host and gated to the host's person. Where unsupported, the app hides the control and keeps the task sheet read-only.
- **Hermes:** maps each supported action onto Hermes's own kanban board mutations (create, unblock, archive/cancel, unlink, edit priority, comment) through the channel plugin.
- **OpenClaw:** not supported while OpenClaw has no native task board; the plugin does not announce `task_control`, and the app hides task controls for OpenClaw agents.

## Considered options

- **Keep tasks strictly read-only and steer only through chat.** Rejected: chat turns do not reliably clear wedged dependencies, archive deadlocked tasks or unblock a stalled chain when the coordinating agent itself is stalled or busy.
- **Move task scheduling into enclos.** Rejected: duplicates the runtime's own board and dispatcher and breaks [ADR 0066](0066-held-tasks-stay-with-the-runtime.md).

## Consequences

- Driving an autonomous team from the mobile app no longer requires SSH for routine unblocking, reprioritization or dead-task cleanup.
- Protocol contracts, revision fencing and live Hermes verification remain to be designed and tested after 0.7.0.
