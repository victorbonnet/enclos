---
status: proposed
---

# Record answer receipts independently of task progress

A phone can show an answer before the agent sees it. Keep the conversation
path of [0081](0081-held-task-answers-stay-in-conversations.md). Propose
adding a receipt, an explicit runtime acknowledgement of an answer for one
particular hold, scoped to the agent, person and source episode (one
continuous occurrence of the hold).

Record the question, bridge acceptance, device receipt, answer, runtime
acknowledgement and release independently. Reconcile uncertain outcomes on
reconnect without replaying answers. Neither acknowledgement nor release
proves completion. Preserve the reminder rules of [0080](0080-quiet-held-decisions-and-reported-progress.md).

## Considered options

Inferring acknowledgement from disappearance costs less storage, but a
truncated list can omit an active question. Explicit receipts require stable
identifiers and support from the runtime.

## Runtimes

Hermes sends answers through conversation. OpenClaw lacks a held-task
projection and typed settlement. Neither currently reports these receipts.
Keep the last known answer visible without claiming acknowledgement.
