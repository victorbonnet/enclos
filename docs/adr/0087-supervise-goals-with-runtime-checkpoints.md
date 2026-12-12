---
status: proposed
---

# Keep explicitly enrolled goals on the host

A goal is an outcome the person wants an agent to achieve, with a way to
verify completion. A checkpoint records progress toward it and the next
review time. Both terms are provisional for host supervision.

We propose keeping an enrolled goal on its host so independent phones can
recover the same review deadline. Enrolment requires an explicit action.
A local note stays local. Bind the record to the store, person and original
agent identity so a reused name cannot inherit it.

Only a newer checkpoint can move the deadline. After a missed deadline,
request status once. After a grace period, record one escalation for that
checkpoint. A pause or an outstanding question suspends checks. A stale report adds a separate warning.
Neither hides a known question. Keep tasks and holds with the runtime under
[0068](0068-tasks-and-agent-activity-are-reported-not-controlled.md) and
[0066](0066-held-tasks-stay-with-the-runtime.md).

## Considered options

Phone-only reminders work offline but diverge between devices. Host storage
costs a migration and explicit synchronization. Activity alone cannot prove
progress. Neither admission nor receipts are prerequisites for this proposal.

## Runtimes

Hermes and OpenClaw would each need to supply explicit checkpoint identities.
Until then, show checkpoint reporting as unsupported. No host implementation
exists. The [illustration](../../prototype/supervision/test_supervision.py)
does not test durability, concurrency or restart.
