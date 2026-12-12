---
status: proposed
---

# Supervise goals with runtime checkpoints

A running agent can spend hours repeating an attempt. A quiet one may be
waiting on a dependency. A conversation answer says nothing about whether
the work resumed. We propose opt-in supervision on the host. This extends
[0068](0068-tasks-and-agent-activity-are-reported-not-controlled.md) with
a separate admission decision for new work. Existing task reports remain
read-only and [0081](0081-held-task-answers-stay-in-conversations.md)
continues to govern answers. No bridge or runtime implements this proposal yet.

## Ownership and restart

The host's person chooses an objective, evidence required for completion,
an agent, a review interval and limits. Bind the goal to the store, person,
sandbox and immutable agent generation. Reusing an agent name cannot inherit
authority. The runtime owns the work and supplies explicit task links. Never
infer a goal from conversation text. A device-local note requires deliberate
enrolment before becoming a host goal.

Record a checkpoint and its next deadline together in durable host state.
Only accept increasing revisions for that goal generation. Activity, tool
calls, reconnects and repeated progress text cannot extend the deadline.
After restart, reconcile the source before acting. Show a stale source
separately, even with zero known holds. A missed checkpoint triggers one
status request. Escalate after the grace period, once per missed checkpoint.
Pause suppresses recovery. Resuming requires a new observation.

## Decisions and notifications

Key each question by goal generation and immutable source episode. Record
request, bridge acceptance, device receipt, answer, runtime acknowledgement
and release as distinct facts. The last two require evidence from that episode.
A release ends the wait, while completion still requires evidence. An unknown
answer outcome requires reconciliation. Never resend the answer automatically.
Use the existing Needs you index for action and a separate waiting view after
answering. Sync a consistent revision across pages. Discard partial pages on a
revision change. A missing page cannot clear a decision.

Preserve the single reminder claim in ADR 0080. Transport acceptance never
means the person read a question. Reconcile from durable cards on reconnect.
A receipt cannot grant access, unblock a task or dismiss another device's card.

## Limits and recovery

Before dispatch, reserve the maximum charge and a concurrency slot in one
transaction for both goal and host. Check the host's pause and the sandbox's
policy again before use. Enforce elapsed time independently of token reports.
Keep unresolved charges reserved across restart. Release only against an
authoritative result. If prices, bounds or cancellation support are missing,
offer advisory usage only. Refuse enrolment that requires an unavailable hard
limit. Retry only a confirmed transient failure of an idempotent step, with
backoff and a finite attempt limit. Never retry an uncertain side effect.

Use separate minimal sandboxes for unrelated projects. Keep host and sandbox
pause available. One runtime can serve several agents. Never represent a
sandbox stop as stopping only one agent.

## Runtimes

- Hermes can identify board tasks and authored asks. Its current adapter
  cannot establish the complete receipt and budget contract. Retain the
  conversation answer and existing fallback alert.
- OpenClaw can deliver native question text. Require stable task and question
  identities, replayable snapshots, typed settlement and conditional control
  before enabling those capabilities. See [the SDK assessment](../../channels/openclaw/NATIVE_QUESTIONS.md).
  Preserve Control UI for sensitive prompts. Never derive decisions from text.
- On both, advertise checkpoint, receipt, cancellation and limit support
  independently. A missing capability stays visible as unsupported.

## Acceptance

Run the [reference model](../../prototype/supervision/test_supervision.py)
with Python unittest. Before rollout, repeat with real adapters, a bridge
restart during dispatch, concurrent devices, a sleeping phone, revoked pairing
and 10, 50 and 100 agents. Verify no duplicate dispatch, no lost open item,
no recovery after pause and no cross-agent budget use. The model tests only
the proposed decisions in isolation.
