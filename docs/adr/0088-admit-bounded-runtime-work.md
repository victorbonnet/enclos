---
status: proposed
---

# Let a runtime request admission before spending a limited budget

For explicitly enrolled work, this proposal would supersede the “Nothing
here carries authority” rule of [0068](0068-tasks-and-agent-activity-are-reported-not-controlled.md)
only to the extent that the host could refuse a new attempt. Task reports
would still be read-only. The runtime alone would schedule, dispatch and
retry. [0066](0066-held-tasks-stay-with-the-runtime.md) remains in force.
Admission cannot resume a held task or change permissions.

Before dispatch the runtime would request a reservation. The host would
atomically check the host and goal limits, pause state, deadline and available
slots. An uncertain attempt retains its reservation across restart until
reconciled. Each retry needs fresh admission. Never replay an uncertain
effect. Require a known maximum charge and an enforceable time bound.

## Considered options

Usage warnings avoid a dependency on the host but arrive after spending.
A second scheduler would compete with runtime retries. Requiring admission
instead can stop new work during an outage.

## Runtimes

Hermes retains its dispatcher, retries and loop breaker. OpenClaw retains its
native scheduler. Neither currently guarantees admission before every attempt.
Offer advisory usage only until that guarantee and recovery after concurrent
reservations and crashes have been verified.
