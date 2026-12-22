---
status: accepted
---

# A connection the network log cannot record is refused

The network log is where the user sees where a sandbox's data went, and in `public` mode it is the only record of it ([0025](0025-public-web-by-default-for-assistants.md)). The proxy writes each connection's record to `state.db` when it decides on it. Until this decision was built, a write that failed (a full disk, a database it cannot write) was said in its service log and the connection served anyway: a sandbox that filled the disk could then connect without a trace.

Decision: the proxy refuses a connection whose record it could not write, with `503` and a message that names the cause, whatever the policy says of its destination, and still reports the failure in its service log. A connection the proxy served shows in the log. A database that is only busy is waited for first, up to the 10 seconds a write waits for its turn, so another command's write does not refuse an agent. Proxy tests with a log store that refuses writes, and with one that is busy for a moment, show both.

The record holds the address connected to, so it is written once the proxy reached the server and before any of the client's bytes goes there: with the log unwritable, a server can still see a connection opened and closed at once, and the host's resolver the name asked for.

## Considered options

- **Fail open (before this).** A full disk or a database that cannot be written leaves the agent online, and the gap shows only in the service log. The log can no longer be trusted to show everything, in the moment it matters most.
- **Fail closed (chosen).** The log is complete: every connection served has a record. In exchange, a full disk or a database that cannot be written stops the sandbox's network until it is fixed; the agent sees the refusals, and `enclos logs <sandbox>` says why. The proxy already fails closed when it cannot read the policy (`policy-unreadable`), so both failures of `state.db` would behave alike.

The update of a record when its connection closes (bytes and duration) stays best effort either way: the connection is already served.

## Consequences

- **Probes.** `enclos policy test` counts a proxy probe as closed only on `403`. A `503` says nothing of the policy, so it is reported as inconclusive rather than open.

Still to decide:

- **Retention.** Nothing removes records from `net_events` while the sandbox exists, so a busy or looping agent grows `state.db` without limit, and under fail closed a full disk stops its network. Options: a cap on records per sandbox, an age limit (for example 30 days), or both, removing the oldest first, with `enclos status` showing the log's size.
- **Coalescing.** A loop retrying a refused destination writes one record per try. Repeated denials of the same destination and reason within a short window could update one record's count and last time instead, as `enclos net denied` already groups them.
