---
status: accepted
---

# The sandbox is the permission boundary, the agent is not

Each sandbox holds one runtime and any number of its agents. All agents in a sandbox share its policy, proxy and home folder, so they can read each other's files. Agents that need different permissions go in different sandboxes. Enforcing permissions per agent inside one sandbox would mean a separate sandbox per agent anyway, so enclos makes that explicit instead of offering a boundary it cannot hold.

## Consequences

- The network log is per sandbox, not per agent ([0024](0024-agents-reached-through-the-runtime.md); a per-agent listener was planned first).
- Secrets are granted per sandbox ([0022](0022-secrets-granted-per-sandbox.md)): every agent's session and the runtime's services receive the same variables. Under [0036](0036-an-agent-has-its-own-bot.md), a policy may also grant per-agent secrets under `[secrets.agents.<agent>]`, written to `secrets/<agent>.env` for the runtime's services (not passed to interactive sessions) for routing rather than isolation. Agents that must not share a secret still go in different sandboxes.
