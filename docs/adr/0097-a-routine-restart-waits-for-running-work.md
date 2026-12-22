---
status: proposed
---

# A routine restart waits for running work

This proposal amends accepted [0031](0031-a-service-restarts-when-its-runtime-settings-change.md): a settings restart waits for the runtime's running work as well as for `connect` sessions. It applies the same rule to a policy change approved from the phone ([0046](0046-the-hosts-person-approves-sandbox-policy-scopes-from-the-phone.md), [0047](0047-the-hosts-person-manages-sandbox-policy-from-the-phone.md)) and to an agent added or imported. It leaves [0074](0074-a-sandboxs-runtime-is-updated-on-request-and-restarts-at-once.md) as it is: a runtime update still restarts at once, after saying what it interrupts.

One runtime service serves every agent of a sandbox, so a restart for one agent ends what all of them are doing. Three routine actions restarted it without looking: a changed settings file, a policy change approved from the phone, and an agent added (#292, #338). A board task running at that moment was recorded as crashed and lost one of its retries. The runtime's graceful restart does not prevent it everywhere: a Hermes of the 0.23 releases waits for conversation turns but pauses the workers of its board, which ends their runs.

## Decision

**What is looked at.** Before such a restart enclos looks at the agent activity the bridge records ([0068](0068-tasks-and-agent-activity-are-reported-not-controlled.md)), which `runtime update` already reads. The answer is one of four:

| Answer | When | A restart |
| --- | --- | --- |
| idle | the bridge runs and no agent of the sandbox reports activity | goes ahead |
| busy | an agent answers, runs a routine or works on a task | waits, up to a bound |
| unknown | the activity cannot be read, or the bridge does not run or started less than 30 seconds ago and may not have heard its agents | waits, never taken for idle |
| not reported | the host has never had a bridge | goes ahead as before; the audit log says enclos could not look |

**Each restart has its bound and its end:**

| Restart | Waits at most | Then |
| --- | --- | --- |
| Settings file changed | 2 hours when busy, 10 minutes when unknown | sends the runtime's restart signal, and the audit entry names the agents and tasks still running |
| Policy change approved or edited from the phone | 1 hour, busy or unknown | restarts into the policy, and the audit log names them |
| `agent add`, `agent import` | 30 minutes, busy or unknown | fails with nothing changed, naming them; `--restart-now` restarts without waiting |

A settings change and an approval must take effect in the end: an agent that never rests, or a turn that waits for a person's answer, would otherwise hold them for good. A command has a person or a script to tell, so it gives up instead.

**A change that takes access away never waits.** A policy change waits only when enclos can show that it only widens what the sandbox may do: more writable paths, fewer read denials, listening allowed, a secret added, a limit raised or lifted. Anything else, a mixed change included, restarts at once as before. Of the settings files, the adapter says which changes may take an access away. For Hermes that is any line of a `.env` taken out or changed, as it may hold a token or the people a bot answers.

**A waiting policy change is durable.** It is the sandbox's pending policy, which the state database already keeps, with a mark beside `policy.toml` that names that pending policy, who approved it, and when the wait ends. The mark is written before the pending policy, so a bridge that stops between the two leaves either nothing or a change that waits. The bridge looks every few seconds and applies it through the same restart as `enclos policy apply`, which makes a pending policy active in one transaction, once. A mark whose pending policy was replaced, applied or discarded on the host counts for nothing and is removed. Before it stops anything the bridge writes in the mark that it began and whether services were installed, so one that stopped halfway finishes the restart when it starts again and leaves the services running.

**The person is told.** An approval that waits stays `applying`, with `waiting` set and a `reason` that names the work and the latest time. It becomes `approved` only once the policy is in force. `sandbox.policy` shows the waiting entries marked as such, and stays editable, so that the person can take one back or take other access away meanwhile, which is not held back. On the host, `enclos policy show` says that the change waits and until when, and `enclos policy apply` applies it now. Without `--yes`, `policy apply` of a change that only widens access now asks first when it would cut running work, naming it.

## Runtimes

- **Generic:** agent activity, and the restarts enclos does itself.
- **Hermes:** the channel plugin reports answering and the board's running tasks. A routine that runs outside a conversation or a task is not reported. A later Hermes (`gateway/restart_when_idle.py`, seen in its source at 1.0.8) itself waits on `USR1` until nothing runs, managed board workers included, and refuses nothing meanwhile. enclos does not depend on it: an older one cuts board work on the same signal, and the policy restart and an added agent stop the service instead of signalling it.
- **OpenClaw:** has no settings restart, as its gateway reloads its own settings. Its plugin reports the conversations it answers in the app, not its background runs, so those can still be cut.
- **Where it is missing:** an agent with no app channel reports nothing, and its work is not seen.

## Considered options

- **Relying on the runtime's graceful restart:** depends on the release installed, and does not cover the restarts that stop the service.
- **Reading a runtime's task board from the host:** the bridge already has the answer from the plugin; a second reader of a database the sandbox writes adds risk for hosts without the app only.
- **Never restarting while busy:** an approval might never take effect, and a revoked setting neither.
- **Leaving an approval pending at its bound:** the person already agreed to the restart, and would be asked again for the same thing.

## Consequences

- An approved path can take up to an hour to reach the agent that asked. The agent is not told that it waits; it learns of the grant as it does today.
- Between the last look and the stop, a task can still start and be cut. The window is the time a stop takes to begin.
- `agent rm`, `agent export` and `runtime configure` still restart the service at once, as do `sandbox stop`, `sandbox restart` and `policy apply --yes`.
