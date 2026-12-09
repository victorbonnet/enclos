---
status: proposed
---

# The proxy ends what listens beyond loopback in a sandbox that shares the host's network

This amends [ADR 0028](0028-a-runtime-listens-and-its-sessions-reach-its-service.md), which lets a runtime listen and accepts that, under Seatbelt, a listener can bind every address and serve the host's network. The 2026-12-09 review asked that nothing of enclos be reachable except through the tailnet, and such a listener is reachable from the local network.

Seatbelt was tried again (macOS 27.2, seven rule variants with `sandbox-exec` and a throwaway server): every rule that lets a process bind 127.0.0.1 also lets it bind `0.0.0.0` and accept from the network, and a rule that filters inbound connections by their peer refuses the bind. So ADR 0028 stands on this point: no rule holds a listener to loopback.

**Decision.** While it runs, the proxy of a sandbox whose sessions share the host's network looks every 5 seconds at the members of the sandbox's running sessions. A member that listens on TCP at an address other than loopback is sent KILL, and the audit log gets a `listener end` entry naming the member's pid, command and addresses. The proxy also says it on stderr, which the proxy service's log keeps.

- This is detection with a delay, not enforcement. A listener serves the network from its bind until the next look: up to about 5 seconds, plus the look. A compromised agent can listen again.
- The signal goes before the audit entry, unlike a command's entry ([ADR 0010](0010-sqlite-state-and-jsonl-audit.md)): a state lock held by another command, or a damaged log, then delays or loses the record and not the end of the listener.
- Only a member enclos may signal is ended (design §8). One it can only count is recorded once as left, in an entry that failed.
- Nothing runs while the proxy does not: a sandbox whose proxy was stopped keeps its listeners. The service manager starts the proxy service again when it exits.
- A sandbox with a network of its own (ADR 0039) is not looked at: the host's network does not reach its listeners.

**Why not a firewall rule.** A `pf` rule would enforce it, and needs root when enclos is installed and at each change; enclos runs as the user.

## Runtimes

The concept is generic: a member listening beyond loopback. Neither the look nor the signal knows the runtime.

- **Hermes.** Its gateway binds `127.0.0.1:0` and is left alone. Its API server and webhook adapters bind a port by number. To verify: which address each binds by default. One set to every address makes the proxy end the gateway each time the service manager starts it, so the person sets it to 127.0.0.1.
- **OpenClaw.** To verify: that its gateway and every listener it opens bind loopback as enclos installs it.
- **Where it is missing.** On a host where the sandbox has its own network, nothing changes. `enclos status` keeps naming a listener beyond loopback: one the proxy has not ended yet, or could not end.

## Consequences

- A person who served something from a sandbox to the local network on purpose can no longer do so on macOS. No setting turns the look off.
- A runtime set to listen beyond loopback is ended at every start, with one audit entry each time, until its setting changes.
- Each look lists the host's processes and asks `lsof` for the members' sockets, only while a session other than the proxy is open.
