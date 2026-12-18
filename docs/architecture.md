# Architecture

How enclos is put together, shown on a Mac with the Seatbelt backend; on Linux, bubblewrap takes Seatbelt's place and systemd user units launchd's ([design §5](design.md#5-isolation-backends)). The [design](design.md) says what enclos is meant to be and why; the [ADRs](adr/) record each decision. Words such as sandbox, runtime, agent and policy are defined in the [glossary](../GLOSSARY.md).

## The big picture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="diagrams/architecture-dark.svg">
  <img alt="Clients (the enclos CLI, which host assistants such as Claude Code and Codex also run, through the enclos plugin; the bridge, which enclos app serve runs for the mobile app; a web UI later) go through one core library: state and audit, policy, runtime adapters and the backend API. Backends: Seatbelt on macOS and bubblewrap on Linux now; OpenShell and a microVM later. The backend runs the runtime inside the sandbox, whose only way out is its egress proxy to allowed domains, all run as launchd services on macOS and systemd user units on Linux." src="diagrams/architecture-light.svg">
</picture>

The drawing is made by [`diagrams/architecture.py`](diagrams/architecture.py): edit its boxes and run `uv run --no-project python docs/diagrams/architecture.py` to redraw both themes.

## What runs on your Mac

```mermaid
flowchart LR
  you(["You, in a terminal"])
  net(("Allowed destinations<br/>model provider, install sources,<br/>what you allowed"))

  subgraph mac["Your Mac"]
    cli["enclos CLI"]
    launchd["launchd"]
    proxy["Egress proxy<br/>one per sandbox,<br/>on one port"]

    subgraph data["~/.enclos (protected: sandboxes cannot write it)"]
      state[("state.db<br/>sandboxes, policy snapshots,<br/>sessions, network log")]
      audit[("audit.jsonl<br/>hash-chained")]
    end

    subgraph sb["Sandbox lab (Seatbelt, its compiled policy)"]
      gateway["Hermes gateway<br/>runtime service"]
      main["agent main<br/>hermes -p main"]
      scout["agent scout"]
      home[["home: Hermes install, agents,<br/>skills, login, caches"]]
    end
  end

  you --> cli
  cli -->|"connect lab -- main"| main
  cli -->|"sandbox start"| launchd
  launchd -->|"enclos launch lab gateway"| gateway
  launchd -->|"enclos proxy run"| proxy
  cli --> state
  cli --> audit
  gateway -->|"HTTPS_PROXY: the only way out"| proxy
  main --> proxy
  scout --> proxy
  proxy -->|"network mode, then validated addresses"| net
  proxy -->|"reads the active policy,<br/>logs connections"| state
```

- **The sandbox** is the permission boundary ([ADR 0003](adr/0003-sandbox-is-the-permission-boundary.md)). Every process in it runs under `sandbox-exec` with the sandbox's compiled policy: it writes only to its home, the workspaces it is granted and devices (everywhere but what it keeps, under the proposed `autonomous` template), cannot read the sensitive deny list (`~/.ssh`, keychains, browser data, the configuration of the host's own assistant tools such as `~/.hermes`, `~/.openclaw`, `~/.openclaw-dev`, `~/.claude` and `~/.codex`, other sandboxes, enclos's files), connects only to its proxy's ports, and cannot reach host services such as LaunchServices, Apple Events, launchd, preferences or the pasteboard, or signal processes outside it. Agents of the same sandbox share its home, so each can read the others' files: the sandbox is the boundary, not the agent.
- **The runtime** (Hermes here; OpenClaw from 0.6.0) is installed inside the sandbox's home by its own installer, run in the sandbox ([ADR 0020](adr/0020-runtimes-installed-per-sandbox.md)). Its **agents** share it, the policy, the proxy, the login and, from milestone 2, the secrets; each has its own configuration, memory, skills and sessions.
- **The egress proxy** runs on the host, outside the sandbox. It allows what the policy's network mode allows (the public web on ports 80 and 443, or on any port with `public_ports = "any"` ([ADR 0058](adr/0058-an-autonomous-template-writes-everywhere-but-keys.md), proposed), or only the allowlist; [ADR 0025](adr/0025-public-web-by-default-for-assistants.md)), resolves names itself, connects only to addresses it has validated ([ADR 0017](adr/0017-proxy-connects-only-to-validated-addresses.md)), and logs every connection it decides on, as long as `state.db` can be written ([design §6](design.md#6-network)). It reads the active policy for each new connection. A network grant can take effect without a restart when it can be applied separately from pending launch rules. It serves a Unix socket and, for a Seatbelt sandbox, both loopbacks alike; a sandbox whose sessions have a network of their own reaches it over the socket alone, through the relay (`relay.rs`), which passes each connection on 127.0.0.1 to the socket and decides nothing. On Linux the sandbox's sessions share one network namespace, which its namespace holder keeps and where it runs that relay; each session joins it first ([ADR 0039](adr/0039-a-bubblewrap-sandbox-has-one-network-namespace-its-sessions-join.md), [design §5](design.md#5-isolation-backends)). Each sandbox has one proxy port, so the network log is per sandbox ([ADR 0024](adr/0024-agents-reached-through-the-runtime.md)).
- **Services**: `enclos sandbox start` installs a sandbox's services with the host's service manager (launchd on macOS, systemd on Linux): its proxy, on Linux its namespace holder, and each background service its runtime declares. Hermes declares one, its gateway, which serves every agent ([ADR 0021](adr/0021-one-runtime-service-per-sandbox.md)). There is no enclos daemon ([ADR 0002](adr/0002-no-daemon.md)). Interactive sessions run in your terminal and use the same proxy.
- **State and audit**: `state.db` (SQLite) holds the sandboxes, every policy snapshot, sessions and the network log; `audit.jsonl` holds one hash-chained entry per state-changing command ([ADR 0010](adr/0010-sqlite-state-and-jsonl-audit.md)).

## The code

```mermaid
flowchart TB
  main["main.rs, cli/<br/>commands, arguments, output"] --> engine["engine/<br/>the one place components meet:<br/>lock, audit, then the work"]

  engine --> policy["policy/<br/>layers, snapshots, validation"]
  engine --> backend["backend/seatbelt/, backend/bubblewrap/<br/>compile a policy, wrap a command"]
  engine --> runtime["runtime/<br/>adapters: Hermes, OpenClaw"]
  engine --> service["service/<br/>service manager: launchd, systemd"]
  engine --> lifecycle["lifecycle/<br/>session members, safe stop"]
  engine --> probes["probes/<br/>escape probes for policy test"]
  engine --> proxy["proxy/<br/>the egress proxy"]
  engine --> state["state/<br/>state.db"]
  engine --> audit["audit/<br/>audit.jsonl"]

  main -->|"enclos app serve"| bridge["bridge/<br/>the mobile app's bridge"]
  bridge --> engine
  bridge --> protocol["crates/enclos-protocol<br/>the app's protocol, no I/O"]

  policy --> netmod["net/<br/>allowlist entries, address classes"]
  proxy --> netmod
  proxy --> state
```

Every client calls the `Engine` in `src/engine.rs`. A command that changes anything takes the state lock, opens an audit entry, does the work, saves the state and closes the entry, also on failure. Removing a sandbox's services is done outside the lock, which a runtime service told to end needs, with an audit entry before and one after ([design §4](design.md#4-architecture)). Each component sits behind one interface (`Backend`, `RuntimeAdapter`, `ServiceManager`, `StateStore`, `AuditLog`), so a new backend or runtime is one new implementation. Typed records shared between components live in `model/`. A runtime adapter also lists the agents its runtime has in a sandbox, read on the host without following links, so enclos can report agents made inside the sandbox and adopt them with `enclos agent add` ([ADR 0023](adr/0023-agents-made-inside-a-sandbox.md)). It also names the runtime's own import command, so `enclos agent add --from` can bring in an export the runtime made on the host: the runtime extracts it inside the sandbox, and enclos only copies the archive beside the home and records the agent.

`enclos dashboard <sandbox>` (`engine/dashboard.rs`) opens a runtime's own dashboard to the user who runs it, until Ctrl-C, as a recorded session under the sandbox's policy: through the namespace relay on Linux ([ADR 0040](adr/0040-on-linux-enclos-dashboard-opens-a-sandboxs-service-to-its-user.md)), through a private inherited socket on macOS ([ADR 0063](adr/0063-a-dashboard-on-macos-uses-a-private-inherited-socket.md)).

**The bridge** (`src/bridge/`, [ADR 0042](adr/0042-a-bridge-on-each-host-serves-the-mobile-app.md)) serves the mobile app. `enclos app start` runs it as a service of the install, and `enclos app serve` in the foreground. It listens on the host's loopback, which `tailscale serve` puts on the tailnet, and dials each agent's channel plugin (`channels/hermes/enclos/`) on a Unix socket in the sandbox home, so no sandbox gets a new way out (on Linux, that socket is still to verify: [design §14](design.md#14-awaiting-prototype-verification)). Its messages are those of the `enclos-protocol` crate (`crates/enclos-protocol/`, [the protocol](protocol.md)), which the app shares. It keeps conversations in its own database, `app.db`, and goes through the `Engine` for anything that changes enclos's state, such as a policy edit by the host's person ([design §9](design.md#9-component-apis)).

A sandbox's policy is resolved from four layers: built-in defaults, a template (`minimal`, `assistant`, or the proposed `autonomous`), the runtime adapter's endpoints, and the sandbox's own `policy.toml`. The result is an immutable snapshot identified by its hash ([ADR 0018](adr/0018-immutable-policy-snapshots.md)), and the backend compiles it into a file under `sandboxes/<name>/compiled/`: a `.sb` file on Seatbelt, a `.json` one on bubblewrap. [Policy compilation](policy-compilation.md) follows a policy through each step.

## A second runtime: OpenClaw (from 0.6.0)

OpenClaw's adapter and channel plugin, included from 0.6.0, deepen three existing seams as [the M5 plan](m5-openclaw.md) describes: the runtime adapter describes native commands, identities, observations, settings and service behavior; the runtime's channel plugin translates native conversations/events/controls into enclos's protocol; the bridge keeps its runtime-neutral history, metadata, groups and authority. The engine retains protected I/O, process identity, secret-store access, policy, state and audit. Native parsing and command spelling stay in the adapter/plugin, so callers do not learn each runtime's configuration or account model.

These changes distinguish a removable native default from a permanent built-in agent, make observation and secret-consumer formats runtime-specific, and declare trusted listener selection without widening loopback access. A capability is advertised only after the installed runtime/plugin fulfills its contract; unsafe or unavailable native controls are explicit. The source findings are not runtime probe results. Live macOS checks ran on 2026-11-09 on an earlier state of the code, and one of [the record](m5-openclaw-acceptance.md)'s nine gates is ticked; the others, and Linux-specific work and live acceptance on a Linux host, have not run. The Hermes examples above do not claim that OpenClaw has passed those gates.

## A session, step by step

`enclos connect lab -- main`, which runs Hermes's own command for the agent `main`:

```mermaid
sequenceDiagram
  actor You
  participant CLI as enclos
  participant Data as state.db and audit.jsonl
  participant Proxy as Egress proxy
  participant SB as Sandbox lab

  You->>CLI: enclos connect lab -- main
  CLI->>Data: take the lock, open an audit entry, read the active snapshot
  CLI->>CLI: compile the policy (reused if unchanged)
  CLI->>Proxy: start it if it is not running (its own recorded session)
  CLI->>SB: sandbox-exec main, with an emptied environment: terminal, locale, time zone and user name variables, the sandbox's own and the proxy variables
  CLI->>Data: record the session, close the audit entry
  SB->>Proxy: CONNECT chatgpt.com:443
  Proxy->>Data: read the active policy, log the connection
  Proxy-->>SB: a tunnel, or 403 if not allowed
  SB-->>CLI: Hermes exits
  CLI->>Data: record the session's end, audited
```

`enclos sandbox stop lab` ends every member it can find of every recorded session, services included. On Linux those are the processes in the session's cgroup ([design §8](design.md#8-lifecycle)); so far this has run only on GitHub's Ubuntu runners, x86_64 and arm64, with a test backend and no sandbox. On macOS they are the program each session started, what it started, and the shell jobs of an interactive shell. There, a process that leaves its group and loses its parent between two looks (a daemon's double fork), or loses its parent after the program exited, is not found, and keeps running under its Seatbelt restrictions after `stop` succeeds ([design §8](design.md#8-lifecycle), known gaps). It signals a process, or a group through its leader, only after checking right before the signal that the process is still the same one (same pid and start time), so a pid already reused is not signalled. A member it cannot end is reported with why (only counted, never signalled; still running after KILL; or a signal that could not be sent), and the sandbox stays `failed` until a later stop finds none left.
