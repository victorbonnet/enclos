---
status: accepted
---

# No daemon: sandboxes run as launchd or systemd user services

Amended by [0039](0039-a-bubblewrap-sandbox-has-one-network-namespace-its-sessions-join.md) and [0042](0042-a-bridge-on-each-host-serves-the-mobile-app.md): on Linux each running sandbox also installs a namespace holder user unit (`enclos.<install>.<sandbox>.holder`), and hosts using the mobile app run one long-running bridge per install (`enclos app start` installs and starts the bridge as the user service `enclos.<install>.bridge`, while `enclos app serve` runs it in the foreground).

There is no enclos daemon. The CLI is a thin layer over a core library, and a running sandbox is a set of ordinary user services that the core installs: one for the sandbox's proxy (`enclos.<install>.<sandbox>.proxy`) and one per background service its runtime declares (`enclos.<install>.<sandbox>.<service>`; [0021](0021-one-runtime-service-per-sandbox.md) moved these from one per agent to the runtime's own), managed by launchd on macOS and systemd user units on Linux. The operating system already restarts, logs and starts these at login, so enclos does not need a long-running process of its own. Interactive sessions (`enclos connect`, `enclos exec`) run in the user's terminal and use the same proxy service.

## Consequences

- On macOS, services are launchd agents in the user's login session, so sandboxes run while the user is logged in. Running while logged out is not a goal for now.
- The first milestone runs the proxy and the runtime's services under launchd while the user is logged in, alongside interactive sessions. Messaging comes later.
- Scripts are clients of the same core library, not of a server (a standalone web UI was planned in the original draft and has not been built; remote access uses the mobile app and bridge under [0042](0042-a-bridge-on-each-host-serves-the-mobile-app.md)). A host assistant runs the CLI itself, through the enclos plugin (design §10); there is no MCP server.
- State can drift from reality (a unit removed by hand, a crash mid-command). `enclos state check` compares records with the service units, processes and files, and `enclos state repair` fixes them.
