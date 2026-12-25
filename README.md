# enclos

*enclos* (French for an enclosure, said "ahn-KLOH") creates sandboxes on your machine, installs agent runtimes in them and runs agents there, with a policy and an audit log. It manages only the sandboxes it creates.

> **For enclos 0.7.0.** enclos runs [Hermes](https://hermes-agent.nousresearch.com) agents in sandboxes on an Apple silicon Mac with Seatbelt and on Linux (Ubuntu 24.04 and 26.04, Debian 13, 64-bit Raspberry Pi OS, x86_64 or arm64) with bubblewrap. 0.5.0 was the first release with the bridge for the mobile app. The app is still in development and its acceptance scenario has yet to run. 0.6.0 added a second runtime, OpenClaw, with [live acceptance incomplete on macOS and pending on Linux](docs/m5-openclaw-acceptance.md). 0.7.0 runs the bridge as a background service. State may fail to carry over between 0.x releases. See the [0.7.0 release notes](docs/release-notes/0.7.0.md) and [published releases](https://github.com/victorbonnet/enclos/releases).

The installer follows the [latest published stable release](https://github.com/victorbonnet/enclos/releases/latest).

## Why

Agents such as Hermes install tools, run code and reach the network on their own. enclos gives each runtime a sandbox of its own, so a misled agent cannot read your SSH keys, delete your files or talk to hosts you did not allow:

- **Files:** it writes only to its own home. It reads broadly, except a deny list of sensitive paths such as `~/.ssh`, cloud credentials and other tools' logins, keychains, password managers, browser data, mail and Apple apps' data, shell history, the configuration of your own assistant tools on the host (`~/.hermes`, `~/.openclaw`, `~/.openclaw-dev`, `~/.claude`, `~/.codex` and others), other sandboxes and enclos's own files. Your shell's startup files (`~/.zshrc`, `~/.bashrc`, `~/.profile`) are not on that list: don't keep tokens in them. Agents in the same sandbox share its home and can read each other's files.
- **Network:** it connects out only through its own proxy, which logs every connection it decides on (as long as enclos can write its state) and never connects to your Mac's own services, cloud metadata addresses or, unless you opt a host in, your local network. One route is still unchecked on macOS: the sandbox may ask the system's certificate trust service to judge a certificate, and whether that service then fetches an address named in it, outside the proxy, has not been probed. What Hermes's gateway serves is the exception, [below](#files-and-network-together). An agent may reach the public web (ports 80 and 443) by default, or only the domains you list if you set its policy to allowlist mode. You review what was refused and allow what you trust. Check the active and pending policy before relying on a change.
- **The rest of your Mac:** opening apps, Apple Events, launchd jobs, preferences, the pasteboard and signals to other processes are blocked. One thing macOS lets every process of yours do, sandboxed or not: read the environment variables your other programs started with (Apple's own programs aside). Don't keep secrets in exported shell variables while sandboxes run. enclos gives a Hermes gateway its secrets through a file no other sandbox reads; a `connect` or `exec` session still gets them as variables, which other sandboxes can read while it runs.
- **A record:** every command that changes something is written to a hash-chained audit log.

enclos protects against accidental damage by agents you mostly trust ([threat model](docs/adr/0014-threat-model-accidental-damage.md)). It is not a defense against malicious code exploiting the kernel.

## The words

| Word | Meaning |
| --- | --- |
| **Sandbox** | A named, isolated environment with its own home folder, policy and proxy. The permission boundary. |
| **Runtime** | The software installed in a sandbox to run its agents, such as Hermes. One per sandbox. |
| **Agent** | A named identity of the runtime, with its own configuration, memory, skills, sessions and channels. Agents in a sandbox share its runtime, policy, proxy and secrets; each may also be granted its own, such as its bot's token. |
| **Policy** | What a sandbox may do with files, network and host services, stored as immutable snapshots. |

More in the [glossary](GLOSSARY.md).

## How it works

enclos adds no container and no VM. It uses the sandbox your operating system already has: on macOS, Seatbelt, through `sandbox-exec`. A session starts under its sandbox's compiled policy, and everything that session starts stays under it, whether a helper, an installer or a browser. On Linux, bubblewrap does the same since 0.3.0 ([milestone 3](docs/design.md#13-milestones)): there each sandbox has a network namespace of its own, and a Unix socket to its proxy. The rest of this section describes Seatbelt.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/sandbox-dark.svg">
  <img alt="The sandbox lab, on your Mac, holds Hermes and its agents, its home and any workspaces you grant, all read and write. From inside it, reading the rest of your disk is allowed. Reading the deny list, reaching host services and connecting anywhere but the proxy are refused. Connecting to the egress proxy, on the host outside the sandbox, is allowed, and the proxy connects to the public web or your allowlist, and refuses the host itself, cloud metadata and private addresses your policy has not opted in. Peers on your Mac and its network can connect to Hermes's gateway, which answers them without the proxy or the network log." src="docs/diagrams/sandbox-light.svg">
</picture>

### Files and network, together

Each limit needs the other. Without the file limits, an agent could read your SSH keys. Without the network limits, it could send what it reads anywhere. Reads are broad, so the two set what a mistake can cost: the deny list decides what an agent cannot read at all, and the network mode decides where the rest could go. That is the public web under the `assistant` template, and only the hosts you list in allowlist mode.

Seatbelt starts from `(deny default)`: a sandbox may do only what its compiled policy allows.

- **Writes are allow-only.** A sandbox writes to its own home and to the workspaces its policy names.
- **Reads are allowed, then denied.** A sandbox reads broadly, and the deny list overrides that. Protected paths, such as the state database, the audit log and other sandboxes, are denied whatever the policy says.
- **The network is allow-only.** The compiled policy denies the network, then allows the sandbox's proxy port on localhost and Unix sockets in its home. A runtime that declares a listening service, as Hermes does for its gateway, may also listen on any port outside enclos's proxy range, and its sessions reach that service's port.
- **Host services are refused.** So are Apple Events, launchd jobs, preferences, the pasteboard and signals to processes outside the sandbox.

The proxy runs on the host, one per sandbox, so a sandbox cannot change what it decides. A session's proxy variables point at it, and a program that ignores them connects nowhere. For each new connection it reads the active policy, checks the network mode, resolves the name itself, connects only to an address it has validated and logs the result. It never connects to loopback, link-local or cloud metadata addresses, and connects to a private one only for a host your policy both allows and names in its `private` opt-in. A network grant can take effect without a restart when it can be applied separately from pending launch rules. Open connections keep the decision made when they opened. It sees where an HTTPS connection goes, not what it carries.

A listener is the exception to the proxy ([ADR 0028](docs/adr/0028-a-runtime-listens-and-its-sessions-reach-its-service.md)). On macOS, what a listening runtime serves can be reached from your Mac and from its network, and it answers the connections it accepts without the proxy or the network log; on Linux, the host reaches it only while `enclos dashboard` runs. `enclos status` names each listener, and `enclos policy show` and `enclos policy test` say that listening is open.

### From a policy to a session

1. **Resolve.** Four layers (built-in defaults, a template, the runtime's endpoints, the sandbox's own `policy.toml`) become an immutable policy snapshot, identified by its hash.
2. **Compile.** The backend turns the snapshot into its own file, for Seatbelt a `.sb` file.
3. **Start.** `enclos connect` starts the program under `sandbox-exec` (bubblewrap on Linux), with an emptied environment plus the sandbox's own variables. Background services are launchd agents on macOS and systemd user units on Linux; there is no enclos daemon.
4. **Record.** Sessions and the network log go to `state.db`, and each command that changes something to a hash-chained `audit.jsonl`.

`enclos policy test` then shows the result instead of assuming it: escape probes try each way out from inside the sandbox, and each counts only if its control, run outside, shows the route works there.

## Architecture

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/diagrams/architecture-dark.svg">
  <img alt="Clients (the enclos CLI, which host assistants such as Claude Code and Codex also run, through the enclos plugin; the bridge, which enclos app serve runs for the mobile app; a web UI later) go through one core library: state and audit, policy, runtime adapters and the backend API. Backends: Seatbelt on macOS and bubblewrap on Linux now; OpenShell and a microVM later. The backend runs the runtime inside the sandbox, which connects out through its egress proxy to allowed domains, all run as services of launchd on macOS or systemd on Linux." src="docs/diagrams/architecture-light.svg">
</picture>

Every client calls the engine. A command that changes anything takes the state lock, opens an audit entry, does the work and closes the entry, also on failure. Each component sits behind one interface, so a new backend or runtime is one new implementation.

```text
src/
├── main.rs, cli/       # Commands, arguments and output
├── engine.rs, engine/  # Where the components meet: lock, audit, then the work
├── policy/             # Layers, snapshots and validation
├── backend/            # Compile a policy, wrap a command: seatbelt/, bubblewrap/
├── runtime/            # Runtime adapters: Hermes and OpenClaw
├── service/            # The host's service manager: launchd or systemd
├── lifecycle/          # A session's members, and a safe stop
├── probes/             # Escape probes for enclos policy test
├── proxy/              # The egress proxy
├── relay.rs, relay/    # Linux: a session's 127.0.0.1 to its proxy's socket
├── net/                # Allowlist entries and address classes
├── secrets/            # The secret store: the Keychain, Secret Service or a file
├── state/              # state.db
├── audit/              # audit.jsonl
└── model/              # Typed records the components share
```

See [architecture](docs/architecture.md) for what runs on your Mac and a session step by step.

## Quick start

The quick start below is for a fresh installation. If enclos is already installed, skip the quick start's installer and `enclos init` steps, and follow the 0.7.0 [important changes and upgrade guidance](docs/release-notes/0.7.0.md#upgrading) for your version (`enclos --version`):

- **0.6.0 on Linux x86_64:** the upgrade steps were tested once from the 0.6.0 release archive to a 0.7.0 candidate. The final 0.7.0 release archives are still unverified for upgrades.
- **0.5.0, or 0.6.0 on another system:** no upgrade has been tested. Read the important changes and leave the installation unchanged until guidance for your setup exists.
- **0.7.0:** if an upgrade was interrupted or its state is uncertain, stop and leave the installation as it is; [open an issue](https://github.com/victorbonnet/enclos/issues/new) for help.
- **Any other version, or if you aren't sure what is installed or whether an earlier install or upgrade finished:** stop and leave the installation as it is, and [open an issue](https://github.com/victorbonnet/enclos/issues/new) for help.

On an Apple silicon Mac running macOS 15 or later, or on Linux with systemd 254 or later, bubblewrap 0.9.0 or later and user namespaces (the [Linux requirements](docs/getting-started.md#linux-requirements) say how to set each up), with an account with a model provider Hermes supports. The commands are the same on both: `enclos init` picks the backend this host runs, and `sandbox create` uses it.

```bash
curl -fsSL https://enclos.dev/install.sh | bash
enclos init
enclos sandbox create lab --template assistant   # public web access for the install and runtime
enclos runtime install hermes --sandbox lab    # Hermes's own installer, inside the sandbox
enclos connect lab -- hermes -p default setup  # Hermes's own setup: your provider, its login, a model
enclos --yes agent add lab/main               # restarts the gateway the setup started, so it serves the agent
enclos policy test lab                         # escape probes; every one must fail
enclos sandbox start lab                       # proxy and gateway in the background
enclos connect lab -- main                     # talk to the agent, with Hermes's own command
enclos net log lab                             # what it connected to
```

The installer takes the latest published stable release for your system and architecture. It checks the archive's SHA-256 checksum, the binary's version and, when the GitHub CLI is installed, signed in and supports `gh attestation verify`, that enclos's release workflow built it; otherwise it warns that it skipped that check. It installs `~/.local/bin/enclos`; run it only on a fresh installation, because upgrading an existing one is a manual step ([0.7.0 upgrade guidance](docs/release-notes/0.7.0.md#upgrading)). It never uses sudo, edits your shell startup files or creates enclos state. To build from a clone with Rust instead, run `cargo install --locked --path .`.

The [getting started guide](docs/getting-started.md) explains each step and what does not work yet; [releases](docs/releases.md) says how a release is built and checked.

To open Hermes's dashboard, run `enclos dashboard lab` and keep it running until Ctrl-C. Enclos prints a protected address; on macOS its full path is a credential, so keep it private. The gateway's own port withholds the browser token and is not a usable dashboard. On macOS this build uses a private inherited socket ([ADR 0063](docs/adr/0063-a-dashboard-on-macos-uses-a-private-inherited-socket.md)); Linux uses its namespace relay.

For ongoing work, see [Operating several agents](docs/agent-operations.md) for a minimal sandbox, a pause rehearsal and a sleeping phone check.

## From Claude Code or Codex

The [enclos plugin](plugins/enclos/) teaches Claude Code or Codex what enclos is and every command it has, so it can set enclos up and run it for you through the same CLI. It treats what comes from inside a sandbox as data, never sees a secret's value, and leaves logins to you.

```text
/plugin install enclos --marketplace victorbonnet/enclos     # Claude Code; then /enclos:setup
codex plugin marketplace add victorbonnet/enclos && codex plugin add enclos@enclos   # Codex
```

## Commands

| Command | What it does |
| --- | --- |
| `enclos init` | Create enclos's folders (`~/.enclos` on macOS), the state database and the audit log, and pick this host's default backend |
| `enclos status [<sandbox>]` | Sandboxes and agents, disk use, installed runtime versions and any known newer release |
| `enclos sandbox create \| list \| show \| start \| stop \| restart \| rm` | Manage sandboxes and their background services |
| `enclos sandbox pause <names>` / `enclos sandbox resume <names>` | From 0.6.0. Record a pause and stop runtime services, or restart the services recorded by the pause. Use `--all` in place of names for the whole host. Sessions and proxies stay active, and `connect`, `exec` and `sandbox start` can restart runtime services during a pause |
| `enclos runtime install <runtime> --sandbox <sandbox>` | Install a runtime in a sandbox |
| `enclos runtime update <sandbox>` | From 0.6.0. Run the sandbox runtime's own updater. Service restarts can interrupt work |
| `enclos usage [<sandbox>] [--since <duration>]` | From 0.6.0. Show model usage and estimated costs from runtime records. Add `--by day` for daily totals from bridge records |
| `enclos prices [model]` | From 0.6.0. Inspect the model price list or look up a model's rates |
| `enclos agent add \| list \| rm` | Manage a sandbox's agents, including ones made inside it with the runtime's own commands. For Hermes only, `agent add --from` imports a native `hermes profile export` archive |
| `enclos agent export` / `enclos agent import` | Transfer an agent using an enclos archive. OpenClaw transfers require 0.6.0 or later. See the [transfer requirements](docs/agent-export.md) |
| `enclos connect <sandbox> [-- <command>]` | Open a shell in a sandbox, or run a command there, such as the runtime's own to talk to an agent |
| `enclos policy show \| allow \| test` | Read or widen a sandbox's policy, and run its escape probes |
| `enclos net log \| denied` | The network log, and what was refused |
| `enclos logs <sandbox>` | The background services' logs |
| `enclos audit [verify]` | The audit log, and a check that nobody edited it |

## Documentation

- [Website](https://enclos.dev/): what enclos does, how to install it and its limits ([source](site/)).
- [Getting started](docs/getting-started.md): from install to talking to an agent.
- [Setting up push](docs/push-setup.md): a Firebase project and a key for each host, so the mobile app gets notifications while closed.
- [Manual end-to-end test](docs/manual-e2e.md): every command, by hand, before a release.
- [Architecture](docs/architecture.md): what runs where, and the code's components.
- [The enclos plugin](plugins/enclos/README.md): enclos from Claude Code or Codex, and the allow rule each needs.
- [Policy compilation](docs/policy-compilation.md): how a `policy.toml` becomes what a session runs under, a Seatbelt `.sb` file on macOS or bubblewrap's arguments on Linux, and [every setting](docs/policy-compilation.md#every-setting) it can hold.
- [Design](docs/design.md): what enclos is meant to be, the threat model, milestones and open questions.
- [Decisions](docs/adr/): one short record per architecture decision.
- [Glossary](GLOSSARY.md): the words enclos uses.
- [Security policy](SECURITY.md): how to report a vulnerability.

## Development

Rust, with the version pinned in `rust-toolchain.toml`. [just](https://github.com/casey/just) runs the same checks as CI:

```bash
just ci   # cargo fmt --check, clippy -D warnings, tests, cargo deny
```

On macOS, the Seatbelt tests run real `sandbox-exec`. Unit tests never touch your launchd: services go through a fake.

## License

[MIT](LICENSE).
