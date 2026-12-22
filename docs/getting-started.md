# Getting started

This guide runs Hermes agents in a sandbox on macOS or Linux. It creates a sandbox called `lab` with two agents, `main` and `scout`. Pick any name you like for the sandbox; avoid `home`, which makes paths such as `sandboxes/home/home` hard to read.

OpenClaw requires enclos 0.6.0 or later. Live acceptance is incomplete on macOS and pending on Linux. For setup, follow [OpenClaw on a Mac](openclaw.md), including its native agent selection, protected Gateway credential and provider-login steps.

The words used here:

- **Sandbox:** an isolated environment with its own home folder, policy and network proxy.
- **Runtime:** the software installed in a sandbox, here Hermes. One per sandbox.
- **Agent:** a named identity of that runtime, with its own configuration, memory, skills, sessions and channels. Agents in one sandbox share its runtime, policy, proxy and login.

## Before you start

- An Apple silicon Mac running macOS 15 or later, or a Linux host that meets the [Linux requirements](#linux-requirements) below.
- An account with a model provider Hermes supports, for its login.
- About 2.5 GB of free disk space per sandbox: each sandbox gets its own Hermes install.

## Linux requirements

The installer below installs enclos on Linux on x86_64 or arm64 (aarch64), as on a Mac, from 0.3.0 on. It needs systemd 254 or later. Debian 12 ships 252, so it does not work there: Debian 13 or Ubuntu 24.04 work. On a host with an older systemd, or one whose version cannot be read, enclos refuses to start a session and starts no program. `enclos doctor` shows the version it found, and reports it as a failure when it is too old.

A Linux sandbox uses the bubblewrap backend, which needs the `bubblewrap` package (`sudo apt install bubblewrap`), 0.9.0 or later, and user namespaces. `enclos init` writes it to `config.toml` as the default backend once it can run here, and `sandbox create` uses it when you name no `--backend`, so the commands below are the same as on a Mac. Install bubblewrap before `enclos init`. If init found no backend that runs here, `sandbox create` looks again for one that does, and the next `enclos init` writes it to `config.toml`.

`sandbox create` refuses the backend where it cannot run, and says what it found and what to do; `enclos doctor` shows the same, with what the backend enforces on this host. Where the kernel has no Landlock, as on Raspberry Pi OS, the backend still runs, and `doctor` says that writes are then held by its mounts alone and that any program the sandbox can read can run (design §5, Degraded controls on Linux). Under Host, `doctor` lists each thing it checked, with the fix for each one that falls short: bubblewrap and its version, user namespaces, Landlock, the `memory` and `cpu` controllers delegated to your systemd manager, lingering, and whether a Secret Service answers. Lingering off and no Secret Service are not problems: without lingering, systemd stops your sandboxes' services at your last logout, and enclos never turns it on for you (`loginctl enable-linger` does); with no Secret Service, new secrets go to a `0600` file.

On Ubuntu 24.04, AppArmor restricts the user namespaces bubblewrap makes (`kernel.apparmor_restrict_unprivileged_userns = 1`) and has no rule for it, so bubblewrap cannot start a program as installed. GitHub's Ubuntu 24.04 runners needed this profile, which lets `/usr/bin/bwrap` alone make them; it has not been tried on a desktop install yet:

```bash
sudo tee /etc/apparmor.d/enclos-bwrap >/dev/null <<'PROFILE'
abi <abi/4.0>,
include <tunables/global>
profile enclos-bwrap /usr/bin/bwrap flags=(unconfined) {
  userns,
}
PROFILE
sudo apparmor_parser -r /etc/apparmor.d/enclos-bwrap
```

GitHub's Ubuntu 26.04 runner needs none: its AppArmor has a rule for bubblewrap, and this profile made bubblewrap fail there, so do not add it on 26.04.

## Install enclos

This guide covers enclos 0.6.0. The installer follows the [latest published stable release](https://github.com/victorbonnet/enclos/releases/latest).

For an existing 0.5.0 installation, follow the [upgrade steps](release-notes/0.6.0.md#upgrading) before running the installer.

```bash
curl -fsSL https://enclos.dev/install.sh | bash
```

The installer takes the latest published stable release from [GitHub Releases](https://github.com/victorbonnet/enclos/releases): it checks the archive's SHA-256 checksum and the binary's version, then installs `enclos` into `~/.local/bin`, replacing an older one in one step. If that folder is not on your PATH, run the `export` line it prints. It never uses sudo, edits your shell startup files or creates sandboxes. On Linux it takes the static build for the kernel's architecture ([releases](releases.md)) and warns, but still installs, when systemd is older than 254. To install elsewhere, pass a prefix: `curl -fsSL https://enclos.dev/install.sh | bash -s -- --prefix "$HOME/tools"`, which installs into `~/tools/bin`. To check where a release was built, run `gh attestation verify` on its archive ([releases](releases.md)).

To build from a clone instead, with Rust installed through [rustup](https://rustup.rs) (it picks the version pinned in `rust-toolchain.toml`):

```bash
cargo install --locked --path .
```

## Create a sandbox and install Hermes

```bash
enclos init                                    # the ~/.enclos folder, state database and audit log
enclos sandbox create lab --template assistant # the default backend (Seatbelt on a Mac, bubblewrap on Linux), the public web
enclos runtime install hermes --sandbox lab    # Hermes's own installer, run inside the sandbox; takes a few minutes
enclos connect lab -- hermes -p default setup  # Hermes's own setup: your provider and its login, then a model
```

`enclos runtime install` downloads Hermes's installer on your Mac, as Hermes serves it, and records its SHA-256 in the audit log. The install runs inside the sandbox, through its proxy, so it can write only to the sandbox's home.

`enclos connect lab -- hermes -p default setup` runs Hermes's own setup wizard inside the sandbox, in your terminal, for its root profile, whose login every agent shares (`-p default` names it, since a bare `hermes` uses whichever profile `hermes profile use` last picked): pick your provider, log in the way Hermes asks, then pick a model. enclos has no login command of its own: whatever a runtime's documentation says to run, put `enclos connect lab --` in front of it. The sandbox cannot open a browser, so when the login shows a URL, open it in your browser on the Mac. Every agent in the sandbox shares this login, and an agent you add starts on the provider and model you pick here: each keeps its own from then on. To change only the built-in agent's provider or model later, run `enclos connect lab -- hermes -p default model`; for another agent, `enclos connect lab -- hermes -p main model`.

The sandbox reaches the public web through its proxy, on ports 80 and 443, and logs the connections it decides on as long as enclos can write its state. It never reaches services on your computer, your local network or cloud metadata addresses. To limit `lab` to the hosts you list, run `enclos policy edit lab`, which opens a copy of its `policy.toml` in your editor (`$VISUAL`, else `$EDITOR`, else `vi`), and set `mode = "allowlist"` under `[network]`. The proxy reads the active policy for each new connection, so new connections follow a change once it is active, while a connection already open keeps the decision made when it opened. To start in allowlist mode, create the sandbox with `--template minimal`. For a fresh allowlist sandbox, follow [First install with an allowlist](#first-install-with-an-allowlist). Policy changes may not take effect immediately. Network-only edits can apply without restarting, but may stay pending depending on the active and pending policy. While sessions run under a compiled policy, an edit that also changes file access, listening, secrets or limits waits as pending, including its network changes. Check the active and pending policy before relying on a change; see [How a policy compiles](policy-compilation.md#when-a-change-reaches-a-sandbox) for the exact conditions. `enclos policy history lab` lists every version of the policy, `enclos policy diff lab` shows what the latest change does, and `enclos policy rollback lab --to <version>` brings an earlier one back. `enclos policy show lab` lists the runtime destinations and the active policy.

### First install with an allowlist

From enclos 0.6.0, the first runtime installer uses the sandbox's active policy. An unmodified `minimal` sandbox starts with an empty allowlist. enclos adds the runtime's destinations once it records the runtime as installed.

1. Review the endpoint file for your version and runtime. [Hermes's endpoint file](../src/runtime/hermes/endpoints.toml) labels the download hosts for its checkout, uv and Python, Node and npm, and browser and media tools. The browser download varies by platform. [OpenClaw's endpoint file](../src/runtime/openclaw/endpoints.toml) lists `nodejs.org` and `registry.npmjs.org` as install hosts observed on macOS. Login and model hosts are also in the files. A plan such as `enclos --dry-run runtime install hermes --sandbox lab` lists missing adapter destinations that would be added on success, including ones the installer may never use.
2. Before running the installer, grant each required download host with `enclos policy allow <sandbox> <destination>`, for example `enclos policy allow lab github.com` for Hermes. Check that the grants are active with `enclos policy show lab`. A grant applies to the whole sandbox. Broad hosts such as `github.com` and `storage.googleapis.com` can also carry data out.
3. If the install fails, check the installer output and `enclos net denied lab`. Compare refused destinations with the installer's expected downloads before granting anything else. Explicit grants persist even after a failed install. Review them and remove any you no longer want with `enclos policy edit lab`.

### If a runtime install was interrupted

If the install command disappeared before it reported success, or it reported that it failed or could not confirm installation, treat the install as incomplete. An abrupt power cut or a process kill may leave no message.

Leave sandbox `<old>` as it is. First run `enclos sandbox stop <old>` to end any installer still running there. If enclos cannot confirm that the sandbox stopped with no survivors, do not proceed. Use `enclos sandbox show <old>` to inspect its backend and `enclos policy show <old>` to inspect its policy. Then create a sandbox under a different, genuinely unused name with `enclos sandbox create <new> --backend <backend> --template <template>`. Choose its backend and template deliberately; the old policy is not copied. Inspect the new policy with `enclos policy show <new>` and adjust its grants before installing. Install there with `enclos runtime install <runtime> --sandbox <new>`. Policy, secrets and files from the old sandbox do not carry over. Do not use a name whose home was retained by an earlier removal. Use this procedure only for a sandbox that had no agents. Restore for sandboxes with agents is designed separately.

## Add agents

Hermes already has one agent once it is installed: its built-in `default`, the root of its home, which `hermes` uses when you name no agent, unless `hermes profile use` picked another. Once the setup above has picked a provider and a model, `enclos agent add` adds more, each starting on them:

```bash
enclos --yes agent add lab/main   # --yes: the setup's `connect` started the Hermes gateway, which restarts
enclos --yes agent add lab/scout
enclos agent list lab        # lab/default  built in, then lab/main and lab/scout
```

enclos lists `default` but neither adds nor removes it: it exists as long as Hermes is installed in the sandbox.

The Hermes gateway serves only the agents that existed when it started, so while the sandbox's services run, `enclos agent add` stops the gateway once Hermes has made the agent and starts it again; that ends a chat in progress, so it asks you to confirm first (`--yes`), and `--dry-run` lists the stop and the start. If the gateway cannot start again, the agent stays added and `enclos sandbox start lab` starts it. In a stopped sandbox, nothing restarts and nothing is asked.

An agent added before the setup picked a provider has none of its own (Hermes's `auto`), and Hermes then says it is not connected to any AI provider: `enclos agent add` says so when it adds one, and `enclos status` while it lasts. Give it one with `enclos connect lab -- hermes -p main model`; it uses the sandbox's login.

## Reach an agent

You reach the sandbox with `enclos connect lab`: a shell, or the command you put after `--`. To talk to an agent or change it, run Hermes's own commands that way:

```bash
enclos connect lab -- hermes -p default  # talk to the built-in agent default
enclos connect lab -- main               # talk to the agent main (Hermes's wrapper for `hermes -p main`)
enclos connect lab -- scout model        # change the model of the agent scout
enclos connect lab -- hermes -p scout    # the same agent, without the wrapper
enclos connect lab                       # a shell in the sandbox, for anything else
```

enclos does not need to know how a runtime picks an agent: whatever its documentation shows, put `enclos connect lab --` in front of it. From a script, or anything else that is not you at a terminal, use `enclos exec lab -- <command>`: it runs one command as a session of its own, with the input and output it is given, and exits with the command's code, or with 125 when enclos itself fails. Like `connect`, it first starts the sandbox's services when the runtime needs them; enclos's own messages go to stderr.

The first `connect` or `exec` starts the sandbox's services, the Hermes gateway among them, since Hermes's own clients need it: it serves scheduled jobs and messaging for every agent. They come back at each login until `enclos sandbox stop lab`.

Hermes prints its own next steps after creating an agent, such as `main setup` and `main chat`. Run them the same way. In that shell, `~` is the sandbox's home (`~/.enclos/sandboxes/lab/home` on your Mac), so `~/.hermes/profiles/main/SOUL.md` is the agent's personality file. `main setup` is optional: every agent already uses the sandbox's login, and the provider and model `default` had when you added it.

### Agents made inside the sandbox

You can also create an agent with Hermes's own commands, from a shell in the sandbox (`enclos connect lab`, then `hermes profile create scout`). It works right away (`enclos connect lab -- scout`), but enclos has no record of it yet, so `enclos agent list lab` would not show it. enclos tells you when it sees one, at the end of the `connect` session (on stderr, prefixed with `enclos:`), in `enclos agent list lab` and in `enclos sandbox show lab`:

```text
lab/scout: Hermes has this agent; enclos does not track it. Track it with `enclos agent add lab/scout`.
```

`enclos agent add lab/scout` then adopts it as it is, without creating it again, and restarts the gateway the same way, so that it serves the agent. If you delete an agent inside the sandbox, enclos reports it the same way and `enclos agent rm` removes its record.

`enclos agent rm lab/scout` deletes an agent with its files, using Hermes's own command, after asking you to confirm (`--yes`). While the sandbox's services run, enclos stops the Hermes gateway for the delete, since it holds every agent's files, and starts it again after; when Hermes says its delete is not finished and names `hermes profile purge-identity`, enclos runs that too. `--keep-data` removes only enclos's record and says what it leaves: usually the files, so Hermes still has the agent and enclos reports it as one it does not track. Agent names in enclos are a lowercase letter, then 1 to 40 lowercase letters, digits or hyphens; `agent list` and `sandbox show` also report a Hermes agent named otherwise (`my_bot`), which enclos cannot track. If enclos cannot read Hermes's list, because something in the sandbox replaced `~/.hermes` with a link for example, these commands say so instead of showing nothing, and `agent add` refuses until you have looked.

### Bring an agent from your Mac

To test an agent that already runs on your Mac, export it there with Hermes's own command, then add it to the sandbox from the archive:

```bash
mkdir -p ~/exports                                        # Hermes needs the folder to exist
hermes profile export default -o ~/exports/main.tar.gz   # on your Mac, with your own Hermes
enclos agent add lab/main --from ~/exports/main.tar.gz   # Hermes imports it inside the sandbox; --yes while the gateway runs
enclos connect lab -- hermes -p main
```

Hermes's export of `default` carries the agent's configuration, personality, skills, cron jobs and memories, and leaves out its secrets and login (`auth.json`, `.env`, the browser's data), its databases, logs and caches. Its `sessions/` folder comes along, but Hermes keeps conversation history in `state.db`, which this export leaves out. An export of a named agent (`hermes profile export scout`) leaves out the same secrets and the browser's data but carries its database, history and logs. That is Hermes's doing, by its code, and not shown by a prototype yet (design §14). enclos never looks inside the archive: it copies it beside the sandbox home, Hermes imports it inside the sandbox under its policy, and enclos records the agent with the archive's SHA-256 in the audit log, once when the copy is made and once with the record. `default` is the sandbox's own built-in agent, so your Mac's `default` comes in under another name, such as `main`. The archive must be a file of your own: not a link, and not under a sandbox's folder (`~/.enclos/sandboxes`), even through a link.

Three things do not come in with the archive. Your login: enclos copies none in, so the agent should use the sandbox's, made with `enclos connect lab -- hermes -p default setup`. If its configuration names another provider, it asks for that login inside the sandbox; values it needs, such as a bot token, are granted to it with `enclos policy edit lab` under `[secrets.agents.main]` and set with `enclos runtime configure lab/main --set KEY='${VAR}'`, never kept in its files. Network grants: nothing in the archive widens the sandbox's policy, so what the agent reaches shows in `enclos net log lab` and what was refused in `enclos net denied lab`, where you decide. Your own Hermes: enclos never runs it, and never reads `~/.hermes` on its own.

Its cron jobs come along and start acting as soon as the sandbox's gateway runs, at once if `lab` is already started (`enclos sandbox start lab`), since the import restarts the gateway like any `agent add`. That they run there, and that the imported agent uses the sandbox's login, is still to verify (design §14). To take an agent back out, run the export inside the sandbox, where `connect` starts in the sandbox's home: `enclos connect lab -- hermes profile export main -o main.tar.gz` writes `~/.enclos/sandboxes/lab/home/main.tar.gz` on your Mac. Copy it to a folder of your own before importing it elsewhere: enclos refuses an archive under a sandbox's folder.

## Check the sandbox

```bash
enclos policy test lab
```

This runs escape probes from inside the sandbox: reading `~/.ssh` and other sensitive files, writing outside its home, reaching an unlisted site, connecting around the proxy, signalling a process outside, reading the pasteboard, and more. Every probe must fail. On your Mac it runs only probes that cannot change anything if a rule did not hold; CI runs the rest (`--host-services`). The last line says whether the sandbox is ready: `READY` when no probe got out, or `NOT READY` with why. A probe marked `inconclusive` could not be checked on your Mac, as when macOS keeps your terminal itself out of a folder such as `~/Library/Mail`; it does not stop the sandbox being ready.

## Run it

```bash
enclos sandbox start lab     # the proxy and the Hermes gateway, in the background, now and at each login
enclos connect lab -- main   # talk to the agent main
```

Ask it something that needs the web, such as the current weather in three cities. Then look at what it reached:

```bash
enclos net log lab           # every connection the sandbox made
enclos net denied lab        # what the sandbox was refused
```

An answer alone does not show where it came from: Hermes may answer from the model, or through the model provider's own web search, in which case the log shows only the provider. The public web needs no grant; another port, or any host in allowlist mode, does. If something you trust was refused, allow it from your Mac:

```bash
enclos policy allow lab api.example.com:8443
```

The agent cannot allow anything itself.

Open Hermes's dashboard with `enclos dashboard lab`: enclos prints the protected address and serves it to you alone until Ctrl-C. On macOS the runtime must be installed and its sandbox and gateway running; the private inherited-socket transport is implemented under [ADR 0063](adr/0063-a-dashboard-on-macos-uses-a-private-inherited-socket.md). Keep the full URL private: its random path is a credential. On Linux the namespace relay keeps the runtime's listener off the host's network. On a host you reach over ssh, forward the printed port with `ssh -L <port>:127.0.0.1:<port> <host>` and open the full address locally; the host's sshd must allow TCP forwarding (`AllowTcpForwarding`).

## Look around

```bash
enclos status                # every sandbox and agent, what it costs on disk, what you could do
enclos sandbox show lab      # state, policy version, sessions and their processes
enclos logs lab -f           # the background services' logs
enclos policy show lab       # what the sandbox may do
enclos audit                 # every command that changed something
enclos audit verify          # check that nobody edited the audit log
```

To add a second sandbox, repeat the steps with another name. Each sandbox has its own Hermes install, login, policy and proxy, and cannot read the other's files.

On enclos 0.6.0 or later, to inspect model usage and estimated costs, run `enclos usage lab --since 7d`. Add `--by day` to read daily totals from bridge records. Use `enclos status lab` to check the installed runtime version and any known newer release. Use `enclos prices [model]` to inspect the rates behind the estimates. Run `enclos runtime update lab` when you can interrupt work for a service restart.

## Pause, resume, stop and remove

On enclos 0.6.0 or later, use `enclos sandbox pause lab` to record a pause and stop runtime services, and `enclos sandbox resume lab` to restart the services recorded by the pause. Sessions and proxies stay active. Commands such as `enclos connect`, `enclos exec` and `enclos sandbox start` can restart runtime services during a pause. Use `--all` in place of sandbox names to pause or resume across the host.

```bash
enclos sandbox stop lab      # every service, session and process of the sandbox
enclos sandbox rm lab --yes  # the sandbox and its home, with Hermes and its login
```

## Give an agent a bot, or any secret it needs

Secrets live in your Keychain. While a service runs, enclos writes what it is granted to a file outside the sandbox's home that no other sandbox reads; every agent in the sandbox can read it. `enclos secret set lab/<name>` stores one, typed without echo; the policy grants it, with `enclos policy edit lab`, either to every session and service of the sandbox (`[secrets] env = { NAME = "secret:lab/<name>" }`) or to one agent alone (`[secrets.agents.main] env = { NAME = "secret:lab/<name>" }`). `enclos sandbox rm` removes the sandbox's secrets too.

Each agent can have a Telegram bot of its own:

```bash
enclos secret set lab/main-telegram     # the bot's token, from @BotFather
enclos policy edit lab                  # [secrets.agents.main]
                                        # env = { TELEGRAM_BOT_TOKEN = "secret:lab/main-telegram" }
enclos --yes policy apply lab           # if the sandbox is running, as the grant waits for this
enclos runtime configure lab/main --channel telegram --allow-user <your Telegram id>
enclos sandbox start lab                # the gateway serves every agent's bot
```

`enclos runtime configure lab ...`, with no agent, does the same for the built-in agent, `default`, whose grant goes under `[secrets.agents.default]`. A bot token is never granted to the whole sandbox: every agent would get it.

Any other setting that needs a secret, such as another channel Hermes supports, works the same way without a command of its own: grant the secret to the agent, then name it as `${VAR}` in the setting, never as itself:

```bash
enclos runtime configure lab/main --set 'platforms.discord.token=${DISCORD_BOT_TOKEN}' --set DISCORD_ALLOWED_USERS=<id>
```

enclos refuses a variable the policy does not grant the agent, and a value that looks like a secret written as itself. Agents of a sandbox share its files, so a secret granted to one agent is kept apart from the others, not hidden from them.

`enclos doctor` names any secret it finds in plain text in Hermes's settings in the sandbox home, such as one pasted into `hermes setup`, and any `${VAR}` there the policy does not grant that agent, by file and line, never by value, with what to do about it.

## What does not work yet

- **Browser tools:** Hermes's browser tools are unavailable on macOS and unverified on Linux. Historical Ubuntu 24.04 runner probes loaded a page in Chromium inside bubblewrap with Chromium's own sandbox disabled. See the [Linux prototype record](../prototype/m3/README.md) for what those probes covered.

The [0.6.0 release notes](release-notes/0.6.0.md#known-gaps) list the known gaps and link to the limitations from earlier releases.

## Upgrading

A later enclos may use a newer schema for `state.db`, which `enclos init` upgrades to. An earlier enclos cannot use the database after that, so follow a release's own upgrade notes first, then this order:

1. `enclos sandbox stop <names>`, and `enclos app stop` if the bridge runs. Close open sessions.
2. Install the new enclos.
3. `enclos init`
4. `enclos sandbox start <names>`, and `enclos app start` if you stopped the bridge.

If you installed first, `enclos sandbox stop` cannot read the database yet. Run `enclos init`: while anything of the earlier enclos runs, it upgrades nothing, exits 3, names what runs and prints the commands that stop it, for the service manager, and those to run after. `enclos init --yes` upgrades without stopping anything. Each proxy and the bridge then end within seconds and the service manager starts the new enclos in their place, so connections open longer than 30 seconds more are cut; agents go on, on the earlier enclos, whose record of their sessions stops there, until you run `enclos sandbox restart <names>`. That works when the new enclos is at the same path as the old one: installed elsewhere, sandboxes have no network until that restart.

## If you used an earlier build

For 0.5.0, use the [0.6.0 upgrade steps](release-notes/0.6.0.md#upgrading). The notes below apply to earlier installations.

A sandbox made from `mcp-only` under 0.1.0 keeps running, but `policy allow`, `runtime install` and `policy refresh` stop with `unknown template`: that template had the same rules as `minimal` and is gone. Run `enclos policy edit <sandbox>` and change `extends` to `minimal`.

A build from before the runtime and agent names stored its state differently, and this one refuses it with a message saying so. Remove the old sandboxes with the old build first (`enclos sandbox stop <name>`, then `enclos sandbox rm <name>`), or move `~/.enclos` aside, then install this build and start again from `enclos init`.
