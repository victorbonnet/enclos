# OpenClaw on a Mac

This guide uses the M5 OpenClaw CLI adapter, checked against OpenClaw 2026.11.5.
It creates sandbox `claw` with agents `main` and `scout`. Use the Mac requirements
and enclos installation steps in [Getting started](getting-started.md). Allow disk
space for a private Node/runtime, package downloads and provider runtime packages.

These are operator instructions for the implemented stack, not a declaration that
M5 acceptance is complete. [The M5 plan](m5-openclaw.md) and
[issue #218](https://github.com/victorbonnet/enclos/issues/218) track the remaining
gates; [the macOS prototype](../prototype/m5/README.md) records its actual probes.
Live Linux acceptance is the final step on the new host. The Pi is not required.

## Create and install

```bash
enclos init
enclos sandbox create claw --template assistant
```

Before installing, protect any OpenClaw state you already use on the host.
Built-in rules deny the host's `~/.openclaw` and `~/.openclaw-dev`. Named profiles
such as `~/.openclaw-work`, or state/configuration relocated with
`OPENCLAW_HOME`, `OPENCLAW_STATE_DIR` or `OPENCLAW_CONFIG_PATH`, need their exact
paths added with `enclos policy edit claw`:

```toml
[filesystem]
read_deny_add = ["~/.openclaw-work", "/Volumes/Private/openclaw-state"]
```

Merge entries into existing sections. Paths are literal: `~/.openclaw-*` is not a
profile wildcard. Existing sandboxes keep immutable policy snapshots after an
upgrade; review `enclos policy refresh SANDBOX`, then apply its changes with
`enclos --yes policy refresh SANDBOX`. See [policy protection and refresh](policy-compilation.md).

```bash
enclos runtime install openclaw --sandbox claw
enclos agent add claw/main
enclos agent add claw/scout
enclos agent list claw
```

The official installer runs inside the sandbox through its proxy, with a private
prefix, private Node and onboarding disabled. The wrapper keeps native state and
configuration under the sandbox's own `~/.openclaw`. It does not reuse a host
OpenClaw install or install an OpenClaw-owned host service.

Fresh OpenClaw has an implicit `main`; `agent add claw/main` adopts it. `scout` is
created through the native CLI. `main` is an ordinary native identity, not an
immutable built-in agent. Commands with an omitted agent resolve the native
selected default; use explicit `claw/main` or `claw/scout` while setting up.

## Give the managed Gateway its secret

Generate a token directly into enclos's secret store; on macOS this is the
Keychain. Its value never becomes a command argument:

```bash
openssl rand -hex 32 | enclos secret set claw/gateway
enclos policy edit claw
```

Add this grant to the policy:

```toml
[secrets]
env = { OPENCLAW_GATEWAY_TOKEN = "secret:claw/gateway" }
```

Use the exact variable `OPENCLAW_GATEWAY_TOKEN`. Native clients recognize that
name; a generic `GATEWAY_TOKEN` can leave a file-reference Gateway running while
client commands cannot authenticate. Keep the CLI grant and native reference on
the same secret. If the policy change is pending, apply it before configuring:

```bash
enclos --yes policy apply claw
enclos runtime configure claw/main \
  --set gateway.mode=local \
  --set gateway.auth.mode=token \
  --set 'gateway.auth.token=${OPENCLAW_GATEWAY_TOKEN}'
```

The quoted `${…}` is a reference, not shell interpolation. enclos translates it
to a native file SecretRef and maintains a protected JSON secrets file outside
the sandbox home. The background Gateway reads that file; its token is not kept
in its startup environment or ordinary configuration. Interactive CLI sessions
receive their policy grants. Never replace the reference with a literal token.

## Sign in and select a model

`connect` and `exec` start the sandbox's required services, including its managed
Gateway. Use the native login-only ChatGPT device flow:

```bash
enclos connect claw -- openclaw models auth login --provider openai --device-code --agent main
enclos connect claw -- openclaw models auth list --provider openai --agent main
enclos connect claw -- openclaw models list --provider openai --agent main
```

Open the displayed URL in your Mac's browser and enter the device code there.
OpenClaw owns the resulting provider login inside the sandbox. Do not paste its
access/refresh tokens into policy, `--set` arguments or chat. Auth selection is
per native agent: inspect `scout` with the same commands and `--agent scout`, and
sign it in if OpenClaw reports a missing login.

Login preserves model selection. Omit `--set-default`: the native online login
rejects it while the Gateway owns this state. After choosing a model available
to your account, replace `PROVIDER/MODEL` below with its exact native reference:

```bash
enclos connect claw -- openclaw models set PROVIDER/MODEL
enclos connect claw -- openclaw models status --agent main
enclos connect claw -- openclaw tui --session agent:main:main
```

`models set` changes native agent defaults and may prepare a provider's runtime
package. To set an explicit agent override through enclos, use a plain setting,
for example `enclos runtime configure claw/scout --set
agents.entries.scout.model.primary=PROVIDER/MODEL`. Ordinary settings use native
keys; secrets still require granted `${VAR}` references. A saved login or a
successful status check does not establish that a model request succeeds.

Once the agent is signed in, the host's person can also choose its model from
the app (the agent's page, **Model**): the channel lists OpenClaw's own `/models`
catalogue for that agent and writes its primary model (in `agents.entries`, or in
`agents.list` for a config with that older roster) through OpenClaw's config
write. An agent that used the shared default keeps that default's fallbacks.
OpenClaw's reload rules hot-apply the change, as read in its source; that the
Gateway does so is to verify on a host (design §14). See `docs/protocol.md`, An
agent's model.

On macOS, the current wrapper supplies the readable public system CA bundle to
native Codex through `CODEX_CA_CERTIFICATE` when neither it nor `SSL_CERT_FILE`
is already set. This fixes the observed confined `UnknownIssuer` failure while
retaining TLS verification and explicit CA overrides.

For scripts, use `enclos exec claw -- openclaw agent --agent main --message
'Your prompt'`. All native clients, provider helpers and SDK calls stay inside
recorded sandbox sessions.

## Add Telegram bots

Use a different bot token for each agent. Store values through the protected
terminal input, not arguments:

```bash
enclos secret set claw/main-telegram
enclos secret set claw/scout-telegram
enclos policy edit claw
```

```toml
[secrets.agents.main]
env = { TELEGRAM_BOT_TOKEN = "secret:claw/main-telegram" }

[secrets.agents.scout]
env = { TELEGRAM_BOT_TOKEN = "secret:claw/scout-telegram" }
```

Apply a pending policy, then replace `TELEGRAM_ID` with your numeric user id:

```bash
enclos --yes policy apply claw
enclos runtime configure claw/main --channel telegram --allow-user TELEGRAM_ID
enclos runtime configure claw/scout --channel telegram --allow-user TELEGRAM_ID
```

Configuration disables the account first, sets its allowed people, disables
groups, writes the protected token reference and binds that account to its agent
before enabling it. Repeat `--allow-user` for another allowed person. Do not grant
bot tokens under sandbox-wide `[secrets]`. Per-agent grants provide routing;
agents in one sandbox still share its permission boundary and files. Real
two-bot delivery and unlisted-person refusal remain acceptance checks.

## Operate and diagnose

```bash
enclos status
enclos sandbox show claw
enclos doctor
enclos logs claw -f
enclos net denied claw
enclos audit verify
enclos sandbox restart claw
enclos sandbox stop claw
```

enclos owns service start/stop/restart. The wrapper selects a sandbox-specific
loopback port and the engine verifies its listener; do not start another native
Gateway, install a native host service or send Hermes's restart signal. Native
hot reload handles supported settings changes. A pending sandbox policy requires
`policy apply`; restarting alone does not apply it.

On Linux the managed Gateway uses `setsid` from util-linux to establish a
process session visible inside its PID namespace. Native Codex requires those
process identities for supervision. Interactive clients keep their terminal
session.

The `assistant` template permits the public web through the proxy. For an
allowlist sandbox, use `--template minimal`; the adapter adds observed install
and OpenAI login destinations. Other providers and tools can need additional
hosts. Inspect refusals, then allow an intended destination with `enclos policy
allow claw HOST`. An agent cannot grant itself network or filesystem access.

For a native dashboard handoff, run `enclos connect claw -- openclaw dashboard
--json` and use its native `browserUrl` locally. This is privileged, short-lived
material; keep it out of logs and issue reports. enclos does not manufacture an
unauthenticated dashboard URL.

### The legacy browser-relay login

A fresh install turns off OpenClaw's legacy (v1) browser-relay login. When
`enclos runtime install openclaw` installs into a sandbox that has no runtime
recorded and no `~/.openclaw/openclaw.json` or `~/.openclaw/agents` yet, it runs
`openclaw config set browser.extensionRelay.allowLegacyAuth false --strict-json
--expect-current-absent` in the sandbox after the installer and before it
records OpenClaw as installed; `enclos --dry-run runtime install openclaw
--sandbox claw` lists it. The key is sandbox-wide: it covers the adopted implicit
`main` and every later agent, and `agent add` and imports never set it. A
v1-only Chrome extension or external CDP client is then refused; update it to
v2 first. Both flags are in the `config set` source of the retained OpenClaw
2026.11.6, 2026.11.10, 2026.11.11 and 2026.11.12 packages. A fresh managed install was
checked with OpenClaw 2026.11.11 on Linux. No live Gateway has shown that it
refuses the v1 login and still accepts v2 clients (design §14).

**A first install that fails or is interrupted.** Before its installer runs,
the install writes a fresh-install record, `fresh-install-init` in the
sandbox's folder beside its home, where the sandbox cannot write. It writes the
record to a temporary file first, then renames it into place, so a crash leaves
either no record or a complete one. The record names the sandbox instance and
says how far the attempt got: right before the installer starts, and again once
the installer itself exited 0. Neither starting the sandbox's wrapper nor its
exit status shows that the installer ran, so the install's command writes a
receipt, `.enclos-installer-<attempt>` in the home, holding a value given to
that attempt alone, and only after the installer exited 0. The record says the
installer succeeded only once enclos has read that receipt, and enclos then
removes it. Once the record says the installer succeeded, a retry after a
failed default step still sets the default even though OpenClaw's files are in
the home. The record is removed once OpenClaw is recorded. On a retry after the
installer succeeded:

- If the key already holds `false`, the retry leaves it.
- If you set it by hand to `true`, or to any value other than `false`, the
  retry keeps your value, still installs, and warns. The `runtime installed`
  audit entry says so, and `--json` gives it as `fresh_default_kept`.
- If enclos cannot read OpenClaw's settings, the retry refuses to install.
- If the record does not name a runtime, the install refuses and changes
  nothing. Removing the record makes the install treat the home's OpenClaw
  files as pre-existing, and set nothing.
- If the record still says the installer was about to start, enclos never saw
  that installer succeed: enclos stopped, the wrapper or the installer failed,
  the session ended without the attempt's receipt, or the time limit ended it.
  The installer may never have run, so the record cannot show whose files are
  in the home. The failed install says it kept the record (`--json` gives it
  as `fresh_install_record_left`), and the next install refuses, changes
  nothing in the home, keeps the record as it is, and asks you to inspect the
  home. If enclos stopped after the installer exited 0 and before it read the
  receipt, the refusal also names the receipt left in the home: no later
  install reads it, and you remove it too. Removing the record then makes the
  install treat those files as pre-existing, and set nothing.

**Existing sandboxes.** enclos never sets the key in these cases:

- a sandbox where OpenClaw was recorded before this enclos;
- a reinstall or an upgrade;
- a home that already had OpenClaw files.

It also keeps any value you set, `true` included, through `agent add`, imports
and upgrades. An export never carries the `browser` section, and one whose
shared settings do is refused as host-owned configuration. OpenClaw 2026.11.6
documents `true` as its default for a migration window, to be set to `false`
once every relay client uses v2, and its `doctor` warns while it is on. To turn
the legacy login off in such a sandbox, or back on with `true`, name any agent
enclos tracks, or the default one; the setting applies to the whole sandbox:

```bash
enclos runtime configure claw/main --set browser.extensionRelay.allowLegacyAuth=false
```

**Service order and reload.** On Linux (bubblewrap), with the Gateway installed,
`runtime configure` asks for confirmation (`--yes`). It then stops the Gateway,
runs OpenClaw's write, and installs the Gateway again, which then starts with the
new value. While its Gateway runs, OpenClaw refuses a config write from another
PID namespace (#337). Do not run `enclos connect claw -- openclaw config set …`
for this on Linux, because `connect` starts the Gateway first. `agent add`
follows the same order when it creates an agent on Linux: it stops the Gateway
before OpenClaw's create command, and installs it again once the agent is
recorded, or after a failed create.

On macOS (Seatbelt), `runtime configure` leaves the Gateway running, and
OpenClaw's own reload applies the change. OpenClaw 2026.11.6's reload table
lists this key as replacing the browser control service, not restarting the
Gateway, under its default `gateway.reload.mode` (`hybrid`); with `off`, the
change waits for a restart. No running Gateway has shown this yet. `enclos
sandbox restart claw` restarts the Gateway if the change does not take effect.
How a client already connected over the v1 login behaves when the key changes
has not been tested.

**A browser relay that is already running.** On either backend, turning the key
off does not change an OpenClaw browser relay that already listens on the
browser profile's port. In OpenClaw 2026.11.6, Gateway browser control joins
such a browser relay rather than starting a second one. If it still permits the
legacy login, browser control refuses it ("its owner must retire it") until it
exits. An example is OpenClaw's standalone browser relay, which Chrome's native
host starts, started while the key was `true`. Stopping the Gateway leaves that
standalone browser relay running. By OpenClaw's documentation, it exits ten
minutes after its last extension and CDP client disconnect, or when an update
replaces its installation. This was read in the source, not run. Whether a
standalone browser relay runs inside an enclos sandbox has not been tested.

Tests with a stand-in OpenClaw and a stand-in service manager cover:

- the fresh-install write, including for the adopted `main`;
- retries after a failed installer, a failed write and an interrupted record;
- refusal of an invalid record;
- keeping a hand-set `true`;
- leaving existing sandboxes unchanged through create, import and upgrade;
- the migration command;
- the stop/write/start order on bubblewrap.

These tests do not establish OpenClaw's own behavior.

Removal uses the native owner helper and requires the authenticated managed
Gateway to be ready: `enclos agent rm claw/scout`. If a deletion is unconfirmed,
refresh native discovery with `enclos agent list claw` before retrying; no
destructive request is automatically replayed. `--keep-data` removes only the
enclos record. OpenClaw per-agent archive import through `agent add --from` is
unsupported; native Claws and whole-install backups are not Hermes agent exports.

## Mobile app, from M5-07 onward

The CLI/Telegram adapter in M5-06 does not install the app channel. The following
stacked PRs add it through `runtime configure … --channel app`, using a distinct
granted `MOBILE_APP_TOKEN` per agent and the existing paired-device bridge. See
the [M5 feature matrix and order](m5-openclaw.md#implementation-order).

For this native version, stop the managed Gateway before channel installation or
reconfiguration: its live CLI configuration writer cannot authenticate file
SecretRefs. `runtime configure` can run with the proxy alone. Keep the distinct
per-agent `MOBILE_APP_TOKEN` grants in force, then run:

```bash
enclos --yes sandbox stop claw
enclos runtime configure claw/main --channel app
enclos runtime configure claw/scout --channel app
enclos connect claw -- openclaw health
```

One linked plugin package lives at `~/.enclos-openclaw` in the sandbox; native
accounts have separate sockets, protected credential paths and durable state.
The canonical binder preserves unrelated bindings and rejects another agent's
claim on the exact route. Accounts are enabled only after binding succeeds.
App configuration grants conversation access to the enclos plugin before
activation, as required by the native SDK's policy-context hook. The hook adds
the host's policy context only to enclos-owned turns.

App configuration also adds `enclos:host` to `commands.ownerAllowFrom`, after
the sandbox's other owners, which it keeps, just before it enables the account
([ADR 0077](adr/0077-the-hosts-person-speaks-to-openclaw-with-its-owner-authority.md),
proposed). The channel passes a message to OpenClaw from the sender `host` only
when the bridge signed it as the host's person's, in a direct conversation.
By OpenClaw 2026.11.5's source, those turns, Home's included, then have its
owner-only tools, such as `automations` for the agent's scheduled jobs; other
persons, groups and `enclos app chat` keep their own sender and, with an owner
named for the enclos channel, `/reset` but not OpenClaw's other text commands.
OpenClaw reads an owner entry for its own channel only, so a Telegram account's
commands are unchanged. A running gateway is still to show this (design §14).
Remove the entry to take that authority back; configuring the channel again
adds it.

The completed channel stack supplies direct/Home/group conversations, native
events, files/static HTML, titles, exact cancellation and negotiated native
approval scopes through the existing app. It does not expose Gateway admin
secrets or general native RPC to the phone. Native questions retain readable
text and trusted Control UI flows ([richer cards #225](https://github.com/victorbonnet/enclos/issues/225));
the app's native routine inventory is read-only
([mutation follow-up #226](https://github.com/victorbonnet/enclos/issues/226)).
These implemented interfaces still need the end-to-end acceptance recorded by
M5; source/fixture tests and a successful install do not establish every live
model, bot, scheduled-delivery or paired-phone flow.
