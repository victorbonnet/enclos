# OpenClaw on a Mac

This guide requires enclos 0.6.0 or a source build containing the OpenClaw adapter. CI targets OpenClaw 2026.12.24
for channel SDK tests. Source observations cited for 2026.11.5 remain
unverified for later releases.
The steps below create sandbox `claw` with agents `main` and `scout`. Use the Mac
requirements and enclos installation steps in [Getting started](getting-started.md). Allow disk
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
allowlist sandbox, use `--template minimal`. It starts with no destinations.
Follow [First install with an allowlist](getting-started.md#first-install-with-an-allowlist)
to grant the installer's download hosts before installing.
OpenClaw's own destinations are added once it is recorded as installed; other
providers and tools can need additional hosts. Inspect refusals, then allow an
intended destination with `enclos policy allow claw HOST`. An agent cannot grant
itself network or filesystem access.

For a native dashboard handoff, run `enclos connect claw -- openclaw dashboard
--json` and use its native `browserUrl` locally. This is privileged, short-lived
material; keep it out of logs and issue reports. enclos does not manufacture an
unauthenticated dashboard URL.

### The legacy browser-relay login

A fresh install turns off OpenClaw's legacy (v1) browser-relay login. When
`enclos runtime install openclaw` installs into a sandbox that has no runtime
recorded and nothing at all at `~/.openclaw`, it creates
`~/.openclaw/openclaw.json` before the installer runs, holding
`{"browser":{"extensionRelay":{"allowLegacyAuth":false}}}` and nothing else;
`enclos --dry-run runtime install openclaw --sandbox claw` lists it. No
OpenClaw command writes the key afterwards. The key is sandbox-wide: it covers
the adopted implicit `main` and every later agent, and `agent add` and imports
never set it. A v1-only Chrome extension or external CDP client is then
refused; update it to v2 first. That the served installer, and OpenClaw, accept
this file as the whole of their settings has not been run against a live
OpenClaw, and no live Gateway has shown that it refuses the v1 login and still
accepts v2 clients (design §14).

Creating the file is the only thing enclos claims: that it made that file with
those bytes before the installer ran. It does not claim who wrote what is there
afterwards. The installer, or you on the host, may change or remove the key,
and enclos never writes it back. Once the installer exited 0, the install reads
the key and says when it no longer holds `false`, whether it is `true`, another
value, or not set at all: the `runtime installed` audit entry says so, the CLI
warns, and `--json` gives it as `fresh_default_kept`. When enclos cannot read
the settings, it does not say the key changed: it says it cannot tell, and
`--json` gives why as `fresh_default_unreadable`. Either reading is of that
moment only, and OpenClaw is still recorded as installed.

enclos creates the file only where it cannot replace anything, and only under
a stated trust boundary: the sandbox's folder beside its home is written only by
enclos, which serializes installs there with the install lock, and by you on the
host, who are assumed not to act on enclos's own staging names in it; nothing is
assumed about the home, which the sandbox writes. While it holds the install
lock and the state lock, and while no session of the sandbox runs, enclos makes
a staging folder of the attempt's own in the sandbox's folder, opens it without
following a link and checks that it is empty, creates `openclaw.json` in it with
`O_EXCL`, writes it whole and syncs it and the folder. It then moves that folder
into the home as `~/.openclaw` with a rename that replaces nothing
(`renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` on macOS)
and syncs the home. Last, through the descriptors it made them with and without
following a link, it checks that the home is still the home it opened, that
`~/.openclaw` is that folder, and that it holds that file alone, under one name,
with those bytes. Nothing falls back to a write or a move that could replace
another writer's entry, and enclos removes nothing another writer put in the
home. A file system that cannot move without replacing stops the install, as
any other failure does. A process on the host is not held off by enclos's
locks: if it writes `~/.openclaw` meanwhile, it keeps its bytes, and enclos
stops.

**The fresh-install record.** enclos records each step in a fresh-install
record, `fresh-install-init` in the sandbox's folder beside its home, where the
sandbox cannot write. The record names the sandbox instance, the runtime and
the attempt. Every writer of the record is an install holding the install lock,
or `sandbox rm --keep-data`, which takes it too; enclos reads the record without
following a link, and changes or removes it only as the attempt that owns it.
Before it makes anything in the home, enclos writes an `intent` record to a file
of the attempt's own, synced, and moves it to the record's name where no record
is. Once the settings are checked, it writes a `created` record the same way,
takes the `intent` record aside to a name of the attempt's own, checks that it
is the one it wrote, moves the `created` record in its place without replacing
anything, removes the one taken aside, and syncs the folder. A record that is
not the one it expects is put back and kept. Once OpenClaw is recorded, enclos
removes the record this install relied on, the same way: its own `created`
record, or the earlier attempt's it read at planning, and only while it still
holds those bytes.

- If anything is at `~/.openclaw` when the install plans or moves the folder
  in, an empty folder or a file included, the install creates nothing there.
  Found at planning, the install goes on and treats it as OpenClaw's own; found
  when moving the folder in, enclos removes its staging folder and its `intent`
  record, changes nothing else, and asks you to run the install again, which
  then does the same. A link at `~/.openclaw`, or something enclos cannot read,
  is refused before anything changes.
- If a step before the folder is moved into the home fails (making, writing or
  syncing it), nothing is put at `~/.openclaw`. enclos removes its staging
  folder when it is still the one it made, holding only its file, and otherwise
  keeps it and says so, and removes its `intent` record. The next install
  starts again.
- If the install fails after the settings were created, the installer failing
  included, they stay, as the installer left them, with the `created` record.
  The failed install says so: `--json` gives the record as
  `fresh_install_record_left`, or, when the install fails with an error, the
  error's message names it. The next install runs the installer again without
  creating or changing them.
- If the `created` record is in place and its folder cannot be synced, enclos
  cannot show that it would survive a crash: the install stops before the
  installer runs, keeps the record and says so. The next install syncs the record's folder again before it
  relies on it, and refuses while it cannot.
- If a step once the folder is in the home fails or cannot be shown done
  (syncing the home, the check that `~/.openclaw` is what enclos made, writing
  or putting the `created` record in place), or another writer acts there, or
  enclos stops there, the `intent` record stays: enclos cannot show what it
  created. Every later install, `--dry-run` included, refuses it, keeps it byte
  for byte and changes nothing; so it does for any `fresh-install-init.*` entry
  an attempt that stopped left beside it. Inspect `~/.openclaw` with
  `enclos connect claw`, then remove the record and those entries; the next
  install then treats what is at `~/.openclaw` as OpenClaw's own and creates
  nothing there.
- If the `intent` record itself cannot be written or synced, enclos creates
  nothing. It removes the record it wrote, and says what is left when it cannot:
  a record it could not remove, or one whose removal it could not sync, which a
  crash could bring back.
- A record this enclos does not write (an earlier format, anything else), a
  link, one of another sandbox instance, as after `sandbox rm --keep-data` and a
  sandbox created again under the same name, or one naming another runtime, is
  refused the same way and kept byte for byte. A Hermes install leaves it, and
  so does a reinstall of OpenClaw, which removes only a `created` record of the
  same instance and OpenClaw that an earlier install could not remove.

**Whether the installer ran.** Neither starting the sandbox's wrapper nor its
exit status shows that the installer ran, so every install's command, a
reinstall's and Hermes's included, writes a receipt,
`.enclos-installer-<attempt>` in the home, holding a value enclos puts in that
attempt's command alone, and only after the installer exited 0. It writes it
with the shell's `set -C`, which replaces nothing already at that name: a file
there makes the command fail. enclos reads the receipt without following a link,
and removes it only when it holds that value and is still the file read;
anything else at its name is kept and said. Without it, or with another value in
it, nothing new is recorded as installed: a first install allowed no
destination for it, and the settings enclos created stay. The receipt's value is in
the command the backend runs and the receipt is in the home the sandbox writes,
so it tells enclos's script's run apart from a wrapper that exits 0 without
running it, and nothing more: anything that can read that command or write the
home could write it, and it does not attest that the installer ran against
such code (design §14). It never says who wrote OpenClaw's settings. If enclos
stops after the installer exited 0 and before it reads the receipt, the receipt
stays in the home; no later install reads it.

**The installer's destinations.** A first install allows nothing for its
installer. The sandbox has one proxy for every process in it: it cannot hold a
destination to the installer alone, it does not close a connection already
open when the policy changes, and nothing would take a destination back if
enclos stopped before it could. So the installer runs under the sandbox's policy
as it is, and OpenClaw's destinations are added only once OpenClaw is recorded
as installed, as a new policy version. The plan (`--dry-run`) names the ones the
policy does not list yet. An installer that needs one of them is refused it by
the proxy and fails; allow it first with `enclos policy allow` if it does. The
other changes to `policy.toml` the plan lists, and you confirm, are saved before
the installer runs, without OpenClaw's destinations, and stay if the install
fails. A failed or interrupted first install leaves the adapter's destinations
unapplied. Explicit grants made with `enclos policy allow` remain in force.

An earlier enclos did allow them for the installer, and an install it left
interrupted can have left them in the active policy with no runtime recorded.
The proxy then allows no new connection at all, as it cannot tell those
destinations apart from the rest, until they are revoked; connections it already
holds are not closed. The next `enclos connect` or `enclos exec` in the sandbox,
or the next install, revokes them first; while an install runs, nothing starts
under them, its installer included. Revoking them resolves the sandbox's
`policy.toml` again, and a pending policy each from its own text, so an edit not
applied stays unapplied. When the policy in force was resolved by another
enclos, as after an upgrade while the install was interrupted, that would also
apply what the upgrade changed in its version, built-in defaults or template,
which nobody was asked about: enclos then changes nothing and starts nothing,
and asks you to run `enclos policy refresh <sandbox>`, which lists each change
and asks before it applies them. When resolving again changes no rule at all,
there is nothing to ask about: enclos takes the destinations back, saving the
same rules without the runtime, and starts. The active policy and a pending one
are worked out first and saved in one transaction, so a save that fails changes
neither. A session does not start while they cannot be revoked, for example
while the policy that revokes them cannot be saved, or while enclos cannot tell
whether an install still runs. Taking them back removes what the install added:
a destination your `policy.toml` allows on its own stays allowed. A policy
version or pending policy resolved with OpenClaw's destinations stays in the
history, but `policy rollback` to it and `policy apply` of it are refused while
OpenClaw is not recorded.

**Existing sandboxes.** enclos never sets the key in these cases:

- a sandbox where OpenClaw was recorded before this enclos;
- a reinstall or an upgrade;
- a home that already had OpenClaw files.

It also keeps any value you set, `true` included, through `agent add`, imports
and upgrades. An upgrade runs `openclaw doctor --fix --non-interactive`, which
may rewrite `openclaw.json`; a probe against OpenClaw 2026.12.4 confirmed that
release kept `allowLegacyAuth: false` through the rewrite. This behavior remains
unverified live for OpenClaw 2026.12.8, 2026.12.10, 2026.12.12, 2026.12.13, 2026.12.21 and
the current tested release, 2026.12.24.
An export never carries the `browser` section, and one whose shared settings
do is refused as host-owned configuration. OpenClaw 2026.11.6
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

- the settings created before the installer, which the installer finds, with
  no OpenClaw write afterwards, including for the adopted `main`;
- settings the installer or a person writes afterwards, with the key absent,
  `true`, or the same bytes, kept byte for byte and said, never written into;
- another writer at `~/.openclaw` before the folder is moved in; something
  put in the staging folder, a link in its place, or the file in it replaced
  by a link; a link or a file at `~/.openclaw` when planning; each step before
  the move failing (as a file system that cannot sync, or cannot move without
  replacing, would): nothing put in the home, the staging folder removed only
  when it is enclos's, the `intent` record removed, the retry installing;
- once the folder is in the home: the folder moved away and an empty one, or a
  link, put in its place; the file replaced by a link, another file added, or
  the file rewritten; syncing the home or writing the `created` record failing;
  a crash there: everything kept where the other writer left it, the `intent`
  record kept byte for byte and refused on every retry;
- an `intent` record that cannot be written or synced, and its removal or the
  sync of its removal failing then, said as it is; the record replaced by
  another writer before `created` is recorded, put back and kept;
- a `created` record whose folder cannot be synced: the install stops before
  the installer, and a retry relies on it only once it can sync it again;
- a failed installer, a zero exit without the receipt or with a forged one, a
  file already at the receipt's name, a crash after the installer exited, a
  policy that cannot be saved, and a runtime record that cannot be written:
  the created settings kept, the retry creating nothing; a reinstall and a
  first install into existing settings needing their receipt too;
- records of an earlier format, another instance, another runtime, an
  `intent`, a link, or entries an attempt left beside the record, refused and
  kept; a Hermes install and an OpenClaw reinstall leaving them; a record that
  cannot be removed once OpenClaw is recorded put back, then removed by the
  reinstall;
- an installer starting under the policy as it was, with no version of its
  own; an install stopped before OpenClaw is recorded (an error after it
  prepared or before its installer started, enclos dying after the installer
  exited, recording OpenClaw failing) leaving no OpenClaw destination in force;
  an `exec` during an install starting under the policy without them;
- with an earlier enclos's interrupted install simulated in the state:
  revoking its destinations before the next `exec`, and starting nothing when
  enclos cannot tell whether an install still runs; refusing the installer
  itself when such destinations appear while it holds the install lock; a
  launch that takes back destinations that changed no rule after an upgrade,
  leaving an edit of `policy.toml` unapplied, also with a pending policy, which
  stays as it was; a save that fails then changing neither the active nor the
  pending policy;
- refusing `policy rollback` to a version, and `policy apply` of a pending
  policy, resolved with OpenClaw's destinations while OpenClaw is not recorded,
  both kept as they are; the policy the proxy reads refusing such a policy
  until it is revoked or OpenClaw is recorded (what the proxy reads, not a
  running proxy);
- creating no settings beside a running session;
- an error that keeps both failures and the record when ending the install
  fails too;
- keeping a hand-set `true`;
- leaving existing sandboxes unchanged through create, import and upgrade;
- the migration command;
- the stop/write/start order on bubblewrap.

These tests do not establish OpenClaw's own behavior.

Removal uses the native owner helper and requires the authenticated managed
Gateway to be ready: `enclos agent rm claw/scout`. If a deletion is unconfirmed,
refresh native discovery with `enclos agent list claw` before retrying; no
destructive request is automatically replayed. `--keep-data` removes only the
enclos record. `enclos agent add --from` is Hermes-only. For per-agent transfer, use `enclos agent export` and `enclos agent import` with an enclos archive. See [OpenClaw transfers](agent-export.md#openclaw-transfers) for destination requirements and archive handling.

## Mobile app

Configure the app channel with `runtime configure … --channel app`. Grant a distinct
`MOBILE_APP_TOKEN` to each agent you want to reach through the paired-device bridge.
See [Agent capabilities](agent-capabilities.md) for what the channel supports.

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
App configuration grants conversation access to the channel plugin before
activation, as required by the native SDK's policy-context hook. The hook adds
the host's policy context only to enclos-owned turns.

App configuration also adds `enclos:host` to `commands.ownerAllowFrom`, after
the sandbox's other owners, which it keeps, just before it enables the account
([ADR 0077](adr/0077-the-hosts-person-speaks-to-openclaw-with-its-owner-authority.md)).
The channel passes a message to OpenClaw from the sender `host` only
when the bridge signed it as the host's person's, in a direct conversation.
A reply the agent suggested is not signed so, tapped or typed: what needs the
owner is asked in the person's own words.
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
