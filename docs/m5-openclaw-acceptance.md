# M5 OpenClaw verification

This record distinguishes implemented contracts from live acceptance. [Issue #218](https://github.com/victorbonnet/enclos/issues/218) records the current base, stack heads and checks.
Linux live acceptance stays last on the new host; no Pi run is required.

## Agreed capability boundary

M5 ships complete native question text and trusted native credential-request
instructions. It does not advertise structured questions or manufacture a second
question tool. Rich question controls are tracked in
[#225](https://github.com/victorbonnet/enclos/issues/225).

Routines expose native inventory and supported full definitions read-only.
`options.operations=["get"]` hides unavailable controls. Conditional mutations,
complete agent-targeted creation and manual-run authority are tracked in
[#226](https://github.com/victorbonnet/enclos/issues/226). No read/compare followed
by an unconditional scheduler mutation substitutes for native revision checks.

Native approvals negotiate independent offered scopes and preserve OpenClaw's
persistence description. Once/Always/Deny does not invent Session. Structured
cards require the exact native request and current account, conversation and person.
Following ADR 0060, the channel reads the bridge's public key at startup.
It verifies each decision against its own card, the answer request id and action.
Decisions older than 60 seconds or more than five seconds ahead are refused.
The channel logs and refuses invalid signatures with `not_allowed` and denies the
pending native approval. The adapter tests cover this behavior. Live approvals
and consent receipts are still part of acceptance. Unsupported requests retain
native fallback.

The original live observations and counts below were recorded before this rebase,
using source commit `59941ad1`. They remain historical evidence. The stack now
includes the newer core and policy-request closure. Its deletion lifecycle is
explicitly adapter-selected, its listener selection retains namespace checks,
and its provider facts remain runtime-decoded. Fresh rebase verification is
recorded separately; previous green checks are not a claim about rewritten heads.

## Historical rebase verification (superseded)

These counts describe a superseded stack. See issue #218 for current results.
The complete rebased source passed **1,758 Rust tests**: 1,514 library, 78 CLI
unit, 102 CLI integration, 20 documentation, 38 protocol and six shared fixtures.
Clippy, formatting and dependency policy passed. One first-run fake-proxy
fixture met an unrelated older listener on port 41001; the unchanged suite
passed on retry and that process was left untouched.

The installed-SDK suite passed **67 tests**, the launchers **six**, and pinned
Hermes compatibility **102**, with one optional legacy-source skip. The deletion
fixture's port helper was then tightened and its focused real-listener test
passed again. Android #45/#46 passed APK/unit/lint with 102/103 tests, no new
warnings, and all remote checks on the new base.

A new binary from `529c7f131e8a99018db66c6a8546703f91f2cf27` exercised the
supported fixture-state schema upgrade (11 to 12), offline native agent
creation, managed startup and real core/native agent deletion. The exact Gateway
session and process identity survived deletion, and the disposable agent was
absent in both core and native state. Main/scout authentication, channel
configuration and settings were preserved. No model call, routine execution or
native approval decision was requested by this check.

The existing cron inventory retained two jobs. Its whole read-view digest also
contains volatile execution/presentation fields, so it is not evidence of
canonical before/after definition equality. No such equality is claimed by this
rebase probe; the earlier disabled-fixture routine evidence below remains tied
to its original run.

## Live macOS evidence, 2026-11-09

The disposable test used Seatbelt, an enclos-managed proxy and launchd services,
OpenClaw **2026.11.2** (`b556fdf`), private Node **24.22.1** and native Codex
**0.164.0**. The official local-prefix installer SHA-256 was
`2218bac9796a5da99f6be8e7cc838420e282aca7897bea80a8f40dab0f6bfc3d`.
Native ChatGPT subscription device login completed inside the disposable state.
No credential values or provider profile files form part of this record.

| Check | Observed result |
| --- | --- |
| Official installation | Production `runtime install openclaw` completed through a recorded confined session, using private runtime/Node paths and no native host service. |
| Native agents | Main/scout were discovered and adopted; a third disposable agent was created and removed through enclos. Native configuration, workspace/session paths and core metadata confirmed deletion. |
| Gateway authentication | Protected JSON file SecretRefs authenticated the managed local Gateway. Its secret value was absent from ordinary settings and service startup environment. |
| Managed lifecycle | Clean stop/restart reported no survivors for the test session; authenticated model use worked after restart. |
| Actual model | Production launcher returned exactly `M5_OK` in 14.23 seconds; native terminal receipt reported zero successful tool calls. |
| macOS certificate roots | Original native model failed with `UnknownIssuer`. The supported public CA bundle restored verified TLS; executable regression failed before the launcher fix and passed after. Explicit CA overrides remain honored. |
| Managed channel setup | After scoped cleanup of the earlier manual prototype, both agents configured through actual `runtime configure --channel app`. One linked package, separate token/state paths and exact native bindings were verified; no hand-written managed setup. |
| Actual app channel | Wrong token refused; main/scout `/help` replies correlated. Main returned exact `M5_CHANNEL_OK` through the final native channel. |
| Native read-only routines | Native inventory and unsupported heartbeat details behaved explicitly. A main-owned agent-turn fixture, disabled from creation with no delivery, returned its complete 51-byte prompt and daily interval, with `editable=false`. Scout excluded it and returned `not_found`. |

The prototype's earlier, narrower observations remain in
[its evidence record](../prototype/m5/README.md). Those observations do not become
broader claims merely because later implementation exists.

## Repeatable implementation checks

Run `just ci` from the stack tip with Rust and Node 24 or later. It checks the
workspace, dependency policy, Hermes plugin, OpenClaw launchers, emitted entry
point and channel tests. The channel uses only Node's standard library and public
OpenClaw SDK entry points; generated JavaScript ships with the Rust binary.

Native SDK tests additionally require the absolute path to an OpenClaw
package that matches the expected version:

```sh
ENCLOS_OPENCLAW_PACKAGE=/path/to/openclaw \
  node --test channels/openclaw/tests/*.test.js
```

Without this variable, native-package tests explicitly skip. Standard transport,
protocol, routing, files and authority tests still run. CI runs the native SDK
suite against both the tested release (2026.12.24) and retained minimum
(2026.11.5) in separate matrix legs on Linux and macOS. SDK tests exercise
selected interfaces. Source contracts cited for 2026.11.5 remain unverified for
later releases. See the loader fixture results below. Live Gateway loading
requires separate evidence.

To check OpenClaw 2026.12.10 with an explicit exact-version expectation:

```sh
ENCLOS_OPENCLAW_PACKAGE=/path/to/openclaw \
ENCLOS_OPENCLAW_EXPECTED_VERSION=2026.12.10 \
  node --test channels/openclaw/tests/*.test.js
```

The override must be a nonempty release version and must exactly match the
installed package. Without it, the expectation is the current `TESTED_OPENCLAW` (2026.12.24).
The exact match catches cases where the package under test differs from the
requested release. For a manual SDK run against the retained minimum, set
`ENCLOS_OPENCLAW_EXPECTED_VERSION=2026.11.5` and point
`ENCLOS_OPENCLAW_PACKAGE` at that release. The override applies only to tests.

### Historical OpenClaw 2026.12.24 checked-release record

On 2026-12-30, `org-runtime-check openclaw latest` passed
against OpenClaw 2026.12.24 on Linux with clean-main candidate
`cf7657ef05ade6583b1cab955a87fe919d648aec`: 230 total, 229 passed,
0 failed, 1 skipped (Darwin-only launcher test). The suites contained 176
channel, 31 launcher and 23 transfer tests.
The first clean-main log is
`~/org/runtimes/runs/openclaw-2026.12.24-cf7657ef05ad-20261230T063024Z/check.log`.
A second clean-main run also passed with the same totals; its log is
`~/org/runtimes/runs/openclaw-2026.12.24-cf7657ef05ad-20261230T063321Z/check.log`.
A separate 2026-12-30 precommit run against the version-update worktree
(`cf7657ef05ad+changes`) recorded the same suite totals and results. Its log is
`~/org/runtimes/runs/openclaw-2026.12.24-cf7657ef05ad+changes-20261230T075421Z/check.log`.
The latter worktree run began before the #734 commit; none of these runs proves the
exact #734 head `456bd314ef0d21e17586bbb920a765468a5bd3aa` or this documentation
commit.

The 2026-12-30 release comparison read the tagged changelog and inspected
OpenClaw v2026.12.23..v2026.12.24 (2,188 changed source/extension/package
paths; 4,675 total paths). A scoped review covered CLI/service installation,
plugin SDK exports, and loader/manifest surfaces, finding changes but not
establishing that all adapter contracts are unaffected. This was a targeted
source review, not exhaustive. No live `enclos-dev` installation/Gateway smoke
was run for 2026.12.24. Evidence: `~/org/reports/scheduled/runtimes/2026-12-30.md`.

### Historical OpenClaw 2026.12.21 checked-release record

On 2026-12-27, `org-runtime-check openclaw latest` passed
against OpenClaw 2026.12.21 on Linux with clean-main candidate
`39616a839a07a412ebc5018ab95429f4efca8a97`: 230 total, 229 passed,
0 failed, 1 skipped (Darwin-only launcher test). The suites contained 176
channel, 31 launcher and 23 transfer tests.
The log is
`~/org/runtimes/runs/openclaw-2026.12.21-39616a839a07-20261227T063053Z/check.log`.
The earlier branch check on 2026-12-26 used candidate
`6aea0083f024a810cbabd10efa1a1317012f9f1e` and recorded the same suite totals
and results. Its log is
`~/org/runtimes/runs/openclaw-2026.12.21-6aea0083f024-20261226T145118Z/check.log`.
Neither checker run exercised a live Gateway or tested the exact head of
#734 or this documentation revision.

A bounded live `enclos-dev` smoke on 2026-12-26 used PR #665 head
`ebda56e7ae49d93f747ccbe878eb7504a8f57fa2` with OpenClaw 2026.12.21. Plugin
load/activation passed and Gateway reached ready with zero load/register
failures. This smoke covered only the PR #665 head. It did not cover the
clean-main or earlier branch candidate above, or this documentation revision.
Installation used `npm install --ignore-scripts`. Full npm lifecycle installation
and live channel messaging were not tested. A non-bundled `before_prompt_build` hook
was blocked because conversation access was not declared; no override was
added. Node 24.16.0 carried an upstream security-patch warning.
Smoke report: `~/org/reports/t_69513e13/openclaw-665-runtime-smoke.md`.

On 2026-12-26, a separate `org-runtime-check` run with `--enclos <worktree>`
tested the same PR #665 head as the smoke against OpenClaw 2026.12.21.
It recorded 229 total, 228 passed, 0 failed, 1 skipped (Darwin-only launcher
test) across 175 channel, 31 launcher and 23 transfer tests. Log:
`~/org/runtimes/runs/openclaw-2026.12.21-ebda56e7ae49-20261226T073955Z/check.log`.

The 2026-12-27 release comparison read the 12.21 tag-pinned changelog and
inspected the v2026.12.13..v2026.12.21 range. It surfaced upcoming synchronous
SDK deprecations, with compatibility stated through 2026-12-31; these were
maintenance leads, not proven breaks in the enclos channel. This was a scoped
review, not exhaustive. Evidence: `~/org/reports/scheduled/runtimes/2026-12-27.md`.

### Historical OpenClaw 2026.12.13 checked-release record

On 2026-12-17, `org-runtime-check openclaw latest --enclos <worktree>` passed
against OpenClaw 2026.12.13 on Linux with enclos candidate
`41221dd88f01f670654e6e76794426b29595b128`, the head of
#555. Of 198 tests, 197
passed, none failed and one Darwin-only launcher test was skipped: 149/149
channel tests, 30 launcher tests and all 18 transfer tests passed. Local log:
`~/org/runtimes/runs/openclaw-2026.12.13-41221dd88f01-20261217T063951Z/check.log`.
Channel files changed after that candidate, so this result does not cover the
current channel code.

No scoped upstream comparison is recorded for 2026.12.13. Live VM installation,
service behavior, plugin loading and approvals remain unverified for this
release. Hosted CI and macOS results are separate from this Linux run.

### Historical OpenClaw 2026.12.12 checked-release record

On 2026-12-16, `org-runtime-check openclaw latest --enclos <worktree>` passed
against OpenClaw 2026.12.12 on Linux with enclos candidate
`b10f046db606b31d4c6aff4edd812dceaab9c2f7`. Of 198 tests, 197 passed, none
failed and one Darwin-only launcher test was skipped: 149/149 channel tests, 30
launcher tests and all 18 transfer tests passed. Local log:
`~/org/runtimes/runs/openclaw-2026.12.12-b10f046db606-20261216T070645Z/check.log`.
This checker run is not a live check.

The upstream comparison recorded in
#532 uses exact release tags:
`v2026.12.10` (`8b0a634486928a2d88520cac13863a00286a8ef0`) to `v2026.12.12`
(`6eeab6a9d44c6b6f671ac2514e32d4d0b3670ba2`). It reviewed plugin approval
timeout and evidence handling, trusted plugin gateway request validation and
completion ownership, channel lifecycle async-context binding, and CLI
approval-display semantics. It is a targeted contract review, not an exhaustive
audit of the tag range.

A separate live check on 2026-12-16 ran OpenClaw 2026.12.12 in a disposable
Ubuntu VM with enclos candidate `f4eceb632cff3db95604589e39e1f66599814f89`.
After allowing `nodejs.org` and `registry.npmjs.org`, installation, Gateway
start, stop and restart, and enclos plugin loading passed.
A message sent through the app channel received a reply, but that reply was
OpenClaw's "No model is configured" notice. A model-produced response and a
native approval remain unverified for 2026.12.12. Neither run covered macOS;
hosted CI results are separate.

### Historical OpenClaw 2026.12.10 checked-release record

On 2026-12-12, `org-runtime-check openclaw latest --enclos <worktree>` passed
against OpenClaw 2026.12.10 on Linux with enclos `f70f8b304d2f` plus the
tested-version changes. That checked candidate was
`b0be11b314234296501bfe62fd4a81ef7a05bcb3`. The source-comparison documentation
was added later in the delta at `b258dd94cd70a55ef43966d84ac740b9a91c1881`;
it was not present in the earlier candidate. Of 198 tests counted, 197 passed
and one Darwin-only launcher test was skipped. The channel suite passed 149/149
with the installed SDK, including native approval probes. The launcher suite
passed 30 tests and the transfer suite passed all 18.

The upstream comparison uses exact release tags: 2026.12.8
`8929f82b5bc613f89dfc9caf6cb853eb5671e18c`, 2026.12.9
`a7cfd28082cf62cee3c065ad3d3fc8059c92bae4`, and 2026.12.10
`8b0a634486928a2d88520cac13863a00286a8ef0` (from
`https://github.com/openclaw/openclaw.git`). I read the 2026.12.9 and
2026.12.10 release notes and reviewed the scoped implementation diff for
`src/infra/approval-native-runtime.ts`,
`src/infra/approval-native-route-coordinator.ts`,
`src/infra/approval-native-runtime-types.ts`,
`src/infra/approval-handler-runtime-types.ts`,
`src/config/command-owner-selectors.ts`,
`src/plugin-sdk/channel-config-helpers.ts`, Slack native approval delivery,
channel approver selectors, `scripts/install.sh`, daemon install/start lifecycle,
service documentation, and updater documentation. The overall tag range is
2,755 commits; this is a targeted contract review, not a claim to have audited
all intervening changes.

The Enclos plugin entry is `channels/openclaw/index.js`: it imports
`defineChannelPluginEntry` from `openclaw/plugin-sdk/channel-core`, and registers
the channel plugin. Discovery metadata is in
`channels/openclaw/openclaw.plugin.json` (plugin id, activation, schema and
channel configuration); packaging and extension entry-point metadata are in
`channels/openclaw/package.json`. Enclos ships these as an external plugin rather
than an OpenClaw bundled plugin.

Between the exact 12.8 commit `d62c5728597f6dd708ac856b25befb3f62b1fca1`
and 12.9 commit `1ffc7c24dd1d7def70742d88cb6137c91f8f2d39`, upstream changed
`src/plugins/loader-module-runtime.ts` and
`src/plugins/plugin-shared-module-loader.ts`. The loader diff adds asynchronous
preparation of bundled-plugin identity and generation artifacts; the shared
module loader consumes that prepared identity. This is specifically the
`origin === "bundled"` path. Enclos's package is installed as an external
extension, so this change is not evidence that Enclos executes that bundled
identity branch; it remains relevant context for the general discovery/loading
contract, but no external-plugin behavior change is established by this diff.
The same 12.8→12.9 range changes `src/plugins/manifest.ts` to normalize manifest
`providerNames`; Enclos's manifest declares a channel and no `providerNames`, so
that addition does not affect its present manifest. The entry-point SDK export
`defineChannelPluginEntry` remains available from `src/plugin-sdk/channel-core.ts`
at all three compared tags. No changes were found in the selected loader, shared
loader, manifest, channel-core entry helper or channel config helper paths in the
12.9→12.10 comparison. This scoped check does not exhaustively compare every
plugin discovery or SDK module.

The 12.9 approval change records a target as uncertain when Slack dispatch may
have reached the platform but its response is lost. The route coordinator then
avoids replaying the approval via a fallback, and treats a possibly delivered
origin as such; definitive pre-connect/rejection errors remain distinguishable.
The 12.9 selector helper adds account-qualified `commands.ownerAllowFrom`
resolution for channel approval handlers and exports it through
`plugin-sdk/channel-config-helpers`. The current channel SDK checks establish
that Enclos's imported symbols are available in 12.10; source inspection shows
these additions do not remove or rename the approval exports used by Enclos.
The 12.9 release notes also describe broad migration/setup/reliability changes,
including removed legacy compaction plugin exports; Enclos does not use those
surfaces in the checked approval contract.

For installation/service/lifecycle, 12.9 introduces staged macOS npm package
publication, additional `--verify`/readiness behavior, service-start repair after
replacement, and managed-service selection/runtime changes. The examined docs
and implementation describe installer readiness checking without activating a
stopped Linux service, and service start can repair a specific stopped macOS
LaunchAgent condition after confirming the old listener is gone. 12.10's release
notes describe a patch centered on Astra/provider behavior and persistent
reasoning; the compared `scripts/install.sh`, daemon install and service lifecycle
paths show no further change to the Enclos-used plugin SDK or approval contracts.
Minimum OpenClaw 2026.11.5 remains unchanged; no evidence in this scoped review
requires raising it.

Live VM installation, Gateway startup and plugin loading, service behavior,
live approvals and paired-app delivery remain unverified for 2026.12.10. Hosted
CI and macOS results are separate from this Linux run.

### Historical OpenClaw 2026.12.8 checked-release record

On 2026-12-11, the Linux runtime checker against OpenClaw 2026.12.8 and
enclos candidate `92efb8160bd6` recorded 150 channel tests passed with no
skips, 30 launcher tests passed with one Darwin-only skip, and 18 transfer
tests passed. Live VM installation, Gateway loading and service behavior
remained unverified for 2026.12.8.

### Historical OpenClaw 2026.12.7 compatibility check

On 2026-12-10, npm's `latest` tag resolved to OpenClaw 2026.12.7. The test target
was updated from 2026.12.6 to follow stable `latest` and resolve the exact-version
test guard mismatch. The [release notes](https://docs.openclaw.ai/releases/2026.12.7)
and [upstream tag comparison](https://github.com/openclaw/openclaw/compare/v2026.12.6...v2026.12.7)
were checked: the patch fixes Linux systemd user-service installation path and
symlink validation, shell installer upgrades with custom config paths in
`~/.openclaw/.env`, root global package updates reporting success without
confirmed Gateway startup (restore/restart attempted, migrations not rolled
back), and plugin SDK/loading issues. The SDK-loading fix covers static SDK
references in inventory chunks and staged desktop plugins; dynamic SDK imports
remain outside it. The upstream comparison covers
`docs/cli/gateway/service.md`, `docs/install/updating.md`, plugin approvals docs,
and the plugin prerelease workflow. It documents uninstall resolving the
manager-loaded systemd unit and package update waiting for `/startupz`, rolling
back the package on a failed start without undoing state migrations; no evidence
here shows an enclos-used SDK call contract changed. Minimum release, peer
dependency, and gateway minimum requirements remain unchanged.

`org-runtime-check openclaw latest --enclos <candidate>` passed against OpenClaw
2026.12.7 on a candidate based on enclos `9941ca03c745`: 199 tests, 198 passed
and 1 Darwin-only launcher test skipped. The channel suite passed 150/150 with
no skips; the native approval/SDK test files passed 32/32 with no skips. Linux
only; macOS/hosted CI and live Gateway loading remain separate verification.
The live VM runtime install stopped before OpenClaw was installed because the
Node 24.22.1 download returned HTTP 403, so Gateway/plugin loading and service
behavior remain unverified.

### Historical OpenClaw 2026.12.6 compatibility check

On 2026-12-09, npm's `latest` tag resolved to OpenClaw 2026.12.6. The test target
was updated from 2026.12.3 after the native SDK and approval test files aborted
at their exact-version guard before their assertions. The [release notes](https://docs.openclaw.ai/releases/2026.12.6)
and [upstream tag comparison](https://github.com/openclaw/openclaw/compare/v2026.12.3...v2026.12.6)
were checked; the comparison is broad, so this task addresses the guard mismatch
and does not claim a complete source audit or live Gateway compatibility.

`org-runtime-check openclaw latest --enclos <worktree>` passed against OpenClaw
2026.12.6 on a candidate based on enclos `0fba9f545462`: 199 tests, 198 passed
and 1 Darwin-only launcher test skipped.
The runtime runner included the channel SDK tests, launcher tests and transfer
tests. Separately, the required SDK runner passed 150/150 tests with the
2026.12.6 package and exact expectation; the native approval/SDK test files
passed 32/32 with no skips. Linux only; macOS/hosted CI and live Gateway loading
remain separate verification.

### Historical OpenClaw 2026.12.3 compatibility check

The focused source review covered selected changes between upstream tags
`v2026.12.2` and `v2026.12.3`.
[Release notes](https://github.com/openclaw/openclaw/releases/tag/v2026.12.3),
[tag comparison](https://github.com/openclaw/openclaw/compare/v2026.12.2...v2026.12.3).

- Plugin discovery, metadata scans and hook directory scans skip
  `.openclaw-install-` staging, rollback and backup trees. Explicit plugin paths
  follow a distinct path through discovery and remain unverified.
  (openclaw/openclaw#211376)
- The Linux installer uses a hidden `--stage-only` refresh for inactive managed
  Gateways so they stay stopped. It skips refresh when runtime state is unknown.
  Active managed Gateways follow a different refresh path. (openclaw/openclaw#211294)
- Doctor changes its compile-cache and respawn recommendations.
  (openclaw/openclaw#211091)
- OpenClaw changes how it handles approvals for concurrent duplicate Codex
  native MCP calls. The enclos app's approval decision path remains unverified.
  (openclaw/openclaw#211269)
- Cron filters empty active windows for recurring and one-shot deferred
  receivers. (openclaw/openclaw#211404)
- The Gateway changes plugin planning and hot reload when selected providers
  change. (openclaw/openclaw#211449)

The remainder of the 284-commit comparison was unreviewed. The disposable VM
smoke did not run. Live installer behavior, plugin loading and hot reload,
Gateway startup and shutdown, chat, approvals, cron, paired-phone behavior and
macOS/Seatbelt installation remain unverified. Hosted CI requires separate
results.

In a separate Linux run on 2026-12-05,
`org-runtime-check openclaw latest --enclos <worktree>` passed against OpenClaw
2026.12.3. The run record identifies enclos candidate `d6a98d8a8ffa` in the
run directory name. The log records the check output. Of 171 tests, 170 passed:
122 channel tests (including the native SDK assertions), 30 launcher tests and
18 transfer tests. The one skip was a Darwin-only launcher test.

### Historical OpenClaw 2026.12.2 compatibility check

On 2026-12-04, npm's `latest` tag resolved to 2026.12.2. The source check
covered the installer refresh and channel reload changes between upstream
`v2026.12.1` (`6a27c358fd6c`) and `v2026.12.2` (`8c9b2cb02e83`).
[npm package](https://www.npmjs.com/package/openclaw/v/2026.12.2),
[release notes](https://github.com/openclaw/openclaw/releases/tag/v2026.12.2),
[tag comparison](https://github.com/openclaw/openclaw/compare/v2026.12.1...v2026.12.2).

- In the tagged `scripts/install-cli.sh`, the installer forwards the recorded
  port to `gateway install --force` when refreshing a loaded Gateway service
  it owns and the status reports the port source as `service args`. enclos
  fetches the installer as served and passes its own port to `gateway run`.
  The tagged change establishes the upstream service-refresh behavior.
  [Installer change](https://github.com/openclaw/openclaw/commit/c62ebea79321b5328e64c1eae791722564e07b75).
- After publishing the replacement plugin registry, the Gateway starts
  affected channels concurrently and waits for their starts to settle.
  `server-channel-start-fence.ts` reserves each affected channel before
  account enumeration, then tracks pending starts by account.
  `server-channels.ts` defers health-monitor and crash-loop recovery for
  accounts still owned by the reload, so a disconnected account can recover
  once its own start settles while another account is still starting.
  [Reload change](https://github.com/openclaw/openclaw/commit/b736db4b48920570b369b340890a70939b465a55).

The remainder of the upstream comparison remains unverified. The 16 SDK
entry files were not compared for this tag range. Live installer behavior,
Gateway loading and replacement, and reconnect with the shipped channel
remain to be verified for this release.

On Linux x86_64 with Node 24.22.3, `node --test channels/openclaw/tests/*.test.js`
ran against both SDK packages on the uncommitted candidate based on enclos
merge `01d7b08f`, later committed as `c839167b`. The 2026.12.2 run used the
default version expectation. The 2026.11.5 run used the explicit minimum
override.

| OpenClaw target | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| 2026.12.2 | 122 | 0 | 0 |
| 2026.11.5 | 122 | 0 | 0 |

These runs exercise selected native SDK interfaces and check both shipped
build metadata fields. The launcher and helper fixture suite passed 30
tests with one Darwin-only skip. The loader fixture below applies to the
earlier build metadata.

### Historical OpenClaw 2026.12.1 compatibility check

On 2026-12-02, npm's `latest` tag resolved to 2026.12.1. The source check
compared selected files at upstream tags `v2026.11.13` (`4325eea797d9`) and
`v2026.12.1` (`6a27c358fd6c`). The source check leaves the
`v2026.11.12` to `v2026.11.13` interval unverified. The last previously
checked release was 2026.11.12. [npm package](https://www.npmjs.com/package/openclaw/v/2026.12.1),
[release notes](https://github.com/openclaw/openclaw/releases/tag/v2026.12.1),
[tag comparison](https://github.com/openclaw/openclaw/compare/v2026.11.13...v2026.12.1).

- The 16 SDK entries used by the enclos channel, runtime helpers and native
  round-trip probe were compared byte-for-byte under `src/plugin-sdk/`.
  Eleven were identical: `approval-delivery-runtime.ts`,
  `approval-gateway-runtime.ts`, `approval-handler-runtime.ts`,
  `channel-core.ts`, `channel-runtime-context.ts`, `config-mutation.ts`,
  `media-local-roots.ts`, `models-provider-runtime.ts`,
  `plugin-state-store-runtime.ts`, `secret-input-runtime.ts`, and
  `web-media.ts`. Five differed: `agent-runtime.ts`, `gateway-runtime.ts`,
  `interactive-runtime.ts`, `native-command-registry.ts`, and `provider-auth.ts`.
  This comparison covers the entry files. Changes in their transitive
  implementations and the rest of the upstream tag range remain unverified.
- Of three additional SDK entries used by tests, `channel-inbound.ts` and
  `routing.ts` were byte-identical. `session-store-runtime.ts` moved
  `withSessionEntriesAsync` and its types to a separate module and re-exported
  them. The routing implementations in
  `src/routing/resolve-route.ts` and `src/routing/session-key.ts` and the
  presentation fallback in `src/channels/plugins/outbound/presentation-delivery.ts`
  were also byte-identical.
- The Gateway account scheduler now wraps callbacks in
  `runOutsideAsyncWorkScope` so transports can continue to dispatch inbound
  turns after their job settles. Pending-input settlement has a branch that
  relinquishes accepted, unconsumed input on restart or transient failure.
  These changes are in `src/gateway/server-channel-account-lifetime.ts` and
  `src/sessions/user-turn-transcript-processing.ts` respectively.
- The plugin loader export surface added an async-load availability check,
  and manifest parsing added validation for an optional `memoryBackends`
  field. The enclos manifest does not declare that field.

On 2026-12-02, the uncommitted candidate atop enclos merge `28fc0f5b` ran
`node --test channels/openclaw/tests/*.test.js` on Linux x86_64 with
Node 24.22.3. Each run pointed `ENCLOS_OPENCLAW_PACKAGE` at the local npm
package and set `ENCLOS_OPENCLAW_EXPECTED_VERSION` to its exact release.

| OpenClaw target | Passed | Failed | Skipped |
| --- | ---: | ---: | ---: |
| 2026.12.1 | 122 | 0 | 0 |
| 2026.11.5 | 122 | 0 | 0 |

The probes cover direct SDK registration, distinct session keys, approval
context registration, media, presentation fallback, and native dispatch with
fixture inputs. The suite also checks both shipped build metadata fields
against the tested release. At the time of this 2026.12.1 run, CI installed
only the tested release.

A separate earlier 2026.12.1 runtime check on `28fc0f5b20fa+changes`
recorded 169 passed and one macOS-only skip across 170 tests. It ran the
generated-entry consistency check, channel suite (121 passed), launcher
and helper suite (30 passed, one skipped), and transfer suite (18 passed).
The log identifies a dirty tree and does not establish exact candidate
contents. The focused 2026.11.5 run did not include launcher, helper, or
transfer tests. Packed-entry imports remain unverified.

On Linux x86_64 with Node 24.22.3, the upstream async loader in both local
npm packages loaded a byte-for-byte copy of the 16 plugin files embedded by
the enclos adapter, with both build metadata fields set to 2026.12.1. The
config-path fixture used a synthetic account with activation and caching
disabled. Both runs reported `status: "loaded"` and `origin: "config"`,
registered the `enclos` channel, emitted no diagnostics, and exited zero.
Live Gateway startup and plugin loading, installer behavior, reconnect and
restart, live approvals, restore, paired-phone checks, Seatbelt socket
reachability, and real model or scheduled output remained unverified for
that candidate.

## Historical combined-stack checks (superseded)

These counts record an earlier version of the combined stack. The current
PR heads and their GitHub Actions results are recorded in issue #218.

That version passed **1,564 Rust tests**: 1,331 library, 67 CLI-unit,
100 CLI-integration, 24 documentation, 36 protocol and six shared fixtures.
Workspace Clippy, formatting and `cargo deny` passed. Destructive runner-only
host-service/member probes were not enabled on this Mac.

The OpenClaw suite at that point passed **67 tests with zero skips** against the installed
SDK; six launcher/owner-helper tests also passed. Hermes Python 3.13 verification
ran 103 cases: **102 passed, one optional legacy-source skip**. This includes
18 native routine, 14 native question and eight native approval checks, plus all
six exact-interruption cases (three fixtures and three using the pinned real
public helper). The pinned checkout was completed with its tracked cron source;
no dependency installation or native provider/service call was needed.

Android companions [#45](https://github.com/victorbonnet/enclos-app/pull/45) and
[#46](https://github.com/victorbonnet/enclos-app/pull/46) passed offline debug APK
builds, 95/96 unit tests and lint with no new warnings, and all remote CI checks.
The FFI encryption boundary transports opaque JSON bytes; no native ABI or
pinned-core update was required for these optional protocol fields.

One Ubuntu 26.04 CI run hit an occupied proxy test port; neighboring stack runs
passed. The newly added encrypted-sync fixture now uses the existing allocator
that excludes proxy ports. The exact occupant was not captured, so this is a
confirmed fixture-invariant correction rather than proof of the collision's
origin. A focused encrypted connection test passed after the change.

## Remaining live acceptance

Use [the operator guide](openclaw.md), the existing [manual test](manual-e2e.md)
and [M5's acceptance gates](m5-openclaw.md#acceptance-gates). Keep every result
attached to its actual tested version and environment.

- [ ] Two independently installed OpenClaw sandboxes, two agents each, alongside
  a functioning Hermes sandbox; separate state, ports and native defaults.
- [ ] Distinct Telegram bots, allowed-person delivery and unlisted-person refusal;
  missing/rotated secret references and no credential disclosure in audit/logs.
- [ ] Paired Android direct/Home/group flows: continuation, names/photos, read
  state, archives, files/static HTML, commands, typing/tool events and titles.
- [ ] Exact cancellation and policy requests on the real phone, including stale
  controls, reconnects, another conversation and a later run.
- [x] Live native read-only inventory/details, unsupported heartbeat refusal and
  exact foreign-agent exclusion through the managed channel.
- [ ] Routine display on the phone, unsupported schedule handling and scheduled
  delivery while the phone/bridge is away and after restart.
- [ ] Native approval cards, actual offered scopes, two-device races, external
  settlement, expiry/restart and older-peer complete fallback; question text.
- [ ] Dashboard handoff, status/doctor/logs, proxy allow/deny, audit verification
  and restart/reload/member cleanup within documented lifecycle guarantees.
- [ ] New Linux host: real bubblewrap/systemd, secret store, relay/socket/proxy,
  dashboard/auth and configured lingering across logout/reboot. Run dangerous
  escape/member probes only in disposable CI/VMs.

Until these gates pass, report **macOS acceptance incomplete; Linux pending**.
Do not close M5 based on source tests, installation or one successful model call.
