# OpenClaw enclos channel

One channel package runs inside a sandbox's OpenClaw gateway. Each configured
account belongs to an agent and listens on that agent's Unix socket. The host's
bridge dials in and presents the agent's token; the sandbox gains no outbound
route to the host. Text and unsolicited output are baseline. Typing, native
command discovery, exact tool events and sandbox policy requests are negotiated
only when their native adapters/hooks have been registered.

CI runs the native SDK tests on Linux and macOS with **OpenClaw 2026.12.13**
(tested) and **OpenClaw 2026.11.5** (minimum). The channel requires the minimum
release or newer and checks the native interfaces at account startup.
Source observations cited for 2026.11.5 remain unverified for later releases.
The SDK is experimental.
The installer-as-served policy still applies.
There are no runtime dependencies besides Node's standard library and the host's
public `openclaw/plugin-sdk` entry points.

## Configuration

enclos writes the package and native settings, then enables the channel last:

```json
{
  "plugins": {
    "load": { "paths": ["/sandbox/home/.enclos-openclaw"] },
    "entries": { "enclos": { "enabled": true } }
  },
  "channels": {
    "enclos": {
      "enabled": true,
      "accounts": {
        "main": {
          "enabled": true,
          "agentId": "main",
          "socket": "/sandbox/home/.enclos-app/main/channel.sock",
          "tokenFile": "/protected/sandbox/secrets/main.env",
          "home": "home.lab.main"
        }
      }
    }
  },
  "bindings": [{ "agentId": "main", "match": { "channel": "enclos", "accountId": "main" } }]
}
```

Use the actual paths enclos supplies. The token file is the host-owned protected
**JSON** secret file, despite the legacy `.env` filename. It contains
`MOBILE_APP_TOKEN`; no value is copied into channel settings, argv or persistent
channel state. Reads require a private single-link regular file and reject a
symlink. Token rotation closes a connection using the old value at its next
message. Multiple accounts require explicit account selection; they do not
silently choose an agent.

`stateDir` optionally selects a sandbox-local folder; otherwise it is
`openclaw-state/` beside the socket. The socket and its folder are private.
An occupied socket is probed before stale-socket removal; a live listener or
non-socket is refused. Shutdown removes only the socket created by that account.

## Native dispatch and delivery

The public account lifecycle supplies `channelRuntime`. Inbound uses that exact
runtime's ingress resolver, context builder and dispatcher. An explicit native
account binding must select the configured agent. A stable digest of person and
conversation becomes the peer under `per-account-channel-peer`; distinct direct
conversations and bridge group members never collapse into the native main
session. Home has its own deterministic account/agent/conversation route even
before a person first speaks there. Its first authenticated inbound message binds
the owner without replacing that native session or inventing a human identity
for earlier output. The exact ingress result is passed to the native context builder.
The native sender is the person, except for a message the bridge signed as the
host's person's in a direct conversation (`host-messages.js`, ADR 0077): checked
on receipt with the account's `bridgeKey`, it comes from `host`, the sender that
`commands.ownerAllowFrom` names as `enclos:host`, so OpenClaw gives that turn its
owner-only tools. The display name stays the person's, the session stays the
person's, and an unsigned message whose person is `host` or `enclos:host` is
refused before it binds a route.
Bridge groups remain direct per-member contexts; OpenClaw's broadcast coordinator
is not enabled for them. Account authority is rechecked after asynchronous
preparation and before dispatch/delivery.

Outbound messages are atomically persisted and synced before a native send
returns. They keep their ids and ordering across reconnect/restart until bridge
acknowledgement. Native scheduled/proactive sends use the same outbound adapter;
`home` selects the bridge-owned Home. The bridge still owns conversation history,
names, photos, read state and archives.

Ingress ids are persisted before native dispatch. Repeated ids with the same
content share active work or acknowledge a completed delivery; reuse with other
content is refused. A crash or error after dispatch begins leaves an uncertain
receipt. It is **not replayed automatically**: the bridge receives
`agent_unavailable`, and the person must refresh before intentionally sending a
new message. The plugin does not claim an atomic transaction with OpenClaw's
native execution. Its acknowledgement follows native dispatcher settlement.
State is bounded: 1,000 unacknowledged replies, 10,000 ingress receipts, 4,096
conversation routes and 16 MiB total. A full registry refuses new work rather
than deleting deduplication evidence. A corrupted state file refuses startup.

Typing follows the native dispatcher and is cleared on settlement/error. The
command catalog comes from the installed public native registry. Tool events
retain native call ids and session attribution and disclose no raw tool arguments;
observation never changes a native guard or result. Absolute `read`/`write`/`edit`
permission failures may request that exact path, while `enclos_request_access`
requests an explicit typed scope through a V2 invocation guard. No shell text is
parsed. Requests grant nothing. Bounded, persisted `policy.context` is added to
matching future native prompts; the bridge retains approval authority.

The native scoped media loader reads permitted local files, preserving native
local-root/reader policy. Remote output URLs are not fetched automatically. Files
are copied into the existing media folder with opaque names before a reply is
queued; HTML is an ordinary `text/html` attachment whose bytes are preserved.
A person's files are not taken yet: the channel names no `incoming_files`, so
the bridge keeps such a message waiting, and a `message.in` that carries files
is refused as `unsupported`. An agent sends at most ten files and 25 MiB total
per message.
The prompt explains markdown, files and the app's static HTML behavior. The app
continues to own rendering and blocking scripts/network assets in artefacts.

A spoken turn (`voice.js`, ADR 0085, proposed) is heard and answered by OpenClaw.
The channel names `voice` only to a bridge that names it, and only when the
runtime has both `mediaUnderstanding.transcribeAudioFile` and `tts.textToSpeech`
and the media folder is available; otherwise a spoken `message.in` is refused as
`unsupported`. The voice clip is the only file a person sends that this channel
takes: its `message.part`s are written to
`incoming/<account>/<random>/turn.wav` beside the socket (mode 0600, made new,
through no link), a part that is not the next one refuses the message as
`bad_message`, a connection that ends first drops the partial clip, and the clip
is removed once it was transcribed or refused, and on start. The transcript,
trimmed and cut to 4,000 characters, is reported in `message.heard` and then
dispatched exactly as a typed message with that text, with
`sourceModality: 'voice'`, no media facts and never the owner sender: a signature
on a spoken turn is ignored. `before_prompt_build` prepends the instruction to
answer for the ear to that turn only. The final reply is synthesized and sent as
one `message.out` with `spoken` and one audio attachment; audio OpenClaw made
itself for the reply (auto-TTS) is marked `spoken` instead of being synthesized
again, and a reply that cannot be synthesized, or has other files, is sent as
its text.

Native question presentations retain the complete public text fallback, including
batches and multiple selections. Credential requests retain their native trusted
Control UI guidance. No structured question capability is advertised; see
[the tested native question boundary](NATIVE_QUESTIONS.md) for the supported
subset and the public APIs needed for richer controls.

Native titles come from the public session metadata getter and keyed native
session invalidations. Human rename/clear uses the public prepared metadata patch
with an exact account/route authority fence and preserves native activity time.
It changes the native display title, whose values may repeat; native addressable
labels keep their separate meaning and validation. Renaming a conversation before
it has a native session keeps the name in the bridge without creating a session.

Routines use the public Gateway service's lifecycle-scoped `getCron()` facade.
Only explicitly agent-owned jobs enter its bounded inventory; supported full
definitions are read-only. `options.operations=["get"]` hides creation and
mutation controls. Native unknown fields and external destinations are never
rewritten. Unsupported native schedules or incomplete definitions report
`unsupported`. The public facade does not provide atomic definition
preconditions for changes/removal/manual runs or complete agent-targeted
creation, so all writes are refused before scheduler access. See the
[source evidence](../../docs/research/openclaw-routines.md).
Read-only inventory/details are M5's agreed scope; mutation parity is tracked
in [enclos#226](https://github.com/victorbonnet/enclos/issues/226).

For [scheduled text reports](../../docs/protocol.md#a-routines-result), the
channel matches the outbound source session `agent:<agent>:cron:<job>:run:<session>`
to a finished `cron_changed` event. OpenClaw emits this after the send returns,
so the durable outbox accepts the message immediately. Only its bridge write
waits for the outcome, for up to three seconds. A timeout or restart preserves
normal alerts. Runtime versions and routes without a unique matching run also
keep normal alerts. The channel does not synthesize missing failure notices.

Typed `turn.abort` targets the original incoming message id. Each ingress owns
the public native run abort signal; a queued target, a repeated stop, and a stale
stop never select another run by its session. Account stop also aborts its owned
signals. The acknowledgement accepts cancellation without claiming cleanup has
drained. [Native cancellation evidence](NATIVE_CANCELLATION.md) records the exact
public dispatch test and Hermes compatibility boundary.

Usage (`usage.js`, [protocol](../../docs/protocol.md#usage)) comes from the
native `llm_output` hook, which OpenClaw lets a plugin outside its bundle
register only with `plugins.entries.enclos.hooks.allowConversationAccess`,
already set for `before_prompt_build`. As read in 2026.11.5's source (no
running gateway has shown it yet, design §14), it fires once per attempt of a
run of OpenClaw's own agent loop, with the tokens of all the attempt's calls summed (`input` uncached,
`cacheRead`, `cacheWrite`, `output`; no reasoning count apart from output) and
no count of them, so the plugin counts the run's calls since its last report
and sends one report of that many calls: those `model_call_ended` says
completed, and those `model_call_started` named that have not ended yet, whose
end it then ignores, since OpenClaw runs both hooks through a bounded
background queue and an end can come after the report, or never. A run
through a CLI backend or another harness fires neither, so its report counts
as one call. A call in an app
conversation, matched by its native session key to the turn or to the saved
conversation route (or Home's, which it works out without saving one), goes as `usage`; a call in an app conversation's native
chat it cannot match to its conversation is not sent. Any other call of a connected agent (a routine, another channel) goes as
`usage.agent` on that agent's connection, with its source (`cron`,
`heartbeat`, or the channel). Each needs the bridge's matching hello
capability; the plugin names `usage` and `agent_usage` when OpenClaw takes
plugin hooks and `allowConversationAccess` is set, which it reads in its
settings: without it, OpenClaw would drop `llm_output`, so the plugin
registers none of its hooks and logs why once. A failure in a hook, or an app call
it cannot match, is logged by its kind the first time. The model provider is OpenClaw's provider id (`anthropic`,
`openai`). Observing a call never changes it or fails the turn. Titles and
other utility completions do not fire the hook in that source, nor do
incognito native chats, so they are not counted.

Structured questions remain separate work.
Unsupported controls return `unsupported`.
Structured native
control modules can gate live sends and durable replay with `canDeliver`; the
retained bridge hello excludes its token.

## Native exec approvals

`native-approvals.js` registers the public channel approval capability and the
account's `approval.native` runtime context. OpenClaw owns pending discovery,
native replay, expiration and resolution. The module never reads native approval
storage, opens an administrator client, dispatches general gateway methods or
executes commands. Channel integration supplies the current account guard and
the native session key derived from the persisted conversation route.

A structured card requires an exact local `gateway` or `sandbox` exec request:
agent, account, source channel, conversation, person and native session must
match. Remote `node` requests, unknown Home owners, thread routes and other
approval kinds stay on OpenClaw's native approval surface. The native view's
complete display command, warnings, metadata and offered actions are preserved.
OpenClaw normally offers Once/Always/Deny; its `ask: always` policy offers
Once/Deny. Session is never fabricated. Always describes OpenClaw's native
executable/argument allowlist policy, rather than an exact-command or session
grant invented by enclos.

The bridge must negotiate both `runtime_approvals` and
`runtime_approval_scopes`; the host separately checks the app's opt-in. Live
structured sends and durable replay are gated. Older bridges get bounded literal
text with the complete command, all actions and native instructions. Oversized
or unrepresentable views receive the same complete fallback without an app
answer binding. Native instructions refer to OpenClaw's approval surface; an
unbound `/approve` message through enclos is not authorized by this module.

An app answer records its control id and content hash before requesting the
public canonical resolver. Native reviewer authorization is restricted to that
live exact attempt. Only `applied: true` with the same request id, creation and
expiration, complete display command, chosen decision and terminal status emits
`answered` with that control id. Consent does not mean execution succeeded.
External decisions emit neutral `resolved`, without an action or receipt.
The exact requesting bridge peer and token are checked again by the native
commit authorizer and after resolution. Revocation before commit denies the
decision. If the native decision was already confirmed when receipt authority
is lost, private evidence is retained and reconciliation shows only its neutral
terminal state; the successor connection does not receive an answer receipt.
Timeouts and ambiguous failures expire the app's control lease and retain the
uncertain receipt; they never retry a native decision. Reconnect reuses current
bindings. Restart expires old cards; only a fresh native pending callback creates
a new binding with a new app id, so old buttons cannot acquire new authority.

The private shared channel state retains at most 128 cards and 256 decision
receipts. It preserves conflict hashes, including pending/uncertain evidence.
At capacity, new structured work is refused with complete native fallback and
an explicit reason; generating that fallback grants nothing. There is no
automatic retention migration or evidence deletion. Use OpenClaw's native
approval surface until a future safe retirement policy is implemented. Corrupt
approval state refuses activation rather than discarding receipts.

## Validation

```sh
node channels/openclaw/scripts/build.mjs --check
node --test channels/openclaw/tests/*.test.js
ENCLOS_OPENCLAW_PACKAGE=/path/to/installed/openclaw node --test channels/openclaw/tests/native-sdk.test.js channels/openclaw/tests/native-approvals.test.js
```

The build uses Node's type stripper to emit `index.js` from `index.ts`; the emitted
JavaScript ships with enclos. No TypeScript compiler or upstream development
dependencies are installed. The transport tests use disposable Unix sockets and
fake secrets, and read the Rust/Hermes wire fixtures. Set `ENCLOS_OPENCLAW_PACKAGE`
to the installed OpenClaw package directory to enable the native SDK probes.
The installed version must match `TESTED_OPENCLAW` by default. To probe another
supported release, set `ENCLOS_OPENCLAW_EXPECTED_VERSION` to its exact version.
The native SDK tests fail if that variable is set without `ENCLOS_OPENCLAW_PACKAGE`
or if the installed version differs from the expected version. With both variables
unset, the native SDK probes are skipped.
The approval test harness uses public SDK lifecycle calls and an in-memory
canonical resolver transport: it verifies native action sets, exact reviewer
parameters and receipts without starting a gateway client or executing a command.
The SDK tests exercise selected interfaces directly. A separate historical
loader fixture registered the channel built with 2026.12.1 metadata on
OpenClaw 2026.11.5 and 2026.12.1. The current 2026.12.13 metadata is outside
that fixture's coverage. Live Gateway loading, Seatbelt socket reachability,
and real model or scheduled output require separate verification. See
`prototype/m5/` for historical live observations.

The channel keeps the latest 10,000 inbound receipts per account and preserves
in-flight receipts until dispatch finishes. It retains up to 4,096 conversation
routes, keeping Home and routes with pending delivery. A new inbound message
reestablishes an evicted route with the same native chat for that person.

## Answering activity

The channel advertises `activity` and publishes `agent.activity` only when the
bridge also negotiated it. It reports authenticated enclos ingresses while
awaiting native dispatch and delivery settlement. Concurrent ingresses are
tracked separately, including ones in the same conversation; a typing idle
callback or cancellation acknowledgement does not claim native cleanup ended.
Each message is the current bounded snapshot (at most 16 conversations), sent
again after every hello. Idle has an empty list and `since: 0`. These transient
frames never enter the durable outbox, and account shutdown revokes reporting.

This covers answering through this channel. It does not report CLI work,
scheduled runs or native background tasks, and native deferred ingress is not
a complete Gateway run inventory. `tasks` and `held_tasks` remain unavailable.

Native message targets require the calling agent's identity. OpenClaw's target
resolver can inherit that identity during an enclos dispatch. A target lookup
with no authenticated dispatch or caller identity returns no enclos route.
