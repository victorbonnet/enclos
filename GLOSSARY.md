# enclos

enclos creates sandboxes, installs agent runtimes in them and runs agents there, and keeps a state and an audit log of every command that changes them. It manages only the sandboxes it creates.

## Language

**Host**:
A computer where the enclos CLI runs and keeps its state. Each host is managed locally, by running enclos on it.
_Avoid_: machine, node, server

**Host assistant**:
An AI assistant the user runs on the host, outside any sandbox, such as Claude Code or Codex. It operates enclos through the CLI, as the user would.
_Avoid_: agent (an agent lives in a sandbox), operator agent

**enclos plugin**:
What teaches a host assistant what enclos is and every command it has. It runs nothing itself: the host assistant runs the CLI.
_Avoid_: channel plugin, skill (a part of it)

**Sandbox**:
A named, persistent isolated space created by enclos, with its own backend, policy, home folder and lifecycle state. The sandbox is the permission boundary.
_Avoid_: container, jail, environment, enclosure

**Sandbox home**:
The folder that is a sandbox's own home, where its runtime and agents keep their files, and which the sandbox writes by default.

**Backend**:
The isolation technology a sandbox is built on, such as Seatbelt or bubblewrap.
_Avoid_: driver, provider, engine

**Degraded control**:
A control of a backend that depends on the host, such as Landlock or the memory controller, which the backend runs without where the host lacks it, saying what is not enforced, the risk and the fix.
_Avoid_: missing feature, fallback mode

**Policy**:
What a sandbox may do with files, programs, network, resources and secrets. Built on a template, and stored as policy snapshots.
_Avoid_: rules, permissions, config

**Grant**:
One thing a policy gives a sandbox, or one agent of it: a destination, a path or a secret.
_Avoid_: permission, scope (a session's systemd unit)

**Policy request**:
A proposed grant of access for a sandbox, such as one destination or one writable path, which the host's person may approve, deny or close without a new decision. Approving it changes the sandbox's policy for all of its agents; closing puts it aside without accepting or rejecting it.
_Avoid_: tool approval or command approval (a runtime approval is a runtime's own decision), scope (a session's systemd unit)

**Runtime approval**:
A runtime's request for a person's decision before an operation continues, with the operation and the consents it allows, such as once, for the session or always, supplied by that runtime. It changes no sandbox policy.
_Avoid_: policy request, question (a request for information), command approval

**Command confirmation**:
A runtime's request that a person confirm a command they gave it before it runs, such as Hermes's before `/new` drops what the agent holds of a conversation. It grants the agent nothing and changes no access, so it is not a runtime approval; the app shows it the way it shows a question.
_Avoid_: runtime approval (an operation of the agent's), slash confirm

**Signed decision**:
A person's decision on a runtime approval as the bridge passes it to the agent's channel plugin, signed with a key no sandbox reads, which the plugin acts on alone.
_Avoid_: approval token, typed approval

**Compiled policy**:
A backend's own file generated from a policy snapshot, such as a Seatbelt `.sb` file, which the backend applies to a session.
_Avoid_: profile, sandbox profile, rules file

**Baseline**:
What a compiled policy does with every operation no rule of it names: refuse it (deny by default) or allow it (allow by default). On Seatbelt, `(deny default)` or `(allow default)`.
_Avoid_: default policy, fallback

**Comparison baseline**:
The `(allow default)` baseline, compiled only to compare against deny by default.

**Policy snapshot**:
One immutable, fully resolved version of a sandbox's policy, identified by its content hash and recording the inputs it was resolved from.
_Avoid_: revision, policy file

**Network mode**:
Which destinations a sandbox may reach: `public`, any public address on the web ports (or on every port, when its policy says so) as well as what its policy lists, or `allowlist`, only what its policy lists.
_Avoid_: open mode, internet access

**Proxy**:
The process, one for each sandbox and outside it, through which alone the sandbox reaches the network. It applies the policy's network mode and records each connection it decides on.

**Network log**:
The record of each connection a sandbox's proxy allowed or refused.

**Active policy**:
The policy snapshot every new session in a sandbox starts under.
_Avoid_: current policy, live policy

**Pending policy**:
A policy snapshot saved for a sandbox because the user declined the restart it needs. It applies to nothing until the user applies it.
_Avoid_: draft, staged policy

**Template**:
A reusable policy that a sandbox's policy extends, such as `minimal`, `assistant` or `autonomous`.
_Avoid_: preset, base policy

**Runtime**:
The software installed in a sandbox to run its agents, such as Hermes, OpenClaw, Claude Code or Codex. A sandbox holds at most one runtime.
_Avoid_: agent (for the software), platform, program

**Runtime adapter**:
The part of enclos that knows one runtime: how to install it, which services it declares and how its agents map onto enclos's.

**Agent**:
A named identity of the sandbox's runtime, with its own configuration, memory, skills, native chats and channels. It shares the sandbox's runtime, policy, proxy and secrets, and may be granted secrets of its own, such as its bot's token. It is not a process and not a permission boundary: the runtime adapter decides how many processes run it, and the sandbox is the boundary. A runtime may have a built-in agent; a runtime without several agents has only its built-in one.
_Avoid_: profile (Hermes's word for it), instance, persona, bot (for an agent)

**Built-in agent**:
The agent a runtime always has once it is installed in a sandbox, such as Hermes's `default`. It exists as long as the runtime, and is not one enclos creates or removes.
_Avoid_: main agent, root profile, default profile

**Runtime default target**:
The agent a runtime selects when a person omits the agent name. The selection can name a built-in agent or an ordinary agent.
_Avoid_: built-in agent (for the selection)

**Removed agent**:
An agent that enclos has confirmed is gone from its host, with no runtime identity or data left, as after its sandbox was removed with its folder. The person's conversations with it remain until they are deleted.
_Avoid_: deleted agent, orphan agent

**Agent display name**:
The human-readable name shown for an agent, shared by the people who can reach it and independent of the identifier used to address it.
_Avoid_: nickname, alias, profile name

**Untracked agent**:
An agent the runtime has in a sandbox that enclos has no record of, usually made inside the sandbox with the runtime's own commands. It becomes a tracked agent when added.
_Avoid_: orphan, rogue agent, unknown agent

**Export**:
A portable copy of an agent's runtime data, credentials, presentation and direct conversation history that can be imported on another host or in another sandbox, independent of the host's identities and sandbox policy.
_Avoid_: backup, bundle, snapshot (a policy's word)

**Runtime export**:
A runtime-specific portable representation of an agent's data, including its runtime-held logins.
_Avoid_: backup, bundle, snapshot (a policy's word)

**Session**:
A single use of a sandbox from start to end: an interactive `connect`, an `exec`, or a service, with every process it starts. A session records the policy snapshot it started under.
_Avoid_: run, job, instance

**Gone session**:
A session whose end is not recorded though none of its members runs any more, because nothing was left to record it, as after a crash or a restart of the Mac.
_Avoid_: stale session, zombie session

**Update track**:
Which builds of enclos a host is offered: Release or Dev. A host follows one, for all its sandboxes; it says nothing of their runtimes' versions.
_Avoid_: channel, release channel (a channel is a messaging service)

**Dev build**:
A build of enclos published from a commit of `main` that passed CI, between releases.
_Avoid_: nightly, canary (a runtime's word), prerelease (a release's own candidate)

**Build number**:
A build's place in the history of `main`, by which a release and a Dev build are compared.
_Avoid_: version (a release's)

**Pause**:
A record on the host that the runtime services of all its sandboxes, or of named ones, were stopped by the user, and what is needed to start them again. A pause is not a lifecycle state of a sandbox, and it does not touch a sandbox's home, policy or secrets.
_Avoid_: freeze, suspend, hibernate

**Resume**:
Starting again what a pause stopped, as the pause recorded it. A sandbox that was already stopped when the pause ran stays stopped.
_Avoid_: unpause, wake

**Pause member**:
A sandbox a pause names. It is paused when the pause stopped its runtime service, and covered but not paused when it had none to stop.
_Avoid_: paused sandbox (for one that was already stopped)

**Covered sandbox**:
A sandbox a pause in force holds: a pause member not yet resumed, a pause member whose resume did not complete, and, under a pause of the whole host, any sandbox of the host, including one created after the pause.
_Avoid_: locked, frozen

**Partly paused**:
What a host with a pause in force is called while some sandbox still runs or still owes a restart. It names them and is never called paused.
_Avoid_: half paused

**Native chat**:
The runtime's own record of one exchange with an agent, whatever started it: a conversation in the app, a talk in the sandbox, a routine's run. Hermes calls it a session.
_Avoid_: session (a sandbox's word), thread

**Usage**:
What an agent's model calls consumed, as its runtime counts them: requests, input, output, cache-read, cache-write and reasoning tokens, and cost. A runtime counts it inside the sandbox, so it guides, and bills nothing.
_Avoid_: consumption, spend, billing, quota (a provider's limit)

**Cost**:
What enclos estimates an agent's usage cost in US dollars, from its price list: the tokens of a model it has a price for, at that price; those on a subscription, included, and priced at their model's list price as if paid, to show how heavy an agent is; the others, unknown, which is not $0. An estimate that guides; the model provider's own account is the record of what was billed.
_Avoid_: spend, billing, charge

**Price list**:
What each model's tokens cost, in US dollars per million tokens, by model provider: the list enclos ships, kept current by reviewed updates, and the user's own entries, which win.
_Avoid_: pricing table, rate card

**Model provider**:
A service, such as OpenAI or OpenRouter, through which an agent's runtime calls a model, with the runtime's own login or a secret granted to the agent. An agent can use only the model providers set up for it.
_Avoid_: provider alone (it also names other things), backend, vendor

**Agent model**:
The model provider and model an agent's runtime uses for all the agent's conversations, unless a conversation sets its own. The runtime keeps it.
_Avoid_: default model (Hermes's key, also OpenClaw's shared default), engine, LLM

**Secret**:
A value such as an API key or a bot token that enclos keeps on the host, outside every sandbox, and grants to a whole sandbox, or to one agent of it, through its policy. The runtime's own login is not a secret: it stays in the sandbox home.
_Avoid_: credential (for a secret), key

**Secret store**:
Where enclos keeps secrets' values on the host, outside every sandbox: the macOS Keychain, the Secret Service through libsecret, or the file store, a `0600` file for a host where no Secret Service answers.
_Avoid_: vault, keystore

**Channel**:
A messaging service, such as Telegram, through which a sandbox answers people.
_Avoid_: platform, integration

**Bot**:
The account on a channel through which the sandbox's runtime answers people, such as a Telegram bot.
_Avoid_: agent (an agent is the runtime's identity, not the account)

**Bridge**:
The part of an install that the mobile app reaches through its transport, and that talks to each agent's channel plugin inside its sandbox.
_Avoid_: daemon, server, gateway (the runtime's word), relay (the proxy's)

**Channel plugin**:
The part of enclos that runs inside an agent's runtime, in the sandbox, and through which the bridge and that agent exchange messages. Each runtime has its own.
_Avoid_: plugin alone (where the enclos plugin could be meant), enclos plugin (the host assistant's)

**Transport**:
What puts the bridge, which listens on the host's loopback only, on a network the person's devices are on, and tells the bridge who each caller is. Tailscale is the only one for now.
_Avoid_: tunnel (the proxy's word), front, VPN (one kind of transport)

**Capability**:
A word by which one side of a connection names what it supports, so that the other shows or sends only that: a plugin capability for what an agent's runtime does, a host capability for what a bridge offers a device, a device capability for what a device draws or sends. It grants no authority. A backend capability is another thing: what a backend enforces on this host.

**Paired device**:
A phone or other device that a bridge accepts, because the host's user paired it there and it holds the key it was paired with.
_Avoid_: client, session (a sandbox's word)

**Pairing**:
What the host's user does at the host's terminal to make a device a paired device.

**Push**:
A message the bridge sends a paired device through its platform's push service while none of its person's devices is connected, holding a preview of what came that only that device can open.
_Avoid_: notification (what the phone shows), alert, wake-up

**Reminder**:
A push for open items the person was already told of and has neither resolved nor dismissed.
_Avoid_: nag, follow-up

**Person**:
Someone the bridge knows by the login their transport gives (a tailnet login with Tailscale), who talks to agents from their paired devices. The host's user is one.
_Avoid_: user (for anyone but the host's user), member (a process's word), tenant, guest

**Host's person**:
The person each agent's Home conversation belongs to: the person of the first device paired at the host's terminal, until it is changed there.
_Avoid_: owner (a conversation's word), admin

**Share**:
What lets a person other than the host's user see and talk to a sandbox or one agent of it through the bridge, with the abilities it names. It isolates nothing.
_Avoid_: grant (a secret's or policy's word), permission

**Conversation**:
One exchange with an agent through the mobile app, started by one person, who owns it. The runtime keeps it apart from the agent's other conversations.
_Avoid_: session (a sandbox's word), chat (a native chat is the runtime's record), thread

**Spoken turn**:
A message a person says to an agent rather than types, with the agent's answer said back: the agent's runtime hears the one and speaks the other, and both stay in the conversation as text.
_Avoid_: voice message, voice note, call, dictation

**Voice conversation**:
The spoken turns a person has with an agent between opening the app's voice mode and ending it. It is part of its conversation, so the agent knows both, and the app shows it there as one line with its summary, which opens all of it.
_Avoid_: voice session (a session is a sandbox's word), call, voice chat

**Voice clip**:
The recording of what a person said in a spoken turn, as the app sends it.
_Avoid_: audio file, voice note, recording (alone)

**Archived conversation**:
A conversation other than Home that its owner has set aside from the active list, with its identity and history kept until restored.
_Avoid_: deleted conversation, closed conversation

**Home conversation**:
An agent's permanent conversation for messages that have no other destination, including scheduled output and the runtime's notices.

**Group**:
A conversation between one person and several agents of one sandbox, which the bridge keeps and whose turns it runs. Each agent answers in turn, when addressed by its handle (`@main`), by `@all`, or by another agent of the group.
_Avoid_: room (Hermes's word), channel (a messaging account), team

**Artefact**:
A file an agent makes for a person to open in the app.
_Avoid_: artifact, app (for a generated page)

**Agent photo**:
The picture that stands for an agent in the app, the same for every person shown the agent. The host's person chooses it; without one, the agent shows its initial.
_Avoid_: profile picture, icon, avatar (the protocol's word, in `agent.avatar` and its fields, and nowhere else)

**Agent command**:
A command a person types to an agent's runtime in a conversation, `/` and its name, such as `/new` or `/model`. It is the runtime's: the bridge lists an agent's commands for the app, and passes them on as messages, without running them.
_Avoid_: command alone (enclos's own), shortcut, action

**Routine**:
A task an agent's runtime keeps and runs on a schedule, with instructions and an optional place to deliver its result.
_Avoid_: automation, scheduled session, cron job (except when naming a runtime's own feature)

**Task**:
Work an agent does outside a conversation's answer, which its runtime tracks from the moment it is asked for until it ends. Another agent, or a person, asks for it.
_Avoid_: job, ticket, card, kanban item (except when naming a runtime's own feature, such as a task on Hermes's kanban board)

**Task detail**:
What a task's runtime holds of it beyond where it stands: what it asks, the tasks it waits for and that wait for it, the comments on it, and its history.
_Avoid_: task page, ticket

**Task history**:
What happened to a task, oldest first: when it was asked for, each attempt at it and how that ended, when it blocked and went on, and when it was done.
_Avoid_: activity, timeline, log (activity is what an agent is doing now)

**Task event**:
A change of a task that its runtime announces to a conversation, such as a task done, blocked or sent back for changes. The app shows it as a task line, not as the agent talking.
_Avoid_: ping, task notification, kanban message (except when naming a runtime's own feature, such as Hermes's kanban ping)

**Task line**:
How the app shows a task event: one quiet line naming the task, its assignee and what happened, from which its task can be opened.
_Avoid_: task message, task card (a task card is the task itself, where it was asked for)

**Agent activity**:
What an agent is doing right now: answering in a conversation, running a routine or working on a task, several at once, or nothing (idle).
_Avoid_: busy state, presence, status (enclos's own)

**Question**:
An agent's request for a choice or missing information in a conversation, which that conversation's owner may answer or skip.
_Avoid_: runtime approval, policy request (different authority)

**Open item**:
A question, runtime approval, held task or policy request still waiting for a person on a host. An unanswered ordinary question can remain an open item after its native waiting call expires.

**Needs you**:
The app's list of the open items waiting for a person, across their hosts.

**Suggested reply**:
An agent's proposed literal response to an ordinary message, which a person can choose to send as their own message.

**Held task**:
Background work an agent's runtime stopped pending a decision or another prerequisite. The runtime keeps the hold and determines how work continues.
_Avoid_: blocked task, stuck task, job, ticket (except when naming a runtime's own feature, such as a blocked task on Hermes's kanban board)

**Hold episode**:
One continuous hold for the same recipient, from its authoritative start to release or a change of recipient.

**Feature progress**:
Stages, owners, status and waits that a runtime explicitly reports for work it associates with a feature.

**Service**:
A background process of a sandbox that the host's service manager runs while the user is logged in: the sandbox's proxy, on Linux its namespace holder, or one its runtime declares under a stable name. Services belong to the sandbox, not to its agents.
_Avoid_: daemon, job, unit (the service manager's words), agent service

**Relay**:
On Linux, the part of enclos that passes connections between 127.0.0.1 in a sandbox's network namespace and a Unix socket outside it: to the sandbox's proxy, or from the host to its runtime's listening service.
_Avoid_: forwarder, port forward, tunnel (the proxy's word for a connection it carries)

**Namespace holder**:
On Linux, the process that keeps a sandbox's network namespace in being, so that every session of the sandbox can join it.

**Member**:
Any process running inside a sandbox, whichever session started it, including helpers, browsers and installers.
_Avoid_: child, worker

**Marker**:
A file enclos gives a program as a session starts, which the program and everything it starts hold open, so that holding it proves a process is that session's member.

**Scope**:
On Linux, the unit of the user's systemd manager that holds one session's processes in a cgroup of their own.
_Avoid_: scope for what a policy request asks (a grant) or a runtime approval allows (a consent), except the protocol's `scope` field and the titles of ADRs 0046 and 0053, which keep the earlier word

**Slice**:
On Linux, the unit of the user's systemd manager that groups the scopes of one sandbox's sessions.

**Limit**:
A bound a policy sets on what a sandbox's processes use: open files on each process, or memory and a share of the CPU on the sandbox as a whole, its sessions and services together.
_Avoid_: quota, resource cap

**Acceptance**:
The user's explicit, audited consent that a sandbox runs with a policy field this host does not enforce, such as a memory limit where the host has no memory controller. It is kept with the sandbox until the field's value changes.
_Avoid_: override, waiver

**Workspace**:
A host folder outside the sandbox home that a policy lets the sandbox write, such as a coding agent's project folder.
_Avoid_: mount, share, volume

**Mask**:
An empty, read-only stand-in over a denied path that cannot be left out, such as one a grant holds, so the path exists but shows nothing and what is around it stays as it was.
_Avoid_: stub, overlay

**Own place**:
A place each session of a sandbox has its own of instead of the host's, such as bubblewrap's `/run`, `/tmp` and `/proc`. No workspace may put the host's back over one, by its path or through a link.
_Avoid_: reserved path, private mount

**Deny list**:
The sensitive paths a sandbox may not read although it reads broadly, such as `~/.ssh`.

**Protected path**:
A path enclos always denies to sandboxes whatever the policy says, such as the audit log, the state database and other sandboxes.
_Avoid_: system path, reserved path

**Read-only path**:
A path a sandbox may read but not change, although its write grants cover it, such as a shell's startup file.
_Avoid_: write deny, protected path (enclos's own paths)

**Escape probe**:
A check run by `enclos policy test` from inside a sandbox that tries one way out and must fail. It counts as closed only when its control, a harmless check run outside the sandbox, shows the same route works there (or, for a call refused outside too, that it gets as far there as the sandbox refuses it, such as to the filesystem; for what the host cannot reach either, that it is there; for the proxy, when the proxy refuses it); otherwise it is inconclusive.
_Avoid_: test case, attack

**Audit entry**:
The record of one state-changing command: time, user, host, command, state before and after, and result. Audit entries form an append-only, hash-chained audit log.
_Avoid_: event, log line
