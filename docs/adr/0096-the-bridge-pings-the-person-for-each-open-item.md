---
status: proposed
---

# The bridge pings the person for each open item until it is settled

Agents work while the person is away, so a request nobody hears of stops them. The bridge pushed a question or a runtime approval once, as it arrived, and nothing else: a policy request reached connected devices only, a failed push was lost, an item shown to a connection that had died was never pushed, and nothing was ever repeated. Reminders existed only for held tasks whose source reports episodes ([ADR 0080](0080-quiet-held-decisions-and-reported-progress.md)), which no channel does.

Decision (proposed), amending ADR 0080 for held tasks:

- **One record per open item drives every ping.** The bridge's database keeps, for each person and open item, how many times they were told and when to ping next. The first ping, the reminders, the pushes tried again and the check before each send all read it. Resolving or dismissing the item removes it.
- **An item is told at once, then after 30 minutes, 2 hours and daily.** An item shown to a connected device counts as told. One reminder covers every item due about then. None comes within 15 minutes of a connection.
- **Policy requests are gathered per sandbox**, at most one first ping every 10 minutes: at once for an agent's own request, after a minute for refusals of the sandbox's proxy. An agent that keeps asking for new targets cannot flood the phone. A request that cannot be approved now pings nobody. The preview names the sandbox and how many wait, not the target.
- **A person's held task is reminded without an episode.** ADR 0080 required an episode, 15 minutes of continuous observation and one claim for each. The record above needs only that the hold is still open, that it is the person's, and that its source is current. The team's holds and those of unknown owner stay quiet, as in ADR 0080 and [ADR 0095](0095-an-agents-held-task-is-the-teams-until-it-asks.md). The first push of a hold keeps ADR 0080's rules, and so does the earlier reminder of a source that reports episodes.
- **A ping is made at least once.** It is recorded before it is sent and settled after, so a bridge that stops in between makes it again. ADR 0080 preferred to lose one. A second ping costs a glance; a lost one can cost a night's work.
- **An upgrade pings once** for everything that already waited.

## Runtimes

- **Generic:** all of it. The bridge reads its own open items and asks no runtime anything.
- **Hermes:** questions, runtime approvals, policy requests and held tasks its agent asked the person about.
- **OpenClaw:** the same but held tasks, which its channel does not report.

## Considered options

- **Reminders from each channel plugin.** Rejected: each runtime would need its own, none could speak for policy requests, and a sandbox would decide how often the phone rings.
- **A push for each policy request.** Rejected: one agent, or one burst of refusals, would fill the phone.
- **The phone reminds by itself.** Rejected: it does not know of an item whose only push was lost.

## Consequences

- An item left open pings daily for as long as it is. Dismissing it ends that.
- A ping may repeat if the bridge stops after Google took it and before that is recorded.
- With several devices, a bridge stopped while it still tries one of them pings the others again too.
