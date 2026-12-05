# Agent links: tasks between agents of different sandboxes and hosts

**Status: brainstorm, parked until after the next release.** Decisions below are Victor's, from 2026-12-05; open questions are listed at the end. This becomes one or more ADRs (numbers assigned when taken up) before any code. Not for the team board yet.

## Why

An agent in one sandbox sometimes needs work only another sandbox can do. The first case: the enclos agents on a Linux host build the iOS app, and building and testing it needs Xcode on a macOS host, so they ask an agent in a sandbox on that Mac to build, run the tests and send back the results. The same path tests enclos itself across operating systems.

Today nothing crosses a sandbox: the sandbox is the permission boundary ([0003](../adr/0003-sandbox-is-the-permission-boundary.md)), the proxy never connects to loopback or other sandboxes' services ([0017](../adr/0017-proxy-connects-only-to-validated-addresses.md)), and group conversations stay among one sandbox's agents because "a group across sandboxes would carry one sandbox's conversation into another's, which nothing else in enclos does" ([0045](../adr/0045-group-conversations-are-the-bridges-among-one-sandboxs-agents.md)). A link is a deliberate, narrow opening of that boundary, and is designed as one.

## Decisions (Victor, 2026-12-05)

1. **A link carries tasks only.** One bounded job: an instruction, optional files, a result back (text and files), with a turn and spend cap. No open conversation between agents; a chat across sandboxes is not planned.
2. **A link is one-way and declared.** `A may ask B`, with abilities (`ask`, `send-files`, `return-files`). Both sandboxes' policies declare it, and it becomes active only when **the host's person approves it from the phone**, like policy scopes ([0046](../adr/0046-the-hosts-person-approves-sandbox-policy-scopes-from-the-phone.md)). Revocable at any time, from the CLI or the map.
3. **The answering agent pays, capped.** Each agent uses its own sandbox's provider login as today; no secret crosses a sandbox. The link sets a per-task and per-day cap the asker cannot exceed.
4. **An offline host fails the task at once.** The sender gets an immediate error and decides what to do. No queue, no stored-and-forward state in v1.
5. **Messages go through the bridges**, never a direct network path between sandboxes. The bridge already reaches every agent of its host ([0042](../adr/0042-a-bridge-on-each-host-serves-the-mobile-app.md)); bridge-to-bridge over the tailnet carries cross-host links. The proxy's rules stay as they are.
6. **The first thing built after the release is the cross-host iOS spike**: Linux sandbox → macOS sandbox, build and test the app, results back. It proves the hardest path first; same-host links fall out of it.

## Proposed shape

- **Identity and authority.** A linked task reaches the answering agent as from *another agent* (host, sandbox, agent), never as the person's message. Group turns today arrive with the person's identity and authority ([0045](../adr/0045-group-conversations-are-the-bridges-among-one-sandboxs-agents.md), consequences); a link must not inherit that. Runtimes get a distinct sender kind, with no owner or approval authority ([0077](../adr/0077-the-hosts-person-speaks-to-openclaw-with-its-owner-authority.md)). A runtime approval the answering agent needs during the task goes to the person, never to the asking agent.
- **Task lifecycle.** `offered → accepted → running → done | failed | cancelled | over-cap`. The asker can cancel; a cap ends the task; the answering agent can decline. Every state change is an audit entry on both hosts.
- **Bounds.** Turns per task, spend per task and per day, file size per task, concurrent tasks per link. A task cannot open a task on another link in v1 (no chains), so loops are impossible by construction.
- **Files.** The bridge copies files into an inbox folder of the receiving sandbox (`links/<task>/in`), and results back into the asker's (`links/<task>/out`). No shared folder, no mount.
- **Link log.** Like the network log: each task, who asked, who answered, sizes, duration, outcome, spend. `enclos link log <sandbox>`.
- **CLI sketch.** `enclos link add <from> <to> --ability ask,send-files --cap ...` (pending until approved), `enclos link list`, `enclos link rm`, `enclos link log`, `enclos link test`.

## Map page in the app (v1)

- Every paired host, with its sandboxes and their agents.
- Links as one-way arrows: abilities, state (pending, active, revoked), last task, failures.
- Approve a pending link and revoke an active one from the map.
- Not in v1: live tasks in flight with their conversation (later).

## Threat model

The model stays "accidental damage by agents the user mostly trusts" ([0014](../adr/0014-threat-model-accidental-damage.md)), but a link widens what one confused agent can cause: it can make another sandbox do work, with that sandbox's files and network. The mitigations are the ones above: explicit approval per link, one direction, tasks only, caps, no chains, another agent's words never carry the person's authority, full log. The answering agent treats a linked task's text as a request, not as its person's instruction, and that is said in its prompt.

## Open questions

- Does the answering agent run the task in its normal session, or a fresh session per task (cleaner history, no leaking of its other conversations)? Leaning: fresh session.
- How does a cross-host bridge prove which host and sandbox it speaks for? (Tailnet identity plus a per-link key exchanged at approval?)
- Can an agent ask for a link (a proposal you approve), or only the person or the ops agent creates them?
- Spend: which units, and how is it measured across runtimes (the cost estimate of [0075](../adr/0075-enclos-estimates-cost-from-a-reviewed-price-list-it-ships.md))?
- Which agent answers on the Mac for the spike, and with which runtime?
- When a link's host is removed or unpaired, what happens to its link log?
