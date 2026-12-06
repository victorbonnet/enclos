---
status: proposed
---

# A per-sandbox artefacts folder the bridge lists

Amends [0042](0042-a-bridge-on-each-host-serves-the-mobile-app.md) (the phone
changes nothing in enclos's state) and
[0048](0048-artefacts-are-static-html-attachments.md) (its reason says no new
protocol message, capability flag or delivery path exists). Extends GLOSSARY's
"Artefact", which today means a page.

An agent that builds something for the person has one way to hand it over: a
message. The file then lives in the conversation that carried it, is invisible
on the sandbox's page, and — for an APK — cannot be saved on the phone at all,
so it cannot be installed (enclos#373, enclos-app#96).

Decision (proposed):

- **A folder**, `<sandbox home>/.enclos-app/artefacts/`, beside the plugin's
  `media`, writable by any process of that sandbox, as everything in its home
  is (0003: the sandbox is the boundary, the agent is not). The bridge reads
  it; nothing outside the sandbox writes it except the host's person's Delete.
- **The bridge lists; it never serves the sandbox's path.** At each list the
  bridge opens the folder from the sandbox home one component at a time
  without following a link, and a file is eligible only if it is a regular
  file, with no other link to it, one name of the folder, not hidden, of at
  most 120 characters with no control or hidden character, and of at most
  25 MiB. Everything else is left out and written once per
  `(sandbox, file, reason)` per bridge run, until 8192 distinct refusals are
  remembered and then the memory restarts, to the bridge's standard error (the
  terminal of `enclos app serve` or its service journal), not to
  `enclos app log`.
- **Fetching is left to a later decision.** The bridge sends no artefact's
  bytes, on any host. It refuses every `artefact.get` once the person asking
  passes the audience rule below, with one `unsupported` answer, before it
  looks the id up or opens, reads or hashes anything in the folder, so the
  answer tells nothing the list does not. It keeps no copy of any artefact. A
  later decision settles how the bridge copies a file the sandbox may still be
  writing, on which hosts it can, and how a download resumes; that fetch is
  named by a capability of its own.
- **Limits, enforced where the bridge is**: 25 MiB a file, 256 files a sandbox,
  1 GiB a sandbox. Reaching one leaves the file out of the list and writes it
  once per `(sandbox, file, reason)` per bridge run, until 8192 distinct
  refusals are remembered and then the memory restarts, to the bridge's
  standard error (the terminal of `enclos app serve` or its service journal),
  not to `enclos app log`; the sandbox's own writes are not restricted (a
  limit that bounds what the host lists and what a later fetch may send, not
  what an agent may keep in its own home).
- **A small protocol**: the bridge advertises `artefacts`, which names the list
  alone; a device asks `artefacts` for one sandbox and gets `artefacts.list`.
  `artefact.get` is a known message, always refused, so an app built for a
  fetch gets an answer rather than an unknown type; `artefact.data` is
  reserved and never sent. A device does not take `artefacts` to mean that
  fetching works. Nothing is sent unasked, so no protocol version rises.
- **Who may do what**: the list goes to any person the bridge lists at least
  one agent of that sandbox to, and a fetch is refused `not_allowed` to anyone
  else; Delete goes to the host's person alone and is the only thing here that
  writes into a sandbox.
- **No record.** No table in `state.db` (which the bridge never writes) and none
  in `app.db`: the folder is the truth for what exists, the list is derived from
  it, and no migration follows. `enclos state check` gains nothing.

Reason: the phone has nowhere to look for what a sandbox produced; the smallest
thing that gives it that is a folder the bridge already knows how to read
safely, with the phone asking for it rather than being pushed. A list alone
already answers "what did this sandbox make"; saving a file is a separate
problem, with its own trade-offs, that does not have to hold the list back.
Keeping no record keeps the feature reversible and `state check` quiet. The
costs, stated: a listed file's name, size and time are seen by everyone who can
reach that sandbox (a wider audience than a message attachment, which only a
conversation's owner sees); Delete is a new phone-driven write inside a
sandbox; and until a fetch lands, a person sees a file they cannot download
through the app.

## Considered options

- **A permanent mirror in the bridge's storage** (every listed file copied and
  kept beside `app-media`). Doubles the disk a quota bounds, needs a durable
  `name → id/revision/digest` record to know whether its copy is current (a
  migration), and adds a sweep and a reconciliation. Left to the fetch
  decision, with the rest of how bytes leave the sandbox.
- **Serving the sandbox's file in place, part by part.** No copy at all, but the
  bytes of one download can span two versions of the file. Rejected for the
  same later decision: a file the person installs deserves an invariant, not a
  detection.
- **Listing and fetching in one change.** Rejected: the list is useful alone,
  and holding it until a fetch is settled delays it for no gain.
- **A policy-granted workspace** instead of the home. A policy surface, a new
  field and a migration for something that is not a write boundary.
- **Broadcasting "a new artefact" when a file appears.** Reaches every device
  unasked, needs a device opt-in (the `task_events` exception), and interrupts
  someone for a file they did not ask for. The section's own refresh is one tap.
- **Expiring artefacts by age.** Makes the list a queue and makes "the person
  kept this" unanswerable.

## Consequences

- A listed file's name, size and time are seen by everyone who can reach that
  sandbox, not only by the person the agent was talking to. Security reviews
  this rule independently.
- Delete is a bridge write into the sandbox home (through the folder it opened,
  by the name it listed, only while that name still refers to the same file).
  It is recorded in the bridge's log, not illegitimately: it changes no enclos
  state (0054's reasoning).
- Existing message attachments are untouched: `attachment.get`/`attachment.data`,
  their shape, part size and 25 MiB cap, the `media` folder being copied out and
  emptied, and the fixed handoff list (app 0008) all stay as they are.
- Nothing new runs on the phone and the sandbox gets no new way in or out.
- This change builds the list (the folder, the walk and the limits) and the
  refusal of every fetch. Fetching and Delete — the one part that writes into a
  sandbox — land on their own cards; Delete amends 0042 then.
