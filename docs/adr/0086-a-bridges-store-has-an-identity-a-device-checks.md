---
status: proposed
---

# A bridge's store has an identity a device checks

A device keeps, per host, the `seq` of the last message it has and the highest revision it saw of each conversation and held card. Both are counters of the bridge's database. When that database is replaced, by an older copy or by a new one, the counters start lower than what the device holds and nothing tells the device. A `sync` from a `since` past every stored message brings new messages on that connection, but a later one misses those up to it; messages with a reused `seq` meet ones the device already keeps; and lower revisions are ignored. `docs/protocol.md` says the protocol does not support this case. Nothing detects it.

## Decision

The bridge gives its database an identity and reports where it stands, and a device that sees either disagree with what it holds starts that host again.

- **Identity.** When the bridge creates its database it writes a random 128-bit `store` id in it. `authenticated` carries it as an optional `store` field.
- **Position.** `synced` carries `newest`, the highest `seq` the database holds, beside the `seq` it already carries.
- **The device's reset.** A device keeps the `store` id with the host. When `authenticated` names another id, or `synced`'s `newest` is below the device's cursor, the device drops what it keeps of that host (cursor, revisions, cached history, open items) and syncs from 0. Its pairing is untouched.
- A bridge without the field, or a device that does not read it, behaves as today.

A copy of the database file keeps its id, so the id alone does not show a restore from an older copy; `newest` below the cursor does, until the restored database's `seq` passes the cursor. A restore from a copy only a few messages old can therefore still go unnoticed until then.

## Considered options

- **Say that a restore requires pairing again**, in the design and the release notes. Costs nothing and leaves the silent case as it is; a person who restores a backup has no reason to think of the phone.
- **An epoch the host raises with an explicit restore command.** Exact, but only for a restore done through that command, and enclos has none: a person copies the file.
- **Reset on a lower `newest` only, with no id.** Misses a new database whose `seq` has already passed the device's cursor.

## Runtimes

Generic: the store, its counters and the reset belong to the bridge and the app. No runtime or channel plugin takes part, and nothing differs between Hermes and OpenClaw.

## Consequences

- One more field on each of two messages, both optional, so version 1 stands.
- A reset re-downloads the host's history once.
- To verify, since nothing is built: that a device given another `store` id, and one given a `newest` below its cursor, ends with the same history as a newly paired one.
