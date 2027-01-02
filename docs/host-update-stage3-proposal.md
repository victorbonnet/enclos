# Host update: proposed decision wording for stages 3–6

This is a **draft for review**, not an accepted decision, an implementation, a security verdict, or test evidence. It proposes additions to [ADR 0092](adr/0092-a-host-follows-one-update-track-and-never-goes-back.md) and [ADR 0093](adr/0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md), both of which remain proposed. The exact wording below is proposed; it does not change either ADR's status. It concerns the Enclos host binary, not sandbox runtime updates.

## Proposed wording

### Provenance and admission

The host selects the candidate and platform asset; the phone supplies no path, URL, command, target build, or version. Before executing candidate code, the host verifies the archive digest and binds the expected repository, Release-tag or Dev-main workflow, commit, track and embedded build number to authenticated provenance. It validates the archive and trust configuration, then checks again under the update turn that the target build number is strictly greater than the installed mark. Missing, ambiguous, stale or unverifiable facts, an unsupported platform, an unmarked build, or an equal or older target refuse the update before service interruption or destructive mutation. A separately identified refusal or audit record may still be written. A track change alone installs nothing; an unknown lookup is not an up-to-date result.

### Shared binary and fencing

The update turn serializes against runtime updates and service-state changes. It must establish ownership and exclude all eligible writers to the actual binary, including aliases and already-running old processes, for the duration of mutation and recovery. If another installation's service names that binary, ownership or writable state is uncertain, discovery is incomplete, or effective exclusion cannot be established, the update refuses before stopping services. A mark beside the binary alone is not evidence that an old process honors it. Support may be limited to configurations for which the fence is demonstrated; other configurations refuse.

### Durable journal and recovery

A versioned journal and operation receipt live outside rollback databases and sandbox-readable paths. Durable admission precedes mutation, and records the operation identity, target, prior service inventory and step intent/completion. Copies of the binary, plugins and SQLite-consistent snapshots of `state.db`, `probe-sources.db` and `app.db`, including committed WAL content, are checked and durably ordered before replacement or migration. Atomic replacement, file and directory flushes and torn or corrupt journal handling must be established for each supported platform. A failed flush or ambiguous recovery retains evidence and copies and refuses database-opening commands with recovery instructions.

Before copies are complete the originals remain authoritative. After copies are complete but before a durable files-restored marker or durable completion, interrupted work restores the prior binary, databases and refreshed plugins from retained copies; interrupted restore is repeatable. Before restoring files, recovery stops and verifies quiescence of all writers, including partially started services; if quiescence cannot be established, it retains evidence and remains recovery-required. A durable files-restored marker precedes any service accepting new work. After that marker recovery starts only missing previously running services and never restores files again; after durable done it never rolls back. Failed restoration or startup remains recovery-required, not success. A separately managed updater survives bridge or terminal exit; restored service definitions refer to the installed binary, not a transient copy.

### Bridge operation status

A separate negotiated host-update capability leaves unrelated old-peer connections usable; missing capability means unsupported for mutation. Preview is read-only and binds an opaque one-use authorization to the authenticated host, person, device, target, affected facts and bounded lifetime. Confirmation reauthorizes, rechecks those facts under the update turn, and rejects stale or changed previews without interruption. Durable admission atomically associates consumption of the authorization with an operation receipt before work starts. An identical operation replay returns its recorded status and never starts another update; a reused ID with different contents is rejected. Receipt retention and safe handling after pruning require a separately specified design.

The phone durably records the operation ID before sending a single confirmation. After an ambiguous send, disconnect or restart it queries that exact operation rather than replaying confirmation. Status reads are reauthorized. `not_started` requires authoritative proof of non-admission; a missing, expired or corrupt receipt is unknown, not failure. A disconnected host is unreachable, not proof of success, failure or restoration. Revocation prevents future unauthorized reads and actions; it does not unilaterally cancel committed recovery.

### Service restoration and truthful results

Record the actual running, stopped and paused service inventory and restore only the prior intended state, preserving stopped and paused states and service configuration. Start the bridge without serving devices or agents until migration and health checks pass; preserve required proxy-before-runtime order. Report file restoration separately from observed service restoration, including unknown or failed services. If any expected service cannot remain healthy, do not report whole-host success. A foreground bridge makes phone mutation unavailable and causes CLI preflight to refuse until it is stopped. Policies, secrets and sandbox home files are not rolled back; external actions cannot be undone and restored databases may lose records written after the snapshot.

### Retry after an unknown outcome

A person may acknowledge a warning and request a manual retry when an earlier update's outcome remains unknown, accepting that the earlier operation may still finish. Acknowledgment clears only the local presentation; it does not erase the earlier operation, its receipt, journal or recovery evidence, or establish that it stopped. The new request uses a fresh preview, explicit confirmation and a new operation ID; the earlier ID remains independently traceable, including any late result. A retry request is not permission to mutate: the host must establish effective exclusion and lawful recovery as described above, recheck the relevant facts, and retain evidence and refuse or remain pending if it cannot do so. The warning does not waive these requirements or guarantee that a retry can execute immediately.

## Owner choices — unresolved

These three choices remain separate and unresolved; review of this draft does not decide them. The warned manual retry choice above is recorded, not approval of this proposal or its implementation.

1. **Lost records and external actions:** where and how the person is told that restored databases can lose later session/network records and actions already performed outside Enclos cannot be undone.
2. **Dev warning and track placement:** the wording and confirmation for opting in to manually untested Dev builds, and whether track selection belongs in host settings or the update sheet. Exact visual design requires separate approval.
3. **Outcome push:** whether to send a completion/failure outcome push, what it may claim and how failed delivery is represented. This is distinct from ADR 0092's no unsolicited update-availability push. A push cannot prove receipt or restoration.

## Sources and evidence boundaries

- [ADR 0092](adr/0092-a-host-follows-one-update-track-and-never-goes-back.md) proposes tracks, build ordering, lookup and no availability push; [ADR 0093](adr/0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md) proposes whole-host recovery, provenance, journal, service behavior and an outcome push. Its Slices section requires a prototype on both macOS and Linux before acceptance.
- [Release documentation](releases.md) and [build marking](../scripts/build-mark.sh) describe publication and marks, not a host-side verifier. [Bridge service](../src/engine/bridge_service.rs) is a per-install background service, not a host update coordinator. Existing [runtime-update bridge code](../src/bridge/runtime_updates.rs) concerns sandbox runtimes, not durable host-update authority.
- A checksum beside an archive is not independent proof of origin. Provenance verifier, independently maintained trust roots, genuine marked positives, byte staging and verifier integration remain to be established. Effective old-writer fencing, real manager/service recovery, durability across interruptions and sandbox isolation remain to be demonstrated on each supported platform. Fixture results are not native integration evidence.
- No Linux or macOS platform test, host update, or end-to-end run is claimed by this proposal. Native-platform evidence, independent and Security review, applicable owner approval, and exact visual approval remain follow-up prerequisites. Deferred macOS testing is neither a pass nor a waiver. No host upgrade, release, deployment or ADR acceptance is authorized here.
