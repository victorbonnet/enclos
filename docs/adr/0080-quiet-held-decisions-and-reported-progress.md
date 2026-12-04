---
status: accepted
---

# Quiet held decisions and reported progress

The architecture and a 15-minute grace were approved for #392 on 2026-11-30. This decision amends the hold classification, action and notification design in proposed ADRs [0066](0066-held-tasks-stay-with-the-runtime.md), [0072](0072-a-held-task-asks-the-person-only-when-its-agent-says-so.md) and [0073](0073-the-person-answers-a-held-task-from-its-card.md). Those ADRs retain their proposal status.

The runtime remains authoritative. Its channel negotiates independently whether it reports current holds, durable episodes, reminder eligibility and feature progress. The bridge projects bounded reports to the host's person on still-paired devices. A current person-directed hold appears immediately. Explicit team waits stay out of Needs you. Unknown ownership stays visible, without a reminder. A missing or unreadable source leaves last-known cards stale. A complete source read over the negotiated projection limit may expire omitted cards, whose current state is then unknown. A later snapshot can restore them. Ordinary questions, runtime approvals and policy requests retain their own paths.

An eligible hold needs an immutable source episode ID and trusted start, scoped to the agent and recipient. Editing the question can change its version within an episode. Release and ownership change terminate the episode. The bridge requires both 15 minutes by the source clock and 15 minutes of continuous observation by the host's monotonic clock. A discontinuity, offline interval or restart requires fresh verification. Reports cannot manufacture continuity from card revisions, timestamps alone or bridge-generated identifiers.

The bridge atomically commits a bounded claim per person, agent, task and episode before enqueue. It rechecks currentness and authorization immediately before handing each job to the push transport. A confirmed release before that check cancels dispatch. Once admitted to the transport, delivery may still occur after a release. Crashes between claim and send or between send and receipt can consume a claim with unknown delivery. The bridge never automatically replays it. The preview is generic, and opening it requires a fresh read before an action. OS delivery and retraction are outside the claim guarantee.

Claim admission is limited to 8,192 records on a host and 16 devices per claim. On admission, claims for starts outside a 30-day window are purged and such episodes cease to be eligible. A persisted high-water mark of successful claims uses host wall time and keeps the retention cutoff from moving backwards. Source timestamps are checked for freshness and ordering within each connection. Fresh reports from different sources can arrive out of timestamp order. Duplicate claims do not advance the high-water mark.

[ADR 0081](0081-held-task-answers-stay-in-conversations.md) supersedes this ADR's decision on conditional answers and reconciliation. Resume is unavailable on quiet decision snapshots until a source supports a conditional resume contract. Legacy cards keep their existing Resume path. Each device opts into quiet decisions explicitly and needs support for the generic reminder preview, whose sequence is independent of message notification ordering.

Holds with unknown ownership stay visible without a speculative push on any device, including older phones. This applies when the bridge and Hermes adapter upgrade before any phone opts in. A person may miss a needed push if the source cannot identify who needs to act. Phones that have yet to opt in retain the existing immediate push path for explicit person decisions. Existing adapters that report only legacy holds keep their legacy push path.

The #392 follow-up approved on 2026-12-04 gives quiet devices a generic immediate alert for a new explicit person decision from a source without the full reminder capabilities. Capability selection belongs to the authenticated connection that admitted the report. An ineligible episode from a source with full support stays on the supported path. A materially changed question may alert again on the immediate path without establishing a new episode.

The card records its notification lineage in the projection transaction. A reminder claim requires a matching source episode in that record. Older or unreadable history and ambiguous capability transitions can therefore suppress alerts. Rearming requires an observed complete release followed by a new hold under continuous source and person authority. Quiet immediate jobs use the generic decision preview and undergo their own authority and currentness checks before transport, even when batched with conversation pushes. A crash after projection can consume the opportunity to enqueue. Older development builds that ignore the fence and database restores can lose this protection.

Feature progress is an optional runtime report of explicit associations and stage observations. The bridge bounds and scopes the report. It preserves parallel stages and arbitrary reported labels, and distinguishes unknown, stale and unsupported data. It derives no association, order, gate completion or merge status from surrounding work.

## Runtimes

- **Hermes** reports current held decisions. An authored ask addressed to the person is explicit evidence. A routed team wait or a failure without an ask can be classified as team-owned. A bare input block kind cannot identify its recipient. The channel leaves the episode capability off, so eligible person decisions use the immediate fallback. Its task board does not currently supply explicit feature reports through this adapter.
- **OpenClaw** has no mapping for this projection. An active channel without the corresponding capability reports unsupported. A disconnected source with no prior report has unknown state. Existing independent questions and approvals remain available under their own capabilities.
