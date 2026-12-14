---
status: proposed
---

# Bounded tasks cross sandbox boundaries by explicit links

A person wants one agent to ask another sandbox, possibly on a different host, for bounded work and receive a result. Today groups stay inside one sandbox ([0045](0045-group-conversations-are-the-bridges-among-one-sandboxs-agents.md)), the sandbox is the permission boundary ([0003](0003-sandbox-is-the-permission-boundary.md)), and each bridge serves its own host ([0042](0042-a-bridge-on-each-host-serves-the-mobile-app.md)). If accepted, this would amend 0042 only for the task exchange described here. Group membership and person authority follow 0045, and the proxy boundary follows [0017](0017-proxy-connects-only-to-validated-addresses.md).

A directed link specifies the exact source and destination host, sandbox and agent, allowed request and file directions, and explicit limits. Under the recommended consent model, the host's person approves it on each affected host, using still-paired device authority; neither an agent's proposal nor transport identity alone grants it. A link remains inactive until both hosts have the matching, current approved terms. The recommendation allows either host to revoke it. The bridge checks both the link and its local policy again at admission and before each material delivery. If agent-submitted proposals are allowed, creating one grants no authority. How the two hosts bind identities and exchange approval evidence is an open design decision; until proven, cross-host links are unsupported.

A link carries a single bounded instruction, optionally bounded files, and a result; it is not an open chat. The recipient sees a distinct agent-origin request, with no authority to answer a runtime approval or use the signed host-person message path in [0077](0077-the-hosts-person-speaks-to-openclaw-with-its-owner-authority.md). Requests use a fresh task-specific runtime context where supported, not Home or a group's person-authorized turn. Request text and files are untrusted data; isolation from other context must be demonstrated by the runtime, not asserted by a prompt. A request cannot delegate to another link: enforce provenance across attempts and refuse where a runtime cannot preserve it. The answering sandbox's existing policy, secrets and login remain local. The recipient may decline.

The initiating bridge tracks the request; the receiving bridge decides admission and tracks execution. Each uses a stable request ID bound to both endpoints, link revision and content digest; duplicate delivery returns the recorded status or result, subject to current delivery authorization, without starting it again. Concurrent admission must reserve the link's slots and enforceable budget atomically. No online peer at initial admission means immediate failure and no store-and-forward queue. After admission, disconnect or crash may leave an unknown outcome: do not claim failure implies non-execution, automatically retry an uncertain effect, or promise exactly-once execution. Reconcile against durable recipient state; surface unknown until resolved. Cancellation or revocation blocks new admission and delivery and requests cancellation of active work; a runtime that cannot stop it must report that fact, not claim it stopped. Terminal and unknown records are bounded, retained under a documented policy, and retain sufficient deduplication information through that window.

Task count, concurrency, time, turn count, input/output bytes and resource use are bounded before admission. A hard spend cap is offered only where a runtime/provider can enforce and account for a known maximum before each expenditure; otherwise refuse that hard-cap link rather than treat the estimate in [0075](0075-enclos-estimates-cost-from-a-reviewed-price-list-it-ships.md) as a guarantee. [0088](0088-admit-bounded-runtime-work.md) proposes related admission rules and remains a separate proposal. A per-day limit needs atomic reservations, a specified time boundary and conservative recovery of uncertain work. Until those are designed and demonstrated, hard-capped execution is unsupported. Files are copied through host-controlled bounded staging, never shared mounts: validate paths and file types, prevent traversal and link substitution, clean partial transfers and apply explicit retention. A result is data, never approval authority. Audit link creation, approval, revocation and execution metadata on each host, without secrets or file contents; cross-host audit is not one atomic transaction and must expose partial records.

## Runtimes

The generic contract is an optional versioned linked-task capability, with structured agent-origin identity, task isolation, cancellation, limits and result semantics. Hermes and OpenClaw mappings have not been established; neither should advertise support until independently verified. Other runtimes are unsupported unless their adapters prove the same contract. An older bridge, plugin or device gets no control and no fallback to a person-authorized message. Capability negotiation advertises support, never grants authority.

## Consequences

- If accepted, this would create a bounded delegation exception to the design's non-goals.
- Both host and runtime boundaries need Security review.
- Bridge and runtime restarts, paired-device removal, host identity rotation, asymmetric revocation and retained logs need a versioned recovery design before implementation.
- Linux and macOS need separate evidence; no platform is proved by this proposal.

## Research

Research source revision `c466a8757054454346dc86de034d1c1ea4130f59`, `docs/research/agent-links.md` (directed link scope, limits and result delivery).
