---
status: proposed
---

# An operations agent uses explicit host operations

A person wants help understanding the state of enclos-managed sandboxes and runtimes. A host assistant already runs the CLI outside a sandbox; an operations agent would be a different, sandboxed agent. This proposes a small Rust runtime with a pluggable model provider and a dedicated sandbox. It is not a host assistant, a general shell on the host, or proof that sensitive information can be excluded from a broad filesystem view.

Start with read-only, explicitly selected, typed host operations for status and suitably redacted diagnostics, through a bridge-owned broker with per-operation schemas, version, authorization, bounds and audit. The bridge must authenticate the enrolled sandbox using a host-controlled, revocable binding: the exact mechanism remains to be designed and proven. A bearer token readable by all agents in the sandbox cannot establish which of its agents sent a request; the sandbox is the boundary ([0003](0003-sandbox-is-the-permission-boundary.md)). Therefore bind authority no more finely than that sandbox, and never rely on a claimed agent name. No arbitrary commands, paths, query strings, host shell or runtime-selected executable. Check authority at execution, not just at connection. Closed by default on identity, authorization, redaction, or storage failure. Capability names describe support, not authority.

The research proposes an `ops` template that reads all sandbox homes, but current protected-path rules deny other sandbox homes, and a filename deny list cannot prove that logs, configuration or database fields contain no credentials. Broad home access therefore requires a separately approved amendment to the protection boundary and backend-specific evidence. Recommend instead selected host-side projections with explicit data minimization and no raw secret values, and no new cross-home read access in the first slice. Redaction remains a risk and needs independent verification; a read-only mount does not stop access to sockets. Preserve protections for enclos state, keys, credentials and host services. If safe projection is not available, return unsupported rather than broadening access.

Changes, if later approved, use individually typed commands or core operations with structured actor, target, expected revision, policy check, bounded arguments and audit, never instructions executed from logs or model output. In the proposed authority tiers, observation is read-only; any autonomous action requires its own approved allowlist and failure semantics. Creating sandboxes, agents or links, widening policy, and removal require explicit host-person approval or confirmation as appropriate. These are future choices, not permissions granted by this ADR. The initial slice makes no changes. Runtime upgrades are only proposed with evidence, never automatic. No safety refusal is bypassed. Generic playbooks are reviewed data; private host notes stay private; neither can grant authority.

## Runtimes

Generic host operations and their protocol contain no runtime-specific setting names. Hermes and OpenClaw observations or controls, if separately supported, are mapped in their respective adapters, with per-operation capabilities and a stated unsupported result. The proposed operations runtime is itself an adapter; its model provider interface and tool admission must be typed. No provider, background schedule, runtime mapping, command or secret-free projection has been verified.

## Consequences

- If accepted, the read-only slice would allow only the approved diagnostic operations.
- Each later change to host control would need separate approval.
- The existing policy and protected-path rules govern the broker.
- A future autonomous repair is host authority exercised on model-origin input and needs independent Security review.
- Read-only diagnostics can still disclose private content.
- Fail closed on broker restart or revoked enrollment, bound response sizes and concurrency, and make audit failures explicit.
- No claim is made for Seatbelt or bubblewrap until each is tested on its own platform.

## Research

Research source revision `c466a8757054454346dc86de034d1c1ea4130f59`, `docs/research/ops-agent.md` (read scope and action authority) and `docs/research/ops-playbooks.md` (generic playbooks).
