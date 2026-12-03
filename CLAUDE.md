# enclos

## Versions and dependencies

Your training data is older than today. Never write a version number from memory.

- Crates: add them with `cargo add <name>` (it picks the latest) or check `cargo search <name> --limit 1`. Don't hand-edit versions in Cargo.toml.
- GitHub Actions: check `git ls-remote --tags https://github.com/<owner>/<repo>`, use the latest major, and pin it to the commit SHA with the tag in a comment (`uses: actions/checkout@<sha> # v7`).
- Rust: check the latest stable with `git ls-remote --tags https://github.com/rust-lang/rust` and update `rust-toolchain.toml`, the only place the version is set. CI installs from it with `rustup toolchain install`.
- After any version change, run `just ci`. It includes `cargo deny check`, which rejects crates with known advisories, licenses not listed in `deny.toml`, or sources other than crates.io. Ask before adding a license or an advisory exception to `deny.toml`.
- `unsafe_code` is denied crate-wide. Ask before adding `#[allow(unsafe_code)]`.
- In the PR description, list each version you chose and how you checked it.

Dependabot also opens weekly update PRs for crates, actions and the Rust toolchain (see `.github/dependabot.yml`).

## Design decisions and vocabulary

- Use the terms defined in `GLOSSARY.md` in code, docs and messages, and avoid the words listed under _Avoid_. When a new domain term is settled, add it there. The glossary holds definitions only, never implementation details.
- `docs/design.md` describes what enclos is and how it works; read it and `docs/adr/` before design or architecture work. Keep the two consistent: if a change makes them disagree, update one in the same PR.
- Don't contradict an ADR silently: if a change goes against one, say so and propose a new ADR that supersedes it.
- Propose a new ADR only when a decision is hard to reverse, surprising without context, and the result of a real trade-off. Name it `docs/adr/NNNN-slug.md` with the next number. Keep it short: a title and the context, decision and reason in a few sentences; add "Considered options" or "Consequences" only when they help. Every ADR starts with `status:` front matter: `proposed`, `accepted`, or `superseded by NNNN`.
- Keep three kinds of statement apart: decided (an accepted ADR or plain design text), proposed (an ADR with `status: proposed`), and to verify (behavior not yet shown by a prototype, listed in the design's "Awaiting prototype verification" section). Never describe security behavior as tested or enforced until code and probes show it; when a prototype settles an item, move it out of that list and record the result.

## Generic or runtime-specific

enclos runs more than one runtime (Hermes, OpenClaw). Before designing or building a feature, decide which side each part is on, and say so.

- **Generic** is what a person meets in enclos and its app, named in enclos's words (`GLOSSARY.md`): a held task, a question, a runtime approval, a routine, an agent's activity. The protocol, the bridge, the app and the CLI speak only these concepts and never a runtime's own feature names (no `kanban`, `block_kind`, `TaskFlow`).
- **Runtime-specific** is how one runtime provides it. It lives in that runtime's adapter (`src/runtime/<runtime>`) and channel plugin (`channels/<runtime>`), which map the runtime's own state onto the generic concept (a Hermes kanban task blocked for the person's input becomes a held task). New shared code asks the adapter or checks the appropriate announced capability. Central dispatch can branch on `RuntimeKind` to select the adapter, as in `src/runtime/mod.rs`. When changing code with an existing `RuntimeKind` branch, move it behind the adapter if that fits the current change's scope. Otherwise, file a follow-up.
- **Check feature support at its source.** A plugin's `hello` advertises supported runtime-backed capabilities for that connection. Use the bridge or device announcement or ask the adapter, as appropriate to the feature. For example, the bridge advertises `sandboxes` in `authenticated.capabilities` to eligible devices even when a sandbox has no runtime installed. When a feature is unsupported, hide the control or show a stated fallback.
- **Every spec and ADR that touches runtimes has a "Runtimes" section**: the generic concept, how each supported runtime maps onto it ("not supported, because …" and "to verify" are valid answers), and what a person sees where it is missing.
- **One team's way of working is not a concept.** How a team stages its work on a runtime (spec, design, build, review) is a use of that runtime; the app shows the stages or labels a runtime or agent reports and does not define its own.
