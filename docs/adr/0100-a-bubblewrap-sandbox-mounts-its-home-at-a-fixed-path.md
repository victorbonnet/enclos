---
status: proposed
---

# A bubblewrap sandbox mounts its home at a fixed path

On Linux, bubblewrap currently binds each sandbox home at its full host path (`~/.local/share/enclos/sandboxes/<name>/home`) and sets `HOME` to that path. In long-running autonomous sandboxes, agents frequently shorten or mistype that nested path (for example dropping `enclos/sandboxes/`), causing writes outside the sandbox home to fail and sending spurious policy requests to the host's person's phone. Exposing the host path also leaks the host user's name into sandbox configs and symlinks and makes sandbox-internal paths harder to move across hosts.

Decision (proposed), for the bubblewrap backend on Linux:

- **Mount the sandbox home at `/sandbox` inside the sandbox's mount namespace** and set `HOME=/sandbox` (with `TMPDIR` and runtime caches under `/sandbox`). On the host, the files remain in the existing sandbox home folder (`~/.local/share/enclos/sandboxes/<name>/home`).
- **Keep `/sandbox` as an own place** that no workspace may cover or target through a link, and apply Landlock rules and home masks against `/sandbox` inside the namespace.
- **Preserve existing sandboxes without silent breakage.** Existing bubblewrap sandboxes carry hardcoded absolute paths and symlinks pointing at their host sandbox home; apply `/sandbox` by default to newly created sandboxes (recorded in sandbox state), with existing sandboxes opting in through an explicit migration or keeping their recorded layout.
- **Translate `/sandbox` cleanly at the host boundary.** When the bridge reads artefacts or attachments reported by a channel plugin, or validates a policy request from a sandbox using `/sandbox`, it maps `/sandbox/...` strictly inside that sandbox's host home (refusing traversal, symlinks escaping the home and protected paths).

## Runtimes

- **Generic:** the runtime sees `HOME=/sandbox` on Linux sandboxes created with the fixed home layout; no runtime-specific path convention is introduced in the protocol or app.
- **Hermes:** installs and runs under `/sandbox/.hermes` with shorter, uniform paths across every Linux sandbox and host; its channel plugin reports `/sandbox/...` paths for artefacts and attachments, which the bridge resolves against the sandbox's host home.
- **OpenClaw:** installs and runs under `/sandbox/.openclaw` under the same rule; bridge translation handles any reported artefact or attachment paths identically.
- **macOS (Seatbelt):** not supported, because Seatbelt has no mount namespaces and cannot remap paths. Seatbelt sandboxes keep their host sandbox home (`~/.enclos/sandboxes/<name>/home`) and rely on rejecting mistyped sandbox-home policy requests before they reach the phone (issue #636).

## Considered options

- **Keep the host path and rely only on prompt rules or pre-tool hooks.** Rejected: hooks are per-team glue outside enclos, and host paths still leak into generated configs and symlinks.
- **Bind both `/sandbox` and the old host path simultaneously for every new sandbox.** Rejected: keeping the long host path visible re-introduces path confusion and host-username leakage.

## Consequences

- Eliminates nested host-path typos and the resulting bogus policy requests on new Linux sandboxes.
- Requires path-translation tests on the bridge (artefacts, attachments, policy requests) and updated bubblewrap escape probes before acceptance.
- Linux and macOS sandboxes differ in `$HOME` path string; scripts and agents remain portable by using `$HOME` / `~`.
