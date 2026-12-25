# Export and import agents

An Enclos export carries the agent's runtime data, runtime-held logins, Enclos-granted credentials, display name, photo and direct mobile-app conversation history, including attachments and historical questions and approvals. The runtime adapter owns its data format; shared engine code streams opaque bytes and never extracts the runtime archive on the host.

```sh
enclos agent export old/comptoir-dev --to gege.enclos
# Stop the source before activating another copy of its bots or scheduled work.
enclos sandbox stop old
enclos agent import new/comptoir-dev --from gege.enclos
```

Exports contain credentials in plaintext. They are created with mode `0600`, published only after writing completes, and must be kept private. Values never appear in CLI results, dry-run plans or audit entries. An export briefly pauses the source sandbox's runtime services to copy its data, then resumes those previously installed, including when export fails. For a stopped runtime, the exporter receives private staged copies of its declared file credentials; those copies are removed afterward, including on failure. Service credential delivery is unchanged. Interactive writers should be stopped separately; a detected file change refuses the export.

Import works between hosts and between sandboxes on one host. The destination must have the same runtime installed and the destination agent name must be fresh. An exported Hermes built-in agent can be restored under a fresh named agent; an existing built-in agent is not overwritten. Neither operation deletes the source. A host receiving app history must already be paired: the destination's host person owns the imported conversations, without transferring any source person's access.

Enclos restores granted credentials under newly allocated destination secret names and gives their environment bindings only to the imported agent. A variable already granted to the whole destination sandbox refuses import before runtime data changes: reconcile the global and imported agent bindings first. It retains the destination's network, filesystem, resource and other agents' policy. The source policy is carried as reference information, not applied as authority. Runtime settings and app-channel sockets are regenerated for the destination. The app-channel token is rotated and the destination's signing key is retained.

App conversations, messages, questions and attachments receive new destination identifiers and message sequences. The runtime adapter receives the conversation mapping so it can rebase its session routing. Existing destination history and phone caches stay valid. Pending questions become expired history, answered questions are confirmed as history, and policy requests become closed and unavailable; no pending delivery or execution grant is replayed. Source conversation titles, timestamps, archived state and read positions are preserved.

While an agent of the destination works, the import waits up to 30 minutes for it, then gives up with nothing changed; `--restart-now` does not wait and cuts the work. A running destination runtime is paused for import and resumes only after runtime data, credentials, history and presentation succeed. A failed import can leave a partially imported agent; its runtime stays stopped and the error says to inspect it before restarting. Export files and the source remain available for recovery. `--dry-run` validates checksums, metadata, destination availability and history ownership without importing anything.

Imported photos use the bridge's normalization: a bounded decode and a 256×256 JPEG re-encode that strips metadata and trailing bytes. Presentation imports are recorded in the device log, and the running bridge delivers their revisions to connected paired devices within its three-second collection interval.

To restore only presentation on an agent already migrated:

```sh
enclos agent import new/comptoir-dev --from gege.enclos --metadata-only
```

An export unpacks to at most 32 GiB and 1,000,000 files and folders. Export refuses more, and so does import. The user's own commands in `~/bin` and `~/.local/bin` of the sandbox home are carried and run inside the destination sandbox: import only an export you trust as you would its agent.

## What belongs to the host

An agent export is not a whole-host backup. Device pairings, private bridge/signing keys, host access grants, shared group conversations and other agents' histories remain with their host. Files outside the sandbox home and external services are dependencies to migrate or grant separately. Credentials that were never granted to the exported agent are not collected from Enclos's secret store.

Hermes exports preserve raw profile files, memories, skills, plugin source, runtime sessions and databases, including committed SQLite WAL data. Shared runtime logins, plugins and skills are made available in the imported profile without replacing the destination's global runtime login. Shared user files from the sandbox home are included; conflicting destination files are refused rather than overwritten. Referenced native prune originals in `cache/pruned` are preserved and their pointers are relocated to the imported profile. Missing, linked or unsafe durable pointers refuse transfer; ordinary path prose and the truncated messages and snippets that native session search displays do not select cache files and are left unchanged. Pointers to another profile's `cache/pruned` inside messages that native session search recovered from that profile are left unchanged as quoted text, and that profile's files are never included; such pointers anywhere else still refuse transfer. An older Hermes export that references `cache/pruned` originals and was made by a version that did not carry them is refused on import with `missing durable archive`; re-export from the source host, which requires both an Enclos build on that host that carries the referenced originals and the originals to still exist there. Rebuilt installations, other caches, virtual environments, dependency downloads, startup files of the shell, git and the login session (`.zshenv`, `.gitconfig`, `.config/fish`, `.config/systemd` and the like, dropped from an older export too), older runtime backup folders and live process/socket state are omitted. Foreign executable bytes are retained outside the imported agent's executable paths and may need a native replacement. Expired or revoked provider logins still require signing in again.

## OpenClaw transfers

OpenClaw 2026.11.5 or newer exports use `openclaw-data-v1`. They preserve the native agent ID and require the same absolute sandbox home path on the destination: native database ownership and opaque Codex continuation records cannot currently be renamed or relocated through a supported native API. Use matching sandbox names and host user/home paths. The destination native agent and workspace must be fresh.

The adapter creates, verifies and restores native SQLite snapshots, retains per-agent Codex files and agent-scoped global Codex bindings, and materializes persisted shared provider logins into the destination agent’s local store through native APIs. Destination global accounts are retained. Workspaces, authored shared skills and shared home files, startup files aside as for Hermes, are preserved; conflicting shared settings or files refuse the import. Enabled npm plugins with verified exact versions are installed for the destination CPU. Enabled local plugins and custom shared native session stores currently refuse export.

Older Codex records with no native conversation route are retained as inactive reference data with their captured rollout files, after unique thread ownership is checked across configured agent homes. They do not recreate a route or relocate pre-Enclos absolute paths. Adjacent legacy session files and native import archives are also retained outside native discovery paths. Whole-host native upgrade recovery captures (`.openclaw.update-captures`) are excluded from export and refused on import. Registered conversation bindings remain unsupported and refuse export.

Bridge routes retain their original native peer and rebind the imported conversation to the destination host person. Outboxes and receipts are empty. Native snapshots containing runnable input, active turns or unresolved recovery/delivery state refuse transfer. Persisted Codex queue entries, goals and deferred goal continuations also refuse this format; the adapter does not edit protected native tables to clear them. Export an idle source and stop it before activating the destination. Shared messaging accounts, bindings, cron and hooks remain source-host configuration, saved as reference rather than enabled at the destination. Runtime installations and generated caches, including temporary Codex launch binaries, are rebuilt; expired provider credentials still require login.

## Format, version 2

The framing remains the ASCII prefix `ENCLOS_AGENT_EXPORT_V1\n`, a four-byte big-endian header length and UTF-8 JSON of that length. The header is at most 64 KiB. Its `schema_version` is `2`, and it contains:

- `runtime`, `source_agent` and `presentation` (nullable normalized `display_name` and base64url `photo`; legacy `avatar` fields are accepted).
- `runtime_format`: an opaque adapter-owned format identifier, such as `hermes-data-v1`.
- `state`: the byte length and SHA-256 of the following Enclos JSON data section.
- `payload_bytes` and `payload_sha256`: the length and SHA-256 of the opaque runtime payload after that section.

The Enclos section contains credential bindings, logical app history and attachments, and source policy context. It is bounded at 256 MiB; each app attachment is at most 25 MiB. The runtime section is bounded at 32 GiB, including both export passes and import validation. The Hermes exporter also enforces that bound as it writes. An export exceeding a bound fails explicitly and does not publish a partial file. Runtime payloads are streamed from the opened export into one protected staged file; the runtime reads that same file without another copy. Whole-file audit digests are computed during IO. Unsupported versions/formats, unknown fields, invalid names/photos, invalid cross-references, truncation, checksum mismatches and trailing bytes are refused before restoring data. Checksums detect corruption; they do not authenticate an export's author.

Version 1 presentation-only exports remain readable. They do not acquire credentials or app history that were absent when written. Raw runtime imports through `agent add --from` retain the runtime's own export/import behavior, including any runtime redaction.


OpenClaw imports require a destination at least as recent as the source runtime.
The export keeps settings as native file references to enclos secrets. The
destination creates fresh secret names, grants them to the imported agent and
points the imported references at its protected secrets file. Older OpenClaw
exports made before settings references were preserved need to be exported again.

Run the import with `--dry-run` to see each npm package and its declared
capabilities as part of the plan. To authorize the import, pass `--yes` and
one `--accept-plugin PACKAGE@VERSION` flag for each listed package. enclos
compares that list with the packages in the runtime archive before installing.
The import quarantines ELF executables built for another architecture.
