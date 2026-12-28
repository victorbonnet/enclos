---
status: proposed
---

# enclos updates the whole host at once, and restores it on failure

Amends [0042](0042-a-bridge-on-each-host-serves-the-mobile-app.md) and the [remote-control scope](../design.md#2-scope) for one more action of the host's person from a paired device. Departs from [0031](0031-a-service-restarts-when-its-runtime-settings-change.md)'s wait for running work, as [0074](0074-a-sandboxs-runtime-is-updated-on-request-and-restarts-at-once.md) does. Which build is offered is [0092](0092-a-host-follows-one-update-track-and-never-goes-back.md).

Today a person stops every sandbox and the bridge, runs the installer, runs `enclos init`, and starts everything again. A proxy left running through a migration refuses the newer database and its sandbox loses its network (#412). The channel plugins stay those of the old binary until each agent is configured again. And a person with only their phone can do none of it, nor repair a host whose bridge did not come back.

## Decision (proposed)

**One action, `enclos update`,** replaces the binary, migrates the databases, refreshes the channel plugin of each agent that has one, and starts again what ran. The app's Update does the same thing through the same code. It is always asked for; enclos never updates itself on its own.

**The whole host stops at once.** The person is shown the version they have, the new one, what changed, and what will be interrupted on every sandbox, and confirms once. The update then does not wait for running work. What changed is the release's notes, or the titles of the commits between two Dev builds, shown as text from outside.

**The bridge is a service first**, as 0042 decided: `enclos app start` installs it and `enclos app stop` removes it, with `enclos app serve` kept for the foreground (built). A bridge in the foreground cannot be started again for its user, so a host that runs one shows updates and offers the app none, and `enclos update` refuses until it is stopped.

**Only a build of enclos's own workflow is installed.** The host checks the archive's SHA-256 and its GitHub build provenance, with no GitHub account or other program: signed for this repository, by the release workflow on a version tag for Release, or by the Dev workflow on `main` for Dev. A build that cannot be checked is refused, with nothing stopped. So is one whose build number is not higher than the host's.

**One install at a time, and the binary is its own for that time.** Two installs, each with its own `ENCLOS_HOME`, may share one binary. The update copies and restores only the databases of the install it was asked for, so it refuses, with nothing stopped, while a service of another install names the same binary, and says which to remove first. From step 3 until the update is done or restored, the binary checks a mark beside it for every `ENCLOS_HOME`. It allows only the update's own steps, the services it starts and the recovery instructions described below. This keeps another install from migrating to a build that may be taken back. Another install that has no service migrates when it is next used, as after `install.sh` today. Where the binary's folder cannot be written, or who else uses it cannot be told, the update is refused.

**The order:**

1. Take the host's update turn, only while no runtime update runs or is unfinished, and check that no other install's service names the binary. Download and check the build, and have it look at the host without changing it: whether it can migrate these databases, whether there is room for the copies, and whether each agent's plugin can follow it (Runtimes, below). A failure here leaves everything running.
2. Read again what the person was shown to be interrupted. If it differs, do nothing and ask again.
3. Write down what runs and each sandbox's recorded state, then stop and remove the bridge and all other services of the install except the update service itself, and end every session. A removed service does not start at login, so nothing starts in the middle.
4. Copy the binary, `state.db`, `probe-sources.db` and `app.db` into the update's folder. The databases are copied through SQLite, since the last commits may be only in the log beside the file, and each copy is checked and flushed. Only then does the journal say that the copies are complete.
5. Stage the new binary beside the installed one, put it in place with one rename, and migrate.
6. Start the bridge without letting it take a device or reach an agent yet. Then, for each sandbox that ran, start its proxy, refresh its agents' channel plugins and start its runtime's services. A stopped sandbox stays stopped. A paused one gets back only the services its pause had kept, so that it can still be resumed. Recorded states and pauses are left as step 3 found them.
7. Check that the bridge opened its database and its port, and that the service manager keeps each service that ran before running for a few seconds. Then record the update as done, let the bridge serve, and remove the copies.

**A failure from step 3 to step 7 restores the host.** Stop what was started, recover the files as described below, put back any plugins refreshed, record the host as restored, start what ran and say what failed.

Before the snapshot is complete, the originals are untouched. Once the copies are complete, recovery puts back the old binary. While the update journal still says `Complete`, installation has not started and the updater has made no migrations, so recovery preserves later database commits. If a database present at the snapshot has disappeared at `Complete`, recovery stops and keeps the copies. At `Installing`, the original file identity shows the rename has not happened. Another copy of the old executable leaves that uncertain. In either case, divergent databases stop recovery and both versions are kept. When the candidate is in place, recovery puts the databases back before the binary so that a retry can still tell the replacement happened until all databases are synced. From `Installing` onward the new binary may already have run and changed the schema, even if its installation was never acknowledged. Rollback restores the saved databases for the old binary and removes databases absent at the snapshot. It also removes the newer SQLite logs.

The restore copies from the copies and never moves them, so it can be run again from the start until the journal says the host is restored, which it does once every file is back and flushed. Only then is anything started and the bridge let serve: from there on the databases hold new work, such as a message just accepted, and a restore started again only starts what does not run yet, and never puts a database back a second time. In the same way, once step 7 has recorded the update as done, nothing is restored.

**It finishes without whoever asked.** The update runs as a service of its own, `enclos.<install>.update`, from a copy of the old binary, so that neither the bridge's stop, a closed terminal nor the replaced file ends it. It hands each step that installs services, migrates or refreshes a plugin to the binary in the installed place, the new one or the one put back: a service names the program that installed it, and must not name a copy that is removed later. It writes each step to a journal before taking it. Started again after a crash or a power cut, it reads the journal and restores the host, unless the update was recorded as done or the host as restored, when it only finishes. If the restore itself fails, it stops, keeps the copies, and `enclos status` shows recovery instructions from the journal without opening a database.

**An unfinished journal closes the host to other commands.** From step 3, every command that opens one of the databases is refused, those that only show something included, since some change the bridge's database as they open it. The journal does this, and not only a lock, which a crash would release. The update's own steps and the services it starts are let through.

**No sandbox reads the update's folder.** It holds a copy of every conversation and the paired devices, and sandboxes run again while it is there. It is the user's alone, and joins the folders hidden from every sandbox on both backends, with a probe.

**What is not restored.** The audit log only grows, and records the update and its restore. Secrets do not change, since no other command runs. Files in sandbox homes, other than the channel plugins, stay as the runtimes left them, and what an agent did after step 6, such as a message it sent, is not undone. The sessions and network log entries recorded from step 6 until a restore are lost with the newer database, and the result says so.

**From the phone.** Only the host's person may ask, checked again at the preview, the confirmation and the result, with the one-use preview, operation ID and receipt of 0074. The phone names no version, address or command. The receipt lives in the journal, since `app.db` may be put back. The device loses its connection during the update and reads the result when the host returns. One push then says that the update finished, or failed and was restored. If the bridge does not come back at all, nothing can tell the phone, which shows the host as out of reach.

**Policies do not change.** A sandbox keeps its stored policy across an update, as today; `enclos policy refresh` still asks.

## Runtimes

- **Generic:** refreshing the channel plugin of each agent that has one, with what the installed binary carries. It runs the runtime's own commands in the sandbox, so it is done only where the runtime is about to start: during the update for a sandbox that ran, and at its next `sandbox start` or resume for one that was stopped or paused. A refresh that fails during the update restores the host; one that fails later is said by that command, and the agent keeps the plugin it has.
- **Hermes** and **OpenClaw:** the adapter puts the plugin in place as `runtime configure --channel app` does, without asking for the agent's settings or token again. That it can be done without touching them is to verify for both.
- **Where the installed runtime is too old for the new plugin** (OpenClaw declares the release it needs): the agent keeps the plugin it has, and the result names the sandbox and says to update its runtime. When the new build speaks another protocol version than that plugin, the agent would lose the app, so step 1 refuses the update and names the runtimes to update first.
- **Where a runtime has no channel plugin:** nothing to refresh.

## Considered options

- **Update one sandbox at a time.** The migration reaches them all at once, and an old proxy cannot read the new database.
- **Keep both versions running during the move.** Every migration would have to be readable by the build before it, for the sake of a few seconds.
- **No restore, only an error.** Simpler, but a failure would need a terminal on the host, which the person with a phone does not have.
- **Undo the migrations instead of copying.** Each one would need a reverse that is tested, and some lose data.
- **A checksum alone.** It comes from the same release as the archive, so it shows a broken download and not a replaced one.
- **A signing key of our own.** Smaller to check, but a key to keep and replace; releases already have provenance.

## Slices

1. The bridge as a service.
2. Build numbers and Dev builds.
3. A prototype of steps 3 to 7 and of the restore, killed at each step of both on macOS and Linux, with a second install on the same binary, and of the provenance check. Its results go in this ADR before it is accepted.
4. `enclos update` and `enclos status`.
5. The bridge's protocol.
6. The app: the track, the badge, the update and its result.

Built so far: the bridge as a service, the build numbers and Dev builds, and a hidden `enclos update` for Linux that takes a downloaded build in the person's terminal ([design](../design.md#updating-enclos) says what it does and leaves out). The prototype of slice 3 has not run on a real host.

## Consequences

- One sandbox whose runtime does not come back restores the whole host. Starting what ran before is the promise, and half a host updated would be harder to explain.
- The copies need free space for every database, and the stop is longer on a slow disk.
- Checking provenance adds a dependency that reads Sigstore bundles, and a trust root that has to be kept current. Which one is for the prototype to settle.
- A host moves to the first build with `enclos update` by hand, with the steps it has today.
