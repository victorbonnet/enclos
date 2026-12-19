# Candidate recovery coordinator (fixture only)

A separate candidate, kept apart from `stage3_recovery.py` and
`README.md` in this directory, which it does not change. It is a standalone
Python sketch of a recovery coordinator over a narrow service-manager
interface. It is not enclos product code. It does not complete stage 3, and
it is not evidence about native service manager behavior, production
fencing, compiled policy or power-loss durability.

It runs only inside a fixture root it creates under the system temporary
directory, and only against `SyntheticManager`, a synthetic adapter that
keeps service states in a JSON file in that root. It never starts a process
and never calls launchd or systemd. Standard library only (Python 3.9+,
`fcntl`).

## Files

- `candidate_recovery.py`: the coordinator, the fixture root and the
  synthetic adapter.
- `test_candidate_recovery.py`: `unittest` cases. Classes named
  `SyntheticControl*` exercise the candidate's own logic against the
  synthetic adapter. `NativeEvidence` is separate and skipped, because no
  native evidence is collected.

## Model

- **Fixture root.** `FixtureRoot.create(parent, n)` refuses a parent outside
  the temporary directory. It creates `cand-fixture-<random id>` with an
  exclusive `mkdir`, mode `0700`, plus an owner record and `n` random labels
  (`cand-<fixture id>-<random>`). `FixtureRoot.open` checks the canonical
  path, uid, mode, owner record and labels. The coordinator accepts only the
  root's labels and only a synthetic adapter bound to the same fixture.
- **Manager interface.** `query`, `start`, `stop`, `load` and `unload` return
  `ManagerReply(outcome, state)`, where the outcome is `ok`, `unknown` or
  `error`. An adapter exception counts as `error`. The supported states are
  `running`, `stopped` and `unloaded`; any other state refuses with
  `unsupported_state`. The coordinator confirms every action with a query.
  Each synthetic query and transition reads the persisted inventory, even
  when the adapter was constructed before another coordinator ran. The
  fixture lock spans each coordinator run or recovery. Direct adapter calls
  outside the coordinator do not take that lock and must be serialized by
  the test.
- **Admission** refuses before any write or service action when the journal
  directory is not empty (`unfinished_run`), when a run directory has no
  journal (`stray_run_artifacts`), on an invalid or oversized change
  (`invalid_change`), on an unsafe target (a symlink, a hard link, a missing
  or symlinked parent: `unsafe_target`), on a conflicting temporary file
  beside a target (`unsafe_tmp`), when a prior state is `unknown`,
  `error` or unsupported, or when another coordinator holds the lock
  (`locked`).
- **Run.** The coordinator journals its intent: a random run id, the prior
  inventory and the hashes of the change, never the change's bytes. It then
  stops each running service and confirms the stop, confirms that nothing is
  running, snapshots the changed files into `runs/<run id>/snapshot`, applies
  the change, optionally verifies it, and records `committed`. Finally it
  restores the exact prior inventory and cleans up. Each step that writes
  updates the journal first.
- **Recovery** (`recover()`) validates the journal strictly, queries every
  label before acting, and, for an uncommitted change, quiesces again and
  plans every file before writing any. A file whose content is the original
  is left alone, the journaled new content is restored from a hash-checked
  snapshot, and anything else refuses (`unexpected_content`). A
  `data_restored` flag stops a later replay from reverting the files again.
  Recovery refuses a mutating or mutated journal that claims services were
  restored before data. Target writes use exclusive temporary names with
  the run ID. Recovery checks the phase, hash and mode before discarding
  interrupted target writes after quiescence. It preserves ambiguous entries,
  including older temporary names without a run ID.
  Recovery then restores the prior inventory and cleans up.
- **Cleanup** removes only the snapshot names the journal planned, and their
  temp files. It verifies every one first (a private regular file, its hash
  where recorded) and refuses on any other entry (`cleanup_unverified`),
  leaving everything in place. It uses no recursive delete, at most
  `2 * MAX_FILES` unlinks and two `rmdir` calls, and removes the journal last.

The sweep tests interrupt at every named boundary of a run and of a recovery,
including after each temp file is synced (`SimulatedInterruption`, a
`BaseException`). They restart with a new adapter and coordinator in the same
process, recover, and check the data, the exact inventory and that no
artifact is left.

## Command

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s prototype/stage3 \
  -p test_candidate_recovery.py -v
```

## Unsupported or unproven (refuses or is untested)

- The only adapter is synthetic. A native adapter for launchd or systemd,
  its failure modes, timeouts, ordering between services and restart
  policies are not built or tested. A real manager may not be idempotent the
  way the synthetic adapter is.
- The fsync sequence is modelled, not proven. An in-process interruption is
  not a power loss or a separate process ending.
- `flock` on a fixture file is not production fencing. Nothing defends
  against a writer that ignores the lock, or against TOCTOU changes between
  checks and writes beyond the re-checks listed above.
- States other than running, stopped and unloaded (for example failed,
  activating or masked) refuse. They are never mapped.
- A forward failure does not roll back on its own: it leaves the journal for
  an explicit `recover()`.
- An interrupted journal write blocks admission. Recovery discards the
  temporary record only if it matches an initial admission or a valid next
  step for the published journal.
- If cleanup refuses, services and data are already restored, but the
  journal and the run directory stay until a person removes the unexpected
  entry.
- Change bytes are not journaled, so recovery never re-applies an
  interrupted change: it only rolls back, unless the change was committed.
- Only file content and permission bits are restored; ownership, xattrs and
  ACLs are not. Missing parent directories refuse rather than being created.
- Checked on Linux only.
- No launchd fixture adapter was built, and the hosted macOS path was not run;
  native manager evidence is absent. No actual process interruption was attempted:
  the restart sweep raises an in-process `BaseException` at simulated boundaries.
- Not covered: the last write immediately before quiescence; an autonomous restart
  or stop timeout; injected filesystem write/rename/fsync failures; concurrent
  target changes; an independently controlled second installation; or live
  process/child teardown. Synthetic error and unconfirmed-stop responses are
  covered, but they are not native manager refusal or liveness evidence.
- The inventory is limited to running, stopped and unloaded. Process identity,
  health, paused intent, service definition/install state and dependency order
  are not represented. There is no separate platform adapter contract exercise.

## Runtimes

Generic: services of a sandbox and their prior inventory, as a recovery
coordinator sees them. No runtime is modelled. How Hermes or OpenClaw
services map onto these states is to verify.
