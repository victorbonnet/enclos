# Stage-3 recovery prototype (simulation only)

A standalone Python prototype of journaled replacement of a sandbox home's
runtime files, with recovery after an interruption. It exists to make the
recovery ordering concrete and testable. It is not enclos product code, it
does not complete stage 3, and nothing here is evidence about the real
updater, a real host or a real service manager.

Everything runs on temporary fixture directories. Nothing touches a live
host, an installed enclos, credentials or a service manager. Standard library
only (Python 3.9+).

## Files

- `stage3_recovery.py`: the prototype and a fixture-only CLI.
- `test_stage3_recovery.py`: finite `unittest` cases (about 30, around 1–2 s).

## Model

A fixture has two sandbox homes, `homes/a` and `homes/b`, a home registry
(`state/homes.json`) and an ownership record (`state/ownership.json`). The
demo plan replaces `bin/runtime` and `config/runtime.json` in home `a`, adds
`lib/plugin.so`, and stops and starts two services, `proxy` and `runtime`.
Home `b` must never change.

1. **Preflight**, before any write and before any service-stop callback.
   It refuses when:
   - a journal from an unfinished update exists (`unfinished_update`);
   - a target is shared with another home: a symlink in another home
     resolves into home `a`, a target has more than one hard link, or the
     ownership record marks it `shared` (`shared_binary` for the plan's
     binary, `shared_path` otherwise);
   - ownership is unknown: no ownership entry naming home `a`, the file's
     uid differs from the current uid, the home is not registered, or
     another home cannot be scanned (`ownership_unknown`);
   - a path is unsafe: not a regular file, a symlinked parent, `..`
     (`unsafe_path`).
2. **Apply**, with a journal at `state/stage3/journal.json` whose phase moves
   through `prepared` → `backed_up` → `stopping_services` → `mutating` →
   `committed`. Backups are written before the first stop; the
   `stopping_services` phase is recorded before the first stop callback so
   recovery restores services even if the process ends inside a stop.
3. **Recovery**, in two separate steps:
   - *File restoration.* Only if the journal reached `mutating`: first
     quiesce (stop) all journaled services so none remain running while
     files are restored, then preflight-validate every target and needed
     backup before writing or unlinking anything. Each target is compared
     with its original and new hashes: original → left alone; new →
     restored from a hash-checked backup (or removed, for a file the update
     added); anything else → `RecoveryRefused("unexpected_content")` before
     any restore write, leaving all target files unchanged. Then a
     **files-restored record** (`state/stage3/files-restored.json`,
     carrying the journal id) is written durably. While it exists for that
     journal id, later recoveries skip file restoration entirely, so files
     that services changed after the restore are not reverted. A record
     with another journal id is ignored.
   - *Service-manager restoration.* Only if the journal reached
     `stopping_services`: start each journaled service on the restored
     files. The phase moves to `rolled_back`, then backups, the record and
     finally the journal are removed. The journal's absence means "done".

   (The brief calls the record a "files-restored marker". `GLOSSARY.md`
   already defines **Marker** as a session-membership file, so the prototype
   says "record".)

Every durable write in `DurableFS.write` is explicit: write a temp file next
to the target, `fsync` it, `os.replace` it over the target, `fsync` the
parent directory. Unlinks also `fsync` the parent directory. Tests assert
this order from an operation log.

## Named boundaries (simulation-only interruption hook)

`Updater(hook=...)` calls the hook with a name at each boundary below.
`InterruptAt(name)` raises `SimulatedInterruption` (a `BaseException`, so
the updater's `except Exception` does not catch it) the first time `name` is
reached. The CLI turns it into `os._exit(75)`.

Apply (both paths):
`apply.journal_prepared`, `apply.backup:<file>`, `apply.backed_up`,
`apply.stop_intent_recorded`, `apply.stopped:<service>`, `apply.mutating`,
`apply.replace:<file>.tmp_synced` (temp file synced, target not yet
replaced), `apply.replaced:<file>`.

Apply success: `apply.started:<service>`, `apply.committed`, `apply.cleaned`.

Recovery: `recovery.stopped:<service>`, `recovery.restore:<file>.tmp_synced`,
`recovery.restored:<file>`, `recovery.files_restored_record_written`,
`recovery.service_restored:<service>`, `recovery.rolled_back`,
`recovery.cleaned`.

`python3 stage3_recovery.py boundaries --root DIR` prints the exact list for
the demo plan; a test checks that list against an actual run.

## Commands

All commands are finite. Run from the repository root. The tests write
nothing outside temporary directories; `PYTHONDONTWRITEBYTECODE=1` avoids a
`__pycache__` in the tree.

```sh
# Syntax check
python3 -c 'import ast,sys; [ast.parse(open(p).read(), p) for p in sys.argv[1:]]' \
  prototype/stage3/stage3_recovery.py prototype/stage3/test_stage3_recovery.py

# Tests
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s prototype/stage3 -v
```

Manual walk-through of an interrupted mutation and a restart (fixture only,
fake service manager state in `$D/fx/fake-service-manager.json`):

```sh
D=$(mktemp -d)
python3 -I prototype/stage3/stage3_recovery.py fixture --root "$D/fx"
python3 -I prototype/stage3/stage3_recovery.py apply --root "$D/fx" \
  --interrupt-at apply.replaced:bin/runtime ; echo "exit $?"   # exit 75
python3 -I prototype/stage3/stage3_recovery.py status  --root "$D/fx"   # phase: mutating
python3 -I prototype/stage3/stage3_recovery.py recover --root "$D/fx"   # rolled_back
python3 -I prototype/stage3/stage3_recovery.py status  --root "$D/fx"   # phase: null
rm -rf "$D"
```

Refusal before stop: `fixture --variant shared-symlink` (or `shared-hardlink`,
`shared-dir-symlink`, `ownership-missing`, `ownership-shared`), then `apply`:
exit 2 with the refusal code and no fake service call recorded.

## What the tests show (in this simulation)

- Durable-write order, and that an interruption before `os.replace` leaves
  the target intact and a temp file that recovery removes.
- Preflight refusal for each shared/unknown variant, with no service
  callback, no hook call, no file operation and no state directory.
- An interrupted mutation (`apply.replaced:bin/runtime`, inside a durable
  write, inside the stop callbacks) followed by recovery in a new `Updater`,
  and repeated recovery as a no-op with no service calls.
- An interrupted recovery (`recovery.restored:bin/runtime`,
  `recovery.service_restored:proxy`), including interruption after
  `apply.started:runtime` followed by mid-restore interruption, asserting
  services are stopped while restore is underway and running once recovery
  completes.
- The files-restored record: written with the durable sequence, names the
  journal, makes a later recovery skip file restoration (no writes in the
  home, a post-restore change kept); without it, recovery refuses rather
  than overwrite (and all-target preflight validation leaves the home
  snapshot unchanged when a later target has unexpected content); a record
  for another journal is ignored.
- A sweep that interrupts at every apply boundary and every recovery
  boundary, restarts, recovers, and checks home `a` (rolled back, or updated
  if interrupted after commit), running fake services, no leftover state.
- Home `b` is byte-, mode- and inode-identical after every scenario, and no
  file operation names a path in it.
- Two CLI runs in separate processes: `os._exit` at a boundary, then
  recovery in a new process.

## Limitations

- **Not a durability proof.** The fsync sequence is modelled, not verified.
  Neither an in-process exception nor `os._exit` is a power loss or a kernel
  crash; page-cache, filesystem and device behavior (ordering, write
  caches, `fsync` on directories, network or FUSE filesystems) is untested.
- **The service manager is fake.** `FakeServiceManager` records calls and a
  running set. Real systemd `--user` or launchd behavior (ordering, failure
  modes, timeouts, unit state, restart policies) is untested. Recovery
  starts every journaled service again if interrupted during service
  restoration; this is assumed idempotent, which the fake is and a real
  manager may not be.
- **Ownership is a fixture model.** A JSON ownership record, the uid and
  a scan of the other registered homes stand in for real ownership. A hard
  link or symlink from outside the registered homes is caught only through
  the link count (hard links) or not at all (symlinks).
- **No locking and no TOCTOU defence** between preflight and mutation, or
  against a concurrent updater.
- Missing parent directories are refused, not created; xattrs, ACLs and file
  ownership are not preserved; only the permission bits are.
- If service restoration fails, the journal and record stay and services
  remain as the fake left them until a later recovery.
- Run on Linux only; macOS behavior is not checked.

## Rust service recovery

`src/service/recovery.rs` (Linux only) is a Rust building block for the
service side of this ordering: a bounded inventory of the services that ran
under a label prefix, a durable journal of exactly those, their stop, and
their restore after an interruption. Its module documentation gives the API,
journal format, phases and limits. It is tested against the fake service
manager only; it takes no writer lock, is not wired into any command, and is
no evidence of native systemd or launchd behavior.

## Runtimes

Generic: a sandbox home's files and its services, as an update and its
recovery see them. How Hermes or OpenClaw lay out their binary, config and
services in a home is not modelled here: to verify.
