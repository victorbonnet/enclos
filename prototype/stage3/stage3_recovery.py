#!/usr/bin/env python3
"""Stage-3 recovery prototype: journaled file replacement in one sandbox home.

SIMULATION ONLY. This file is a standalone prototype, not enclos product code.
It works on temporary fixture directories and never touches a real host, an
installed enclos, credentials or a real service manager. The service manager
used by tests and by the CLI is `FakeServiceManager`, which only records calls:
real service manager behavior (systemd --user, launchd) is untested here.

What it models
--------------
* A durable write: write a temp file, fsync it, atomically replace the target,
  fsync the parent directory (`DurableFS.write`). Running this sequence does
  not prove power-loss durability; see README.md.
* An update of one sandbox home in phases recorded in a journal, with backups
  taken before any mutation.
* Recovery that quiesces journaled services before restoring files, writes a
  persistent files-restored record, then starts services after restore.
* A conservative preflight that refuses before any service-stop callback when
  a target file is shared with another home or its ownership is unknown.
* A simulation-only interruption hook called at named boundaries.

Standard library only. Python 3.9+.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
import uuid
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, Iterable, List, Optional

STATE_DIR = Path("state") / "stage3"
JOURNAL = "journal.json"
FILES_RESTORED = "files-restored.json"
BACKUP_DIR = "backup"
TMP_SUFFIX = ".stage3-tmp"
HOMES_REGISTRY = Path("state") / "homes.json"
OWNERSHIP = Path("state") / "ownership.json"
FAKE_MANAGER_STATE = "fake-service-manager.json"

# Journal phases, in order. Recovery compares positions in this tuple.
PHASES = (
    "prepared",           # journal written, nothing backed up or changed
    "backed_up",          # every existing target has a durable backup
    "stopping_services",  # services may be stopped from here on
    "mutating",           # target files may differ from the originals
    "committed",          # update finished; only cleanup remains
    "rolled_back",        # recovery finished; only cleanup remains
)

# Exit code the CLI uses for a simulated interruption.
INTERRUPTED_EXIT = 75

Hook = Callable[[str], None]


def _phase_at_least(phase: str, other: str) -> bool:
    return PHASES.index(phase) >= PHASES.index(other)


# --------------------------------------------------------------------------
# Errors and the simulation-only interruption hook
# --------------------------------------------------------------------------


class SimulatedInterruption(BaseException):
    """Raised by a simulation hook to stop execution at a named boundary.

    It derives from BaseException so ordinary `except Exception` handlers in
    the updater do not catch it: the update stops as if the process ended.
    This is an in-process simulation, not a crash or a power loss.
    """

    def __init__(self, boundary: str):
        super().__init__(boundary)
        self.boundary = boundary


class PreflightRefused(Exception):
    """The update was refused before any write or service callback."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class RecoveryRefused(Exception):
    """Recovery found a state it will not resolve without a person."""

    def __init__(self, code: str, detail: str):
        super().__init__(f"{code}: {detail}")
        self.code = code
        self.detail = detail


class VerifyFailed(Exception):
    """The post-replacement check rejected the new files."""


class FakeServiceError(Exception):
    """A failure injected into FakeServiceManager."""


def no_hook(_boundary: str) -> None:
    return None


class InterruptAt:
    """Simulation-only hook: interrupt the first time `name` is reached.

    With `name=None` it only records the boundaries it saw.
    """

    def __init__(self, name: Optional[str] = None):
        self.name = name
        self.fired = False
        self.seen: List[str] = []

    def __call__(self, boundary: str) -> None:
        self.seen.append(boundary)
        if self.name is not None and boundary == self.name and not self.fired:
            self.fired = True
            raise SimulatedInterruption(boundary)


# --------------------------------------------------------------------------
# Durable file operations
# --------------------------------------------------------------------------


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tmp_path_for(path: Path) -> Path:
    return path.parent / f".{path.name}{TMP_SUFFIX}"


class DurableFS:
    """Explicit durable-write sequence with an operation log for tests."""

    def __init__(self, hook: Hook = no_hook):
        self.hook = hook
        self.log: List[tuple] = []

    def write(self, path: Path, data: bytes, mode: int = 0o644,
              boundary: Optional[str] = None) -> None:
        """Temp file, fsync file, atomic replace, fsync parent directory.

        If `boundary` is set, the hook is called as `<boundary>.tmp_synced`
        after the temp file is synced and before it replaces the target.
        """
        path = Path(path)
        tmp = tmp_path_for(path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
        flags |= getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp, flags, 0o600)
        try:
            view = memoryview(data)
            while view:
                written = os.write(fd, view)
                view = view[written:]
            self.log.append(("write_tmp", str(tmp)))
            os.fchmod(fd, mode)
            os.fsync(fd)
            self.log.append(("fsync_file", str(tmp)))
        finally:
            os.close(fd)
        if boundary is not None:
            self.hook(f"{boundary}.tmp_synced")
        os.replace(tmp, path)
        self.log.append(("replace", str(path)))
        self.fsync_dir(path.parent)

    def unlink(self, path: Path) -> bool:
        path = Path(path)
        try:
            os.unlink(path)
        except FileNotFoundError:
            return False
        self.log.append(("unlink", str(path)))
        self.fsync_dir(path.parent)
        return True

    def fsync_dir(self, directory: Path) -> None:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        self.log.append(("fsync_dir", str(directory)))

    def makedirs(self, directory: Path) -> None:
        directory = Path(directory)
        missing = []
        cur = directory
        while not cur.exists():
            missing.append(cur)
            cur = cur.parent
        for d in reversed(missing):
            os.mkdir(d, 0o700)
            self.log.append(("mkdir", str(d)))
            self.fsync_dir(d.parent)


def file_state(path: Path) -> Optional[dict]:
    """Content hash and mode of a regular file, or None if absent."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise RecoveryRefused("unexpected_type", f"{path} is not a regular file")
    data = Path(path).read_bytes()
    return {"sha256": sha256(data), "mode": stat.S_IMODE(st.st_mode)}


# --------------------------------------------------------------------------
# Fake service manager (tests and CLI only)
# --------------------------------------------------------------------------


class FakeServiceManager:
    """FAKE service manager: records stop/start calls, manages nothing.

    Real service manager behavior (systemd --user, launchd, ordering, unit
    state, failures, timeouts) is untested by this prototype. `fail_on` holds
    (op, service) pairs that raise FakeServiceError once each.
    """

    is_fake = True
    DESCRIPTION = "fake: records calls only; real service manager behavior untested"

    def __init__(self, running: Iterable[str] = (), fail_on: Iterable[tuple] = (),
                 state_path: Optional[Path] = None):
        self.running = set(running)
        self.calls: List[tuple] = []
        self.fail_on = set(fail_on)
        self.state_path = Path(state_path) if state_path else None
        if self.state_path and self.state_path.exists():
            saved = json.loads(self.state_path.read_text())
            self.running = set(saved["running"])
            self.calls = [tuple(c) for c in saved["calls"]]

    def describe(self) -> str:
        return self.DESCRIPTION

    def stop(self, service: str) -> None:
        self._call("stop", service)
        self.running.discard(service)
        self._save()

    def start(self, service: str) -> None:
        self._call("start", service)
        self.running.add(service)
        self._save()

    def _call(self, op: str, service: str) -> None:
        self.calls.append((op, service))
        self._save()
        if (op, service) in self.fail_on:
            self.fail_on.discard((op, service))  # injected failures fire once
            raise FakeServiceError(f"injected failure: {op} {service}")

    def _save(self) -> None:
        # The fake's own state is test scaffolding; it is not the journal.
        if self.state_path is None:
            return
        tmp = tmp_path_for(self.state_path)
        tmp.write_text(json.dumps({
            "fake": True,
            "note": self.DESCRIPTION,
            "running": sorted(self.running),
            "calls": self.calls,
        }, indent=2))
        os.replace(tmp, self.state_path)


# --------------------------------------------------------------------------
# Plan, preflight
# --------------------------------------------------------------------------


@dataclass
class Plan:
    home: str
    files: Dict[str, bytes]          # path relative to the home -> new content
    services: List[str]
    binary: str                      # relative path of the runtime binary
    modes: Dict[str, int] = field(default_factory=dict)


@dataclass
class Result:
    outcome: str                     # committed | rolled_back | nothing_to_recover
    service_manager: str
    reason: Optional[str] = None


def _load_json(path: Path, code: str, what: str):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise PreflightRefused(code, f"cannot read {what}: {exc}") from None


def _inside(real: str, base_real: str) -> bool:
    return real == base_real or real.startswith(base_real + os.sep)


def preflight(root: Path, plan: Plan) -> None:
    """Refuse unless every target is provably owned by `plan.home` alone.

    Called before any journal write and before any service callback.
    """
    root = Path(root)
    if os.path.lexists(root / STATE_DIR / JOURNAL):
        raise PreflightRefused("unfinished_update", "a journal exists; run recovery first")
    homes = _load_json(root / HOMES_REGISTRY, "ownership_unknown", "home registry")
    if not isinstance(homes, list) or plan.home not in homes:
        raise PreflightRefused("ownership_unknown", f"home {plan.home!r} is not registered")
    if plan.binary not in plan.files:
        raise PreflightRefused("unsafe_plan", "the plan must name its binary among its files")
    ownership = _load_json(root / OWNERSHIP, "ownership_unknown", "ownership record")
    if not isinstance(ownership, dict):
        raise PreflightRefused("ownership_unknown", "ownership record is not a mapping")

    homes_dir = root / "homes"
    home_dir = homes_dir / plan.home
    try:
        if not stat.S_ISDIR(os.lstat(home_dir).st_mode):
            raise PreflightRefused("unsafe_path", f"{home_dir} is not a directory")
    except FileNotFoundError:
        raise PreflightRefused("ownership_unknown", f"{home_dir} is missing") from None
    home_real = os.path.realpath(home_dir)

    def shared_code(rel: str) -> str:
        return "shared_binary" if rel == plan.binary else "shared_path"

    inodes: Dict[tuple, str] = {}
    reals: Dict[str, str] = {}
    for rel in plan.files:
        pure = PurePosixPath(rel)
        if (not rel or pure.is_absolute() or ".." in pure.parts or str(pure) != rel):
            raise PreflightRefused("unsafe_path", f"bad relative path {rel!r}")
        # Every component below the home must be a real directory, no symlinks.
        cur = home_dir
        for part in pure.parts[:-1]:
            cur = cur / part
            try:
                if not stat.S_ISDIR(os.lstat(cur).st_mode):
                    raise PreflightRefused("unsafe_path", f"{cur} is not a directory")
            except FileNotFoundError:
                raise PreflightRefused("unsafe_path", f"{cur} is missing") from None
        owner = ownership.get(f"{plan.home}/{rel}")
        if owner == "shared":
            raise PreflightRefused(shared_code(rel), f"{rel} is recorded as shared")
        if owner != plan.home:
            raise PreflightRefused("ownership_unknown", f"no ownership entry for {plan.home}/{rel}")
        target = home_dir / rel
        reals[os.path.realpath(target)] = rel
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            continue  # a new file; its ownership entry was still required
        if not stat.S_ISREG(st.st_mode):
            raise PreflightRefused("unsafe_path", f"{rel} is not a regular file")
        if st.st_uid != os.getuid():
            raise PreflightRefused("ownership_unknown", f"{rel} is owned by uid {st.st_uid}")
        if st.st_nlink != 1:
            raise PreflightRefused(shared_code(rel), f"{rel} has {st.st_nlink} hard links")
        inodes[(st.st_dev, st.st_ino)] = rel

    def refuse_walk(exc: OSError) -> None:
        raise PreflightRefused("ownership_unknown", f"cannot scan {exc.filename}: {exc}")

    for other in homes:
        if other == plan.home:
            continue
        other_dir = homes_dir / other
        try:
            if not stat.S_ISDIR(os.lstat(other_dir).st_mode):
                raise PreflightRefused("ownership_unknown", f"{other_dir} is not a directory")
        except FileNotFoundError:
            raise PreflightRefused("ownership_unknown", f"{other_dir} is missing") from None
        for dirpath, dirnames, filenames in os.walk(other_dir, onerror=refuse_walk,
                                                    followlinks=False):
            for name in dirnames + filenames:
                p = os.path.join(dirpath, name)
                try:
                    st = os.lstat(p)
                except OSError as exc:
                    refuse_walk(exc)
                if stat.S_ISLNK(st.st_mode):
                    real = os.path.realpath(p)
                    if not _inside(real, home_real):
                        continue
                    binary_real = os.path.realpath(home_dir / plan.binary)
                    code = "shared_binary" if _inside(binary_real, real) else "shared_path"
                    raise PreflightRefused(code, f"{p} points into home {plan.home!r}")
                if (st.st_dev, st.st_ino) in inodes:
                    rel = inodes[(st.st_dev, st.st_ino)]
                    raise PreflightRefused(shared_code(rel), f"{p} is the same file as {rel}")


# --------------------------------------------------------------------------
# Updater: apply and recover
# --------------------------------------------------------------------------


class Updater:
    def __init__(self, root: Path, manager, hook: Hook = no_hook,
                 verify: Optional[Callable[[Path], bool]] = None):
        self.root = Path(root)
        self.manager = manager
        self.hook = hook
        self.fs = DurableFS(hook)
        self.verify = verify or (lambda _home: True)
        self.state = self.root / STATE_DIR
        # Instrumentation for tests.
        self.restore_writes = 0
        self.file_restore_skipped = False

    # -- paths and journal ------------------------------------------------

    def home_dir(self, home: str) -> Path:
        return self.root / "homes" / home

    def _write_journal(self, journal: dict) -> None:
        self.fs.write(self.state / JOURNAL, json.dumps(journal, indent=2).encode(), 0o600)

    def _set_phase(self, journal: dict, phase: str) -> None:
        journal["phase"] = phase
        self._write_journal(journal)

    def load_journal(self) -> Optional[dict]:
        path = self.state / JOURNAL
        if not path.exists():
            return None
        try:
            journal = json.loads(path.read_text())
        except ValueError as exc:
            raise RecoveryRefused("journal_unreadable", str(exc)) from None
        if journal.get("phase") not in PHASES:
            raise RecoveryRefused("journal_unreadable", f"unknown phase {journal.get('phase')!r}")
        return journal

    def load_files_restored(self) -> Optional[dict]:
        path = self.state / FILES_RESTORED
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text())
        except ValueError:
            return None  # unreadable record: treat as absent; restoration re-checks hashes

    # -- boundaries -------------------------------------------------------

    def boundaries(self, plan: Plan) -> Dict[str, List[str]]:
        """Named boundaries an apply reaches, for the success and failure paths."""
        rels = sorted(plan.files)
        home = self.home_dir(plan.home)
        existed = [r for r in rels if os.path.lexists(home / r)]
        common = ["apply.journal_prepared"]
        common += [f"apply.backup:{r}" for r in rels]
        common += ["apply.backed_up", "apply.stop_intent_recorded"]
        common += [f"apply.stopped:{s}" for s in plan.services]
        common.append("apply.mutating")
        for r in rels:
            common += [f"apply.replace:{r}.tmp_synced", f"apply.replaced:{r}"]
        success = [f"apply.started:{s}" for s in plan.services]
        success += ["apply.committed", "apply.cleaned"]
        recovery = [f"recovery.stopped:{s}" for s in plan.services]
        for r in rels:
            if r in existed:
                recovery.append(f"recovery.restore:{r}.tmp_synced")
            recovery.append(f"recovery.restored:{r}")
        recovery.append("recovery.files_restored_record_written")
        recovery += [f"recovery.service_restored:{s}" for s in plan.services]
        recovery += ["recovery.rolled_back", "recovery.cleaned"]
        return {"apply": common, "apply_success": success, "recovery": recovery}

    # -- apply ------------------------------------------------------------

    def apply(self, plan: Plan) -> Result:
        preflight(self.root, plan)  # raises before any write or callback
        home = self.home_dir(plan.home)
        self.fs.makedirs(self.state / BACKUP_DIR)
        entries = []
        for index, rel in enumerate(sorted(plan.files)):
            cur = file_state(home / rel)
            entries.append({
                "rel": rel,
                "existed": cur is not None,
                "orig_sha256": cur["sha256"] if cur else None,
                "orig_mode": cur["mode"] if cur else None,
                "backup": f"{index:03d}" if cur else None,
                "new_sha256": sha256(plan.files[rel]),
                "new_mode": plan.modes.get(rel, cur["mode"] if cur else 0o644),
            })
        journal = {
            "format": 1,
            "id": uuid.uuid4().hex,
            "home": plan.home,
            "phase": "prepared",
            "files": entries,
            "services": list(plan.services),
        }
        self._write_journal(journal)
        self.hook("apply.journal_prepared")
        try:
            for e in entries:
                if e["existed"]:
                    data = (home / e["rel"]).read_bytes()
                    if sha256(data) != e["orig_sha256"]:
                        raise RecoveryRefused("changed_during_update", e["rel"])
                    self.fs.write(self.state / BACKUP_DIR / e["backup"], data, 0o600)
                self.hook(f"apply.backup:{e['rel']}")
            self._set_phase(journal, "backed_up")
            self.hook("apply.backed_up")

            # Record the intent before the first stop, so recovery restores
            # services even if the process ends inside a stop callback.
            self._set_phase(journal, "stopping_services")
            self.hook("apply.stop_intent_recorded")
            for service in plan.services:
                self.manager.stop(service)
                self.hook(f"apply.stopped:{service}")

            self._set_phase(journal, "mutating")
            self.hook("apply.mutating")
            for e in entries:
                rel = e["rel"]
                self.fs.write(home / rel, plan.files[rel], e["new_mode"],
                              boundary=f"apply.replace:{rel}")
                self.hook(f"apply.replaced:{rel}")

            if not self.verify(home):
                raise VerifyFailed("verify callback rejected the new files")
            for service in plan.services:
                self.manager.start(service)
                self.hook(f"apply.started:{service}")

            self._set_phase(journal, "committed")
            self.hook("apply.committed")
        except Exception as exc:  # SimulatedInterruption is not caught here
            result = self.recover()
            result.reason = f"{type(exc).__name__}: {exc}"
            return result
        self._cleanup(journal, "apply")
        return Result("committed", self.manager.describe())

    # -- recovery ---------------------------------------------------------

    def recover(self) -> Result:
        journal = self.load_journal()
        if journal is None:
            return Result("nothing_to_recover", self.manager.describe())
        phase = journal["phase"]
        if phase in ("committed", "rolled_back"):
            self._cleanup(journal, "recovery")
            return Result(phase, self.manager.describe())

        self._remove_stale_tmp(journal)
        self._restore_files(journal)      # step 1: files, then a durable record
        self._restore_services(journal)   # step 2: the service manager

        self._set_phase(journal, "rolled_back")
        self.hook("recovery.rolled_back")
        self._cleanup(journal, "recovery")
        return Result("rolled_back", self.manager.describe())

    def _remove_stale_tmp(self, journal: dict) -> None:
        home = self.home_dir(journal["home"])
        for e in journal["files"]:
            self.fs.unlink(tmp_path_for(home / e["rel"]))
        for name in (JOURNAL, FILES_RESTORED):
            self.fs.unlink(tmp_path_for(self.state / name))

    def _quiesce_services(self, journal: dict) -> None:
        for service in journal["services"]:
            self.manager.stop(service)
            self.hook(f"recovery.stopped:{service}")

    def _plan_file_restore(self, journal: dict, home: Path) -> List[tuple]:
        """Validate every target and backup before any restore write or unlink."""
        actions = []
        for e in journal["files"]:
            rel = e["rel"]
            target = home / rel
            cur = file_state(target)
            known = {e["orig_sha256"], e["new_sha256"]}
            if e["existed"]:
                if cur is None or cur["sha256"] not in known:
                    raise RecoveryRefused("unexpected_content", f"{rel} matches neither "
                                          "the original nor the new content")
                if cur["sha256"] != e["orig_sha256"] or cur["mode"] != e["orig_mode"]:
                    backup = self.state / BACKUP_DIR / e["backup"]
                    try:
                        data = backup.read_bytes()
                    except FileNotFoundError:
                        raise RecoveryRefused("backup_missing", rel) from None
                    if sha256(data) != e["orig_sha256"]:
                        raise RecoveryRefused("backup_mismatch", rel)
                    actions.append(("write", rel, target, data, e["orig_mode"]))
                else:
                    actions.append(("noop", rel, target, None, None))
            else:
                if cur is not None:
                    if cur["sha256"] != e["new_sha256"]:
                        raise RecoveryRefused("unexpected_content", f"{rel} was not "
                                              "written by this update")
                    actions.append(("unlink", rel, target, None, None))
                else:
                    actions.append(("noop", rel, target, None, None))
        return actions

    def _restore_files(self, journal: dict) -> None:
        record = self.load_files_restored()
        if record is not None and record.get("journal_id") == journal["id"]:
            # Files were already restored for this journal. Do not restore
            # again: services may have run on the restored files since.
            self.file_restore_skipped = True
            return
        home = self.home_dir(journal["home"])
        if _phase_at_least(journal["phase"], "mutating"):
            self._quiesce_services(journal)
            actions = self._plan_file_restore(journal, home)
            for kind, rel, target, data, mode in actions:
                if kind == "write":
                    self.fs.write(target, data, mode,
                                  boundary=f"recovery.restore:{rel}")
                    self.restore_writes += 1
                elif kind == "unlink":
                    self.fs.unlink(target)
                    self.restore_writes += 1
                self.hook(f"recovery.restored:{rel}")
        record = {
            "journal_id": journal["id"],
            "home": journal["home"],
            "files": {e["rel"]: e["orig_sha256"] for e in journal["files"]},
        }
        self.fs.write(self.state / FILES_RESTORED, json.dumps(record, indent=2).encode(), 0o600)
        self.hook("recovery.files_restored_record_written")

    def _restore_services(self, journal: dict) -> None:
        if not _phase_at_least(journal["phase"], "stopping_services"):
            return  # no service was stopped
        for service in journal["services"]:
            # Services were quiesced before file restoration (if mutating), so
            # start them on the restored files. Idempotent in the fake; real
            # service manager behavior is untested.
            self.manager.start(service)
            self.hook(f"recovery.service_restored:{service}")

    def _cleanup(self, journal: dict, prefix: str) -> None:
        for e in journal["files"]:
            if e["backup"]:
                self.fs.unlink(self.state / BACKUP_DIR / e["backup"])
        self.fs.unlink(self.state / FILES_RESTORED)
        self.hook(f"{prefix}.cleaned")
        self.fs.unlink(self.state / JOURNAL)  # last: its absence means done


# --------------------------------------------------------------------------
# Fixtures and the demo plan
# --------------------------------------------------------------------------

FIXTURE_VARIANTS = ("clean", "shared-symlink", "shared-hardlink", "shared-dir-symlink",
                    "ownership-missing", "ownership-shared")


def _put(path: Path, data: bytes, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    os.chmod(path, mode)


def make_fixture(root: Path, variant: str = "clean") -> None:
    """Create two sandbox homes `a` and `b` under `root` (plain writes)."""
    if variant not in FIXTURE_VARIANTS:
        raise ValueError(f"unknown variant {variant!r}")
    root = Path(root)
    a = root / "homes" / "a"
    b = root / "homes" / "b"
    _put(a / "bin" / "runtime", b"runtime build 1 (home a)\n", 0o755)
    _put(a / "config" / "runtime.json", b'{"build": 1}\n', 0o644)
    (a / "lib").mkdir(parents=True)
    _put(a / "data" / "notes.txt", b"home a data, not part of the update\n", 0o644)
    _put(b / "config" / "runtime.json", b'{"build": 1, "home": "b"}\n', 0o644)
    _put(b / "data" / "notes.txt", b"home b data\n", 0o644)
    (b / "bin").mkdir(parents=True)
    if variant == "shared-symlink":
        os.symlink(os.path.join("..", "..", "a", "bin", "runtime"), b / "bin" / "runtime")
    elif variant == "shared-hardlink":
        os.link(a / "bin" / "runtime", b / "bin" / "runtime")
    elif variant == "shared-dir-symlink":
        os.rmdir(b / "bin")
        os.symlink(os.path.join("..", "a", "bin"), b / "bin")
    else:
        _put(b / "bin" / "runtime", b"runtime build 1 (home b)\n", 0o755)
    ownership = {
        "a/bin/runtime": "a",
        "a/config/runtime.json": "a",
        "a/lib/plugin.so": "a",
        "b/bin/runtime": "b",
        "b/config/runtime.json": "b",
    }
    if variant == "ownership-missing":
        del ownership["a/bin/runtime"]
    elif variant == "ownership-shared":
        ownership["a/bin/runtime"] = "shared"
    _put(root / HOMES_REGISTRY, json.dumps(["a", "b"]).encode(), 0o644)
    _put(root / OWNERSHIP, json.dumps(ownership, indent=2).encode(), 0o644)


def demo_plan() -> Plan:
    return Plan(
        home="a",
        files={
            "bin/runtime": b"runtime build 2 (home a)\n",
            "config/runtime.json": b'{"build": 2}\n',
            "lib/plugin.so": b"plugin build 2\n",
        },
        services=["proxy", "runtime"],
        binary="bin/runtime",
        modes={"bin/runtime": 0o755},
    )


def demo_services() -> List[str]:
    return list(demo_plan().services)


def snapshot_home(home_dir: Path) -> Dict[str, str]:
    out = {}
    for dirpath, dirnames, filenames in os.walk(home_dir):
        for name in sorted(filenames):
            p = Path(dirpath) / name
            rel = str(p.relative_to(home_dir))
            if p.is_symlink():
                out[rel] = "symlink -> " + os.readlink(p)
            else:
                out[rel] = sha256(p.read_bytes())[:12]
    return dict(sorted(out.items()))


# --------------------------------------------------------------------------
# CLI (fixtures only)
# --------------------------------------------------------------------------


def _fake_manager(root: Path) -> FakeServiceManager:
    return FakeServiceManager(running=demo_services(), state_path=Path(root) / FAKE_MANAGER_STATE)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=(
        "Stage-3 recovery prototype. Fixture-only simulation with a FAKE service "
        "manager; real service manager behavior is untested."))
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("fixture", help="create a two-home fixture in an empty directory")
    p.add_argument("--root", required=True)
    p.add_argument("--variant", choices=FIXTURE_VARIANTS, default="clean")
    for name in ("apply", "recover"):
        p = sub.add_parser(name)
        p.add_argument("--root", required=True)
        p.add_argument("--interrupt-at", metavar="BOUNDARY",
                       help="simulation only: end the process at this boundary")
        if name == "apply":
            p.add_argument("--fail-verify", action="store_true")
    for name in ("status", "boundaries"):
        p = sub.add_parser(name)
        p.add_argument("--root", required=True)
    args = parser.parse_args(argv)
    root = Path(args.root)

    if args.cmd == "fixture":
        if root.exists() and any(root.iterdir()):
            print(f"refusing: {root} is not empty", file=sys.stderr)
            return 2
        root.mkdir(parents=True, exist_ok=True)
        make_fixture(root, args.variant)
        _fake_manager(root)._save()
        print(json.dumps({"fixture": str(root), "variant": args.variant}))
        return 0

    if args.cmd == "status":
        updater = Updater(root, _fake_manager(root))
        journal = updater.load_journal()
        print(json.dumps({
            "journal_phase": journal["phase"] if journal else None,
            "files_restored_record": updater.load_files_restored() is not None,
            "fake_service_manager": {"running": sorted(updater.manager.running),
                                     "calls": updater.manager.calls,
                                     "note": FakeServiceManager.DESCRIPTION},
            "homes": {h: snapshot_home(updater.home_dir(h)) for h in ("a", "b")},
        }, indent=2))
        return 0

    if args.cmd == "boundaries":
        b = Updater(root, _fake_manager(root)).boundaries(demo_plan())
        print(json.dumps(b, indent=2))
        return 0

    hook = InterruptAt(args.interrupt_at)
    verify = (lambda _home: False) if getattr(args, "fail_verify", False) else None
    updater = Updater(root, _fake_manager(root), hook=hook, verify=verify)
    try:
        result = updater.apply(demo_plan()) if args.cmd == "apply" else updater.recover()
    except SimulatedInterruption as exc:
        print(f"SIMULATED INTERRUPTION at {exc.boundary}", file=sys.stderr)
        sys.stderr.flush()
        os._exit(INTERRUPTED_EXIT)  # skip cleanup handlers; this is not a power loss
    except PreflightRefused as exc:
        print(json.dumps({"refused": exc.code, "detail": exc.detail}))
        return 2
    except RecoveryRefused as exc:
        print(json.dumps({"recovery_refused": exc.code, "detail": exc.detail}))
        return 3
    if args.interrupt_at and not hook.fired:
        print(f"boundary {args.interrupt_at!r} was not reached", file=sys.stderr)
    print(json.dumps({"outcome": result.outcome, "reason": result.reason,
                      "service_manager": result.service_manager}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
