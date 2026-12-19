#!/usr/bin/env python3
"""Candidate recovery coordinator, fixture only.

SYNTHETIC ONLY. A standalone candidate, not enclos product code and not a
replacement for `stage3_recovery.py`. It works inside a fixture root that it
creates exclusively under the system temporary directory, and it accepts only
the synthetic fixture adapter (`SyntheticManager`), which keeps service states
in a JSON file inside that root. It never spawns a process and never calls a
real service manager. Nothing here is evidence about native service manager
behavior, production fencing, compiled policy or power-loss durability.

Sequence of one run
-------------------
1. Admission (fail closed, no write and no stop on refusal): verified fixture
   root, no unfinished journal, no stray run artifacts, a bounded and
   lexically safe change, safe targets, and a known prior state
   (running/stopped/unloaded) for every fixture label.
2. Journal the intent (prior inventory, change hashes, random run id), then
   create the run directory.
3. Quiesce: stop every running service and confirm each stop by query; then
   confirm that no service is running.
4. Synthetic snapshot of the changed files into the run directory.
5. Apply the change, then (optionally) verify it; record `committed`.
6. Restore the exact prior inventory, confirming every step by query.
7. Clean up only verified run-owned artifacts, then remove the journal.

Any refusal after admission leaves the journal for `recover()`, which replays
conservatively: it queries every label first, quiesces again before restoring
data, restores only content it can match to a journaled hash, restores the
prior inventory, then cleans up. Unknown or unsupported states refuse.

Standard library only. Python 3.9+. Linux and macOS file APIs (`fcntl`).
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import re
import secrets
import stat
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from enum import Enum
from pathlib import Path, PurePosixPath
from typing import Callable, Dict, Iterator, List, Optional, Sequence, Tuple

FIXTURE_PREFIX = "cand-fixture-"
FIXTURE_KIND = "candidate-recovery-fixture"
JOURNAL_KIND = "candidate-recovery-journal"
OWNER_FILE = ".fixture-owner.json"
DATA_DIR = "data"
MANAGER_DIR = "manager"
MANAGER_STATE = "state.json"
JOURNAL_DIR = "journal"
JOURNAL_FILE = "current.json"
RUNS_DIR = "runs"
SNAPSHOT_DIR = "snapshot"
LOCK_FILE = "lock"
TMP_SUFFIX = ".cand-tmp"
JOURNAL_VERSION = 1

MAX_SERVICES = 8
MAX_FILES = 16
MAX_FILE_BYTES = 64 * 1024
MAX_RECORD_BYTES = 256 * 1024
MAX_DEPTH = 4
NEW_FILE_MODE = 0o644

FIXTURE_ID_RE = re.compile(r"[0-9a-f]{16}")
RUN_ID_RE = re.compile(r"[0-9a-f]{32}")
LABEL_RE = re.compile(r"cand-([0-9a-f]{16})-[0-9a-f]{8}")
SHA_RE = re.compile(r"[0-9a-f]{64}")
PART_RE = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9._-]{0,63}")

PHASES = ("admitted", "quiescing", "quiesced", "snapshotting", "snapshotted",
          "mutating", "mutated", "committed")
JOURNAL_KEYS = {"version", "kind", "fixture_id", "run_id", "labels", "prior",
                "change", "snapshot", "phase", "data_restored", "services_restored"}


# --------------------------------------------------------------------------
# Errors and simulation hook
# --------------------------------------------------------------------------


class Refused(Exception):
    """A refusal with a stable code."""

    def __init__(self, code: str, detail: str = ""):
        super().__init__(f"{code}: {detail}" if detail else code)
        self.code = code
        self.detail = detail


class AdmissionRefused(Refused):
    """Refused before any write or service-manager action."""


class RunAborted(Refused):
    """Refused after admission; the journal is kept for `recover()`."""


class RecoveryRefused(Refused):
    """Recovery refused; the journal and artifacts are kept."""


class SimulatedInterruption(BaseException):
    """SIMULATION ONLY: stands in for the process ending at a boundary."""

    def __init__(self, boundary: str):
        super().__init__(boundary)
        self.boundary = boundary


Hook = Callable[[str], None]


def no_hook(_boundary: str) -> None:
    return None


class InterruptAt:
    """SIMULATION ONLY: raise SimulatedInterruption the first time `name` is hit."""

    def __init__(self, name: str):
        self.name = name
        self.fired = False

    def __call__(self, boundary: str) -> None:
        if not self.fired and boundary == self.name:
            self.fired = True
            raise SimulatedInterruption(boundary)


# --------------------------------------------------------------------------
# Small file helpers (durable sequence modelled, not proven)
# --------------------------------------------------------------------------


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _tmp_for(path: Path, run_id: str = "") -> Path:
    suffix = f".{run_id}" if run_id else ""
    return path.parent / f".{path.name}{suffix}{TMP_SUFFIX}"


def _fsync_dir(directory: Path) -> None:
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _verified_regular(path: Path, code: str) -> os.stat_result:
    """lstat `path`: a regular file owned by us with a single link."""
    st = os.lstat(path)
    if (not stat.S_ISREG(st.st_mode) or st.st_nlink != 1
            or st.st_uid != os.getuid()):
        raise Refused(code, f"{path} is not a private regular file")
    return st


def _verified_dir(path: Path, code: str) -> None:
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid():
        raise Refused(code, f"{path} is not a directory owned by this user")


def _unlink_verified(path: Path, code: str) -> bool:
    """Remove `path` only if it is a private regular file. Absent: False."""
    if not os.path.lexists(path):
        return False
    _verified_regular(path, code)
    os.unlink(path)
    _fsync_dir(path.parent)
    return True


def _durable_write(path: Path, data: bytes, mode: int, hook: Hook = no_hook,
                   boundary: Optional[str] = None, run_id: str = "") -> None:
    """Temp file, fsync, atomic replace, fsync parent directory.

    Only recovery can discard interrupted writes.
    """
    tmp = _tmp_for(path, run_id)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW
    flags |= getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(tmp, flags, 0o600)
    except FileExistsError as exc:
        raise Refused("unsafe_tmp", str(tmp)) from exc
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    if boundary is not None:
        hook(f"{boundary}.tmp_synced")
    os.replace(tmp, path)
    _fsync_dir(path.parent)


def _read_bounded(path: Path, code: str, limit: int) -> bytes:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        raise Refused(code, f"cannot open {path}: {exc.strerror}") from exc
    try:
        st = os.fstat(fd)
        if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                or st.st_size > limit):
            raise Refused(code, f"{path} is not a bounded private regular file")
        chunks, total = [], 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise Refused(code, f"{path} grew past its limit")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def _read_json(path: Path, code: str):
    raw = _read_bounded(path, code, MAX_RECORD_BYTES)
    try:
        return json.loads(raw)
    except ValueError as exc:
        raise Refused(code, f"{path} is not valid JSON") from exc


def _to_json(obj) -> bytes:
    return json.dumps(obj, indent=2, sort_keys=True).encode()


def _require_under_tempdir(path: Path) -> None:
    base = os.path.realpath(tempfile.gettempdir())
    real = os.path.realpath(path)
    if real != base and not real.startswith(base.rstrip(os.sep) + os.sep):
        raise Refused("fixture_outside_tempdir",
                      "fixture roots are created only under the temporary directory")


# --------------------------------------------------------------------------
# Fixture root
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class FixtureRoot:
    """A fixture root this module created exclusively, with its labels."""

    path: Path
    fixture_id: str
    labels: Tuple[str, ...]

    @classmethod
    def create(cls, parent: Path, service_count: int) -> "FixtureRoot":
        if not 1 <= service_count <= MAX_SERVICES:
            raise ValueError(f"service_count must be 1..{MAX_SERVICES}")
        _require_under_tempdir(parent)
        parent_real = Path(os.path.realpath(parent))
        _verified_dir(parent_real, "fixture_unverified")
        fixture_id = secrets.token_hex(8)
        path = parent_real / f"{FIXTURE_PREFIX}{fixture_id}"
        os.mkdir(path, 0o700)  # exclusive: fails if it exists
        os.chmod(path, 0o700)
        labels: List[str] = []
        while len(labels) < service_count:
            label = f"cand-{fixture_id}-{secrets.token_hex(4)}"
            if label not in labels:
                labels.append(label)
        for name in (DATA_DIR, MANAGER_DIR, JOURNAL_DIR, RUNS_DIR):
            os.mkdir(path / name, 0o700)
        fd = os.open(path / LOCK_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600)
        os.close(fd)
        owner = {"kind": FIXTURE_KIND, "fixture_id": fixture_id,
                 "uid": os.getuid(), "labels": labels}
        _durable_write(path / OWNER_FILE, _to_json(owner), 0o600)
        _fsync_dir(path)
        _fsync_dir(parent_real)
        return cls.open(path)

    @classmethod
    def open(cls, path: Path) -> "FixtureRoot":
        code = "fixture_unverified"
        p = Path(path)
        if not p.is_absolute() or str(p) != os.path.realpath(p):
            raise Refused(code, f"{p} is not a canonical absolute path")
        try:
            _require_under_tempdir(p.parent)
            st = os.lstat(p)
            if (not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid()
                    or stat.S_IMODE(st.st_mode) & 0o077):
                raise Refused(code, f"{p} is not a private directory")
            if not p.name.startswith(FIXTURE_PREFIX):
                raise Refused(code, f"{p} is not a fixture root")
            name_id = p.name[len(FIXTURE_PREFIX):]
            owner = _read_json(p / OWNER_FILE, code)
            if (not isinstance(owner, dict)
                    or set(owner) != {"kind", "fixture_id", "uid", "labels"}
                    or owner["kind"] != FIXTURE_KIND
                    or owner["fixture_id"] != name_id
                    or not isinstance(owner["fixture_id"], str)
                    or not FIXTURE_ID_RE.fullmatch(owner["fixture_id"])
                    or owner["uid"] != os.getuid()):
                raise Refused(code, "owner record does not match the fixture root")
            labels = owner["labels"]
            if (not isinstance(labels, list) or not 1 <= len(labels) <= MAX_SERVICES
                    or len(set(labels)) != len(labels)
                    or not all(isinstance(lb, str) and _label_matches(lb, name_id)
                               for lb in labels)):
                raise Refused(code, "owner record labels are invalid")
            for name in (DATA_DIR, MANAGER_DIR, JOURNAL_DIR, RUNS_DIR):
                _verified_dir(p / name, code)
            _verified_regular(p / LOCK_FILE, code)
        except Refused as exc:
            if exc.code == code:
                raise
            raise Refused(code, str(exc)) from exc
        except OSError as exc:
            raise Refused(code, f"{p}: {exc.strerror}") from exc
        return cls(p, name_id, tuple(labels))


def _label_matches(label: str, fixture_id: str) -> bool:
    m = LABEL_RE.fullmatch(label)
    return bool(m) and m.group(1) == fixture_id


def write_fixture_data(root: FixtureRoot, rel: str, data: bytes,
                       mode: int = NEW_FILE_MODE) -> None:
    """Test helper: place a synthetic file under the fixture's data dir."""
    parts = _validate_relpath(rel)
    target = root.path / DATA_DIR
    for part in parts[:-1]:
        target = target / part
        if not os.path.lexists(target):
            os.mkdir(target, 0o700)
        _verified_dir(target, "unsafe_target")
    _durable_write(target / parts[-1], data, mode)


# --------------------------------------------------------------------------
# Narrow manager interface and the synthetic fixture adapter
# --------------------------------------------------------------------------


class Outcome(str, Enum):
    OK = "ok"
    UNKNOWN = "unknown"   # the manager could not say what happened
    ERROR = "error"       # the manager reported failure


class ServiceState(str, Enum):
    RUNNING = "running"
    STOPPED = "stopped"   # known to the manager, not running
    UNLOADED = "unloaded"  # not known to the manager


@dataclass(frozen=True)
class ManagerReply:
    outcome: Outcome
    state: Optional[str] = None  # raw state string, query only
    detail: str = ""


# Each operation is confirmed by a query afterwards.
EXPECTED_AFTER = {"stop": ServiceState.STOPPED, "start": ServiceState.RUNNING,
                  "load": ServiceState.STOPPED, "unload": ServiceState.UNLOADED}

# Steps from an observed state to the prior state. At most two per label.
STEPS = {
    (ServiceState.RUNNING, ServiceState.RUNNING): (),
    (ServiceState.RUNNING, ServiceState.STOPPED): ("stop",),
    (ServiceState.RUNNING, ServiceState.UNLOADED): ("stop", "unload"),
    (ServiceState.STOPPED, ServiceState.RUNNING): ("start",),
    (ServiceState.STOPPED, ServiceState.STOPPED): (),
    (ServiceState.STOPPED, ServiceState.UNLOADED): ("unload",),
    (ServiceState.UNLOADED, ServiceState.RUNNING): ("load", "start"),
    (ServiceState.UNLOADED, ServiceState.STOPPED): ("load",),
    (ServiceState.UNLOADED, ServiceState.UNLOADED): (),
}


class SyntheticManager:
    """SYNTHETIC CONTROL adapter. Manages nothing; keeps fixture states in JSON.

    Accepts only the labels in its fixture's owner record. Injected effects per
    (op, label): "unknown", "error", "raise" (adapter exception) or "lie"
    (reply OK without changing state). `set_raw_state` stores a state outside
    the supported set. Calls are recorded in memory only.
    """

    synthetic = True
    DESCRIPTION = "synthetic fixture adapter: no real service manager"

    _TRANSITIONS = {
        "start": {"stopped": "running", "running": "running"},
        "stop": {"running": "stopped", "stopped": "stopped"},
        "load": {"unloaded": "stopped", "stopped": "stopped", "running": "running"},
        "unload": {"stopped": "unloaded", "unloaded": "unloaded"},
    }

    def __init__(self, root: FixtureRoot):
        self.root = root
        self.calls: List[Tuple[str, str]] = []
        self._inject: Dict[Tuple[str, str], List[str]] = {}
        self._path = root.path / MANAGER_DIR / MANAGER_STATE
        self.states()  # Validate the initial inventory without caching it.

    @classmethod
    def create(cls, root: FixtureRoot, initial: Sequence[str]) -> "SyntheticManager":
        if len(initial) != len(root.labels):
            raise ValueError("one initial state per fixture label")
        states = {lb: ServiceState(s).value for lb, s in zip(root.labels, initial)}
        _durable_write(root.path / MANAGER_DIR / MANAGER_STATE,
                       _to_json({"synthetic": True, "states": states}), 0o600)
        return cls(root)

    def describe(self) -> str:
        return self.DESCRIPTION

    def states(self) -> Dict[str, str]:
        saved = _read_json(self._path, "fixture_unverified")
        states = saved.get("states") if isinstance(saved, dict) else None
        if not isinstance(states, dict) or set(states) != set(self.root.labels):
            raise Refused("fixture_unverified", "synthetic manager state does not match")
        return states

    def inject(self, op: str, label: str, effect: str, times: int = 1) -> None:
        if effect not in ("unknown", "error", "raise", "lie"):
            raise ValueError(effect)
        self._inject.setdefault((op, label), []).extend([effect] * times)

    def set_raw_state(self, label: str, raw: str) -> None:
        states = self.states()
        states[label] = raw
        self._save(states)

    def query(self, label: str) -> ManagerReply:
        return self._do("query", label)

    def start(self, label: str) -> ManagerReply:
        return self._do("start", label)

    def stop(self, label: str) -> ManagerReply:
        return self._do("stop", label)

    def load(self, label: str) -> ManagerReply:
        return self._do("load", label)

    def unload(self, label: str) -> ManagerReply:
        return self._do("unload", label)

    def _do(self, op: str, label: str) -> ManagerReply:
        self.calls.append((op, label))
        # Coordinator calls already hold the fixture lock across the entire turn.
        states = self.states()
        if label not in states:
            return ManagerReply(Outcome.ERROR, detail="label not registered for this fixture")
        pending = self._inject.get((op, label))
        effect = pending.pop(0) if pending else None
        if effect == "unknown":
            return ManagerReply(Outcome.UNKNOWN, detail="injected")
        if effect == "error":
            return ManagerReply(Outcome.ERROR, detail="injected")
        if effect == "raise":
            raise RuntimeError(f"injected adapter exception: {op}")
        if op == "query":
            return ManagerReply(Outcome.OK, state=states[label])
        if effect == "lie":
            return ManagerReply(Outcome.OK, detail="injected: no state change")
        nxt = self._TRANSITIONS[op].get(states[label])
        if nxt is None:
            return ManagerReply(Outcome.ERROR, detail=f"{op} not valid from {states[label]}")
        states[label] = nxt
        self._save(states)
        return ManagerReply(Outcome.OK)

    def _save(self, states: Dict[str, str]) -> None:
        _durable_write(self._path, _to_json({"synthetic": True, "states": states}), 0o600)


# --------------------------------------------------------------------------
# Change validation
# --------------------------------------------------------------------------


def _validate_relpath(rel) -> Tuple[str, ...]:
    if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel:
        raise Refused("invalid_change", f"bad path {rel!r}")
    pure = PurePosixPath(rel)
    parts = pure.parts
    if (pure.is_absolute() or str(pure) != rel or not 1 <= len(parts) <= MAX_DEPTH
            or not all(PART_RE.fullmatch(p) and p not in (".", "..") for p in parts)):
        raise Refused("invalid_change", f"bad path {rel!r}")
    return parts


def _target_state(root: FixtureRoot, rel: str, code: str = "unsafe_target"
                  ) -> Optional[Tuple[str, int]]:
    """(sha256, mode) of a safe target, None if absent, refusal otherwise."""
    parts = _validate_relpath(rel)
    cur = root.path / DATA_DIR
    try:
        for part in parts[:-1]:
            cur = cur / part
            _verified_dir(cur, code)
        target = cur / parts[-1]
        if not os.path.lexists(target):
            return None
        st = _verified_regular(target, code)
    except FileNotFoundError as exc:
        raise Refused(code, f"missing parent for {rel}") from exc
    except Refused as exc:
        raise Refused(code, exc.detail) from exc
    data = _read_bounded(target, code, MAX_FILE_BYTES)
    return sha256(data), stat.S_IMODE(st.st_mode)


# --------------------------------------------------------------------------
# Coordinator
# --------------------------------------------------------------------------


class Coordinator:
    """Fixture-only recovery coordinator over the narrow manager interface."""

    def __init__(self, root: FixtureRoot, manager, hook: Hook = no_hook):
        self.root = FixtureRoot.open(root.path)
        adapter_root = getattr(manager, "root", None)
        if (getattr(manager, "synthetic", False) is not True
                or getattr(adapter_root, "fixture_id", None) != self.root.fixture_id):
            raise Refused("adapter_not_synthetic",
                          "this candidate runs only against its fixture's synthetic adapter")
        self.manager = manager
        self.hook = hook

    # ---- paths and lock ---------------------------------------------------

    @property
    def _journal_path(self) -> Path:
        return self.root.path / JOURNAL_DIR / JOURNAL_FILE

    def _run_dir(self, journal: dict) -> Path:
        return self.root.path / RUNS_DIR / journal["run_id"]

    def _data_path(self, rel: str) -> Path:
        return self.root.path / DATA_DIR / Path(*_validate_relpath(rel))

    @contextmanager
    def _locked(self, err: type) -> Iterator[None]:
        """flock on the fixture's lock file; released when the fd closes,
        including when the process ends. Not production fencing."""
        flags = os.O_RDWR | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        try:
            fd = os.open(self.root.path / LOCK_FILE, flags)
        except OSError as exc:
            raise err("fixture_unverified", "lock file unavailable") from exc
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError as exc:
                raise err("locked", "another coordinator holds the fixture") from exc
            yield
        finally:
            os.close(fd)

    # ---- journal ------------------------------------------------------------

    def _write_journal(self, journal: dict, name: str) -> None:
        _durable_write(self._journal_path, _to_json(journal), 0o600,
                       self.hook, f"journal:{name}")

    def _set_phase(self, journal: dict, phase: str) -> None:
        journal["phase"] = phase
        self._write_journal(journal, phase)

    def _load_journal(self) -> Optional[dict]:
        if not os.path.lexists(self._journal_path):
            return None
        try:
            journal = _read_json(self._journal_path, "journal_invalid")
            self._validate_journal(journal)
        except Refused as exc:
            raise RecoveryRefused("journal_invalid", exc.detail or exc.code) from exc
        return journal

    def _validate_journal(self, j) -> None:
        def bad(why: str):
            raise Refused("journal_invalid", why)

        if not isinstance(j, dict) or set(j) != JOURNAL_KEYS:
            bad("unexpected keys")
        if j["version"] != JOURNAL_VERSION or j["kind"] != JOURNAL_KIND:
            bad("version or kind")
        if j["fixture_id"] != self.root.fixture_id:
            bad("journal belongs to another fixture")
        if not isinstance(j["run_id"], str) or not RUN_ID_RE.fullmatch(j["run_id"]):
            bad("run id")
        labels = j["labels"]
        if (not isinstance(labels, list) or not 1 <= len(labels) <= MAX_SERVICES
                or len(set(labels)) != len(labels)
                or not all(isinstance(lb, str) and lb in self.root.labels for lb in labels)):
            bad("labels")
        prior = j["prior"]
        states = {s.value for s in ServiceState}
        if (not isinstance(prior, dict) or set(prior) != set(labels)
                or not all(isinstance(v, str) and v in states for v in prior.values())):
            bad("prior inventory")
        change = j["change"]
        if not isinstance(change, list) or not 1 <= len(change) <= MAX_FILES:
            bad("change")
        paths = []
        for e in change:
            if not isinstance(e, dict) or set(e) != {"path", "new_sha256"}:
                bad("change entry")
            try:
                _validate_relpath(e["path"])
            except Refused:
                bad("change path")
            if e["new_sha256"] is not None and not (
                    isinstance(e["new_sha256"], str) and SHA_RE.fullmatch(e["new_sha256"])):
                bad("change hash")
            paths.append(e["path"])
        if len(set(paths)) != len(paths):
            bad("duplicate change path")
        if j["phase"] not in PHASES:
            bad("phase")
        phase_i = PHASES.index(j["phase"])
        snap = j["snapshot"]
        if not isinstance(snap, list) or len(snap) not in (0, len(change)):
            bad("snapshot")
        if phase_i >= PHASES.index("snapshotting") and len(snap) != len(change):
            bad("snapshot plan missing")
        recorded_needed = phase_i >= PHASES.index("snapshotted")
        for i, s in enumerate(snap):
            if not isinstance(s, dict) or set(s) != {"name", "present", "sha256", "mode"}:
                bad("snapshot entry")
            if s["name"] != str(i):
                bad("snapshot name")
            present, sha, mode = s["present"], s["sha256"], s["mode"]
            if present is None:
                if recorded_needed or sha is not None or mode is not None:
                    bad("snapshot entry not recorded")
            elif present is True:
                if not (isinstance(sha, str) and SHA_RE.fullmatch(sha)
                        and isinstance(mode, int) and not isinstance(mode, bool)
                        and 0 <= mode <= 0o777):
                    bad("snapshot hash or mode")
            elif present is False:
                if sha is not None or mode is not None:
                    bad("snapshot absent entry")
            else:
                bad("snapshot present flag")
        for flag in ("data_restored", "services_restored"):
            if not isinstance(j[flag], bool):
                bad(flag)
        if j["data_restored"] and (phase_i < PHASES.index("mutating")
                                   or j["phase"] == "committed"):
            bad("data_restored inconsistent with phase")
        if (j["phase"] in ("mutating", "mutated") and j["services_restored"]
                and not j["data_restored"]):
            bad("services restored before rollback")

    # ---- manager calls ------------------------------------------------------

    def _call(self, op: str, label: str, journal: dict) -> ManagerReply:
        if label not in journal["labels"] or label not in self.root.labels:
            raise Refused("label_not_owned", "label is not part of this run")
        try:
            reply = getattr(self.manager, op)(label)
        except Exception as exc:  # adapter failure is an error outcome
            return ManagerReply(Outcome.ERROR, detail=f"adapter raised {type(exc).__name__}")
        if not isinstance(reply, ManagerReply) or not isinstance(reply.outcome, Outcome):
            return ManagerReply(Outcome.UNKNOWN, detail="malformed reply")
        return reply

    def _query(self, label: str, journal: dict, prefix: str = "state") -> ServiceState:
        reply = self._call("query", label, journal)
        if reply.outcome is not Outcome.OK:
            raise Refused(f"{prefix}_{reply.outcome.value}", reply.detail)
        try:
            return ServiceState(reply.state)
        except ValueError as exc:
            raise Refused("unsupported_state", f"unsupported state {reply.state!r}") from exc

    def _act(self, op: str, label: str, journal: dict) -> None:
        reply = self._call(op, label, journal)
        if reply.outcome is not Outcome.OK:
            raise Refused(f"manager_{reply.outcome.value}", f"{op}: {reply.detail}")
        if self._query(label, journal) is not EXPECTED_AFTER[op]:
            raise Refused(f"{op}_unconfirmed", "the manager did not reach the expected state")

    def _quiesce(self, journal: dict, prefix: str) -> None:
        for idx, label in enumerate(journal["labels"]):
            if self._query(label, journal) is ServiceState.RUNNING:
                self._act("stop", label, journal)
                self.hook(f"{prefix}.stopped:{idx}")
        for label in journal["labels"]:
            if self._query(label, journal) is ServiceState.RUNNING:
                raise Refused("quiesce_unconfirmed", "a service is still running")

    def _restore_inventory(self, journal: dict) -> None:
        for idx, label in enumerate(journal["labels"]):
            target = ServiceState(journal["prior"][label])
            for op in STEPS[(self._query(label, journal), target)]:
                self._act(op, label, journal)
            if self._query(label, journal) is not target:
                raise Refused("restore_unconfirmed", "prior state not reached")
            self.hook(f"restore.service:{idx}")
        journal["services_restored"] = True
        self._write_journal(journal, "services_restored")
        self.hook("restore.services_recorded")

    # ---- forward run --------------------------------------------------------

    def run(self, change: Dict[str, Optional[bytes]],
            verify: Optional[Callable[[FixtureRoot], bool]] = None) -> str:
        """Admit, quiesce, snapshot, apply, verify, restore inventory, clean up.

        `change` maps data-relative paths to new bytes, or None to delete.
        Returns "committed". Raises AdmissionRefused (nothing written, no
        service action) or RunAborted (journal kept for `recover()`).
        """
        with self._locked(AdmissionRefused):
            journal, payload = self._admit(change)
            try:
                self._forward(journal, payload, verify)
            except Refused as exc:
                raise RunAborted(exc.code, exc.detail) from exc
            except OSError as exc:
                raise RunAborted("io_error", str(exc)) from exc
            return "committed"

    def _admit(self, change) -> Tuple[dict, List[Optional[bytes]]]:
        try:
            return self._admit_checked(change)
        except AdmissionRefused:
            raise
        except Refused as exc:
            raise AdmissionRefused(exc.code, exc.detail) from exc

    def _admit_checked(self, change) -> Tuple[dict, List[Optional[bytes]]]:
        jdir = self.root.path / JOURNAL_DIR
        if os.listdir(jdir):
            raise Refused("unfinished_run", "journal directory is not empty; recover first")
        if os.listdir(self.root.path / RUNS_DIR):
            raise Refused("stray_run_artifacts", "run directory has entries without a journal")
        if not isinstance(change, dict) or not 1 <= len(change) <= MAX_FILES:
            raise Refused("invalid_change", f"1..{MAX_FILES} entries required")
        run_id = secrets.token_hex(16)
        entries, payload = [], []
        for rel in sorted(change, key=lambda r: str(r)):
            _validate_relpath(rel)
            data = change[rel]
            if data is not None and (not isinstance(data, bytes) or len(data) > MAX_FILE_BYTES):
                raise Refused("invalid_change", f"{rel}: bytes up to {MAX_FILE_BYTES} or None")
            current = _target_state(self.root, rel)
            target = self._data_path(rel)
            if os.path.lexists(_tmp_for(target)) or os.path.lexists(_tmp_for(target, run_id)):
                raise Refused("unsafe_tmp", rel)
            if data is None and current is None:
                raise Refused("invalid_change", f"{rel}: nothing to delete")
            entries.append({"path": rel, "new_sha256": None if data is None else sha256(data)})
            payload.append(data)
        labels = list(self.root.labels)
        bootstrap = {"labels": labels}
        prior = {}
        for label in labels:
            prior[label] = self._query(label, bootstrap, "prior_state").value
        journal = {
            "version": JOURNAL_VERSION, "kind": JOURNAL_KIND,
            "fixture_id": self.root.fixture_id, "run_id": run_id,
            "labels": labels, "prior": prior, "change": entries, "snapshot": [],
            "phase": "admitted", "data_restored": False, "services_restored": False,
        }
        self._write_journal(journal, "admitted")
        self.hook("admit.journaled")
        run_dir = self._run_dir(journal)
        os.mkdir(run_dir, 0o700)
        _fsync_dir(run_dir.parent)
        self.hook("admit.run_dir_created")
        return journal, payload

    def _forward(self, journal: dict, payload: List[Optional[bytes]],
                 verify: Optional[Callable[[FixtureRoot], bool]]) -> None:
        self._set_phase(journal, "quiescing")
        self.hook("quiesce.intent")
        self._quiesce(journal, "quiesce")
        self._set_phase(journal, "quiesced")
        self.hook("quiesce.confirmed")

        # Synthetic snapshot: plan names first, then copy, then record hashes.
        snap_dir = self._run_dir(journal) / SNAPSHOT_DIR
        journal["snapshot"] = [{"name": str(i), "present": None, "sha256": None, "mode": None}
                               for i in range(len(journal["change"]))]
        self._set_phase(journal, "snapshotting")
        os.mkdir(snap_dir, 0o700)
        _fsync_dir(snap_dir.parent)
        recorded = []
        for i, entry in enumerate(journal["change"]):
            state = _target_state(self.root, entry["path"])
            if state is None:
                recorded.append({"name": str(i), "present": False, "sha256": None, "mode": None})
            else:
                data = _read_bounded(self._data_path(entry["path"]), "unsafe_target",
                                     MAX_FILE_BYTES)
                if sha256(data) != state[0]:
                    raise Refused("changed_during_snapshot", entry["path"])
                _durable_write(snap_dir / str(i), data, 0o600)
                recorded.append({"name": str(i), "present": True,
                                 "sha256": state[0], "mode": state[1]})
            self.hook(f"snapshot.copied:{i}")
        journal["snapshot"] = recorded
        self._set_phase(journal, "snapshotted")
        self.hook("snapshot.recorded")

        self._set_phase(journal, "mutating")
        self.hook("mutate.intent")
        for i, (entry, data) in enumerate(zip(journal["change"], payload)):
            snap = journal["snapshot"][i]
            current = _target_state(self.root, entry["path"])
            if (current[0] if current else None) != snap["sha256"]:
                raise Refused("changed_since_snapshot", entry["path"])
            target = self._data_path(entry["path"])
            if data is None:
                _unlink_verified(target, "unsafe_target")
            else:
                _durable_write(target, data, NEW_FILE_MODE, self.hook, f"mutate.write:{i}",
                               journal["run_id"])
            self.hook(f"mutate.written:{i}")
        self._set_phase(journal, "mutated")
        self.hook("mutate.done")

        if verify is not None and verify(self.root) is not True:
            raise Refused("verify_failed", "the change did not verify")
        self._set_phase(journal, "committed")
        self.hook("commit.recorded")
        self._restore_inventory(journal)
        self._cleanup(journal)

    # ---- recovery -----------------------------------------------------------

    def recover(self) -> str:
        """Replay the journal. Returns "nothing_to_do", "rolled_back" or
        "committed". Raises RecoveryRefused and keeps the journal otherwise."""
        with self._locked(RecoveryRefused):
            try:
                return self._recover()
            except RecoveryRefused:
                raise
            except Refused as exc:
                raise RecoveryRefused(exc.code, exc.detail) from exc
            except OSError as exc:
                raise RecoveryRefused("io_error", str(exc)) from exc

    def _recover(self) -> str:
        journal = self._load_journal()
        jtmp = _tmp_for(self._journal_path)
        if journal is None:
            entries = set(os.listdir(self.root.path / JOURNAL_DIR))
            if entries - {jtmp.name}:
                raise Refused("journal_invalid", "unexpected entries in the journal directory")
            if os.listdir(self.root.path / RUNS_DIR):
                raise Refused("stray_run_artifacts", "run directory has entries without a journal")
            if os.path.lexists(jtmp):
                self._check_journal_tmp(jtmp, journal)
                _unlink_verified(jtmp, "unsafe_tmp")
            return "nothing_to_do"

        pending = self._pending_data_tmps(journal)
        has_jtmp = os.path.lexists(jtmp)
        if has_jtmp:
            self._check_journal_tmp(jtmp, journal)
        # Fail closed: every label must report a supported state before any action.
        for label in journal["labels"]:
            self._query(label, journal)

        if has_jtmp:
            _unlink_verified(jtmp, "unsafe_tmp")
        phase_i = PHASES.index(journal["phase"])
        committed = journal["phase"] == "committed"
        if not journal["services_restored"]:
            if (phase_i >= PHASES.index("mutating") and not committed
                    and not journal["data_restored"]):
                self._quiesce(journal, "recovery")
                for tmp in pending:
                    _unlink_verified(tmp, "unsafe_tmp")
                self._restore_data(journal)
                journal["data_restored"] = True
                self._write_journal(journal, "data_restored")
                self.hook("restore.data_recorded")
            self._restore_inventory(journal)
        self._cleanup(journal)
        return "committed" if committed else "rolled_back"

    def _check_journal_tmp(self, path: Path, journal: Optional[dict]) -> None:
        """A synced but unpublished record must describe admission or the next step."""
        _verified_regular(path, "unsafe_tmp")
        tmp = _read_json(path, "unsafe_tmp")
        self._validate_journal(tmp)
        if journal is None:
            if (tmp["phase"] == "admitted" and not tmp["snapshot"]
                    and not tmp["services_restored"] and tmp["labels"] == list(self.root.labels)):
                return
        elif not journal["services_restored"]:
            phase = journal["phase"]
            rollback = phase in ("mutating", "mutated") and not journal["data_restored"]
            flag = "data_restored" if rollback else "services_restored"
            if tmp == {**journal, flag: True}:
                return
            if phase != "committed" and not journal["data_restored"]:
                next_phase = PHASES[PHASES.index(phase) + 1]
                expected = {**journal, "phase": next_phase}
                if next_phase in ("snapshotting", "snapshotted"):
                    expected["snapshot"] = tmp["snapshot"]
                if tmp == expected:
                    return
        raise Refused("unsafe_tmp", str(path))

    def _pending_data_tmps(self, journal: dict) -> List[Path]:
        """Check all names before any action. Only synced run writes are replayable."""
        pending = []
        for i, entry in enumerate(journal["change"]):
            rel = entry["path"]
            target = self._data_path(rel)
            _target_state(self.root, rel, "unexpected_content")
            if os.path.lexists(_tmp_for(target)):
                raise Refused("unsafe_tmp", rel)
            tmp = _tmp_for(target, journal["run_id"])
            if not os.path.lexists(tmp):
                continue
            if journal["phase"] not in ("mutating", "mutated") or journal["data_restored"]:
                raise Refused("unsafe_tmp", rel)
            snap = journal["snapshot"][i]
            expected = [(snap["sha256"], snap["mode"])]
            if journal["phase"] == "mutating":
                expected.append((entry["new_sha256"], NEW_FILE_MODE))
            st = _verified_regular(tmp, "unsafe_tmp")
            digest = sha256(_read_bounded(tmp, "unsafe_tmp", MAX_FILE_BYTES))
            if (digest, stat.S_IMODE(st.st_mode)) not in expected:
                raise Refused("unsafe_tmp", rel)
            pending.append(tmp)
        return pending

    def _restore_data(self, journal: dict) -> None:
        """Plan every file first; refuse before any write on a mismatch."""
        snap_dir = self._run_dir(journal) / SNAPSHOT_DIR
        plan: List[Tuple[int, str, Optional[bytes], int]] = []
        for i, entry in enumerate(journal["change"]):
            snap = journal["snapshot"][i]
            current = _target_state(self.root, entry["path"], "unexpected_content")
            cur_sha = current[0] if current else None
            orig_sha = snap["sha256"]
            new_sha = entry["new_sha256"]
            if cur_sha == orig_sha and (current is None or current[1] == snap["mode"]):
                continue  # already original
            if cur_sha != new_sha:
                raise Refused("unexpected_content",
                              f"{entry['path']} matches neither original nor new content")
            if not snap["present"]:
                plan.append((i, "remove", None, 0))
                continue
            path = snap_dir / snap["name"]
            try:
                _verified_regular(path, "snapshot_unverified")
                data = _read_bounded(path, "snapshot_unverified", MAX_FILE_BYTES)
            except (OSError, Refused) as exc:
                raise Refused("snapshot_unverified", entry["path"]) from exc
            if sha256(data) != orig_sha:
                raise Refused("snapshot_unverified", f"{entry['path']}: hash mismatch")
            plan.append((i, "write", data, snap["mode"]))
        for i, action, data, mode in plan:
            target = self._data_path(journal["change"][i]["path"])
            if action == "remove":
                _unlink_verified(target, "unexpected_content")
            else:
                _durable_write(target, data, mode, self.hook, f"recovery.restore:{i}",
                               journal["run_id"])
            self.hook(f"recovery.restored:{i}")

    # ---- cleanup ------------------------------------------------------------

    def _cleanup(self, journal: dict) -> None:
        """Remove only journal-named run artifacts after verifying all of
        them; never a recursive delete. At most 2*MAX_FILES unlinks, two
        rmdirs and the journal."""
        run_dir = self._run_dir(journal)
        if os.path.lexists(run_dir):
            _verified_dir(run_dir, "cleanup_unverified")  # lstat: a symlink fails
            extra = set(os.listdir(run_dir)) - {SNAPSHOT_DIR}
            if extra:
                raise Refused("cleanup_unverified", "unexpected entries in the run directory")
            snap_dir = run_dir / SNAPSHOT_DIR
            if os.path.lexists(snap_dir):
                _verified_dir(snap_dir, "cleanup_unverified")
                allowed: Dict[str, Optional[str]] = {}
                for s in journal["snapshot"]:
                    allowed[s["name"]] = s["sha256"] if s["present"] else None
                    allowed[_tmp_for(Path(s["name"])).name] = None
                names = os.listdir(snap_dir)
                if len(names) > 2 * MAX_FILES or set(names) - set(allowed):
                    raise Refused("cleanup_unverified", "unexpected entries in the snapshot")
                for name in names:  # verify everything before removing anything
                    path = snap_dir / name
                    _verified_regular(path, "cleanup_unverified")
                    expected = allowed[name]
                    if expected is not None and sha256(
                            _read_bounded(path, "cleanup_unverified", MAX_FILE_BYTES)) != expected:
                        raise Refused("cleanup_unverified", f"snapshot {name} changed")
                for name in sorted(names):
                    _unlink_verified(snap_dir / name, "cleanup_unverified")
                    self.hook(f"cleanup.removed:{name}")
                os.rmdir(snap_dir)
                _fsync_dir(run_dir)
            os.rmdir(run_dir)
            _fsync_dir(run_dir.parent)
            self.hook("cleanup.run_dir_removed")
        _unlink_verified(self._journal_path, "journal_invalid")
        self.hook("cleanup.journal_removed")

    def status(self) -> Optional[str]:
        journal = self._load_journal()
        return None if journal is None else journal["phase"]
