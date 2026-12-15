"""What an agent's turn hands to its connection when the two run in different
processes.

Hermes runs a kanban task's turn in a worker process of its own
(`gateway/session_managed_worker.py`, `policy_if_managed`): the plugin's tools
and hooks are loaded there, but the agent's connection to the bridge (its
adapter) lives in the gateway. So a tool that must reach the person from a
board run writes what it would have sent as a file in a folder beside the
agent's socket (`folder`), and the agent's connection reads that folder
(`watch`) and acts on each file in its own process.

Tracked asks use `.ask.json` drops. Their admission and queued state share
one durable record so a restart cannot leave a status without its payload.

Each file is one JSON object, written whole under a temporary name and then
renamed, 0600 in a 0700 folder. A folder holds a bounded number of them. The
folder is as private as the outbox beside it: every process of the sandbox
may write both, so the gateway checks what it reads as it would a tool's
arguments, and never takes from a file what it can learn itself (the agent's
Home, the agent).
"""
import asyncio
import contextlib
import fcntl
import json
import logging
import os
import re
import tempfile
import uuid
from typing import Any, Awaitable, Callable, Iterable

logger = logging.getLogger(__name__)

# How often an agent's connection reads its folders.
SECONDS = 5.0
MAX_BYTES = 8192
_NAME = re.compile(r"[0-9a-f]{32}(?:\.ask)?\.json")
SUBMISSION_ID = re.compile(r"[0-9a-f]{32}")
SUBMISSION_SUFFIX = ".ask.json"


class Full(RuntimeError):
    """The folder holds as many files as it may."""


def folder(socket: str, kind: str) -> str:
    """The folder of `kind` (`requests`, `asks`) beside the agent's socket."""
    return f"{socket}.{kind}"


def agent_socket(socket: str, agent: str) -> str:
    """The agent's own socket: enclos names each `<agent>.sock`, in one folder,
    and a process's settings may name the sandbox's first agent's."""
    return os.path.join(os.path.dirname(socket), f"{agent}.sock")


@contextlib.contextmanager
def locked(path: str, *, wait: bool = True):
    """Serialize admissions and consumers that share this folder. With
    `wait=False` a folder another holder has locked raises BlockingIOError
    at once instead of waiting for it."""
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield fd
    finally:
        os.close(fd)


def sync_folder(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(path: str, record: dict[str, Any], limit: int, *,
        submission: str | None = None, reserve: Callable[[], None] | None = None) -> None:
    """Keeps `record` in the folder `path`: written whole under a temporary
    name, then renamed. Raises `Full` when the folder holds `limit` files,
    ValueError when the record is larger than `MAX_BYTES`."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    with locked(path):
        if reserve is not None:
            reserve()
        if sum(1 for name in os.listdir(path) if _NAME.fullmatch(name)) >= limit:
            raise Full(path)
        name = submission if submission is not None else uuid.uuid4().hex
        if not SUBMISSION_ID.fullmatch(name):
            raise ValueError("invalid submission ID")
        target = os.path.join(path, name + (SUBMISSION_SUFFIX if submission is not None else ".json"))
        if any(os.path.lexists(os.path.join(path, name + suffix))
               for suffix in (".json", SUBMISSION_SUFFIX, ".status")):
            raise OSError("the local queue ID is already in use")
        if submission is not None:
            # The folder may have been created by this admission.
            sync_folder(os.path.dirname(path) or ".")
        try:
            write(target, record, durable=submission is not None)
        except OSError:
            if submission is not None:
                _remove(target)
            raise


def write(path: str, record: dict[str, Any], *, durable: bool = True) -> None:
    """Atomically replace a bounded record, syncing durable replacements."""
    data = json.dumps(record, ensure_ascii=False).encode("utf-8")
    if len(data) > MAX_BYTES:
        raise ValueError("too long to keep")
    parent = os.path.dirname(path)
    fd, temp = tempfile.mkstemp(dir=parent, prefix=".drop-")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            if durable:
                f.flush()
                os.fsync(f.fileno())
        os.replace(temp, path)
        if durable:
            sync_folder(parent)
    except BaseException:
        _remove(temp)
        raise


class Deferred(Exception):
    """Keep this record for another pass and continue with independent records."""


def read(path: str, *, dir_fd: int | None = None) -> dict[str, Any]:
    """One record, read whole and bounded; `path` relative to `dir_fd` when given.
    A record is only ever replaced whole (`write`), so a read without the
    folder's lock sees one complete version of it or none."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    with os.fdopen(fd, "rb") as f:
        raw = f.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("too long")
    record = json.loads(raw)
    if not isinstance(record, dict):
        raise ValueError("not a JSON object")
    return record


def take(path: str, handle: Callable[..., bool], limit: int, what: str, *,
         named: bool = False) -> int:
    """Hands each file of the folder `path` to `handle`, oldest first, at most
    `limit`, and returns how many it took. `handle` returns True when it is
    done with one (the file is removed), False when it has no room for it yet
    (the file and those after it wait for the next pass). A file this plugin
    did not write, or that `handle` refuses with ValueError, is removed and
    logged, naming `what` it should have been. Any other error stops the pass
    and keeps the file. With `named`, the handler also receives the filename.
    Tracked submissions with unreadable payloads are kept for recovery."""
    try:
        names = [n for n in os.listdir(path) if _NAME.fullmatch(n)]
    except FileNotFoundError:
        return 0
    found = []
    for name in names:
        try:
            found.append((os.stat(os.path.join(path, name), follow_symlinks=False).st_mtime_ns, name))
        except OSError:
            continue
    taken = 0
    for _, name in sorted(found)[:limit]:
        file = os.path.join(path, name)
        try:
            record = read(file)
        except FileNotFoundError:
            continue
        except (OSError, ValueError, RecursionError) as error:
            if name.endswith(SUBMISSION_SUFFIX):
                raise OSError("the local submission queue contains an unreadable ask") from error
            logger.warning("[enclos] A kept %s could not be read and was removed (%s)", what, error)
            _remove(file)
            continue
        try:
            done = handle(record, name) if named else handle(record)
        except Deferred:
            continue
        except ValueError as error:
            logger.warning("[enclos] A kept %s was refused and removed (%s)", what, error)
            _remove(file)
            continue
        if not done:
            break
        _remove(file)
        taken += 1
    return taken


def _remove(path: str) -> None:
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass


async def watch(adapter, writer, passes: Iterable[Callable[[Any], Awaitable[None]]]) -> None:
    """While `writer` is the agent's connection: runs each of `passes` (each
    reads one folder and acts on what it holds) at once and every `SECONDS`.
    One that fails is logged and runs again at the next round."""
    passes = list(passes)
    while adapter._bridge is writer:
        for one in passes:
            try:
                await one(adapter)
            except Exception:
                logger.warning("[%s] What the agent kept outside this process was not handled (%s)",
                               getattr(adapter, "name", "enclos"), getattr(one, "__name__", one), exc_info=True)
        await asyncio.sleep(SECONDS)
