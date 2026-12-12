"""What an agent's turn hands to its connection when the two run in different
processes.

Hermes runs a kanban task's turn in a worker process of its own
(`gateway/session_managed_worker.py`, `policy_if_managed`): the plugin's tools
and hooks are loaded there, but the agent's connection to the bridge (its
adapter) lives in the gateway. So a tool that must reach the person from a
board run writes what it would have sent as a file in a folder beside the
agent's socket (`folder`), and the agent's connection reads that folder
(`watch`) and acts on each file in its own process.

Each file is one JSON object, written whole under a temporary name and then
renamed, 0600 in a 0700 folder. A folder holds a bounded number of them. The
folder is as private as the outbox beside it: every process of the sandbox
may write both, so the gateway checks what it reads as it would a tool's
arguments, and never takes from a file what it can learn itself (the agent's
Home, the agent).
"""
import asyncio
import json
import logging
import os
import re
import uuid
from typing import Any, Awaitable, Callable, Iterable

logger = logging.getLogger(__name__)

# How often an agent's connection reads its folders.
SECONDS = 5.0
MAX_BYTES = 8192
_NAME = re.compile(r"^[0-9a-f]{32}\.json$")


class Full(RuntimeError):
    """The folder holds as many files as it may."""


def folder(socket: str, kind: str) -> str:
    """The folder of `kind` (`requests`, `asks`) beside the agent's socket."""
    return f"{socket}.{kind}"


def agent_socket(socket: str, agent: str) -> str:
    """The agent's own socket: enclos names each `<agent>.sock`, in one folder,
    and a process's settings may name the sandbox's first agent's."""
    return os.path.join(os.path.dirname(socket), f"{agent}.sock")


def put(path: str, record: dict[str, Any], limit: int) -> None:
    """Keeps `record` in the folder `path`: written whole under a temporary
    name, then renamed. Raises `Full` when the folder holds `limit` files,
    ValueError when the record is larger than `MAX_BYTES`."""
    data = json.dumps(record, ensure_ascii=False).encode("utf-8")
    if len(data) > MAX_BYTES:
        raise ValueError("too long to keep")
    os.makedirs(path, mode=0o700, exist_ok=True)
    if sum(1 for name in os.listdir(path) if _NAME.match(name)) >= limit:
        raise Full(path)
    name = uuid.uuid4().hex
    temp = os.path.join(path, f".{name}.tmp")
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(temp, os.path.join(path, name + ".json"))
    except BaseException:
        _remove(temp)
        raise


class Deferred(Exception):
    """Keep this record for another pass and continue with independent records."""


def take(path: str, handle: Callable[[dict[str, Any]], bool], limit: int, what: str) -> int:
    """Hands each file of the folder `path` to `handle`, oldest first, at most
    `limit`, and returns how many it took. `handle` returns True when it is
    done with one (the file is removed), False when it has no room for it yet
    (the file and those after it wait for the next pass). A file this plugin
    did not write, or that `handle` refuses with ValueError, is removed and
    logged, naming `what` it should have been. Any other error stops the pass
    and keeps the file."""
    try:
        names = [n for n in os.listdir(path) if _NAME.match(n)]
    except FileNotFoundError:
        return 0
    found = []
    for name in names:
        try:
            found.append((os.stat(os.path.join(path, name), follow_symlinks=False).st_mtime, name))
        except OSError:
            continue
    taken = 0
    for _, name in sorted(found)[:limit]:
        file = os.path.join(path, name)
        try:
            fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW)
            with os.fdopen(fd, "rb") as f:
                raw = f.read(MAX_BYTES + 1)
            if len(raw) > MAX_BYTES:
                raise ValueError("too long")
            record = json.loads(raw)
            if not isinstance(record, dict):
                raise ValueError("not a JSON object")
        except FileNotFoundError:
            continue
        except (OSError, ValueError) as error:
            logger.warning("[enclos] A kept %s could not be read and was removed (%s)", what, error)
            _remove(file)
            continue
        try:
            done = handle(record)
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
