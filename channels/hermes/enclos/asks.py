"""What an agent writes for the person when it hands a held task to them
(ADR 0073; docs/protocol.md, Held tasks): the decision as one question,
what is blocked, up to four choices and the one it recommends. The app
shows it first on the task's card, and the person answers there, with one
tap on a choice or in their own words; the answer comes back to the agent
as the person's message.

The agent calls `enclos_ask_person` for a task it created that is held now,
and `enclos_person_answered` when the person answered in the conversation
instead. An ask is kept for the hold it was given for (the task, its
`since` and the id of the event that holds it, `held_tasks.HOLD`), in a file
beside the agent's socket so a gateway restart keeps it, attached to that
task in each `held_tasks` (`held_tasks.Manager`) and forgotten once the task
is no longer held or is held anew. A hold Hermes wakes the agent for reaches
the person only with an ask (ADR 0072); any other hold, a task the agent
created for itself already blocked among them, is listed at once, and an
ask attached to it when given.

Hermes runs a board task's turn in a worker process of its own, where the
agent's connection is not: there the tool reads the board itself and keeps
the ask (or the answer) in a folder beside the agent's socket (`drops`).
The agent's connection applies queued records to the file after checking
the hold again (`apply_kept`). Neither local admission path confirms delivery.

Hermes workers can pull local submission status using `enclos_ask_status`.
Queued means admitted locally, deferred means processing must retry, applied
means the ask was saved for its original hold, and refused means that hold
ended before the ask was saved. Terminal records are kept for seven days
and pending records keep their slots until processed. A worker may wait
for a terminal result for at most `MAX_STATUS_WAIT` seconds (`wait_seconds`,
none by default); it is told the still-pending status when the wait runs out.
The calling profile, and so its store, is found once per call from
Hermes's context for the call, carried over to a thread of its own, since
Hermes reads the filesystem to name it; a call naming no valid profile
reads no store. Each read of the store runs in a thread of its own too,
without the store's lock, so a call returns within its wait plus
`STATUS_READ_SECONDS`, counted from its start, even when the filesystem
stalls, and the stalled read holds up no admission or connection pass; the
call then says the store is unavailable and the outcome unconfirmed. A
terminal status is reported once the connection has committed it: once its
queued ask is removed, which the connection does only after that, or, while
the removal fails, once the status says it is `committed`, which the
connection writes only after the status's folder sync succeeded. Until then
the submission is queued. A queued ask removed while it is read sends the
read back to its status, which must then be terminal and for the same hold.
A store it cannot open, whose status and queued ask name different
holds, or that keeps a deferred status without its queued ask, is
unavailable too; an unknown submission ID is reported only for a store it
read whole.
The status is the plugin's local processing result, never the person's
answer. This is pull-only and does not establish timely wake, app receipt,
phone delivery, viewing, or the cause of the original incident. OpenClaw
held-task support is unavailable.

The same file keeps, for the same hold, what `held_tasks.Manager` must still
know after a restart: that a list the bridge acknowledged carried it (`shown`).
A file that cannot be read is never written over: every call reads it first
and raises.
"""

import asyncio
import contextlib
import contextvars
import json
import logging
import os
import re
import tempfile
import threading
import time
import uuid
from typing import Any, Callable, Optional

from . import drops, held_tasks, visible

logger = logging.getLogger(__name__)

_PULL_ONLY = (
    "Hermes only. Status is pull-only and reports local processing. It does not confirm a timely wake, "
    "app receipt, phone delivery, or viewing, and is not evidence of the original incident cause."
)

# The bridge's bounds (`HeldTaskAsk::normalized`), checked here so the agent
# is told rather than cut.
MAX_DECISION_CHARS = 120
MAX_BLOCKED_CHARS = 400
MAX_CHOICES = 4
MAX_CHOICE_CHARS = 80

# Told to the agent in each turn where held tasks are on: short, since it is
# in every turn.
HINT = (
    "Act on stopped kanban tasks you created first. If only the person can decide, call enclos_ask_person "
    "on the held task you created. A worker whose ask is refused hands the complete question to the responsible "
    "agent, without creating a blocked card. That agent can create a separate question with initial_status "
    "blocked and ask on it in its own connected conversation. Write what was tried, why it stopped and what each "
    "choice costs, in plain words without run numbers, hashes or board terms. An accepted ask is queued with "
    "delivery unconfirmed. The answer comes back as the person's message naming the task. If they answer in the "
    "conversation instead, call enclos_person_answered."
)


def context(**_) -> dict[str, str]:
    """The `pre_llm_call` context telling the agent how to hand a held task to the person."""
    return {"context": HINT}


class Asks:
    """The asks of one agent's channel, by task, in a JSON file. Calls come
    from Hermes's tool threads and the channel's loop alike."""

    def __init__(self, path: str):
        self.path = path
        self._lock = threading.Lock()
        self._had_file = False
        # This process's writes of asks, counted (`mark`), and the count at
        # each task's latest one: what tells an ask kept after a reading
        # began from one kept before, which no wall clock can (it can be set
        # back). Writes of an earlier process came before any reading here.
        self._writes = 0
        self._written: dict[str, int] = {}

    def mark(self) -> int:
        """Where this process's writes of asks stand: given to `attach` for a
        reading begun after it, so an ask written since is never forgotten
        for a hold that reading lacks."""
        with self._lock:
            return self._writes

    def _wrote(self, task: str) -> None:
        self._writes += 1
        self._written[task] = self._writes

    def _read(self) -> dict[str, Any]:
        """The asks kept, none when there is no file yet; raises when the
        file cannot be read, so that no write replaces the others with nothing."""
        try:
            with open(self.path, encoding="utf-8") as file:
                data = json.load(file)
        except FileNotFoundError as error:
            if self._had_file:
                raise OSError("the held tasks' asks file disappeared") from error
            return {}
        except (OSError, ValueError, RecursionError) as error:
            self._had_file = True
            raise OSError(f"the held tasks' asks cannot be read ({error})") from error
        self._had_file = True
        if not isinstance(data, dict):
            raise OSError("the held tasks' asks are not a JSON object")
        if not all(_valid_record(value) for value in data.values()):
            raise OSError("the held tasks' asks contain a malformed record")
        return data

    def _write(self, data: dict[str, Any]) -> None:
        folder = os.path.dirname(self.path) or "."
        handle, temporary = tempfile.mkstemp(dir=folder, prefix=".held-asks.")
        try:
            with os.fdopen(handle, "w", encoding="utf-8") as file:
                json.dump(data, file)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temporary, self.path)
            self._had_file = True
            drops.sync_folder(folder)
        except BaseException:
            with _quiet():
                os.unlink(temporary)
            raise

    def put(self, task: str, since: int, ask: dict[str, Any], hold: Optional[int] = None, *,
            submission: Optional[str] = None) -> None:
        """Keeps `ask` for `task`'s hold since `since`, whose event is `hold`
        (`held_tasks.HOLD`, None when the board has none), replacing any
        earlier one, stamped `asked` so the same words asked again read as a
        new question to the bridge."""
        with self._lock:
            data = self._read()
            now = time.time()
            before = data.get(task)
            # What else was kept for this very hold (`record`, `attach`) stays.
            marks = ({"shown": True}
                     if before is not None and _same_hold(before, since, hold)
                     and before.get("shown") is True else {})
            data[task] = {"since": since, **_hold(hold), "at": now, "ask": {**ask, "asked": int(now * 1000)},
                          **marks}
            if submission is not None:
                # The receipt is saved atomically with the ask and survives
                # pruning, settling, or replacement of the task's question.
                data["\n" + submission] = {"task": task, "since": since, **_hold(hold)}
            self._write(data)
            self._wrote(task)

    def receipt(self, submission: str, identity: dict[str, Any]) -> bool:
        with self._lock:
            receipt = self._read().get("\n" + submission)
            if receipt is None:
                return False
            if receipt != identity:
                raise OSError("the held ask receipt does not match the submission")
            drops.sync_folder(os.path.dirname(self.path) or ".")
            return True

    def forget_receipt(self, submission: str) -> None:
        with self._lock:
            data = self._read()
            if data.pop("\n" + submission, None) is not None:
                self._write(data)

    def settle(self, task: str, since: int, title: str, reason: str = "", hold: Optional[int] = None,
               alone: bool = False) -> None:
        """The person answered `task`'s hold in the conversation: its ask is
        `settled`. When the agent never asked, the task's own title and
        reason stand for it, as the card already shows them. `alone` is the
        hold's `held_tasks.ALONE` (`_same_hold`)."""
        with self._lock:
            data = self._read()
            kept = data.get(task)
            if (not isinstance(kept, dict) or not _same_hold(kept, since, hold, alone)
                    or not isinstance(kept.get("ask"), dict)):
                kept = {"since": since, **_hold(hold), "at": time.time(),
                        "ask": {"decision": title or task, "blocked": reason[:MAX_BLOCKED_CHARS], "choices": []}}
            kept = {**kept, **_hold(hold)}
            kept["ask"]["settled"] = True
            data[task] = kept
            self._write(data)
            self._wrote(task)

    def attach(self, held: list[dict[str, Any]], read_at: float = 0.0, prune: bool = True,
               mark: Optional[int] = None) -> list[dict[str, Any]]:
        """`held`, the agent's held tasks as read from `read_at` on (and, when
        given, after `mark`), each with what is kept for its hold: its ask,
        whether a list the bridge acknowledged carried it
        (`held_tasks.SHOWN`, `record`).

        What is kept for a task no longer held, or held anew, is forgotten,
        unless it was kept after that reading began: the reading may predate
        the hold it is for. An ask this process wrote after `mark` was, as
        is one stamped from `read_at` on, so a wall clock set back between
        the reading and the ask never forgets it. With `prune` false (a
        reading that lacks a board's holds since its last good one), none is
        forgotten. An ask kept
        before asks named their hold's event is told by its `since` while no
        other hold of the task began or ended in that second
        (`held_tasks.ALONE`), and then pinned to that hold; while one did, it
        is neither attached nor forgotten. So is one that names an event
        while the task's hold of the same `since` now has none
        (`held_tasks.HOLD` None): an earlier plugin named a `created` or
        `unblocked` event as a hold's, which is no longer read as one. It is
        forgotten once the task is no longer held, or held with an event or
        another `since`. Raises when the asks cannot be read, and then writes
        nothing."""
        with self._lock:
            data = self._read()
            current = {entry["task"]: entry for entry in held}
            matching: dict[str, dict[str, Any]] = {}
            kept: dict[str, Any] = {}
            for task, value in data.items():
                if task.startswith("\n"):
                    kept[task] = value
                    continue
                entry = current.get(task)
                if entry is not None and _same_hold(value, entry["since"], entry.get(held_tasks.HOLD),
                                                    entry.get(held_tasks.ALONE, False)):
                    value = {**value, **_hold(entry.get(held_tasks.HOLD))}
                    matching[task] = kept[task] = value
                elif entry is not None and "hold" not in value and _same_int(value.get("since"), entry["since"]):
                    # An earlier plugin's, which may be this hold's or an
                    # earlier one of its second: kept, never attached.
                    kept[task] = value
                elif (entry is not None and entry.get(held_tasks.HOLD) is None
                      and _same_int(value.get("since"), entry["since"])):
                    # Named an event the board no longer reads as this hold's
                    # (an earlier plugin took a `created` or `unblocked` event
                    # for it): no event confirms or ends the hold it was
                    # given for, so kept, never attached.
                    kept[task] = value
                elif (not prune or (mark is not None and self._written.get(task, 0) > mark)
                      or (isinstance(value.get("at"), (int, float)) and not isinstance(value.get("at"), bool)
                          and value["at"] >= read_at)):
                    kept[task] = value
            if kept != data:
                try:
                    self._write(kept)
                except OSError as error:
                    logger.warning("The held tasks' asks cannot be saved (%s)", error)
                else:
                    for task in data.keys() - kept.keys():
                        self._written.pop(task, None)

        def annotated(entry: dict[str, Any]) -> dict[str, Any]:
            value = matching.get(entry["task"])
            if value is None:
                return entry
            extra: dict[str, Any] = {}
            if isinstance(value.get("ask"), dict):
                extra["ask"] = value["ask"]
            if value.get("shown") is True:
                extra[held_tasks.SHOWN] = True
            return {**entry, **extra}

        return [annotated(entry) for entry in held]

    def record(self, shown: dict[str, tuple[Any, Any]]) -> None:
        """Records that the holds of `shown` (by task, each `(since, hold)`)
        were in the last list the bridge acknowledged, and no other: `attach` then
        reads them `held_tasks.SHOWN`, in this process or after a restart.
        A task's entry kept for another hold is left as it is. Raises when
        the asks cannot be read, and then writes nothing."""
        with self._lock:
            data = self._read()
            now = time.time()
            kept: dict[str, Any] = {}
            for task, value in data.items():
                if isinstance(value, dict) and "shown" in value and task not in shown:
                    value = {key: item for key, item in value.items() if key != "shown"}
                    if not ({"ask", "woken"} & set(value)):
                        continue      # nothing else was kept for it
                kept[task] = value
            for task, (since, hold) in shown.items():
                value = kept.get(task)
                if value is None:
                    kept[task] = {"since": since, **_hold(hold), "at": now, "shown": True}
                elif (isinstance(value, dict) and _same_int(value.get("since"), since)
                      and _same_int(value.get("hold"), hold) and value.get("shown") is not True):
                    kept[task] = {**value, "shown": True}
            if kept != data:
                self._write(kept)


def _hold(hold: Optional[int]) -> dict[str, int]:
    return {} if hold is None else {"hold": hold}


def _same_int(value: Any, wanted: Any) -> bool:
    return (value is None and wanted is None) or (type(value) is int and value == wanted)


def _valid_record(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    since, hold, at = value.get("since"), value.get("hold"), value.get("at", 0)
    return (
        type(since) is int and 0 <= since <= held_tasks.MAX_SINCE
        and (hold is None or type(hold) is int and hold >= 0)
        and type(at) in (int, float) and float("-inf") < at < float("inf")
        and ("shown" not in value or type(value["shown"]) is bool)
        and ("ask" not in value or _valid_stored_ask(value["ask"]))
    )


def _valid_stored_ask(ask: Any) -> bool:
    if not isinstance(ask, dict):
        return False
    choices = ask.get("choices")
    return (isinstance(ask.get("decision"), str) and isinstance(ask.get("blocked"), str)
            and isinstance(choices, list) and all(isinstance(choice, str) for choice in choices)
            and ("asked" not in ask or type(ask["asked"]) is int and 0 <= ask["asked"] <= held_tasks.MAX_SINCE)
            and ("settled" not in ask or type(ask["settled"]) is bool)
            and ("recommended" not in ask or type(ask["recommended"]) is int
                 and 0 <= ask["recommended"] < len(choices)))


def _same_hold(kept: dict[str, Any], since: Any, hold: Optional[int], alone: bool = False) -> bool:
    """Whether what `kept` holds was kept for the hold since `since` whose
    event is `hold`. One that names its hold's event is told by it. One kept
    without (before asks named it, or for a hold the board gave no event)
    is told by `since` alone, which cannot tell two holds of one second
    apart: for a hold that has an event, only while no other hold of the
    task began or ended in that second (`alone`, `held_tasks.ALONE`)."""
    if not _same_int(kept.get("since"), since):
        return False
    if "hold" in kept:
        return _same_int(kept["hold"], hold)
    return hold is None or alone is True


class _quiet:
    def __enter__(self):
        return self

    def __exit__(self, *_):
        return True


def _line(value: Any, what: str, limit: int) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Give {what}.")
    value = value.strip()
    if "\n" in value or visible.has_hidden(value):
        raise ValueError(f"{what.capitalize()} must be one visible line.")
    if len(value) > limit:
        raise ValueError(f"{what.capitalize()} holds at most {limit} characters.")
    return value


def validate(args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The task and the ask `enclos_ask_person` was called with; ValueError says what is wrong."""
    task = _line(args.get("task"), "the task's id", 256)
    decision = _line(args.get("decision"), "the decision", MAX_DECISION_CHARS)
    blocked = args.get("blocked", "")
    if not isinstance(blocked, str) or not blocked.strip():
        raise ValueError("Say in `blocked`, in two or three sentences, what was tried, why it stopped and whether another attempt would go differently.")
    blocked = blocked.strip()
    if visible.has_hidden(blocked, lines=True) or len(blocked) > MAX_BLOCKED_CHARS:
        raise ValueError(f"What is blocked must be visible text of at most {MAX_BLOCKED_CHARS} characters.")
    choices = args.get("choices") or []
    if not isinstance(choices, list) or len(choices) > MAX_CHOICES:
        raise ValueError(f"Offer at most {MAX_CHOICES} choices.")
    seen: set[str] = set()
    kept = []
    for choice in choices:
        choice = _line(choice, "each choice", MAX_CHOICE_CHARS)
        if visible.bare(choice) in seen:
            raise ValueError("Each choice must differ from the others.")
        seen.add(visible.bare(choice))
        kept.append(choice)
    ask: dict[str, Any] = {"decision": decision, "blocked": blocked, "choices": kept}
    recommended = args.get("recommended")
    if recommended is not None:
        if isinstance(recommended, bool) or not isinstance(recommended, int) or not 0 <= recommended < len(kept):
            raise ValueError("`recommended` is the index of one of the choices, from 0.")
        ask["recommended"] = recommended
    return task, ask


# What an agent's board runs may keep for its connection at once (`drops`):
# a worker asks about one task at a time, and its connection applies them
# within seconds.
MAX_KEPT = 50
MAX_SUBMISSIONS = 500
STATUS_RETENTION = 7 * 24 * 60 * 60
_TERMINAL = ("applied", "refused")
# How long `enclos_ask_status` may wait for a terminal result: at most three
# passes of the agent's connection (`drops.SECONDS`), read again every
# `STATUS_POLL_SECONDS`. A call that asks for longer waits this long.
MAX_STATUS_WAIT = 15.0
STATUS_POLL_SECONDS = 1.0
# The profile's lookup and each read of the store run in a thread of their
# own, so that a filesystem that stalls cannot hold the call: the call gives
# up on them at the end of its wait plus this long, counted from its start,
# and so returns within `wait_seconds + STATUS_READ_SECONDS`.
STATUS_READ_SECONDS = 1.0
# What a status is, said beside it, so that no one reads it as the person's answer.
LOCAL_STATUS = "local_processing_status"
_LOCAL_ONLY = "This is the plugin's local processing status, not the person's answer."
_STORE_UNAVAILABLE = "The local submission status store is unavailable."
_STORE_STALLED = ("The local submission status store is unavailable: it did not answer in time, so the "
                  "submission's outcome is unconfirmed.")
# The store reads still running, one at most per store folder, and the
# calling profile's lookup, one at most per process (`_PROFILE_LANE`), each
# with the event it sets when it ends. A read that stalled past its call's
# bound keeps its thread (Python cannot stop one, nor the system call it is
# blocked in) and its slot until the filesystem answers; until then later
# calls for that store, or any call's lookup, wait for it within their own
# bound instead of starting another thread, so a stalled store or lookup
# strands one thread per process, never more. A read never takes the
# store's lock (`_snapshot`), so one stalled holds up no admission and no
# pass of the connection.
_READING: dict[str, threading.Event] = {}
_READING_LOCK = threading.Lock()
# The slot of the calling profile's lookup, which Hermes answers by
# resolving the profile's home on the filesystem: shared by every profile,
# as which profile a call is for is what it finds. A NUL never names a folder.
_PROFILE_LANE = "\0profile"
# A Hermes profile's name (`hermes_constants.PROFILE_ID_RE`): what names its
# socket, so nothing else can name a store.
_PROFILE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def _read_within(folder: str, read: Callable[[], Any], timeout: float, name: str = "enclos-ask-status") -> Any:
    """`read()`'s result, read in a thread of its own (named `name`); raises
    TimeoutError when it, or an earlier read of `folder` still running, has
    not finished within `timeout` seconds, at once when no time is left, and
    what `read` raised otherwise."""
    if not timeout > 0:
        raise TimeoutError("no time is left within the call's bound")
    end = time.monotonic() + timeout
    outcome: dict[str, Any] = {}
    while True:
        with _READING_LOCK:
            running = _READING.get(folder)
            if running is None:
                done = _READING[folder] = threading.Event()
                break
        if not running.wait(max(end - time.monotonic(), 0.0)):
            raise TimeoutError("an earlier read of the local submission store has not ended")

    def run():
        try:
            outcome["value"] = read()
        except BaseException as error:  # Handed to the caller, which may already have left.
            outcome["error"] = error
        finally:
            outcome["completed_at"] = time.monotonic()
            with _READING_LOCK:
                del _READING[folder]
            done.set()

    try:
        threading.Thread(target=run, name=name, daemon=True).start()
    except RuntimeError as error:
        with _READING_LOCK:
            del _READING[folder]
        done.set()
        raise OSError("no thread is left to read the local submission store") from error
    if not done.wait(max(end - time.monotonic(), 0.0)):
        raise TimeoutError("the local submission store did not answer in time")
    if outcome.get("completed_at", end) > end:
        raise TimeoutError("the local submission store did not answer in time")
    if "error" in outcome:
        raise outcome["error"]
    return outcome["value"]


def _identity(record: dict[str, Any]) -> dict[str, Any]:
    task = _line(record.get("task"), "the task's id", 256)
    since, hold = record.get("since"), record.get("hold")
    if (task != record["task"] or type(since) is not int or not 0 <= since <= held_tasks.MAX_SINCE
            or not _valid_hold_id(hold) or hold > held_tasks.MAX_SINCE):
        raise ValueError("invalid submission hold identity")
    return {"task": task, "since": since, "hold": hold}


def _optional_record(path: str, dir_fd: Optional[int] = None) -> Optional[dict[str, Any]]:
    try:
        return drops.read(path, dir_fd=dir_fd)
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError) as error:
        raise OSError("the local submission store contains a malformed record") from error


def _status(path: str, dir_fd: Optional[int] = None) -> Optional[dict[str, Any]]:
    record = _optional_record(path, dir_fd)
    if record is None:
        return None
    try:
        _identity(record)
        state = record["status"]
        if state == "deferred" and "finished" not in record and "committed" not in record:
            return record
        if (state in _TERMINAL and type(record.get("finished")) is int and record["finished"] >= 0
                and ("committed" not in record or record["committed"] is True)):
            return record
    except (KeyError, ValueError):
        pass
    raise OSError("the local submission store contains an invalid status")


def _snapshot(folder: str, submission: str) -> Optional[dict[str, Any]]:
    """The submission's record in `folder`, read without the folder's lock, so
    that a read the filesystem stalls never holds up admissions or the
    connection. None when the store, read whole, has none; OSError or
    ValueError when the store (the folder itself included) cannot be read or
    holds a status and a queued ask of the submission for different holds.

    Each record is replaced whole (`drops.write`), and the connection removes
    a submission's queued ask only once its terminal status is committed, so
    the queued ask is read first: a queued ask gone by then left its terminal
    status behind, and one still there is checked against the status read
    after it. The queued ask is then looked for once more. Gone by then, the
    connection settled the submission between the reads, so the status is
    read again: only a terminal status, for the queued ask's hold, is
    reported; any other is an unavailable store. Still there, the submission
    is reported queued (or deferred), its outcome unconfirmed, unless its
    status is terminal and says it is `committed`: one the connection wrote
    only after the terminal status's folder sync succeeded, so that a queued
    ask whose removal failed hides no committed result. A terminal status
    without it may not be committed yet (its folder's sync failed, or its
    mark and then the queued ask's removal failed, and the next pass commits
    and marks it again). A deferred status without its queued ask
    has nothing left to retry it: the store is then unavailable, never a
    pending status."""
    queued_name, status_name = submission + drops.SUBMISSION_SUFFIX, submission + ".status"
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        pending = _optional_record(queued_name, fd)
        record = _status(status_name, fd)
        # Whether the queued ask is there still, after the status was read.
        queued = pending is not None and _present(queued_name, fd)
        if pending is not None and not queued and (record is None or record["status"] not in _TERMINAL):
            # Settled between the reads: its terminal status was committed
            # before the queued ask was removed, so it is there now.
            record = _status(status_name, fd)
            if record is None or record["status"] not in _TERMINAL:
                raise OSError("the queued ask disappeared without a final status")
    finally:
        os.close(fd)
    if pending is not None:
        if (pending.get("submission_id") != submission or pending.get("op") != "ask"
                or pending.get("status") != "queued"):
            raise ValueError("invalid queued status")
        if record is not None and _identity(pending) != _identity(record):
            # As its consumer does, trust neither of two records that disagree.
            raise ValueError("the local status does not match the queued ask")
    if record is not None and record["status"] not in _TERMINAL:
        if not queued:
            raise OSError("the local status has no queued ask left to retry it")
    elif queued and not (record is not None and record.get("committed") is True):
        record = pending
    elif (record is not None and record["finished"] <= time.time() - STATUS_RETENTION
          and pending is None):
        record = None
    return record


def _present(name: str, dir_fd: int) -> bool:
    try:
        os.stat(name, dir_fd=dir_fd, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _reserve_status(folder: str) -> None:
    """Reserve one slot at admission, with the drop itself as queued status."""
    names = os.listdir(folder)
    suffix = drops.SUBMISSION_SUFFIX
    pending = {name[:-len(suffix)] for name in names
               if name.endswith(suffix) and drops.SUBMISSION_ID.fullmatch(name[:-len(suffix)])}
    cutoff = time.time() - STATUS_RETENTION
    for name in names:
        if name.startswith(".drop-"):
            # A writer killed before rename can leave its temporary file.
            os.unlink(os.path.join(folder, name))
            continue
        if not name.endswith(".status") or not drops.SUBMISSION_ID.fullmatch(name[:-7]):
            continue
        submission = name[:-7]
        path = os.path.join(folder, name)
        record = _status(path)
        if record is None:
            continue
        if (submission not in pending and record["status"] in _TERMINAL
                and record["finished"] <= cutoff):
            os.unlink(path)
        else:
            pending.add(submission)
    if len(pending) >= MAX_SUBMISSIONS:
        raise OSError("the local submission status store is full")


def _put_ask(asks: "Asks", entry: dict[str, Any], ask: dict[str, Any]) -> None:
    asks.put(entry["task"], entry["since"], ask, hold=entry.get(held_tasks.HOLD))


def _settle(asks: "Asks", entry: dict[str, Any]) -> None:
    asks.settle(entry["task"], entry["since"], entry.get("title", ""), entry.get("reason", ""),
                hold=entry.get(held_tasks.HOLD), alone=entry.get(held_tasks.ALONE, False))


def _valid_hold_id(hold: Any) -> bool:
    return type(hold) is int and hold > 0


def apply(asks: "Asks", record: dict[str, Any], held: dict[str, dict[str, Any]]) -> None:
    """Applies, in the connection's process, an ask or an answer a worker
    process kept (`register`), when the hold it was made for is still one of
    the agent's held tasks now (`held`, by task, as the board reads). Only the
    task, its hold and the ask are taken from the record, the ask checked as
    the tool checks its arguments; the rest is read from the board. A record
    of any other shape, or for a hold that ended, raises ValueError: applied,
    it would replace what was kept for the hold that stands."""
    op, since, hold = record.get("op"), record.get("since"), record.get("hold")
    task = _line(record.get("task"), "the task's id", 256)
    if type(since) is not int or not _valid_hold_id(hold):
        raise ValueError("not a hold")
    entry = held.get(task)
    current_hold = entry.get(held_tasks.HOLD) if entry is not None else None
    if (entry is None or not _same_int(since, entry["since"])
            or not _valid_hold_id(current_hold) or hold != current_hold):
        raise ValueError(f"task {task} is no longer held as it was when asked")
    if op == "ask":
        ask = record.get("ask")
        if not isinstance(ask, dict):
            raise ValueError("not an ask")
        task, ask = validate({**ask, "task": task})
        _put_ask(asks, entry, ask)
    elif op == "answered":
        _settle(asks, entry)
    else:
        raise ValueError("neither an ask nor an answer")


# The connections whose asks file could not be saved, said once until it can.
_UNSAVED: set[str] = set()


async def apply_kept(adapter) -> None:
    """A pass of the agent's connection (`drops.watch`): applies what its
    board runs kept against a reading taken after listing the batch. A failed
    or partial listing defers tracked submissions that have no apply receipt.
    A terminal status is committed before the drop can be removed. The held
    tasks are read again after a pass that saved an ask, and after one that
    finishes a submission whose ask an earlier pass saved."""
    folder = drops.folder(adapter._path, "asks")
    if not os.path.isdir(folder):
        return
    applied: list[str] = []
    deferred = False

    def take() -> None:
        board = adapter._held.board
        held = None
        partial = False
        waiting: set[str] = set()

        def handle(record: dict[str, Any], name: str) -> bool:
            nonlocal held, partial, deferred
            # drops.take has already fixed the batch before calling this handler.
            if held is None and board is None:
                held, partial = {}, True
            elif held is None:
                try:
                    reading = held_tasks._fresh(board.read, adapter._agent)
                    cached = getattr(reading, "cached", ())
                    partial = bool(cached) or not getattr(reading, "current", getattr(board, "current", True))
                    held = {entry["task"]: entry for entry in reading if entry["task"] not in cached}
                except Exception:
                    held, partial = {}, True
            task = record.get("task")
            if isinstance(task, str) and task in waiting:
                raise drops.Deferred
            if name.endswith(drops.SUBMISSION_SUFFIX):
                submission = name[:-len(drops.SUBMISSION_SUFFIX)]
                try:
                    with drops.locked(folder):
                        if not os.path.lexists(os.path.join(folder, name)):
                            return True
                        outcome = _apply_submission(adapter._asks, folder, submission, record, held, partial, board)
                except OSError:
                    outcome = "deferred"
                if outcome == "deferred":
                    if isinstance(task, str):
                        waiting.add(task)
                    deferred = True
                    raise drops.Deferred
                if outcome == "applied":
                    applied.append(record["task"])
                return True
            try:
                apply(adapter._asks, record, held)
            except ValueError:
                if not partial:
                    raise
                deferred = True
                raise drops.Deferred from None
            applied.append(record.get("task"))
            return True

        drops.take(folder, handle, MAX_KEPT, "ask on a held task", named=True)

    name = getattr(adapter, "name", "enclos")
    try:
        await asyncio.to_thread(take)
        if deferred:
            raise OSError("the task board or local ask storage is unavailable")
    except OSError as error:
        # The asks file cannot be read or written, which the held tasks say too.
        (logger.debug if name in _UNSAVED else logger.warning)(
            "[%s] Asks on held tasks made in a board run wait: %s", name, error)
        _UNSAVED.add(name)
    else:
        _UNSAVED.discard(name)
    finally:
        if applied:
            logger.info("[%s] %d asks on held tasks made in a board run were kept", name, len(applied))
            adapter._held.poke()


def _hold_ended(board, ref: str) -> bool:
    """Confirm absence on the native board, which can omit missing databases."""
    if not isinstance(board, held_tasks.Board):
        return True  # A complete read from a board implementation reporting all holds.
    slug, task_id = board._split(ref)
    try:
        with contextlib.closing(board.read_only(board._path(slug))) as conn:
            conn.execute("BEGIN")
            task = board.kb.get_task(conn, task_id)
            if task is None:
                return True
            if task.status == "triage":
                _, bound = held_tasks._events(conn, task_id, held_tasks._TRIAGE_BOUNDS)
                return bound is not None and bound[0] != held_tasks._LOOP
            # The status export is optional on older Hermeses. If it is
            # absent or empty, use the known non-hold statuses from the
            # Hermes protocol; unknown values remain deferred.
            statuses = getattr(board.kb, "VALID_STATUSES", ()) or (
                "todo", "scheduled", "ready", "running", "review", "done", "archived")
            return task.status != "blocked" and task.status in statuses
    except Exception:
        return False


def _commit(path: str, record: dict[str, Any]) -> None:
    """Marks the terminal status `record` at `path`, whose folder sync has
    succeeded, `committed`, so that a reader (`_snapshot`) reports it even
    while its queued ask is still there (its removal failed). Written as
    durably as the status; a status already marked is left as it is. The
    mark only covers a failed removal: the sync already made the status
    durable, so a mark that cannot be written is logged and the outcome
    stands, and the queued ask is removed all the same. Should that removal
    fail too, the submission reads queued until the next pass marks it."""
    if record.get("committed") is True:
        return
    try:
        drops.write(path, {**record, "committed": True})
    except OSError as error:
        logger.warning("[enclos] A committed local submission status could not be marked so: %s", error)


def _apply_submission(asks: Asks, folder: str, submission: str, record: dict[str, Any],
                      held: dict[str, dict[str, Any]], partial: bool, board) -> str:
    try:
        identity = _identity(record)
        if (record.get("submission_id") != submission or record.get("op") != "ask"
                or record.get("status") != "queued" or not isinstance(record.get("ask"), dict)):
            raise ValueError("invalid queued ask")
        task, wanted = validate({**record["ask"], "task": identity["task"]})
    except ValueError as error:
        # A tracked drop cannot be discarded through the legacy refusal path.
        raise OSError("the local submission queue contains an invalid ask") from error
    status_path = os.path.join(folder, submission + ".status")
    previous = _status(status_path)
    if previous is not None and _identity(previous) != identity:
        raise OSError("the local status does not match the queued ask")
    if previous is not None and previous["status"] in _TERMINAL:
        # Also covers a previous replace that succeeded before directory sync
        # failed, and a queued ask whose removal failed after its commit.
        # The kept outcome is returned again, so that an ask a pass saved
        # but could not finish still has the held tasks read again.
        drops.sync_folder(folder)
        _commit(status_path, previous)
        if previous["status"] == "applied":
            asks.forget_receipt(submission)
        return previous["status"]

    def defer() -> str:
        if previous is None:
            drops.write(status_path, {**identity, "status": "deferred"})
        return "deferred"

    entry = held.get(task)
    try:
        if asks.receipt(submission, identity):
            outcome = "applied"
        elif ((entry is None and partial)
              or (entry is not None and not _valid_hold_id(entry.get(held_tasks.HOLD)))):
            return defer()
        elif entry is not None and _same_hold(identity, entry["since"], entry[held_tasks.HOLD]):
            asks.put(task, identity["since"], wanted, hold=identity["hold"], submission=submission)
            outcome = "applied"
        elif entry is None and not held_tasks._fresh(_hold_ended, board, task):
            return defer()
        else:
            outcome = "refused"
    except OSError:
        return defer()
    terminal = {**identity, "status": outcome, "finished": int(time.time())}
    try:
        drops.write(status_path, terminal)
    except OSError:
        # A replace can succeed before directory sync fails. Never replace
        # that terminal record with a deferred status.
        if _status(status_path) is None:
            return defer()
        raise
    _commit(status_path, terminal)
    if outcome == "applied":
        asks.forget_receipt(submission)
    return outcome


_UNVERIFIED = "Could not verify the task's current hold or your authority to ask on it."
_DIRECTOR_ROUTE = "The responsible agent can create a separate question and ask on it in that agent's own connected conversation."
_CREATOR_ROUTE = "If an agent created the target task, have that agent ask on the original card while it is held."
_WORKER_ROUTE = "If you are a worker, hand the complete question to the responsible agent without creating a blocked card."


class _HoldRefusal(ValueError):
    def __init__(self, reason: str, *, host_created: bool = False):
        super().__init__(reason)
        self.host_created = host_created


def _missing_hold(board: held_tasks.Board, profile: str, ref: str) -> _HoldRefusal:
    """Diagnose a missing entry for the tool only. This read can never authorize an ask."""
    if not isinstance(board, held_tasks.Board):
        return _HoldRefusal(_UNVERIFIED)
    slug, task_id = board._split(ref)
    if not task_id or board._ref(slug, task_id) != ref:
        return _HoldRefusal(_UNVERIFIED)
    try:
        with contextlib.closing(board.read_only(board._path(slug))) as conn:
            conn.execute("BEGIN")
            task = board.kb.get_task(conn, task_id)
            if task is None:
                return _HoldRefusal(_UNVERIFIED)
            creator = held_tasks._creator(task)
            if creator != profile:
                # The refusal does not inspect or report another creator's hold.
                if creator in ("user", "dashboard"):
                    return _HoldRefusal("The target task was created from the host.", host_created=True)
                if creator:
                    return _HoldRefusal("The calling agent did not create the target task.")
                return _HoldRefusal(_UNVERIFIED)
            status = task.status
            if status == "triage":
                _, bound = held_tasks._events(conn, task_id, held_tasks._TRIAGE_BOUNDS)
                if bound is not None and bound[0] != held_tasks._LOOP:
                    return _HoldRefusal("The task is not held now.")
            elif status != "blocked" and status in getattr(board.kb, "VALID_STATUSES", ()):
                return _HoldRefusal("The task is not held now.")
    except Exception:
        logger.debug("Could not diagnose the missing held task", exc_info=True)
    return _HoldRefusal(_UNVERIFIED)


def register(ctx, adapters: list, current_agent: Callable[[], Optional[str]],
             socket_path: Callable[[], Optional[str]] = lambda: None,
             board: Callable[[], Any] = held_tasks.native, *,
             clock: Callable[[], float] = time.monotonic,
             sleep: Callable[[float], None] = time.sleep) -> None:
    """Registers the held-task tools. `adapters` are the connected channels; a call
    acts for the one of the agent (Hermes profile) it runs for. Where that
    agent has none in this process (a board run, which Hermes runs in a
    worker process of its own), the call reads the board itself (`board`)
    and keeps what it would have saved beside the agent's socket
    (`socket_path`, `drops`), for its connection to apply (`apply_kept`).
    `clock` and `sleep` time `enclos_ask_status`'s bounded wait."""
    boards: list[Any] = []

    def channel():
        agent = current_agent()
        for adapter in list(adapters):
            if adapter._agent == agent:
                return agent, adapter
        socket = socket_path()
        if not agent or not socket or not os.path.exists(drops.agent_socket(socket, agent)):
            raise ValueError("This agent is not connected to the enclos app.")
        return agent, None

    def held_now(agent: str, adapter, task: str) -> dict[str, Any]:
        if adapter is not None:
            found = adapter._held.board
        else:
            if not boards:
                try:
                    boards.append(board())
                except held_tasks.Unavailable:
                    boards.append(None)
            found = boards[0]
        if found is None:
            raise _HoldRefusal(f"{_UNVERIFIED} This Hermes has no kanban board the app can read.")
        try:
            reading = held_tasks._fresh(found.read, agent)
        except Exception as error:
            raise _HoldRefusal(_UNVERIFIED) from error
        cached = getattr(reading, "cached", ())
        for entry in reading:
            if entry["task"] == task and task not in cached:
                # `since` may be task creation time (no boundary event) or a
                # fallback when an event time is invalid; neither substitutes
                # for the ID of an event that actually began this hold.
                hold = entry.get(held_tasks.HOLD)
                if not _valid_hold_id(hold):
                    raise ValueError("The board did not provide a valid event ID for the task's current hold")
                return entry
        if task in cached or not getattr(reading, "current", getattr(found, "current", True)):
            raise _HoldRefusal(_UNVERIFIED)
        raise held_tasks._fresh(_missing_hold, found, agent, task)

    def keep(agent: str, record: dict[str, Any], submission: Optional[str] = None) -> None:
        """Keeps `record` for the agent's connection, in another process."""
        folder = drops.folder(drops.agent_socket(socket_path(), agent), "asks")
        reserve = None if submission is None else lambda: _reserve_status(folder)
        try:
            drops.put(folder, record, MAX_KEPT, submission=submission, reserve=reserve)
        except drops.Full:
            raise ValueError(f"{MAX_KEPT} asks already wait in the local queue.") from None

    def ask(args, **_):
        queued = {}
        try:
            task, wanted = validate(args)
            agent, adapter = channel()
            entry = held_now(agent, adapter, task)
            if adapter is None:
                submission = uuid.uuid4().hex
                record = {"op": "ask", "task": task, "since": entry["since"],
                          "hold": entry.get(held_tasks.HOLD), "ask": wanted,
                          "submission_id": submission, "status": "queued"}
                _identity(record)
                keep(agent, record, submission)
                queued = {"submission_id": submission, "submission_status": "queued"}
            else:
                _put_ask(adapter._asks, entry, wanted)
        except Exception as error:
            logger.info("A held-task question was refused: %s", error)
            if isinstance(error, _HoldRefusal):
                route = [_DIRECTOR_ROUTE, _WORKER_ROUTE]
                if not error.host_created:
                    route.insert(0, _CREATOR_ROUTE)
                detail = " ".join([str(error), "No new question was sent.", *route])
            else:
                detail = f"{str(error) or type(error).__name__}. No new question was sent."
                if isinstance(error, ValueError) and "already wait in the local queue" in str(error):
                    detail += " Retry when the local queue has room."
            return json.dumps({"error": detail})
        if adapter is not None:
            try:
                adapter._loop.call_soon_threadsafe(adapter._held.poke)
            except RuntimeError:
                # The store already accepted the ask. A closing loop cannot undo that.
                logger.warning("Held task %s: question saved, but the channel could not be woken", task)
        logger.info("Held task %s: question accepted locally", task)
        message = (
            "Question queued; delivery is not confirmed. Wait for the person's answer in your conversation "
            "with them; do not assume the question reached their device."
        )
        if queued:
            message += (" Call enclos_ask_status with the submission ID, now with wait_seconds (at most "
                        f"{MAX_STATUS_WAIT:g}) or in a later turn. {_PULL_ONLY}")
        return json.dumps({"status": "asked", "message": message, **queued})

    def submissions() -> Optional[str]:
        """The calling profile's submissions folder, None when the call names
        no valid profile or that profile has no socket. Hermes names the
        profile in the call's context, which a thread of the plugin's own
        does not have: run in a copy of the tool's context (`status`). Never
        another profile's."""
        agent = current_agent()
        if not isinstance(agent, str) or not _PROFILE.fullmatch(agent):
            return None
        socket = next((adapter._path for adapter in list(adapters) if adapter._agent == agent), None)
        if socket is None:
            configured = socket_path()
            if configured:
                socket = drops.agent_socket(configured, agent)
        return drops.folder(socket, "asks") if socket else None

    def status(args, **_):
        submission = args.get("submission_id")
        if not isinstance(submission, str) or not drops.SUBMISSION_ID.fullmatch(submission):
            return json.dumps({"error": "Give a valid submission ID."})
        wait = args.get("wait_seconds")
        if wait is None:
            wait = 0
        if isinstance(wait, bool) or not isinstance(wait, (int, float)) or not wait >= 0:
            return json.dumps({"error": f"wait_seconds is a number of seconds from 0 to {MAX_STATUS_WAIT:g}."})
        # Capped before conversion: an integer too large for a float is capped too.
        wait = MAX_STATUS_WAIT if wait > MAX_STATUS_WAIT else float(wait)
        # The call's bound starts here, before the profile is found.
        deadline = clock() + wait
        bound = deadline + STATUS_READ_SECONDS
        # Found once, before any read: the whole wait reads the calling
        # profile's own store, and a call naming no valid profile (or one
        # without a socket) has no store to check. Hermes finds the profile
        # by resolving its home on the filesystem, so the lookup runs, in a
        # copy of this call's context (which names the profile), in a thread
        # of its own within the call's bound (`_read_within`).
        caller = contextvars.copy_context()
        try:
            folder = _read_within(_PROFILE_LANE, lambda: caller.run(submissions), bound - clock(),
                                  name="enclos-ask-profile")
        except TimeoutError:
            return json.dumps({"error": _STORE_STALLED})
        except Exception:
            folder = None
        if folder is None:
            return json.dumps({"error": _STORE_UNAVAILABLE})
        seen: Optional[dict[str, Any]] = None
        while True:
            try:
                record = _read_within(folder, lambda: _snapshot(folder, submission), bound - clock())
                if record is None:
                    if seen is not None:
                        raise OSError("the submission's local status disappeared")
                    return json.dumps({"error": "Unknown submission ID."})
                identity = _identity(record)
                if seen is not None and identity != seen:
                    raise OSError("the submission's hold identity changed")
                seen = identity
            except TimeoutError:
                # The filesystem stalled: whatever the read finds later is
                # never reported, terminal or not.
                return json.dumps({"error": _STORE_STALLED})
            except (OSError, ValueError):
                return json.dumps({"error": _STORE_UNAVAILABLE})
            state = record["status"]
            remaining = deadline - clock()
            if state in _TERMINAL or remaining <= 0:
                break
            sleep(min(STATUS_POLL_SECONDS, remaining))
        result = {"submission_id": submission, **seen, "status": state, "kind": LOCAL_STATUS,
                  "message": f"{_LOCAL_ONLY} {_PULL_ONLY}"}
        if wait > 0:
            result["wait_limit_seconds"] = wait
            if state not in _TERMINAL:
                result["timed_out"] = True
                result["message"] = (
                    f"No final local result within {wait:g} seconds: the submission is still {state}, its "
                    f"outcome unconfirmed. Call again later. {_LOCAL_ONLY} {_PULL_ONLY}")
        return json.dumps(result)

    def answered(args, **_):
        try:
            task = _line(args.get("task"), "the task's id", 256)
            agent, adapter = channel()
            entry = held_now(agent, adapter, task)
            if adapter is None:
                keep(agent, {"op": "answered", "task": task, "since": entry["since"],
                             "hold": entry.get(held_tasks.HOLD)})
                return json.dumps({"status": "answered", "message": (
                    "Answer queued for the app; delivery is not confirmed."
                )})
            _settle(adapter._asks, entry)
            adapter._loop.call_soon_threadsafe(adapter._held.poke)
            return json.dumps({"status": "answered", "message": (
                "The answer is saved for this hold in the local asks file; delivery is not confirmed."
            )})
        except Exception as error:
            return json.dumps({"error": str(error) or type(error).__name__})

    ctx.register_tool(
        name="enclos_ask_person", toolset="enclos", handler=ask,
        description="Queue a question for the person on a held kanban task you created.",
        schema={"name": "enclos_ask_person",
                "description": ("Use when a kanban task you created is stopped (blocked, given up, or in triage) and "
                                "only the person can decide. An accepted question is queued with delivery unconfirmed. "
                                "A worker submission returns an ID for enclos_ask_status. "
                                "Write for the person in plain words: no run numbers, hashes or board terms. "
                                "Their answer comes back as their message naming the task."),
                "parameters": {"type": "object", "properties": {
                    "task": {"type": "string", "description": "The task's id, as the board names it (board/id off the default board)."},
                    "decision": {"type": "string", "description": "The decision as one short question, at most 120 characters."},
                    "blocked": {"type": "string", "description": (
                        "Two or three plain sentences the person decides from, without opening anything else: what "
                        "was tried, why it stopped, and why another attempt would go differently (or that it may "
                        "not). At most 400 characters.")},
                    "choices": {"type": "array", "items": {"type": "string"}, "maxItems": MAX_CHOICES,
                                "description": ("Up to four answers, each one line saying what happens and what it costs "
                                                "(time, attempts). When you ask for more time or attempts, offer more "
                                                "than one amount, such as one hour and three hours. None asks for an "
                                                "answer in the person's own words.")},
                    "recommended": {"type": "integer", "description": "The index, from 0, of the choice you recommend."}},
                    "required": ["task", "decision", "blocked"]}})
    description = (
        "Read a held-task submission's local processing status for your own profile. Queued means admitted, "
        "deferred means waiting for retry, applied means the ask was saved for its hold, and refused means that "
        f"hold ended before the ask was saved. With wait_seconds (at most {MAX_STATUS_WAIT:g}), wait that long "
        "for applied or refused; a wait that runs out returns the pending status with timed_out, and a store "
        f"too slow to read within the wait plus {STATUS_READ_SECONDS:g} seconds returns that it is unavailable. "
        "The status is "
        f"never the person's answer, which comes back as their message. OpenClaw has no such tool. {_PULL_ONLY}"
    )
    ctx.register_tool(
        name="enclos_ask_status", toolset="enclos", handler=status, description=description,
        schema={"name": "enclos_ask_status", "description": description,
                "parameters": {"type": "object", "properties": {
                    "submission_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                    "wait_seconds": {"type": "number", "minimum": 0, "maximum": MAX_STATUS_WAIT,
                                     "description": ("Seconds to wait for applied or refused, at most "
                                                     f"{MAX_STATUS_WAIT:g}. Omit or 0 to read once.")}},
                    "required": ["submission_id"]}})
    ctx.register_tool(
        name="enclos_person_answered", toolset="enclos", handler=answered,
        description="Say the person answered a held task's question in the conversation, so its card stops waiting on them.",
        schema={"name": "enclos_person_answered",
                "description": "Call after the person answered, in the conversation, a held task you handed to them.",
                "parameters": {"type": "object", "properties": {
                    "task": {"type": "string", "description": "The task's id."}}, "required": ["task"]}})
