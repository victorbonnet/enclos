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
means the ask was saved for its original hold, and refused means it could
not be applied. File submissions can also report an unconfirmed bridge outcome. Terminal records are kept for seven days
and pending records keep their slots until processed.

A submission's question is fixed when the agent asks: its
words, its `asked`, and the line `LEGACY_FILES_WARNING` only when the bridge
cannot show files then (ADR 0094). It is kept with the queued submission,
and every later sending of it, and the question kept here once the bridge
takes it, carry those same bytes: no outcome, and no later change of what
the bridge supports, alters a question already sent. A file submission
stays in flight until its correlated result arrives. Held-task snapshots
wait for that result. After a disconnect, the same request is sent before
any snapshot, and the question is kept here only when acknowledged. A
bridge that can no longer show files refuses it instead. Staged copies
stay until a correlated result, or for at most `STAGED_RETENTION_SECONDS`
after the first send as the wall clock moves forward, released by periodic
expiry whether or not a bridge is connected. Together
with the queued ones, and those a refused submission could not remove, they
hold at most `MAX_STAGED_BYTES` in `MAX_STAGED_FILES`
files. A correlated result that comes while the request's write still drains
stands. One file submission is published per pass; while
it waits (a partial board reading or an unusable hold ID defers it) later
submissions of its task wait behind it and those of other tasks, file
submissions included, go on.
A terminal failure remains available through pull status even if its Home
notice cannot be delivered. A failed notice is logged and the queue advances.
If status cannot be restored at hello, held-task operations stay unavailable
until a successful restore on a later connection. The bridge can still carry
ordinary traffic, and the damaged status is preserved.
This is pull-only and does not establish timely wake, app receipt, phone
delivery, viewing, or the cause of the original incident. OpenClaw held-task
support is unavailable.

The same file keeps, for the same hold, what `held_tasks.Manager` must still
know after a restart: that a list the bridge acknowledged carried it (`shown`),
and that the agent was woken for the answer to its ask (`answer_woken`, the ask's
`asked`), with when that answer was recorded (`answered`, from the asks' clock).
A file that cannot be read is never written over: every call reads it first
and raises.
"""

import asyncio
import contextlib
import fcntl
import json
import logging
import mimetypes
import os
import re
import stat
import tempfile
import threading
import time
import uuid
from typing import Any, Callable, Optional

from . import drops, held_tasks, protocol, visible

MAX_ATTACHMENTS = 4
MAX_FILE_BYTES = 25 * 1024 * 1024
ATTACHMENT_CAPABILITY = "held_task_attachments.v1"
ATTACHMENT_CAPABILITIES = {ATTACHMENT_CAPABILITY, "held_tasks", "held_task_decisions", "hold_episodes"}
_STAGED_NAME = re.compile(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}(?:\.[a-z0-9]{1,9})?")
_REPLY_SECONDS = 30
# How long staged copies of a file submission whose bridge outcome is unknown
# (a timeout or disconnect before a correlated result) stay for a bridge that
# may still be taking them in (docs/protocol.md, Held ask files: the producer
# releases them after a correlated result). A late correlated `ack` or
# `error` releases them at once; without one they are released by the first
# sweep (`sweep_staged`) at least this long after the request was sent.
# Twenty times the reply wait, for one intake of at most 100 MiB.
STAGED_RETENTION_SECONDS = 20 * _REPLY_SECONDS
_STAGED = "\nstaged:"
LEGACY_FILES_WARNING = "Files cannot be shown with this question."

logger = logging.getLogger(__name__)

_STATUS_UNAVAILABLE = "The local submission status store is unavailable."

_PULL_ONLY = (
    "Hermes only. Status is pull-only and reports submission processing. It does not confirm a timely wake, "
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
        self.episodes = False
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

    def written_after(self, task: str, mark: int) -> bool:
        with self._lock:
            return self._written.get(task, 0) > mark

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

    def next_asked(self) -> int:
        """Reserve a millisecond stamp shared by the gateway and board workers."""
        folder = os.path.dirname(self.path) or "."
        clock = self.path + ".clock"
        with drops.locked(folder):
            previous = _optional_record(clock)
            if previous is None:
                # Seed the clock from questions saved by an earlier plugin.
                with self._lock:
                    last = max((value.get("ask", {}).get("asked", 0)
                                for value in self._read().values()), default=0)
            else:
                last = previous.get("asked")
                if type(last) is not int or not 0 <= last <= held_tasks.MAX_SINCE:
                    raise OSError("the held questions' clock is invalid")
            stamp = max(int(time.time() * 1000), last + 1)
            if stamp > held_tasks.MAX_SINCE:
                raise OSError("the held questions' clock is exhausted")
            drops.write(clock, {"asked": stamp})
            return stamp

    def put(self, task: str, since: int, ask: dict[str, Any], hold: Optional[int] = None, *,
            submission: Optional[str] = None, expected_mark: Optional[int] = None,
            recover: bool = False) -> None:
        """Keeps `ask` for `task`'s hold since `since`, whose event is `hold`
        (`held_tasks.HOLD`, None when the board has none), replacing any
        earlier one, stamped `asked` so the same words asked again read as a
        new question to the bridge."""
        if "asked" not in ask:
            ask = {**ask, "asked": self.next_asked()}
        with self._lock:
            data = self._read()
            if expected_mark is not None and self._written.get(task, 0) > expected_mark:
                return
            now = time.time()
            before = data.get(task)
            if recover and before is not None and before.get("ask", {}).get("asked", -1) >= ask["asked"]:
                # A save may have replaced the file before directory sync failed.
                drops.sync_folder(os.path.dirname(self.path) or ".")
                return
            # What else was kept for this very hold (`record`, `attach`) stays.
            marks = ({"shown": True}
                     if before is not None and _same_hold(before, since, hold)
                     and before.get("shown") is True else {})
            data[task] = {"since": since, **_hold(hold), "at": now, "ask": ask, **marks}
            if submission is not None:
                # The receipt is saved atomically with the ask and survives
                # pruning, settling, or replacement of the task's question.
                data["\n" + submission] = {"task": task, "since": since, **_hold(hold)}
            self._write(data)
            self._wrote(task)

    def stage(self, submission: str, identity: dict[str, Any], files: list[str]) -> None:
        """Records, before a file submission is sent, the staged copies it
        names: kept until its correlated result, or for at most
        `STAGED_RETENTION_SECONDS` after it was first sent (`expired_staged`),
        which sending it again does not extend."""
        with self._lock:
            data = self._read()
            before = data.get(_STAGED + submission)
            at = before.get("at") if isinstance(before, dict) else None
            data[_STAGED + submission] = {**identity, "at": time.time() if at is None else at, "files": files}
            self._write(data)

    def retain_staged(self, submission: str, identity: dict[str, Any], files: list[str],
                      at: Optional[float] = None) -> None:
        """Records staged copies of `submission` whose removal failed after
        its queue record is done with, or after it was refused at admission
        (`_keep_leftover`, `at` then the refusal's time), as `stage` records
        them: counted against the staging budget and removed by the expiry
        sweep (`sweep_staged`) at `STAGED_RETENTION_SECONDS`."""
        with self._lock:
            data = self._read()
            data[_STAGED + submission] = {**identity, "at": time.time() if at is None else at, "files": files}
            self._write(data)

    def staged_files(self) -> list[str]:
        """Every staged copy a record still keeps (`stage`)."""
        with self._lock:
            data = self._read()
        return [name for key, value in data.items() if key.startswith(_STAGED)
                for name in (value.get("files") if isinstance(value.get("files"), list) else ())
                if isinstance(name, str)]

    def staged(self, submission: str) -> Optional[list[str]]:
        """The staged copies a submission still keeps, None when none are recorded."""
        with self._lock:
            value = self._read().get(_STAGED + submission)
        if value is None:
            return None
        files = value.get("files")
        return [name for name in files if isinstance(name, str)] if isinstance(files, list) else []

    def unstage(self, submission: str) -> None:
        with self._lock:
            data = self._read()
            if data.pop(_STAGED + submission, None) is not None:
                self._write(data)

    def expired_staged(self, now: float) -> list[str]:
        """The submissions whose staged copies were recorded at least
        `STAGED_RETENTION_SECONDS` before `now`, never one recorded after
        it: a clock set back never releases copies early. Such a record is
        stamped `now` instead, so it is kept the retention from when the
        clock was seen set back, not until the clock catches up with it."""
        with self._lock:
            data = self._read()
            expired, back = [], False
            for key, value in data.items():
                if not key.startswith(_STAGED):
                    continue
                at = value.get("at", 0)
                if now < at:
                    data[key], back = {**value, "at": now}, True
                elif now - at >= STAGED_RETENTION_SECONDS:
                    expired.append(key[len(_STAGED):])
            if back:
                try:
                    self._write(data)
                except OSError:
                    logger.debug("Could not restamp staged copies after the clock was set back", exc_info=True)
        return expired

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
        hold's `held_tasks.ALONE` (`_same_hold`). Stamped `answered` from the
        asks' clock, which orders the agent's wakes (`held_tasks.ANSWERED`)."""
        answered = self.next_asked()
        with self._lock:
            data = self._read()
            kept = data.get(task)
            if (not isinstance(kept, dict) or not _same_hold(kept, since, hold, alone)
                    or not isinstance(kept.get("ask"), dict)):
                kept = {"since": since, **_hold(hold), "at": time.time(),
                        "ask": {"decision": title or task, "blocked": reason[:MAX_BLOCKED_CHARS], "choices": []}}
            kept = {**kept, **_hold(hold)}
            if kept["ask"].get("settled") is not True or "answered" not in kept:
                kept["answered"] = answered
            kept["ask"]["settled"] = True
            data[task] = kept
            self._write(data)
            self._wrote(task)

    def answer_woken(self, task: str, since: int, hold: Optional[int], asked: Optional[int]) -> None:
        """Records that the agent was woken for the answer to `task`'s ask
        asked at `asked` (None: one the agent never asked), for its hold since
        `since` whose event is `hold`: `attach` then reads it
        `held_tasks.ANSWER_WOKEN`, in this process or after a restart, while
        that ask stands. Nothing is recorded for another hold or ask."""
        with self._lock:
            data = self._read()
            kept = data.get(task)
            if (not isinstance(kept, dict) or not isinstance(kept.get("ask"), dict)
                    or not _same_hold(kept, since, hold) or kept["ask"].get("asked") != asked):
                return
            data[task] = {**kept, "answer_woken": 0 if asked is None else asked}
            self._write(data)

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
            current = {entry["task"]: entry for entry in held if not entry.get(held_tasks.DISPLAY_ONLY)}
            matching: dict[str, dict[str, Any]] = {}
            kept: dict[str, Any] = {}
            for task, value in data.items():
                # Receipts and staged-copy records (`stage`). A file
                # submission whose bridge outcome is unknown does not fence
                # the projection: its task is reported with the question
                # kept here, never the candidate, so the next acknowledged
                # snapshot reconciles the bridge with this source.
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
            if self.episodes and entry.get(held_tasks.HOLD) and entry["since"] > 0:
                entry = {**entry, "episode": {
                    "id": f'e:{entry[held_tasks.HOLD]}', "started_at": entry["since"],
                    "reminder_eligible": False}}
            value = matching.get(entry["task"])
            if value is None:
                return entry
            extra: dict[str, Any] = {}
            if isinstance(value.get("ask"), dict):
                # As kept: a question is never changed once sent.
                extra["ask"] = value["ask"]
            if value.get("shown") is True:
                extra[held_tasks.SHOWN] = True
            if isinstance(value.get("ask"), dict) and value.get("answer_woken") == value["ask"].get("asked", 0):
                extra[held_tasks.ANSWER_WOKEN] = True
            if "answered" in value:
                extra[held_tasks.ANSWERED] = value["answered"]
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
        and ("answer_woken" not in value or type(value["answer_woken"]) is int and value["answer_woken"] >= 0)
        and ("answered" not in value or type(value["answered"]) is int and value["answered"] >= 0)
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
    label = what if what.startswith("`") else what.capitalize()
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"Give {what}.")
    value = value.strip()
    if "\n" in value or visible.has_hidden(value):
        raise ValueError(f"{label} must be one visible line.")
    if len(value) > limit:
        raise ValueError(f"{label} holds at most {limit} characters (got {len(value)}).")
    return value


def validate(args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """The task and the ask `enclos_ask_person` was called with; ValueError says what is wrong."""
    task = _line(args.get("task"), "the task's id", 256)
    decision = _line(args.get("decision"), "the decision", MAX_DECISION_CHARS)
    blocked = args.get("blocked", "")
    if not isinstance(blocked, str) or not blocked.strip():
        raise ValueError("Say in `blocked`, in two or three sentences, what was tried, why it stopped and whether another attempt would go differently.")
    blocked = blocked.strip()
    if visible.has_hidden(blocked, lines=True):
        raise ValueError(f"What is blocked must be visible text of at most {MAX_BLOCKED_CHARS} characters.")
    if len(blocked) > MAX_BLOCKED_CHARS:
        raise ValueError(f"`blocked` holds at most {MAX_BLOCKED_CHARS} characters (got {len(blocked)}).")
    choices = args.get("choices") or []
    if not isinstance(choices, list) or len(choices) > MAX_CHOICES:
        raise ValueError(f"Offer at most {MAX_CHOICES} choices.")
    seen: set[str] = set()
    kept = []
    for index, choice in enumerate(choices):
        choice = _line(choice, f"`choices[{index}]`", MAX_CHOICE_CHARS)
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
# What the staged copies of an agent's held questions may hold at once,
# queued (`.ask.json` drops) and kept for a bridge that may still take them
# in (`Asks.stage`) together: four full submissions, and sixteen files per
# allowed attachment. A submission beyond it is refused at admission, its
# copies removed (`_reserve_staging`); those whose removal fails are
# recorded, counted and swept like the others (`_keep_leftover`).
MAX_STAGED_BYTES = 4 * MAX_ATTACHMENTS * MAX_FILE_BYTES
MAX_STAGED_FILES = 16 * MAX_ATTACHMENTS
_TERMINAL = ("applied", "refused", "unconfirmed")
# A sending status contains the full frame. Allow for the spaces in the
# local JSON encoding as well as the status metadata.
_STATUS_BYTES = 2 * protocol.MAX_MESSAGE_BYTES + drops.MAX_BYTES
_UNSUPPORTED_REPLAY = (
    "The bridge can no longer show files with questions, and the question already sent "
    "with them cannot be changed to say so. Its earlier sending has an unknown outcome. It was not sent again"
)


def _identity(record: dict[str, Any]) -> dict[str, Any]:
    task = _line(record.get("task"), "the task's id", 256)
    since, hold = record.get("since"), record.get("hold")
    if (task != record["task"] or type(since) is not int or not 0 <= since <= held_tasks.MAX_SINCE
            or not _valid_hold_id(hold) or hold > held_tasks.MAX_SINCE):
        raise ValueError("invalid submission hold identity")
    return {"task": task, "since": since, "hold": hold}


def _optional_record(path: str, *, max_bytes: int = drops.MAX_BYTES) -> Optional[dict[str, Any]]:
    try:
        return drops.read(path, max_bytes=max_bytes)
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError) as error:
        raise OSError("the local submission store contains a malformed record") from error


def _status(path: str) -> Optional[dict[str, Any]]:
    record = _optional_record(path, max_bytes=_STATUS_BYTES)
    if record is None:
        return None
    try:
        _identity(record)
        state = record["status"]
        if state in ("deferred", "sending") and "finished" not in record:
            return record
        if state in _TERMINAL and type(record.get("finished")) is int and record["finished"] >= 0:
            return record
    except (KeyError, ValueError):
        pass
    raise OSError("the local submission store contains an invalid status")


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


def _reserve_staging(folder: str, socket: str, files: list) -> None:
    """Under the queue's lock, before a file submission is queued: refuses
    it when the staged copies already queued (`folder`'s drops) or kept
    (`Asks.stage`), and its own, would hold more than `MAX_STAGED_BYTES` or
    `MAX_STAGED_FILES`, counted as they are on disk. Raises OSError when
    what they are cannot be read, so the submission is refused then too."""
    names = {file["file"] for file in files}
    suffix = drops.SUBMISSION_SUFFIX
    for name in os.listdir(folder):
        if _leftover_id(name) is not None:
            # Copies a refused submission could not remove (`_keep_leftover`).
            record = _optional_record(os.path.join(folder, name))
            left = record.get("files") if record is not None else None
            if isinstance(left, list):
                names.update(file for file in left if isinstance(file, str))
            continue
        if not name.endswith(suffix) or not drops.SUBMISSION_ID.fullmatch(name[:-len(suffix)]):
            continue
        record = _optional_record(os.path.join(folder, name))
        queued = record.get("files") if record is not None else None
        if isinstance(queued, list):
            names.update(file["file"] for file in queued if isinstance(file, dict) and isinstance(file.get("file"), str))
    names.update(Asks(f"{socket}.held-asks.json").staged_files())
    media = os.path.join(os.path.dirname(socket), "media")
    count = size = 0
    for name in names:
        if not _STAGED_NAME.fullmatch(name):
            continue
        try:
            info = os.lstat(os.path.join(media, name))
        except FileNotFoundError:
            continue
        count += 1
        size += info.st_size
    if count > MAX_STAGED_FILES or size > MAX_STAGED_BYTES:
        raise ValueError(f"The files of held questions waiting here would exceed the local limit of "
                         f"{MAX_STAGED_FILES} files and {MAX_STAGED_BYTES // (1024 * 1024)} MiB. Retry later")


# Beside the queued asks, a record of staged copies a submission refused at
# admission could not remove (`_keep_leftover`), until the connection's
# expiry sweep takes it over (`_adopt_leftovers`).
_LEFTOVER = ".staged"


def _leftover_id(name: str) -> Optional[str]:
    key = name[:-len(_LEFTOVER)]
    return key if name.endswith(_LEFTOVER) and drops.SUBMISSION_ID.fullmatch(key) else None


def _keep_leftover(socket: str, identity: dict[str, Any], files: list) -> None:
    """Records, in the agent's queue folder, the staged copies of a
    submission refused at admission whose removal failed, in whichever
    process refused it (the asks file is the connection's to write): counted
    against the staging budget (`_reserve_staging`) and taken over by the
    connection's expiry sweep (`sweep_staged`), which removes them
    `STAGED_RETENTION_SECONDS` after the refusal. When they cannot be
    recorded either, says so, naming them."""
    names = [file["file"] for file in files if isinstance(file, dict)
             and isinstance(file.get("file"), str) and _STAGED_NAME.fullmatch(file["file"])]
    folder = drops.folder(socket, "asks")
    try:
        os.makedirs(folder, mode=0o700, exist_ok=True)
        # Under the queue's lock: admission removes others' temporary files.
        with drops.locked(folder):
            drops.write(os.path.join(folder, uuid.uuid4().hex + _LEFTOVER),
                        {**identity, "at": time.time(), "files": names})
    except (OSError, ValueError):
        logger.warning("Staged held-question files could not be removed or recorded and stay in %s: %s",
                       os.path.join(os.path.dirname(socket), "media"), ", ".join(names), exc_info=True)


def _adopt_leftovers(adapter) -> None:
    """Takes over each record `_keep_leftover` left in the queue folder into
    the asks file (`Asks.retain_staged`, from the refusal's time), then
    removes it; it stays when that cannot be saved. A record that does not
    read as one is removed, said."""
    folder = drops.folder(adapter._path, "asks")
    try:
        names = os.listdir(folder)
    except FileNotFoundError:
        return
    for name in names:
        key = _leftover_id(name)
        if key is None:
            continue
        path = os.path.join(folder, name)
        try:
            record = drops.read(path)
            identity, files, at = _identity(record), record.get("files"), record.get("at")
            if (not isinstance(files, list) or not all(isinstance(file, str) and _STAGED_NAME.fullmatch(file)
                                                       for file in files)
                    or type(at) not in (int, float) or not float("-inf") < at < float("inf")):
                raise ValueError("invalid staged-copy record")
        except FileNotFoundError:
            continue
        except (ValueError, RecursionError):
            logger.warning("A record of staged held-question files could not be read and was removed", exc_info=True)
            drops._remove(path)
            continue
        adapter._asks.retain_staged(key, identity, files, at=at)
        drops._remove(path)


def _legacy_ask(ask: dict[str, Any]) -> dict[str, Any]:
    """`ask` with `LEGACY_FILES_WARNING` first, for a bridge that cannot show
    its files when the agent asks (ADR 0094): room is kept for the line."""
    room = MAX_BLOCKED_CHARS - len(LEGACY_FILES_WARNING) - 1
    return {**ask, "blocked": LEGACY_FILES_WARNING + "\n" + ask["blocked"][:room]}


def files_shown(socket: str) -> bool:
    """The gateway's negotiated file support, visible to its board workers."""
    return os.path.isfile(socket + ".held-files")


def open_worker_readiness(socket: str) -> Optional[int]:
    """Hold an exclusive lock while the bridge can apply worker drops.

    Raises BlockingIOError while another descriptor holds a lock on the file,
    such as a worker's momentary shared check (`_require_worker_ready`): the
    caller tries again later. Any other failure is logged and returns None,
    and workers stay refused."""
    try:
        fd = os.open(socket + ".held-ready", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError("Expected a regular readiness file")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            os.close(fd)
            raise
    except BlockingIOError:
        raise
    except OSError:
        logger.warning("Could not record held-task availability for board workers", exc_info=True)
        return None
    return fd


def clear_worker_readiness(socket: Optional[str], fd: Optional[int] = None) -> None:
    # Release readiness before filesystem cleanup. A leftover file is harmless,
    # including after a gateway exit that never runs this cleanup.
    if fd is not None:
        os.close(fd)
    if socket:
        try:
            drops._remove(socket + ".held-ready")
        except OSError:
            logger.warning("Could not remove held-task readiness file", exc_info=True)


def _require_worker_ready(socket: str) -> None:
    try:
        fd = os.open(socket + ".held-ready", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            if stat.S_ISREG(os.fstat(fd).st_mode):
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                except BlockingIOError:
                    return  # The gateway still holds the exclusive lock.
        finally:
            os.close(fd)
    except OSError:
        pass
    raise OSError(_STATUS_UNAVAILABLE)


def _queued_question(record: dict[str, Any]) -> dict[str, Any]:
    question = record.get("question")
    if question is None:  # Older queued record.
        ask = record.get("ask")
        if not isinstance(ask, dict):
            raise ValueError("invalid queued ask")
        validated = validate({**ask, "task": record["task"]})[1]
        if "asked" in ask and _valid_stored_ask(ask):
            validated["asked"] = ask["asked"]
        return validated
    if not _valid_stored_ask(question) or "asked" not in question or "settled" in question:
        raise ValueError("invalid admitted question")
    return question


def _stage_strict(socket: str, path: str) -> dict[str, Any]:
    """Copy to outgoing media, enforcing the limit on the bytes actually read."""
    name = os.path.basename(path)
    media = os.path.join(os.path.dirname(socket), "media")
    extension = os.path.splitext(name)[1].lower()[:10]
    file = str(uuid.uuid4()) + (extension if re.fullmatch(r"\.[a-z0-9]{1,9}", extension) else "")
    target_path = os.path.join(media, file)
    created = False
    complete = False
    reason = "could not be read"
    try:
        # Nonblocking open also handles a file replaced by a FIFO before open.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError("not a regular file")
            if info.st_size > MAX_FILE_BYTES:
                raise ValueError("larger than 25 MiB")
            reason = "could not be saved"
            os.makedirs(media, mode=0o700, exist_ok=True)
            fd = os.open(target_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            created = True
            with os.fdopen(fd, "wb") as target:
                size = 0
                while True:
                    reason = "could not be read"
                    chunk = source.read(min(1024 * 1024, MAX_FILE_BYTES + 1 - size))
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > MAX_FILE_BYTES:
                        raise ValueError("larger than 25 MiB")
                    reason = "could not be saved"
                    target.write(chunk)
                reason = "could not be saved"
                target.flush()
                os.fsync(target.fileno())
        mime = mimetypes.guess_type(name)[0] or "application/octet-stream"
        complete = True
        return {"status": "ready", **protocol.attachment(file, mime, name, size)}
    except FileNotFoundError:
        raise ValueError(f"File {name!r}: {'missing' if reason == 'could not be read' else reason}") from None
    except (OSError, ValueError) as error:
        if isinstance(error, ValueError) and str(error) in ("larger than 25 MiB", "not a regular file"):
            reason = str(error)
        raise ValueError(f"File {name!r}: {reason}") from None
    finally:
        if created and not complete:
            _discard_staged(socket, [{"file": file}])


def _discard_staged(socket: str, files: list) -> bool:
    """Removes staged copies. True only when each one is confirmed gone."""
    removed = True
    for item in files:
        name = item.get("file") if isinstance(item, dict) else None
        if isinstance(name, str) and _STAGED_NAME.fullmatch(name):
            try:
                os.unlink(os.path.join(os.path.dirname(socket), "media", name))
            except FileNotFoundError:
                pass
            except OSError:
                removed = False
                logger.warning("Could not remove a staged held-question file", exc_info=True)
    return removed


def _put_ask(asks: Asks, entry: dict[str, Any], ask: dict[str, Any]) -> None:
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
    if entry is not None and entry.get(held_tasks.DISPLAY_ONLY):
        raise ValueError(_HOST_CREATED)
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


class AttachmentManager(held_tasks.Manager):
    """Serializes file publication with the normal held-task snapshots."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self._files_supported = False
        self.files_marker: Optional[str] = None
        self._file_replies: dict[str, asyncio.Future] = {}
        self.submission_lock = asyncio.Lock()
        self.status_available = True
        self._unkept: dict[str, tuple[dict[str, Any], dict[str, Any], Optional[int]]] = {}
        self._inflight: Optional[str] = None
        self._file_result: Optional[tuple[str, Optional[str]]] = None

    def restore_submissions(self, socket: str) -> None:
        """Recover the in-flight request and known acceptances before reporting."""
        folder = drops.folder(socket, "asks")
        try:
            names = os.listdir(folder)
        except FileNotFoundError:
            return
        unkept = {}
        inflight = None
        for name in names:
            submission = name.removesuffix(".status")
            if name == submission or not drops.SUBMISSION_ID.fullmatch(submission):
                continue
            status = _status(os.path.join(folder, name))
            if (status is not None and status["status"] == "sending" and status.get("accepted") is True
                    and _valid_stored_ask(status.get("sent")) and "asked" in status["sent"]):
                unkept[submission] = (_identity(status), status["sent"], None)
            elif status is not None and status["status"] == "sending" and "frame" in status and "late" not in status:
                inflight = submission
        # Apply the recovered state only after the entire scan has succeeded.
        for submission, accepted in unkept.items():
            self._unkept.setdefault(submission, accepted)
        if inflight is not None:
            self._inflight = inflight

    async def _refresh(self, force: bool) -> None:
        if self.status_available and self._inflight is None:
            await super()._refresh(force)

    def _judge(self, held: list[dict[str, Any]]) -> list[dict[str, Any]]:
        # Keep projecting a known acceptance while its local save is retried.
        pending = {identity["task"]: (identity, ask, mark) for identity, ask, mark in self._unkept.values()}
        projected = []
        for entry in held:
            task = entry["task"]
            if task in pending:
                identity, ask, mark = pending[task]
                if (not entry.get(held_tasks.DISPLAY_ONLY)
                        and _same_hold(identity, entry["since"], entry.get(held_tasks.HOLD))
                        and (not self.asks.written_after(task, mark) if mark is not None
                             else entry.get("ask", {}).get("asked", -1) < ask["asked"])):
                    entry = {**entry, "ask": ask}
            projected.append(entry)
        return super()._judge(projected)

    @property
    def files_supported(self) -> bool:
        return self._files_supported

    @files_supported.setter
    def files_supported(self, supported: bool) -> None:
        self._files_supported = supported
        if self.files_marker is None:
            return
        try:
            if supported:
                with open(self.files_marker, "a"):
                    pass
            else:
                drops._remove(self.files_marker)
        except OSError:
            logger.warning("Could not record held-question file support for board workers", exc_info=True)

    def file_reply(self, of: Optional[str], error: Optional[str] = None) -> None:
        reply = self._file_replies.get(of)
        if reply is not None and not reply.done():
            reply.set_result(error)

    def stop(self) -> None:
        super().stop()
        for reply in self._file_replies.values():
            if not reply.done():
                reply.set_exception(ConnectionError("the bridge disconnected"))

    async def _exchange(self, message: dict[str, Any],
                        late: Optional[Callable[[Optional[str]], None]] = None) -> None:
        """Sends `message` and waits for its correlated result. A result
        that came while the write still drained stands, however the write
        then ended. With `late`, a request whose wait ended in a timeout or
        an unconfirmed write without one stays correlated: a late `ack` or
        `error` on this connection calls `late` with None or the error."""
        reason = protocol.unsendable(message)
        if reason:
            raise ValueError(reason)
        key = message["id"]
        reply = asyncio.get_running_loop().create_future()
        self._file_replies[key] = reply
        waiting = False
        try:
            async with asyncio.timeout(_REPLY_SECONDS):
                if not await self.write(message):
                    raise ConnectionError("the bridge write was unconfirmed")
                error = await asyncio.shield(reply)
        except (TimeoutError, ConnectionError):
            if reply.done() and not reply.cancelled() and reply.exception() is None:
                error = reply.result()
            else:
                waiting = late is not None and not reply.done()
                raise
        finally:
            if waiting:
                reply.add_done_callback(lambda done: self._late_result(key, done, late))
            else:
                self._file_replies.pop(key, None)
                if reply.done() and not reply.cancelled():
                    reply.exception()
        if error is not None:
            raise ValueError(error)

    def _late_result(self, key: str, reply: asyncio.Future,
                     late: Callable[[Optional[str]], None]) -> None:
        self._file_replies.pop(key, None)
        if reply.cancelled() or reply.exception() is not None:
            return        # The connection ended: no correlated result will come.
        late(reply.result())

    async def publish_files(self, identity: dict[str, Any], wanted: dict[str, Any], files: list,
                            submission: str, release: Callable[[], None],
                            fix: Callable[..., None],
                            settled: Callable[[Optional[str]], None]) -> None:
        """Establish a baseline, then keep the exact submission before sending."""
        task, since, hold = identity["task"], identity["since"], identity["hold"]
        async with self._loop_lock():
            if self._inflight is not None:
                raise drops.Deferred
            connection = self._connection
            observed_at = time.time()
            mark = self.asks.mark()
            reading = await asyncio.to_thread(held_tasks._fresh, self.board.read, self.agent)
            if not getattr(reading, "current", getattr(self.board, "current", False)):
                raise drops.Deferred
            entry = next((entry for entry in reading if entry["task"] == task), None)
            if (entry is None or entry.get(held_tasks.DISPLAY_ONLY)
                    or not _same_hold(identity, entry["since"], entry.get(held_tasks.HOLD))):
                raise ValueError("the task's hold changed. No new question was sent.")
            projection = await asyncio.to_thread(self.asks.attach, reading, observed_at, False)
            if connection != self._connection:
                raise drops.Deferred
            tasks = held_tasks.for_the_person(self._judge(projection))
            target = next((item for item in tasks if item["task"] == task), None)
            if target is None or target.get("decision_owner") != "person":
                # The bridge requires an existing person-owned card for file
                # intake. A new text-only ask can use the normal report.
                if not files:
                    ask = wanted
                    if "asked" not in ask:
                        ask = {**ask, "asked": await asyncio.to_thread(self.asks.next_asked)}
                    await asyncio.to_thread(fix, ask, legacy=True)
                    await asyncio.to_thread(self.asks.put, task, since, ask, hold, expected_mark=mark)
                    self.poke()
                    return
                reason = "the hold is waiting on the agent" if target is None else "the hold is not person-owned"
                raise ValueError(f"{reason} and has no person-owned card for file intake. No new question was sent.")
            if len(tasks) > held_tasks.MAX_TASKS or "episode" not in target:
                raise ValueError("the bridge needs a complete held-task snapshot with the current hold episode")
            tasks.sort(key=lambda item: {"person": 0, "unknown": 1, "team": 2}.get(item.get("decision_owner"), 1))
            self._snapshot_revision += 1
            base = protocol.held_task_snapshot(self._snapshot_revision, int(observed_at), tasks)
            try:
                await self._exchange(base)
            except (TimeoutError, ConnectionError):
                raise drops.Deferred from None
            # The baseline was acknowledged. Do not bind the candidate to a
            # newer revision or a new hold that appeared while it was in flight.
            reading = await asyncio.to_thread(held_tasks._fresh, self.board.read, self.agent)
            if connection != self._connection or not getattr(reading, "current", getattr(self.board, "current", False)):
                raise drops.Deferred
            if not any(item["task"] == task and not item.get(held_tasks.DISPLAY_ONLY)
                       and _same_hold(identity, item["since"], item.get(held_tasks.HOLD))
                       and item["revision"] == target["revision"] for item in reading):
                raise ValueError("the task's hold changed. No new question was sent.")
            if "asked" in wanted:
                ask = wanted
            else:
                ask = {**wanted, "asked": await asyncio.to_thread(self.asks.next_asked)}
            next_tasks = [
                {**item, "ask": ask, "decision_owner": "person", "waits_on": "person"}
                if item is target else item for item in tasks
            ]
            self._snapshot_revision += 1
            revision = self._snapshot_revision
            message = protocol.message(
                "held_tasks.attachments", base_revision=base["revision"], task=task, files=files,
                snapshot={"revision": revision, "observed_at": int(time.time()), "tasks": next_tasks})

            if reason := protocol.unsendable(message):
                raise ValueError(reason)
            try:
                if files:
                    await asyncio.to_thread(self.asks.stage, submission, identity, [file["file"] for file in files])
                fix(ask, message["id"], frame=message)
            except OSError:
                raise drops.Deferred from None
            self._inflight = submission
            if connection != self._connection:
                raise drops.Deferred
            await self._submit(message, submission, identity, ask, mark, release, settled)

    async def _submit(self, message: dict[str, Any], submission: str, identity: dict[str, Any],
                      ask: dict[str, Any], mark: Optional[int], release: Callable[[], None],
                      settled: Callable[[Optional[str]], None]) -> None:
        """Exchange a new or replayed frame under the snapshot lock."""
        key = message["id"]

        def finish(error: Optional[str]) -> None:
            self._file_result = (key, error)
            if error is None:
                self._unkept[submission] = (identity, ask, mark)
            settled(error)
            self._file_result = None
            self._inflight = None
            try:
                if error is None:
                    self.asks.put(identity["task"], identity["since"], ask, identity["hold"],
                                  expected_mark=mark, recover=mark is None)
                    self._unkept.pop(submission, None)
                release()
            finally:
                self.poke()

        def late(error: Optional[str]) -> None:
            try:
                finish(error)
            except OSError:
                logger.warning("Could not keep a held question's bridge result", exc_info=True)

        if self._file_result is not None and self._file_result[0] == key:
            error = self._file_result[1]
        else:
            try:
                await self._exchange(message, late)
            except ValueError as refusal:
                error = str(refusal)
            else:
                error = None
        finish(error)
        if error is not None:
            raise ValueError(error)


def _validate_staged(files: Any) -> None:
    if not isinstance(files, list) or len(files) > MAX_ATTACHMENTS:
        raise ValueError("invalid staged file count")
    for index, file in enumerate(files, 1):
        if (not isinstance(file, dict) or file.get("status") != "ready"
                or not isinstance(file.get("file"), str) or not _STAGED_NAME.fullmatch(file["file"])
                or not isinstance(file.get("name"), str) or not isinstance(file.get("mime"), str)
                or type(file.get("size")) is not int or not 0 <= file["size"] <= MAX_FILE_BYTES):
            raise ValueError(f"File {index}: invalid staged descriptor")


async def _apply_files(adapter, folder: str, name: str, record: dict[str, Any],
                       entry: Optional[dict[str, Any]], partial: bool, board) -> bool:
    """Apply one tracked file request, keeping its terminal result before
    cleanup. False when it was deferred, so the pass can try another task's."""
    submission = name[:-len(drops.SUBMISSION_SUFFIX)]
    identity = _identity(record)
    status_path = os.path.join(folder, submission + ".status")
    files = record["files"]
    manager = adapter._held
    async with manager.submission_lock:
        if not manager.status_available:
            return False
        if not os.path.exists(os.path.join(folder, name)):
            return True
        previous = _status(status_path)
        if previous is not None and _identity(previous) != identity:
            raise OSError("the local status does not match the queued ask")
        if previous is None or previous["status"] not in _TERMINAL:
            # The question as it was fixed when first sent (`fix`), which
            # every later sending repeats byte for byte.
            sent = previous.get("sent") if previous is not None else None
            sent = sent if _valid_stored_ask(sent) else None
            # When it was first sent: what bounds sending it again.
            first = previous.get("at") if sent is not None else None
            if sent is not None and type(first) not in (int, float):
                first = 0
            attempt: dict[str, Any] = {}

            def fix(ask: dict[str, Any], request: Optional[str] = None, **more: Any) -> None:
                status = {**identity, "status": "sending", "sent": ask, "at": time.time() if first is None else first,
                          **({} if request is None else {"request": request}), **more}
                drops.write(status_path, status, max_bytes=_STATUS_BYTES)
                attempt.clear()
                attempt.update(status)

            def settled(error: Optional[str]) -> None:
                # Record acceptance before attempting the local ask save.
                # A late refusal still belongs only to its original attempt.
                if attempt and _status(status_path) == attempt:
                    result = {"accepted": True} if error is None else {"late": error}
                    kept = {key: value for key, value in attempt.items() if key != "frame"}
                    drops.write(status_path, {**kept, **result})

            state, detail = "applied", ""
            try:
                if record.get("submission_id") != submission or record.get("op") != "ask":
                    raise ValueError("invalid queued ask")
                _validate_staged(files)
                if previous is not None and previous["status"] == "sending" and sent is None:
                    # An earlier plugin's sending, interrupted: what it sent is not known.
                    raise ConnectionError("the prior submission was interrupted")
                frame = previous.get("frame") if sent is not None else None
                pending = manager._unkept.get(submission)
                if sent is not None and frame is None and (pending is not None or previous.get("accepted") is True):
                    mark = pending[2] if pending is not None else None
                    if mark is None and (partial or (
                            entry is not None and not _valid_hold_id(entry.get(held_tasks.HOLD)))):
                        raise drops.Deferred
                    if previous.get("accepted") is not True:
                        drops.write(status_path, {**previous, "accepted": True})
                    if mark is not None:
                        adapter._asks.put(identity["task"], identity["since"], sent, identity["hold"],
                                          expected_mark=mark)
                    elif (entry is not None and not entry.get(held_tasks.DISPLAY_ONLY)
                          and _same_hold(identity, entry["since"], entry.get(held_tasks.HOLD))):
                        adapter._asks.put(identity["task"], identity["since"], sent, identity["hold"],
                                          recover=True)
                    manager._unkept.pop(submission, None)
                    manager.poke()
                elif frame is not None:
                    if (not isinstance(frame, dict) or frame.get("type") != "held_tasks.attachments"
                            or frame.get("task") != identity["task"] or frame.get("files") != files
                            or frame.get("id") != previous.get("request")
                            or not isinstance(frame.get("id"), str) or protocol.unsendable(frame)):
                        raise ValueError("invalid saved file submission")
                    if frame["id"] in manager._file_replies or not manager.available:
                        raise drops.Deferred
                    if not manager.files_supported:
                        raise ValueError(_UNSUPPORTED_REPLAY)
                    attempt.update(previous)
                    async with manager._loop_lock():
                        if manager._inflight not in (None, submission):
                            raise drops.Deferred
                        manager._inflight = submission
                        await manager._submit(frame, submission, identity, sent, None,
                                              lambda: _release_staged(adapter, submission), settled)
                elif sent is not None and "late" in previous:
                    raise ValueError(previous["late"])
                elif sent is not None and not previous.get("legacy") and (
                        (files and adapter._asks.staged(submission) is None)
                        or time.time() - first >= STAGED_RETENTION_SECONDS):
                    # Past the bound of its first sending: its copies are
                    # released, and it can no longer be sent as it was.
                    state, detail = "unconfirmed", (
                        "The bridge outcome is unknown, and the question can no longer be sent again as it was. "
                        "Delivery is not confirmed.")
                elif sent is not None and previous.get("request") in manager._file_replies:
                    raise drops.Deferred    # Its correlated result may still come.
                else:
                    if (partial or (entry is not None and not entry.get(held_tasks.DISPLAY_ONLY)
                                    and not _valid_hold_id(entry.get(held_tasks.HOLD)))
                            or (entry is None and not await asyncio.to_thread(
                                held_tasks._fresh, _hold_ended, board, identity["task"]))):
                        raise drops.Deferred
                    if (entry is None or entry.get(held_tasks.DISPLAY_ONLY)
                            or not _same_hold(identity, entry["since"], entry.get(held_tasks.HOLD))):
                        raise ValueError("the task's hold changed. No new question was sent.")
                    if not manager.available:
                        raise drops.Deferred
                    admitted = _queued_question(record)
                    legacy = previous.get("legacy") if sent is not None else record.get("legacy")
                    if sent is None:
                        for file in files:
                            staged = os.path.join(os.path.dirname(adapter._path), "media", file["file"])
                            try:
                                available = os.path.isfile(staged) and os.path.getsize(staged) == file["size"]
                            except OSError:
                                available = False
                            if not available:
                                raise ValueError(f'File {file["name"]!r}: staged copy is unavailable')
                    if sent is not None and legacy:
                        _put_ask(adapter._asks, entry, sent)
                        manager.poke()
                    elif sent is not None and not manager.files_supported:
                        raise ValueError(_UNSUPPORTED_REPLAY)
                    elif files and legacy is False and not manager.files_supported:
                        raise ValueError("The bridge can no longer show files with questions, and the admitted "
                                         "question cannot be changed to say so. No new question was sent.")
                    elif manager.files_supported and not legacy:
                        wanted = sent if sent is not None else admitted
                        await manager.publish_files(identity, wanted, files, submission,
                                                    lambda: _release_staged(adapter, submission), fix, settled)
                    else:
                        ask = admitted
                        if "asked" not in ask:
                            stamp = await asyncio.to_thread(adapter._asks.next_asked)
                            ask = {**(_legacy_ask(ask) if files else ask), "asked": stamp}
                        fix(ask, legacy=True)
                        _put_ask(adapter._asks, entry, ask)
                        manager.poke()
            except drops.Deferred:
                if sent is None and not attempt:
                    drops.write(status_path, {**identity, "status": "deferred"})
                return False
            except ValueError as error:
                state, detail = "refused", f"Failed to publish the question. {error}"
            except (TimeoutError, ConnectionError, OSError):
                if attempt or sent is not None:
                    return False      # Fixed, and sent or about to be: sent again by a later pass.
                state, detail = "unconfirmed", "The bridge outcome is unknown. Delivery is not confirmed."
            drops.write(status_path, {**identity, "status": state, "detail": detail, "finished": int(time.time())})
            if manager._inflight == submission:
                manager._inflight = None
                manager.poke()
            if sent is not None:
                # Ended after an unknown outcome: never sent again, and no
                # correlated result is awaited.
                _release_staged(adapter, submission)
        # Copies of a request that may still be taken in stay recorded until
        # its correlated result or the bound (`sweep_staged`). Others (the
        # legacy fallback, a refusal before publication) are removed here; one
        # whose removal fails is recorded the same way before the queue record
        # goes, which keeps them until then (an OSError leaves it for the next
        # pass), so no copy is left outside both the sweep and the budget.
        if isinstance(files, list) and adapter._asks.staged(submission) is None:
            if not _discard_staged(adapter._path, files):
                adapter._asks.retain_staged(submission, identity, [
                    file["file"] for file in files if isinstance(file, dict)
                    and isinstance(file.get("file"), str) and _STAGED_NAME.fullmatch(file["file"])])
        if previous is not None and previous["status"] in _TERMINAL:
            manager._unkept.pop(submission, None)
            detail = previous.get("detail", "")
        if detail:
            try:
                await adapter._held_file_failure(identity["task"], submission, detail)
            except Exception:
                logger.warning("Could not deliver the held-question failure notice for %s", submission,
                               exc_info=True)
        drops._remove(os.path.join(folder, name))
    return True


def _release_staged(adapter, submission: str) -> None:
    """Removes a submission's recorded staged copies, then their record. The
    record stays while a copy is not confirmed gone, or cannot itself be
    removed, so `sweep_staged` tries again."""
    try:
        files = adapter._asks.staged(submission)
        if files is None:
            return
        if _discard_staged(adapter._path, [{"file": name} for name in files]):
            adapter._asks.unstage(submission)
    except OSError:
        logger.warning("Could not release a held question's staged files", exc_info=True)


def sweep_staged(adapter) -> None:
    """Releases staged copies left without a correlated result for
    `STAGED_RETENTION_SECONDS`, by this process or an earlier one. Run by
    each pass of the agent's connection (`apply_kept`) and, whether or not a
    bridge is connected, by the channel's periodic expiry
    (`EnclosAdapter._expire_incoming`), so they never outlive the bound by
    more than its period while the outcome is unknown. A known acceptance
    retains its copies until the local save succeeds. Copies a submission
    refused at admission left are taken over first (`_adopt_leftovers`)."""
    try:
        _adopt_leftovers(adapter)
    except OSError:
        logger.debug("Staged copies left by a refused held question wait", exc_info=True)
    try:
        expired = adapter._asks.expired_staged(time.time())
    except OSError:
        return            # Said by the held tasks, which read the same file.
    for submission in expired:
        if submission in getattr(adapter._held, "_unkept", ()):
            continue
        try:
            status = _status(os.path.join(drops.folder(adapter._path, "asks"), submission + ".status"))
        except OSError:
            continue
        if status is None or status.get("accepted") is not True:
            _release_staged(adapter, submission)


# The connections whose asks file could not be saved, said once until it can.
_UNSAVED: set[str] = set()


async def apply_kept(adapter) -> None:
    """A pass of the agent's connection (`drops.watch`): applies what its
    board runs kept against a reading taken after listing the batch. A failed
    or partial listing defers tracked submissions that have no apply receipt.
    A terminal status is committed before the drop can be removed."""
    if isinstance(adapter._held, AttachmentManager) and not adapter._held.status_available:
        return
    folder = drops.folder(adapter._path, "asks")
    if not os.path.isdir(folder):
        return
    sweep_staged(adapter)
    applied: list[str] = []
    deferred = False
    file_batch = []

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
                if "files" in record:
                    # One file publication per pass, after this listing, from
                    # the first file ask of each task. Later records of its
                    # task wait behind it, as behind a deferred ask; unrelated
                    # ones go on, so a file ask that stays deferred (a partial
                    # reading, an unusable hold ID) holds only its own task.
                    file_batch.append((name, record, held.get(task) if isinstance(task, str) else None,
                                       partial, board))
                    if isinstance(task, str):
                        waiting.add(task)
                    raise drops.Deferred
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
        # Oldest first; one that defers gives its turn to the next task's.
        for candidate in file_batch:
            if await _apply_files(adapter, folder, *candidate):
                break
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


def _apply_submission(asks: Asks, folder: str, submission: str, record: dict[str, Any],
                      held: dict[str, dict[str, Any]], partial: bool, board) -> str:
    try:
        identity = _identity(record)
        if (record.get("submission_id") != submission or record.get("op") != "ask"
                or record.get("status") != "queued"):
            raise ValueError("invalid queued ask")
        task, wanted = identity["task"], _queued_question(record)
    except ValueError as error:
        # A tracked drop cannot be discarded through the legacy refusal path.
        raise OSError("the local submission queue contains an invalid ask") from error
    status_path = os.path.join(folder, submission + ".status")
    previous = _status(status_path)
    if previous is not None and _identity(previous) != identity:
        raise OSError("the local status does not match the queued ask")
    if previous is not None and previous["status"] in _TERMINAL:
        # Also covers a previous replace that succeeded before directory sync failed.
        drops.sync_folder(folder)
        if previous["status"] == "applied":
            asks.forget_receipt(submission)
        return "done"

    def defer() -> str:
        if previous is None:
            drops.write(status_path, {**identity, "status": "deferred"})
        return "deferred"

    entry = held.get(task)
    try:
        if asks.receipt(submission, identity):
            outcome = "applied"
        elif entry is not None and entry.get(held_tasks.DISPLAY_ONLY):
            outcome = "refused"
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
    try:
        drops.write(status_path, {**identity, "status": outcome, "finished": int(time.time())})
    except OSError:
        # A replace can succeed before directory sync fails. Never replace
        # that terminal record with a deferred status.
        if _status(status_path) is None:
            return defer()
        raise
    if outcome == "applied":
        asks.forget_receipt(submission)
    return outcome


_UNVERIFIED = "Could not verify the task's current hold or your authority to ask on it."
_HOST_CREATED = "The target task was created from the host."
_DIRECTOR_ROUTE = "The responsible agent can create a separate question and ask on it in that agent's own connected conversation."
_CREATOR_ROUTE = "If an agent created the target task, have that agent ask on the original card while it is held."
_WORKER_ROUTE = "If you are a worker, hand the complete question to the responsible agent without creating a blocked card."
# Refusals the caller can act on, each with the one action that gets the
# question to the person. Who may ask does not change: only the task's creator
# can ask on its original card, and only while it is held.
_NOT_HELD = "The task is not held now."
_NOT_HELD_ACTION = ("If the person still has to decide, call kanban_block on the task with kind=\"needs_input\", "
                    "then call enclos_ask_person on that hold.")
_SEPARATE_QUESTION_ACTION = "If the person still has to decide, create a separate blocked question task and ask on it."
# The action names `needs_input`: Hermes's `kanban_block` refuses a goal-mode
# task any kind but `needs_input` or `dependency`, and a `dependency` block with
# an open parent moves the task to todo, where it is still not held.
# Hermes's `block_task` blocks only a task in one of these statuses. Any other
# task not held (todo, scheduled, review, done, archived, or triage not from
# the loop breaker) cannot be blocked, so the question goes on a separate task.
_BLOCKABLE = frozenset({"ready", "running"})
_LOOP_HELD = "Hermes's loop breaker moved the task to triage after this call read the board."
_LOOP_HELD_ACTION = "Call enclos_ask_person again: the next read includes that hold."
_NOT_CREATOR = "The calling agent did not create the target task."
_NOT_CREATOR_ACTION = ("Hand the complete question to the agent that created the task, without creating a "
                       "blocked card: only that agent can ask on it.")
_NOT_CONNECTED = "This agent is not connected to the enclos app."
_NOT_CONNECTED_ACTION = ("Hand the complete question to the responsible agent, which can create a separate "
                         "question and ask on it in its own connected conversation.")
_BOARD_ID_ACTION = "Pass the task as board/id, using default/id for the default board."


class _HoldRefusal(ValueError):
    def __init__(self, reason: str, *, host_created: bool = False, action: Optional[str] = None):
        super().__init__(reason)
        self.host_created = host_created
        self.action = action


def _missing_hold(board: held_tasks.Board, profile: str, ref: str) -> _HoldRefusal:
    """Diagnose a missing entry for the tool only. This read can never authorize an ask."""
    if not isinstance(board, held_tasks.Board):
        return _HoldRefusal(_UNVERIFIED)
    slug, task_id = board._split(ref)
    if not task_id:
        return _HoldRefusal(_UNVERIFIED)
    canonical = board._ref(slug, task_id)
    if canonical != ref and not (slug == board.kb.DEFAULT_BOARD and "/" not in task_id and ref == f"{slug}/{task_id}"):
        return _HoldRefusal(_UNVERIFIED)
    try:
        with contextlib.closing(board.read_only(board._path(slug))) as conn:
            conn.execute("BEGIN")
            task = board.kb.get_task(conn, task_id)
            if task is None:
                return _HoldRefusal(_UNVERIFIED)
            creator = held_tasks._creator(task)
            if creator in ("user", "dashboard"):
                return _HoldRefusal(_HOST_CREATED, host_created=True)
            if creator != profile:
                # The refusal does not inspect or report another creator's hold.
                if creator:
                    return _HoldRefusal(_NOT_CREATOR, action=_NOT_CREATOR_ACTION)
                return _HoldRefusal(_UNVERIFIED)
            status = task.status
            statuses = getattr(board.kb, "VALID_STATUSES", ())
            if status == "triage":
                _, bound = held_tasks._events(conn, task_id, held_tasks._TRIAGE_BOUNDS)
                if bound is not None and bound[0] != held_tasks._LOOP:
                    return _HoldRefusal(_NOT_HELD, action=_SEPARATE_QUESTION_ACTION)
                # A loop hold the reading lacked. Only where the board lists
                # triage and the id is one it reports does a new read take it.
                if bound is not None and "triage" in statuses and held_tasks.unusable(ref) is None:
                    return _HoldRefusal(_LOOP_HELD, action=_LOOP_HELD_ACTION)
            elif status != "blocked" and status in statuses:
                action = _NOT_HELD_ACTION if status in _BLOCKABLE else _SEPARATE_QUESTION_ACTION
                return _HoldRefusal(_NOT_HELD, action=action)
    except Exception:
        logger.debug("Could not diagnose the missing held task", exc_info=True)
    return _HoldRefusal(_UNVERIFIED)


def register(ctx, adapters: list, current_agent: Callable[[], Optional[str]],
             socket_path: Callable[[], Optional[str]] = lambda: None,
             board: Callable[[], Any] = held_tasks.native) -> None:
    """Registers the held-task tools. `adapters` are the connected channels; a call
    acts for the one of the agent (Hermes profile) it runs for. Where that
    agent has none in this process (a board run, which Hermes runs in a
    worker process of its own), the call reads the board itself (`board`)
    and keeps what it would have saved beside the agent's socket
    (`socket_path`, `drops`), for its connection to apply (`apply_kept`)."""
    boards: list[Any] = []

    def channel():
        agent = current_agent()
        for adapter in list(adapters):
            if adapter._agent == agent:
                return agent, adapter
        socket = socket_path()
        if not agent or not socket or not os.path.exists(drops.agent_socket(socket, agent)):
            raise _HoldRefusal(_NOT_CONNECTED, action=_NOT_CONNECTED_ACTION)
        return agent, None

    def _validate_entry(entry: dict[str, Any]) -> dict[str, Any]:
        if entry.get(held_tasks.DISPLAY_ONLY):
            raise _HoldRefusal(_HOST_CREATED, host_created=True)
        # `since` may be task creation time (no boundary event) or a
        # fallback when an event time is invalid; neither substitutes
        # for the ID of an event that actually began this hold.
        hold = entry.get(held_tasks.HOLD)
        if not _valid_hold_id(hold):
            raise ValueError("The board did not provide a valid event ID for the task's current hold")
        return entry

    def held_now(agent: str, adapter, task: str) -> dict[str, Any]:
        if adapter is not None:
            if isinstance(adapter._held, AttachmentManager) and not adapter._held.status_available:
                raise OSError(_STATUS_UNAVAILABLE)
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
        current = getattr(reading, "current", getattr(found, "current", True))
        fresh = [entry for entry in reading if entry["task"] not in cached]
        default_board = getattr(getattr(found, "kb", None), "DEFAULT_BOARD", "default")
        if "/" not in task:
            if not current or cached:
                raise _HoldRefusal(_UNVERIFIED, action=_BOARD_ID_ACTION)
            matches = [
                entry for entry in fresh
                if entry["task"] == task
                or ("/" in entry["task"] and entry["task"].split("/", 1)[1] == task)
            ]
            if len(matches) > 1:
                raise ValueError(
                    f"Multiple held tasks match bare id {task!r}; pass the task as board/id "
                    f"(use {default_board}/{task} for the default board)"
                )
            if len(matches) == 1:
                return _validate_entry(matches[0])
            raise _HoldRefusal(_UNVERIFIED, action=_BOARD_ID_ACTION)
        slug, task_id = task.split("/", 1)
        if slug == default_board:
            if not task_id or "/" in task_id:
                raise _HoldRefusal(_UNVERIFIED)
            target = task_id
        else:
            target = task
        for entry in fresh:
            if entry["task"] == target:
                return _validate_entry(entry)
        if target in cached or not current:
            raise _HoldRefusal(_UNVERIFIED)
        raise held_tasks._fresh(_missing_hold, found, agent, target)

    def keep(socket: str, record: dict[str, Any], *, worker: bool,
             submission: Optional[str] = None, staged: bool = False) -> None:
        """Keeps `record` for the agent's connection to apply."""
        folder = drops.folder(socket, "asks")

        def reserve() -> None:
            if worker:
                # Check again under the queue lock after any file staging or
                # wait for another admission.
                _require_worker_ready(socket)
            if submission is not None:
                _reserve_status(folder)
                if staged:
                    _reserve_staging(folder, socket, record.get("files", []))

        try:
            drops.put(folder, record, MAX_KEPT, submission=submission, reserve=reserve)
        except drops.Full:
            raise ValueError(f"{MAX_KEPT} asks already wait in the local queue.") from None

    def ask(args, **_):
        queued = {}
        staged = []
        socket = None
        worker = False
        try:
            task, wanted = validate(args)
            files = args.get("files", [])
            if not isinstance(files, list) or len(files) > MAX_ATTACHMENTS:
                raise ValueError(f"Attach at most {MAX_ATTACHMENTS} files.")
            for index, item in enumerate(files):
                if not isinstance(item, str) or not item.strip():
                    raise ValueError(f"File {index + 1} needs a path.")
            agent, adapter = channel()
            worker = adapter is None
            entry = held_now(agent, adapter, task)
            task = entry["task"]
            worker_socket = drops.agent_socket(socket_path(), agent) if adapter is None else None
            if worker_socket is not None:
                _require_worker_ready(worker_socket)
            supported = (adapter._held.files_supported if adapter is not None
                         else files_shown(worker_socket)) if files else False
            if "files" in args:
                socket = adapter._path if adapter is not None else worker_socket
                for item in files:
                    staged.append(_stage_strict(socket, item))
            store = adapter._asks if adapter is not None else Asks(f"{worker_socket}.held-asks.json")
            legacy = bool(files) and not supported
            question = {**(_legacy_ask(wanted) if legacy else wanted), "asked": store.next_asked()}
            if adapter is None or socket is not None:
                submission = uuid.uuid4().hex
                record = {"op": "ask", "task": task, "since": entry["since"],
                          "hold": entry.get(held_tasks.HOLD),
                          "submission_id": submission, "status": "queued"}
                if socket is not None:
                    record.update(question=question, legacy=legacy, files=staged)
                else:
                    record["ask"] = question
                _identity(record)
                keep(socket or worker_socket, record, worker=adapter is None,
                     submission=submission, staged=socket is not None)
                queued = {"submission_id": submission, "submission_status": "queued"}
            else:
                _put_ask(adapter._asks, entry, question)
        except Exception as error:
            if staged and not _discard_staged(socket, staged):
                # Staging needs the hold read (`held_now`): `entry` is set.
                _keep_leftover(socket, {"task": entry["task"], "since": entry["since"],
                                        "hold": entry.get(held_tasks.HOLD)}, staged)
            logger.info("A held-task question was refused: %s", error)
            if isinstance(error, _HoldRefusal):
                route = [_DIRECTOR_ROUTE, _WORKER_ROUTE]
                if worker and str(error) == _NOT_HELD:
                    # A board run's worker can block only its own card, so
                    # neither block-and-ask nor a separate blocked task is
                    # open to it: the responsible agent asks instead.
                    route = [_WORKER_ROUTE]
                elif error.action:
                    route = [error.action]
                elif not error.host_created:
                    route.insert(0, _CREATOR_ROUTE)
                detail = " ".join([str(error), "No new question was sent.", *route])
            else:
                detail = f"{(str(error) or type(error).__name__).rstrip('.')}. No new question was sent."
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
            message += f" A later turn can call enclos_ask_status with the submission ID. {_PULL_ONLY}"
        return json.dumps({"status": "asked", "message": message, **queued})

    def status(args, **_):
        submission = args.get("submission_id")
        if not isinstance(submission, str) or not drops.SUBMISSION_ID.fullmatch(submission):
            return json.dumps({"error": "Give a valid submission ID."})
        agent = current_agent()
        socket = next((adapter._path for adapter in list(adapters) if adapter._agent == agent), None)
        if socket is None and agent:
            configured = socket_path()
            if configured:
                socket = drops.agent_socket(configured, agent)
        record = None
        try:
            if agent and socket:
                folder = drops.folder(socket, "asks")
                with drops.locked(folder):
                    pending_path = os.path.join(folder, submission + drops.SUBMISSION_SUFFIX)
                    record = _status(os.path.join(folder, submission + ".status"))
                    if record is None:
                        pending = _optional_record(pending_path)
                        if pending is not None:
                            if (pending.get("submission_id") != submission or pending.get("op") != "ask"
                                    or pending.get("status") != "queued"):
                                raise ValueError("invalid queued status")
                            record = pending
                    if (record is not None and record["status"] in _TERMINAL
                            and record["finished"] <= time.time() - STATUS_RETENTION
                            and not os.path.lexists(pending_path)):
                        record = None
            if record is not None:
                return json.dumps({"submission_id": submission, **_identity(record),
                                   "status": record["status"], "message": " ".join(filter(None, (record.get("detail"), _PULL_ONLY)))})
        except FileNotFoundError:
            pass
        except (OSError, ValueError):
            return json.dumps({"error": _STATUS_UNAVAILABLE})
        return json.dumps({"error": "Unknown submission ID."})

    def answered(args, **_):
        try:
            task = _line(args.get("task"), "the task's id", 256)
            agent, adapter = channel()
            entry = held_now(agent, adapter, task)
            task = entry["task"]
            if adapter is None:
                worker_socket = drops.agent_socket(socket_path(), agent)
                _require_worker_ready(worker_socket)
                keep(worker_socket, {"op": "answered", "task": task, "since": entry["since"],
                                     "hold": entry.get(held_tasks.HOLD)}, worker=True)
                return json.dumps({"status": "answered", "message": (
                    "Answer queued for the app; delivery is not confirmed."
                )})
            _settle(adapter._asks, entry)
            adapter._loop.call_soon_threadsafe(adapter._held.poke)
            return json.dumps({"status": "answered", "message": (
                "The answer is saved for this hold in the local asks file; delivery is not confirmed."
            )})
        except Exception as error:
            detail = str(error) or type(error).__name__
            if isinstance(error, _HoldRefusal) and error.action == _BOARD_ID_ACTION:
                # The other actions are for asking; this one fixes the argument both tools take.
                detail = f"{detail} {_BOARD_ID_ACTION}"
            return json.dumps({"error": detail})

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
                    "task": {"type": "string", "description": "The task's id, as board/id (use default/id for the default board; a bare id is accepted only when a complete read uniquely matches one of your held tasks)."},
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
                    "recommended": {"type": "integer", "description": "The index, from 0, of the choice you recommend."},
                    "files": {"type": "array", "maxItems": MAX_ATTACHMENTS, "items": {"type": "string"},
                              "description": "Up to four local file paths in order, at most 25 MiB each."}},
                    "required": ["task", "decision", "blocked"]}})
    description = (
        "Read a held-task submission's status for your own profile. Queued means admitted, deferred means "
        "waiting for retry, and sending means awaiting local or bridge processing. Applied means the ask was "
        "saved for its hold, refused means publication failed, and unconfirmed means the bridge outcome is unknown. "
        f" {_PULL_ONLY}"
    )
    ctx.register_tool(
        name="enclos_ask_status", toolset="enclos", handler=status, description=description,
        schema={"name": "enclos_ask_status", "description": description,
                "parameters": {"type": "object", "properties": {
                    "submission_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"}},
                    "required": ["submission_id"]}})
    ctx.register_tool(
        name="enclos_person_answered", toolset="enclos", handler=answered,
        description="Say the person answered a held task's question in the conversation, so its card stops waiting on them.",
        schema={"name": "enclos_person_answered",
                "description": "Call after the person answered, in the conversation, a held task you handed to them.",
                "parameters": {"type": "object", "properties": {
                    "task": {"type": "string", "description": "The task's id, as board/id (use default/id for the default board; a bare id is accepted only when a complete read uniquely matches one of your held tasks)."}}, "required": ["task"]}})
