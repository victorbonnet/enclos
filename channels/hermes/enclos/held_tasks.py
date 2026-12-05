"""Held tasks (ADR 0066; docs/protocol.md, Held tasks): this agent's blocked
tasks on Hermes's kanban board, reported to the bridge whole and resumed with
Hermes's own unblock; and those its loop breaker moved to `triage`, reported
but not resumed from here (`Board.resume`).

Hermes's board is shared by the sandbox's profiles, and an enclos agent is
the Hermes profile of the same name (its socket's name): a held task is a
`blocked` task whose creator (`created_by`, the profile Hermes recorded) is
this agent, or a `triage` one whose latest move there was Hermes's
`block_loop_detected` (`_TRIAGE_BOUNDS`); a task proposed in triage is not
held. This is apart from the `tasks` capability (`tasks.py`, ADR 0068),
which reports the tasks assigned to the agent; both read the same boards.

Every live board is read, as Hermes's gateway notifier reads them
(`list_boards`, each resolved through Hermes's pins and read once per
database file): a task of the `default` board is reported by its id, one of
another board as `<board>/<id>`, since two boards can hold the same id. A
board with no database yet is skipped. Boards are read read-only (a `mode=ro`
URI, `tasks.read_only`), never through Hermes's `connect()`, which creates and
migrates the database: only a resume opens Hermes's writer, for its
`unblock_task`.

What a task says comes from the board's rows and its `task_events`, never
from the text Hermes wakes the agent with: the reason of the latest
`blocked` or `gave_up` event, and the id of the task's latest event as the
revision a resume names. Reads run off the gateway's loop, in a fresh
context (as Hermes runs its own board services), prompted by Hermes's
board hooks, its dispatcher tick and a timer; no hook waits on them.

A hold goes to the agent first (ADR 0072): `Board.read` marks a hold that
Hermes will wake the agent for (`WOKEN`: a subscription in its board's
`kanban_notify_subs` whose cursor is still before the hold's own event,
`_wakers`), and the list sent leaves such a hold out until the agent hands
it to the person (`asks.py`). Once Hermes delivered the wake, the board no
longer shows it: only this plugin's own record that it saw the cursor
before the hold (`SEEN`, kept with the asks so a restart keeps it), while
that same subscription stands, still leaves the hold with the agent. No
timestamp is read as proof of order. Any other hold is the person's at once
(ADR 0080: unknown ownership stays visible), among them a task the agent
created for itself already blocked: that block's `actor` says who created
the hold, not who must decide it, and a subscription made with the task
starts after it. Once a list carrying a hold was taken by the bridge (and
not refused), `Manager` keeps it listed, with the ask it carried, while it
is the same hold (`_identity`), and records so with the asks (`SHOWN`).
"""

import asyncio
import contextlib
import contextvars
import dataclasses
import json
import logging
import re
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Optional

from . import protocol, tasks, visible

logger = logging.getLogger(__name__)

# The most tasks one list carries (the bridge refuses more): the newest.
MAX_TASKS = 32
# How often the board is read again when nothing prompts it.
REFRESH_SECONDS = 30
# How often a board that still cannot be read, or a reading that still
# fails, is said again in the log.
RETELL_SECONDS = 600
# What Hermes's unblock does, said on the card.
RESUME = "Runs it again with a fresh retry budget."
# What a person does instead for a task held in triage, which is reported
# `resumable: false` whatever this Hermes offers: the bridge refuses its
# resume, and this plugin answers one that reaches it `unsupported` without
# opening Hermes's writer (`Board.resume`).
NOT_RESUMABLE = "Decide on the agent's task board."
# The bridge's own bounds (`HeldTask::normalized`), kept here too so a list
# stays far below a message's 1 MiB whatever the board holds.
MAX_TITLE_CHARS = 200
MAX_ASSIGNEE_CHARS = 64
MAX_REASON_CHARS = 1_000
MAX_ERROR_CHARS = 2_000
# The protocol's `since`, an i64 the bridge reads.
MAX_SINCE = 2**63 - 1
# How many lists of a connection a refusal (`Manager.refused`) may still name:
# an older one is taken as taken.
_REFUSABLE = 16
# The events that hold a task: a block (a worker's, or `hermes kanban
# block`), and the dispatcher giving up after its retry limit. The others
# bound which of them holds it now.
_HOLDS = ("blocked", "gave_up")
# The block kinds that mean the team's own schedule resolves the hold, not the person's decision.
_TEAM_KINDS = ("capability", "dependency", "transient")
_BOUNDS = (*_HOLDS, "unblocked", "created")
# Hermes's loop breaker: a task blocked again for the same kind after an
# unblock, `BLOCK_RECURRENCE_LIMIT` times, goes to `triage` with this event,
# not to `blocked`. A `triage` task is held only when this is its latest event
# of `_TRIAGE_BOUNDS`: every event that puts a task in `triage` (a creation, an
# import, a status set by hand) or takes it out. A proposal created in triage,
# or one moved back there by hand after its hold was cleared, is not held;
# Hermes's `block_kind`, which outlives an unblock, is not read for this.
_LOOP = "block_loop_detected"
_TRIAGE_BOUNDS = (_LOOP, "created", "imported", "status", "specified", "unblocked", "promoted",
                  "promoted_manual", "completed", "archived")
# What is read of Hermes's kanban: its functions, the `Task` fields, and the
# `task_events` columns this module's own queries name.
_FUNCTIONS = ("list_tasks", "get_task", "unblock_task", "list_boards", "pin_first_board_resolution",
              "kanban_db_path")
_TASK_FIELDS = {"id", "title", "assignee", "status", "created_by", "created_at", "last_failure_error"}
_EVENT_COLUMNS = {"id", "task_id", "kind", "payload", "created_at"}
# Hermes's subscriptions of a chat to a task (`kanban_notify_subs`), which its
# gateway notifier reads: one whose `delivery_mode` is one of these wakes the
# profile it names (`notifier_profile`) with the task's events past its
# cursor (`last_event_id`), its holds among them (`_WAKE_KINDS` in
# `gateway/kanban_watchers_notifier.py`). Hermes starts a new subscription's
# cursor at the task's latest event (`add_notify_sub`), so one made after a
# hold never wakes anyone for it, and moves it past each event it delivers.
# A row is told from another by its key (platform, chat, thread) and when it
# was made (`created_at`), read as a name, never as an order.
_SUBSCRIPTIONS = "kanban_notify_subs"
_SUBSCRIPTION_COLUMNS = {"task_id", "platform", "chat_id", "thread_id", "notifier_profile", "delivery_mode",
                         "last_event_id", "created_at"}
_WAKING_MODES = ("wake", "notify+wake")
# The events that begin or end a hold, but a task's creation: two of them in
# one second leave an ask that names no hold's event (an earlier plugin's)
# unable to tell which hold of that second it was given for.
_EDGES = tuple(sorted({*_HOLDS, *_TRIAGE_BOUNDS} - {"created"}))
# The keys `Board.read` and `Manager` set on a hold, never sent
# (`for_the_person` drops them):
# - WOKEN, True on a hold that goes to the agent first: one Hermes will wake
#   the agent for (a subscription whose cursor is before its event), or one
#   this plugin saw so while that subscription stands. `Manager` leaves it
#   out of the list until the agent asks.
WOKEN = "woken"
# - HOLD: the id of the event that holds the task (its latest `blocked` or
#   `gave_up`, or the loop breaker's event), or None when the board has none.
#   Events are never rewritten, so it tells two holds of a task apart even
#   when both began in the same second, which `since` cannot.
HOLD = "hold"
# - WAKERS: this profile's waking subscriptions to the task, each by its name
#   (`_waker`), True for one whose cursor is still before the hold's event.
WAKERS = "wakers"
# - ALONE: True when no other event that begins or ends a hold of the task
#   (`_EDGES`) shares the hold's second: only then can an ask kept by `since`
#   alone be told to be this hold's.
ALONE = "alone"
# - SEEN: the subscriptions this plugin saw before the hold's event, kept with
#   the asks (`asks.Asks.attach`); SHOWN: True when a list the bridge took
#   carried this hold, as kept there.
SEEN = "seen"
SHOWN = "shown"
_PRIVATE = (WOKEN, HOLD, WAKERS, ALONE, SEEN, SHOWN)


class Unavailable(Exception):
    """The Hermes this runs in has no board held tasks can use; says why."""


class HeldTaskError(Exception):
    """A resume the runtime did not make; `code` is the protocol's."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _columns(schema: str, table: str) -> set[str]:
    """The column names `schema` (Hermes's SCHEMA_SQL) gives `table`."""
    found = re.search(rf"CREATE TABLE(?: IF NOT EXISTS)?\s+{table}\s*\((.*?)\n\)", schema, re.S)
    if not found:
        return set()
    names = set()
    for part in found.group(1).split(","):
        words = part.split()
        if words and words[0].upper() not in ("PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT"):
            names.add(words[0])
    return names


def native() -> "Board":
    """The board of the Hermes this runs in, checked for what held tasks
    need (`_FUNCTIONS`, `_TASK_FIELDS`, `_EVENT_COLUMNS` and Hermes's
    `connect` for a resume). Raises Unavailable otherwise."""
    try:
        from hermes_cli import kanban_db as kb
        from hermes_cli.kanban_db_connect import connect
    except Exception as error:
        raise Unavailable(f"no Hermes kanban board ({type(error).__name__}: {error})") from None
    missing = [name for name in _FUNCTIONS if not callable(getattr(kb, name, None))]
    if not callable(connect):
        missing.append("kanban_db_connect.connect")
    if missing:
        raise Unavailable(f"hermes_cli.kanban_db has no {', '.join(missing)}")
    if not isinstance(getattr(kb, "DEFAULT_BOARD", None), str):
        raise Unavailable("hermes_cli.kanban_db has no DEFAULT_BOARD")
    task = getattr(kb, "Task", None)
    fields = {f.name for f in dataclasses.fields(task)} if dataclasses.is_dataclass(task) else set()
    if not _TASK_FIELDS <= fields:
        raise Unavailable(f"Hermes's kanban Task has no {', '.join(sorted(_TASK_FIELDS - fields))}")
    columns = _columns(str(getattr(kb, "SCHEMA_SQL", "")), "task_events")
    if not _EVENT_COLUMNS <= columns:
        raise Unavailable(f"Hermes's kanban task_events table has no {', '.join(sorted(_EVENT_COLUMNS - columns))}")
    return Board(kb, connect)


def _creator(task: Any) -> str:
    return _text(getattr(task, "created_by", None)).strip()


def _text(value: Any) -> str:
    """Text from the board as it can go on the wire: a sandbox writes the
    board, so a payload's JSON can hold a lone surrogate, which no UTF-8
    encoding takes; it reads as U+FFFD, as invalid UTF-8 does."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value).encode("utf-8", "surrogatepass").decode("utf-8", "replace")


def _line(value: Any, limit: int) -> str:
    return " ".join(_text(value).split())[:limit]


def _cut(value: Any, limit: int) -> str:
    return _text(value).strip()[:limit].rstrip()


def _epoch(value: Any) -> Optional[int]:
    """Seconds since the epoch from a stored stamp (Hermes's are integers; an
    outside writer's may be text), or None when it is none the protocol's
    `since` can carry."""
    if isinstance(value, bool):
        return None
    try:
        seconds = int(float(value))
    except (TypeError, ValueError, OverflowError):
        return None
    return seconds if 0 <= seconds <= MAX_SINCE else None


def unusable(value: str) -> Optional[str]:
    """Why `value` cannot be a task id or revision on the wire, or None: the
    id rule, valid UTF-8 and no hidden character, so the one a device sends
    back is the one the runtime gave."""
    try:
        protocol.check_id(value, "id")
        value.encode("utf-8")
    except ValueError as error:
        return str(error)
    if visible.has_hidden(value):
        return "it holds a hidden character"
    return None


def _revision_number(revision: str) -> Optional[int]:
    found = re.fullmatch(r"e:(\d{1,19})", revision)
    return int(found.group(1)) if found else None


def _events(conn: Any, task_id: str, bounds: tuple[str, ...] = _BOUNDS
            ) -> tuple[int, Optional[tuple[str, Any, Any, int]]]:
    """The id of the task's latest event (0 with none), and its latest event
    of `bounds` as (kind, payload, created_at, id)."""
    latest = conn.execute("SELECT MAX(id) FROM task_events WHERE task_id = ?", (task_id,)).fetchone()[0]
    marks = ", ".join("?" for _ in bounds)
    row = conn.execute(
        f"SELECT kind, payload, created_at, id FROM task_events WHERE task_id = ? AND kind IN ({marks}) "
        "ORDER BY id DESC LIMIT 1", (task_id, *bounds)).fetchone()
    if row is None:
        return int(latest or 0), None
    try:
        payload = json.loads(row[1]) if row[1] else None
    except (TypeError, ValueError, RecursionError):
        payload = None
    return int(latest or 0), (_text(row[0]), payload if isinstance(payload, dict) else {}, row[2], int(row[3]))


def _has_subscriptions(conn: Any) -> bool:
    """Whether the board has Hermes's subscriptions, with the columns `_wakes`
    reads. A board without them (an older Hermes) wakes no agent for a hold."""
    columns = {_text(row[1]) for row in conn.execute(f"PRAGMA table_info({_SUBSCRIPTIONS})")}
    return _SUBSCRIPTION_COLUMNS <= columns


def _name(value: Any) -> Any:
    return value if isinstance(value, int) and not isinstance(value, bool) else _text(value)


def _waker(platform: Any, chat: Any, thread: Any, made: Any) -> str:
    """A subscription's name: its key and when it was made, as stored."""
    return json.dumps([_name(platform), _name(chat), _name(thread), _name(made)])


def _wakers(conn: Any, task_id: str, profile: str, hold: Optional[int]) -> dict[str, bool]:
    """The subscriptions to the task that wake `profile` (`_waker` names),
    each True when its cursor is still before `hold`, the hold's event:
    Hermes's notifier will deliver that hold to the agent. Once delivered,
    its cursor is past the event, as is that of one made after the hold,
    which never wakes anyone for it; when either was made says nothing of
    the order (a clock can be set back, and one second holds both), so the
    board alone cannot tell them apart. One that names no profile is not
    taken as `profile`'s."""
    rows = conn.execute(
        f"SELECT platform, chat_id, thread_id, created_at, last_event_id < ? FROM {_SUBSCRIPTIONS} "
        f"WHERE task_id = ? AND notifier_profile = ? AND delivery_mode IN ({', '.join('?' for _ in _WAKING_MODES)})",
        (hold, task_id, profile, *_WAKING_MODES)).fetchall()
    return {_waker(*row[:4]): hold is not None and bool(row[4]) for row in rows}


def _alone(conn: Any, task_id: str, hold: Optional[int], since: int) -> bool:
    """Whether no event that begins or ends a hold of the task, but `hold`,
    was written in the second `since`."""
    marks = ", ".join("?" for _ in _EDGES)
    return conn.execute(
        f"SELECT 1 FROM task_events WHERE task_id = ? AND kind IN ({marks}) AND id IS NOT ? "
        "AND CAST(created_at AS INTEGER) = ? LIMIT 1", (task_id, *_EDGES, hold, since)).fetchone() is None


def _reason(kind: str, payload: dict) -> str:
    """Why the task is held, in Hermes's words."""
    if kind == "gave_up":
        failures = payload.get("failures")
        if isinstance(failures, int) and not isinstance(failures, bool) and failures > 0:
            return f"Gave up after {failures} consecutive failure{'' if failures == 1 else 's'}."
        return "Gave up after repeated failures."
    reason = payload.get("reason")
    if isinstance(reason, str) and reason.strip():
        return reason
    block_kind = payload.get("kind")
    if isinstance(block_kind, str) and block_kind.strip():
        return block_kind.strip().replace("_", " ").capitalize() + "."
    return ""


def _waits_on(kind: str, payload: dict, asked: bool = False) -> str:
    """Who the hold waits for: the person, or the team's own schedule."""
    if asked:
        return "person"           # the agent put a question to the person: that is their decision
    if kind != "blocked":
        return "person"           # gave_up, block_loop_detected, no bound at all
    block_kind = payload.get("kind")
    if isinstance(block_kind, str) and block_kind.strip().lower() in _TEAM_KINDS:
        return "team"
    return "person"


def _identity(entry: dict[str, Any]) -> tuple[Any, Any]:
    """What tells one hold of a task from another: its `since`, and the id of
    its event (`HOLD`) where the board has one."""
    return entry.get("since"), entry.get(HOLD)


def _key(entry: dict[str, Any]) -> tuple[Any, Any, Any]:
    return (entry["task"], *_identity(entry))


class Reading(list):
    """What `Board.read` returns: the holds, and whether every board was
    read now (`current`), carried with them so that a reading made at the
    same time by another thread (a tool's) cannot answer for this one."""

    current = True


class Board:
    """Hermes's kanban boards, through its own `kanban_db` (`kb`), read
    read-only; `connect` is Hermes's writer, for a resume alone. Blocking:
    called off the gateway's loop."""

    def __init__(self, kb: Any, connect: Callable[..., Any], read_only: Callable[[Any], Any] = tasks.read_only):
        self.kb = kb
        self.connect = connect
        self.read_only = read_only
        # Whether the last reading read every board now.
        self.current = True
        # Tasks already said to be unusable, said once.
        self._told: set[str] = set()
        # By board: its tasks at its last good reading, which stand while it
        # cannot be read, and since when (and when last said) it cannot be.
        self._last: dict[str, list[dict[str, Any]]] = {}
        self._failing: dict[str, float] = {}

    def _tell(self, key: str, text: str, *args: Any) -> None:
        if key not in self._told:
            self._told.add(key)
            logger.warning(text, *args)

    def _databases(self) -> list[tuple[str, Path]]:
        return tasks.board_databases(self.kb)

    def _ref(self, slug: str, task_id: str) -> str:
        return task_id if slug == self.kb.DEFAULT_BOARD else f"{slug}/{task_id}"

    def _split(self, ref: str) -> tuple[str, str]:
        return tuple(ref.split("/", 1)) if "/" in ref else (self.kb.DEFAULT_BOARD, ref)

    def read(self, profile: str) -> Reading:
        """Every task held now that `profile` created, newest first, each
        once; one that Hermes wakes `profile` for carries `WOKEN`, and each
        its hold's event (`HOLD`). A board that cannot be read stands with
        its tasks at its last good reading, said in the log, and the reading
        is not `current`; raises only when the boards cannot be listed: a
        list without a board's tasks would release their cards."""
        held: list[dict[str, Any]] = []
        current = True
        for slug, path in self._databases():
            try:
                entries = self._read_board(slug, path, profile)
            except Exception as error:
                current = False
                entries = self._last.get(slug, [])
                self._cannot_read(slug, error, len(entries))
            else:
                self._last[slug] = entries
                if self._failing.pop(slug, None) is not None:
                    logger.warning("The kanban board %s reads again", slug)
            held.extend(entries)
        held.sort(key=lambda entry: (-entry["since"], entry["task"]))
        seen: set[str] = set()
        unique = Reading()
        unique.current = self.current = current
        for entry in held:
            if entry["task"] not in seen:
                seen.add(entry["task"])
                unique.append(entry)
        return unique

    def _cannot_read(self, slug: str, error: Exception, kept: int) -> None:
        now = time.monotonic()
        told = self._failing.get(slug)
        if told is None or now - told >= RETELL_SECONDS:
            self._failing[slug] = now
            logger.warning("Cannot read the kanban board %s (%s: %s); its %d held task(s) stand as last read",
                           slug, type(error).__name__, error, kept)

    def _read_board(self, slug: str, path: Path, profile: str) -> list[dict[str, Any]]:
        entries = []
        # `blocked` is always read; `triage` only where this Hermes says it
        # has it (`VALID_STATUSES`): one that does not say may refuse to list
        # it, which would leave its blocked tasks standing as last read.
        statuses = ["blocked"]
        if "triage" in getattr(self.kb, "VALID_STATUSES", ()):
            statuses.append("triage")
        with contextlib.closing(self.read_only(path)) as conn:
            # Keep task status and the events classifying it on one read view.
            conn.execute("BEGIN")
            subscriptions = _has_subscriptions(conn)
            for status in statuses:
                for task in self.kb.list_tasks(conn, status=status):
                    if _creator(task) != profile:
                        continue
                    entry = self._describe(conn, slug, task, profile, subscriptions)
                    if entry is not None:
                        entries.append(entry)
        return entries

    def _describe(self, conn: Any, slug: str, task: Any, profile: str,
                  subscriptions: bool = False) -> Optional[dict[str, Any]]:
        task_id = _text(task.id)
        ref = self._ref(slug, task_id)
        looped = task.status == "triage"
        latest, bound = _events(conn, task_id, _TRIAGE_BOUNDS if looped else _BOUNDS)
        if looped and (bound is None or bound[0] != _LOOP):
            return None
        revision = f"e:{latest}"
        why = unusable(ref) or unusable(revision)
        if not why and slug == self.kb.DEFAULT_BOARD and "/" in task_id:
            why = "a default-board id holding / reads as another board's task"
        if why:
            self._tell(f"task:{ref!r}", "Held task %r is not reported to the app: %s", ref, why)
            return None
        kind, payload, at, hold = bound if bound else ("", {}, None, None)
        reason = _reason(kind, payload) if kind in (*_HOLDS, _LOOP) else ""
        since = _epoch(at) if bound else None
        if since is None:
            if bound and at is not None:
                self._tell(f"since:{ref!r}", "Held task %r has an event time out of range (%r); its creation "
                           "time stands for it", ref, at)
            since = _epoch(getattr(task, "created_at", None)) or 0
        entry: dict[str, Any] = {
            "task": ref,
            "title": _line(task.title, MAX_TITLE_CHARS),
            "reason": _cut(reason, MAX_REASON_CHARS),
            "since": since,
            "revision": revision,
            "resume": NOT_RESUMABLE if looped else RESUME,
            "resumable": not looped,
            "waits_on": _waits_on(kind, payload),
            HOLD: hold,
        }
        # A block kind alone does not identify a person as the recipient.
        if entry["waits_on"] == "team" or kind == "gave_up":
            entry["decision_owner"] = "team"
        else:
            entry["decision_owner"] = "unknown"
        assignee = _line(getattr(task, "assignee", None), MAX_ASSIGNEE_CHARS)
        if assignee and assignee != profile:
            entry["assignee"] = assignee
        error = getattr(task, "last_failure_error", None) or (payload.get("error") if kind == "gave_up" else None)
        if isinstance(error, (str, bytes)) and _text(error).strip():
            entry["last_error"] = _cut(error, MAX_ERROR_CHARS)
        entry[ALONE] = _alone(conn, task_id, hold, since)
        if subscriptions:
            # A hold with no event of its own (an outside writer's) is no
            # hold a subscription can be shown to cover.
            entry[WAKERS] = _wakers(conn, task_id, profile, hold)
            if any(entry[WAKERS].values()):
                entry[WOKEN] = True
        return entry

    def _path(self, slug: str) -> Path:
        path = next((p for s, p in self._databases() if s == slug), None)
        if path is None:
            raise HeldTaskError("not_found", "This agent has no such held task.")
        return path

    def resume(self, profile: str, ref: str, revision: str) -> None:
        """Unblocks the task `ref` names while `profile` created it and it is
        still held at `revision`; raises HeldTaskError otherwise, or what
        Hermes raised when the task was not resumed.

        Hermes's `unblock_task` opens its own write transaction and refuses
        to run inside another, so the revision is checked just before it, not
        in the same transaction: a task unblocked by someone else in between
        is not changed (unblock changes only a still-blocked task, and this
        answers `conflict`), but one unblocked and blocked again in between
        is resumed at its newer hold.

        A task held in triage, checked the same way, answers `unsupported`
        before Hermes's writer opens, even where Hermes has
        `specify_triage_task`: that takes no revision either, and changes any
        task in triage, so one changed, held again or moved back to triage by
        hand between the check and the specify would be specified all the
        same, and could run again on a tap meant for an older hold."""
        slug, task_id = self._split(ref)
        if slug == self.kb.DEFAULT_BOARD and "/" in task_id:
            raise HeldTaskError("not_found", "This agent has no such held task.")
        path = self._path(slug)
        with contextlib.closing(self.read_only(path)) as conn:
            task = self.kb.get_task(conn, task_id)
            if task is None or _creator(task) != profile:
                raise HeldTaskError("not_found", "This agent has no such held task.")
            looped = task.status == "triage"
            latest, bound = _events(conn, task_id, _TRIAGE_BOUNDS if looped else _BOUNDS)
            held = (bound is not None and bound[0] == _LOOP) if looped else task.status == "blocked"
            if not held or f"e:{latest}" != revision:
                raise HeldTaskError("conflict", "The task changed since; it was not resumed.")
        if looped:
            raise HeldTaskError("unsupported", "A task Hermes moved to triage cannot be resumed from the app; "
                                "specify it on its kanban board.")
        try:
            with contextlib.closing(self.connect(db_path=path)) as conn:
                unblocked = self.kb.unblock_task(conn, task_id)
        except Exception:
            # Hermes checks its file after committing, and can raise then:
            # the task may well have resumed.
            if self._resumed(path, task_id, revision):
                logger.warning("Held task %s: Hermes raised after unblocking it", ref, exc_info=True)
                return
            raise
        if not unblocked:
            raise HeldTaskError("conflict", "The task is no longer held; it was not resumed.")

    def _resumed(self, path: Path, task_id: str, revision: str) -> bool:
        """Whether the task, read again, left its hold at `revision`: no longer
        blocked, or unblocked since."""
        number = _revision_number(revision)
        try:
            with contextlib.closing(self.read_only(path)) as conn:
                task = self.kb.get_task(conn, task_id)
                if task is None:
                    return False
                if task.status != "blocked":
                    return True
                return number is not None and conn.execute(
                    "SELECT 1 FROM task_events WHERE task_id = ? AND kind = 'unblocked' AND id > ? LIMIT 1",
                    (task_id, number)).fetchone() is not None
        except Exception:
            logger.warning("Cannot read the task again after Hermes failed to unblock it", exc_info=True)
            return False


def for_the_person(held: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """The holds of `held`, asks attached, that are the person's (ADR 0072):
    one Hermes does not wake that agent for, and one its agent handed to them
    with `enclos_ask_person` (an `ask` it made, which carries `asked`),
    settled or not. One Hermes wakes the agent for is the agent's to act on,
    and is left out until it asks: an ask `enclos_person_answered` made up
    for a hold the agent never handed over does not count, so the person
    never gets a card for a hold they never saw. `WOKEN`, `HOLD` and the
    other keys of `_PRIVATE` are never sent."""
    def asked(entry: dict[str, Any]) -> bool:
        ask = entry.get("ask")
        return isinstance(ask, dict) and "asked" in ask

    def reported(entry: dict[str, Any]) -> dict[str, Any]:
        out = {key: value for key, value in entry.items() if key not in _PRIVATE}
        if asked(entry):
            # The ask is the person's decision: `_waits_on` returns before it
            # reads the kind, and the kind is not carried on the entry here.
            out["waits_on"] = _waits_on("", {}, asked=True)
            out["decision_owner"] = "person"
        return out

    return [reported(entry) for entry in held if not entry.get(WOKEN) or asked(entry)]


def _fresh(function: Callable[..., Any], *args: Any) -> Any:
    """`function` in an empty context: none of the gateway's request-local
    state (a delegated child's marker would make Hermes refuse the write)."""
    return contextvars.Context().run(function, *args)


class Manager:
    """Held tasks of one agent's channel. `write` sends a message to the
    connected bridge (False when none is). `board` is Hermes's, found with
    `native()` when not given; None when this Hermes has none."""

    def __init__(self, agent: str, write: Callable[[dict[str, Any]], Awaitable[bool]],
                 board: Any = ..., refresh_seconds: float = REFRESH_SECONDS):
        self.agent = agent
        self.write = write
        self.refresh_seconds = refresh_seconds
        if board is ...:
            try:
                board = native()
            except Unavailable as why:
                logger.warning("Held tasks are off for this Hermes: %s", why)
                board = None
        self.board = board
        # Whether the connected bridge's hello announced `held_tasks`.
        self.bridge_supports = False
        self.decision_snapshots = False
        self.snapshot_limits = False
        self._snapshot_revision = 0
        # The list last sent on this connection, and its message's id.
        self._sent: Optional[list[dict[str, Any]]] = None
        self._sent_id: Optional[str] = None
        self._runner: Optional[asyncio.Task] = None
        self._wake: Optional[asyncio.Event] = None
        # One read or resume at a time, so a list read before a resume is
        # never sent after the list read after it.
        self._lock = asyncio.Lock()
        # When each kind of failure ("read", "asks") was last said at ERROR.
        self._failures_told: dict[str, float] = {}
        # The ids left out of the last list for being past MAX_TASKS.
        self._cut: frozenset[str] = frozenset()
        # By task: each hold of the last list a bridge took (`write` said so,
        # and no `error` refused it since), its `_identity` and the ask it
        # carried (None with none), over every connection of this process.
        # Such a hold stays listed with that ask while it is the same hold
        # (`_judge`): a card the person was given is never withdrawn because
        # its ask can no longer be read, or because the board now reads it
        # otherwise. None until a list was taken. `_lists` holds the lists of
        # this connection a refusal may still name, oldest first, each with
        # its holds; `_shown_before` what was taken before them.
        self._shown: Optional[dict[str, tuple[tuple[Any, Any], Optional[dict[str, Any]]]]] = None
        self._lists: list[tuple[str, dict[str, tuple[tuple[Any, Any], Optional[dict[str, Any]]]]]] = []
        self._shown_before: Optional[dict[str, tuple[tuple[Any, Any], Optional[dict[str, Any]]]]] = None
        # The holds `_shown` names as last recorded with the asks (`SHOWN`),
        # so a restart keeps them listed; None when not recorded by this process.
        self._recorded: Optional[dict[str, tuple[Any, Any]]] = None
        self._unrecorded: Optional[dict[str, tuple[Any, Any]]] = None
        # By task: the hold whose cursor this process saw before its event,
        # and the subscriptions it saw so (`SEEN`, also kept with the asks).
        self._seen: dict[str, tuple[tuple[Any, Any], frozenset[str]]] = {}
        # The holds (`_key`) read when the asks last stopped reading, any of
        # which may carry an ask that cannot be read now; None while they read.
        self._unreadable: Optional[set[tuple[Any, Any, Any]]] = None
        # Resumes in progress, kept so that none is collected early.
        self.tasks: set[asyncio.Task] = set()
        # What the agent wrote for the person on its held tasks (`asks.Asks`,
        # ADR 0073), attached to each list; None sends none.
        self.asks: Any = None

    @property
    def native(self) -> bool:
        """Whether this Hermes has what held tasks need: the plugin's hello says so."""
        return self.board is not None

    @property
    def available(self) -> bool:
        """Whether held tasks are reported and resumed on this connection."""
        return self.board is not None and self.bridge_supports

    def start(self) -> None:
        """After a hello: the whole list at once, then whenever it changes."""
        self.stop()
        if not self.available:
            return
        self._wake = asyncio.Event()
        self._runner = asyncio.create_task(self._run())
        self._runner.add_done_callback(self._ended)

    def stop(self) -> None:
        """The connection ended: nothing more is sent on it."""
        if self._runner is not None:
            self._runner.cancel()
            self._runner = None
        self._wake = None
        self._sent = self._sent_id = None
        self._snapshot_revision = 0
        # No bridge refuses a list of a connection that ended.
        self._lists = []
        self._shown_before = self._shown

    async def close(self) -> None:
        self.stop()
        for task in list(self.tasks):
            task.cancel()

    def poke(self) -> None:
        """Read the board again soon (a board hook, or Hermes's dispatcher ticked). On the loop."""
        if self._wake is not None:
            self._wake.set()

    def refused(self, of: Optional[str], code: Optional[str]) -> None:
        """The bridge refused the message `of`: a list it names was not taken,
        so its holds count as shown only as the lists taken around it do (the
        latest one not refused). When it was the last list, the next read
        sends the list again, unless the bridge could not read it
        (`bad_message`), which the same list would meet again."""
        found = next((i for i, (sent, _) in enumerate(self._lists) if sent == of), None) if of else None
        if found is not None:
            del self._lists[found]
            self._shown = self._lists[-1][1] if self._lists else self._shown_before
        if of is not None and of == self._sent_id and code != "bad_message":
            self._sent = self._sent_id = None

    def track(self, task: asyncio.Task) -> None:
        """Keeps a resume running beside the connection, and logs how it failed."""
        self.tasks.add(task)
        task.add_done_callback(self._finished)

    def _finished(self, task: asyncio.Task) -> None:
        self.tasks.discard(task)
        if not task.cancelled() and task.exception() is not None:
            logger.error("A held task's resume failed", exc_info=task.exception())

    @staticmethod
    def _ended(task: asyncio.Task) -> None:
        if not task.cancelled() and task.exception() is not None:
            logger.error("Held tasks are no longer reported on this connection", exc_info=task.exception())

    async def _run(self) -> None:
        wake = self._wake
        while True:
            try:
                await self.refresh()
            except Exception:
                # Whatever failed, the next reading may not: said once, then
                # every RETELL_SECONDS while it goes on.
                self._failed("Held tasks could not be read and sent")
            try:
                await asyncio.wait_for(wake.wait(), self.refresh_seconds)
            except asyncio.TimeoutError:
                pass
            wake.clear()

    def _failed(self, text: str, kind: str = "read") -> None:
        """Logs the failure being handled: at ERROR once, then every
        RETELL_SECONDS while that kind of failure goes on."""
        now = time.monotonic()
        told = self._failures_told.get(kind)
        if told is None or now - told >= RETELL_SECONDS:
            self._failures_told[kind] = now
            logger.exception(text)
        else:
            logger.debug(text, exc_info=True)

    async def refresh(self, force: bool = False) -> None:
        """Reads the board and sends the list when it differs from the last
        one sent on this connection (or always, `force`)."""
        async with self._lock:
            await self._refresh(force)

    async def _refresh(self, force: bool) -> None:
        if not self.available:
            return
        read_at = time.time()
        try:
            held = await asyncio.to_thread(_fresh, self.board.read, self.agent)
        except Exception:
            # The last list stands: one without a board's tasks would
            # release their cards.
            self._failed("Cannot list the kanban boards for held tasks")
            return
        self._failures_told.pop("read", None)
        # Whether every board was read now: from the reading itself where it
        # says, so a tool's reading at the same time cannot answer for it.
        current = getattr(held, "current", None)
        if current is None:
            current = getattr(self.board, "current", None)
        unreadable = False
        if self.asks is not None:
            # A refusal since the last reading may have changed what was shown.
            await self._record()
            try:
                if current is False:
                    # A board read as last read lacks the holds since: their
                    # asks are kept, not forgotten, until it reads again.
                    held = await asyncio.to_thread(self.asks.attach, held, read_at, prune=False)
                else:
                    held = await asyncio.to_thread(self.asks.attach, held, read_at)
            except Exception:
                # Nothing is written to the asks while they do not read
                # (`asks.Asks._read` raises first), so no ask is added to them
                # either: only a hold read now may carry one that cannot be read.
                self._failed("The held tasks' asks could not be read; they are left as they are", "asks")
                unreadable = True
                if self._unreadable is None:
                    self._unreadable = {_key(entry) for entry in held}
            else:
                self._unreadable = None
                self._failures_told.pop("asks", None)
        identities = {entry["task"]: _identity(entry) for entry in held}
        held = for_the_person(self._judge(held, unreadable))
        if unreadable:
            if self._shown is None and all((entry["task"], *identities[entry["task"]]) in self._unreadable
                                           for entry in held):
                # Nothing this process sent was taken, and every hold may have
                # a card whose ask cannot be read: the last list stands (ADR
                # 0080: an unreadable source leaves last-known cards stale),
                # since one without the asks would withdraw them, and their
                # return would read as new questions. A hold begun since
                # cannot have an ask yet: once one is to be listed, the list
                # goes, every hold in it, without the asks this process
                # cannot recall (`_judge`).
                return
        if self.decision_snapshots and not current:
            # An incomplete snapshot must not authoritatively release a card.
            return
        if self.decision_snapshots and len(held) > MAX_TASKS and not self.snapshot_limits:
            return
        if self.decision_snapshots:
            priority = {"person": 0, "unknown": 1, "team": 2}
            held.sort(key=lambda entry: priority.get(entry.get("decision_owner"), 1))
        listed = held[:MAX_TASKS]
        cut = frozenset(entry["task"] for entry in held[MAX_TASKS:])
        if cut and cut != self._cut and self.decision_snapshots:
            logger.warning("%d tasks are held; the app projection is limited to %d", len(held), MAX_TASKS)
        elif cut and cut != self._cut:
            logger.warning("%d tasks are held; the app is sent the newest %d, and the older ones read there as "
                           "no longer held: %s", len(held), MAX_TASKS, ", ".join(sorted(cut)))
        self._cut = cut
        if not self.decision_snapshots:
            listed = [{k: v for k, v in entry.items() if k != "decision_owner"} for entry in listed]
        if not self.decision_snapshots and not force and listed == self._sent:
            return
        if self.decision_snapshots:
            self._snapshot_revision += 1
            message = protocol.held_task_snapshot(self._snapshot_revision, int(read_at), listed, truncated=bool(cut))
        else:
            message = protocol.held_tasks(listed)
        reason = protocol.unsendable(message)
        if reason:
            logger.warning("The held tasks cannot be sent: %s", reason)
            return
        if await self.write(message):
            self._sent, self._sent_id = listed, message["id"]
            self._shown = {entry["task"]: (identities[entry["task"]], entry.get("ask")) for entry in listed}
            self._lists.append((message["id"], self._shown))
            if len(self._lists) > _REFUSABLE:
                self._shown_before = self._lists.pop(0)[1]
            await self._record()

    async def _record(self) -> None:
        """Records the holds of `_shown` with the asks (`asks.Asks.record`),
        so a restart keeps them listed: once, and again when they change (a
        newer list, or a refusal). Nothing is recorded before this process
        had a list taken, so a record of an earlier one stands until then;
        one that cannot be written is tried again at the next reading."""
        if self.asks is None or not callable(getattr(self.asks, "record", None)):
            return
        if self._shown is None and self._recorded is None:
            return
        wanted = {task: identity for task, (identity, _) in (self._shown or {}).items()}
        if wanted == self._recorded:
            return
        try:
            await asyncio.to_thread(self.asks.record, wanted)
        except Exception as error:
            # Said once for each record wanted, not at every reading.
            if wanted != self._unrecorded:
                self._unrecorded = wanted
                logger.warning("The held tasks sent cannot be recorded for a restart (%s)", error)
            return
        self._recorded = wanted
        self._unrecorded = None

    def _judge(self, held: list[dict[str, Any]], unreadable: bool = False) -> list[dict[str, Any]]:
        """`held`, each hold left with the agent (`WOKEN`) or not, as far as
        this process can show it:
        - one a subscription will wake the agent for (its cursor before the
          hold's event, `Board.read`) is, and that subscription is remembered
          for the hold (`_seen`, and `SEEN` with the asks across a restart);
        - one a remembered subscription woke the agent for is, while that
          subscription stands: its cursor past the event says Hermes
          delivered it. Without such a memory, a cursor past the event cannot
          be told from one made after the hold, and the hold is the person's;
        - one a list the bridge took carried (`_shown`, or `SHOWN` with the
          asks) is not, while it is the same hold, with the ask it was sent
          with when none is attached now: an ask is forgotten only once its
          hold ends or another begins, so one missing from a hold still the
          same was lost (its file removed or replaced), not withdrawn;
        - with the asks unreadable (`unreadable`), one read when they stopped
          reading, which this process cannot recall, may have been handed to
          the person: its ownership is unknown, and it stays visible (ADR 0080)."""
        judged = []
        for entry in held:
            entry = dict(entry)
            task, identity = entry["task"], _identity(entry)
            wakers = entry.get(WAKERS) or {}
            covering = frozenset(name for name, covers in wakers.items() if covers)
            kept = self._seen.get(task)
            seen = (kept[1] if kept is not None and kept[0] == identity else frozenset()) | frozenset(
                name for name in entry.get(SEEN) or () if isinstance(name, str)) | covering
            if seen:
                self._seen[task] = (identity, seen)
            woken = bool(covering) or not seen.isdisjoint(wakers)
            shown = self._shown.get(task) if self._shown else None
            shown = shown if shown is not None and shown[0] == identity else None
            if shown is not None or entry.get(SHOWN) is True:
                woken = False
                if "ask" not in entry and shown is not None and shown[1] is not None:
                    entry["ask"] = shown[1]
            elif unreadable and _key(entry) in (self._unreadable or ()):
                woken = False
                entry["decision_owner"] = "unknown"
            entry.pop(WOKEN, None)
            if woken:
                entry[WOKEN] = True
            judged.append(entry)
        now = {entry["task"]: _identity(entry) for entry in held}
        self._seen = {task: kept for task, kept in self._seen.items() if now.get(task) == kept[0]}
        return judged

    async def resume(self, message: dict[str, Any]) -> None:
        """The bridge's `held_task.resume`: Hermes's unblock, then the answer
        and a fresh list."""
        of, ref = message["id"], message["task"]
        if not self.available:
            await self.write(protocol.error("unsupported", "This agent does not report held tasks.", of))
            return
        async with self._lock:
            logger.info("Held task %s: resume asked by %s from device %s", ref, message["person"], message["device"])
            try:
                await asyncio.to_thread(_fresh, self.board.resume, self.agent, ref, message["revision"])
            except HeldTaskError as error:
                logger.info("Held task %s was not resumed (%s): %s", ref, error.code, error)
                answer = protocol.error(error.code, str(error), of)
            except Exception:
                logger.exception("Held task %s: Hermes failed to unblock it", ref)
                answer = protocol.error("internal", "The runtime could not resume the task.", of)
            else:
                logger.info("Held task %s was resumed", ref)
                answer = protocol.held_task_resumed(of)
            if not await self.write(answer):
                logger.warning("Held task %s: the answer to the resume could not be sent (%s); the bridge "
                               "reads its outcome from the next list", ref, answer["type"])
            await self._refresh(force=True)
