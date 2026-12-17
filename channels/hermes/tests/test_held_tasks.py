"""Held tasks (ADR 0066): what the plugin reads from Hermes's kanban board,
what it sends the bridge, and how it resumes a task.

Most tests use a stand-in for the parts of Hermes's `kanban_db` the plugin
calls, over SQLite files, so they run without Hermes. `NativeHermesHeldTasks`
runs against a real Hermes checkout, on a board in a temporary home:

ENCLOS_HERMES_SOURCE=/path/to/hermes-agent python3 -m unittest discover -s channels/hermes/tests
"""

import asyncio
import contextlib
import dataclasses
import json
import logging
import os
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from types import SimpleNamespace
from pathlib import Path
from typing import Optional
from unittest.mock import AsyncMock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from enclos import asks, held_tasks, protocol  # noqa: E402


@dataclasses.dataclass
class Task:
    id: str
    title: str
    assignee: Optional[str]
    status: str
    created_by: Optional[str]
    created_at: Optional[int]
    last_failure_error: Optional[str] = None


# As Hermes writes its own SCHEMA_SQL: one column a line.
SCHEMA = """
CREATE TABLE IF NOT EXISTS tasks (
    id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    assignee TEXT,
    status TEXT NOT NULL,
    created_by TEXT,
    created_at INTEGER,
    last_failure_error TEXT
);

CREATE TABLE IF NOT EXISTS task_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    task_id    TEXT NOT NULL,
    run_id     INTEGER,
    kind       TEXT NOT NULL,
    payload    TEXT,
    created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS kanban_notify_subs (
    task_id       TEXT NOT NULL,
    platform      TEXT NOT NULL,
    chat_id       TEXT NOT NULL,
    thread_id     TEXT NOT NULL DEFAULT '',
    user_id       TEXT,
    user_id_alt   TEXT,
    chat_type     TEXT,
    notifier_profile TEXT,
    delivery_mode TEXT NOT NULL DEFAULT 'notify',
    delivery_metadata TEXT,
    created_at    INTEGER NOT NULL,
    last_event_id INTEGER NOT NULL DEFAULT 0,
    last_ping_event_id INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (task_id, platform, chat_id, thread_id)
);
"""


class FakeKanban:
    """What the plugin uses of Hermes's `hermes_cli.kanban_db`, over SQLite."""

    DEFAULT_BOARD = "default"
    SCHEMA_SQL = SCHEMA
    Task = Task
    # A Hermes with triage says so; one that does not say is read as having none.
    VALID_STATUSES = frozenset({"triage", "todo", "ready", "running", "blocked", "review", "done", "archived"})

    def __init__(self, root: Path):
        self.root = root
        self.dbs: dict[str, Path] = {}
        # The databases Hermes's writer (`connect`) opened.
        self.opened: list[Path] = []
        self.unblock_result: Optional[bool] = None
        self.unblock_error: Optional[Exception] = None
        # The fields each specify_triage_task was given.
        self.specified: list[dict] = []
        self.raise_after_commit = False
        self.listing_error: Optional[Exception] = None
        self.add_board("default", root / "kanban.db")

    # Hermes's functions

    def list_boards(self, *, include_archived=True):
        if self.listing_error:
            raise self.listing_error
        return [{"slug": slug, "db_path": str(path)} for slug, path in self.dbs.items()]

    def kanban_db_path(self, board=None):
        return self.dbs[board or self.DEFAULT_BOARD]

    def pin_first_board_resolution(self):
        return contextlib.nullcontext()

    def list_tasks(self, conn, *, status=None):
        rows = conn.execute("SELECT * FROM tasks WHERE status = ?", (status,)).fetchall()
        return [Task(**dict(row)) for row in rows]

    def get_task(self, conn, task_id):
        row = conn.execute("SELECT * FROM tasks WHERE id = ?", (task_id,)).fetchone()
        return Task(**dict(row)) if row else None

    def unblock_task(self, conn, task_id):
        if self.unblock_error:
            raise self.unblock_error
        if self.unblock_result is not None:
            return self.unblock_result
        with conn:
            changed = conn.execute("UPDATE tasks SET status = 'ready', last_failure_error = NULL "
                                   "WHERE id = ? AND status = 'blocked'", (task_id,)).rowcount
            if changed:
                self._event(conn, task_id, "unblocked", None)
        if self.raise_after_commit:
            # As Hermes's write_txn checks the file after its COMMIT.
            raise RuntimeError("the database file shrank after commit")
        return changed == 1

    def specify_triage_task(self, conn, task_id, **fields):
        self.specified.append(fields)
        if self.unblock_error:
            raise self.unblock_error
        if self.unblock_result is not None:
            return self.unblock_result
        with conn:
            changed = conn.execute("UPDATE tasks SET status = 'todo' WHERE id = ? AND status = 'triage'",
                                   (task_id,)).rowcount
            if changed:
                self._event(conn, task_id, "specified", None)
        if self.raise_after_commit:
            # As Hermes's recompute_ready, in its own transaction after the specify's.
            raise RuntimeError("database is locked")
        return changed == 1

    def connect(self, db_path):
        self.opened.append(Path(db_path))
        conn = sqlite3.connect(str(db_path))
        conn.row_factory = sqlite3.Row
        return conn

    # The test's own

    def add_board(self, slug, path=None):
        path = path or self.root / "boards" / slug / "kanban.db"
        path.parent.mkdir(parents=True, exist_ok=True)
        with contextlib.closing(sqlite3.connect(path)) as conn:
            conn.executescript(SCHEMA)
        self.dbs[slug] = path

    def db(self, board="default"):
        conn = sqlite3.connect(self.dbs[board])
        conn.row_factory = sqlite3.Row
        return contextlib.closing(conn)

    @staticmethod
    def _event(conn, task_id, kind, payload, at=None):
        conn.execute("INSERT INTO task_events (task_id, kind, payload, created_at) VALUES (?, ?, ?, ?)",
                     (task_id, kind, payload if isinstance(payload, str) else
                      json.dumps(payload) if payload is not None else None, at or int(time.time())))

    def create(self, task_id, title="Write the weekly report", created_by="main", assignee=None,
               status="ready", board="default", at=1_000, payload=None):
        """As Hermes's `create_task`, whose `created` event names the assignee
        (`payload` stands for an older Hermes's)."""
        with self.db(board) as conn, conn:
            conn.execute("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, NULL)",
                         (task_id, title, assignee, status, created_by, at))
            self._event(conn, task_id, "created",
                        {"assignee": assignee, "status": status} if payload is None else payload, at)

    def assign(self, task_id, profile, at=None, board="default"):
        """As Hermes's `assign_task`: the assignee changes, with its event; the status does not."""
        with self.db(board) as conn, conn:
            before = conn.execute("SELECT assignee FROM tasks WHERE id = ?", (task_id,)).fetchone()[0]
            conn.execute("UPDATE tasks SET assignee = ? WHERE id = ?", (profile, task_id))
            self._event(conn, task_id, "assigned", {"assignee": profile, "from": before}, at)

    def create_blocked(self, task_id, title="Needs you: build the safer safeguards?", created_by="main",
                       assignee="main", at=1_000, board="default", blocked=None):
        """As Hermes's `create_task(initial_status="blocked")`: its `created`
        event, then, in the same transaction, the one `blocked` event Hermes
        writes with who blocked (`blocked` stands for another payload)."""
        with self.db(board) as conn, conn:
            conn.execute("INSERT INTO tasks VALUES (?, ?, ?, 'blocked', ?, ?, NULL)",
                         (task_id, title, assignee, created_by, at))
            self._event(conn, task_id, "created", {"assignee": assignee, "status": "blocked", "parents": []}, at)
            self._event(conn, task_id, "blocked", {"reason": "initial_status", "status": "blocked",
                                                   "actor": created_by or "user"} if blocked is None else blocked, at)

    def block(self, task_id, reason=None, kind=None, at=2_000, board="default"):
        """As Hermes's `block_task` on a ready task, whoever calls it: the
        event names no actor."""
        self.hold(task_id, payload={"reason": reason, "kind": kind, "recurrences": 1, "source_status": "ready"},
                  at=at, board=board)

    def event(self, task_id, kind, payload, at=None, board="default"):
        """Any event, as written: `payload` a dict, raw text, or None."""
        with self.db(board) as conn, conn:
            self._event(conn, task_id, kind, payload, at)

    def hold(self, task_id, kind="blocked", payload=None, at=2_000, board="default", error=None):
        with self.db(board) as conn, conn:
            conn.execute("UPDATE tasks SET status = 'blocked', last_failure_error = ? WHERE id = ?", (error, task_id))
            self._event(conn, task_id, kind, payload or {}, at)

    def loop(self, task_id, payload=None, at=2_000, board="default"):
        """As Hermes's loop breaker: to `triage`, with its event."""
        self.move(task_id, "triage", "block_loop_detected",
                  {"reason": "Which client?", "kind": "needs_input", "recurrences": 2, "limit": 2}
                  if payload is None else payload, at, board)

    def move(self, task_id, status, kind, payload=None, at=None, board="default"):
        with self.db(board) as conn, conn:
            conn.execute("UPDATE tasks SET status = ? WHERE id = ?", (status, task_id))
            if kind:
                self._event(conn, task_id, kind, payload, at)

    def comment(self, task_id, board="default"):
        with self.db(board) as conn, conn:
            self._event(conn, task_id, "commented", {"author": "someone"})

    def subscribe(self, task_id, profile="main", mode="notify+wake", chat_id="chat-1", board="default",
                  late=False, at=None, cursor=0):
        """As Hermes subscribes a chat to a task, the one asking for it. By
        default one made before the task's holds (its cursor, 0, before every
        event), as Hermes's kanban tool makes it with the task; `late`, one
        made as Hermes's `add_notify_sub` makes it now, after the events
        already written: its cursor at the task's latest event and, unless
        `at` says, made in that event's second."""
        with self.db(board) as conn, conn:
            if late:
                cursor, latest_at = conn.execute(
                    "SELECT COALESCE(MAX(id), 0), MAX(created_at) FROM task_events WHERE task_id = ?",
                    (task_id,)).fetchone()
                at = latest_at if at is None else at
            conn.execute("INSERT INTO kanban_notify_subs (task_id, platform, chat_id, notifier_profile, "
                         "delivery_mode, created_at, last_event_id) VALUES (?, 'enclos', ?, ?, ?, ?, ?)",
                         (task_id, chat_id, profile, mode, int(time.time()) if at is None else at, cursor))

    def delivered(self, task_id, board="default"):
        """As Hermes's notifier advances a subscription's cursor past the
        events it delivered."""
        with self.db(board) as conn, conn:
            conn.execute("UPDATE kanban_notify_subs SET last_event_id = "
                         "(SELECT MAX(id) FROM task_events WHERE task_id = ?) WHERE task_id = ?", (task_id, task_id))

    def unsubscribe_all(self, board="default"):
        with self.db(board) as conn, conn:
            conn.execute("DELETE FROM kanban_notify_subs")

    def status(self, task_id, board="default"):
        with self.db(board) as conn:
            return conn.execute("SELECT status FROM tasks WHERE id = ?", (task_id,)).fetchone()[0]


class FakeBoardCase(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.kb = FakeKanban(Path(self.temporary.name))
        self.board = held_tasks.Board(self.kb, self.kb.connect)

    def revision(self, task_id, board="default"):
        with self.kb.db(board) as conn:
            return "e:%d" % conn.execute("SELECT MAX(id) FROM task_events WHERE task_id = ?", (task_id,)).fetchone()[0]


def fake_hermes(**changes):
    """`hermes_cli`'s kanban modules for `sys.modules`, from a FakeKanban, with `changes`."""
    kb = types.ModuleType("hermes_cli.kanban_db")
    fake = FakeKanban(Path(tempfile.mkdtemp()))
    for name in ("list_tasks", "get_task", "unblock_task", "list_boards", "pin_first_board_resolution",
                 "kanban_db_path"):
        setattr(kb, name, getattr(fake, name))
    kb.DEFAULT_BOARD, kb.SCHEMA_SQL, kb.Task = "default", SCHEMA, Task
    for name, value in changes.items():
        setattr(kb, name, value)
    connect = types.ModuleType("hermes_cli.kanban_db_connect")
    connect.connect = fake.connect
    package = types.ModuleType("hermes_cli")
    package.kanban_db, package.kanban_db_connect = kb, connect
    return {"hermes_cli": package, "hermes_cli.kanban_db": kb, "hermes_cli.kanban_db_connect": connect}


class StatusesHidden:
    """A facade over a `kanban_db` (`kb`, the stand-in or a real Hermes's)
    that, once `hidden`, no longer says it has triage: `VALID_STATUSES` is
    missing (or `statuses`, such as `()`), and `list_tasks` refuses `triage`
    as a Hermes without it would. Not a historical Hermes release: every
    other name is `kb`'s own."""

    MISSING = object()

    def __init__(self, kb, statuses=MISSING):
        self._kb, self._statuses = kb, statuses
        self.hidden = False
        # The statuses listed, and those refused, in order.
        self.asked, self.refused = [], []

    def __getattr__(self, name):
        if name == "VALID_STATUSES" and self.__dict__["hidden"]:
            if self.__dict__["_statuses"] is StatusesHidden.MISSING:
                raise AttributeError(name)
            return self.__dict__["_statuses"]
        return getattr(self.__dict__["_kb"], name)

    def list_tasks(self, conn, *, status=None, **rest):
        self.asked.append(status)
        if self.hidden and status == "triage":
            self.refused.append(status)
            raise ValueError("status must be one of the statuses this Hermes has")
        return self._kb.list_tasks(conn, status=status, **rest)


class Availability(unittest.TestCase):
    def test_without_hermes_there_is_no_board_and_the_hello_says_nothing(self):
        hidden = {"hermes_cli": None, "hermes_cli.kanban_db": None, "hermes_cli.kanban_db_connect": None}
        with patch.dict(sys.modules, hidden):
            with self.assertRaises(held_tasks.Unavailable):
                held_tasks.native()
            with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
                manager = held_tasks.Manager("main", None)
        self.assertIn("Held tasks are off", logs.output[0])
        manager.bridge_supports = True
        self.assertFalse(manager.native)
        self.assertFalse(manager.available)

    def test_a_hermes_with_what_it_needs_has_a_board(self):
        with patch.dict(sys.modules, fake_hermes()):
            self.assertIsInstance(held_tasks.native(), held_tasks.Board)

    def test_a_hermes_missing_a_part_says_which(self):
        @dataclasses.dataclass
        class OldTask:
            id: str
            title: str

        without_payload = SCHEMA.replace("    payload    TEXT,\n", "")
        for changes, said in (({"unblock_task": None}, "unblock_task"),
                              ({"list_tasks": None, "get_task": None}, "list_tasks, get_task"),
                              ({"kanban_db_path": None}, "kanban_db_path"),
                              ({"SCHEMA_SQL": "CREATE TABLE tasks (id TEXT)"}, "task_events"),
                              ({"SCHEMA_SQL": "-- task_events is in a comment only"}, "task_events"),
                              ({"SCHEMA_SQL": without_payload}, "payload"),
                              ({"Task": OldTask}, "created_by")):
            with self.subTest(said), patch.dict(sys.modules, fake_hermes(**changes)):
                with self.assertRaises(held_tasks.Unavailable) as raised:
                    held_tasks.native()
                self.assertIn(said, str(raised.exception))


class Reading(FakeBoardCase):
    def test_only_blocked_tasks_this_agent_created(self):
        self.kb.create("t_mine")
        self.kb.hold("t_mine", payload={"reason": "Which client is it for?", "kind": "needs_input"}, at=5_000)
        self.kb.create("t_running")
        self.kb.create("t_theirs", created_by="research")
        self.kb.hold("t_theirs", payload={"reason": "Theirs"})
        self.assertEqual(self.board.read("main"), [{
            "task": "t_mine", "title": "Write the weekly report", "reason": "Which client is it for?",
            "since": 5_000, "revision": self.revision("t_mine"), "resume": held_tasks.RESUME, "resumable": True,
            "waits_on": "person", "decision_owner": "unknown",
            # Never sent: the id of its hold's event, that no other hold of
            # the task began or ended in its second, and the subscriptions
            # that wake this agent for the task (none).
            held_tasks.HOLD: 2, held_tasks.ALONE: True, held_tasks.WAKERS: {},
        }])
        self.assertEqual([t["task"] for t in self.board.read("research")], ["t_theirs"])

    def test_the_board_is_read_read_only_never_through_hermes_s_writer(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        before = self.kb.dbs["default"].read_bytes()
        self.assertEqual(len(self.board.read("main")), 1)
        self.assertEqual(self.kb.opened, [])
        self.assertEqual(self.kb.dbs["default"].read_bytes(), before)
        self.board.resume("main", "t_1", self.revision("t_1"))
        self.assertEqual(self.kb.opened, [self.kb.dbs["default"]])

    def test_a_task_that_gave_up_says_after_how_many_failures_and_the_last_error(self):
        self.kb.create("t_a1b2", assignee="writer")
        self.kb.hold("t_a1b2", "gave_up", {"failures": 3, "error": "rate limited"}, at=1_763_164_800,
                     error="rate limited by the provider")
        expected = json.loads((Path(__file__).resolve().parents[3] / "crates" / "enclos-protocol" / "tests"
                               / "fixtures" / "plugin" / "from_plugin_held_tasks.json").read_text())["tasks"][0]
        expected["revision"] = self.revision("t_a1b2")
        expected["decision_owner"] = "team"
        expected.update({held_tasks.HOLD: 2, held_tasks.ALONE: True, held_tasks.WAKERS: {}})
        self.assertEqual(self.board.read("main"), [expected])

    def test_the_gave_up_event_s_error_stands_in_for_a_cleared_one_and_one_failure_is_singular(self):
        self.kb.create("t_1")
        self.kb.hold("t_1", "gave_up", {"failures": 1, "error": "the worker crashed"})
        [task] = self.board.read("main")
        self.assertEqual((task["reason"], task["last_error"]), ("Gave up after 1 consecutive failure.",
                                                                "the worker crashed"))

    def test_a_block_with_no_reason_says_its_kind_and_one_with_neither_says_nothing(self):
        self.kb.create("t_kind")
        self.kb.hold("t_kind", payload={"reason": None, "kind": "needs_input"}, at=3_000)
        self.kb.create("t_bare")
        self.kb.hold("t_bare", payload={}, at=2_000)
        self.assertEqual([(t["task"], t["reason"]) for t in self.board.read("main")],
                         [("t_kind", "Needs input."), ("t_bare", "")])

    def test_a_task_created_blocked_is_held_since_it_was_created_with_no_reason(self):
        self.kb.create("t_parked", status="blocked", at=4_000)
        [task] = self.board.read("main")
        self.assertEqual((task["reason"], task["since"]), ("", 4_000))

    def test_an_older_block_does_not_explain_a_later_hold(self):
        self.kb.create("t_again")
        self.kb.hold("t_again", payload={"reason": "Old reason"}, at=2_000)
        with self.kb.db() as conn, conn:
            self.kb._event(conn, "t_again", "unblocked", None, 3_000)
        [task] = self.board.read("main")
        self.assertEqual((task["reason"], task["since"]), ("", 3_000))

    def test_an_event_time_the_wire_cannot_carry_gives_way_to_the_creation_time_said_once(self):
        with self.kb.db() as conn, conn:
            conn.execute("INSERT INTO tasks VALUES ('t_far', 'Far', NULL, 'blocked', 'main', 1500, NULL)")
            conn.execute("INSERT INTO task_events (task_id, kind, payload, created_at) "
                         "VALUES ('t_far', 'blocked', '{}', '1e20')")
            conn.execute("INSERT INTO tasks VALUES ('t_before', 'Before', NULL, 'blocked', 'main', -5, NULL)")
            conn.execute("INSERT INTO task_events (task_id, kind, payload, created_at) "
                         "VALUES ('t_before', 'blocked', '{}', -7)")
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            found = {t["task"]: t["since"] for t in self.board.read("main")}
        self.assertEqual(found, {"t_far": 1500, "t_before": 0})
        self.assertEqual(len(logs.output), 2)
        with self.assertNoLogs("enclos.held_tasks", "WARNING"):
            self.board.read("main")

    def test_text_the_sandbox_wrote_with_a_lone_surrogate_still_encodes(self):
        self.kb.create("t_1", assignee="writer")
        self.kb.hold("t_1", "gave_up", '{"failures": 2, "error": "bad \\ud800 byte"}')
        self.kb.create("t_2")
        self.kb.hold("t_2", payload='{"reason": "why \\udfff not"}', at=3_000)
        tasks = self.board.read("main")
        line = protocol.encode_line(protocol.held_tasks(tasks))
        self.assertIn("why", tasks[0]["reason"])
        self.assertNotIn("\udfff", tasks[0]["reason"])
        self.assertEqual(tasks[1]["last_error"].count("�") > 0, True)
        self.assertTrue(line.endswith(b"\n"))

    def test_the_assignee_is_named_only_when_another_agent_does_the_work(self):
        self.kb.create("t_self", assignee="main")
        self.kb.hold("t_self")
        self.kb.create("t_other", assignee="writer")
        self.kb.hold("t_other", at=1_500)
        tasks = {t["task"]: t for t in self.board.read("main")}
        self.assertNotIn("assignee", tasks["t_self"])
        self.assertEqual(tasks["t_other"]["assignee"], "writer")

    def test_every_held_task_newest_first(self):
        for n in range(40):
            self.kb.create(f"t_{n:02}")
            self.kb.hold(f"t_{n:02}", at=10_000 + n)
        self.assertEqual([t["task"] for t in self.board.read("main")], [f"t_{n:02}" for n in range(39, -1, -1)])

    def test_the_revision_is_the_task_s_latest_event_so_a_comment_moves_it(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        before = self.board.read("main")[0]["revision"]
        self.kb.comment("t_1")
        after = self.board.read("main")[0]["revision"]
        self.assertNotEqual(before, after)
        self.assertEqual(after, self.revision("t_1"))

    def test_long_fields_are_cut_to_the_bridge_s_bounds_and_the_title_is_one_line(self):
        self.kb.create("t_long", title="Line one\nline two " + "x" * 300, assignee="w" * 100)
        self.kb.hold("t_long", payload={"reason": "r" * 2_000}, error="e" * 3_000)
        [task] = self.board.read("main")
        self.assertTrue(task["title"].startswith("Line one line two x"))
        self.assertEqual([len(task[k]) for k in ("title", "reason", "last_error", "assignee")],
                         [200, 1_000, 2_000, 64])

    def test_an_id_the_wire_cannot_carry_is_left_out_and_said_once(self):
        for bad in ("t_\x07bell", "t_" + "x" * 200, "t_​hidden", "ops/t_1"):
            self.kb.create(bad)
            self.kb.hold(bad)
        self.kb.create("t_good")
        self.kb.hold("t_good")
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            self.assertEqual([t["task"] for t in self.board.read("main")], ["t_good"])
        self.assertEqual(len(logs.output), 4)
        with self.assertNoLogs("enclos.held_tasks", "WARNING"):
            self.board.read("main")

    def test_every_live_board_is_read_and_another_board_s_task_is_named_with_it(self):
        self.kb.add_board("ops")
        self.kb.create("t_1", board="ops")
        self.kb.hold("t_1", board="ops", at=3_000)
        self.kb.create("t_1")
        self.kb.hold("t_1", at=2_000)
        self.assertEqual([t["task"] for t in self.board.read("main")], ["ops/t_1", "t_1"])

    def test_a_board_pinned_to_the_same_database_is_read_once(self):
        self.kb.dbs["ops"] = self.kb.dbs["default"]
        self.kb.create("t_1")
        self.kb.hold("t_1")
        self.assertEqual([t["task"] for t in self.board.read("main")], ["t_1"])

    def test_a_task_two_boards_would_name_alike_is_listed_once(self):
        copy = Path(self.temporary.name) / "copy.db"
        self.kb.create("t_1")
        self.kb.hold("t_1")
        copy.write_bytes(self.kb.dbs["default"].read_bytes())
        listing = self.kb.list_boards
        self.kb.list_boards = lambda **_: [*listing(), {"slug": "default", "db_path": str(copy)}]
        self.assertEqual([t["task"] for t in self.board.read("main")], ["t_1"])

    def test_a_board_without_a_database_is_neither_read_nor_created(self):
        missing = Path(self.temporary.name) / "boards" / "new" / "kanban.db"
        self.kb.dbs["new"] = missing
        self.assertEqual(self.board.read("main"), [])
        self.assertFalse(missing.exists())

    def test_a_board_that_cannot_be_read_stands_as_last_read_and_the_others_are_reported(self):
        self.kb.add_board("ops")
        self.kb.create("t_ops", board="ops")
        self.kb.hold("t_ops", board="ops", at=3_000)
        self.kb.create("t_1")
        self.kb.hold("t_1")
        self.assertEqual([t["task"] for t in self.board.read("main")], ["ops/t_ops", "t_1"])
        good = self.kb.dbs["ops"].read_bytes()
        self.kb.dbs["ops"].write_bytes(b"not a database" * 100)
        self.kb.create("t_2")
        self.kb.hold("t_2", at=4_000)
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            self.assertEqual([t["task"] for t in self.board.read("main")], ["t_2", "ops/t_ops", "t_1"])
        self.assertIn("ops", logs.output[0])
        # Said again only after a while
        with self.assertNoLogs("enclos.held_tasks", "WARNING"):
            self.board.read("main")
        with patch.object(held_tasks, "RETELL_SECONDS", 0), self.assertLogs("enclos.held_tasks", "WARNING"):
            self.board.read("main")
        self.kb.dbs["ops"].write_bytes(good)
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            self.board.read("main")
        self.assertIn("reads again", logs.output[0])

    def test_an_unreadable_board_only_returns_the_reading_profiles_cached_holds(self):
        self.kb.create("t_main", created_by="main")
        self.kb.hold("t_main")
        fresh = self.board.read("main")
        self.assertTrue(fresh.current)
        self.assertEqual([task["task"] for task in fresh], ["t_main"])

        self.kb.dbs["default"].write_bytes(b"not a database" * 100)
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            other = self.board.read("research")
        self.assertFalse(other.current)
        self.assertEqual(other, [])
        self.assertEqual(other.cached, frozenset())

        original = self.board.read("main")
        self.assertFalse(original.current)
        self.assertEqual(original, fresh)
        self.assertEqual(original.cached, frozenset({"t_main"}))

    def test_boards_that_cannot_be_listed_raise(self):
        self.kb.listing_error = RuntimeError("no root")
        with self.assertRaises(RuntimeError):
            self.board.read("main")

    def test_waits_on_needs_input_without_and_with_ask(self):
        self.kb.create("t_plain")
        self.kb.hold("t_plain", payload={"reason": "Which client?", "kind": "needs_input"}, at=2_000)
        self.kb.create("t_asked")
        self.kb.hold("t_asked", payload={"reason": "Pick one", "kind": "needs_input"}, at=3_000)
        entries = self.board.read("main")
        store = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        store.put("t_asked", 3_000, {"decision": "Proceed?", "blocked": "Waiting", "choices": ["Yes", "No"]})
        attached = {entry["task"]: entry for entry in held_tasks.for_the_person(store.attach(entries, 4_000))}
        self.assertEqual(attached["t_plain"]["waits_on"], "person")
        self.assertEqual(attached["t_asked"]["waits_on"], "person")
        self.assertIn("ask", attached["t_asked"])

    def test_waits_on_team_kinds_with_ask_read_person(self):
        for kind in ("transient", "capability", "dependency"):
            with self.subTest(kind=kind):
                task_id = f"t_{kind}_asked"
                self.kb.create(task_id)
                self.kb.hold(task_id, payload={"reason": f"Blocked on {kind}", "kind": kind}, at=3_000)
                entries = self.board.read("main")
                before = {entry["task"]: entry for entry in entries}[task_id]
                self.assertEqual(before["waits_on"], "team")
                store = asks.Asks(str(Path(self.temporary.name) / f"{kind}.held-asks.json"))
                store.put(task_id, 3_000, {"decision": "Retry now?", "blocked": "Waiting", "choices": ["Yes", "No"]})
                after = {entry["task"]: entry for entry in held_tasks.for_the_person(store.attach(entries, 4_000))}[task_id]
                self.assertEqual(after["waits_on"], "person")
                self.assertIn("ask", after)

    def test_waits_on_an_ask_wins_before_the_kind_is_read(self):
        # `for_the_person` admits an entry because of its ask and passes no
        # kind with it, so what reaches the app cannot tell that shortcut from
        # the "no bound event" one: pin the order where a kind is known, so a
        # caller that later passes one keeps the ask the person's.
        for kind in ("transient", "capability", "dependency"):
            with self.subTest(kind=kind):
                self.assertEqual(held_tasks._waits_on("blocked", {"kind": kind}, asked=True), "person")
                self.assertEqual(held_tasks._waits_on("blocked", {"kind": kind}), "team")
        self.assertEqual(held_tasks._waits_on("blocked", {"kind": "needs_input"}, asked=True), "person")
        self.assertEqual(held_tasks._waits_on("gave_up", {}, asked=True), "person")

    def test_waits_on_gave_up_with_ask_stays_person(self):
        self.kb.create("t_gu_asked")
        self.kb.hold("t_gu_asked", "gave_up", {"failures": 3, "error": "boom"}, at=3_000)
        entries = self.board.read("main")
        store = asks.Asks(str(Path(self.temporary.name) / "gave_up.held-asks.json"))
        store.put("t_gu_asked", 3_000, {"decision": "Keep trying?", "blocked": "Failed 3 times", "choices": ["Yes", "No"]})
        [entry] = held_tasks.for_the_person(store.attach(entries, 4_000))
        self.assertEqual(entry["waits_on"], "person")
        self.assertIn("ask", entry)

    def test_waits_on_capability(self):
        self.kb.create("t_cap")
        self.kb.hold("t_cap", payload={"reason": "No network", "kind": "capability"})
        [entry] = self.board.read("main")
        self.assertEqual(entry["waits_on"], "team")

    def test_waits_on_dependency(self):
        self.kb.create("t_dep")
        self.kb.hold("t_dep", payload={"reason": "Waiting on upstream", "kind": "dependency"})
        [entry] = self.board.read("main")
        self.assertEqual(entry["waits_on"], "team")

    def test_waits_on_reads_the_kind_the_worker_filed_when_hermes_rekinded_it(self):
        # Hermes 1.0.0 records a dependency block with no open parent as
        # needs_input, keeping the filed kind: still a wait on other work.
        rekinded = {"reason": "Waiting on the reviewer card", "kind": "needs_input",
                    "requested_kind": "dependency", "rekind_reason": "no_open_parent"}
        self.kb.create("t_blocked")
        self.kb.hold("t_blocked", payload=dict(rekinded, recurrences=1))
        self.kb.create("t_looped")
        self.kb.loop("t_looped", payload=dict(rekinded, recurrences=2, limit=2))
        # A real question for a person, and a requested kind without Hermes's
        # reason, stay the person's.
        self.kb.create("t_asked")
        self.kb.loop("t_asked", payload={"kind": "needs_input", "recurrences": 2, "limit": 2})
        self.kb.create("t_odd")
        self.kb.hold("t_odd", payload={"kind": "needs_input", "requested_kind": "dependency"})
        got = {entry["task"]: (entry["waits_on"], entry["decision_owner"])
               for entry in self.board.read("main")}
        self.assertEqual(got, {"t_blocked": ("team", "team"), "t_looped": ("team", "team"),
                               "t_asked": ("person", "unknown"), "t_odd": ("person", "unknown")})

    def test_waits_on_transient(self):
        self.kb.create("t_tr")
        self.kb.hold("t_tr", payload={"reason": "Rate limited", "kind": "transient"})
        [entry] = self.board.read("main")
        self.assertEqual(entry["waits_on"], "team")

    def test_waits_on_missing_kind_key(self):
        self.kb.create("t_nokind")
        self.kb.hold("t_nokind", payload={"reason": "Stopped"})
        [entry] = self.board.read("main")
        self.assertEqual(entry["waits_on"], "person")

    def test_waits_on_empty_or_non_string_kind(self):
        for name, value in (("t_null", None), ("t_empty", ""), ("t_int", 3)):
            self.kb.create(name)
            self.kb.hold(name, payload={"reason": "Stopped", "kind": value})
        got = {entry["task"]: entry["waits_on"] for entry in self.board.read("main")}
        self.assertEqual(got, {"t_null": "person", "t_empty": "person", "t_int": "person"})

    def test_waits_on_unknown_kind(self):
        self.kb.create("t_unk")
        self.kb.hold("t_unk", payload={"reason": "Stopped", "kind": "future_kind"})
        [entry] = self.board.read("main")
        self.assertEqual(entry["waits_on"], "person")

    def test_waits_on_strips_and_lowercases_kind(self):
        self.kb.create("t_padded")
        self.kb.hold("t_padded", payload={"reason": "Waiting", "kind": " Dependency "})
        [entry] = self.board.read("main")
        self.assertEqual(entry["waits_on"], "team")

    def test_waits_on_gave_up_with_and_without_carried_kind(self):
        self.kb.create("t_gu1")
        self.kb.hold("t_gu1", "gave_up", {"failures": 3, "error": "boom"})
        self.kb.create("t_gu2")
        self.kb.hold("t_gu2", "gave_up", {"failures": 3, "error": "boom", "kind": "transient"})
        got = {entry["task"]: entry["waits_on"] for entry in self.board.read("main")}
        self.assertEqual(got, {"t_gu1": "person", "t_gu2": "person"})

    def test_waits_on_loop_triaged_card(self):
        self.kb.create("t_loop_team")
        self.kb.loop("t_loop_team", payload={"reason": "Looped", "kind": "transient", "recurrences": 2, "limit": 2})
        # Routed to triage over an input block, or with no kind: the block
        # kind alone does not say who must decide (ADR 0080).
        self.kb.create("t_loop_input")
        self.kb.loop("t_loop_input", payload={"reason": "Looped", "kind": "needs_input", "recurrences": 2, "limit": 2})
        self.kb.create("t_loop_bare")
        self.kb.loop("t_loop_bare", payload={"reason": "Looped"})
        got = {entry["task"]: (entry["waits_on"], entry["decision_owner"]) for entry in self.board.read("main")}
        self.assertEqual(got, {"t_loop_team": ("team", "team"), "t_loop_input": ("person", "unknown"),
                               "t_loop_bare": ("person", "unknown")})

    def test_waits_on_blocked_with_no_bound_event(self):
        self.kb.create("t_nobound", status="blocked", at=4_000)
        [entry] = self.board.read("main")
        self.assertEqual(entry["waits_on"], "person")

    def test_waits_on_report_every_entry_carries_person_or_team_and_unparseable_payload_reads_person(self):
        self.kb.create("t_team")
        self.kb.hold("t_team", payload={"reason": "Dep", "kind": "dependency"})
        self.kb.create("t_person")
        self.kb.hold("t_person", payload={"reason": "Ask", "kind": "needs_input"})
        self.kb.create("t_badjson")
        with self.kb.db() as conn, conn:
            conn.execute("UPDATE tasks SET status = 'blocked' WHERE id = 't_badjson'")
            conn.execute("INSERT INTO task_events (task_id, kind, payload, created_at) "
                         "VALUES ('t_badjson', 'blocked', '{not valid json', 3000)")
        entries = self.board.read("main")
        self.assertEqual(len(entries), 3)
        for entry in entries:
            self.assertIn(entry["waits_on"], ("person", "team"))
        by_task = {entry["task"]: entry["waits_on"] for entry in entries}
        self.assertEqual(by_task["t_badjson"], "person")

    def test_a_triage_task_is_held_only_while_the_loop_breaker_s_event_is_its_latest_move(self):
        self.kb.create("t_loop")
        self.kb.loop("t_loop", at=5_000)
        self.kb.comment("t_loop")
        # Blocked and unblocked once (Hermes keeps its block kind), then put
        # in triage by hand: a stale block history is no hold.
        self.kb.create("t_by_hand")
        self.kb.hold("t_by_hand", payload={"reason": "Old", "kind": "needs_input"})
        self.kb.move("t_by_hand", "ready", "unblocked")
        self.kb.move("t_by_hand", "triage", "status", {"status": "triage"})
        # Held, specified, then put back in triage by hand.
        self.kb.create("t_again")
        self.kb.loop("t_again")
        self.kb.move("t_again", "todo", "specified")
        self.kb.move("t_again", "triage", "status", {"status": "triage"})
        # Held, then parked in triage by an import.
        self.kb.create("t_imported")
        self.kb.loop("t_imported")
        self.kb.move("t_imported", "triage", "imported", {"board": "default", "parked": True})
        # In triage with the event, its later move out of it not followed by one back.
        self.kb.create("t_odd")
        self.kb.loop("t_odd")
        self.kb.move("t_odd", "triage", "specified")
        # In triage with no event at all.
        with self.kb.db() as conn, conn:
            conn.execute("INSERT INTO tasks VALUES ('t_bare', 'Bare', NULL, 'triage', 'main', 1000, NULL)")
        self.kb.create("t_proposal", status="triage")
        self.assertEqual(self.board.read("main"), [{
            "task": "t_loop", "title": "Write the weekly report", "reason": "Which client?", "since": 5_000,
            "revision": self.revision("t_loop"), "resume": "Decide on the agent's task board.", "resumable": False,
            "waits_on": "person", "decision_owner": "unknown", held_tasks.HOLD: 2, held_tasks.ALONE: True,
            held_tasks.WAKERS: {}}])

    def test_a_hermes_with_no_triage_status_still_reports_its_blocked_tasks(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        listing = self.kb.list_tasks

        def list_tasks(conn, *, status=None):
            if status not in self.kb.VALID_STATUSES:
                raise ValueError(f"status must be one of {sorted(self.kb.VALID_STATUSES)}")
            return listing(conn, status=status)

        with patch.object(self.kb, "list_tasks", list_tasks), \
                patch.object(self.kb, "VALID_STATUSES", {"todo", "ready", "running", "blocked", "done"},
                             create=True), \
                self.assertNoLogs("enclos.held_tasks", "WARNING"):
            self.assertEqual([t["task"] for t in self.board.read("main")], ["t_1"])

    def test_a_blocked_card_read_while_triage_was_named_follows_its_task_once_it_is_not(self):
        # A good reading first, while this Hermes names triage; then it no
        # longer does (VALID_STATUSES missing, or empty) and refuses to list
        # triage. The blocked card's last good reading must not stand frozen.
        for name, statuses in (("missing", StatusesHidden.MISSING), ("empty", ())):
            with self.subTest(name):
                kb = FakeKanban(Path(self.temporary.name) / name)
                kb.create("t_1")
                kb.hold("t_1", payload={"reason": "Which client?"}, at=2_000)
                facade, opened = StatusesHidden(kb, statuses), []
                board = held_tasks.Board(facade, lambda *args, **kwargs: opened.append(args))

                def reading():
                    return [{k: t[k] for k in ("task", "reason", "since", "revision", "resumable")}
                            for t in board.read("main")]

                with kb.db() as conn:
                    first_revision = "e:%d" % conn.execute("SELECT MAX(id) FROM task_events").fetchone()[0]
                self.assertEqual(reading(), [{"task": "t_1", "reason": "Which client?", "since": 2_000,
                                              "revision": first_revision, "resumable": True}])
                self.assertEqual(facade.asked, ["blocked", "triage"])

                facade.hidden, facade.asked = True, []
                if statuses is StatusesHidden.MISSING:
                    self.assertFalse(hasattr(facade, "VALID_STATUSES"))
                else:
                    self.assertEqual(facade.VALID_STATUSES, ())
                with self.assertNoLogs("enclos.held_tasks", "WARNING"):
                    # Resumed on the board, then blocked for another cause.
                    kb.move("t_1", "ready", "unblocked", at=2_500)
                    kb.hold("t_1", payload={"reason": "It needs a browser."}, at=3_000)
                    with kb.db() as conn:
                        changed_revision = "e:%d" % conn.execute(
                            "SELECT MAX(id) FROM task_events").fetchone()[0]
                    self.assertNotEqual(changed_revision, first_revision)
                    changed = reading()
                    # Then no longer held.
                    kb.move("t_1", "ready", "unblocked", at=3_500)
                    released = reading()
                self.assertEqual(changed, [{"task": "t_1", "reason": "It needs a browser.", "since": 3_000,
                                            "revision": changed_revision, "resumable": True}])
                self.assertEqual(released, [])
                self.assertEqual((facade.asked, facade.refused, opened, kb.opened),
                                 (["blocked", "blocked"], [], [], []))

    def test_a_triage_hold_says_its_kind_with_no_reason_and_nothing_with_an_unreadable_event(self):
        self.kb.create("t_kind")
        self.kb.loop("t_kind", {"reason": None, "kind": "needs_input"}, at=3_000)
        self.kb.create("t_garbled")
        self.kb.loop("t_garbled", "{not json", at=2_000)
        self.assertEqual([(t["task"], t["reason"]) for t in self.board.read("main")],
                         [("t_kind", "Needs input."), ("t_garbled", "")])

    def test_a_triage_hold_is_cut_to_the_bridge_s_bounds_and_named_with_its_board(self):
        self.kb.add_board("ops")
        self.kb.create("t_long", title="Line one\nline two " + "x" * 300, assignee="w" * 100, board="ops")
        self.kb.loop("t_long", {"reason": "r" * 2_000, "kind": "needs_input"}, board="ops")
        self.kb.create("t_long", created_by="research")
        self.kb.loop("t_long")
        [task] = self.board.read("main")
        self.assertEqual(task["task"], "ops/t_long")
        self.assertTrue(task["title"].startswith("Line one line two x"))
        self.assertEqual([len(task[k]) for k in ("title", "reason", "assignee")], [200, 1_000, 64])

    def test_reading_a_triage_hold_changes_no_board(self):
        self.kb.create("t_1")
        self.kb.loop("t_1")
        self.kb.create("t_2", status="triage")
        before = self.kb.dbs["default"].read_bytes()
        self.assertEqual(len(self.board.read("main")), 1)
        self.assertEqual((self.kb.opened, self.kb.specified), ([], []))
        self.assertEqual(self.kb.dbs["default"].read_bytes(), before)


class Resuming(FakeBoardCase):
    def setUp(self):
        super().setUp()
        self.kb.create("t_1")
        self.kb.hold("t_1")

    def resume_error(self, ref, revision, profile="main"):
        with self.assertRaises(held_tasks.HeldTaskError) as raised:
            self.board.resume(profile, ref, revision)
        return raised.exception.code

    def test_a_task_held_at_that_revision_is_unblocked(self):
        self.board.resume("main", "t_1", self.revision("t_1"))
        self.assertEqual(self.kb.status("t_1"), "ready")
        self.assertEqual(self.board.read("main"), [])

    def test_a_stale_revision_or_a_task_no_longer_held_is_a_conflict(self):
        stale = self.revision("t_1")
        self.kb.comment("t_1")
        self.assertEqual(self.resume_error("t_1", stale), "conflict")
        self.assertEqual(self.kb.status("t_1"), "blocked")
        self.board.resume("main", "t_1", self.revision("t_1"))
        self.assertEqual(self.resume_error("t_1", self.revision("t_1")), "conflict")

    def test_hermes_refusing_the_unblock_is_a_conflict(self):
        self.kb.unblock_result = False
        self.assertEqual(self.resume_error("t_1", self.revision("t_1")), "conflict")

    def test_hermes_raising_after_it_committed_the_unblock_is_a_resume(self):
        self.kb.raise_after_commit = True
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            self.board.resume("main", "t_1", self.revision("t_1"))
        self.assertEqual(self.kb.status("t_1"), "ready")

    def test_hermes_raising_before_it_unblocked_is_raised(self):
        self.kb.unblock_error = RuntimeError("database is locked")
        with self.assertRaises(RuntimeError):
            self.board.resume("main", "t_1", self.revision("t_1"))
        self.assertEqual(self.kb.status("t_1"), "blocked")

    def test_another_agent_s_task_or_an_unknown_one_is_not_found(self):
        self.kb.create("t_theirs", created_by="research")
        self.kb.hold("t_theirs")
        self.assertEqual(self.resume_error("t_theirs", self.revision("t_theirs")), "not_found")
        self.assertEqual(self.kb.status("t_theirs"), "blocked")
        self.assertEqual(self.resume_error("t_nope", "e:1"), "not_found")
        self.assertEqual(self.resume_error("nowhere/t_1", self.revision("t_1")), "not_found")

    def test_another_board_s_task_is_resumed_on_that_board(self):
        self.kb.add_board("ops")
        self.kb.create("t_1", board="ops")
        self.kb.hold("t_1", board="ops")
        self.board.resume("main", "ops/t_1", self.revision("t_1", "ops"))
        self.assertEqual((self.kb.status("t_1", "ops"), self.kb.status("t_1")), ("ready", "blocked"))

    def test_a_triage_hold_is_unsupported_before_hermes_s_writer_opens_and_a_blocked_one_still_resumes(self):
        self.kb.create("t_loop")
        self.kb.loop("t_loop")
        revision = self.revision("t_loop")
        before = self.kb.dbs["default"].read_bytes()
        self.assertEqual(self.resume_error("t_loop", revision), "unsupported")
        self.assertEqual((self.kb.opened, self.kb.specified), ([], []))
        self.assertEqual(self.kb.dbs["default"].read_bytes(), before)
        self.board.resume("main", "t_1", self.revision("t_1"))
        self.assertEqual((self.kb.status("t_1"), self.kb.status("t_loop")), ("ready", "triage"))

    def test_a_triage_task_that_is_no_hold_is_a_conflict_and_nothing_is_written(self):
        self.kb.create("t_proposal", status="triage")
        self.kb.create("t_by_hand")
        self.kb.loop("t_by_hand")
        self.kb.move("t_by_hand", "todo", "specified")
        self.kb.move("t_by_hand", "triage", "status", {"status": "triage"})
        for task_id in ("t_proposal", "t_by_hand"):
            self.assertEqual(self.resume_error(task_id, self.revision(task_id)), "conflict")
            self.assertEqual(self.kb.status(task_id), "triage")
        self.assertEqual((self.kb.opened, self.kb.specified), ([], []))

    def test_a_triage_hold_is_unsupported_whatever_hermes_s_specify_would_do(self):
        # Refusing, raising before or after it committed: never reached, so
        # no answer is inferred from what the task looks like afterwards.
        self.kb.create("t_loop")
        self.kb.loop("t_loop")
        for result, error, after in ((False, None, False), (None, RuntimeError("database is locked"), False),
                                     (None, None, True)):
            self.kb.unblock_result, self.kb.unblock_error, self.kb.raise_after_commit = result, error, after
            with self.subTest(result=result, error=error, after=after):
                self.assertEqual(self.resume_error("t_loop", self.revision("t_loop")), "unsupported")
                self.assertEqual((self.kb.status("t_loop"), self.kb.opened, self.kb.specified), ("triage", [], []))

    def test_default_cannot_resume_a_display_only_cli_hold(self):
        self.kb.create("t_cli", created_by="user")
        self.kb.hold("t_cli", payload={"reason": None, "kind": "needs_input"})
        [entry] = self.board.read("default")
        self.assertTrue(entry.get(held_tasks.DISPLAY_ONLY))
        self.assertFalse(entry["resumable"])
        self.assertEqual(self.resume_error("t_cli", entry["revision"], profile="default"), "not_found")
        self.assertEqual((self.kb.status("t_cli"), self.kb.opened), ("blocked", []))

    def test_profiles_named_user_and_dashboard_can_resume_their_own_holds_and_others_cannot(self):
        self.kb.create("t_user", created_by="user")
        self.kb.hold("t_user", payload={"reason": "Which client?", "kind": "needs_input"})
        self.kb.create("t_dash", created_by="dashboard")
        self.kb.hold("t_dash", payload={"reason": "Approve deploy?", "kind": "needs_input"})

        for other in ("default", "main", "research", "dashboard"):
            self.assertEqual(self.resume_error("t_user", self.revision("t_user"), profile=other), "not_found", other)
        for other in ("default", "main", "research", "user"):
            self.assertEqual(self.resume_error("t_dash", self.revision("t_dash"), profile=other), "not_found", other)
        self.assertEqual((self.kb.status("t_user"), self.kb.status("t_dash"), self.kb.opened),
                         ("blocked", "blocked", []))

        self.board.resume("user", "t_user", self.revision("t_user"))
        self.board.resume("dashboard", "t_dash", self.revision("t_dash"))
        self.assertEqual((self.kb.status("t_user"), self.kb.status("t_dash")), ("ready", "ready"))


class Sent(FakeBoardCase, unittest.IsolatedAsyncioTestCase):
    """What the manager sends the bridge."""

    def setUp(self):
        super().setUp()
        self.sent: list[dict] = []
        self.connected = True
        self.failures: list[Exception] = []
        self.arrived: Optional[asyncio.Event] = None

    async def write(self, message):
        if self.failures:
            raise self.failures.pop(0)
        if not self.connected:
            return False
        self.sent.append(message)
        if self.arrived is not None:
            self.arrived.set()
        return True

    def manager(self, bridge=True, refresh_seconds=3600, agent="main"):
        manager = held_tasks.Manager(agent, self.write, board=self.board, refresh_seconds=refresh_seconds)
        manager.bridge_supports = bridge
        return manager

    async def lists_reach(self, count):
        """Waits until `count` lists were sent."""
        self.arrived = self.arrived or asyncio.Event()
        while len(self.lists()) < count:
            self.arrived.clear()
            await asyncio.wait_for(self.arrived.wait(), 5)

    def lists(self):
        return [[t["task"] for t in m["tasks"]] for m in self.sent if m["type"] == "held_tasks"]

    async def test_the_whole_list_after_the_hello_then_only_when_it_changes(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        manager = self.manager()
        manager.start()
        await self.lists_reach(1)
        await manager.refresh()
        self.assertEqual(self.lists(), [["t_1"]])
        self.kb.create("t_2")
        self.kb.hold("t_2", at=3_000)
        manager.poke()
        await self.lists_reach(2)
        self.assertEqual(self.lists(), [["t_1"], ["t_2", "t_1"]])
        # A new connection gets the whole list again
        manager.start()
        await self.lists_reach(3)
        self.assertEqual(self.lists()[-1], ["t_2", "t_1"])
        manager.stop()

    async def test_an_empty_list_is_sent_so_the_bridge_releases_old_cards(self):
        await self.manager().refresh()
        self.assertEqual(self.lists(), [[]])

    async def test_only_default_reports_an_unassigned_cli_hold_without_a_question(self):
        self.kb.create("t_cli", created_by="user")
        self.kb.hold("t_cli", payload={"reason": None, "kind": "needs_input"})
        self.kb.create("t_team", created_by="user")
        self.kb.hold("t_team", payload={"reason": None, "kind": "transient"})
        self.kb.create("t_with_reason", created_by="user")
        self.kb.hold("t_with_reason", payload={"reason": "Which client?", "kind": "needs_input"})
        self.kb.create("t_assigned", created_by="user", assignee="research")
        self.kb.hold("t_assigned", payload={"reason": None, "kind": "needs_input"})
        self.kb.create("t_dashboard", created_by="dashboard")
        self.kb.hold("t_dashboard", payload={"reason": None, "kind": "needs_input"})

        for snapshots in (False, True):
            with self.subTest(snapshots=snapshots):
                manager = self.manager(agent="default")
                manager.decision_snapshots = snapshots
                await manager.refresh()
                [task] = self.sent[-1]["tasks"]
                self.assertEqual((task["task"], task["reason"], task["waits_on"], task["resumable"]),
                                 ("t_cli", "", "person", False))
                self.assertNotIn("ask", task)
                self.assertNotIn(held_tasks.DISPLAY_ONLY, task)
                if snapshots:
                    self.assertEqual(task["decision_owner"], "unknown")
                for agent in ("main", "research"):
                    manager = self.manager(agent=agent)
                    manager.decision_snapshots = snapshots
                    await manager.refresh()
                    self.assertEqual(self.sent[-1]["tasks"], [], agent)

    async def test_profiles_named_user_and_dashboard_report_their_own_holds_normally(self):
        self.kb.create("t_user", created_by="user")
        self.kb.hold("t_user", payload={"reason": "Which client?", "kind": "needs_input"}, error="User failure")
        self.kb.create("t_dashboard", created_by="dashboard")
        self.kb.hold("t_dashboard", payload={"reason": "Approve deploy?", "kind": "needs_input"},
                     error="Dashboard failure")

        for profile, task_id, reason, error in (
            ("user", "t_user", "Which client?", "User failure"),
            ("dashboard", "t_dashboard", "Approve deploy?", "Dashboard failure"),
        ):
            with self.subTest(profile=profile):
                [raw] = self.board.read(profile)
                self.assertNotIn(held_tasks.DISPLAY_ONLY, raw)
                manager = self.manager(agent=profile)
                await manager.refresh()
                [task] = self.sent[-1]["tasks"]
                self.assertEqual(
                    (task["task"], task["reason"], task["waits_on"], task["resumable"], task["resume"],
                     task["last_error"]),
                    (task_id, reason, "person", True, held_tasks.RESUME, error),
                )
                self.assertNotIn(held_tasks.DISPLAY_ONLY, task)

        for other in ("default", "main", "research"):
            with self.subTest(other=other):
                await self.manager(agent=other).refresh()
                self.assertEqual(self.sent[-1]["tasks"], [])

    async def test_a_display_only_cli_hold_reports_no_last_error(self):
        self.kb.create("t_cli", created_by="user")
        self.kb.hold("t_cli", payload={"kind": "needs_input"}, error="Previous failure detail")

        await self.manager(agent="default").refresh()

        [task] = self.sent[-1]["tasks"]
        self.assertEqual(task["task"], "t_cli")
        self.assertNotIn("last_error", task)

    async def test_negotiated_snapshots_do_not_infer_recipient_or_episode(self):
        self.kb.create("t_unknown")
        self.kb.hold("t_unknown", payload={"kind": "needs_input"})
        self.kb.create("t_team")
        self.kb.hold("t_team", payload={"kind": "dependency"})
        manager = self.manager()
        await manager.refresh()
        self.assertEqual(self.sent[-1]["type"], "held_tasks")
        self.assertTrue(all("decision_owner" not in t for t in self.sent[-1]["tasks"]))

        manager.decision_snapshots = True
        with patch.object(held_tasks.time, "time", return_value=1_763_000_000):
            await manager.refresh()
            await manager.refresh()
        self.assertEqual(self.sent[-1]["type"], "held_tasks.snapshot")
        self.assertEqual(self.sent[-1]["revision"], 2)
        self.assertEqual(self.sent[-1]["observed_at"], 1_763_000_000)
        self.assertEqual({t["task"]: t["decision_owner"] for t in self.sent[-1]["tasks"]},
                         {"t_team": "team", "t_unknown": "unknown"})
        self.assertTrue(all("episode" not in t for t in self.sent[-1]["tasks"]))

        self.kb.listing_error = RuntimeError("unavailable")
        with self.assertLogs("enclos.held_tasks", "ERROR"):
            await manager.refresh()
        self.assertEqual(self.sent[-1]["revision"], 2)

    async def test_snapshot_overflow_prioritizes_possible_decisions_and_recovers(self):
        for index in range(32):
            task = f"t_team{index}"
            self.kb.create(task)
            self.kb.hold(task, at=3000 + index, payload={"kind": "dependency"})
        self.kb.create("t_person")
        self.kb.hold("t_person", at=2000, payload={"kind": "dependency"})
        manager = self.manager()
        manager.decision_snapshots = True
        manager.asks = SimpleNamespace(attach=lambda held, *_, **__: [
            dict(entry, ask={"asked": 2000, "decision": "Synthetic question"})
            if entry["task"] == "t_person" else entry for entry in held
        ])
        await manager.refresh()
        self.assertEqual(self.sent, [])
        manager.snapshot_limits = True
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            await manager.refresh()
        snapshot = self.sent[-1]
        self.assertTrue(snapshot["truncated"])
        self.assertEqual(len(snapshot["tasks"]), 32)
        self.assertEqual(snapshot["tasks"][0]["task"], "t_person")
        self.assertEqual(snapshot["tasks"][0]["decision_owner"], "person")
        self.assertNotIn("episode", snapshot["tasks"][0])
        self.kb.move("t_team0", "ready", "unblocked")
        await manager.refresh()
        self.assertEqual(self.sent[-1]["revision"], snapshot["revision"] + 1)
        self.assertEqual(len(self.sent[-1]["tasks"]), 32)
        self.assertNotIn("truncated", self.sent[-1])


    async def test_the_timer_reads_the_board_again(self):
        manager = self.manager(refresh_seconds=0.02)
        manager.start()
        await self.lists_reach(1)
        self.kb.create("t_1")
        self.kb.hold("t_1")
        await self.lists_reach(2)
        manager.stop()
        self.assertEqual(self.lists()[:2], [[], ["t_1"]])

    async def test_nothing_is_sent_to_a_bridge_without_the_capability(self):
        manager = self.manager(bridge=False)
        manager.start()
        await manager.refresh()
        await manager.resume(protocol.message("held_task.resume", task="t_1", revision="e:1",
                                              person="p@example.com", device="d-1"))
        self.assertEqual([(m["type"], m.get("code")) for m in self.sent], [("error", "unsupported")])

    async def test_boards_that_cannot_be_listed_send_nothing_rather_than_an_empty_list(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        manager = self.manager()
        await manager.refresh()
        self.kb.listing_error = RuntimeError("no root")
        with self.assertLogs("enclos.held_tasks", "ERROR"):
            await manager.refresh(force=True)
        self.assertEqual(self.lists(), [["t_1"]])

    async def test_a_failure_while_sending_does_not_stop_the_reports(self):
        manager = self.manager()
        self.failures.append(UnicodeEncodeError("utf-8", "\ud800", 0, 1, "surrogates not allowed"))
        with self.assertLogs("enclos.held_tasks", "ERROR"):
            manager.start()
            await asyncio.sleep(0)
            for _ in range(100):
                if not self.failures:
                    break
                await asyncio.sleep(0.01)
        self.kb.create("t_1")
        self.kb.hold("t_1")
        manager.poke()
        await self.lists_reach(1)
        self.assertEqual(self.lists(), [["t_1"]])
        manager.stop()

    async def test_a_list_the_bridge_refused_is_sent_again_unless_it_could_not_read_it(self):
        manager = self.manager()
        await manager.refresh()
        manager.refused(self.sent[-1]["id"], "bad_message")
        await manager.refresh()
        self.assertEqual(len(self.lists()), 1)
        manager.refused(self.sent[-1]["id"], "internal")
        await manager.refresh()
        self.assertEqual(len(self.lists()), 2)

    async def test_past_32_the_newest_go_and_the_cut_is_said_once_per_change(self):
        for n in range(34):
            self.kb.create(f"t_{n:02}")
            self.kb.hold(f"t_{n:02}", at=10_000 + n)
        manager = self.manager()
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            await manager.refresh()
        self.assertIn("t_00, t_01", logs.output[0])
        self.assertEqual(self.lists()[0], [f"t_{n:02}" for n in range(33, 1, -1)])
        with self.assertNoLogs("enclos.held_tasks", "WARNING"):
            await manager.refresh(force=True)
        self.kb.create("t_99")
        self.kb.hold("t_99", at=20_000)
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            await manager.refresh()

    async def test_past_32_triage_holds_and_blocked_tasks_are_cut_together_newest_first(self):
        for n in range(34):
            self.kb.create(f"t_{n:02}")
            if n % 2:
                self.kb.loop(f"t_{n:02}", at=10_000 + n)
            else:
                self.kb.hold(f"t_{n:02}", at=10_000 + n)
        manager = self.manager()
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            await manager.refresh()
        self.assertIn("t_00, t_01", logs.output[0])
        self.assertEqual(self.lists()[0], [f"t_{n:02}" for n in range(33, 1, -1)])
        self.assertEqual({t["resume"] for t in self.sent[0]["tasks"]}, {held_tasks.RESUME,
                                                                         held_tasks.NOT_RESUMABLE})

    async def test_a_triage_resume_answers_unsupported_whatever_this_hermes_offers(self):
        self.kb.create("t_loop")
        self.kb.loop("t_loop")
        for specify in (self.kb.specify_triage_task, None):
            with self.subTest(specify=bool(specify)), patch.object(self.kb, "specify_triage_task", specify):
                self.sent.clear()
                manager = self.manager()
                await manager.refresh()
                self.assertEqual(self.sent[0]["tasks"][0]["resume"], held_tasks.NOT_RESUMABLE)
                message = await self.resume(manager, task="t_loop", revision=self.revision("t_loop"))
                self.assertEqual([(m["type"], m.get("code"), m.get("of")) for m in self.sent[1:]],
                                 [("error", "unsupported", message["id"]), ("held_tasks", None, None)])
                self.assertIn("kanban board", self.sent[1]["message"])
                self.assertEqual(self.sent[2]["tasks"], self.sent[0]["tasks"])
                self.assertEqual((self.kb.status("t_loop"), self.kb.opened, self.kb.specified), ("triage", [], []))

    async def resume(self, manager, **fields):
        message = protocol.message("held_task.resume", person="p@example.com", device="d-1", **fields)
        await manager.resume(message)
        return message

    async def test_a_resume_answers_resumed_then_sends_a_fresh_list(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        manager = self.manager()
        with self.assertLogs("enclos.held_tasks", "INFO") as logs:
            message = await self.resume(manager, task="t_1", revision=self.revision("t_1"))
        self.assertEqual([(m["type"], m.get("of")) for m in self.sent],
                         [("held_task.resumed", message["id"]), ("held_tasks", None)])
        self.assertEqual(self.sent[1]["tasks"], [])
        self.assertTrue(any("p@example.com" in line and "d-1" in line for line in logs.output))

    async def test_a_list_read_before_a_resume_is_never_sent_after_its_answer(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        revision = self.revision("t_1")
        reading, release = threading.Event(), threading.Event()
        read = self.board.read

        def slow_read(profile):
            found = read(profile)
            reading.set()
            release.wait(5)
            return found

        manager = self.manager()
        with patch.object(self.board, "read", slow_read):
            refresh = asyncio.create_task(manager.refresh())
            await asyncio.to_thread(reading.wait, 5)
            resume = asyncio.create_task(self.resume(manager, task="t_1", revision=revision))
            await asyncio.sleep(0.01)
            release.set()
            await asyncio.gather(refresh, resume)
        types_ = [m["type"] for m in self.sent]
        after = self.sent[types_.index("held_task.resumed") + 1:]
        self.assertTrue(after)
        self.assertTrue(all("t_1" not in [t["task"] for t in m["tasks"]] for m in after))

    async def test_a_refused_resume_answers_its_code_then_sends_the_list_all_the_same(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        manager = self.manager()
        message = await self.resume(manager, task="t_1", revision="e:1")
        self.assertEqual([(m["type"], m.get("code"), m.get("of")) for m in self.sent],
                         [("error", "conflict", message["id"]), ("held_tasks", None, None)])
        self.sent.clear()
        await self.resume(manager, task="t_2", revision="e:1")
        self.assertEqual([(m["type"], m.get("code")) for m in self.sent],
                         [("error", "not_found"), ("held_tasks", None)])

    async def test_hermes_failing_answers_internal_and_is_logged(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        self.kb.unblock_error = RuntimeError("database is locked")
        manager = self.manager()
        with self.assertLogs("enclos.held_tasks", "ERROR"):
            await self.resume(manager, task="t_1", revision=self.revision("t_1"))
        self.assertEqual(self.sent[0]["code"], "internal")
        self.assertNotIn("database is locked", self.sent[0]["message"])

    async def test_hermes_failing_after_it_committed_answers_resumed(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        self.kb.raise_after_commit = True
        manager = self.manager()
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            await self.resume(manager, task="t_1", revision=self.revision("t_1"))
        self.assertEqual(self.sent[0]["type"], "held_task.resumed")

    async def test_an_answer_that_cannot_be_sent_is_logged(self):
        self.kb.create("t_1")
        self.kb.hold("t_1")
        self.connected = False
        manager = self.manager()
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            await self.resume(manager, task="t_1", revision=self.revision("t_1"))
        self.assertTrue(any("could not be sent" in line for line in logs.output))

    async def test_a_resume_that_fails_beside_the_connection_is_logged(self):
        manager = self.manager()

        async def broken():
            raise RuntimeError("unexpected")

        with self.assertLogs("enclos.held_tasks", "ERROR"):
            task = asyncio.create_task(broken())
            manager.track(task)
            with contextlib.suppress(RuntimeError):
                await task
            await asyncio.sleep(0)
        self.assertEqual(manager.tasks, set())

    async def test_a_transient_hold_with_an_ask_is_sent_waiting_on_the_person(self):
        self.kb.create("t_1")
        self.kb.hold("t_1", payload={"reason": "Rate limited", "kind": "transient"}, at=3_000)
        manager = self.manager()
        manager.asks = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        manager.asks.put("t_1", 3_000, {"decision": "Retry now?", "blocked": "Rate limited", "choices": ["Yes", "No"]})
        await manager.refresh(force=True)
        [entry] = self.sent[-1]["tasks"]
        self.assertEqual(entry["task"], "t_1")
        self.assertEqual(entry["waits_on"], "person")
        self.assertIn("ask", entry)
        self.assertEqual(entry["ask"]["decision"], "Retry now?")


ASK = {"task": "t_1", "decision": "Which client is the report for?",
       "blocked": "The writer cannot tell which client the report is for.",
       "choices": ["Acme", "Globex"], "recommended": 0}


class AgentFirst(FakeBoardCase, unittest.IsolatedAsyncioTestCase):
    """A hold goes to the agent that created the task first (ADR 0072): one
    Hermes wakes that agent for is left out of the list until it asks. Every
    other hold, unknown ownership among them, is the person's at once (ADR
    0080), and a hold once sent is never withdrawn while it is the same."""

    def setUp(self):
        super().setUp()
        self.sent: list[dict] = []
        # The board's time of the tests' holds, which they move. No clock of
        # the plugin's own is read to tell a hold's owner.
        self.now = 100_000.0
        self.kb.create("t_1")
        self.kb.hold("t_1", payload={"reason": "Which client?", "kind": "needs_input"})
        self.asks_path = Path(self.temporary.name) / "main.sock.held-asks.json"
        # Whether the bridge's writer says it took each message, and how the
        # bridge answers a list it took: "ack" (stored), "refuse", or None (no
        # answer yet). The answer comes while the list is being written, as
        # the adapter's reader can take it before the write's drain returns.
        self.accept = True
        self.answer = "ack"
        self.manager = held_tasks.Manager("main", self.write, board=self.board, refresh_seconds=3600)
        self.manager.bridge_supports = True
        self.manager.asks = asks.Asks(str(self.asks_path))

    async def write(self, message):
        self.sent.append(message)
        if self.accept and message["type"] in ("held_tasks", "held_tasks.snapshot"):
            if self.answer == "ack":
                self.manager.acknowledged(message["id"])
            elif self.answer == "refuse":
                self.manager.refused(message["id"], "not_allowed")
        return self.accept

    def restart(self, store=True):
        """A gateway restart: a new reader and manager, with the same file of
        asks (`store`), or none."""
        snapshots = self.manager.decision_snapshots
        self.board = held_tasks.Board(self.kb, self.kb.connect)
        self.manager = held_tasks.Manager("main", self.write, board=self.board, refresh_seconds=3600)
        self.manager.bridge_supports = True
        self.manager.decision_snapshots = snapshots
        if store:
            self.manager.asks = asks.Asks(str(self.asks_path))

    async def listed(self):
        """The tasks of the list the next read sends, forced."""
        await self.manager.refresh(force=True)
        tasks = self.sent[-1]["tasks"]
        self.assertTrue(all(key not in task for task in tasks for key in held_tasks._PRIVATE))
        return tasks

    def ask(self):
        task, ask = asks.validate(ASK)
        self.manager.asks.put(task, self.board.read("main")[0]["since"], ask)

    async def test_a_hold_hermes_wakes_the_agent_for_is_read_but_not_sent(self):
        self.kb.subscribe("t_1")
        [task] = self.board.read("main")
        self.assertIs(task[held_tasks.WOKEN], True)
        self.assertEqual(await self.listed(), [])

    async def test_either_waking_mode_leaves_the_hold_with_the_agent(self):
        for mode in ("wake", "notify+wake"):
            with self.subTest(mode):
                self.kb.unsubscribe_all()
                self.kb.subscribe("t_1", mode=mode)
                self.assertEqual(await self.listed(), [])

    async def test_a_woken_hold_is_sent_once_the_agent_asks_and_still_once_it_is_settled(self):
        self.kb.subscribe("t_1")
        self.ask()
        [task] = await self.listed()
        self.assertEqual((task["task"], task["ask"]["decision"]), ("t_1", ASK["decision"]))
        self.manager.asks.settle("t_1", task["since"], task["title"])
        [task] = await self.listed()
        self.assertTrue(task["ask"]["settled"])

    async def test_an_answer_the_agent_reports_for_a_hold_it_never_handed_over_sends_nothing(self):
        # `enclos_person_answered` on a woken hold the agent never asked about
        # makes up a settled ask: the person never saw this hold, so no card.
        self.kb.subscribe("t_1")
        [task] = self.board.read("main")
        self.manager.asks.settle("t_1", task["since"], task["title"])
        self.assertEqual(await self.listed(), [])
        # Unwoken, the same made-up ask still answers the card the person has.
        self.kb.unsubscribe_all()
        [task] = await self.listed()
        self.assertTrue(task["ask"]["settled"])

    async def test_a_hold_no_subscription_wakes_this_agent_for_is_the_person_s(self):
        for case, subscribe in (("notify only", dict(mode="notify")),
                                ("another profile's wake", dict(profile="research")),
                                ("no profile", dict(profile=None)),
                                ("a blank profile", dict(profile=""))):
            with self.subTest(case):
                self.kb.unsubscribe_all()
                self.kb.subscribe("t_1", **subscribe)
                self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])

    async def test_a_board_without_hermes_s_subscriptions_wakes_no_one(self):
        with self.kb.db() as conn, conn:
            conn.execute("DROP TABLE kanban_notify_subs")
        self.assertNotIn(held_tasks.WOKEN, self.board.read("main")[0])
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])

    async def test_a_hold_once_sent_is_never_withdrawn_and_one_no_longer_woken_comes_back(self):
        # Changed from "a hold that becomes woken leaves the list": a card
        # the person was given stays while its hold is the same (ADR 0080).
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])
        # Hermes's own subscription, made after the hold, never wakes anyone for it.
        self.kb.subscribe("t_1", late=True)
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])
        # Synthetic: a subscription whose cursor is before the hold, which
        # Hermes does not make once the hold is written, still withdraws nothing.
        self.kb.unsubscribe_all()
        self.kb.subscribe("t_1")
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])
        # A restart keeps it listed: the asks' file records that it was sent.
        self.restart()
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])
        # A process with no such record leaves it with the agent.
        self.restart(store=False)
        self.assertEqual(await self.listed(), [])
        # Hermes drops a subscription whose wakes keep failing: the hold is the person's.
        self.kb.unsubscribe_all()
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])

    def self_question(self, task_id="t_q", at=None, **create):
        """As an agent writes a question for the person as a task: created
        for itself, already blocked (Hermes's `initial_status="blocked"`).
        Made at the tests' time plus ten seconds, unless `at` says when;
        returns that time, the hold's `since`."""
        at = int(self.now) + 10 if at is None else at
        self.kb.create_blocked(task_id, at=at, **create)
        return at

    def later_block(self, task_id, at, assignee="main", reason="Build it (recommended), or keep holding?",
                    kind="needs_input"):
        """A task created ready, then blocked with Hermes's `block_task`: by
        the agent, another profile, a worker, the CLI or the dashboard alike,
        since its event does not say."""
        self.kb.create(task_id, assignee=assignee, at=at)
        self.kb.block(task_id, reason=reason, kind=kind, at=at)

    def ask_about(self, task_id, since):
        task, ask = asks.validate({**ASK, "task": task_id})
        self.manager.asks.put(task, since, ask)

    async def tasks(self):
        return [t["task"] for t in await self.listed()]

    async def test_a_task_the_agent_created_blocked_is_the_person_s_at_once_and_its_ask_joins_the_card(self):
        # Its block's actor says who created the hold, not who must decide it:
        # its ownership is unknown until the agent asks, and it stays visible
        # (ADR 0080). The cost: the card shows its title alone until the ask.
        self.manager.decision_snapshots = True
        at = self.self_question()
        read = {task["task"]: task.get(held_tasks.WOKEN, False) for task in self.board.read("main")}
        self.assertEqual(read, {"t_q": False, "t_1": False})
        owners = {t["task"]: (t["decision_owner"], "ask" in t) for t in await self.listed()}
        self.assertEqual(owners, {"t_q": ("unknown", False), "t_1": ("unknown", False)})
        self.ask_about("t_q", at)
        [question, _] = await self.listed()
        self.assertEqual((question["task"], question["ask"]["decision"], question["waits_on"],
                          question["decision_owner"]), ("t_q", ASK["decision"], "person", "person"))

    async def test_an_answer_reported_for_a_task_the_agent_created_blocked_lists_it_settled(self):
        at = self.self_question()
        self.manager.asks.settle("t_q", at, "Needs you: build the safer safeguards?")
        [question, _] = await self.listed()
        self.assertEqual((question["task"], question["ask"]["settled"]), ("t_q", True))

    async def test_a_hold_whose_ask_could_not_be_saved_is_listed_all_the_same(self):
        at = self.self_question()
        path = Path(self.manager.asks.path)
        path.write_text("not json")
        with self.assertRaises(OSError):
            self.ask_about("t_q", at)
        # The file reads again; the agent, told of the failure, never asks again.
        path.write_text("{}")
        self.assertEqual(await self.tasks(), ["t_q", "t_1"])

    async def test_reassigning_a_held_task_never_withdraws_its_card(self):
        # Another agent's task, blocked and listed, then assigned to the agent
        # that created it: the board does not say who blocked it.
        at = int(self.now) + 10
        self.later_block("t_r", at, assignee="writer")
        self.now = at + 30
        self.assertEqual(await self.tasks(), ["t_r", "t_1"])
        self.kb.assign("t_r", "main", at=at + 40)
        self.assertEqual(await self.tasks(), ["t_r", "t_1"])
        # One assigned to the agent before its block is no more its own block.
        self.kb.create("t_s", assignee="writer", at=at)
        self.kb.assign("t_s", "main", at=at)
        self.kb.block("t_s", kind="needs_input", at=at + 50)
        # The agent's own question, handed to another agent, is that agent's;
        # handed back, the board no longer shows it is still the agent's.
        self.self_question("t_q", at=at + 60)
        self.kb.assign("t_q", "writer", at=at + 70)
        self.self_question("t_back", at=at + 61)
        self.kb.assign("t_back", "writer", at=at + 62)
        self.kb.assign("t_back", "main", at=at + 63)
        self.now = at + 80
        self.assertEqual(await self.tasks(), ["t_back", "t_q", "t_s", "t_r", "t_1"])

    async def test_a_hold_from_before_a_restart_in_the_same_second_is_listed_at_once_on_any_board(self):
        # Synthetic times: the plugin starts 0.9 s into the second the agent's
        # question was created in, and the wall clock then goes back an hour
        # or on a day. No clock of the plugin's decides who owns a hold.
        at = self.self_question("t_recent", at=1_763_000_000)
        self.self_question("t_old", at=3_000)
        for now in (at + 0.9, at - 3_600, at + 86_400):
            with self.subTest(now=now), patch.object(held_tasks.time, "time", return_value=now):
                self.board = held_tasks.Board(self.kb, self.kb.connect)
                self.manager = held_tasks.Manager("main", self.write, board=self.board, refresh_seconds=3600)
                self.manager.bridge_supports = True
                self.assertEqual(await self.tasks(), ["t_recent", "t_old", "t_1"])
        # A board of an older Hermes, without subscriptions, alike.
        with self.kb.db() as conn, conn:
            conn.execute("DROP TABLE kanban_notify_subs")
        self.assertEqual(await self.tasks(), ["t_recent", "t_old", "t_1"])

    async def test_on_a_board_without_subscriptions_a_task_the_agent_created_blocked_is_listed_at_once(self):
        with self.kb.db() as conn, conn:
            conn.execute("DROP TABLE kanban_notify_subs")
        self.self_question()
        self.assertEqual(await self.tasks(), ["t_q", "t_1"])

    async def assert_listed_at_once(self, at):
        """Every hold made at `at`, 30 seconds on: none waits for an ask."""
        self.now = at + 30
        read = self.board.read("main")
        self.assertEqual({task["task"]: task.get(held_tasks.WOKEN, False) for task in read},
                         {task["task"]: False for task in read})
        self.assertEqual(await self.tasks(), [task["task"] for task in read])

    async def test_a_block_whose_actor_the_board_does_not_record_is_listed_at_once(self):
        # Hermes's `block_task` names no actor: on a task the agent created for
        # itself and never ran, the block may be its own, another profile's
        # `kanban_block` by id, a person's on the CLI or dashboard, or a team
        # wait. Unknown ownership stays visible (ADR 0080).
        at = int(self.now) + 10
        self.later_block("t_needs_input", at)
        self.later_block("t_no_reason", at, reason=None, kind=None)
        self.later_block("t_capability", at, reason="Needs a browser.", kind="capability")
        self.later_block("t_transient", at, reason="Waiting for the API quota to reset.", kind="transient")
        # Text that reads like Hermes's own creation-time block, given as a reason.
        self.later_block("t_forged_reason", at, reason="initial_status", kind=None)
        # An event that names the agent as actor, on a task not created blocked.
        self.kb.create("t_actor_later", assignee="main", at=at)
        self.kb.hold("t_actor_later", payload={"reason": "initial_status", "status": "blocked", "actor": "main"},
                     at=at)
        await self.assert_listed_at_once(at)
        self.assertEqual(len(await self.tasks()), 7)

    async def test_a_created_blocked_task_the_board_does_not_show_as_the_agent_s_own_is_listed_at_once(self):
        at = int(self.now) + 10
        # Created blocked by the CLI with no profile known, or for another agent.
        self.self_question("t_user_actor", at=at, created_by="main", blocked={
            "reason": "initial_status", "status": "blocked", "actor": "user"})
        self.self_question("t_for_writer", at=at, assignee="writer")
        # An older Hermes: no creation-time block event, or a `created` event
        # that names no assignee or status.
        self.kb.create("t_no_block_event", assignee="main", status="blocked", at=at)
        self.kb.create("t_older", assignee="main", status="blocked", at=at, payload={"parents": []})
        self.kb.event("t_older", "blocked", {"reason": "initial_status", "status": "blocked", "actor": "main"}, at)
        await self.assert_listed_at_once(at)
        self.assertEqual(len(await self.tasks()), 5)

    async def test_a_malformed_row_never_reads_as_the_agent_s_own_block(self):
        at = int(self.now) + 10
        # Names and kinds are compared as written: never trimmed or folded.
        self.self_question("t_spaced_assignee", at=at, assignee=" main")
        self.self_question("t_upper_assignee", at=at, assignee="Main")
        self.self_question("t_spaced_creator", at=at, created_by="main ", blocked={
            "reason": "initial_status", "status": "blocked", "actor": "main"})
        self.self_question("t_claimed_upper", at=at)
        self.kb.event("t_claimed_upper", "Claimed", {}, at)
        self.self_question("t_claimed_null", at=at)
        self.kb.event("t_claimed_null", "claimed", None, at)
        self.self_question("t_unknown_event", at=at)
        self.kb.event("t_unknown_event", "something_new", {}, at)
        # Payloads that are not Hermes's creation-time block, exactly.
        for task_id, blocked in (("t_not_json", "not json"), ("t_null", None), ("t_list", "[]"),
                                 ("t_kind", {"reason": "initial_status", "status": "blocked", "actor": "main",
                                             "kind": "needs_input"}),
                                 ("t_actor_spaced", {"reason": "initial_status", "status": "blocked",
                                                     "actor": " main"}),
                                 ("t_actor_missing", {"reason": "initial_status", "status": "blocked"})):
            with self.kb.db() as conn, conn:
                conn.execute("INSERT INTO tasks VALUES (?, 'Q', 'main', 'blocked', 'main', ?, NULL)", (task_id, at))
                self.kb._event(conn, task_id, "created", {"assignee": "main", "status": "blocked"}, at)
                self.kb._event(conn, task_id, "blocked", blocked, at)
        self.kb.create("t_created_not_json", assignee="main", status="blocked", at=at, payload="not json")
        self.kb.event("t_created_not_json", "blocked", {"reason": "initial_status", "status": "blocked",
                                                        "actor": "main"}, at)
        await self.assert_listed_at_once(at)
        self.assertEqual(len(await self.tasks()), 1 + 13)

    async def test_comments_edits_and_a_long_history_never_hide_a_created_blocked_task(self):
        # Past 64 events too, with Hermes's own subscription made with the task.
        at = self.self_question()
        self.kb.subscribe("t_q", late=True)
        for kind in ("commented", "edited", "reprioritized", "attached", "attachment_removed"):
            self.kb.event("t_q", kind, {}, at + 5)
        for _ in range(70):
            self.kb.event("t_q", "commented", {"author": "writer"}, at + 6)
        self.assertEqual(await self.tasks(), ["t_q", "t_1"])

    async def test_a_second_hold_after_a_resume_is_listed_at_once_with_no_claim_between(self):
        at = self.self_question()
        self.ask_about("t_q", at)
        self.assertEqual(await self.tasks(), ["t_q", "t_1"])
        # Resumed (by the person from the card, or anyone), then blocked again
        # before any worker took it: that block's actor is unknown.
        self.kb.move("t_q", "ready", "unblocked")
        self.kb.block("t_q", reason="Still waiting.", kind="needs_input", at=at + 40)
        [question, _] = await self.listed()
        self.assertEqual(question["task"], "t_q")
        self.assertNotIn("ask", question)
        # Alike for one never asked about.
        at = self.self_question("t_q2", at=at + 60)
        self.assertIn("t_q2", await self.tasks())
        self.kb.move("t_q2", "ready", "unblocked")
        self.kb.block("t_q2", kind="needs_input", at=at + 10)
        self.assertEqual(await self.tasks(), ["t_q2", "t_q", "t_1"])

    async def test_a_hold_begun_in_the_same_second_as_the_last_never_inherits_its_ask(self):
        # Synthetic schedule: the resume and the new block land in the second
        # of the asked hold, with no reading between, so `since` is the same.
        at = self.self_question()
        [entry] = [e for e in self.board.read("main") if e["task"] == "t_q"]
        task, ask = asks.validate({**ASK, "task": "t_q"})
        self.manager.asks.put(task, at, ask, hold=entry[held_tasks.HOLD])
        self.kb.move("t_q", "ready", "unblocked", at=at)
        self.kb.block("t_q", reason="Another question.", kind="needs_input", at=at)
        [again] = [e for e in self.board.read("main") if e["task"] == "t_q"]
        self.assertEqual(again["since"], entry["since"])
        self.assertNotEqual((again[held_tasks.HOLD], again["revision"]), (entry[held_tasks.HOLD], entry["revision"]))
        [question, _] = await self.listed()
        self.assertEqual((question["task"], question["reason"]), ("t_q", "Another question."))
        self.assertNotIn("ask", question)

    async def test_an_ask_kept_before_asks_named_their_hold_is_pinned_to_the_hold_it_is_attached_to(self):
        # An ask an earlier plugin kept (no hold), attached by its `since`
        # once, then never to a later hold begun in the same second.
        at = self.self_question()
        self.ask_about("t_q", at)
        [question, _] = await self.listed()
        self.assertEqual(question["ask"]["decision"], ASK["decision"])
        [entry] = [e for e in self.board.read("main") if e["task"] == "t_q"]
        self.assertEqual(json.loads(Path(self.manager.asks.path).read_text())["t_q"]["hold"],
                         entry[held_tasks.HOLD])
        self.kb.move("t_q", "ready", "unblocked", at=at)
        self.kb.block("t_q", reason="Another question.", kind="needs_input", at=at)
        # A fresh process: nothing was sent by it.
        self.manager = held_tasks.Manager("main", self.write, board=self.board, refresh_seconds=3600)
        self.manager.bridge_supports = True
        self.manager.asks = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        [question, _] = await self.listed()
        self.assertNotIn("ask", question)

    async def test_an_earlier_plugin_s_ask_is_never_attached_to_a_hold_begun_in_its_second_before_it_was_pinned(self):
        # Synthetic schedule: an ask an earlier plugin kept (no `hold`), then
        # the task resumed and blocked again in that same second, before this
        # plugin read the board. The board shows two holds of that second, so
        # which one the ask was given for cannot be told: it is not attached,
        # nor forgotten while that second's hold lasts.
        at = self.self_question()
        _, ask = asks.validate({**ASK, "task": "t_q"})
        legacy = {"t_q": {"since": at, "at": time.time(), "ask": {**ask, "asked": 5}}}
        self.asks_path.write_text(json.dumps(legacy))
        self.kb.move("t_q", "ready", "unblocked", at=at)
        self.kb.block("t_q", reason="Another question.", kind="needs_input", at=at)
        [entry] = [e for e in self.board.read("main") if e["task"] == "t_q"]
        self.assertEqual((entry["since"], entry[held_tasks.ALONE]), (at, False))
        [question, _] = await self.listed()
        self.assertEqual((question["task"], question["reason"]), ("t_q", "Another question."))
        self.assertNotIn("ask", question)
        self.assertEqual(json.loads(self.asks_path.read_text())["t_q"]["ask"], legacy["t_q"]["ask"])
        # The agent answers for the hold it sees: a fresh settled ask, for that hold.
        self.manager.asks.settle("t_q", at, "Needs you: build the safer safeguards?", hold=entry[held_tasks.HOLD],
                                 alone=entry[held_tasks.ALONE])
        [question, _] = await self.listed()
        self.assertEqual((question["ask"]["decision"], question["ask"]["settled"]),
                         ("Needs you: build the safer safeguards?", True))
        # Unblocked and blocked again in a later second: what was kept is forgotten.
        self.asks_path.write_text(json.dumps(legacy))
        self.kb.move("t_q", "ready", "unblocked", at=at + 5)
        self.kb.block("t_q", reason="A third question.", kind="needs_input", at=at + 5)
        [question, _] = await self.listed()
        self.assertNotIn("ask", question)
        self.assertNotIn("ask", json.loads(self.asks_path.read_text()).get("t_q", {}))

    async def test_a_hold_a_worker_made_or_on_another_s_task_is_the_person_s_at_once(self):
        # A worker took the task: the block is the worker's, not the agent's own.
        at = int(self.now) + 10
        self.kb.create("t_run", assignee="main", at=at)
        self.kb.move("t_run", "running", "claimed", {})
        self.kb.block("t_run", kind="needs_input", at=at + 1)
        # Assigned to another agent: its worker's block, or a hold it reports.
        self.later_block("t_other", at + 2, assignee="writer")
        # Gave up after retries: never a question of its own.
        self.kb.create("t_gave", assignee="main", at=at)
        self.kb.hold("t_gave", kind="gave_up", payload={"failures": 3}, at=at + 3)
        self.now = at + 60
        self.assertEqual(await self.tasks(), ["t_gave", "t_other", "t_run", "t_1"])

    async def test_a_team_wait_is_listed_at_once_and_reported_as_the_team_s(self):
        self.manager.decision_snapshots = True
        at = int(self.now) + 10
        self.later_block("t_team", at, reason="Waiting for the API quota to reset.", kind="transient")
        self.now = at + 1
        tasks = {t["task"]: (t["waits_on"], t["decision_owner"]) for t in await self.listed()}
        self.assertEqual(tasks, {"t_team": ("team", "team"), "t_1": ("person", "unknown")})

    async def test_a_subscription_made_after_a_hold_never_hides_it_whoever_the_task_is_assigned_to(self):
        # Hermes's subscription starts after the events already written, so
        # its wake never tells the agent of a hold written before it: in the
        # hold's second (as Hermes's kanban tool subscribes a task it creates
        # blocked) or later.
        at = self.self_question()
        self.kb.subscribe("t_q", late=True)
        self.later_block("t_later", at + 1)
        self.kb.subscribe("t_later", late=True, at=at + 30)
        self.assertEqual(await self.tasks(), ["t_later", "t_q", "t_1"])
        # Reassigned while held, to another agent and back: still listed.
        for profile in ("writer", "main"):
            self.kb.assign("t_q", profile, at=at + 40)
            self.kb.assign("t_later", profile, at=at + 40)
            self.assertEqual(await self.tasks(), ["t_later", "t_q", "t_1"])
        # A process that never sent them (a restart) lists them alike.
        self.manager = held_tasks.Manager("main", self.write, board=self.board, refresh_seconds=3600)
        self.manager.bridge_supports = True
        self.assertEqual(await self.tasks(), ["t_later", "t_q", "t_1"])

    async def test_ownership_after_a_claim_or_same_second_subscription_replacement(self):
        self.manager.decision_snapshots = True
        at = int(self.now) + 10
        for task_id, kind, blocked_at in (("t_q", "needs_input", at + 5), ("t_same", "needs_input", at),
                                          ("t_team", "transient", at + 5)):
            self.kb.create(task_id, assignee="writer", at=at)
            self.kb.subscribe(task_id, late=True, at=at)
            self.kb.block(task_id, reason="Which client?", kind=kind, at=blocked_at)
        # Made with `t_1`, before its hold at 2 000.
        self.kb.subscribe("t_1", at=1_000)
        self.assertEqual(await self.tasks(), [])
        for task_id in ("t_q", "t_team", "t_1"):
            self.kb.delivered(task_id)
        with self.kb.db() as conn, conn:
            conn.execute("DELETE FROM kanban_notify_subs WHERE task_id = 't_same'")
        self.kb.subscribe("t_same", late=True, at=at)
        self.assertEqual({t["task"]: t.get(held_tasks.WOKEN, False) for t in self.board.read("main")},
                         dict.fromkeys(("t_q", "t_same", "t_team", "t_1"), False))
        owners = {"t_q": "unknown", "t_same": "unknown", "t_team": "team", "t_1": "unknown"}
        self.assertEqual({t["task"]: t["decision_owner"] for t in await self.listed()}, owners)
        self.restart()
        self.assertEqual({t["task"]: t["decision_owner"] for t in await self.listed()}, owners)

    async def test_a_wake_delivered_before_this_plugin_saw_it_cannot_be_told_and_lists_the_hold(self):
        # The cursor past the hold: made after it, or made before it and
        # moved past it once the agent was woken. The board does not say
        # which, and no record says this plugin saw it before: unknown
        # ownership stays visible (ADR 0080). A team wait stays the team's.
        self.manager.decision_snapshots = True
        at = int(self.now) + 10
        for task_id, kind in (("t_q", "needs_input"), ("t_team", "transient")):
            self.kb.create(task_id, assignee="writer", at=at)
            self.kb.subscribe(task_id, late=True)
            self.kb.block(task_id, reason="Which client?", kind=kind, at=at + 5)
            self.kb.delivered(task_id)
        owners = {t["task"]: t["decision_owner"] for t in await self.listed()}
        self.assertEqual(owners, {"t_q": "unknown", "t_team": "team", "t_1": "unknown"})

    async def test_a_subscription_made_after_a_hold_with_the_clock_set_back_never_hides_it(self):
        # Synthetic times: the wall clock goes back an hour between the hold
        # and a later subscription, or stays in the hold's second. Its cursor
        # starts past the hold, whatever its `created_at` says.
        at = int(self.now) + 10
        for task_id, made in (("t_back", at - 3_600), ("t_same", at), ("t_day", at - 86_400)):
            self.later_block(task_id, at)
            self.kb.subscribe(task_id, late=True, at=made)
        self.assertEqual(sorted(await self.tasks()), ["t_1", "t_back", "t_day", "t_same"])
        self.restart()
        self.assertEqual(sorted(await self.tasks()), ["t_1", "t_back", "t_day", "t_same"])

    async def test_a_shown_ask_whose_file_is_lost_stays_on_its_card_whoever_the_task_is_assigned_to(self):
        # Synthetic: the asks' file removed, then replaced by an empty one,
        # while the hold goes on. Its card keeps its question, a woken hold's too.
        at = self.self_question()
        self.ask_about("t_q", at)
        self.kb.subscribe("t_1")
        self.ask_about("t_1", 2_000)
        before = {t["task"]: t["ask"] for t in await self.listed()}
        self.assertEqual(set(before), {"t_q", "t_1"})
        path = Path(self.manager.asks.path)
        path.unlink()
        self.assertEqual({t["task"]: t.get("ask") for t in await self.listed()}, before)
        path.write_text("{}")
        self.assertEqual({t["task"]: t.get("ask") for t in await self.listed()}, before)
        for profile in ("writer", "main"):
            self.kb.assign("t_q", profile, at=at + 40)
            self.kb.assign("t_1", profile, at=at + 40)
            self.assertEqual({t["task"]: t.get("ask") for t in await self.listed()}, before)
        # Once the hold ends and another begins, the question is not the new card's.
        self.kb.move("t_q", "ready", "unblocked", at=at + 50)
        self.kb.block("t_q", reason="Still waiting.", kind="needs_input", at=at + 60)
        listed = {t["task"]: t.get("ask") for t in await self.listed()}
        self.assertEqual(listed, {"t_q": None, "t_1": before["t_1"]})

    async def test_asks_that_cannot_be_read_delay_new_holds_until_recovery(self):
        self.manager.decision_snapshots = True
        at = self.self_question()
        self.ask_about("t_q", at)
        self.kb.subscribe("t_1")
        self.ask_about("t_1", 2_000)
        # Woken, never asked about while the asks read: a bare input block,
        # and an explicit team wait.
        for task_id, kind in (("t_quiet", "needs_input"), ("t_team_quiet", "dependency")):
            self.kb.create(task_id, assignee="writer", at=at)
            self.kb.subscribe(task_id, late=True)
            self.kb.block(task_id, kind=kind, at=at + 1)
        # An explicit team wait no subscription wakes the agent for: listed, the team's.
        self.later_block("t_team", at + 2, reason="Waiting for the API quota to reset.", kind="transient")
        before = {t["task"]: t.get("ask") for t in await self.listed()}
        self.assertEqual(set(before), {"t_q", "t_1", "t_team"})
        saved = self.asks_path.read_text()
        self.asks_path.write_text("not json")
        sent = len(self.sent)
        with self.assertLogs("enclos.held_tasks", "ERROR"):
            await self.manager.refresh(force=True)
        self.self_question("t_new", at=at + 30)
        self.later_block("t_late", at + 31)
        self.kb.subscribe("t_late", late=True)
        self.kb.create("t_woken", assignee="writer", at=at)
        self.kb.subscribe("t_woken", late=True)
        self.kb.block("t_woken", kind="needs_input", at=at + 32)
        await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        self.assertEqual(self.asks_path.read_text(), "not json")
        self.asks_path.write_text(saved)
        listed = await self.listed()
        self.assertEqual({t["task"]: t.get("ask") for t in listed}, {"t_new": None, "t_late": None, **before})
        self.assertEqual(next(t["decision_owner"] for t in listed if t["task"] == "t_team"), "team")

    async def test_unreadable_asks_do_not_replace_a_list_awaiting_ack(self):
        await self.listed()
        self.answer = None
        self.ask()
        await self.manager.refresh(force=True)
        pending = self.sent[-1]
        self.assertIn("ask", pending["tasks"][0])
        sent = len(self.sent)

        self.asks_path.write_text("{not json")
        with self.assertLogs("enclos.held_tasks", "ERROR"):
            await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        self.assertEqual(self.asks_path.read_text(), "{not json")
        self.asks_path.unlink()
        await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        self.assertFalse(self.asks_path.exists())

    async def test_legacy_projection_keeps_a_failure_team_owned_until_an_ask(self):
        self.manager.decision_snapshots = False
        self.kb.create("t_failed")
        self.kb.hold("t_failed", kind="gave_up", payload={"failures": 3}, at=3_000)
        failed = next(item for item in await self.listed() if item["task"] == "t_failed")
        self.assertEqual(failed["waits_on"], "team")
        self.ask_about("t_failed", 3_000)
        failed = next(item for item in await self.listed() if item["task"] == "t_failed")
        self.assertEqual(failed["waits_on"], "person")

    async def test_unreadable_asks_freeze_even_an_acknowledged_projection(self):
        at = self.self_question()
        self.ask_about("t_q", at)
        await self.listed()
        sent = len(self.sent)

        # A second question was saved but has not reached the bridge.
        self.later_block("t_new", at + 30)
        self.ask_about("t_new", at + 30)
        saved = self.asks_path.read_text()
        self.asks_path.write_text("{bad json")
        self.kb.move("t_q", "ready", "unblocked")
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)

        self.asks_path.write_text(saved)
        found = {item["task"]: item.get("ask", {}).get("decision") for item in await self.listed()}
        self.assertEqual(found, {"t_new": ASK["decision"], "t_1": None})

    async def test_write_finishing_after_stop_does_not_seed_the_next_connection(self):
        manager = self.manager
        manager.bridge_supports = True
        entered, finish = asyncio.Event(), asyncio.Event()
        write = manager.write

        async def stalled(message):
            entered.set()
            await finish.wait()
            return True

        manager.write = stalled
        refresh = asyncio.create_task(manager.refresh())
        await entered.wait()
        manager.stop()
        manager.write = write
        finish.set()
        await refresh

        await manager.refresh()
        self.assertEqual([item["task"] for item in self.sent[-1]["tasks"]], ["t_1"])

    async def restarted_unreadable(self):
        """Synthetic: a list with an asked card (`t_q`), a bare one (`t_1`)
        and an explicit team wait (`t_team`) acknowledged, a woken hold never
        asked about (`t_quiet`), then a gateway restart with the file of asks
        corrupt. Returns the file as it was, and the number of messages sent."""
        self.manager.decision_snapshots = True
        at = self.self_question()
        self.ask_about("t_q", at)
        self.kb.create("t_quiet", assignee="writer", at=at)
        self.kb.subscribe("t_quiet", late=True)
        self.kb.block("t_quiet", kind="needs_input", at=at + 1)
        self.later_block("t_team", at + 2, reason="Waiting for the API quota to reset.", kind="transient")
        owners = {t["task"]: (t.get("ask", {}).get("decision"), t["decision_owner"]) for t in await self.listed()}
        self.assertEqual(owners, {"t_q": (ASK["decision"], "person"), "t_1": (None, "unknown"),
                                  "t_team": (None, "team")})
        saved = json.loads(self.asks_path.read_text())
        self.restart()
        self.asks_path.write_text("{not json")
        return at, saved, len(self.sent)

    async def test_asks_that_cannot_be_read_at_a_restart_leave_the_cards_stale_and_never_replace_them(self):
        at, _, sent = await self.restarted_unreadable()
        # Any list would replace `t_q`'s card without its question, or release
        # it: the cards stand as last sent, stale (ADR 0080), said once, and
        # the file is not written over.
        with self.assertLogs("enclos.held_tasks", "WARNING") as logs:
            await self.manager.refresh(force=True)
        self.assertTrue(any("stand as last sent" in line for line in logs.output))
        with self.assertNoLogs("enclos.held_tasks", "WARNING"):
            await self.manager.refresh(force=True)
        # Holds begun since, one Hermes wakes the agent for among them, and a
        # release of one of the cards: still nothing a list could say without
        # replacing the others. No team wait is ever sent as the person's.
        self.later_block("t_new", at + 30)
        self.kb.create("t_woken", assignee="writer", at=at)
        self.kb.subscribe("t_woken", late=True)
        self.kb.block("t_woken", kind="needs_input", at=at + 31)
        self.kb.move("t_quiet", "ready", "unblocked")
        await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        for task_id in ("t_q", "t_team", "t_1"):
            self.kb.move(task_id, "ready", "unblocked")
        await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        self.assertEqual(self.asks_path.read_text(), "{not json")

    async def test_asks_that_cannot_be_read_at_a_restart_release_the_last_card_once_its_hold_ends(self):
        # Synthetic: the only held task's card was acknowledged, then the
        # gateway restarts with the file of asks corrupt, and the hold ends.
        self.manager.decision_snapshots = True
        self.assertEqual(await self.tasks(), ["t_1"])
        self.restart()
        self.asks_path.write_text("{not json")
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            await self.manager.refresh(force=True)
        sent = len(self.sent)
        self.kb.move("t_1", "ready", "unblocked")
        await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent + 1)
        self.assertEqual((self.sent[-1]["type"], self.sent[-1]["tasks"]), ("held_tasks.snapshot", []))
        # Without snapshots, alike.
        self.kb.create("t_2")
        self.kb.hold("t_2", payload={"kind": "needs_input"}, at=3_000)
        self.manager.decision_snapshots = False
        self.restart()
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent + 1)
        self.kb.move("t_2", "ready", "unblocked")
        await self.manager.refresh(force=True)
        self.assertEqual((self.sent[-1]["type"], self.sent[-1]["tasks"]), ("held_tasks", []))

    async def test_asks_that_read_again_after_a_restart_restore_every_card_as_it_was(self):
        at, saved, sent = await self.restarted_unreadable()
        with self.assertLogs("enclos.held_tasks", "WARNING"):
            await self.manager.refresh(force=True)
        self.later_block("t_new", at + 30)
        await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        # The file is repaired: the cards come back as they were, the team
        # wait still the team's, and the hold begun since is listed.
        self.asks_path.unlink()
        self.asks_path.write_text(json.dumps(saved))
        owners = {t["task"]: (t.get("ask", {}).get("decision"), t["decision_owner"]) for t in await self.listed()}
        self.assertEqual(owners, {"t_q": (ASK["decision"], "person"), "t_1": (None, "unknown"),
                                  "t_team": (None, "team"), "t_new": (None, "unknown")})

    async def test_only_a_list_the_bridge_acknowledged_shows_its_holds(self):
        # Synthetic: the writer fails; the bridge refuses a list while it is
        # being written; a connection ends before the bridge answers; then
        # the bridge acknowledges. A hold is shown only by the bridge's `ack`
        # (it stored the list; no claim of delivery to a device); then a
        # subscription that will wake the agent leaves the others with it (a
        # synthetic cursor before the hold).
        def shown(task):
            return json.loads(self.asks_path.read_text()).get(task, {}).get("shown") if self.asks_path.exists() \
                else None

        async def woken_leaves():
            self.kb.subscribe("t_1")
            listed = await self.tasks()
            self.kb.unsubscribe_all()
            return listed == []

        self.accept = False
        self.assertEqual(await self.tasks(), ["t_1"])
        self.assertTrue(await woken_leaves())
        self.accept, self.answer = True, "refuse"
        self.assertEqual(await self.tasks(), ["t_1"])
        self.assertTrue(await woken_leaves())
        self.assertIsNone(shown("t_1"))
        # Taken by the writer, unanswered when the connection ends: an `ack`
        # naming it then (another connection's id) shows nothing.
        self.answer = None
        self.assertEqual(await self.tasks(), ["t_1"])
        unanswered = self.sent[-1]["id"]
        self.manager.stop()
        self.manager.acknowledged(unanswered)
        self.assertTrue(await woken_leaves())
        self.assertIsNone(shown("t_1"))
        # Acknowledged once the write returned: shown, and recorded for a restart.
        self.assertEqual(await self.tasks(), ["t_1"])
        self.manager.acknowledged(self.sent[-1]["id"])
        await self.manager._recording
        self.assertIs(shown("t_1"), True)
        self.assertFalse(await woken_leaves())
        self.restart()
        self.assertFalse(await woken_leaves())
        # The bridge answers in order: an older list's late `ack` never
        # replaces a newer one's.
        self.later_block("t_2", 3_000)
        self.assertEqual(await self.tasks(), ["t_2", "t_1"])
        older = self.sent[-1]["id"]
        self.kb.move("t_2", "ready", "unblocked")
        self.assertEqual(await self.tasks(), ["t_1"])
        self.manager.acknowledged(self.sent[-1]["id"])
        self.manager.acknowledged(older)
        self.assertEqual(set(self.manager._shown), {"t_1"})
        await self.manager._recording
        self.assertEqual((shown("t_1"), shown("t_2")), (True, None))

    async def test_a_list_refused_while_it_is_written_is_sent_again(self):
        # Synthetic: the refusal reaches the manager before the write returns.
        manager = self.manager
        manager.bridge_supports = True
        self.answer = "refuse"
        await manager.refresh()
        self.answer = "ack"
        await manager.refresh()
        self.assertEqual([[t["task"] for t in m["tasks"]] for m in self.sent], [["t_1"], ["t_1"]])
        self.assertEqual(set(manager._shown), {"t_1"})

    async def test_an_incomplete_reading_forgets_no_ask_and_sends_no_snapshot(self):
        # Synthetic: the board's reading fails once the agent asked about a
        # hold the last good reading did not have.
        self.manager.decision_snapshots = True
        await self.listed()
        sent = len(self.sent)
        at = self.self_question()
        self.ask_about("t_q", at)
        with patch.object(self.board, "_read_board", side_effect=OSError("synthetic: board unavailable")), \
                self.assertLogs("enclos.held_tasks", "WARNING"):
            await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        self.assertIn("t_q", json.loads(Path(self.manager.asks.path).read_text()))
        # The board reads again: the card has its question.
        [question, _] = await self.listed()
        self.assertEqual((question["task"], question["ask"]["decision"]), ("t_q", ASK["decision"]))
        # A legacy list also replaces the bridge's entire projection.
        self.manager.decision_snapshots = False
        self.restart()
        sent = len(self.sent)
        at = self.self_question("t_q2", at=at + 1)
        self.ask_about("t_q2", at)
        with patch.object(self.board, "_read_board", side_effect=OSError("synthetic: board unavailable")), \
                self.assertLogs("enclos.held_tasks", "WARNING"):
            await self.manager.refresh(force=True)
        self.assertEqual(len(self.sent), sent)
        self.assertIn("t_q2", json.loads(Path(self.manager.asks.path).read_text()))
        self.assertEqual(await self.tasks(), ["t_q2", "t_q", "t_1"])

    async def test_an_ask_saved_while_the_board_is_read_survives_a_wall_clock_set_back(self):
        # Synthetic schedule and clock: while a reading is under way, a hold
        # it lacks begins and the agent asks about it, with the wall clock
        # set back an hour since the reading began.
        read = self.board.read
        at = int(self.now) + 10

        def reading(profile):
            found = read(profile)
            self.self_question("t_q", at=at)
            entry = next(e for e in read(profile) if e["task"] == "t_q")
            task, ask = asks.validate({**ASK, "task": "t_q"})
            with patch.object(asks.time, "time", return_value=time.time() - 3_600):
                self.manager.asks.put(task, entry["since"], ask, hold=entry[held_tasks.HOLD])
            return found

        with patch.object(self.board, "read", reading):
            self.assertEqual(await self.tasks(), ["t_1"])
        self.assertIn("t_q", json.loads(self.asks_path.read_text()))
        [question, _] = await self.listed()
        self.assertEqual((question["task"], question["ask"]["decision"]), ("t_q", ASK["decision"]))

    async def test_an_ask_on_a_woken_hold_is_kept_while_the_hold_is_left_out(self):
        self.ask()
        self.kb.subscribe("t_1")
        self.kb.create("t_2")
        self.kb.hold("t_2", at=3_000)
        self.kb.subscribe("t_2")
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])

    async def test_another_board_s_subscription_is_read_on_that_board(self):
        self.kb.add_board("ops")
        self.kb.create("t_1", board="ops")
        self.kb.hold("t_1", board="ops", at=3_000)
        self.kb.subscribe("t_1", board="ops")
        self.assertEqual([t["task"] for t in await self.listed()], ["t_1"])


class ManagerAcrossEventLoops(FakeBoardCase):
    """A manager reused across event loops never leaves an unretrieved lock error."""

    def test_acknowledging_across_event_loops_records_without_loop_errors(self):
        path = Path(self.temporary.name) / "main.sock.held-asks.json"
        store = asks.Asks(str(path))
        sent = []
        ack_during_write = True

        async def write(message):
            sent.append(message)
            if ack_during_write and message["type"] in ("held_tasks", "held_tasks.snapshot"):
                manager.acknowledged(message["id"])
            return True

        manager = held_tasks.Manager("main", write, board=self.board, refresh_seconds=3600)
        manager.bridge_supports = True
        manager.asks = store

        self.kb.create("t_1")
        self.kb.hold("t_1", at=2_000)
        errors = []

        async def run(ack_after=False):
            loop = asyncio.get_running_loop()
            loop.set_exception_handler(lambda _loop, context: errors.append(context))
            # A Lock binds to its loop only if acquiring it has to wait.
            async with manager._loop_lock():
                refresh = asyncio.create_task(manager.refresh(force=True))
                await asyncio.sleep(0)
            await refresh
            if ack_after:
                manager.acknowledged(sent[-1]["id"])
                if manager._recording is not None:
                    await manager._recording
            await asyncio.sleep(0)

        # First loop: ack while write runs; second loop: another hold, ack while write runs.
        asyncio.run(run())
        self.kb.create("t_2")
        self.kb.hold("t_2", at=3_000)
        asyncio.run(run())
        # Third loop: ack after write returned, spawning `_record_now` on the new loop.
        ack_during_write = False
        self.kb.create("t_3")
        self.kb.hold("t_3", at=4_000)
        asyncio.run(run(ack_after=True))

        self.assertEqual(errors, [])
        recorded = json.loads(path.read_text())
        self.assertEqual({task: entry.get("shown") for task, entry in recorded.items()},
                         {"t_1": True, "t_2": True, "t_3": True})


class AnswerWakes(FakeBoardCase, unittest.IsolatedAsyncioTestCase):
    """An answer to a held task's question (its ask `settled`) wakes the agent
    once, with its own event, while the same hold stands: a person's message
    the agent's running turn took in (Hermes's redirect) is not kept for a turn
    of its own, so the channel hands each answer to the agent itself."""

    def setUp(self):
        super().setUp()
        self.sent: list[dict] = []
        self.woken: list[tuple] = []
        # Whether Hermes accepts each wake.
        self.accept = True
        self.asks_path = Path(self.temporary.name) / "main.sock.held-asks.json"
        for task, at in (("t_1", 2_000), ("t_2", 3_000)):
            self.kb.create(task)
            self.kb.hold(task, payload={"reason": "Which client?", "kind": "needs_input"}, at=at)
        self.manager = self.new_manager()

    def new_manager(self):
        manager = held_tasks.Manager("main", self.write, board=self.board, refresh_seconds=3600)
        manager.bridge_supports = True
        manager.asks = asks.Asks(str(self.asks_path))
        manager.answered = self.wake
        return manager

    async def write(self, message):
        self.sent.append(message)
        if message["type"] in ("held_tasks", "held_tasks.snapshot"):
            self.manager.acknowledged(message["id"])
        return True

    async def wake(self, entry):
        self.woken.append((entry["task"], entry[held_tasks.HOLD], entry["ask"]["decision"]))
        return self.accept

    def entry(self, task):
        return next(entry for entry in self.board.read("main") if entry["task"] == task)

    def ask(self, task, decision="Which client is the report for?"):
        held = self.entry(task)
        self.manager.asks.put(task, held["since"], {**asks.validate({**ASK, "task": task, "decision": decision})[1]},
                              hold=held[held_tasks.HOLD])

    def answer(self, task):
        held = self.entry(task)
        self.manager.asks.settle(task, held["since"], held["title"], hold=held[held_tasks.HOLD])

    async def test_an_answer_wakes_the_agent_once_however_often_the_board_is_read(self):
        self.ask("t_1")
        await self.manager.refresh(force=True)
        self.assertEqual(self.woken, [])
        self.answer("t_1")
        await self.manager.refresh(force=True)
        await self.manager.refresh(force=True)
        self.assertEqual(self.woken, [("t_1", self.entry("t_1")[held_tasks.HOLD], ASK["decision"])])

    async def test_neither_a_reconnect_nor_a_restart_wakes_an_answer_again(self):
        self.ask("t_1")
        self.answer("t_1")
        await self.manager.refresh(force=True)
        self.manager.stop()
        await self.manager.refresh(force=True)
        self.manager = self.new_manager()
        await self.manager.refresh(force=True)
        self.assertEqual([task for task, *_ in self.woken], ["t_1"])

    async def test_two_answers_wake_the_agent_separately_in_the_order_they_came(self):
        # The board lists t_2 (the newer hold) first; t_1 was answered first.
        self.ask("t_1", "Which client?")
        self.ask("t_2", "Which month?")
        self.answer("t_1")
        self.answer("t_2")
        await self.manager.refresh(force=True)
        self.assertEqual([(task, decision) for task, _, decision in self.woken],
                         [("t_1", "Which client?"), ("t_2", "Which month?")])

    async def test_an_answered_card_stays_listed_until_its_hold_ends_and_a_new_question_wakes_anew(self):
        self.ask("t_1", "Which client?")
        self.answer("t_1")
        await self.manager.refresh(force=True)
        await self.manager.refresh(force=True)
        [card] = [t for t in self.sent[-1]["tasks"] if t["task"] == "t_1"]
        self.assertEqual((card["ask"]["decision"], card["ask"]["settled"]), ("Which client?", True))
        # Asked again on the same hold, and answered: a new answer, its own wake.
        self.ask("t_1", "Which client, then?")
        self.answer("t_1")
        await self.manager.refresh(force=True)
        self.assertEqual([decision for *_, decision in self.woken], ["Which client?", "Which client, then?"])
        # The hold ends: the card goes, and nothing more is woken.
        self.kb.move("t_1", "ready", "unblocked")
        await self.manager.refresh(force=True)
        self.assertEqual([t["task"] for t in self.sent[-1]["tasks"]], ["t_2"])
        self.assertEqual(len(self.woken), 2)

    async def test_a_wake_hermes_did_not_accept_is_tried_again_and_later_answers_wait_behind_it(self):
        self.ask("t_1", "Which client?")
        self.ask("t_2", "Which month?")
        self.answer("t_1")
        self.answer("t_2")
        self.accept = False
        await self.manager.refresh(force=True)
        self.assertEqual([task for task, *_ in self.woken], ["t_1"])
        self.assertEqual([t["task"] for t in self.sent[-1]["tasks"]], ["t_2", "t_1"])
        self.accept = True
        await self.manager.refresh(force=True)
        await self.manager.refresh(force=True)
        self.assertEqual([task for task, *_ in self.woken], ["t_1", "t_1", "t_2"])

    async def test_a_wake_that_raises_still_lists_the_tasks_and_is_tried_again(self):
        self.ask("t_1")
        self.answer("t_1")
        self.manager.answered = AsyncMock(side_effect=RuntimeError("the gateway is stopping"))
        with self.assertLogs("enclos.held_tasks", logging.WARNING):
            await self.manager.refresh(force=True)
        self.assertEqual([t["task"] for t in self.sent[-1]["tasks"]], ["t_2", "t_1"])
        self.manager.answered = self.wake
        await self.manager.refresh(force=True)
        self.assertEqual([task for task, *_ in self.woken], ["t_1"])

    async def test_an_answer_the_agent_made_up_for_a_hold_it_never_handed_over_wakes_no_one(self):
        self.kb.subscribe("t_1")
        self.answer("t_1")
        await self.manager.refresh(force=True)
        self.assertEqual(self.woken, [])

    async def test_an_answer_whose_wake_cannot_be_recorded_still_lists_the_tasks_and_is_not_woken_again(self):
        self.ask("t_1")
        self.answer("t_1")
        with patch.object(asks.Asks, "answer_woken", side_effect=OSError("disk full")):
            with self.assertLogs("enclos.held_tasks", logging.WARNING):
                await self.manager.refresh(force=True)
            self.assertEqual([t["task"] for t in self.sent[-1]["tasks"]], ["t_2", "t_1"])
            await self.manager.refresh(force=True)
        self.assertEqual([task for task, *_ in self.woken], ["t_1"])
        # Recorded at a later reading: a restart then wakes it no more.
        await self.manager.refresh(force=True)
        self.manager = self.new_manager()
        await self.manager.refresh(force=True)
        self.assertEqual([task for task, *_ in self.woken], ["t_1"])

    async def test_a_wake_hermes_took_as_the_connection_ended_is_not_woken_again_after_a_reconnect(self):
        self.ask("t_1")
        self.answer("t_1")
        taken, go_on = asyncio.Event(), asyncio.Event()
        woken = []

        async def wake(entry):
            # Hermes queued the wake; the adapter has not returned yet when the connection ends.
            woken.append(entry["task"])
            taken.set()
            await go_on.wait()
            return True
        self.manager.answered = wake
        self.manager.start()
        await asyncio.wait_for(taken.wait(), 5)
        # The bridge's connection ends: the reading in progress is cancelled with it.
        self.manager.stop()
        await asyncio.sleep(0)
        # The shielded admission finishes and records its receipt independently of that runner.
        go_on.set()
        for _ in range(500):
            attached = {entry["task"]: entry for entry in self.manager.asks.attach(self.board.read("main"))}
            if attached["t_1"].get(held_tasks.ANSWER_WOKEN):
                break
            await asyncio.sleep(0.01)
        # A new connection reads after the first admission and must not queue it again.
        self.manager.bridge_supports = True
        await self.manager.refresh(force=True)
        self.assertEqual(woken, ["t_1"])
        self.assertEqual([t["task"] for t in self.sent[-1]["tasks"]], ["t_2", "t_1"])
        self.manager.stop()
        self.manager = self.new_manager()
        await self.manager.refresh(force=True)
        self.assertEqual(woken, ["t_1"])

    async def test_an_answer_whose_hold_ended_before_its_wake_is_not_woken(self):
        self.ask("t_1", "Which client?")
        self.ask("t_2", "Which month?")
        self.answer("t_1")
        self.answer("t_2")
        woken = []

        async def wake(entry):
            woken.append(entry["task"])
            if entry["task"] == "t_1":
                # The agent's turn for the first answer unblocks the second task.
                self.kb.move("t_2", "ready", "unblocked")
            return True
        self.manager.answered = wake
        await self.manager.refresh(force=True)
        await self.manager.refresh(force=True)
        self.assertEqual(woken, ["t_1"])

    async def test_an_answer_asked_anew_before_its_wake_is_not_woken_for_the_old_question(self):
        self.ask("t_1", "Which client?")
        self.ask("t_2", "Which month?")
        self.answer("t_1")
        self.answer("t_2")
        woken = []

        async def wake(entry):
            woken.append((entry["task"], entry["ask"]["decision"]))
            if entry["task"] == "t_1":
                # The agent's turn for the first answer asks the second task's question anew.
                self.ask("t_2", "Which month, then?")
            return True
        self.manager.answered = wake
        await self.manager.refresh(force=True)
        await self.manager.refresh(force=True)
        self.assertEqual(woken, [("t_1", "Which client?")])

    async def test_a_settled_ask_kept_before_answers_were_stamped_stays_listed_and_wakes_no_one(self):
        self.ask("t_1")
        # As a plugin before this change settled it: no `answered` stamp.
        kept = json.loads(self.asks_path.read_text())
        kept["t_1"]["ask"]["settled"] = True
        self.asks_path.write_text(json.dumps(kept))
        await self.manager.refresh(force=True)
        await self.manager.refresh(force=True)
        self.assertEqual(self.woken, [])
        [card] = [t for t in self.sent[-1]["tasks"] if t["task"] == "t_1"]
        self.assertIs(card["ask"]["settled"], True)
        # The person answers again: that answer is recorded with its stamp, and wakes the agent.
        self.answer("t_1")
        await self.manager.refresh(force=True)
        self.assertEqual([task for task, *_ in self.woken], ["t_1"])


@unittest.skipUnless(os.environ.get("ENCLOS_HERMES_SOURCE"), "optional real Hermes checkout")
class NativeHermesAnswerWakes(unittest.TestCase):
    """Two answers while the agent's turn runs, through Hermes's own in-process busy-session lane
    and its post-turn drain, the agent's turn stood in for (`native_answer_wake_fixture.py` says
    what is real there and what is not)."""

    def test_two_answers_in_one_turn_each_run_as_a_turn_of_their_own_after_it(self):
        fixture = Path(__file__).with_name("native_answer_wake_fixture.py")
        result = subprocess.run([sys.executable, "-I", str(fixture)], capture_output=True, text=True,
                                timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        found = json.loads(result.stdout.strip().splitlines()[-1])
        first, second = found["tasks"]
        steps = found["steps"]
        self.assertEqual(steps["asked"], [])
        # Each answer is its own internal event in Hermes's FIFO, in the turn's own session, in
        # the order the person answered: never the person's text, never a gateway command.
        self.assertEqual(len(steps["answered"]), 2)
        for event, task in zip(steps["answered"], (first, second)):
            self.assertEqual((event["internal"], event["control"], event["key"]), (True, False, found["key"]))
            self.assertIn(task, event["text"])
        # Read again, reconnected, restarted: neither is queued twice.
        for step in ("read_again", "reconnected", "restarted"):
            self.assertEqual(steps[step], steps["answered"], step)
        # While the person's turn runs, it is the only turn.
        self.assertEqual(found["turns_before_end"], 1)
        person, *wakes = found["turns"]
        self.assertEqual((person["text"], person["internal"]), ("Plan my week", False))
        # It ends: Hermes's post-turn drain hands the stand-in turn each answer once, in order, in
        # the same session, each a turn of its own naming its task alone; nothing is left queued.
        self.assertEqual(len(wakes), 2)
        for turn, task, other in zip(wakes, (first, second), (second, first)):
            self.assertEqual((turn["internal"], turn["key"]), (True, found["key"]))
            self.assertIn(task, turn["text"])
            self.assertNotIn(other, turn["text"])
        self.assertEqual(found["left"], {"slot": False, "overflow": 0, "active": False})


@unittest.skipUnless(os.environ.get("ENCLOS_HERMES_SOURCE"), "optional real Hermes checkout")
class NativeHermesHeldTasks(unittest.TestCase):
    """Against a real Hermes, on boards in a temporary home: no dispatcher or worker runs."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        home = Path(self.temporary.name) / "hermes"
        home.mkdir()
        env = patch.dict(os.environ, {"HERMES_HOME": str(home), "HERMES_KANBAN_HOME": str(home)})
        env.start()
        self.addCleanup(env.stop)
        for pin in ("HERMES_KANBAN_DB", "HERMES_KANBAN_BOARD", "HERMES_KANBAN_TASK"):
            os.environ.pop(pin, None)
        sys.path.insert(0, os.environ["ENCLOS_HERMES_SOURCE"])
        self.addCleanup(sys.path.remove, os.environ["ENCLOS_HERMES_SOURCE"])
        self.board = held_tasks.native()
        self.kb = self.board.kb
        from hermes_cli.kanban_db_connect import connect
        self.conn = connect()
        self.addCleanup(self.conn.close)

    def held(self, title="Write the weekly report", created_by="main", assignee="writer", reason="Which client?"):
        task_id = self.kb.create_task(self.conn, title=title, assignee=assignee, created_by=created_by)
        self.assertTrue(self.kb.block_task(self.conn, task_id, reason=reason, kind="needs_input"))
        return task_id

    def latest(self, conn, task_id):
        return "e:%d" % max(event.id for event in self.kb.list_events(conn, task_id))

    def test_the_plugin_s_dispatch_hook_is_one_hermes_fires(self):
        from hermes_cli.plugins import VALID_HOOKS
        self.assertIn("on_kanban_dispatch_tick", VALID_HOOKS)

    def test_a_blocked_task_is_reported_and_resumed_with_a_fresh_retry_budget(self):
        task_id = self.held()
        self.held(title="Someone else's", created_by="research")
        [task] = self.board.read("main")
        self.assertEqual({k: task[k] for k in ("task", "title", "assignee", "reason", "revision", "resume")}, {
            "task": task_id, "title": "Write the weekly report", "assignee": "writer", "reason": "Which client?",
            "revision": self.latest(self.conn, task_id), "resume": held_tasks.RESUME})
        self.assertLessEqual(abs(task["since"] - time.time()), 60)
        self.board.resume("main", task_id, task["revision"])
        native = self.kb.get_task(self.conn, task_id)
        # The retry budget is Hermes's `consecutive_failures`, a public Task
        # field; unblock_task resets it.
        self.assertEqual((native.status, native.consecutive_failures), ("ready", 0))
        self.assertEqual(self.board.read("main"), [])

    def test_a_hermes_that_does_not_name_its_statuses_still_reports_its_blocked_tasks_as_they_change(self):
        # An older Hermes: its kanban_db has no VALID_STATUSES, and its
        # list_tasks refuses `triage`, a status it does not have. Read through
        # this Hermes's own functions otherwise, never its writer.
        real = self.kb
        statuses = frozenset(real.VALID_STATUSES) - {"triage"}
        asked, refused, told, opened = [], [], [], []

        def list_tasks(conn, *, status=None, **rest):
            asked.append(status)
            if status is not None and status not in statuses:
                refused.append(status)
                raise ValueError(f"status must be one of {sorted(statuses)}")
            return real.list_tasks(conn, status=status, **rest)

        class OlderHermes:
            def __getattr__(self, name):
                if name == "VALID_STATUSES":
                    raise AttributeError(name)
                return list_tasks if name == "list_tasks" else getattr(real, name)

        older = OlderHermes()
        self.assertFalse(hasattr(older, "VALID_STATUSES"))
        board = held_tasks.Board(older, lambda **kwargs: opened.append(kwargs))

        class Told(logging.Handler):
            def emit(self, record):
                told.append(record.getMessage())

        handler = Told(logging.WARNING)
        logging.getLogger("enclos.held_tasks").addHandler(handler)
        self.addCleanup(logging.getLogger("enclos.held_tasks").removeHandler, handler)

        def reading():
            return [{k: task[k] for k in ("task", "reason", "revision", "resume")} for task in board.read("main")]

        task_id = self.held(reason="Which client?")
        first = reading()
        first_revision = self.latest(self.conn, task_id)
        # Its hold changes: resumed on the board, then blocked for another cause.
        self.assertTrue(real.unblock_task(self.conn, task_id))
        self.assertTrue(real.block_task(self.conn, task_id, reason="It needs a browser.", kind="capability"))
        self.assertEqual(real.get_task(self.conn, task_id).status, "blocked")
        changed = reading()
        changed_revision = self.latest(self.conn, task_id)
        self.assertNotEqual(first_revision, changed_revision)
        # Then it is no longer held.
        self.assertTrue(real.unblock_task(self.conn, task_id))
        released = reading()
        self.maxDiff = None
        self.assertEqual({
            "readings": [first, changed, released], "asked": asked, "refused": refused, "told": told,
            "writer opened": opened,
        }, {
            "readings": [
                [{"task": task_id, "reason": "Which client?", "revision": first_revision,
                  "resume": held_tasks.RESUME}],
                [{"task": task_id, "reason": "It needs a browser.", "revision": changed_revision,
                  "resume": held_tasks.RESUME}],
                [],
            ],
            "asked": ["blocked"] * 3, "refused": [], "told": [], "writer opened": [],
        })

    def test_a_blocked_card_read_while_triage_was_named_follows_its_task_once_this_hermes_stops_naming_it(self):
        # This Hermes's own kanban_db, found through native(), behind a facade
        # (StatusesHidden; not a historical release) that first passes its
        # VALID_STATUSES through, then hides it (missing, or empty) and
        # refuses to list triage. The board's last good reading, made while
        # triage was named, must not stand frozen afterwards.
        import hermes_cli

        real = self.kb
        self.assertIn("triage", real.VALID_STATUSES)
        told = []

        class Told(logging.Handler):
            def emit(self, record):
                told.append(record.getMessage())

        handler = Told(logging.WARNING)
        logging.getLogger("enclos.held_tasks").addHandler(handler)
        self.addCleanup(logging.getLogger("enclos.held_tasks").removeHandler, handler)

        for name, statuses in (("missing", StatusesHidden.MISSING), ("empty", ())):
            with self.subTest(name):
                told.clear()
                facade, opened = StatusesHidden(real, statuses), []
                with patch.dict(sys.modules, {"hermes_cli.kanban_db": facade}), \
                        patch.object(hermes_cli, "kanban_db", facade):
                    board = held_tasks.native()
                self.assertIs(board.kb, facade)
                board.connect = lambda *args, **kwargs: opened.append(args)

                def reading():
                    return [{k: t[k] for k in ("task", "reason", "revision", "resume", "resumable")}
                            for t in board.read("main")]

                task_id = self.held(reason="Which client?")
                first_revision = self.latest(self.conn, task_id)
                first = reading()
                self.assertEqual(facade.asked, ["blocked", "triage"])

                facade.hidden, facade.asked = True, []
                self.assertEqual(hasattr(facade, "VALID_STATUSES"), statuses is not StatusesHidden.MISSING)
                # Resumed on the board, then blocked for another cause.
                self.assertTrue(real.unblock_task(self.conn, task_id))
                self.assertTrue(real.block_task(self.conn, task_id, reason="It needs a browser.",
                                                kind="capability"))
                changed_revision = self.latest(self.conn, task_id)
                changed = reading()
                # Then no longer held.
                self.assertTrue(real.unblock_task(self.conn, task_id))
                released = reading()
                self.maxDiff = None
                self.assertEqual({
                    "readings": [first, changed, released], "asked": facade.asked, "refused": facade.refused,
                    "told": told, "writer opened": opened,
                }, {
                    "readings": [
                        [{"task": task_id, "reason": "Which client?", "revision": first_revision,
                          "resume": held_tasks.RESUME, "resumable": True}],
                        [{"task": task_id, "reason": "It needs a browser.", "revision": changed_revision,
                          "resume": held_tasks.RESUME, "resumable": True}],
                        [],
                    ],
                    "asked": ["blocked", "blocked"], "refused": [], "told": [], "writer opened": [],
                })
                self.assertNotEqual(first_revision, changed_revision)

    def test_a_task_hermes_moved_to_triage_for_a_block_loop_is_still_held_with_its_latest_reason(self):
        # Hermes's loop breaker: blocked again for the same kind after an
        # unblock, BLOCK_RECURRENCE_LIMIT times, the task goes to `triage`
        # with a `block_loop_detected` event, not to `blocked`.
        task_id = self.kb.create_task(self.conn, title="Write the weekly report", assignee="writer",
                                      created_by="main")
        reasons = [f"Which client? (asked {n + 1} times)" for n in range(self.kb.BLOCK_RECURRENCE_LIMIT)]
        for n, reason in enumerate(reasons):
            if n:
                self.assertTrue(self.kb.unblock_task(self.conn, task_id))
            self.assertTrue(self.kb.block_task(self.conn, task_id, reason=reason, kind="needs_input"))
        self.assertEqual(self.kb.get_task(self.conn, task_id).status, "triage")
        events = self.kb.list_events(self.conn, task_id)
        [loop] = [event for event in events if event.kind == "block_loop_detected"]
        tasks = self.board.read("main")
        self.assertEqual([task["task"] for task in tasks], [task_id])
        self.assertEqual({k: tasks[0].get(k) for k in ("title", "assignee", "reason", "since", "revision")}, {
            "title": "Write the weekly report", "assignee": "writer", "reason": reasons[-1],
            "since": loop.created_at, "revision": self.latest(self.conn, task_id)})

    def looped(self, conn=None, title="Write the weekly report", created_by="main", assignee="writer",
               reason="Which client?", **create):
        """A task Hermes's loop breaker moved to `triage`: blocked for the
        same kind BLOCK_RECURRENCE_LIMIT times, each after an unblock."""
        conn = conn or self.conn
        task_id = self.kb.create_task(conn, title=title, assignee=assignee, created_by=created_by, **create)
        for n in range(self.kb.BLOCK_RECURRENCE_LIMIT):
            if n:
                self.assertTrue(self.kb.unblock_task(conn, task_id))
            self.assertTrue(self.kb.block_task(conn, task_id, reason=reason, kind="needs_input"))
        self.assertEqual(self.kb.get_task(conn, task_id).status, "triage")
        return task_id

    def test_a_triage_proposal_is_not_held_whatever_its_text_says(self):
        # A task created in triage waits to be specified, not for a person
        # to resume it; text that reads like Hermes's notice changes nothing.
        notice = "Block loop detected: blocked 2 times for needs_input. Moved to triage."
        proposal = self.kb.create_task(self.conn, title=notice, body=notice, assignee="writer",
                                       created_by="main", triage=True)
        self.kb.add_comment(self.conn, proposal, "main", notice)
        self.assertEqual(self.kb.get_task(self.conn, proposal).status, "triage")
        looped = self.looped()
        self.assertEqual([task["task"] for task in self.board.read("main")], [looped])

    def resume_error(self, ref, revision, profile="main"):
        with self.assertRaises(held_tasks.HeldTaskError) as raised:
            self.board.resume(profile, ref, revision)
        return raised.exception.code

    def tables(self, conn=None):
        """Every table of a board, row for row."""
        conn = conn or self.conn
        names = [name for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        return {name: sorted((tuple(row) for row in conn.execute(f'SELECT * FROM "{name}"')), key=repr)
                for name in names}

    # Hermes's calls that move a task on: none is reached by a triage resume.
    NATIVE_WRITES = ("specify_triage_task", "unblock_task", "recompute_ready", "claim_task")

    def spied_resume(self, ref, revision, at_writer=None, instead=None):
        """The production `Board.resume`, with Hermes's writer and
        `NATIVE_WRITES` spied: (its error code or None, writers opened, native
        calls). `at_writer` runs as the writer opens, after the check, as a
        competing writer would; `instead` replaces native calls (still spied)."""
        opened, called = [], []
        connect = self.board.connect

        def writer(**kwargs):
            opened.append(kwargs)
            if at_writer:
                at_writer()
            return connect(**kwargs)

        def spy(name):
            native = (instead or {}).get(name) or getattr(self.kb, name)

            def call(*args, **kwargs):
                called.append(name)
                return native(*args, **kwargs)
            return call

        with patch.object(self.board, "connect", writer), \
                patch.multiple(self.kb, **{name: spy(name) for name in self.NATIVE_WRITES}):
            try:
                self.board.resume("main", ref, revision)
            except held_tasks.HeldTaskError as error:
                return error.code, opened, called
        return None, opened, called

    def test_a_task_held_in_triage_and_specified_on_its_board_is_no_longer_listed_and_waits_for_its_parent(self):
        # The app does not resume it; specified on the board, Hermes gates it
        # on its parent, and the list releases it as for any other end.
        parent = self.kb.create_task(self.conn, title="Collect the figures", created_by="main")
        task_id = self.looped(body="For the board meeting")
        self.kb.link_tasks(self.conn, parent, task_id)
        [task] = self.board.read("main")
        self.assertEqual((task["resume"], task["resumable"]), (held_tasks.NOT_RESUMABLE, False))
        kept = ("title", "body", "assignee", "created_by", "consecutive_failures")
        held = self.kb.get_task(self.conn, task_id)
        before = (self.tables(), self.kb.parent_ids(self.conn, task_id))
        self.assertEqual(self.spied_resume(task_id, task["revision"]), ("unsupported", [], []))
        self.assertEqual((self.tables(), self.kb.parent_ids(self.conn, task_id)), before)
        # Not the app: Hermes's specify, called on the board directly.
        self.assertTrue(self.kb.specify_triage_task(self.conn, task_id))
        specified = self.kb.get_task(self.conn, task_id)
        self.assertEqual(specified.status, "todo")
        self.assertEqual({k: getattr(specified, k) for k in kept}, {k: getattr(held, k) for k in kept})
        self.assertEqual(self.kb.parent_ids(self.conn, task_id), [parent])
        self.assertEqual(self.board.read("main"), [])
        self.assertTrue(self.kb.complete_task(self.conn, parent, result="done"))
        self.assertEqual(self.kb.get_task(self.conn, task_id).status, "ready")

    def test_a_task_held_in_triage_specified_on_its_board_with_no_parent_runs_again_at_once(self):
        task_id = self.looped()
        self.assertEqual(len(self.board.read("main")), 1)
        self.assertTrue(self.kb.specify_triage_task(self.conn, task_id))
        self.assertEqual(self.kb.get_task(self.conn, task_id).status, "ready")
        self.assertEqual(self.board.read("main"), [])

    def test_no_change_after_the_check_is_reached_by_a_triage_resume(self):
        # The schedules that resumed changed, newer or ordinary triage work
        # when a triage resume specified it: each change is set to run as
        # Hermes's writer opens, or inside its specify, after this module's
        # check. None runs, as nothing past the check is reached.
        ran = []

        def edit(task_id):
            ran.append("edit")
            self.assertTrue(self.kb.edit_task(self.conn, task_id, title="Newer title", body="Changed body"))

        def held_again(task_id):
            ran.append("held again")
            self.assertTrue(self.kb.specify_triage_task(self.conn, task_id))
            self.assertTrue(self.kb.block_task(self.conn, task_id, reason="A newer hold", kind="needs_input"))

        def to_triage_by_hand(task_id):
            # Hermes has no call that does it; were it reached, it would fail.
            ran.append("to triage by hand")
            self.fail("reached Hermes's writer")

        def cleared(task_id):
            ran.append("cleared")
            self.assertTrue(self.kb.specify_triage_task(self.conn, task_id))

        def archived_then_failed(task_id):
            def specify(conn, ref, **fields):
                ran.append("archived, then specify failed")
                self.assertTrue(self.kb.archive_task(self.conn, ref))
                raise RuntimeError("failed before specifying")
            return {"specify_triage_task": specify}

        def ready_failed(task_id):
            def recompute(conn, *args, **kwargs):
                ran.append("recompute failed")
                raise RuntimeError("failed to ready it")
            return {"recompute_ready": recompute}

        def failed_before_commit(task_id):
            # Hermes's own specify, failing inside its transaction before it commits.
            native = self.kb.specify_triage_task

            def specify(conn, ref, **fields):
                ran.append("specify failed before commit")

                def append_event(*args, **kwargs):
                    raise RuntimeError("failed before commit")
                with patch.object(self.kb, "_append_event", append_event):
                    return native(conn, ref, **fields)
            return {"specify_triage_task": specify}

        schedules = [("writer", edit), ("writer", held_again), ("writer", to_triage_by_hand),
                     ("writer", cleared), ("specify", archived_then_failed), ("specify", ready_failed),
                     ("specify", failed_before_commit)]
        for where, change in schedules:
            with self.subTest(change.__name__):
                task_id = self.looped()
                listed = self.board.read("main")
                [task] = [t for t in listed if t["task"] == task_id]
                before = self.tables()
                if where == "writer":
                    outcome = self.spied_resume(task_id, task["revision"], at_writer=lambda: change(task_id))
                else:
                    outcome = self.spied_resume(task_id, task["revision"], instead=change(task_id))
                kinds = {event.kind for event in self.kb.list_events(self.conn, task_id)}
                self.assertEqual({
                    "outcome": outcome, "ran": ran, "status": self.kb.get_task(self.conn, task_id).status,
                    "revision": self.latest(self.conn, task_id), "board unchanged": self.tables() == before,
                    "moved on": kinds & {"specified", "promoted", "claimed", "archived", "edited"},
                    "listed": self.board.read("main"),
                }, {
                    "outcome": ("unsupported", [], []), "ran": [], "status": "triage",
                    "revision": task["revision"], "board unchanged": True, "moved on": set(), "listed": listed,
                })

    def test_a_triage_hold_changed_before_the_check_conflicts_and_another_s_or_none_is_not_found_alike(self):
        task_id = self.looped()
        stale = self.board.read("main")[0]["revision"]
        self.assertTrue(self.kb.edit_task(self.conn, task_id, body="Changed before the check"))
        theirs = self.looped(created_by="research")
        before = self.tables()
        self.assertEqual(self.spied_resume(task_id, stale), ("conflict", [], []))
        answers = []
        for ref, revision in ((theirs, self.latest(self.conn, theirs)), ("t_none", stale)):
            with self.assertRaises(held_tasks.HeldTaskError) as raised:
                self.board.resume("main", ref, revision)
            answers.append((raised.exception.code, str(raised.exception)))
        self.assertEqual(answers[0], answers[1])
        self.assertEqual(answers[0][0], "not_found")
        self.assertEqual(self.tables(), before)
        self.assertEqual([self.kb.get_task(self.conn, t).status for t in (task_id, theirs)], ["triage", "triage"])

    def test_a_triage_resume_is_refused_unless_held_there_at_that_revision_by_this_agent(self):
        task_id = self.looped()
        stale = self.board.read("main")[0]["revision"]
        self.kb.add_comment(self.conn, task_id, "research", "Any news?")
        self.assertEqual(self.resume_error(task_id, stale), "conflict")
        proposal = self.kb.create_task(self.conn, title="An idea", created_by="main", triage=True)
        self.assertEqual(self.resume_error(proposal, self.latest(self.conn, proposal)), "conflict")
        theirs = self.looped(created_by="research")
        self.assertEqual(self.resume_error(theirs, self.latest(self.conn, theirs)), "not_found")
        for unchanged in (task_id, proposal, theirs):
            self.assertEqual(self.kb.get_task(self.conn, unchanged).status, "triage")
            self.assertNotIn("specified", [e.kind for e in self.kb.list_events(self.conn, unchanged)])

    def test_a_hermes_that_cannot_specify_says_so_and_still_resumes_a_blocked_task(self):
        class WithoutSpecify:
            def __init__(self, kb):
                self._kb = kb

            def __getattr__(self, name):
                if name == "specify_triage_task":
                    raise AttributeError(name)
                return getattr(self._kb, name)

        opened = []

        def connect(**kwargs):
            opened.append(kwargs)
            return self.board.connect(**kwargs)

        board = held_tasks.Board(WithoutSpecify(self.kb), connect)
        looped = self.looped()
        blocked = self.held()
        tasks = {task["task"]: task for task in board.read("main")}
        self.assertEqual((tasks[looped]["resume"], tasks[looped]["resumable"]), (held_tasks.NOT_RESUMABLE, False))
        self.assertEqual((tasks[blocked]["resume"], tasks[blocked]["resumable"]), (held_tasks.RESUME, True))
        before, revision, listed = self.tables(), self.latest(self.conn, looped), board.read("main")
        with self.assertRaises(held_tasks.HeldTaskError) as raised:
            board.resume("main", looped, tasks[looped]["revision"])
        self.assertEqual(raised.exception.code, "unsupported")
        kinds = {event.kind for event in self.kb.list_events(self.conn, looped)}
        self.assertEqual({
            "writers": opened, "status": self.kb.get_task(self.conn, looped).status,
            "revision": self.latest(self.conn, looped), "board unchanged": self.tables() == before,
            "moved on": kinds & {"specified", "promoted", "claimed"}, "listed": board.read("main"),
        }, {
            "writers": [], "status": "triage", "revision": revision, "board unchanged": True, "moved on": set(),
            "listed": listed,
        })
        board.resume("main", blocked, tasks[blocked]["revision"])
        self.assertEqual(self.kb.get_task(self.conn, blocked).status, "ready")

    def test_a_task_held_in_triage_is_not_resumed_from_here_even_by_a_hermes_that_can_specify(self):
        # Hermes's specify takes no revision and checks only the id and
        # `triage`, in its own transaction after this module's checks: a task
        # changed, held again or moved back to triage by hand in between would
        # be specified all the same. So the resume of a task held in triage,
        # by its creator at its current revision, answers `unsupported` before
        # Hermes's writer opens, whatever this Hermes offers.
        task_id = self.looped()
        self.assertTrue(callable(getattr(self.kb, "specify_triage_task", None)))
        [task] = self.board.read("main")
        self.assertEqual((task["task"], task["revision"]), (task_id, self.latest(self.conn, task_id)))
        opened, called = [], []
        connect = self.board.connect

        def writer(**kwargs):
            opened.append(kwargs)
            return connect(**kwargs)

        def spy(name):
            native = getattr(self.kb, name)

            def call(*args, **kwargs):
                called.append(name)
                return native(*args, **kwargs)
            return call

        def snapshot():
            tables = [name for (name,) in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
            return {table: sorted((tuple(row) for row in self.conn.execute(f'SELECT * FROM "{table}"')), key=repr)
                    for table in tables}

        before = snapshot()
        natives = ("specify_triage_task", "unblock_task", "recompute_ready", "claim_task")
        with patch.object(self.board, "connect", writer), \
                patch.multiple(self.kb, **{name: spy(name) for name in natives}):
            try:
                self.board.resume("main", task_id, task["revision"])
            except held_tasks.HeldTaskError as error:
                code = error.code
            else:
                code = None
        self.assertEqual({
            "code": code, "writers": opened, "native calls": called,
            "status": self.kb.get_task(self.conn, task_id).status, "revision": self.latest(self.conn, task_id),
            "board unchanged": snapshot() == before, "listed": self.board.read("main"),
        }, {
            "code": "unsupported", "writers": [], "native calls": [], "status": "triage",
            "revision": task["revision"], "board unchanged": True, "listed": [task],
        })

    def test_a_task_looped_again_says_its_latest_reason_and_a_comment_moves_only_the_revision(self):
        task_id = self.looped(reason="Which client?")
        # Specified on its board, as the app does not resume it.
        self.assertTrue(self.kb.specify_triage_task(self.conn, task_id))
        self.assertEqual(self.kb.get_task(self.conn, task_id).status, "ready")
        # The same kind again: Hermes kept its count, so straight to triage.
        self.assertTrue(self.kb.block_task(self.conn, task_id, reason="Which quarter?", kind="needs_input"))
        self.assertEqual(self.kb.get_task(self.conn, task_id).status, "triage")
        loops = [event for event in self.kb.list_events(self.conn, task_id) if event.kind == "block_loop_detected"]
        self.assertEqual(len(loops), 2)
        [task] = self.board.read("main")
        self.assertEqual((task["reason"], task["since"], task["revision"]),
                         ("Which quarter?", loops[-1].created_at, self.latest(self.conn, task_id)))
        self.kb.add_comment(self.conn, task_id, "research", "Q3, I think")
        [commented] = self.board.read("main")
        self.assertEqual((commented["reason"], commented["since"]), (task["reason"], task["since"]))
        self.assertNotEqual(commented["revision"], task["revision"])
        self.assertEqual(commented["revision"], self.latest(self.conn, task_id))

    def test_a_triage_hold_cleared_or_finished_on_the_board_or_another_agent_s_is_not_listed(self):
        theirs = self.looped(created_by="research")
        specified = self.looped()
        self.assertTrue(self.kb.specify_triage_task(self.conn, specified))
        finished = self.looped()
        self.assertTrue(self.kb.specify_triage_task(self.conn, finished))
        self.assertTrue(self.kb.complete_task(self.conn, finished, result="done by hand"))
        archived = self.looped()
        self.assertTrue(self.kb.archive_task(self.conn, archived))
        self.assertEqual(self.board.read("main"), [])
        self.assertEqual([task["task"] for task in self.board.read("research")], [theirs])

    def test_reading_a_triage_hold_never_opens_hermes_s_writer_or_changes_the_board(self):
        opened = []
        board = held_tasks.Board(self.kb, lambda **kwargs: opened.append(kwargs))
        self.looped()
        self.kb.create_task(self.conn, title="An idea", created_by="main", triage=True)
        self.held()

        def snapshot():
            return [self.conn.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                    for table in ("tasks", "task_events", "task_runs", "task_comments")]

        before = [[tuple(row) for row in rows] for rows in snapshot()]
        self.assertEqual(len(board.read("main")), 2)
        self.assertEqual(len(board.read("main")), 2)
        self.assertEqual([[tuple(row) for row in rows] for rows in snapshot()], before)
        self.assertEqual(opened, [])

    def test_another_board_s_triage_hold_is_named_with_it_and_no_board_changes_on_its_resume(self):
        self.kb.create_board("ops")
        from hermes_cli.kanban_db_connect import connect
        with contextlib.closing(connect(board="ops")) as ops:
            on_ops = self.looped(ops, title="Deploy", board="ops")
            on_default = self.looped()
            listed = self.board.read("main")
            tasks = {task["task"]: task for task in listed}
            self.assertEqual(set(tasks), {f"ops/{on_ops}", on_default})
            before = (self.tables(ops), self.tables())
            self.assertEqual(self.spied_resume(f"nowhere/{on_ops}", tasks[f"ops/{on_ops}"]["revision"]),
                             ("not_found", [], []))
            self.assertEqual(self.spied_resume(f"ops/{on_ops}", tasks[f"ops/{on_ops}"]["revision"]),
                             ("unsupported", [], []))
            self.assertEqual((self.tables(ops), self.tables()), before)
            self.assertEqual(self.board.read("main"), listed)

    def test_the_manager_lists_a_triage_hold_and_answers_its_resume_unsupported(self):
        task_id = self.looped()
        proposal = self.kb.create_task(self.conn, title="An idea", created_by="main", triage=True)
        sent, asked, opened = [], [], []

        async def write(message):
            sent.append(message)
            return True

        async def run():
            manager = held_tasks.Manager("main", write, board=self.board, refresh_seconds=3600)
            manager.bridge_supports = True
            await manager.refresh()
            revision = sent[0]["tasks"][0]["revision"]
            for task in (proposal, task_id):
                asked.append(protocol.message("held_task.resume", task=task, revision=revision,
                                              person="p@example.com", device="d-1"))
                await manager.resume(asked[-1])

        before = self.tables()
        with patch.object(self.board, "connect", lambda **kwargs: opened.append(kwargs)):
            asyncio.run(run())
        self.assertEqual([(m["type"], m.get("code"), m.get("of")) for m in sent], [
            ("held_tasks", None, None), ("error", "conflict", asked[0]["id"]), ("held_tasks", None, None),
            ("error", "unsupported", asked[1]["id"]), ("held_tasks", None, None)])
        self.assertEqual([m["tasks"] for m in sent if m["type"] == "held_tasks"], [sent[0]["tasks"]] * 3)
        self.assertEqual([t["task"] for t in sent[0]["tasks"]], [task_id])
        self.assertEqual((sent[0]["tasks"][0]["resume"], sent[0]["tasks"][0]["resumable"]),
                         (held_tasks.NOT_RESUMABLE, False))
        self.assertEqual((opened, self.tables() == before), ([], True))
        self.assertEqual([self.kb.get_task(self.conn, t).status for t in (task_id, proposal)], ["triage", "triage"])

    def test_a_stale_revision_is_a_conflict_and_another_agent_s_task_is_not_found(self):
        task_id = self.held()
        stale = self.board.read("main")[0]["revision"]
        self.kb.add_comment(self.conn, task_id, "research", "Any news?")
        with self.assertRaises(held_tasks.HeldTaskError) as raised:
            self.board.resume("main", task_id, stale)
        self.assertEqual(raised.exception.code, "conflict")
        self.assertEqual(self.kb.get_task(self.conn, task_id).status, "blocked")
        theirs = self.held(created_by="research")
        with self.assertRaises(held_tasks.HeldTaskError) as raised:
            self.board.resume("main", theirs, self.latest(self.conn, theirs))
        self.assertEqual(raised.exception.code, "not_found")
        self.assertEqual(self.kb.get_task(self.conn, theirs).status, "blocked")

    def test_a_task_the_dispatcher_gave_up_on_says_so(self):
        task_id = self.kb.create_task(self.conn, title="Fetch the feed", assignee="main", created_by="main",
                                      max_retries=1)
        # Hermes has no public call that makes the dispatcher give up: its own
        # failure recorder is the one path that writes a `gave_up` event.
        from hermes_cli.kanban_db_dispatch import _record_task_failure
        self.assertTrue(_record_task_failure(self.conn, task_id, "rate limited", outcome="crashed"))
        [task] = self.board.read("main")
        self.assertEqual((task["reason"], task["last_error"]), ("Gave up after 1 consecutive failure.",
                                                                "rate limited"))
        self.assertNotIn("assignee", task)

    def test_another_board_s_task_is_named_with_it_and_resumed_there(self):
        self.kb.create_board("ops")
        from hermes_cli.kanban_db_connect import connect
        with contextlib.closing(connect(board="ops")) as ops:
            task_id = self.kb.create_task(ops, title="Deploy", created_by="main", board="ops")
            self.assertTrue(self.kb.block_task(ops, task_id, reason="Approve the window?", kind="needs_input"))
            [task] = self.board.read("main")
            self.assertEqual(task["task"], f"ops/{task_id}")
            self.board.resume("main", task["task"], self.latest(ops, task_id))
            self.assertEqual(self.kb.get_task(ops, task_id).status, "ready")

    def test_reading_never_creates_a_board_s_database(self):
        self.kb.create_board("empty")
        database = Path(self.kb.list_boards(include_archived=False)[-1]["db_path"])
        database.unlink()
        for sidecar in ("-wal", "-shm"):
            Path(f"{database}{sidecar}").unlink(missing_ok=True)
        self.held()
        self.assertEqual(len(self.board.read("main")), 1)
        self.assertFalse(database.exists())

    def test_a_hold_hermes_wakes_the_agent_for_is_not_sent_until_it_asks(self):
        try:
            from hermes_cli.kanban_db_notify import add_notify_sub
        except ImportError:
            add_notify_sub = getattr(self.kb, "add_notify_sub", None)
        if not callable(add_notify_sub):
            self.skipTest("this Hermes has no add_notify_sub")
        # As Hermes subscribes the chat a task was asked from when it creates
        # it (its kanban tool's `_maybe_auto_subscribe`), before any worker
        # blocks it: `notify+wake` for the asking profile.
        woken = self.kb.create_task(self.conn, title="Write the weekly report", assignee="writer", created_by="main")
        told = self.kb.create_task(self.conn, title="Check the invoices", assignee="writer", created_by="main")
        add_notify_sub(self.conn, task_id=woken, platform="enclos", chat_id="main-home", notifier_profile="main",
                       delivery_mode="notify+wake")
        add_notify_sub(self.conn, task_id=told, platform="enclos", chat_id="main-home", notifier_profile="main",
                       delivery_mode="notify")
        for task_id in (woken, told):
            self.assertTrue(self.kb.block_task(self.conn, task_id, reason="Which client?", kind="needs_input"))
        read = {task["task"]: task.get(held_tasks.WOKEN, False) for task in self.board.read("main")}
        self.assertEqual(read, {woken: True, told: False})
        sent = []

        async def write(message):
            sent.append(message)
            return True

        async def run():
            manager = held_tasks.Manager("main", write, board=self.board, refresh_seconds=3600)
            manager.bridge_supports = True
            await manager.refresh()

        asyncio.run(run())
        self.assertEqual([t["task"] for t in sent[0]["tasks"]], [told])

    def listed(self, board, store=None):
        """The tasks of the list a manager over `board` sends, by id."""
        sent = []

        async def write(message):
            sent.append(message)
            return True

        async def run():
            manager = held_tasks.Manager("main", write, board=board, refresh_seconds=3600)
            manager.bridge_supports = True
            manager.asks = store
            await manager.refresh()

        asyncio.run(run())
        return {t["task"]: t.get("ask", {}).get("decision") for t in sent[0]["tasks"]}

    def subscribe(self, task_id, mode="notify+wake"):
        try:
            from hermes_cli.kanban_db_notify import add_notify_sub
        except ImportError:
            self.skipTest("this Hermes has no kanban_db_notify.add_notify_sub")
        add_notify_sub(self.conn, task_id=task_id, platform="enclos", chat_id="main-home", notifier_profile="main",
                       delivery_mode=mode)

    def manager(self, store=None, snapshots=False):
        """A manager over this Hermes's board, and the messages it sent, each
        list acknowledged as the bridge does once it stored it."""
        sent = []

        async def write(message):
            sent.append(message)
            if message["type"] in ("held_tasks", "held_tasks.snapshot"):
                manager.acknowledged(message["id"])
            return True

        manager = held_tasks.Manager("main", write, board=self.board, refresh_seconds=3600)
        manager.bridge_supports = True
        manager.decision_snapshots = snapshots
        manager.asks = store
        return manager, sent

    def entry(self, task_id):
        return next(task for task in self.board.read("main") if task["task"] == task_id)

    def created_blocked(self, title):
        """A question the agent writes for the person as a task: created for
        itself already blocked, as Hermes's kanban tool does with
        `initial_status="blocked"`."""
        return self.kb.create_task(self.conn, title=title, assignee="main", created_by="main",
                                   initial_status="blocked")

    def test_hermes_records_who_blocked_only_a_task_created_blocked(self):
        # As this Hermes writes it: the `actor` names who created the hold
        # (`created_by`), which says nothing of who must decide it, so the
        # plugin does not read it.
        created = self.created_blocked("Needs you: build it?")
        events = [(event.kind, event.payload) for event in self.kb.list_events(self.conn, created)]
        self.assertEqual(events[0][0], "created")
        self.assertEqual((events[0][1]["status"], events[0][1]["assignee"]), ("blocked", "main"))
        self.assertEqual(events[1:], [("blocked", {"reason": "initial_status", "status": "blocked",
                                                   "actor": "main"})])
        # A block made later, by anyone, names no actor.
        later = self.held(assignee="main")
        [(kind, payload)] = [(event.kind, event.payload) for event in self.kb.list_events(self.conn, later)
                             if event.kind == "blocked"]
        self.assertNotIn("actor", payload)
        self.assertIn("kind", payload)

    def test_a_subscription_starts_after_the_block_a_task_was_created_with(self):
        try:
            from hermes_cli.kanban_db_notify import add_notify_sub
        except ImportError:
            self.skipTest("this Hermes has no kanban_db_notify.add_notify_sub")
        created = self.created_blocked("Needs you: build it?")
        add_notify_sub(self.conn, task_id=created, platform="enclos", chat_id="main-home", notifier_profile="main",
                       delivery_mode="notify+wake")
        cursor = self.conn.execute("SELECT last_event_id FROM kanban_notify_subs WHERE task_id = ?",
                                   (created,)).fetchone()[0]
        self.assertEqual(cursor, max(event.id for event in self.kb.list_events(self.conn, created)))

    def test_a_task_created_blocked_is_listed_at_once_its_owner_unknown_until_the_agent_asks(self):
        # Production path, no injection: questions the agent wrote as tasks
        # for itself, created blocked, one subscribed as Hermes's kanban tool
        # subscribes a task it creates from a conversation.
        asked = self.created_blocked("Needs you: build it?")
        self.subscribe(asked)
        unasked = self.created_blocked("Needs you: which client?")
        # Its own task, created ready and blocked later: who blocked is unknown.
        later = self.held(title="Needs you: keep holding?", assignee="main")
        # Another agent's task, blocked, then assigned to the agent that created it.
        reassigned = self.held(title="Check the invoices")
        self.assertTrue(self.kb.assign_task(self.conn, reassigned, "main"))
        # A question created blocked, then handed to another agent and back.
        handed_back = self.created_blocked("Needs you: which supplier?")
        self.assertTrue(self.kb.assign_task(self.conn, handed_back, "writer"))
        self.assertTrue(self.kb.assign_task(self.conn, handed_back, "main"))
        # A question created blocked, resumed, then blocked again before any claim.
        again = self.created_blocked("Needs you: which region?")
        self.assertTrue(self.kb.unblock_task(self.conn, again))
        self.assertTrue(self.kb.block_task(self.conn, again, reason="Still waiting.", kind="needs_input"))
        everything = {asked, unasked, later, reassigned, handed_back, again}
        self.assertEqual({task["task"]: task.get(held_tasks.WOKEN, False) for task in self.board.read("main")},
                         {task: False for task in everything})
        store = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        manager, sent = self.manager(store, snapshots=True)

        async def run():
            await manager.refresh()
            owners = {t["task"]: t["decision_owner"] for t in sent[-1]["tasks"]}
            self.assertEqual(owners, {task: "unknown" for task in everything})
            # The agent asks: the card has its question and is the person's.
            entry = self.entry(asked)
            task, ask = asks.validate({**ASK, "task": asked})
            store.put(task, entry["since"], ask, hold=entry[held_tasks.HOLD])
            await manager.refresh()
            [card] = [t for t in sent[-1]["tasks"] if t["task"] == asked]
            self.assertEqual((card["decision_owner"], card["ask"]["decision"]), ("person", ASK["decision"]))
            self.assertEqual({t["task"] for t in sent[-1]["tasks"]}, everything)

        asyncio.run(run())
        # Synthetic clock: a restart 0.9 s into the second of the newest hold,
        # then with the wall clock an hour back. Every hold is listed at once,
        # on a board without Hermes's subscriptions too.
        since = max(task["since"] for task in self.board.read("main"))
        for now in (since + 0.9, since - 3_600):
            with self.subTest(now=now), patch.object(held_tasks.time, "time", return_value=now):
                self.board = held_tasks.native()
                self.assertEqual(set(self.listed(self.board, store)), everything)
        with self.conn:
            self.conn.execute("DROP TABLE kanban_notify_subs")
        self.assertEqual(set(self.listed(held_tasks.native())), everything)

    def test_a_shown_card_keeps_its_question_when_its_ask_is_lost_and_the_task_is_reassigned(self):
        # Production board and manager; the file's loss is injected.
        question = self.created_blocked("Needs you: build it?")
        self.subscribe(question)
        woken = self.kb.create_task(self.conn, title="Write the weekly report", assignee="writer", created_by="main")
        self.subscribe(woken)
        self.assertTrue(self.kb.block_task(self.conn, woken, reason="Which client?", kind="needs_input"))
        store = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        manager, sent = self.manager(store, snapshots=True)

        async def run():
            await manager.refresh()
            self.assertEqual([t["task"] for t in sent[-1]["tasks"]], [question])
            for task_id in (question, woken):
                entry = self.entry(task_id)
                task, ask = asks.validate({**ASK, "task": task_id})
                store.put(task, entry["since"], ask, hold=entry[held_tasks.HOLD])
            await manager.refresh()
            shown = {t["task"]: t["ask"] for t in sent[-1]["tasks"]}
            self.assertEqual(set(shown), {question, woken})
            Path(store.path).unlink()
            await manager.refresh()
            self.assertEqual({t["task"]: t.get("ask") for t in sent[-1]["tasks"]}, shown)
            # Each handed to another agent, then back.
            for moves in (((question, "writer"), (woken, "main")), ((question, "main"), (woken, "writer"))):
                for task_id, profile in moves:
                    self.assertTrue(self.kb.assign_task(self.conn, task_id, profile))
                await manager.refresh()
                self.assertEqual({t["task"]: t.get("ask") for t in sent[-1]["tasks"]}, shown)
                self.assertEqual({t["decision_owner"] for t in sent[-1]["tasks"]}, {"person"})

        asyncio.run(run())

    def claim(self, task_id):
        """As Hermes's notifier claims the events it wakes the agent with."""
        try:
            from hermes_cli.kanban_db_notify import claim_unseen_events_for_sub
        except ImportError:
            self.skipTest("this Hermes has no kanban_db_notify.claim_unseen_events_for_sub")
        _, _, events = claim_unseen_events_for_sub(self.conn, task_id=task_id, platform="enclos",
                                                   chat_id="main-home")
        self.assertIn("blocked", [event.kind for event in events])

    def woken_hold(self, title):
        """A task the agent asked for, subscribed as Hermes's kanban tool
        subscribes it on creation, then blocked by its worker."""
        task_id = self.kb.create_task(self.conn, title=title, assignee="writer", created_by="main")
        self.subscribe(task_id)
        self.assertTrue(self.kb.block_task(self.conn, task_id, reason="Which client?", kind="needs_input"))
        return task_id

    def test_a_notifier_claim_does_not_prove_delivery_even_after_restart(self):
        # Production board, notifier claim, manager and store. A claim
        # without delivery is indistinguishable from a completed wake.
        store = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        manager, sent = self.manager(store, snapshots=True)
        seen = self.woken_hold("Write the weekly report")

        async def run(manager):
            await manager.refresh()
            return {t["task"]: t["decision_owner"] for t in sent[-1]["tasks"]}

        self.assertEqual(asyncio.run(run(manager)), {})
        self.claim(seen)
        # Delivered before this plugin read it: the board cannot tell its
        # subscription from one made after the hold (ADR 0080).
        unseen = self.woken_hold("Check the invoices")
        self.claim(unseen)
        self.assertEqual({t["task"]: t.get(held_tasks.WOKEN, False) for t in self.board.read("main")},
                         {seen: False, unseen: False})
        self.assertEqual(asyncio.run(run(manager)), {seen: "unknown", unseen: "unknown"})
        # Older stores may still contain a marker for the subscription.
        manager, sent = self.manager(asks.Asks(store.path), snapshots=True)
        self.assertEqual(asyncio.run(run(manager)), {seen: "unknown", unseen: "unknown"})
        manager, sent = self.manager(None, snapshots=True)
        self.assertEqual(asyncio.run(run(manager)), {seen: "unknown", unseen: "unknown"})

    def test_a_subscription_made_after_a_hold_with_the_clock_set_back_never_hides_it(self):
        # Production subscription, made after the hold; its `created_at` is
        # then set an hour back (synthetic clock rollback).
        task_id = self.held(assignee="main")
        self.subscribe(task_id)
        with self.conn:
            self.conn.execute("UPDATE kanban_notify_subs SET created_at = created_at - 3600 WHERE task_id = ?",
                              (task_id,))
        self.assertNotIn(held_tasks.WOKEN, self.entry(task_id))
        self.assertEqual(self.listed(self.board), {task_id: None})

    def test_unreadable_asks_at_a_restart_leave_the_cards_standing_until_recovery(self):
        # Production board and manager; the file's corruption is injected.
        path = Path(self.temporary.name) / "main.sock.held-asks.json"
        store = asks.Asks(str(path))
        question = self.created_blocked("Needs you: build it?")
        quiet = self.woken_hold("Write the weekly report")
        team = self.kb.create_task(self.conn, title="Fetch the invoices", assignee="writer", created_by="main")
        self.assertTrue(self.kb.block_task(self.conn, team, reason="Waiting for the API quota.", kind="transient"))
        manager, sent = self.manager(store, snapshots=True)

        async def first():
            await manager.refresh()
            entry = self.entry(question)
            task, ask = asks.validate({**ASK, "task": question})
            store.put(task, entry["since"], ask, hold=entry[held_tasks.HOLD])
            await manager.refresh()
            return {t["task"]: (t.get("ask", {}).get("decision"), t["decision_owner"]) for t in sent[-1]["tasks"]}

        self.assertEqual(asyncio.run(first()), {question: (ASK["decision"], "person"), team: (None, "team")})
        saved = path.read_text()
        path.write_text("{not json")
        manager, sent = self.manager(asks.Asks(str(path)), snapshots=True)

        async def restarted():
            with self.assertLogs("enclos.held_tasks", "WARNING"):
                await manager.refresh()
            later = self.held(title="Needs you: keep holding?", assignee="main")
            await manager.refresh()
            # Any list would replace the question's card without it: none goes.
            self.assertEqual(sent, [])
            for task_id in (question, quiet, team):
                self.assertTrue(self.kb.unblock_task(self.conn, task_id))
            await manager.refresh()
            self.assertEqual(sent, [])
            self.assertEqual(path.read_text(), "{not json")
            path.write_text(saved)
            await manager.refresh()
            return later, {t["task"]: (t.get("ask"), t["decision_owner"]) for t in sent[-1]["tasks"]}

        later, listed = asyncio.run(restarted())
        self.assertEqual(listed, {later: (None, "unknown")})

    def test_a_hold_begun_in_the_same_second_as_the_last_never_inherits_its_ask(self):
        # Production events; their times are set equal (synthetic schedule).
        task_id = self.created_blocked("Needs you: build it?")
        entry = self.entry(task_id)
        store = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        task, ask = asks.validate({**ASK, "task": task_id})
        store.put(task, entry["since"], ask, hold=entry[held_tasks.HOLD])
        self.assertTrue(self.kb.unblock_task(self.conn, task_id))
        self.assertTrue(self.kb.block_task(self.conn, task_id, reason="A different hold", kind="needs_input"))
        with self.conn:
            self.conn.execute("UPDATE task_events SET created_at = ? WHERE task_id = ? AND kind = 'blocked'",
                              (entry["since"], task_id))
        again = self.entry(task_id)
        self.assertEqual(again["since"], entry["since"])
        self.assertNotEqual((again[held_tasks.HOLD], again["revision"]), (entry[held_tasks.HOLD], entry["revision"]))
        self.assertEqual(self.listed(self.board, store), {task_id: None})

    def test_an_earlier_plugin_s_ask_is_not_attached_to_a_hold_begun_in_its_second_before_it_was_pinned(self):
        # Production events; the ask is written as an earlier plugin wrote it
        # (no `hold`), and the events' times are set equal (synthetic schedule).
        task_id = self.created_blocked("Needs you: build it?")
        since = self.entry(task_id)["since"]
        path = Path(self.temporary.name) / "main.sock.held-asks.json"
        _, ask = asks.validate({**ASK, "task": task_id})
        path.write_text(json.dumps({task_id: {"since": since, "at": time.time(), "ask": {**ask, "asked": 5}}}))
        self.assertTrue(self.kb.unblock_task(self.conn, task_id))
        self.assertTrue(self.kb.block_task(self.conn, task_id, reason="A different hold", kind="needs_input"))
        with self.conn:
            self.conn.execute("UPDATE task_events SET created_at = ? WHERE task_id = ?", (since, task_id))
        again = self.entry(task_id)
        self.assertEqual((again["since"], again[held_tasks.ALONE]), (since, False))
        self.assertEqual(self.listed(self.board, asks.Asks(str(path))), {task_id: None})
        self.assertEqual(json.loads(path.read_text())[task_id]["ask"]["asked"], 5)

    def test_an_incomplete_reading_forgets_no_ask(self):
        # Production board, store and manager; the board's failure is injected.
        store = asks.Asks(str(Path(self.temporary.name) / "main.sock.held-asks.json"))
        manager, sent = self.manager(store, snapshots=True)

        async def run():
            await manager.refresh()
            self.assertEqual(sent[-1]["tasks"], [])
            task_id = self.created_blocked("Needs you: build it?")
            entry = self.entry(task_id)
            task, ask = asks.validate({**ASK, "task": task_id})
            store.put(task, entry["since"], ask, hold=entry[held_tasks.HOLD])
            frames = len(sent)
            with patch.object(self.board, "_read_board", side_effect=OSError("synthetic: board unavailable")):
                await manager.refresh()
            self.assertEqual(len(sent), frames)
            self.assertEqual(list(json.loads(Path(store.path).read_text())), [task_id])
            await manager.refresh()
            self.assertEqual([(t["task"], t["ask"]["decision"]) for t in sent[-1]["tasks"]],
                             [(task_id, ASK["decision"])])

        with self.assertLogs("enclos.held_tasks", "WARNING"):
            asyncio.run(run())

    def test_the_manager_sends_the_list_and_answers_a_resume(self):
        task_id = self.held()
        sent = []

        async def write(message):
            sent.append(message)
            return True

        async def run():
            manager = held_tasks.Manager("main", write, board=self.board, refresh_seconds=3600)
            manager.bridge_supports = True
            await manager.refresh()
            revision = sent[0]["tasks"][0]["revision"]
            await manager.resume(protocol.message("held_task.resume", task=task_id, revision=revision,
                                                  person="p@example.com", device="d-1"))

        asyncio.run(run())
        self.assertEqual([m["type"] for m in sent], ["held_tasks", "held_task.resumed", "held_tasks"])
        self.assertEqual([[t["task"] for t in m["tasks"]] for m in (sent[0], sent[2])], [[task_id], []])


if __name__ == "__main__":
    unittest.main()
