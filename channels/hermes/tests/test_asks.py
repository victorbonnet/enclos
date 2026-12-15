"""What an agent writes for the person on a held task (ADR 0073): the tool's
checks, the asks kept per hold, the two tools, and the list that carries them."""

import asyncio
import contextvars
import json
import os
import stat
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from enclos import asks, held_tasks  # noqa: E402
from test_held_tasks import FakeKanban, StatusesHidden  # noqa: E402


def entry(task="t_1", since=100, **more):
    return {"task": task, "title": f"Task {task}", "reason": "r", "since": since, "revision": "e:1",
            "resume": held_tasks.RESUME, "resumable": True, **more}


GOOD = {"task": "t_1", "decision": "Allow one more hour to fix backups?",
        "blocked": "Both reviews found chat text can stop a backup. The two coding runs are used up.",
        "choices": ["Allow one 60-min fix", "Keep paused"], "recommended": 0}


class Validate(unittest.TestCase):
    def test_a_good_ask_is_kept_as_given(self):
        task, ask = asks.validate(GOOD)
        self.assertEqual(task, "t_1")
        self.assertEqual(ask, {"decision": GOOD["decision"], "blocked": GOOD["blocked"],
                               "choices": GOOD["choices"], "recommended": 0})
        _, free = asks.validate({**GOOD, "choices": [], "recommended": None})
        self.assertEqual(free["choices"], [])
        self.assertNotIn("recommended", free)

    def test_what_the_card_cannot_show_is_refused_with_why(self):
        for bad, said in [
            ({"decision": " "}, "decision"),
            ({"decision": "a" * 121}, "120"),
            ({"decision": "Two\nlines?"}, "one visible line"),
            ({"blocked": ""}, "blocked"),
            ({"blocked": "b" * 401}, "400"),
            ({"choices": ["a", "b", "c", "d", "e"]}, "at most 4"),
            ({"choices": ["Keep paused", " Keep paused "]}, "differ"),
            ({"choices": ["Keep​ paused"]}, "one visible line"),
            ({"choices": ["x" * 81]}, "80"),
            ({"recommended": 2}, "index"),
            ({"recommended": True}, "index"),
            ({"task": ""}, "task"),
        ]:
            with self.subTest(bad=bad):
                with self.assertRaisesRegex(ValueError, said):
                    asks.validate({**GOOD, **bad})


class Store(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.folder.name, "main.sock.held-asks.json")
        self.asks = asks.Asks(self.path)

    def tearDown(self):
        self.folder.cleanup()

    def test_removing_a_corrupt_store_does_not_make_it_first_use(self):
        path = Path(self.path)
        path.write_text("{bad json")
        with self.assertRaises(OSError):
            self.asks.attach([])
        path.unlink()
        _, ask = asks.validate(GOOD)
        with self.assertRaises(OSError):
            self.asks.put("t_1", 100, ask)
        self.assertFalse(path.exists())

    def test_updating_an_ask_preserves_acknowledgement_without_a_hold_event(self):
        _, ask = asks.validate(GOOD)
        self.asks.record({"t_1": (100, None)})
        self.asks.put("t_1", 100, ask)
        restarted = asks.Asks(self.path)
        [listed] = restarted.attach([entry("t_1", 100)])
        self.assertIs(listed.get(held_tasks.SHOWN), True)

    def test_an_ask_rides_its_hold_and_survives_a_restart(self):
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask)
        self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)
        # Another process (a restart) reads the same file.
        again = asks.Asks(self.path)
        listed = again.attach([entry("t_1", 100), entry("t_2", 100)])
        sent = dict(listed[0]["ask"])
        self.assertIsInstance(sent.pop("asked"), int)
        self.assertEqual(sent, ask)
        self.assertNotIn("ask", listed[1])

    def test_the_same_words_asked_again_carry_a_new_stamp(self):
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask)
        first = self.asks.attach([entry("t_1", 100)])[0]["ask"]["asked"]
        time.sleep(0.002)
        self.asks.put("t_1", 100, ask)
        self.assertGreater(self.asks.attach([entry("t_1", 100)])[0]["ask"]["asked"], first)

    def test_an_ask_is_forgotten_once_its_task_is_no_longer_held_or_held_anew(self):
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask)
        self.asks.put("t_2", 100, ask)
        listed = self.asks.attach([entry("t_1", 200)], read_at=time.time() + 1)
        self.assertNotIn("ask", listed[0])
        self.assertEqual(json.loads(Path(self.path).read_text()), {})

    def test_an_ask_kept_after_a_reading_began_outlives_that_reading(self):
        # A refresh read the board before the task was held anew; the agent
        # then asked about the new hold, before the refresh attached.
        read_at = time.time()
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 200, ask)
        listed = self.asks.attach([entry("t_1", 100)], read_at=read_at)
        self.assertNotIn("ask", listed[0])
        self.assertEqual(self.asks.attach([entry("t_1", 200)], read_at=read_at)[0]["ask"]["decision"],
                         GOOD["decision"])

    def test_an_ask_kept_after_a_reading_began_outlives_it_whatever_the_wall_clock_did(self):
        # Synthetic clock: the reading begins at 100; the wall clock is then
        # set back, and the agent asks about a hold that reading lacks, at 50.
        _, ask = asks.validate(GOOD)
        with mock.patch.object(asks.time, "time", return_value=90.0):
            self.asks.put("t_old", 90, ask, hold=3)
        mark = self.asks.mark()
        with mock.patch.object(asks.time, "time", return_value=50.0):
            self.asks.put("t_1", 50, ask, hold=7)
            settled_mark = self.asks.mark()
            self.asks.settle("t_2", 50, "Task t_2", hold=8)
        listed = self.asks.attach([entry("t_3", 100)], read_at=100.0, mark=mark)
        self.assertEqual(listed, [entry("t_3", 100)])
        # What was written after the mark is kept; what predates it is not.
        self.assertEqual(set(json.loads(Path(self.path).read_text())), {"t_1", "t_2"})
        # A later reading, begun after both writes, lacks them: forgotten.
        self.asks.attach([entry("t_3", 100)], read_at=100.0, mark=self.asks.mark())
        self.assertEqual(json.loads(Path(self.path).read_text()), {})
        self.assertGreater(settled_mark, mark)

    def test_malformed_boolean_timestamps_and_ids_are_preserved(self):
        _, ask = asks.validate(GOOD)
        corrupted = json.dumps({
            "t_1": {"since": True, "hold": True, "at": True, "ask": {**ask, "asked": 5}, "shown": True},
            "t_2": {"since": False, "at": True, "ask": {**ask, "asked": 6}},
        })
        Path(self.path).write_text(corrupted)
        with self.assertRaises(OSError):
            self.asks.attach([entry("t_1", since=1, hold=1), entry("t_2", since=0)])
        self.assertEqual(Path(self.path).read_text(), corrupted)

    def test_settling_marks_the_ask_or_stands_for_the_task_when_there_was_none(self):
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask)
        self.asks.settle("t_1", 100, "Task t_1")
        self.asks.settle("t_2", 100, "Task t_2", "Waiting on a reviewer.")
        listed = self.asks.attach([entry("t_1"), entry("t_2")])
        self.assertTrue(listed[0]["ask"]["settled"])
        self.assertEqual(listed[0]["ask"]["decision"], ask["decision"])
        self.assertEqual(listed[1]["ask"], {"decision": "Task t_2", "blocked": "Waiting on a reviewer.",
                                            "choices": [], "settled": True})

    def test_an_ask_rides_the_hold_whose_event_it_names_even_within_one_second(self):
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask, hold=7)
        self.assertEqual(self.asks.attach([entry("t_1", 100, hold=7)])[0]["ask"]["decision"], GOOD["decision"])
        # Another hold begun in the same second: the ask is not its own, and is forgotten.
        self.assertNotIn("ask", self.asks.attach([entry("t_1", 100, hold=9)], read_at=time.time() + 1)[0])
        self.assertEqual(json.loads(Path(self.path).read_text()), {})
        # Settling another hold of the same second stands for that hold alone.
        self.asks.put("t_1", 100, ask, hold=7)
        self.asks.settle("t_1", 100, "Task t_1", hold=9)
        [listed] = self.asks.attach([entry("t_1", 100, hold=9)])
        self.assertEqual((listed["ask"]["decision"], listed["ask"]["settled"]), ("Task t_1", True))

    def test_an_ask_kept_before_asks_named_their_hold_is_told_by_since_then_pinned(self):
        # As an earlier plugin wrote it: no `hold`. Told by `since` while no
        # other hold of the task began or ended in that second (`ALONE`).
        _, ask = asks.validate(GOOD)
        legacy = {"t_1": {"since": 100, "at": 1.0, "ask": {**ask, "asked": 5}}}
        Path(self.path).write_text(json.dumps(legacy))
        alone = {held_tasks.ALONE: True}
        self.assertEqual(self.asks.attach([entry("t_1", 100, hold=7, **alone)])[0]["ask"]["asked"], 5)
        self.assertEqual(json.loads(Path(self.path).read_text())["t_1"]["hold"], 7)
        self.assertNotIn("ask", self.asks.attach([entry("t_1", 100, hold=9, **alone)])[0])

    def test_an_ask_kept_before_asks_named_their_hold_is_not_told_by_a_second_two_holds_share(self):
        # Synthetic: the task was resumed and held again in the ask's second
        # before any reading pinned it. Which hold it was given for cannot be
        # told: never attached, nor settled for the new hold, and kept while
        # that second's hold lasts.
        _, ask = asks.validate(GOOD)
        legacy = {"t_1": {"since": 100, "at": 1.0, "ask": {**ask, "asked": 5}}}
        Path(self.path).write_text(json.dumps(legacy))
        shared = entry("t_1", 100, hold=9, **{held_tasks.ALONE: False})
        self.assertNotIn("ask", self.asks.attach([shared], read_at=time.time() + 1)[0])
        self.assertEqual(json.loads(Path(self.path).read_text()), legacy)
        # Read without `ALONE` (an older reader): not attached either.
        self.assertNotIn("ask", self.asks.attach([entry("t_1", 100, hold=9)], read_at=time.time() + 1)[0])
        self.asks.settle("t_1", 100, "Task t_1", hold=9, alone=False)
        [listed] = self.asks.attach([shared])
        self.assertEqual((listed["ask"]["decision"], listed["ask"]["settled"]), ("Task t_1", True))
        self.assertNotIn("asked", listed["ask"])

    def test_an_ask_naming_an_event_no_longer_read_as_its_hold_is_kept_not_attached(self):
        # Synthetic, as an earlier plugin wrote it: `hold` names the
        # `unblocked` event (id 4) a blocked status was read from. That hold
        # now has no event (`HOLD` None).
        _, ask = asks.validate(GOOD)
        legacy = {"t_1": {"since": 100, "hold": 4, "at": 1.0, "ask": {**ask, "asked": 5}, "shown": True}}
        Path(self.path).write_text(json.dumps(legacy))
        later = time.time() + 1
        [listed] = self.asks.attach([entry("t_1", 100, hold=None, **{held_tasks.ALONE: True})], read_at=later)
        self.assertEqual({key for key in listed if key in (held_tasks.SHOWN, "ask")}, set())
        self.assertEqual(json.loads(Path(self.path).read_text()), legacy)
        # Recording that hold as shown does not take the legacy record for it.
        self.asks.record({"t_1": (100, None)})
        self.assertEqual(json.loads(Path(self.path).read_text()), legacy)
        # Forgotten once a hold with an event (even of that second), another
        # `since`, or no hold at all is read.
        for held in ([entry("t_1", 100, hold=9)], [entry("t_1", 200, hold=None)], []):
            with self.subTest(held=held):
                Path(self.path).write_text(json.dumps(legacy))
                self.assertEqual([("ask" in e) for e in self.asks.attach(held, read_at=later)], [False] * len(held))
                self.assertEqual(json.loads(Path(self.path).read_text()), {})

    def test_what_is_recorded_for_a_hold_rides_it_and_goes_with_it(self):
        # The shown marker is kept with the hold, survives
        # an ask, and are forgotten with the hold; a file that does not read
        # is left as it is.
        self.asks.record({"t_1": (100, 7), "t_2": (100, None)})
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask, hold=7)
        [one, two] = self.asks.attach([entry("t_1", 100, hold=7), entry("t_2", 100)])
        self.assertEqual((one[held_tasks.SHOWN], one["ask"]["decision"]), (True, GOOD["decision"]))
        self.assertEqual((two[held_tasks.SHOWN], "ask" in two), (True, False))
        self.asks.record({"t_1": (100, 7)})
        self.assertNotIn("t_2", json.loads(Path(self.path).read_text()))
        [again] = self.asks.attach([entry("t_1", 100, hold=8)], read_at=time.time() + 1)
        self.assertEqual({key for key in again if key in (held_tasks.SHOWN, "ask")}, set())
        self.assertEqual(json.loads(Path(self.path).read_text()), {})
        Path(self.path).write_text("not json")
        with self.assertRaises(OSError):
            self.asks.record({"t_1": (100, 8)})
        self.assertEqual(Path(self.path).read_text(), "not json")

    def test_a_reading_that_lacks_a_board_s_holds_forgets_no_ask(self):
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask, hold=7)
        self.asks.put("t_2", 100, ask, hold=8)
        listed = self.asks.attach([entry("t_1", 100, hold=7)], read_at=time.time() + 1, prune=False)
        self.assertIn("ask", listed[0])
        self.assertEqual(set(json.loads(Path(self.path).read_text())), {"t_1", "t_2"})

    def test_a_file_that_does_not_read_is_an_error_and_is_not_written_over(self):
        _, ask = asks.validate(GOOD)
        for contents in ("not json", '{"t_1":{"since":100,"ask":[]}}'):
            with self.subTest(contents=contents):
                Path(self.path).write_text(contents)
                with self.assertRaises(OSError):
                    self.asks.attach([entry()])
                with self.assertRaises(OSError):
                    self.asks.put("t_1", 100, ask)
                self.assertEqual(Path(self.path).read_text(), contents)


class Board:
    def __init__(self, held):
        self.held = held

    def read(self, profile):
        return list(self.held.get(profile, []))


class Loop:
    def __init__(self):
        self.called = []

    def call_soon_threadsafe(self, function):
        self.called.append(function)


class Channel:
    def __init__(self, agent, held, folder):
        self._agent = agent
        self._held = held_tasks.Manager(agent, None, board=Board(held))
        self._asks = asks.Asks(os.path.join(folder, f"{agent}.sock.held-asks.json"))
        self._loop = Loop()


class Context:
    def __init__(self):
        self.tools = {}

    def register_tool(self, name, toolset, handler, description, schema):
        self.tools[name] = (handler, schema)


class Tools(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        held = {"main": [entry("t_1", 100, hold=7)], "other": [entry("t_9", 100)]}
        self.main = Channel("main", held, self.folder.name)
        self.other = Channel("other", held, self.folder.name)
        self.agent = "main"
        self.ctx = Context()
        asks.register(self.ctx, [self.other, self.main], lambda: self.agent)

    def tearDown(self):
        self.folder.cleanup()

    def call(self, tool, args):
        return json.loads(self.ctx.tools[tool][0](args))

    def test_the_tools_are_described_for_the_agent(self):
        self.assertEqual(set(self.ctx.tools), {"enclos_ask_person", "enclos_person_answered", "enclos_ask_status"})
        schema = self.ctx.tools["enclos_ask_person"][1]
        self.assertEqual(schema["parameters"]["required"], ["task", "decision", "blocked"])

    def test_an_ask_for_a_task_held_now_is_kept_and_the_list_read_again(self):
        said = self.call("enclos_ask_person", GOOD)
        self.assertEqual(said["status"], "asked")
        self.assertIn("Question queued; delivery is not confirmed.", said["message"])
        self.assertEqual(self.main._loop.called, [self.main._held.poke])
        self.assertEqual(json.loads(Path(self.main._asks.path).read_text())["t_1"]["hold"], 7)
        listed = self.main._asks.attach([entry("t_1", 100, hold=7)])
        self.assertEqual(listed[0]["ask"]["decision"], GOOD["decision"])
        self.assertEqual(self.other._loop.called, [])

    def test_an_ask_without_a_valid_hold_event_id_is_refused_before_saving(self):
        readings = [entry()] + [entry(hold=hold) for hold in (None, True, 0, -1, "7", 7.0)]
        for current in readings:
            with self.subTest(current=current):
                self.main._held.board.held["main"] = [current]
                said = self.call("enclos_ask_person", GOOD)
                self.assertIn("valid event ID for the task's current hold", said["error"])
                self.assertIn("No new question was sent.", said["error"])
                self.assertFalse(Path(self.main._asks.path).exists())
                self.assertEqual(self.main._loop.called, [])

    def test_an_answer_without_a_hold_event_id_is_refused_before_saving(self):
        self.main._held.board.held["main"] = [entry()]
        said = self.call("enclos_person_answered", {"task": "t_1"})
        self.assertIn("valid event ID for the task's current hold", said["error"])
        self.assertFalse(Path(self.main._asks.path).exists())
        self.assertEqual(self.main._loop.called, [])

    def test_a_task_not_held_or_another_agent_s_is_refused_and_nothing_kept(self):
        for task in ("t_2", "t_9"):
            said = self.call("enclos_ask_person", {**GOOD, "task": task})
            self.assertIn("Could not verify the task's current hold or your authority", said["error"])
        self.agent = "nobody"
        self.assertIn("not connected", self.call("enclos_ask_person", GOOD)["error"])
        self.assertEqual(self.main._asks.attach([entry("t_1", 100)]), [entry("t_1", 100)])

    def test_an_ask_for_a_hold_left_with_the_agent_is_kept(self):
        # A task the agent created blocked, or one Hermes wakes it for, is read
        # but not listed until it asks: the tool finds it all the same.
        current = entry("t_1", 100, hold=7, **{held_tasks.WOKEN: True})
        self.main._held.board.held["main"] = [current]
        self.assertEqual(self.call("enclos_ask_person", GOOD)["status"], "asked")
        listed = self.main._asks.attach([current])
        self.assertEqual(listed[0]["ask"]["decision"], GOOD["decision"])

    def test_an_ask_that_cannot_be_saved_tells_the_agent_and_keeps_nothing(self):
        # The agent may give it again; a hold Hermes does not wake it for is
        # listed without it all the same.
        Path(self.main._asks.path).write_text("not json")
        said = self.call("enclos_ask_person", GOOD)
        self.assertIn("cannot be read", said["error"])
        self.assertIn("No new question was sent.", said["error"])
        self.assertEqual(self.main._loop.called, [])
        self.assertEqual(Path(self.main._asks.path).read_text(), "not json")
        Path(self.main._asks.path).write_text("{}")
        self.assertEqual(self.main._asks.attach([entry("t_1", 100)]), [entry("t_1", 100)])

    def test_failed_replacement_preserves_the_prior_ask_and_recovers(self):
        self.assertEqual(self.call("enclos_ask_person", GOOD)["status"], "asked")
        path = Path(self.main._asks.path)
        previous = path.read_bytes()
        held = self.main._held.board.read("main")
        replacement = {**GOOD, "decision": "Try again tomorrow?"}
        with mock.patch.object(asks.os, "replace", side_effect=OSError("disk unavailable")):
            said = self.call("enclos_ask_person", replacement)
        self.assertIn("No new question was sent.", said["error"])
        self.assertEqual(path.read_bytes(), previous)
        self.assertEqual(self.main._held.board.read("main"), held)
        self.assertEqual(self.main._asks.attach(held)[0]["ask"]["decision"], GOOD["decision"])
        self.assertEqual(self.main._loop.called, [self.main._held.poke])
        self.assertEqual(self.call("enclos_ask_person", replacement)["status"], "asked")
        self.assertEqual(self.main._asks.attach(held)[0]["ask"]["decision"], replacement["decision"])

    def test_closing_loop_after_the_write_still_reports_local_acceptance(self):
        with mock.patch.object(self.main._loop, "call_soon_threadsafe", side_effect=RuntimeError("loop closed")):
            with self.assertLogs(asks.logger, level="WARNING"):
                said = self.call("enclos_ask_person", GOOD)
        self.assertEqual(said["status"], "asked")
        self.assertIn("delivery is not confirmed", said["message"])
        self.assertEqual(self.main._asks.attach([entry(hold=7)])[0]["ask"]["decision"], GOOD["decision"])

    def test_the_person_answered_in_the_conversation(self):
        self.call("enclos_ask_person", GOOD)
        said = self.call("enclos_person_answered", {"task": "t_1"})
        self.assertEqual(said["status"], "answered")
        self.assertTrue(self.main._asks.attach([entry("t_1", 100, hold=7)])[0]["ask"]["settled"])


class CreatorAuthorization(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.kb = FakeKanban(Path(folder.name))
        self.kb.add_board("project")
        self.channel = Channel("main", {}, folder.name)
        self.channel._held.board = held_tasks.Board(self.kb, self.kb.connect)
        target = Path(folder.name, "main.sock")
        target.touch()
        self.channel._path = str(target)
        self.ctx = Context()
        asks.register(self.ctx, [], lambda: "main", lambda: str(target), lambda: self.channel._held.board)
        self.queue = target.with_suffix(".sock.asks")

    def ask(self, task, **context):
        return json.loads(self.ctx.tools["enclos_ask_person"][0]({**GOOD, "task": task}, **context))

    def test_a_board_without_valid_statuses_refuses_only_a_confirmed_ended_hold(self):
        board = self.channel._held.board
        board.kb = StatusesHidden(self.kb)
        board.kb.hidden = True
        self.assertFalse(hasattr(board.kb, "VALID_STATUSES"))
        self.kb.create_blocked("t_1", board="project")
        submission = self.ask("project/t_1")["submission_id"]

        def status():
            return json.loads(self.ctx.tools["enclos_ask_status"][0]({"submission_id": submission}))["status"]

        with self.kb.db("project") as conn, conn:
            conn.execute("UPDATE tasks SET status = 'unknown' WHERE id = 't_1'")
        asyncio.run(asks.apply_kept(self.channel))
        self.assertEqual(status(), "deferred")
        self.assertEqual(len(list(self.queue.glob("*.json"))), 1)

        self.kb.move("t_1", "scheduled", "unblocked", board="project")
        asyncio.run(asks.apply_kept(self.channel))
        self.assertEqual(status(), "refused")
        self.assertEqual(list(self.queue.glob("*.json")), [])
        self.assertFalse(Path(self.channel._asks.path).exists())
        self.assertEqual(self.kb.opened, [])

    def test_a_missing_database_does_not_prove_the_hold_ended(self):
        self.kb.create_blocked("t_1", board="project")
        submission = self.ask("project/t_1")["submission_id"]

        def status():
            return json.loads(self.ctx.tools["enclos_ask_status"][0]({"submission_id": submission}))["status"]

        board = self.channel._held.board
        with mock.patch.object(board, "_databases", return_value=[]):
            asyncio.run(asks.apply_kept(self.channel))
        self.assertEqual(status(), "deferred")
        asyncio.run(asks.apply_kept(self.channel))
        self.assertEqual(status(), "applied")

    def test_consecutive_holds_with_a_reused_unblock_time_are_refused(self):
        board = self.channel._held.board
        # A writer can change status without recording hold boundaries. A
        # preceding `unblocked` event must not be reused as either new hold's ID.
        self.kb.create("t_1", at=1_000)
        self.kb.event("t_1", "unblocked", None, at=1_500)
        revisions = []
        for attempt in range(2):
            with self.subTest(attempt=attempt):
                with self.kb.db() as conn, conn:
                    conn.execute("UPDATE tasks SET status = 'blocked' WHERE id = 't_1'")
                reading = board.read("main")
                self.assertTrue(reading.current)
                [current] = reading
                self.assertEqual(current["since"], 1_500)
                self.assertIsNone(current[held_tasks.HOLD])
                revisions.append(current["revision"])
                said = self.ask("t_1")
                self.assertIn("valid event ID for the task's current hold", said["error"])
                self.assertIn("No new question was sent.", said["error"])
                self.assertFalse(self.queue.exists())
                self.assertFalse(Path(self.channel._asks.path).exists())
                with self.kb.db() as conn, conn:
                    conn.execute("UPDATE tasks SET status = 'ready' WHERE id = 't_1'")
        self.assertEqual(len(set(revisions)), 1)

    def test_a_stored_ask_naming_an_unblocked_event_survives_a_complete_read_unattached(self):
        # Synthetic fixture of an earlier plugin's ask: it named the
        # `unblocked` event a blocked status was read from as the hold's.
        board, path = self.channel._held.board, Path(self.channel._asks.path)
        self.kb.create("t_1", at=1_000)
        self.kb.event("t_1", "unblocked", None, at=1_500)
        with self.kb.db() as conn, conn:
            conn.execute("UPDATE tasks SET status = 'blocked' WHERE id = 't_1'")
            [(unblocked,)] = conn.execute(
                "SELECT id FROM task_events WHERE task_id = 't_1' AND kind = 'unblocked'").fetchall()
        _, ask = asks.validate(GOOD)
        legacy = {"t_1": {"since": 1_500, "hold": unblocked, "at": 1.0, "ask": {**ask, "asked": 5}}}
        path.write_text(json.dumps(legacy))
        reading = board.read("main")
        self.assertTrue(reading.current)
        [current] = reading
        self.assertEqual((current["since"], current[held_tasks.HOLD]), (1_500, None))
        [listed] = self.channel._asks.attach(reading, read_at=time.time() + 1)
        self.assertNotIn("ask", listed)
        self.assertEqual(json.loads(path.read_text()), legacy)
        # Its old event does not make that hold one an ask can be given for.
        said = self.ask("t_1")
        self.assertIn("valid event ID for the task's current hold", said["error"])
        self.assertFalse(self.queue.exists())
        self.assertEqual(json.loads(path.read_text()), legacy)
        # A real block, even in the same second, is another hold: forgotten.
        self.kb.hold("t_1", at=1_500)
        reading = board.read("main")
        [current] = reading
        self.assertGreater(current[held_tasks.HOLD], unblocked)
        [listed] = self.channel._asks.attach(reading, read_at=time.time() + 1)
        self.assertNotIn("ask", listed)
        self.assertEqual(json.loads(path.read_text()), {})

    def test_a_past_hold_id_is_not_reused_after_a_non_hold_boundary(self):
        board = self.channel._held.board
        for index, boundary in enumerate(("completed", "scheduled", "reclaimed")):
            task = f"t_{index}"
            with self.subTest(boundary=boundary):
                self.kb.create_blocked(task)
                self.kb.event(task, boundary, None, at=1_500)
                with self.kb.db() as conn, conn:
                    conn.execute("UPDATE tasks SET status = 'blocked' WHERE id = ?", (task,))
                [current] = [row for row in board.read("main") if row["task"] == task]
                self.assertIsNone(current[held_tasks.HOLD])
                said = self.ask(task)
                self.assertIn("valid event ID for the task's current hold", said["error"])
                self.assertFalse(self.queue.exists())
                self.assertFalse(Path(self.channel._asks.path).exists())

    def test_own_target_in_a_foreign_created_parent_run(self):
        self.kb.create_blocked("parent", created_by="other", assignee="main")
        self.kb.create("target", board="project", payload={"parents": ["parent"]})
        # An unusable event time falls back to task creation time even when
        # the board can identify the hold by its event.
        self.kb.block("target", at=-1, board="project")
        [current] = self.channel._held.board.read("main")
        self.assertEqual(current["since"], 1_000)
        self.assertGreater(current[held_tasks.HOLD], 0)
        self.assertEqual(self.ask("project/target", task_id="parent")["status"], "asked")
        [record] = self.queue.glob("*.json")
        kept = json.loads(record.read_text())
        self.assertEqual((kept["task"], kept["since"], kept["hold"]),
                         ("project/target", 1_000, current[held_tasks.HOLD]))
        self.assertFalse(Path(self.channel._asks.path).exists())
        self.assertEqual(self.kb.opened, [])

    def test_foreign_and_host_targets_give_the_right_routes_without_writes(self):
        self.kb.create_blocked("foreign", created_by="other", assignee="main", board="project")
        self.kb.create_blocked("host", created_by="dashboard", assignee="main", board="project")
        # A same-id task created by the caller on another board grants no authority.
        self.kb.create_blocked("foreign")
        with self.kb.db("project") as conn:
            before = list(conn.iterdump())
        for task in ("foreign", "host"):
            with self.subTest(task=task):
                said = self.ask(f"project/{task}")["error"]
                self.assertIn("No new question was sent.", said)
                self.assertIn("responsible agent can create a separate question and ask on it", said)
                self.assertIn("hand the complete question to the responsible agent without creating a blocked card", said)
                self.assertNotIn("not held", said)
                if task == "foreign":
                    self.assertIn("did not create the target task", said)
                    self.assertIn("ask on the original card", said)
                else:
                    self.assertIn("created from the host", said)
                    self.assertNotIn("original card", said)
        with self.kb.db("project") as conn:
            self.assertEqual(list(conn.iterdump()), before)
        self.assertFalse(self.queue.exists())
        self.assertFalse(Path(self.channel._asks.path).exists())
        self.assertEqual(self.kb.opened, [])

    def test_only_a_verified_release_or_triage_proposal_says_not_held(self):
        self.kb.create_blocked("released")
        self.kb.move("released", "ready", "unblocked")
        self.kb.create("proposal", status="triage")
        for task in ("released", "proposal"):
            with self.subTest(task=task):
                said = self.ask(task)["error"]
                self.assertIn("The task is not held now.", said)
                self.assertIn("No new question was sent.", said)
        self.assertIn("Could not verify", self.ask("missing")["error"])
        self.assertFalse(self.queue.exists())
        self.assertEqual(self.kb.opened, [])

    def test_unreadable_listing_partial_and_cached_reads_then_recovery(self):
        self.kb.create_blocked("t_1")
        self.kb.create_blocked("t_2", board="project")
        board = self.channel._held.board
        board.read("main")  # Populate the board's cache independently of the ask tool.
        self.kb.listing_error = OSError("listing unavailable")
        self.assertIn("Could not verify", self.ask("t_1")["error"])
        self.kb.listing_error = None

        def partial_read(slug, path, profile):
            if slug == "default":
                raise OSError("board unavailable")
            return read_board(slug, path, profile)

        read_board = board._read_board
        with mock.patch.object(board, "_read_board", side_effect=partial_read):
            for task in ("t_1", "unknown"):
                with self.subTest(task=task):
                    said = self.ask(task)["error"]
                    self.assertIn("Could not verify", said)
                    self.assertIn("No new question was sent.", said)
            self.assertFalse(self.queue.exists())
            self.assertEqual(self.ask("project/t_2")["status"], "asked")
        self.assertEqual(self.ask("t_1")["status"], "asked")
        self.assertEqual({json.loads(p.read_text())["task"] for p in self.queue.glob("*.json")},
                         {"t_1", "project/t_2"})
        self.assertEqual(self.kb.opened, [])


class List(unittest.TestCase):
    def test_the_list_sent_carries_each_hold_s_ask(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        sent = []

        async def write(message):
            sent.append(message)
            return True

        manager = held_tasks.Manager("main", write, board=Board({"main": [entry("t_1", 100)]}))
        manager.bridge_supports = True
        manager.asks = asks.Asks(os.path.join(folder.name, "main.sock.held-asks.json"))
        _, ask = asks.validate(GOOD)
        manager.asks.put("t_1", 100, ask)

        async def run():
            await manager.refresh()
            await manager.refresh()
            manager.asks.settle("t_1", 100, "Task t_1")
            await manager.refresh()

        asyncio.run(run())
        # Sent when it changed only: with the ask, then settled.
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0]["tasks"][0]["ask"]["decision"], ask["decision"])
        self.assertTrue(sent[1]["tasks"][0]["ask"]["settled"])

    def test_asks_that_cannot_be_read_send_no_list(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        sent = []

        async def write(message):
            sent.append(message)
            return True

        held = {"main": [entry("t_1", 100, hold=1)]}
        manager = held_tasks.Manager("main", write, board=Board(held))
        manager.bridge_supports = True
        path = os.path.join(folder.name, "main.sock.held-asks.json")
        Path(path).write_text("[")
        manager.asks = asks.Asks(path)

        async def run():
            with self.assertLogs(held_tasks.logger, "ERROR"):
                await manager.refresh()
            # A list without the asks would replace them on the cards: with
            # no list acknowledged by this process, which cards have asks is
            # not known, so the last list stands, a hold begun since too.
            await manager.refresh()
            held["main"].insert(0, entry("t_2", 200, hold=2))
            await manager.refresh()
            self.assertEqual(sent, [])
            del held["main"][1]
            await manager.refresh()
            self.assertEqual(sent, [])
            held["main"].clear()
            await manager.refresh()

        asyncio.run(run())
        self.assertEqual([m["tasks"] for m in sent], [[]])
        self.assertEqual(Path(path).read_text(), "[")

    def test_asks_that_stop_reading_after_a_list_was_sent_delay_new_holds(self):
        # Synthetic: the file stops reading as JSON once a list was sent.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        sent = []

        async def write(message):
            sent.append(message)
            manager.acknowledged(message["id"])       # as the bridge does once it stored the list
            return True

        held = {"main": [entry("t_1", 100, hold=1)]}
        manager = held_tasks.Manager("main", write, board=Board(held))
        manager.bridge_supports = True
        path = os.path.join(folder.name, "main.sock.held-asks.json")
        manager.asks = asks.Asks(path)
        _, ask = asks.validate(GOOD)
        manager.asks.put("t_1", 100, ask, hold=1)

        async def run():
            await manager.refresh()
            saved = Path(path).read_text()
            Path(path).write_text("[")
            held["main"].insert(0, entry("t_2", 200, hold=2))
            with self.assertLogs(held_tasks.logger, "ERROR"):
                await manager.refresh()
            self.assertEqual(len(sent), 1)
            Path(path).write_text(saved)
            await manager.refresh()

        asyncio.run(run())
        self.assertEqual([[(t["task"], t.get("ask", {}).get("decision")) for t in m["tasks"]] for m in sent],
                         [[("t_1", GOOD["decision"])], [("t_2", None), ("t_1", GOOD["decision"])]])
        self.assertEqual(sent[0]["tasks"][0]["ask"], sent[1]["tasks"][1]["ask"])
        self.assertTrue(all(held_tasks.HOLD not in t for m in sent for t in m["tasks"]))


class Hint(unittest.TestCase):
    def test_the_hint_names_both_tools_and_is_short(self):
        text = asks.context()["context"]
        self.assertIn("enclos_ask_person", text)
        self.assertIn("enclos_person_answered", text)
        self.assertLess(len(text), 700)

    def test_the_hint_routes_worker_refusals_to_the_director(self):
        self.assertIn("initial_status blocked", asks.HINT)
        self.assertIn("hands the complete question to the responsible agent", asks.HINT)
        self.assertIn("delivery unconfirmed", asks.HINT)


class BoardRun(unittest.TestCase):
    """Hermes runs a board task's turn in a worker process of its own: the
    tools find no connection there, read the board themselves and keep the
    call for the agent's connection, which applies it in its own process."""

    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.held = {"main": [entry("t_1", 100, **{held_tasks.HOLD: 7})], "other": [entry("t_9", 100)]}
        self.agent = "main"
        self.ctx = Context()
        self.boards = 0

        def board():
            self.boards += 1
            return Board(self.held)

        # A clock and a sleep the tests drive: a status wait never sleeps for
        # real. Each sleep advances the clock, then runs what `during` holds next.
        self.now = 1000.0
        self.slept: list[float] = []
        self.during: list = []

        def sleep(seconds):
            self.slept.append(seconds)
            self.now += seconds
            if self.during:
                self.during.pop(0)()

        # The worker's settings may name the sandbox's first agent's socket.
        asks.register(self.ctx, [], lambda: self.agent, lambda: os.path.join(self.folder.name, "first.sock"), board,
                      clock=lambda: self.now, sleep=sleep)
        # The agent's connection, in the gateway.
        self.main = Channel("main", self.held, self.folder.name)
        self.main.name = "enclos"
        self.main._path = os.path.join(self.folder.name, "main.sock")
        self.pokes = 0
        self.main._held.poke = lambda: setattr(self, "pokes", self.pokes + 1)
        # The agent's socket, which its connection listens on.
        Path(self.main._path).touch()

    def call(self, tool, args):
        return json.loads(self.ctx.tools[tool][0](args))

    def kept(self, agent="main"):
        folder = Path(self.folder.name, f"{agent}.sock.asks")
        return [json.loads(p.read_text()) for p in sorted(folder.glob("*.json"))] if folder.exists() else []

    def apply(self):
        asyncio.run(asks.apply_kept(self.main))

    def submit(self):
        said = self.call("enclos_ask_person", GOOD)
        self.assertEqual(said["status"], "asked")
        self.assertEqual(said["submission_status"], "queued")
        return said["submission_id"]

    def status(self, submission, **more):
        return self.call("enclos_ask_status", {"submission_id": submission, **more})

    def restart(self):
        self.main._asks = asks.Asks(self.main._asks.path)

    def status_path(self, submission):
        return Path(self.main._path + ".asks", submission + ".status")

    def assert_local_status(self, result, state, hold=7, since=100):
        self.assertEqual((result["status"], result["task"], result["since"], result["hold"]),
                         (state, "t_1", since, hold))
        self.assertEqual(result["kind"], asks.LOCAL_STATUS)
        self.assertIn("not the person's answer", result["message"])
        self.assertIn("pull-only", result["message"])
        self.assertNotIn("answer", {key for key in result if key != "message"})

    def test_a_status_wait_ends_as_soon_as_the_ask_is_applied(self):
        submission = self.submit()
        self.during = [lambda: None, self.apply]
        result = self.status(submission, wait_seconds=10)
        self.assert_local_status(result, "applied")
        self.assertNotIn("timed_out", result)
        self.assertEqual(result["wait_limit_seconds"], 10)
        self.assertEqual(self.slept, [asks.STATUS_POLL_SECONDS] * 2)
        # The status is about the plugin's processing; the question itself is
        # attached to its hold, and no answer is made up for it.
        [listed] = self.main._asks.attach(self.held["main"])
        self.assertNotIn("settled", listed["ask"])

    def test_a_status_wait_ends_when_the_hold_ended_and_the_ask_is_refused(self):
        submission = self.submit()

        def replaced():
            self.held["main"] = [entry("t_1", 100, hold=9)]
            self.apply()

        self.during = [replaced]
        result = self.status(submission, wait_seconds=5)
        self.assert_local_status(result, "refused", hold=7)
        self.assertNotIn("timed_out", result)
        self.assertNotIn("ask", self.main._asks.attach(self.held["main"])[0])

    def test_a_status_wait_that_runs_out_says_still_pending_and_unconfirmed(self):
        for state in ("queued", "deferred"):
            with self.subTest(state=state):
                self.slept.clear()
                submission = self.submit()
                if state == "deferred":
                    with mock.patch.object(self.main._asks, "_write", side_effect=OSError("ask write failed")):
                        self.apply()
                start = self.now
                result = self.status(submission, wait_seconds=2.5)
                self.assert_local_status(result, state)
                self.assertIs(result["timed_out"], True)
                self.assertIn("unconfirmed", result["message"])
                self.assertEqual(self.slept, [1.0, 1.0, 0.5])
                self.assertEqual(self.now - start, 2.5)
                self.assertEqual(len(self.kept()), 1)
                self.restart()
                self.apply()
                self.assertEqual(self.status(submission)["status"], "applied")

    def test_a_status_wait_has_a_hard_upper_bound_and_is_off_by_default(self):
        submission = self.submit()
        # An integer too large for a float, which JSON can carry, is capped as well.
        for asked in (10_000, float("inf"), 10**400):
            with self.subTest(asked=asked):
                self.slept.clear()
                result = self.status(submission, wait_seconds=asked)
                self.assertEqual(sum(self.slept), asks.MAX_STATUS_WAIT)
                self.assertTrue(all(seconds <= asks.STATUS_POLL_SECONDS for seconds in self.slept))
                self.assertEqual(result["wait_limit_seconds"], asks.MAX_STATUS_WAIT)
                self.assertIs(result["timed_out"], True)
        self.slept.clear()
        for args in ({}, {"wait_seconds": None}, {"wait_seconds": 0}):
            with self.subTest(args=args):
                result = self.status(submission, **args)
                self.assert_local_status(result, "queued")
                self.assertNotIn("timed_out", result)
                self.assertNotIn("wait_limit_seconds", result)
        for bad in (-1, True, "5", float("nan"), [1], -10**400):
            with self.subTest(bad=bad):
                self.assertIn("wait_seconds", self.status(submission, wait_seconds=bad)["error"])
        self.assertEqual(self.slept, [])
        schema = self.ctx.tools["enclos_ask_status"][1]
        self.assertEqual(schema["parameters"]["properties"]["wait_seconds"]["maximum"], asks.MAX_STATUS_WAIT)
        self.assertEqual(schema["parameters"]["required"], ["submission_id"])
        self.assertIn("OpenClaw", schema["description"])
        self.assertIn("never the person's answer", schema["description"])

    def test_a_status_wait_says_unavailable_when_the_store_breaks_or_goes(self):
        def corrupt(submission):
            self.status_path(submission).write_text("not JSON")

        def gone(submission=None):
            folder = Path(self.main._path + ".asks")
            if folder.exists():
                for path in folder.iterdir():
                    path.unlink()
                folder.rmdir()

        def other_hold(submission):
            # A record of this submission for another hold is never reported.
            asks.drops.write(str(self.status_path(submission)),
                             {"task": "t_1", "since": 100, "hold": 9, "status": "deferred"})

        for breaks in (corrupt, gone, other_hold):
            with self.subTest(breaks=breaks.__name__):
                # Each starts from an empty store: a broken record refuses admission.
                gone()
                self.slept.clear()
                submission = self.submit()
                self.during = [lambda: breaks(submission)]
                result = self.status(submission, wait_seconds=5)
                self.assertEqual(result, {"error": "The local submission status store is unavailable."})
                self.assertEqual(self.slept, [asks.STATUS_POLL_SECONDS])
        # A store that cannot be read at the start is unavailable at once, without waiting.
        gone()
        self.slept.clear()
        submission = self.submit()
        corrupt(submission)
        self.assertEqual(self.status(submission, wait_seconds=5)["error"],
                         "The local submission status store is unavailable.")
        self.assertEqual(self.slept, [])

    def test_a_status_wait_reports_each_submission_for_its_own_hold(self):
        first = self.submit()
        self.held["main"] = [entry("t_1", 100, hold=9)]
        self.apply()
        second = self.submit()
        self.during = [self.apply]
        self.assert_local_status(self.status(second, wait_seconds=5), "applied", hold=9)
        # The replacement hold's applied ask never turns the first into applied.
        self.assert_local_status(self.status(first, wait_seconds=5), "refused", hold=7)
        [listed] = self.main._asks.attach(self.held["main"])
        self.assertEqual(listed["ask"]["decision"], GOOD["decision"])
        self.assertEqual(json.loads(Path(self.main._asks.path).read_text())["t_1"]["hold"], 9)
        self.assertEqual(self.slept, [asks.STATUS_POLL_SECONDS])

    def test_a_status_wait_never_reads_another_profile_s_submissions(self):
        submission = self.submit()
        self.agent = "other"
        Path(self.folder.name, "other.sock.asks").mkdir()
        self.during = [self.apply]
        self.assertEqual(self.status(submission, wait_seconds=5), {"error": "Unknown submission ID."})
        # A caller with no profile has no store to check.
        self.agent = None
        self.assertEqual(self.status(submission, wait_seconds=5),
                         {"error": "The local submission status store is unavailable."})
        self.assertEqual(self.slept, [])
        self.agent = "main"
        self.assertEqual(self.status(submission)["status"], "queued")

    def test_only_a_store_read_whole_can_say_a_submission_is_unknown(self):
        unknown = {"error": "Unknown submission ID."}
        unavailable = {"error": "The local submission status store is unavailable."}
        submission = self.submit()
        other = Path(self.folder.name, "other.sock.asks")
        # A profile whose store was never made: nothing was checked.
        self.agent = "other"
        self.assertEqual(self.status(submission), unavailable)
        self.assertEqual(self.status(submission, wait_seconds=3), unavailable)
        # A store that is not a folder.
        other.write_text("")
        self.assertEqual(self.status(submission), unavailable)
        # A readable store without the submission.
        other.unlink()
        other.mkdir()
        self.assertEqual(self.status(submission), unknown)
        # A store that links to another profile's is not followed.
        other.rmdir()
        other.symlink_to(self.main._path + ".asks", target_is_directory=True)
        self.assertEqual(self.status(submission), unavailable)
        other.unlink()
        self.assertEqual(self.slept, [])
        # The caller's own store: an ID it does not hold is unknown, and the
        # store gone is unavailable, its own submission included.
        self.agent = "main"
        self.assertEqual(self.status("0" * 32), unknown)
        own = Path(self.main._path + ".asks")
        for path in own.iterdir():
            path.unlink()
        own.rmdir()
        self.assertEqual(self.status(submission), unavailable)
        self.assertEqual(self.status("0" * 32), unavailable)

    def test_a_status_and_a_queued_ask_for_different_holds_are_never_reported(self):
        unavailable = {"error": "The local submission status store is unavailable."}
        submission = self.submit()
        finished = int(time.time())
        # The queued ask is for t_1 since 100, hold 7; each status below names another hold.
        for other in ({"hold": 9}, {"since": 101}, {"task": "t_2"}):
            for state in ("applied", "refused", "deferred"):
                with self.subTest(other=other, state=state):
                    record = {"task": "t_1", "since": 100, "hold": 7, **other, "status": state}
                    if state in asks._TERMINAL:
                        record["finished"] = finished
                    asks.drops.write(str(self.status_path(submission)), record)
                    self.assertEqual(self.status(submission), unavailable)
                    self.assertEqual(self.status(submission, wait_seconds=3), unavailable)
                    self.assertEqual(self.slept, [])
        # The same two records for one hold are read as usual: a terminal
        # status beside its queued ask is not final yet, so still queued.
        asks.drops.write(str(self.status_path(submission)),
                         {"task": "t_1", "since": 100, "hold": 7, "status": "applied", "finished": finished})
        self.assert_local_status(self.status(submission), "queued")
        self.assertEqual(len(self.kept()), 1)
        # A committed terminal status is reported beside its queued ask only
        # for that queued ask's hold.
        for state in asks._TERMINAL:
            with self.subTest(committed=state):
                committed = {"task": "t_1", "since": 100, "hold": 9, "status": state, "finished": finished,
                             "committed": True}
                asks.drops.write(str(self.status_path(submission)), committed)
                self.assertEqual(self.status(submission), unavailable)
                asks.drops.write(str(self.status_path(submission)), {**committed, "hold": 7})
                self.assert_local_status(self.status(submission), state)
        # A queued ask that names another submission is not this one's.
        pending = Path(self.main._path + ".asks", submission + asks.drops.SUBMISSION_SUFFIX)
        asks.drops.write(str(pending), {**json.loads(pending.read_text()), "submission_id": "0" * 32})
        self.assertEqual(self.status(submission), unavailable)

    def test_a_status_read_that_stalls_is_abandoned_within_its_bound(self):
        submission = self.submit()
        folder = self.main._path + ".asks"
        stalled = {"error": ("The local submission status store is unavailable: it did not answer in time, so "
                             "the submission's outcome is unconfirmed.")}
        original = asks.drops.read
        reads: list[str] = []
        stall = threading.Event()  # Set: status reads stall until `released`.
        released = threading.Event()
        self.addCleanup(released.set)

        def read(path, *, dir_fd=None):
            if path.endswith(".status"):
                reads.append(path)
                if stall.is_set():
                    released.wait(30)
                    # What the filesystem answers at last, past every call's bound.
                    return {"task": "t_1", "since": 100, "hold": 7, "status": "applied",
                            "finished": int(time.time())}
            return original(path, dir_fd=dir_fd)

        started = time.monotonic()
        with mock.patch.object(asks, "STATUS_READ_SECONDS", 0.05), \
                mock.patch.object(asks.drops, "read", side_effect=read):
            # The first read finds the ask queued, the next one stalls: the
            # call ends at its bound, with neither the queued status it read
            # before nor the applied one the read finds later.
            self.during = [stall.set]
            self.assertEqual(self.status(submission, wait_seconds=1), stalled)
            self.assertEqual(self.slept, [1.0])
            self.assertEqual(len(reads), 2)
            running = asks._READING[folder]
            # Later calls wait for that same read within their own bound
            # instead of starting another thread.
            self.assertEqual(self.status(submission), stalled)
            self.assertEqual(self.status(submission, wait_seconds=0), stalled)
            self.assertEqual(len(reads), 2)
            self.assertIs(asks._READING[folder], running)
            self.assertFalse(running.is_set())
            # Once the filesystem answers, its late result is dropped and the
            # store is read again as usual.
            released.set()
            self.assertTrue(running.wait(5))
            stall.clear()
            self.assertNotIn(folder, asks._READING)
            self.assert_local_status(self.status(submission), "queued")
        self.assertLess(time.monotonic() - started, 5)
        self.assertEqual(self.slept, [1.0])
        self.assertEqual(len(self.kept()), 1)

    def test_a_stalled_status_read_holds_up_no_admission_or_connection_pass(self):
        first = self.submit()
        folder = self.main._path + ".asks"
        stalled = {"error": ("The local submission status store is unavailable: it did not answer in time, so "
                             "the submission's outcome is unconfirmed.")}
        original = asks.drops.read
        entered = threading.Event()  # Set once the status reader is blocked in a read.
        released = threading.Event()
        self.addCleanup(released.set)

        def read(path, *, dir_fd=None):
            # Only the status tool's reader stalls; admissions and the
            # connection read through the same function unhindered.
            if threading.current_thread().name == "enclos-ask-status":
                entered.set()
                released.wait(30)
            return original(path, dir_fd=dir_fd)

        with mock.patch.object(asks, "STATUS_READ_SECONDS", 0.05), \
                mock.patch.object(asks.drops, "read", side_effect=read):
            self.assertEqual(self.status(first), stalled)
            self.assertTrue(entered.is_set())
            running = asks._READING[folder]
            self.assertFalse(running.is_set())
            # The read is still blocked, and the store's lock is free.
            with asks.drops.locked(folder, wait=False):
                pass
            # An admission and a pass of the connection go on as usual. They
            # run in a thread so that one waiting on the store would fail this
            # test instead of hanging it.
            admitted: list[str] = []

            def admit_and_apply():
                admitted.append(self.submit())
                self.apply()

            worker = threading.Thread(target=admit_and_apply, daemon=True)
            worker.start()
            worker.join(timeout=5)
            self.assertFalse(worker.is_alive(), "an admission or the connection waited for the stalled read")
            [second] = admitted
            self.assertEqual(self.kept(), [])
            for submission in (first, second):
                self.assertEqual(json.loads(self.status_path(submission).read_text())["status"], "applied")
            # Calls meanwhile wait on that one read, and start no other.
            self.assertEqual(self.status(second), stalled)
            self.assertIs(asks._READING[folder], running)
            released.set()
            self.assertTrue(running.wait(5))
        self.assertNotIn(folder, asks._READING)
        self.assert_local_status(self.status(first), "applied")
        self.assert_local_status(self.status(second), "applied")

    def test_a_status_call_reads_a_locked_store_without_its_lock(self):
        submission = self.submit()
        folder = self.main._path + ".asks"
        with asks.drops.locked(folder):
            # Another open of the folder holds its lock, as a consumer or an
            # admission would. The call runs in a thread so that a read that
            # waited for the lock would fail this test instead of hanging it.
            said = []
            reader = threading.Thread(target=lambda: said.append(self.status(submission)), daemon=True)
            reader.start()
            reader.join(timeout=5)
            self.assertFalse(reader.is_alive(), "the status call waited for the folder lock")
            self.assert_local_status(said[0], "queued")
            start = self.now
            result = self.status(submission, wait_seconds=2.5)
            self.assert_local_status(result, "queued")
            self.assertIs(result["timed_out"], True)
            self.assertEqual(self.slept, [1.0, 1.0, 0.5])
            self.assertEqual(self.now - start, 2.5)

    def test_a_status_read_racing_the_connection_sees_its_terminal_status(self):
        submission = self.submit()
        original = asks.drops.read

        def read(path, *, dir_fd=None):
            record = original(path, dir_fd=dir_fd)
            if (threading.current_thread().name == "enclos-ask-status"
                    and path.endswith(asks.drops.SUBMISSION_SUFFIX)):
                # Between the reader's read of the queued ask and of the
                # status, the connection applies the ask, writes its status
                # and removes the queued ask (which a reader holding the
                # store's lock would have kept it from doing).
                self.apply()
            return record

        with mock.patch.object(asks, "STATUS_READ_SECONDS", 30.0), \
                mock.patch.object(asks.drops, "read", side_effect=read):
            self.assert_local_status(self.status(submission), "applied")
        self.assertEqual(self.kept(), [])

    def test_the_status_reads_the_store_of_the_profile_in_the_call_s_context(self):
        # Hermes names the call's profile in a context variable, which a
        # thread the plugin starts does not see unless the call's context is
        # carried over to it.
        profile = contextvars.ContextVar("profile", default="other")
        asked_from: list[tuple[int, str]] = []

        def current_agent():
            asked_from.append((threading.get_ident(), profile.get()))
            return profile.get()

        def sleep(seconds):
            self.now += seconds
            self.apply()

        ctx = Context()
        asks.register(ctx, [], current_agent, lambda: os.path.join(self.folder.name, "first.sock"),
                      lambda: Board(self.held), clock=lambda: self.now, sleep=sleep)
        Path(self.folder.name, "other.sock.asks").mkdir()
        submission = self.submit()

        def status(**more):
            return json.loads(ctx.tools["enclos_ask_status"][0]({"submission_id": submission, **more}))

        token = profile.set("main")
        try:
            self.assert_local_status(status(), "queued")
            self.assert_local_status(status(wait_seconds=5), "applied")
        finally:
            profile.reset(token)
        # Outside that context Hermes names another profile, whose store
        # holds no such submission: never read as the first one's.
        self.assertEqual(status(), {"error": "Unknown submission ID."})
        # The profile is looked up once per call, never in the tool's own
        # thread (its filesystem reads are bounded), yet in the call's context.
        self.assertEqual([name for _, name in asked_from], ["main", "main", "other"])
        self.assertNotIn(threading.get_ident(), {ident for ident, _ in asked_from})

    def test_a_call_naming_no_valid_profile_reads_no_store(self):
        submission = self.submit()
        unavailable = {"error": "The local submission status store is unavailable."}

        def unnamed():
            raise RuntimeError("Hermes named no home for the call")

        ctx = Context()
        asks.register(ctx, [self.main], unnamed, lambda: os.path.join(self.folder.name, "first.sock"))
        with mock.patch.object(asks.drops, "read", wraps=asks.drops.read) as read:
            for name in (None, "", "Main", "../main", "main/x", "main\n", "-main", "m" * 65, 7, b"main"):
                with self.subTest(name=name):
                    self.agent = name
                    self.assertEqual(self.status(submission, wait_seconds=5), unavailable)
            self.assertEqual(json.loads(ctx.tools["enclos_ask_status"][0]({"submission_id": submission})),
                             unavailable)
            self.assertEqual(read.call_count, 0)
        self.assertEqual(self.slept, [])
        self.assertEqual(asks._READING, {})
        self.agent = "main"
        self.assert_local_status(self.status(submission), "queued")

    def test_a_stalled_profile_lookup_is_abandoned_within_the_call_s_bound(self):
        # Hermes's lookup (`profile_name_for_home`) resolves the home's path,
        # a filesystem read that can stall like any other.
        submission = self.submit()
        profile = contextvars.ContextVar("profile", default="other")
        stalled = {"error": ("The local submission status store is unavailable: it did not answer in time, so "
                             "the submission's outcome is unconfirmed.")}
        entered = threading.Event()  # Set once the lookup is blocked.
        released = threading.Event()
        self.addCleanup(released.set)
        stall = [True]
        lookups: list[tuple[int, str]] = []

        def current_agent():
            lookups.append((threading.get_ident(), profile.get()))
            if stall[0]:
                entered.set()
                released.wait(30)
            return profile.get()

        ctx = Context()
        # The real clock and sleep: the bound is kept in real time.
        asks.register(ctx, [], current_agent, lambda: os.path.join(self.folder.name, "first.sock"),
                      lambda: Board(self.held))

        def status(**more):
            return json.loads(ctx.tools["enclos_ask_status"][0]({"submission_id": submission, **more}))

        token = profile.set("main")
        try:
            with mock.patch.object(asks, "STATUS_READ_SECONDS", 0.05), \
                    mock.patch.object(asks.drops, "read", wraps=asks.drops.read) as read:
                started = time.monotonic()
                self.assertEqual(status(wait_seconds=0.1), stalled)
                self.assertLess(time.monotonic() - started, 5)
                # The call returned while the lookup is still blocked, and read no store.
                self.assertTrue(entered.is_set())
                lane = asks._READING[asks._PROFILE_LANE]
                self.assertFalse(lane.is_set())
                self.assertEqual(read.call_count, 0)
                # Later calls wait for that one lookup within their own bound
                # instead of starting another thread: one stalled lookup
                # strands one thread, never one per call.
                self.assertEqual(status(), stalled)
                self.assertEqual(status(wait_seconds=0), stalled)
                self.assertEqual(len(lookups), 1)
                self.assertIs(asks._READING[asks._PROFILE_LANE], lane)
                self.assertEqual(read.call_count, 0)
                # Once it answers, its late result is dropped: the next call
                # looks the profile up again, in its own context.
                stall[0] = False
                released.set()
                self.assertTrue(lane.wait(5))
                self.assertNotIn(asks._PROFILE_LANE, asks._READING)
                self.assert_local_status(status(), "queued")
        finally:
            profile.reset(token)
        self.assertEqual([name for _, name in lookups], ["main", "main"])
        self.assertNotIn(threading.get_ident(), {ident for ident, _ in lookups})

    def test_the_profile_lookup_counts_against_the_call_s_whole_bound(self):
        submission = self.submit()
        stalled = {"error": ("The local submission status store is unavailable: it did not answer in time, so "
                             "the submission's outcome is unconfirmed.")}
        spent = [0.0]

        def current_agent():
            # A lookup the call's clock sees take `spent` seconds.
            self.now += spent[0]
            return "main"

        def sleep(seconds):
            self.slept.append(seconds)
            self.now += seconds

        ctx = Context()
        asks.register(ctx, [], current_agent, lambda: os.path.join(self.folder.name, "first.sock"),
                      lambda: Board(self.held), clock=lambda: self.now, sleep=sleep)

        def status(**more):
            return json.loads(ctx.tools["enclos_ask_status"][0]({"submission_id": submission, **more}))

        # A lookup that took part of the wait leaves only the rest of it.
        spent[0] = 4.5
        start = self.now
        result = status(wait_seconds=5)
        self.assert_local_status(result, "queued")
        self.assertIs(result["timed_out"], True)
        self.assertEqual(self.slept, [0.5])
        self.assertEqual(self.now - start, 5.0)
        # One that took the whole bound leaves no time to read the store.
        self.slept.clear()
        spent[0] = 5 + asks.STATUS_READ_SECONDS
        with mock.patch.object(asks.drops, "read", wraps=asks.drops.read) as read:
            self.assertEqual(status(wait_seconds=5), stalled)
            self.assertEqual(read.call_count, 0)
        self.assertEqual(self.slept, [])

    def test_a_terminal_status_is_reported_only_once_its_queued_ask_is_removed(self):
        # The connection replaces the status with its terminal one and then
        # syncs the folder (`drops.write`); a sync that fails leaves the
        # terminal record in place but uncommitted, and the queued ask kept
        # for the next pass. Until that pass removes the queued ask, the
        # submission is still queued, never applied or refused.
        folder = self.main._path + ".asks"
        original = asks.drops.sync_folder
        for expected in ("applied", "refused"):
            with self.subTest(expected=expected):
                self.held["main"] = [entry("t_1", 100, hold=7)]
                submission = self.submit()
                if expected == "refused":
                    self.held["main"] = [entry("t_1", 100, hold=9)]
                paused: list = []

                def sync_folder(path):
                    if path == folder and not paused:
                        # Paused right after the replace, before the folder is synced.
                        on_disk = json.loads(self.status_path(submission).read_text())
                        paused.append((on_disk["status"], self.status(submission)))
                        raise OSError("folder sync failed")
                    return original(path)

                with mock.patch.object(asks.drops, "sync_folder", side_effect=sync_folder):
                    self.apply()
                [(on_disk, said)] = paused
                self.assertEqual(on_disk, expected)
                self.assert_local_status(said, "queued")
                # The terminal record is still on disk beside the queued ask:
                # still queued, outcome unconfirmed.
                on_disk = json.loads(self.status_path(submission).read_text())
                self.assertEqual(on_disk["status"], expected)
                self.assertNotIn("committed", on_disk)
                self.assertEqual(len(self.kept()), 1)
                self.assert_local_status(self.status(submission), "queued")
                # The next pass commits it and removes the queued ask, which a wait sees.
                self.slept.clear()
                self.during = [self.apply]
                self.assert_local_status(self.status(submission, wait_seconds=5), expected,
                                         hold=7)
                self.assertEqual(self.slept, [asks.STATUS_POLL_SECONDS])
                self.assertEqual(self.kept(), [])

    def test_a_deferred_status_whose_queued_ask_is_gone_is_unavailable(self):
        unavailable = {"error": "The local submission status store is unavailable."}
        submission = self.submit()
        with mock.patch.object(self.main._asks, "_write", side_effect=OSError("ask write failed")):
            self.apply()
        self.assert_local_status(self.status(submission), "deferred")
        pending = Path(self.main._path + ".asks", submission + asks.drops.SUBMISSION_SUFFIX)
        # The queued ask goes during a wait: nothing is left to retry it.
        self.during = [pending.unlink]
        self.assertEqual(self.status(submission, wait_seconds=5), unavailable)
        self.assertEqual(self.slept, [asks.STATUS_POLL_SECONDS])
        # Read again later, the orphaned status is never reported as pending.
        self.assertEqual(self.status(submission), unavailable)
        self.assertEqual(self.status(submission, wait_seconds=5), unavailable)
        self.apply()
        self.assertEqual(self.status(submission), unavailable)
        self.assertEqual(self.slept, [asks.STATUS_POLL_SECONDS])
        # A queued ask that goes during a wait, with no status at all, is unavailable as well.
        other = self.submit()
        pending = Path(self.main._path + ".asks", other + asks.drops.SUBMISSION_SUFFIX)
        self.slept.clear()
        self.during = [pending.unlink]
        self.assertEqual(self.status(other, wait_seconds=5), unavailable)
        self.assertEqual(self.slept, [asks.STATUS_POLL_SECONDS])

    def test_a_queued_ask_disappearing_during_a_snapshot_is_unavailable(self):
        submission = self.submit()
        pending = Path(self.folder.name, "main.sock.asks", submission + asks.drops.SUBMISSION_SUFFIX)

        def disappears(name, dir_fd):
            pending.unlink()
            return False

        with mock.patch.object(asks, "_present", side_effect=disappears):
            self.assertEqual(self.status(submission), {"error": asks._STORE_UNAVAILABLE})

    def test_pull_status_is_scoped_to_the_profile_and_works_without_a_socket(self):
        submission = self.submit()
        Path(self.main._path).unlink()
        self.assertEqual(self.status(submission)["status"], "queued")
        self.agent = "other"
        Path(self.folder.name, "other.sock.asks").mkdir()
        self.assertEqual(self.status(submission)["error"], "Unknown submission ID.")
        self.assertIn("error", self.status("../main"))
        self.assertIn("error", self.status(submission + "\n"))

    def test_only_the_applied_ask_projects_as_a_question(self):
        self.held["main"][0][held_tasks.WOKEN] = True
        submission = self.submit()
        self.assertEqual(self.status(submission)["status"], "queued")
        self.assertEqual(held_tasks.for_the_person(self.main._asks.attach(self.held["main"])), [])
        self.apply()
        [projected] = held_tasks.for_the_person(self.main._asks.attach(self.held["main"]))
        self.assertEqual(projected["ask"]["decision"], GOOD["decision"])
        self.assertNotIn("submission_id", projected["ask"])
        self.assertNotIn("submission_id", projected)
        result = self.status(submission)
        self.assertEqual((result["status"], result["since"], result["hold"]), ("applied", 100, 7))
        self.assertIn("pull-only", result["message"])

    def test_ask_write_failure_is_deferred_and_recovers_after_restart(self):
        submission = self.submit()
        with mock.patch.object(self.main._asks, "_write", side_effect=OSError("ask write failed")):
            self.apply()
        self.assertEqual(self.status(submission)["status"], "deferred")
        self.assertEqual(len(self.kept()), 1)
        self.restart()
        self.apply()
        self.assertEqual(self.status(submission)["status"], "applied")

    def test_status_commit_failure_replays_without_rewriting_the_question(self):
        submission = self.submit()
        original = asks.drops.write

        def write(path, record, **kwargs):
            if record["status"] == "applied":
                raise OSError("status commit failed")
            return original(path, record, **kwargs)

        with mock.patch.object(asks.drops, "write", side_effect=write):
            self.apply()
        self.assertEqual(self.status(submission)["status"], "deferred")
        first = self.main._asks.attach(self.held["main"])[0]["ask"]
        self.assertEqual(len(self.kept()), 1)
        self.restart()
        with mock.patch.object(self.main._asks, "put", side_effect=AssertionError("duplicate apply")):
            self.apply()
        self.assertEqual(self.main._asks.attach(self.held["main"])[0]["ask"], first)
        self.assertEqual(self.status(submission)["status"], "applied")
        self.assertEqual(self.kept(), [])

    def test_apply_receipt_survives_pruning_before_terminal_status(self):
        submission = self.submit()
        with mock.patch.object(asks.drops, "write", side_effect=OSError("status commit failed")):
            self.apply()
        self.held["main"] = [entry("t_1", 100, hold=9)]
        self.assertNotIn("ask", self.main._asks.attach(self.held["main"], read_at=float("inf"))[0])
        self.restart()
        self.apply()
        self.assertEqual(self.status(submission)["status"], "applied")
        self.assertNotIn("ask", self.main._asks.attach(self.held["main"])[0])

    def test_terminal_status_survives_queue_delete_failure(self):
        for expected in ("applied", "refused"):
            with self.subTest(expected=expected):
                submission = self.submit()
                if expected == "refused":
                    self.held["main"] = [entry("t_1", 100, hold=9)]
                with mock.patch.object(asks.drops, "_remove", side_effect=OSError("delete failed")):
                    self.apply()
                # The terminal status was committed (its folder sync
                # succeeded) and marked so before the queued ask's removal
                # failed: the committed result is reported, never hidden as
                # queued, and a wait ends on it at once.
                on_disk = json.loads(self.status_path(submission).read_text())
                self.assertEqual((on_disk["status"], on_disk["committed"]), (expected, True))
                self.assertEqual(len(self.kept()), 1)
                self.assert_local_status(self.status(submission), expected)
                self.slept.clear()
                self.assert_local_status(self.status(submission, wait_seconds=5), expected)
                self.assertEqual(self.slept, [])
                # The next pass removes the queued ask without applying or
                # writing the status again.
                self.restart()
                with mock.patch.object(self.main._asks, "put", side_effect=AssertionError("duplicate apply")), \
                        mock.patch.object(asks.drops, "write", side_effect=AssertionError("status rewritten")):
                    self.apply()
                self.assert_local_status(self.status(submission), expected)
                self.assertEqual(self.kept(), [])

    @staticmethod
    def _failing_mark():
        original = asks.drops.write

        def write(path, record, **kwargs):
            if record.get("committed"):
                raise OSError("mark failed")
            return original(path, record, **kwargs)

        return write

    def test_a_terminal_status_whose_mark_fails_is_settled_and_refreshed(self):
        # The terminal status's folder sync succeeded, but the mark that says
        # so could not be written. The sync already made the status durable:
        # the outcome stands, the held tasks are read again for an applied
        # ask in that same pass, and the queued ask is removed.
        for expected in ("applied", "refused"):
            with self.subTest(expected=expected):
                self.held["main"] = [entry("t_1", 100, hold=7)]
                submission = self.submit()
                if expected == "refused":
                    self.held["main"] = [entry("t_1", 100, hold=9)]
                pokes = self.pokes
                with mock.patch.object(asks.drops, "write", side_effect=self._failing_mark()), \
                        self.assertLogs(asks.logger, level="WARNING") as logs:
                    self.apply()
                self.assertEqual([r.getMessage() for r in logs.records],
                                 ["[enclos] A committed local submission status could not be marked so: mark failed"])
                self.assertEqual(self.pokes - pokes, 1 if expected == "applied" else 0)
                on_disk = json.loads(self.status_path(submission).read_text())
                self.assertEqual(on_disk["status"], expected)
                self.assertNotIn("committed", on_disk)
                self.assertEqual(self.kept(), [])
                self.assert_local_status(self.status(submission), expected)
                if expected == "applied":
                    listed = self.main._asks.attach(self.held["main"])
                    self.assertEqual(listed[0]["ask"]["decision"], GOOD["decision"])
                # Nothing left to settle: the next pass reads nothing again.
                self.apply()
                self.assertEqual(self.pokes - pokes, 1 if expected == "applied" else 0)

    def test_a_terminal_status_whose_mark_and_removal_fail_is_refreshed_again_when_marked(self):
        # The mark failed and so did the queued ask's removal: the
        # submission reads queued (its status is not marked) until the next
        # pass marks it, without applying or deciding it again, and that
        # pass reads the held tasks again for an applied ask too.
        for expected in ("applied", "refused"):
            with self.subTest(expected=expected):
                self.held["main"] = [entry("t_1", 100, hold=7)]
                submission = self.submit()
                if expected == "refused":
                    self.held["main"] = [entry("t_1", 100, hold=9)]
                pokes = self.pokes
                with mock.patch.object(asks.drops, "write", side_effect=self._failing_mark()), \
                        mock.patch.object(asks.drops, "_remove", side_effect=OSError("delete failed")), \
                        self.assertLogs(asks.logger, level="WARNING"):
                    self.apply()
                refreshed = 1 if expected == "applied" else 0
                self.assertEqual(self.pokes - pokes, refreshed)
                on_disk = json.loads(self.status_path(submission).read_text())
                self.assertEqual(on_disk["status"], expected)
                self.assertNotIn("committed", on_disk)
                self.assertEqual(len(self.kept()), 1)
                self.assert_local_status(self.status(submission), "queued")
                self.restart()
                with mock.patch.object(self.main._asks, "put", side_effect=AssertionError("duplicate apply")), \
                        mock.patch.object(asks, "_hold_ended", side_effect=AssertionError("decided again")):
                    self.apply()
                self.assertEqual(self.pokes - pokes, 2 * refreshed)
                marked = json.loads(self.status_path(submission).read_text())
                self.assertEqual(marked, {**on_disk, "committed": True})
                self.assert_local_status(self.status(submission), expected)
                self.assertEqual(self.kept(), [])

    def test_a_status_whose_first_sync_fails_is_deferred_then_refreshed_on_retry(self):
        # Fail closed: the terminal status was replaced but its folder sync
        # failed, so the pass defers the submission and reads nothing again.
        # The next pass commits the kept outcome and, for an applied ask,
        # reads the held tasks again.
        folder = self.main._path + ".asks"
        original = asks.drops.sync_folder
        for expected in ("applied", "refused"):
            with self.subTest(expected=expected):
                self.held["main"] = [entry("t_1", 100, hold=7)]
                submission = self.submit()
                if expected == "refused":
                    self.held["main"] = [entry("t_1", 100, hold=9)]
                pokes = self.pokes
                failed: list = []

                def sync_folder(path):
                    if path == folder and not failed:
                        failed.append(path)
                        raise OSError("folder sync failed")
                    return original(path)

                with mock.patch.object(asks.drops, "sync_folder", side_effect=sync_folder):
                    self.apply()
                self.assertEqual(self.pokes, pokes)
                self.assertEqual(len(self.kept()), 1)
                self.assert_local_status(self.status(submission), "queued")
                self.restart()
                with mock.patch.object(self.main._asks, "put", side_effect=AssertionError("duplicate apply")):
                    self.apply()
                self.assertEqual(self.pokes - pokes, 1 if expected == "applied" else 0)
                self.assertIs(json.loads(self.status_path(submission).read_text())["committed"], True)
                self.assert_local_status(self.status(submission), expected)
                self.assertEqual(self.kept(), [])

    def test_a_mark_whose_own_folder_sync_fails_still_reports_the_committed_result(self):
        # The terminal status's folder sync succeeded; the mark replaced it,
        # but the folder's next sync failed. The mark says only that the
        # earlier sync succeeded, which it did: the result is reported, the
        # queued ask is removed in the same pass, and an applied ask has the
        # held tasks read again.
        folder = self.main._path + ".asks"
        original = asks.drops.sync_folder
        for expected in ("applied", "refused"):
            with self.subTest(expected=expected):
                self.held["main"] = [entry("t_1", 100, hold=7)]
                submission = self.submit()
                if expected == "refused":
                    self.held["main"] = [entry("t_1", 100, hold=9)]
                syncs: list = []

                def sync_folder(path):
                    if path == folder:
                        syncs.append(json.loads(self.status_path(submission).read_text()))
                        if len(syncs) == 2:
                            raise OSError("folder sync failed")
                    return original(path)

                pokes = self.pokes
                with mock.patch.object(asks.drops, "sync_folder", side_effect=sync_folder), \
                        self.assertLogs(asks.logger, level="WARNING"):
                    self.apply()
                # The first sync was the terminal status's, the second the mark's.
                self.assertEqual([(s["status"], s.get("committed")) for s in syncs],
                                 [(expected, None), (expected, True)])
                self.assertEqual(self.pokes - pokes, 1 if expected == "applied" else 0)
                self.assertEqual(self.kept(), [])
                self.assert_local_status(self.status(submission), expected)

    def _settle_during_snapshot(self, submission, settle):
        """Patches the store's reads so that `settle` runs once, in the status
        read's own thread, right after the reader read the submission's status
        and before it looks for the queued ask again; returns the reads of
        that status by the reader."""
        original = asks.drops.read
        reads: list = []

        def read(path, *, dir_fd=None):
            try:
                return original(path, dir_fd=dir_fd)
            finally:
                if threading.current_thread().name == "enclos-ask-status" and path == submission + ".status":
                    reads.append(path)
                    if len(reads) == 1:
                        settle()

        return reads, mock.patch.object(asks.drops, "read", side_effect=read)

    def test_a_submission_settled_after_its_status_was_read_is_read_again(self):
        # The connection applies (or refuses) the ask, commits its status and
        # removes the queued ask after the reader read the status but before
        # it looked for the queued ask again: the reader reads the status
        # again, within the same bounded read, and reports the terminal one.
        for expected, before in (("applied", None), ("refused", None), ("applied", "deferred"),
                                 ("refused", "deferred")):
            with self.subTest(expected=expected, before=before):
                self.held["main"] = [entry("t_1", 100, hold=7)]
                submission = self.submit()
                if before == "deferred":
                    with mock.patch.object(self.main._asks, "_write", side_effect=OSError("ask write failed")):
                        self.apply()
                    self.assert_local_status(self.status(submission), "deferred")
                if expected == "refused":
                    self.held["main"] = [entry("t_1", 100, hold=9)]
                reads, patched = self._settle_during_snapshot(submission, self.apply)
                with mock.patch.object(asks, "STATUS_READ_SECONDS", 30.0), patched:
                    self.assert_local_status(self.status(submission), expected)
                self.assertEqual(len(reads), 2)
                self.assertEqual(self.kept(), [])

    def test_a_status_read_again_that_is_not_final_or_for_another_hold_is_unavailable(self):
        # The queued ask goes between the reads, and the status read again is
        # not a terminal one for the queued ask's hold: nothing is reported.
        finished = int(time.time())
        for written in ({"hold": 9, "status": "applied", "finished": finished, "committed": True},
                        {"hold": 9, "status": "refused", "finished": finished},
                        {"since": 101, "status": "applied", "finished": finished, "committed": True},
                        {"status": "deferred"}):
            with self.subTest(written=written):
                submission = self.submit()
                pending = Path(self.main._path + ".asks", submission + asks.drops.SUBMISSION_SUFFIX)

                def settle():
                    asks.drops.write(str(self.status_path(submission)),
                                     {"task": "t_1", "since": 100, "hold": 7, **written})
                    pending.unlink()

                reads, patched = self._settle_during_snapshot(submission, settle)
                with mock.patch.object(asks, "STATUS_READ_SECONDS", 30.0), patched:
                    self.assertEqual(self.status(submission), {"error": asks._STORE_UNAVAILABLE})
                self.assertEqual(len(reads), 2)

    def test_a_status_with_a_malformed_mark_is_unavailable(self):
        submission = self.submit()
        finished = int(time.time())
        for written in ({"status": "applied", "finished": finished, "committed": 1},
                        {"status": "refused", "finished": finished, "committed": False},
                        {"status": "deferred", "committed": True}):
            with self.subTest(written=written):
                asks.drops.write(str(self.status_path(submission)),
                                 {"task": "t_1", "since": 100, "hold": 7, **written})
                self.assertEqual(self.status(submission), {"error": asks._STORE_UNAVAILABLE})

    def test_same_event_id_with_different_since_cannot_apply(self):
        submission = self.submit()
        self.held["main"] = [entry("t_1", 101, hold=7)]
        self.apply()
        self.assertEqual(self.status(submission)["status"], "refused")
        self.assertNotIn("ask", self.main._asks.attach(self.held["main"])[0])

    def test_capacity_retains_pending_and_recent_terminal_statuses(self):
        with mock.patch.object(asks, "MAX_SUBMISSIONS", 1), mock.patch.object(asks.time, "time") as now:
            now.return_value = 100
            submission = self.submit()
            now.return_value += asks.STATUS_RETENTION
            self.assertIn("status store is full", self.call("enclos_ask_person", GOOD)["error"])
            self.apply()
            self.assertIn("status store is full", self.call("enclos_ask_person", GOOD)["error"])
            now.return_value += asks.STATUS_RETENTION
            self.assertEqual(self.status(submission)["error"], "Unknown submission ID.")
            self.assertNotEqual(self.submit(), submission)
        self.assertFalse(Path(self.main._path + ".asks", submission + ".status").exists())

    def test_corrupt_status_store_fails_admission(self):
        submission = self.submit()
        self.apply()
        Path(self.main._path + ".asks", submission + ".status").write_text("not JSON")
        self.assertIn("submission store", self.call("enclos_ask_person", GOOD)["error"])
        self.assertEqual(self.kept(), [])

    def test_an_ask_is_kept_in_the_agent_s_own_folder_for_its_hold(self):
        said = self.call("enclos_ask_person", GOOD)
        self.assertEqual(said["status"], "asked")
        self.assertIn("Question queued; delivery is not confirmed.", said["message"])
        [kept] = self.kept()
        self.assertEqual((kept["op"], kept["task"], kept["since"], kept["hold"]), ("ask", "t_1", 100, 7))
        self.assertEqual(kept["ask"]["decision"], GOOD["decision"])
        self.assertEqual(self.kept("first"), [])
        folder = Path(self.folder.name, "main.sock.asks")
        self.assertEqual(stat.S_IMODE(folder.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(next(folder.glob("*.json")).stat().st_mode), 0o600)
        # Nothing is written to the asks file from the worker.
        self.assertFalse(os.path.exists(self.main._asks.path))

    def test_worker_queue_write_failure_says_nothing_was_sent_and_recovers(self):
        with mock.patch.object(asks.drops, "put", side_effect=OSError("queue storage unavailable")):
            said = self.call("enclos_ask_person", GOOD)
        self.assertIn("No new question was sent.", said["error"])
        self.assertNotIn("responsible agent", said["error"])
        self.assertEqual(self.kept(), [])
        self.assertFalse(os.path.exists(self.main._asks.path))
        self.assertEqual(self.call("enclos_ask_person", GOOD)["status"], "asked")
        self.assertEqual(len(self.kept()), 1)

    def test_the_connection_applies_it_and_reads_the_held_tasks_again(self):
        self.assertEqual(self.call("enclos_ask_person", GOOD)["status"], "asked")
        self.apply()
        self.assertEqual(self.kept(), [])
        self.assertEqual(self.pokes, 1)
        self.assertEqual(json.loads(Path(self.main._asks.path).read_text())["t_1"]["hold"], 7)
        listed = self.main._asks.attach(self.held["main"])
        self.assertEqual(listed[0]["ask"]["decision"], GOOD["decision"])
        self.assertEqual(listed[0]["ask"]["recommended"], 0)
        # Nothing left: no second poke.
        self.apply()
        self.assertEqual(self.pokes, 1)

    def test_an_ask_kept_for_a_hold_that_ended_is_never_attached_to_the_next(self):
        self.call("enclos_ask_person", GOOD)
        self.apply()
        later = [entry("t_1", 200, **{held_tasks.HOLD: 9})]
        self.assertNotIn("ask", self.main._asks.attach(later)[0])

    def test_listing_value_error_keeps_the_batch_and_warns_once(self):
        self.call("enclos_ask_person", GOOD)
        with mock.patch.object(self.main._held.board, "read", side_effect=ValueError("bad boards file")):
            with self.assertLogs(asks.logger, level="WARNING") as logs:
                self.apply()
                self.apply()
            self.assertEqual(len(logs.records), 1)
        self.assertEqual(len(self.kept()), 1)
        self.apply()
        self.assertEqual(self.pokes, 1)

    def test_partial_read_defers_cached_and_fresh_submissions(self):
        first = self.submit()
        self.held["main"].append(entry("other/t_2", 101, **{held_tasks.HOLD: 8}))
        second = self.call("enclos_ask_person", {**GOOD, "task": "other/t_2"})["submission_id"]
        partial = held_tasks.Reading(self.held["main"])
        partial.current = False
        partial.cached = frozenset(["t_1"])
        with mock.patch.object(self.main._held.board, "read", return_value=partial):
            self.apply()
        self.assertEqual(len(self.kept()), 1)
        self.assertEqual([self.status(s)["status"] for s in (first, second)], ["deferred", "applied"])
        self.assertEqual(self.pokes, 1)
        self.apply()
        self.assertEqual(self.kept(), [])
        self.assertEqual(self.pokes, 2)
        self.assertEqual([self.status(s)["status"] for s in (first, second)], ["applied", "applied"])

    def test_partial_read_preserves_order_between_submission_and_answer(self):
        submission = self.submit()
        self.call("enclos_person_answered", {"task": "t_1"})
        partial = held_tasks.Reading(self.held["main"])
        partial.current = False
        partial.cached = frozenset(["t_1"])
        with mock.patch.object(self.main._held.board, "read", return_value=partial):
            self.apply()
        self.assertEqual(self.status(submission)["status"], "deferred")
        self.assertEqual(len(self.kept()), 2)
        self.apply()
        self.assertEqual(self.status(submission)["status"], "applied")
        self.assertEqual(self.kept(), [])
        projected = self.main._asks.attach(self.held["main"])[0]
        self.assertTrue(projected["ask"]["settled"])

    def test_incomplete_board_read_defers_a_worker_ask_until_recovery(self):
        self.call("enclos_ask_person", GOOD)
        partial = held_tasks.Reading()
        partial.current = False
        with mock.patch.object(self.main._held.board, "read", return_value=partial):
            self.apply()
        self.assertEqual(len(self.kept()), 1)
        self.assertEqual(self.pokes, 0)
        self.apply()
        self.apply()
        self.assertEqual(self.pokes, 1)
        self.assertEqual(self.main._asks.attach(self.held["main"])[0]["ask"]["decision"], GOOD["decision"])

    def test_a_worker_ask_arriving_during_the_read_waits_for_the_next_batch(self):
        self.call("enclos_ask_person", GOOD)

        def read(profile):
            # The old hold ended. The next one starts after this snapshot.
            snapshot = held_tasks.Reading()
            self.held["main"] = [entry("t_1", 200, **{held_tasks.HOLD: 9})]
            self.assertEqual(self.call("enclos_ask_person", GOOD)["status"], "asked")
            return snapshot

        with mock.patch.object(self.main._held.board, "read", side_effect=read):
            self.apply()
        self.assertEqual([r["hold"] for r in self.kept()], [9])
        self.apply()
        self.assertEqual(self.pokes, 1)
        self.assertEqual(self.main._asks.attach(self.held["main"])[0]["ask"]["decision"], GOOD["decision"])

    def test_a_record_kept_for_a_hold_that_ended_leaves_the_current_hold_s_ask(self):
        # The bridge was away while the task was resumed, held again and
        # asked about in the conversation: the record left from the first
        # hold must not replace the second hold's ask.
        submission = self.submit()
        self.call("enclos_person_answered", {"task": "t_1"})
        self.held["main"] = [entry("t_1", 100, hold=9)]
        _, fresh = asks.validate({**GOOD, "decision": "Ship it now?"})
        self.main._asks.put("t_1", 100, fresh, hold=9)
        self.apply()
        self.assertEqual(self.kept(), [])
        self.assertEqual(self.pokes, 0)
        self.assertEqual(self.status(submission)["status"], "refused")
        listed = self.main._asks.attach(self.held["main"])
        self.assertEqual(listed[0]["ask"]["decision"], "Ship it now?")
        self.assertNotIn("settled", listed[0]["ask"])

    def test_queued_records_without_an_event_id_are_discarded(self):
        folder = asks.drops.folder(self.main._path, "asks")
        for op in ("ask", "answered"):
            asks.drops.put(folder, {"op": op, "task": "t_1", "since": 100, "ask": GOOD}, asks.MAX_KEPT)
        self.held["main"] = [entry("t_1", 100)]
        self.apply()
        self.assertEqual(self.kept(), [])
        self.assertEqual(self.pokes, 0)
        self.assertFalse(Path(self.main._asks.path).exists())

    def test_the_person_answered_is_applied_the_same_way(self):
        self.call("enclos_ask_person", GOOD)
        said = self.call("enclos_person_answered", {"task": "t_1"})
        self.assertEqual(said["status"], "answered")
        self.assertIn("not confirmed", said["message"])
        self.apply()
        self.assertTrue(self.main._asks.attach(self.held["main"])[0]["ask"]["settled"])

    def test_a_task_not_held_or_another_agent_s_keeps_nothing(self):
        for task in ("t_2", "t_9"):
            self.assertIn("Could not verify", self.call("enclos_ask_person", {**GOOD, "task": task})["error"])
        self.assertIn("error", self.call("enclos_ask_person", {**GOOD, "decision": ""}))
        self.assertEqual(self.kept(), [])
        # The board is read once per process, not once per call.
        self.assertEqual(self.boards, 1)

    def test_without_a_board_an_agent_or_a_socket_nothing_is_kept(self):
        ctx = Context()

        def none():
            raise held_tasks.Unavailable("no board")

        asks.register(ctx, [], lambda: "main", lambda: os.path.join(self.folder.name, "first.sock"), none)
        self.assertIn("no kanban board", json.loads(ctx.tools["enclos_ask_person"][0](GOOD))["error"])
        self.agent = None
        self.assertIn("not connected", self.call("enclos_ask_person", GOOD)["error"])
        ctx = Context()
        asks.register(ctx, [], lambda: "main", lambda: "", lambda: Board(self.held))
        self.assertIn("not connected", json.loads(ctx.tools["enclos_ask_person"][0](GOOD))["error"])
        # An agent whose socket is not there has no connection to apply it.
        self.agent = "other"
        self.assertIn("not connected", self.call("enclos_ask_person", {**GOOD, "task": "t_9"})["error"])
        self.assertEqual(self.kept(), [])
        self.assertEqual(self.kept("other"), [])

    def test_a_connection_without_a_board_defers_until_it_can_check(self):
        submission = self.submit()
        board = self.main._held.board
        self.main._held.board = None
        self.apply()
        self.assertEqual(len(self.kept()), 1)
        self.assertEqual(self.status(submission)["status"], "deferred")
        self.assertEqual(self.pokes, 0)
        self.main._held.board = board
        self.apply()
        self.assertEqual(self.status(submission)["status"], "applied")

    def test_a_full_folder_refuses_the_ask(self):
        with mock.patch.object(asks, "MAX_KEPT", 1):
            self.assertEqual(self.call("enclos_ask_person", GOOD)["status"], "asked")
            self.assertIn("already wait", self.call("enclos_ask_person", GOOD)["error"])
        self.assertEqual(len(self.kept()), 1)

    def test_a_kept_file_of_another_shape_is_removed_and_the_rest_applied(self):
        self.call("enclos_ask_person", GOOD)
        folder = Path(self.folder.name, "main.sock.asks")
        bad = [{"op": "ask", "task": "t_1", "since": 100, "hold": 7, "ask": {**GOOD, "choices": ["a"] * 5}},
               {"op": "ask", "task": "t_1", "since": True, "hold": 7, "ask": GOOD},
               {"op": "ask", "task": "t_1", "since": 100, "hold": 8, "ask": GOOD},
               {"op": "ask", "task": "t_9", "since": 100, "ask": GOOD},
               {"op": "resume", "task": "t_1", "since": 100, "hold": 7}]
        for n, record in enumerate(bad):
            (folder / (f"{n:x}" * 32)[:32].ljust(32, "0")).with_suffix(".json").write_text(json.dumps(record))
        (folder / "notes.txt").write_text("left alone")
        self.apply()
        self.assertEqual(sorted(p.name for p in folder.iterdir() if p.suffix != ".status"), ["notes.txt"])
        self.assertEqual(self.main._asks.attach(self.held["main"])[0]["ask"]["decision"], GOOD["decision"])

    def test_an_ask_that_cannot_be_saved_waits_for_the_next_pass(self):
        self.call("enclos_ask_person", GOOD)
        Path(self.main._asks.path).write_text("not json")
        self.apply()
        self.apply()
        self.assertEqual(len(self.kept()), 1)
        self.assertEqual(self.pokes, 0)
        self.assertEqual(Path(self.main._asks.path).read_text(), "not json")
        Path(self.main._asks.path).write_text("{}")
        self.apply()
        self.assertEqual(self.kept(), [])

    def test_the_connection_s_watch_applies_what_the_worker_kept(self):
        from enclos import drops
        self.call("enclos_ask_person", GOOD)
        self.main._bridge = writer = object()

        async def run():
            task = asyncio.ensure_future(drops.watch(self.main, writer, [asks.apply_kept]))
            for _ in range(100):
                await asyncio.sleep(0.01)
                if self.pokes:
                    break
            self.main._bridge = None
            await asyncio.wait_for(task, 1)

        with mock.patch.object(drops, "SECONDS", 0.01):
            asyncio.run(run())
        self.assertEqual(self.pokes, 1)
        self.assertEqual(self.kept(), [])


if __name__ == "__main__":
    unittest.main()
