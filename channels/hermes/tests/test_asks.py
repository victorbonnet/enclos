"""What an agent writes for the person on a held task (ADR 0073): the tool's
checks, the asks kept per hold, the two tools, and the list that carries them."""

import asyncio
import fcntl
import json
import os
import socket
import stat
import sys
import tempfile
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


def worker_readiness(test, path):
    fd = asks.open_worker_readiness(path)
    test.assertIsNotNone(fd)
    marker = os.fdopen(fd, "rb")
    test.addCleanup(marker.close)
    return marker


def bridge_cards(frames, taken):
    """The asks the bridge keeps by task after it took `frames` in order, as
    `held_task_store` projects them: a snapshot's ask keeps the files the
    bridge stored with the task's previous ask only when it is the same
    question (`HeldTaskAsk::same_question`: the same bytes, the previous ask
    not settled), and otherwise has none; a file request
    (`held_tasks.attachments`) is applied only when its id is in `taken`, its
    task then holding its files."""
    cards = {}
    for frame in frames:
        if frame["type"] == "held_tasks.snapshot":
            tasks, replaced, files = frame["tasks"], None, []
        elif frame["type"] == "held_tasks.attachments" and frame["id"] in taken:
            tasks, replaced = frame["snapshot"]["tasks"], frame["task"]
            files = [file["file"] for file in frame["files"]]
        else:
            continue
        kept = {}
        for task in tasks:
            ask, old = task.get("ask"), cards.get(task["task"])
            if ask is None:
                kept[task["task"]] = None
                continue
            ask = {**ask, "attachments": []}
            if task["task"] == replaced:
                ask["attachments"] = files
            elif old is not None and not old.get("settled") and {**old, "attachments": []} == ask:
                ask["attachments"] = old["attachments"]
            kept[task["task"]] = ask
        cards = kept
    return cards


def publications(frames, taken, task="t_1"):
    """Each question the bridge newly shows for `task` as it takes `frames`
    in order (`bridge_cards`): every change of the question, which tells the
    person and leaves an answer given to the one before behind."""
    shown, published = None, []
    for end in range(1, len(frames) + 1):
        card = bridge_cards(frames[:end], taken).get(task)
        ask = None if card is None else {key: value for key, value in card.items() if key != "attachments"}
        if ask is not None and ask != shown:
            published.append(ask)
        shown = ask
    return published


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

    def test_overlong_decision_and_choice_name_field_and_length(self):
        with self.assertRaises(ValueError) as decision_err:
            asks.validate({**GOOD, "decision": "a" * 121})
        self.assertIn("decision", str(decision_err.exception).lower())
        self.assertIn("120", str(decision_err.exception))
        self.assertIn("121", str(decision_err.exception))

        with self.assertRaises(ValueError) as choice_err:
            asks.validate({**GOOD, "choices": ["Keep paused", "x" * 85]})
        self.assertIn("choices[1]", str(choice_err.exception))
        self.assertIn("80", str(choice_err.exception))
        self.assertIn("85", str(choice_err.exception))

        with self.assertRaises(ValueError) as blocked_err:
            asks.validate({**GOOD, "blocked": "b" * 401})
        self.assertIn("blocked", str(blocked_err.exception))
        self.assertIn("400", str(blocked_err.exception))
        self.assertIn("401", str(blocked_err.exception))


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

    def test_a_stored_ask_does_not_attach_to_a_display_only_hold(self):
        _, ask = asks.validate(GOOD)
        self.asks.put("t_1", 100, ask, hold=7)
        display_only = entry(**{held_tasks.HOLD: 7, held_tasks.DISPLAY_ONLY: True})
        self.assertEqual(self.asks.attach([display_only], prune=False), [display_only])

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

    def test_refusal_for_an_agent_not_connected_says_to_hand_it_to_the_responsible_agent(self):
        self.agent = "nobody"
        self.assertEqual(self.call("enclos_ask_person", GOOD)["error"], (
            "This agent is not connected to the enclos app. No new question was sent. Hand the complete "
            "question to the responsible agent, which can create a separate question and ask on it in its "
            "own connected conversation."))
        # Saying the person answered has nothing to hand over: the reason alone.
        self.assertEqual(self.call("enclos_person_answered", {"task": "t_1"})["error"],
                         "This agent is not connected to the enclos app.")
        # A connected agent asks in its own conversation.
        self.agent = "main"
        self.assertEqual(self.call("enclos_ask_person", GOOD)["status"], "asked")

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
        worker_readiness(self, str(target))
        self.channel._path = str(target)
        self.ctx = Context()
        asks.register(self.ctx, [], lambda: "main", lambda: str(target), lambda: self.channel._held.board)
        # The same agent in its own connected conversation, in the gateway.
        self.connected = Context()
        asks.register(self.connected, [self.channel], lambda: "main", lambda: str(target))
        self.queue = target.with_suffix(".sock.asks")

    def ask(self, task, connected=False, **context):
        ctx = self.connected if connected else self.ctx
        return json.loads(ctx.tools["enclos_ask_person"][0]({**GOOD, "task": task}, **context))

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
                self.assertNotIn("not held", said)
                if task == "foreign":
                    # One action only: the creator is the one who can ask.
                    self.assertIn("did not create the target task", said)
                    self.assertIn("Hand the complete question to the agent that created the task", said)
                    self.assertNotIn("responsible agent", said)
                else:
                    self.assertIn("responsible agent can create a separate question and ask on it", said)
                    self.assertIn("hand the complete question to the responsible agent without creating a blocked card", said)
                    self.assertIn("created from the host", said)
                    self.assertNotIn("original card", said)
        with self.kb.db("project") as conn:
            self.assertEqual(list(conn.iterdump()), before)
        self.assertFalse(self.queue.exists())
        self.assertFalse(Path(self.channel._asks.path).exists())
        self.assertEqual(self.kb.opened, [])

    def test_visible_cli_hold_refuses_both_tools_in_gateway_and_worker(self):
        self.kb.create("host", created_by="user")
        self.kb.hold("host", payload={"kind": "needs_input", "reason": ""})
        board = self.channel._held.board
        [visible] = board.read("default")
        self.assertEqual(visible["task"], "host")
        self.assertIs(visible[held_tasks.DISPLAY_ONLY], True)
        sock = Path(self.channel._path).with_name("default.sock")
        sock.touch()
        gateway = Channel("default", {}, str(sock.parent))
        gateway._held.board = board
        with self.kb.db() as conn:
            before = list(conn.iterdump())
        for adapters in ([gateway], []):
            ctx = Context()
            asks.register(ctx, adapters, lambda: "default", lambda: str(sock), lambda: board)
            for tool, args in (
                ("enclos_ask_person", {**GOOD, "task": "host"}),
                ("enclos_person_answered", {"task": "host"}),
            ):
                with self.subTest(gateway=bool(adapters), tool=tool):
                    result = json.loads(ctx.tools[tool][0](args))
                    self.assertEqual(set(result), {"error"})
                    self.assertIn("The target task was created from the host.", result["error"])
                    if tool == "enclos_ask_person":
                        self.assertIn("No new question was sent.", result["error"])
                        self.assertNotIn("original card", result["error"])
                    self.assertFalse(Path(gateway._asks.path).exists())
                    self.assertFalse(sock.with_suffix(".sock.asks").exists())
                    self.assertEqual(gateway._loop.called, [])
        with self.kb.db() as conn:
            self.assertEqual(list(conn.iterdump()), before)
        self.assertEqual(self.kb.opened, [])

    def test_only_a_verified_release_or_triage_proposal_says_not_held(self):
        self.kb.create_blocked("released")
        self.kb.move("released", "ready", "unblocked")
        self.kb.create("proposal", status="triage")
        for task in ("default/released", "default/proposal"):
            with self.subTest(task=task):
                said = self.ask(task)["error"]
                self.assertIn("The task is not held now.", said)
                self.assertIn("No new question was sent.", said)
        self.assertIn("Could not verify", self.ask("default/missing")["error"])
        self.assertFalse(self.queue.exists())
        self.assertEqual(self.kb.opened, [])

    def test_refusal_for_a_task_hermes_cannot_block_says_to_create_a_separate_question(self):
        # Hermes's block_task blocks only a ready or running task. The task's
        # creator, connected, gets the action that works for every other status.
        self.kb.create("unstarted", status="todo")
        self.kb.create("finished", status="done")
        self.kb.create("proposal", status="triage")  # Ordinary triage, not the loop breaker's.
        self.kb.create("checked", status="review")
        for task in ("unstarted", "finished", "proposal", "checked"):
            with self.subTest(task=task):
                self.assertEqual(self.ask(f"default/{task}", connected=True)["error"], (
                    "The task is not held now. No new question was sent. If the person still has to decide, "
                    "create a separate blocked question task and ask on it."))
                self.assertFalse(Path(self.channel._asks.path).exists())
                self.assertEqual(self.channel._loop.called, [])
        # The action works: a separate question created blocked takes the ask,
        # and the original tasks are unchanged.
        self.kb.create_blocked("question")
        self.assertEqual(self.ask("default/question", connected=True)["status"], "asked")
        with self.kb.db() as conn:
            self.assertEqual(dict(conn.execute(
                "SELECT id, status FROM tasks WHERE id IN ('unstarted', 'finished', 'proposal', 'checked')")),
                {"unstarted": "todo", "finished": "done", "proposal": "triage", "checked": "review"})

    def test_refusal_for_another_agent_s_unblockable_task_still_goes_to_the_creator(self):
        # Who may ask does not change: the separate question is the creator's to make.
        self.kb.create("theirs_done", status="done", created_by="other", assignee="main")
        self.kb.create("theirs_triage", status="triage", created_by="other", assignee="main")
        for task in ("theirs_done", "theirs_triage"):
            with self.subTest(task=task):
                said = self.ask(f"default/{task}")["error"]
                self.assertIn("did not create the target task", said)
                self.assertNotIn("separate", said)
                self.assertNotIn("not held", said)
        self.assertFalse(self.queue.exists())

    def test_refusal_for_a_task_not_held_says_to_block_it_again(self):
        self.kb.create_blocked("released")
        self.kb.move("released", "ready", "unblocked")
        self.kb.create("working", status="running")
        for task in ("released", "working"):
            with self.subTest(task=task):
                self.assertEqual(self.ask(f"default/{task}", connected=True)["error"], (
                    "The task is not held now. No new question was sent. If the person still has to decide, "
                    "call kanban_block on the task with kind=\"needs_input\", then call enclos_ask_person "
                    "on that hold."))
                self.assertFalse(Path(self.channel._asks.path).exists())
                self.assertEqual(self.channel._loop.called, [])
        # The action works: blocked as Hermes's kanban_block records kind
        # "needs_input" (the kind it also accepts on a goal-mode task, and one
        # that stays blocked rather than waiting in todo), each task takes the ask.
        self.kb.block("released", reason="Which client?", kind="needs_input", at=3_000)
        self.kb.hold("working", payload={"reason": "Which region?", "kind": "needs_input", "recurrences": 1,
                                         "source_status": "running"}, at=3_000)
        for task in ("released", "working"):
            with self.subTest(task=task):
                self.assertEqual(self.ask(f"default/{task}", connected=True)["status"], "asked")

    def test_refusal_for_a_loop_hold_the_read_missed_says_to_call_again(self):
        self.kb.create("looped")
        self.kb.loop("looped")
        # The reading was taken before the loop breaker moved the task.
        with mock.patch.object(self.channel._held.board, "read", return_value=held_tasks.Reading()):
            said = self.ask("default/looped")["error"]
        self.assertEqual(said, (
            "Hermes's loop breaker moved the task to triage after this call read the board. No new question "
            "was sent. Call enclos_ask_person again: the next read includes that hold."))
        self.assertFalse(self.queue.exists())
        self.assertEqual(self.ask("default/looped")["status"], "asked")

    def test_refusal_for_another_agent_s_task_says_to_hand_it_to_the_creator(self):
        self.kb.create_blocked("theirs", created_by="other", assignee="main")
        self.assertEqual(self.ask("default/theirs")["error"], (
            "The calling agent did not create the target task. No new question was sent. Hand the complete "
            "question to the agent that created the task, without creating a blocked card: only that agent "
            "can ask on it."))
        self.assertFalse(self.queue.exists())
        # The creator, in its own connected conversation, can ask on it.
        creator = Channel("other", {}, str(Path(self.channel._path).parent))
        creator._held.board = self.channel._held.board
        ctx = Context()
        asks.register(ctx, [creator], lambda: "other")
        said = json.loads(ctx.tools["enclos_ask_person"][0]({**GOOD, "task": "default/theirs"}))
        self.assertEqual(said["status"], "asked")

    def test_refusal_for_a_bare_id_says_to_pass_board_and_id(self):
        self.kb.create_blocked("t_2", board="project")
        board = self.channel._held.board
        read_board = board._read_board

        def partial_read(slug, path, profile):
            if slug == "default":
                raise OSError("board unavailable")
            return read_board(slug, path, profile)

        unverified = "Could not verify the task's current hold or your authority to ask on it."
        action = "Pass the task as board/id, using default/id for the default board."
        with mock.patch.object(board, "_read_board", side_effect=partial_read):
            self.assertEqual(self.ask("t_2")["error"], f"{unverified} No new question was sent. {action}")
            answered = json.loads(self.ctx.tools["enclos_person_answered"][0]({"task": "t_2"}))
            self.assertEqual(answered["error"], f"{unverified} {action}")
            self.assertFalse(self.queue.exists())
            # The action works: the same task as board/id is found.
            self.assertEqual(self.ask("project/t_2")["status"], "asked")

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

    def test_bare_id_resolves_unique_fresh_held_entry(self):
        self.kb.create_blocked("t_unique", board="project")
        said = self.ask("t_unique")
        self.assertEqual(said["status"], "asked")
        submission = said["submission_id"]
        status = json.loads(self.ctx.tools["enclos_ask_status"][0]({"submission_id": submission}))
        self.assertEqual(status["task"], "project/t_unique")
        self.assertEqual(status["status"], "queued")
        [record] = self.queue.glob("*.json")
        self.assertEqual(json.loads(record.read_text())["task"], "project/t_unique")
        asyncio.run(asks.apply_kept(self.channel))
        status = json.loads(self.ctx.tools["enclos_ask_status"][0]({"submission_id": submission}))
        self.assertEqual(status["status"], "applied")
        [attached] = self.channel._asks.attach(self.channel._held.board.read("main"))
        self.assertEqual(attached["task"], "project/t_unique")
        self.assertEqual(attached["ask"]["decision"], GOOD["decision"])

        # Worker answered path also resolves bare id to canonical board/id.
        ans = json.loads(self.ctx.tools["enclos_person_answered"][0]({"task": "t_unique"}))
        self.assertEqual(ans["status"], "answered")
        [ans_record] = self.queue.glob("*.json")
        self.assertEqual(json.loads(ans_record.read_text())["task"], "project/t_unique")
        asyncio.run(asks.apply_kept(self.channel))
        [settled] = self.channel._asks.attach(self.channel._held.board.read("main"))
        self.assertTrue(settled["ask"]["settled"])

        # Gateway (connected adapter) path also resolves bare id.
        gateway_ctx = Context()
        asks.register(gateway_ctx, [self.channel], lambda: "main",
                      lambda: self.channel._path, lambda: self.channel._held.board)
        gw = json.loads(gateway_ctx.tools["enclos_ask_person"][0]({**GOOD, "task": "t_unique"}))
        self.assertEqual(gw["status"], "asked")
        [reasked] = self.channel._asks.attach(self.channel._held.board.read("main"))
        self.assertEqual(reasked["task"], "project/t_unique")
        self.assertFalse(reasked["ask"].get("settled", False))

    def test_bare_id_with_no_matches_or_cached_only_instructs_board_slash_id(self):
        said = self.ask("missing")
        self.assertIn("Could not verify", said["error"])
        self.assertIn("board/id", said["error"])
        self.assertFalse(self.queue.exists())

        # A cached entry from an unreadable board cannot authorize a bare id.
        self.kb.create_blocked("t_cached", board="project")
        board = self.channel._held.board
        board.read("main")
        read_board = board._read_board

        def fail_project(slug, path, profile):
            if slug == "project":
                raise OSError("project unavailable")
            return read_board(slug, path, profile)

        with mock.patch.object(board, "_read_board", side_effect=fail_project):
            cached_err = self.ask("t_cached")["error"]
            self.assertIn("Could not verify", cached_err)
            self.assertIn("board/id", cached_err)
        self.assertFalse(self.queue.exists())

    def test_bare_id_zero_match_default_board_does_not_distinguish_foreign_missing_or_non_held(self):
        self.kb.create_blocked("foreign_def", created_by="other")
        self.kb.create_blocked("host_def", created_by="dashboard")
        self.kb.create_blocked("owned_ready")
        self.kb.move("owned_ready", "ready", "unblocked")
        self.kb.create("owned_triage", status="triage")
        self.kb.create_blocked("t_proj", board="project")

        ask_errors = {}
        ans_errors = {}
        for task in ("foreign_def", "host_def", "owned_ready", "owned_triage", "absent_def"):
            ask_errors[task] = self.ask(task)["error"]
            ans_errors[task] = json.loads(self.ctx.tools["enclos_person_answered"][0]({"task": task}))["error"]
            self.assertIn("Could not verify", ask_errors[task])
            self.assertIn("board/id", ask_errors[task])
            self.assertNotIn("did not create", ask_errors[task])
            self.assertNotIn("not held", ask_errors[task])
            self.assertNotIn("created from the host", ask_errors[task])
            self.assertIn("Could not verify", ans_errors[task])
            self.assertIn("board/id", ans_errors[task])

        # All zero-match bare-ID responses must be identical across default-board states.
        self.assertEqual(len(set(ask_errors.values())), 1)
        self.assertEqual(len(set(ans_errors.values())), 1)
        self.assertFalse(self.queue.exists())

        # Qualified default/id preserves existing authorization and non-held diagnostics.
        self.assertIn("did not create the target task", self.ask("default/foreign_def")["error"])
        self.assertIn("created from the host", self.ask("default/host_def")["error"])
        self.assertIn("The task is not held now.", self.ask("default/owned_ready")["error"])
        self.assertIn("The task is not held now.", self.ask("default/owned_triage")["error"])
        self.assertIn("Could not verify", self.ask("default/absent_def")["error"])

        # Malformed qualified default-board refs cannot alias named-board tasks.
        self.assertIn("Could not verify", self.ask("default/project/t_proj")["error"])
        self.assertIn("Could not verify", self.ask("default/")["error"])
        self.assertFalse(self.queue.exists())

    def test_bare_id_two_board_collision_with_default_supports_explicit_default_and_named_routes(self):
        self.kb.create_blocked("t_col")
        self.kb.create_blocked("t_col", board="project")

        ask_err = self.ask("t_col")["error"]
        self.assertIn("board/id", ask_err)
        self.assertIn("default/t_col", ask_err)
        self.assertIn("No new question was sent.", ask_err)
        ans_err = json.loads(self.ctx.tools["enclos_person_answered"][0]({"task": "t_col"}))["error"]
        self.assertIn("board/id", ans_err)
        self.assertIn("default/t_col", ans_err)
        self.assertFalse(self.queue.exists())

        # Explicit default/id targets only the default-board hold.
        default_ask = self.ask("default/t_col")
        self.assertEqual(default_ask["status"], "asked")
        [record] = self.queue.glob("*.json")
        self.assertEqual(json.loads(record.read_text())["task"], "t_col")
        asyncio.run(asks.apply_kept(self.channel))

        # Explicit project/id targets only the named-board hold.
        project_ask = self.ask("project/t_col")
        self.assertEqual(project_ask["status"], "asked")
        [record] = self.queue.glob("*.json")
        self.assertEqual(json.loads(record.read_text())["task"], "project/t_col")
        asyncio.run(asks.apply_kept(self.channel))

        attached = {row["task"]: row for row in self.channel._asks.attach(self.channel._held.board.read("main"))}
        self.assertEqual(set(attached), {"t_col", "project/t_col"})
        self.assertEqual(attached["t_col"]["ask"]["decision"], GOOD["decision"])
        self.assertEqual(attached["project/t_col"]["ask"]["decision"], GOOD["decision"])

        # Settling default/t_col settles only the default-board card.
        ans_default = json.loads(self.ctx.tools["enclos_person_answered"][0]({"task": "default/t_col"}))
        self.assertEqual(ans_default["status"], "answered")
        asyncio.run(asks.apply_kept(self.channel))
        attached = {row["task"]: row for row in self.channel._asks.attach(self.channel._held.board.read("main"))}
        self.assertTrue(attached["t_col"]["ask"]["settled"])
        self.assertFalse(attached["project/t_col"]["ask"].get("settled", False))

        # Gateway (connected adapter) path also accepts explicit default/id.
        gateway_ctx = Context()
        asks.register(gateway_ctx, [self.channel], lambda: "main",
                      lambda: self.channel._path, lambda: self.channel._held.board)
        gw = json.loads(gateway_ctx.tools["enclos_ask_person"][0]({**GOOD, "task": "default/t_col"}))
        self.assertEqual(gw["status"], "asked")
        attached = {row["task"]: row for row in self.channel._asks.attach(self.channel._held.board.read("main"))}
        self.assertFalse(attached["t_col"]["ask"].get("settled", False))

    def test_bare_id_incomplete_read_before_and_after_cache_refuses_rather_than_choosing(self):
        self.kb.create_blocked("t_col")
        self.kb.create_blocked("t_col", board="project")
        self.kb.create_blocked("t_only_proj", board="project")
        board = self.channel._held.board
        read_board = board._read_board

        def fail_default(slug, path, profile):
            if slug == "default":
                raise OSError("default unavailable")
            return read_board(slug, path, profile)

        # Before any cached read: default board is unread and uncached.
        with mock.patch.object(board, "_read_board", side_effect=fail_default):
            for bare in ("t_col", "t_only_proj"):
                with self.subTest(phase="before_cache", bare=bare):
                    err = self.ask(bare)["error"]
                    self.assertIn("Could not verify", err)
                    self.assertIn("board/id", err)
                    ans_err = json.loads(self.ctx.tools["enclos_person_answered"][0]({"task": bare}))["error"]
                    self.assertIn("Could not verify", ans_err)
                    self.assertIn("board/id", ans_err)
            self.assertFalse(self.queue.exists())
            # Explicit qualified id on the freshly read board still works.
            self.assertEqual(self.ask("project/t_col")["status"], "asked")

        # Populate the cache with a complete read, then fail default again.
        board.read("main")
        with mock.patch.object(board, "_read_board", side_effect=fail_default):
            before_files = set(self.queue.glob("*.json"))
            for bare in ("t_col", "t_only_proj"):
                with self.subTest(phase="after_cache", bare=bare):
                    err = self.ask(bare)["error"]
                    self.assertIn("Could not verify", err)
                    self.assertIn("board/id", err)
            self.assertEqual(set(self.queue.glob("*.json")), before_files)

    def test_bare_id_ambiguous_across_boards_refuses_and_instructs_board_slash_id(self):
        self.kb.add_board("second")
        self.kb.create_blocked("t_dup", board="project")
        self.kb.create_blocked("t_dup", board="second")

        ask_err = self.ask("t_dup")["error"]
        self.assertIn("board/id", ask_err)
        self.assertIn("No new question was sent.", ask_err)
        ans_err = json.loads(self.ctx.tools["enclos_person_answered"][0]({"task": "t_dup"}))["error"]
        self.assertIn("board/id", ans_err)
        self.assertFalse(self.queue.exists())

        # Disambiguating with board/id succeeds.
        self.assertEqual(self.ask("project/t_dup")["status"], "asked")

    def test_bare_id_refuses_and_does_not_reveal_another_agents_private_card(self):
        self.kb.add_board("secret")
        self.kb.create_blocked("priv_1", created_by="other", board="secret")

        said = self.ask("priv_1")
        self.assertIn("Could not verify", said["error"])
        self.assertIn("board/id", said["error"])
        self.assertNotIn("secret", said["error"])
        self.assertNotIn("did not create", said["error"])
        self.assertFalse(self.queue.exists())

        # Another agent's card with the same bare id does not collide with this agent's unique hold.
        self.kb.create_blocked("shared_id", created_by="other", board="secret")
        self.kb.create_blocked("shared_id", created_by="main", board="project")
        ok = self.ask("shared_id")
        self.assertEqual(ok["status"], "asked")
        [record] = self.queue.glob("*.json")
        self.assertEqual(json.loads(record.read_text())["task"], "project/shared_id")

        # Display-only host card on a named board is still refused as host-created via bare id.
        self.kb.create("host_named", created_by="user", board="project")
        self.kb.hold("host_named", payload={"kind": "needs_input", "reason": ""}, board="project")
        sock = Path(self.channel._path).with_name("default.sock")
        sock.touch()
        default_ctx = Context()
        asks.register(default_ctx, [], lambda: "default", lambda: str(sock), lambda: self.channel._held.board)
        host_err = json.loads(default_ctx.tools["enclos_ask_person"][0]({**GOOD, "task": "host_named"}))["error"]
        self.assertIn("The target task was created from the host.", host_err)
        self.assertFalse(sock.with_suffix(".sock.asks").exists())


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


class WorkerReadiness(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.socket = os.path.join(folder.name, "main.sock")
        self.marker = self.socket + ".held-ready"

    def test_a_worker_check_in_progress_is_reported_as_busy_not_as_failure(self):
        fd = os.open(self.marker, os.O_CREAT | os.O_RDONLY, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        with self.assertNoLogs("enclos.asks", "WARNING"):
            with self.assertRaises(BlockingIOError):
                asks.open_worker_readiness(self.socket)
        # Workers stay refused while the gateway has not taken the lock.
        with self.assertRaisesRegex(OSError, asks._STATUS_UNAVAILABLE):
            asks._require_worker_ready(self.socket)

        fcntl.flock(fd, fcntl.LOCK_UN)
        held = worker_readiness(self, self.socket)
        asks._require_worker_ready(self.socket)
        held.close()
        with self.assertRaisesRegex(OSError, asks._STATUS_UNAVAILABLE):
            asks._require_worker_ready(self.socket)

    def test_an_unusable_readiness_file_is_a_logged_failure(self):
        os.mkdir(self.marker)
        with self.assertLogs("enclos.asks", "WARNING") as logged:
            self.assertIsNone(asks.open_worker_readiness(self.socket))
        self.assertIn("Could not record held-task availability", logged.output[0])
        with self.assertRaisesRegex(OSError, asks._STATUS_UNAVAILABLE):
            asks._require_worker_ready(self.socket)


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

        # The worker's settings may name the sandbox's first agent's socket.
        asks.register(self.ctx, [], lambda: self.agent, lambda: os.path.join(self.folder.name, "first.sock"), board)
        # The agent's connection, in the gateway.
        self.main = Channel("main", self.held, self.folder.name)
        self.main.name = "enclos"
        self.main._path = os.path.join(self.folder.name, "main.sock")
        self.pokes = 0
        self.main._held.poke = lambda: setattr(self, "pokes", self.pokes + 1)
        # The agent's socket, which its connection listens on.
        Path(self.main._path).touch()
        self.readiness = worker_readiness(self, self.main._path)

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

    def status(self, submission):
        return self.call("enclos_ask_status", {"submission_id": submission})

    def restart(self):
        self.main._asks = asks.Asks(self.main._asks.path)

    def test_worker_refuses_ask_and_answer_after_listener_loss(self):
        path = self.main._path
        os.unlink(path)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(path)
            listener.listen()
            self.submit()
            self.assertEqual(self.call("enclos_person_answered", {"task": "t_1"})["status"], "answered")
            before = self.kept()

        # Model gateway exit: its descriptors close without removing either path.
        self.readiness.close()
        self.assertTrue(Path(path).is_socket())
        self.assertTrue(Path(path + ".held-ready").is_file())
        for tool, args in (("enclos_ask_person", GOOD), ("enclos_person_answered", {"task": "t_1"})):
            self.assertIn(asks._STATUS_UNAVAILABLE, self.call(tool, args)["error"])
        self.assertEqual(self.kept(), before)

    def test_queued_ask_and_answer_cannot_apply_to_a_display_only_hold(self):
        submission = self.submit()
        self.assertEqual(self.call("enclos_person_answered", {"task": "t_1"})["status"], "answered")
        self.held["main"][0][held_tasks.DISPLAY_ONLY] = True
        self.apply()
        self.assertEqual(self.status(submission)["status"], "refused")
        self.assertEqual(self.kept(), [])
        self.assertFalse(Path(self.main._asks.path).exists())
        self.assertEqual(self.pokes, 0)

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
                self.assertEqual(self.status(submission)["status"], expected)
                self.assertEqual(len(self.kept()), 1)
                self.restart()
                with mock.patch.object(self.main._asks, "put", side_effect=AssertionError("duplicate apply")):
                    self.apply()
                self.assertEqual(self.status(submission)["status"], expected)
                self.assertEqual(self.kept(), [])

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

    def test_a_worker_asking_on_its_agent_s_task_not_held_is_routed_to_the_responsible_agent(self):
        # Hermes's kanban_block in a board run takes only the worker's own
        # card, so neither blocking this task nor a separate blocked question
        # task is the worker's to do: the responsible agent asks.
        kb = FakeKanban(Path(self.folder.name))
        board = held_tasks.Board(kb, kb.connect)
        kb.create_blocked("released")
        kb.move("released", "ready", "unblocked")
        kb.create("working", status="running")
        kb.create("unstarted", status="todo")
        kb.create("proposal", status="triage")
        kb.create("theirs", status="ready", created_by="other")
        kb.create("looped")
        kb.loop("looped")
        ctx = Context()
        asks.register(ctx, [], lambda: "main", lambda: os.path.join(self.folder.name, "first.sock"), lambda: board)

        def ask(task):
            return json.loads(ctx.tools["enclos_ask_person"][0]({**GOOD, "task": f"default/{task}"}))["error"]

        with kb.db() as conn:
            before = list(conn.iterdump())
        for task in ("released", "working", "unstarted", "proposal"):
            with self.subTest(task=task):
                self.assertEqual(ask(task), (
                    "The task is not held now. No new question was sent. If you are a worker, hand the complete "
                    "question to the responsible agent without creating a blocked card."))
        # The other refusals keep their own actions in a worker.
        self.assertIn("Hand the complete question to the agent that created the task", ask("theirs"))
        with mock.patch.object(board, "read", return_value=held_tasks.Reading()):
            self.assertIn("Call enclos_ask_person again", ask("looped"))
        with kb.db() as conn:
            self.assertEqual(list(conn.iterdump()), before)
        self.assertEqual(kb.opened, [])
        self.assertEqual(self.kept(), [])
        self.assertFalse(Path(self.main._asks.path).exists())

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


class Attachments(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from test_adapter import _hermes_stand_ins
        import importlib.util
        from enclos import protocol

        # Use the real adapter's bridge dispatch with isolated Hermes stand-ins.
        spec = importlib.util.find_spec("enclos.adapter")
        adapter_module = importlib.util.module_from_spec(spec)
        with mock.patch.dict(sys.modules, _hermes_stand_ins()):
            spec.loader.exec_module(adapter_module)
        self.protocol = protocol
        self.adapter_module = adapter_module
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.socket = str(self.root / "main.sock")
        Path(self.socket).touch()
        worker_readiness(self, self.socket)
        self.media = self.root / "media"
        self.entries = {"main": [entry(**{held_tasks.HOLD: 7}, decision_owner="person", waits_on="person")]}
        self.frames = []
        self.failure = None
        self.on_baseline = None
        self.notices = []
        adapter = self.adapter = mock.Mock()
        adapter.name = "enclos"
        adapter._agent = "main"
        adapter._path = self.socket
        adapter._loop = asyncio.get_running_loop()
        adapter._asks = asks.Asks(self.socket + ".held-asks.json")
        adapter._held = asks.AttachmentManager("main", self.write, board=Board(self.entries))
        adapter._held.board.current = True
        adapter._held.asks = adapter._asks
        adapter._held.bridge_supports = adapter._held.decision_snapshots = True
        # Noted beside the socket as the adapter notes it, for board runs.
        adapter._held.files_marker = self.socket + ".held-files"
        adapter._held.files_supported = adapter._asks.episodes = True
        adapter._routines.home_channel = "profile-home"
        adapter.build_source.side_effect = lambda **fields: fields
        adapter.handle_message = mock.AsyncMock(side_effect=self.notices.append)

        async def failure(*args):
            await adapter_module.EnclosAdapter._held_file_failure(adapter, *args)

        adapter._held_file_failure = failure
        adapter._questions.refused = mock.AsyncMock()
        adapter._questions.outbox_freed = mock.AsyncMock()
        adapter._outbox.acknowledge.return_value = False
        adapter._outbox.set_aside.return_value = False
        self.ctx = Context()
        self.gateway = Context()
        asks.register(self.ctx, [], lambda: "main", lambda: self.socket, lambda: adapter._held.board)
        asks.register(self.gateway, [adapter], lambda: "main")
        self.paths = []
        for name in ("third.txt", "first.txt", "fourth.txt", "second.txt"):
            path = self.root / name
            path.write_text(name)
            self.paths.append(str(path))

    def call(self, files, ctx=None, **changes):
        return json.loads((ctx or self.ctx).tools["enclos_ask_person"][0]({**GOOD, **changes, "files": files}))

    def status(self, submission):
        return json.loads(self.ctx.tools["enclos_ask_status"][0]({"submission_id": submission}))

    def staged(self):
        return sorted(self.media.glob("*"))

    def current(self):
        return self.adapter._asks.attach(self.entries["main"], prune=False)[0].get("ask")

    async def reply(self, of, error=None):
        reply = (self.protocol.ack(of) if error is None else self.protocol.error("bad_message", error, of))
        await self.adapter_module.EnclosAdapter._on_line(self.adapter, self.protocol.encode_line(reply))

    async def write(self, frame):
        self.frames.append(frame)
        if frame["type"] == "held_tasks.snapshot":
            if self.on_baseline:
                self.on_baseline()
            await self.reply(frame["id"])
        else:
            # An unrelated refusal cannot complete this request.
            await self.reply("unrelated", "File 1: unrelated rejection")
            if self.failure == "silent":
                pass          # The bridge is still taking it in.
            elif self.failure != "disconnect":
                await self.reply(frame["id"], self.failure)
            else:
                self.adapter._held.stop()
        return True

    async def test_ordered_zero_to_four_replaces_the_full_list(self):
        for count in (1, 2, 3, 4, 0):
            with self.subTest(count=count):
                prior = self.current()
                result = self.call(self.paths[:count], ctx=self.gateway if count == 1 else self.ctx)
                sub = result["submission_id"]
                self.assertIn("delivery is not confirmed", result["message"])
                self.assertEqual(self.status(sub)["status"], "queued")
                self.assertEqual(self.current(), prior)
                self.assertEqual(len(self.staged()), count)
                await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "applied")
                baseline, update = self.frames[-2:]
                self.assertEqual(update["type"], "held_tasks.attachments")
                self.assertEqual(update["base_revision"], baseline["revision"])
                self.assertEqual(update["snapshot"]["revision"], baseline["revision"] + 1)
                self.assertEqual(baseline["tasks"][0].get("ask"), prior)
                self.assertEqual(baseline["tasks"][0].get("decision_owner"),
                                 self.entries["main"][0].get("decision_owner") if prior is None else "person")
                self.assertEqual(baseline["tasks"][0]["episode"],
                                 {"id": "e:7", "started_at": 100, "reminder_eligible": False})
                self.assertEqual(update["snapshot"]["tasks"][0]["ask"], self.current())
                self.assertEqual([file["name"] for file in update["files"]],
                                 [Path(path).name for path in self.paths[:count]])
                self.assertTrue(all(file["status"] == "ready" for file in update["files"]))
                self.assertEqual(self.staged(), [])
                self.assertEqual(self.notices, [])

    async def test_refused_inputs_keep_prior_question_and_remove_all_staging(self):
        self.adapter._asks.put("t_1", 100, {"decision": "Earlier?", "blocked": "Earlier", "choices": []}, hold=7)
        prior = self.current()
        large = self.root / "large"
        with large.open("wb") as file:
            file.truncate(asks.MAX_FILE_BYTES + 1)
        for files, reason in ((self.paths + self.paths[:1], "at most 4"),
                              ([self.paths[0], str(self.root / "missing")], "'missing': missing"),
                              ([self.paths[0], str(large)], "'large': larger than 25 MiB")):
            with self.subTest(reason=reason):
                self.assertIn(reason, self.call(files)["error"])
                self.assertEqual(self.staged(), [])
        original_open = os.open

        def read_denied(path, *args):
            if path == self.paths[1]:
                raise PermissionError
            return original_open(path, *args)

        with mock.patch.object(asks.os, "open", side_effect=read_denied):
            self.assertIn("'first.txt': could not be read", self.call(self.paths[:2])["error"])
        self.assertEqual(self.staged(), [])
        with mock.patch.object(asks.os, "fsync", side_effect=[None, OSError("disk full")]):
            self.assertIn("'first.txt': could not be saved", self.call(self.paths[:2])["error"])
        self.assertEqual(self.staged(), [])
        with mock.patch.object(asks.drops, "put", side_effect=OSError("queue write failed")):
            self.assertIn("No new question was sent", self.call(self.paths[:2])["error"])
        self.assertEqual(self.staged(), [])
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.frames, [])
        self.assertEqual(self.current(), prior)

    async def test_growth_while_reading_is_bounded_and_partial_copy_is_removed(self):
        path = self.paths[0]
        real_fstat = os.fstat

        def grow(fd):
            info = real_fstat(fd)
            with open(path, "ab") as file:
                file.truncate(asks.MAX_FILE_BYTES + 1)
            return info

        with mock.patch.object(asks.os, "fstat", side_effect=grow):
            self.assertIn("larger than 25 MiB", self.call([path])["error"])
        self.assertEqual(self.staged(), [])
        self.assertEqual(self.frames, [])

    async def test_old_bridge_uses_exact_warning_and_removes_copies(self):
        self.adapter._held.files_supported = self.adapter._asks.episodes = False
        sub = self.call(self.paths[:2], blocked="x" * asks.MAX_BLOCKED_CHARS)["submission_id"]
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        blocked = self.current()["blocked"]
        self.assertEqual(blocked.splitlines()[0], "Files cannot be shown with this question.")
        self.assertEqual(len(blocked), asks.MAX_BLOCKED_CHARS)
        self.assertEqual(self.frames, [])
        self.assertEqual(self.staged(), [])

    async def test_hold_replacement_after_baseline_refuses_without_submitting_files(self):
        sub = self.call(self.paths)["submission_id"]

        def replace():
            self.entries["main"] = [entry(**{held_tasks.HOLD: 8})]
            self.adapter._asks.put("t_1", 100, {"decision": "New hold?", "blocked": "New", "choices": []}, hold=8)

        self.on_baseline = replace
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        # No file request. The next ordinary report follows the new hold.
        self.assertEqual([frame["type"] for frame in self.frames], ["held_tasks.snapshot"])
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[1]["tasks"][0]["ask"]["decision"], "New hold?")
        self.assertEqual(self.frames[1]["tasks"][0]["episode"]["id"], "e:8")
        self.assertEqual(self.current()["decision"], "New hold?")
        self.assertEqual(self.staged(), [])

    async def test_correlated_bridge_error_preserves_prior_and_reports_failure(self):
        self.call(self.paths[:1])
        await asks.apply_kept(self.adapter)
        prior = self.current()
        self.entries["main"][0][held_tasks.WOKEN] = True
        await self.adapter._held.refresh(force=True)
        normal = self.frames[-1]["tasks"]
        before = len(self.frames)
        sub = self.call(self.paths[:2], decision="Replace?")["submission_id"]
        self.failure = "File 2: staged file was not found."
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        self.assertIn(self.failure, self.status(sub)["message"])
        self.assertEqual(len(self.notices), 1)
        event = self.notices[0]
        self.assertEqual(event.source["chat_id"], "profile-home")
        self.assertEqual(event.message_id, sub)
        self.assertIn("Failed to publish the question. " + self.failure, event.text)
        self.assertFalse(event.allow_gateway_control)
        self.assertEqual(self.current(), prior)
        self.assertEqual(self.staged(), [])
        baseline, request = self.frames[before:]
        self.assertEqual(baseline["tasks"], normal)
        self.assertEqual(request["type"], "held_tasks.attachments")
        self.assertTrue(self.entries["main"][0][held_tasks.WOKEN])

    async def test_failed_terminal_notice_does_not_starve_another_tasks_file_ask(self):
        self.entries["main"].append(entry("other/t_2", 101, **{held_tasks.HOLD: 9},
                                          decision_owner="person", waits_on="person"))
        first = self.call(self.paths[:1])["submission_id"]
        second = self.call(self.paths[1:2], task="other/t_2")["submission_id"]
        self.failure = "File 1: staged file was not found."
        self.adapter.handle_message.side_effect = RuntimeError("Hermes is unavailable")

        with self.assertLogs("enclos.asks", "WARNING") as logged:
            await asks.apply_kept(self.adapter)
        self.assertIn(first, logged.output[0])
        self.assertEqual(self.status(first)["status"], "refused")
        self.assertIn(self.failure, self.status(first)["message"])
        self.assertEqual(self.status(second)["status"], "queued")

        self.failure = None
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(second)["status"], "applied")
        self.assertEqual(self.status(first)["status"], "refused")
        self.adapter.handle_message.assert_awaited_once()
        self.assertEqual(self.staged(), [])

    async def test_reconnect_after_commit_replays_before_reporting(self):
        await self.check_reconnect(committed=True)

    async def test_reconnect_before_commit_reports_the_prior_question_after_refusal(self):
        await self.check_reconnect(committed=False)

    async def test_restart_after_commit_replays_before_reporting(self):
        # A full frame can be larger than an ordinary queued ask record.
        for i in range(10):
            task = entry(f"other/t_large_{i}", 101, **{held_tasks.HOLD: 100 + i})
            task["reason"] = "r" * held_tasks.MAX_REASON_CHARS
            self.entries["main"].append(task)
        await self.check_reconnect(committed=True, restart=True)

    async def check_reconnect(self, committed, restart=False):
        prior, sub, request = await self.uncertain_replacement()
        if restart:
            self.assertGreater(len(self.protocol.encode_line(request)), asks.drops.MAX_BYTES)
        taken, files = self.published_files()
        asked = request["snapshot"]["tasks"][0]["ask"]
        if committed:
            taken.add(request["id"])
            files = [file["file"] for file in request["files"]]
        self.adapter._held.stop()
        await asyncio.sleep(0)
        if restart:
            self.adapter._asks = asks.Asks(self.socket + ".held-asks.json")
            self.adapter._held = asks.AttachmentManager("main", self.write, board=Board(self.entries))
            self.adapter._held.board.current = True
            self.adapter._held.asks = self.adapter._asks
            self.adapter._held.bridge_supports = self.adapter._held.decision_snapshots = True
            self.adapter._held.files_supported = self.adapter._asks.episodes = True
        self.adapter._held.restore_submissions(self.socket)
        before = len(self.frames)
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[before:], [])
        self.failure = None if committed else "The held task changed."
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.frames[before:], [request])
        self.assertEqual(self.status(sub)["status"], "applied" if committed else "refused")
        self.assertEqual(self.staged(), [])
        expected = asked if committed else prior
        self.assertEqual(self.current(), expected)
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[before + 1]["tasks"][0]["ask"], expected)
        self.assertEqual(bridge_cards(self.frames, taken)["t_1"], {**expected, "attachments": files})
        self.assertEqual(publications(self.frames, taken), [prior, asked] if committed else [prior])

    async def test_an_unknown_outcome_is_refused_rather_than_sent_again_with_other_text(self):
        prior = {"decision": "Earlier?", "blocked": "Earlier", "choices": []}
        self.adapter._asks.put("t_1", 100, prior, hold=7)
        prior = self.current()
        sub = self.call(self.paths[:1], decision="Replace?")["submission_id"]
        self.failure = "disconnect"
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "sending")
        asked = self.frames[-1]["snapshot"]["tasks"][0]["ask"]
        # The bridge comes back unable to show files: the question already
        # sent cannot gain the line saying so, so it is not sent again.
        self.failure = None
        self.adapter._held.files_supported = self.adapter._asks.episodes = False
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        self.assertIn("cannot be changed", self.status(sub)["message"])
        self.assertEqual(len(self.notices), 1)
        self.assertIn("cannot be changed", self.notices[0].text)
        self.assertEqual(self.current(), prior)
        self.assertEqual(self.staged(), [])
        self.assertEqual([frame["type"] for frame in self.frames].count("held_tasks.attachments"), 1)
        for frame in self.frames:
            for task in frame["snapshot"]["tasks"] if frame["type"] == "held_tasks.attachments" else frame["tasks"]:
                self.assertIn(task["ask"], (prior, asked))

    async def test_bridge_support_gained_or_lost_never_changes_an_open_question(self):
        sub = self.call(self.paths[:1], decision="With a file?")["submission_id"]
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        request = self.frames[-1]
        published = request["snapshot"]["tasks"][0]["ask"]
        self.assertEqual(published, self.current())
        # The bridge reconnects without file support, then with it again: the
        # question reads the same each time, so the bridge keeps it (and any
        # answer given to it) as the same question.
        for supported in (False, True):
            with self.subTest(supported=supported):
                self.adapter._held.files_supported = self.adapter._asks.episodes = supported
                self.adapter._held.stop()
                before = len(self.frames)
                await self.adapter._held.refresh()
                self.assertEqual(self.frames[before]["tasks"][0]["ask"], published)
                restarted = asks.Asks(self.socket + ".held-asks.json")
                restarted.episodes = supported
                self.assertEqual(restarted.attach(self.entries["main"], prune=False)[0]["ask"], published)
        self.assertEqual(bridge_cards(self.frames, {request["id"]})["t_1"],
                         {**published, "attachments": [file["file"] for file in request["files"]]})
        # Asked while the bridge cannot show files, the line is fixed with the
        # question then, and stays when the bridge later can.
        self.adapter._held.files_supported = self.adapter._asks.episodes = False
        legacy = self.call(self.paths[1:2], decision="Without its file?")["submission_id"]
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(legacy)["status"], "applied")
        warned = self.current()
        self.assertEqual(warned["blocked"].splitlines()[0], asks.LEGACY_FILES_WARNING)
        for supported in (True, False):
            with self.subTest(warned=supported):
                self.adapter._held.files_supported = self.adapter._asks.episodes = supported
                self.adapter._held.stop()
                before = len(self.frames)
                await self.adapter._held.refresh()
                self.assertEqual(self.frames[before]["tasks"][0]["ask"], warned)

    async def test_an_answered_file_question_is_reported_unchanged_after_its_replacement_fails(self):
        """Security's answer-retention case: a question published with a file
        and answered on the bridge, then replacements the bridge refuses or
        whose outcome is unknown. Every later report carries the published
        question byte for byte, which the bridge reads as the same question,
        keeping its answer and its file."""
        first = self.call(self.paths[:1], decision="With a file?")["submission_id"]
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(first)["status"], "applied")
        request = self.frames[-1]
        published = self.current()
        refused = self.call(self.paths[1:2], decision="Replace?")["submission_id"]
        self.failure = "File 1: staged file was not found."
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(refused)["status"], "refused")
        unknown = self.call(self.paths[2:3], decision="Replace again?")["submission_id"]
        self.failure = "disconnect"
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(unknown)["status"], "sending")
        self.entries["main"].append(entry("other/t_2", 101, **{held_tasks.HOLD: 9}))
        self.adapter._asks.put("other/t_2", 101, {"decision": "Unrelated?", "blocked": "Other", "choices": []},
                               hold=9)
        before = len(self.frames)
        await self.adapter._held.refresh()
        self.assertEqual(self.frames[before:], [])
        self.failure = "The held task changed."
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(unknown)["status"], "refused")
        self.assertEqual(self.frames[before]["type"], "held_tasks.attachments")
        await self.adapter._held.refresh()
        sent = {task["task"]: task.get("ask") for task in self.frames[before + 1]["tasks"]}
        self.assertEqual(sent["t_1"], published)
        self.assertEqual(sent["other/t_2"]["decision"], "Unrelated?")
        self.assertEqual(bridge_cards(self.frames, {request["id"]})["t_1"],
                         {**published, "attachments": [file["file"] for file in request["files"]]})
        restarted = asks.Asks(self.socket + ".held-asks.json")
        restarted.episodes = True
        self.assertEqual(restarted.attach(self.entries["main"], prune=False)[0]["ask"], published)

    async def test_other_queued_asks_progress_while_a_file_result_is_pending(self):
        prior, sub, request = await self.uncertain_replacement()
        self.entries["main"].append(entry("other/t_2", 101, **{held_tasks.HOLD: 9}))
        other = json.loads(self.ctx.tools["enclos_ask_person"][0](
            {**GOOD, "task": "other/t_2", "decision": "Second?"}))["submission_id"]
        later = self.call(self.paths[:2], decision="Again?")["submission_id"]
        before = len(self.frames)
        await asks.apply_kept(self.adapter)
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[before:], [])
        self.assertEqual(self.status(other)["status"], "applied")
        self.assertEqual(self.status(later)["status"], "queued")
        self.assertEqual(self.current(), prior)
        await self.reply(request["id"])
        await asyncio.sleep(0)
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertEqual(self.status(later)["status"], "queued")
        await self.adapter._held.refresh(force=True)
        tasks = {item["task"]: item for item in self.frames[before]["tasks"]}
        self.assertEqual(tasks["t_1"]["ask"], request["snapshot"]["tasks"][0]["ask"])
        self.assertEqual(tasks["other/t_2"]["ask"]["decision"], "Second?")
        self.failure = None
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(later)["status"], "applied")
        self.assertEqual(self.current()["decision"], "Again?")

    async def test_timeout_keeps_staged_copies_until_the_late_correlated_reply(self):
        sub = self.call(self.paths[:2])["submission_id"]
        staged = self.staged()
        self.failure = "silent"
        with mock.patch.object(asks, "_REPLY_SECONDS", 0.05):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "sending")
        request = self.frames[-1]
        self.assertEqual(request["type"], "held_tasks.attachments")
        # Delayed intake: the bridge opens the copies after the plugin gave up waiting.
        self.assertEqual(self.staged(), staged)
        for file in request["files"]:
            self.assertEqual((self.media / file["file"]).read_text(), file["name"])
        # While its correlated result may still come, it is not sent again.
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.staged(), staged)
        self.assertEqual(self.status(sub)["status"], "sending")
        # The bridge's correlated answer comes late, on the same connection,
        # before any report could have replaced what it took.
        await self.reply(request["id"])
        await asyncio.sleep(0)
        self.assertEqual(self.staged(), [])
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertEqual(self.current(), request["snapshot"]["tasks"][0]["ask"])
        self.assertEqual(self.notices, [])
        self.assertEqual(self.staged(), [])
        self.assertEqual([frame["type"] for frame in self.frames].count("held_tasks.attachments"), 1)

    async def test_disconnect_keeps_staged_copies_for_the_bounded_retention_only(self):
        started = time.time()
        sub = self.call(self.paths[:1])["submission_id"]
        staged = self.staged()
        self.failure = "disconnect"
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "sending")
        # No correlated answer can come on the closed connection; the copy
        # stays while the bridge may still be taking it in, and for the same
        # submission sent again, which keeps the bound of the first sending.
        self.assertEqual(self.staged(), staged)
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS - 5):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.staged(), staged)
        self.assertEqual([frame["type"] for frame in self.frames].count("held_tasks.attachments"), 2)
        # Expiry releases the file but the remaining frame can still resolve
        # a commit, since a replay acknowledgement needs no staged copy.
        self.failure = None
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS + 5):
            asks.sweep_staged(self.adapter)
            self.assertEqual(self.staged(), [])
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertEqual(self.notices, [])
        requests = [frame for frame in self.frames if frame["type"] == "held_tasks.attachments"]
        self.assertEqual(len(requests), 3)
        self.assertEqual(requests, [requests[0]] * 3)

    async def test_failed_staged_deletion_stays_tracked_until_a_later_sweep(self):
        sub = self.call(self.paths[:1])["submission_id"]
        staged = self.staged()
        record = Path(self.socket + ".held-asks.json")
        original_unlink = os.unlink
        denied = []

        def unlink_denied(path, *args, **kwargs):
            if Path(path).parent == self.media:
                denied.append(path)
                raise PermissionError("transient")
            return original_unlink(path, *args, **kwargs)

        started = time.time()
        # The correlated ack releases the copy, but its deletion fails for this pass.
        with mock.patch.object(asks.os, "unlink", side_effect=unlink_denied):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertTrue(denied)
        self.assertEqual(self.staged(), staged)
        self.assertIn("\nstaged:" + sub, json.loads(record.read_text()))
        # Before the bound nothing retries it; at the bound the sweep does.
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS - 5):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.staged(), staged)
        self.assertIn("\nstaged:" + sub, json.loads(record.read_text()))
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS + 5):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.staged(), [])
        self.assertNotIn("\nstaged:" + sub, json.loads(record.read_text()))

    def unlink_denied(self):
        """Every removal of a staged copy fails with PermissionError while patched."""
        original_unlink = os.unlink

        def unlink(path, *args, **kwargs):
            if Path(path).parent == self.media:
                raise PermissionError("transient")
            return original_unlink(path, *args, **kwargs)

        return mock.patch.object(asks.os, "unlink", side_effect=unlink)

    async def assert_copies_tracked_until_the_sweep(self, sub, staged, started):
        """`sub`'s queue record is gone but its copies, whose removal failed,
        stay recorded, count against the staging budget, and are removed by
        the expiry sweep at the bound."""
        record = Path(self.socket + ".held-asks.json")
        folder = Path(asks.drops.folder(self.socket, "asks"))
        self.assertFalse(list(folder.glob(sub + asks.drops.SUBMISSION_SUFFIX)))
        self.assertEqual(self.staged(), staged)
        self.assertEqual(sorted(self.adapter._asks.staged(sub)), sorted(path.name for path in staged))
        with mock.patch.object(asks, "MAX_STAGED_FILES", len(staged)):
            self.assertIn("local limit", self.call(self.paths[:1])["error"])
        self.assertEqual(self.staged(), staged)
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS - 5):
            asks.sweep_staged(self.adapter)
        self.assertEqual(self.staged(), staged)
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS + 5):
            asks.sweep_staged(self.adapter)
        self.assertEqual(self.staged(), [])
        self.assertNotIn("\nstaged:" + sub, json.loads(record.read_text()))

    async def test_failed_deletion_after_the_legacy_fallback_stays_tracked(self):
        self.adapter._held.files_supported = self.adapter._asks.episodes = False
        sub = self.call(self.paths[:2])["submission_id"]
        staged = self.staged()
        started = time.time()
        with self.unlink_denied():
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertEqual(self.current()["blocked"].splitlines()[0], asks.LEGACY_FILES_WARNING)
        await self.assert_copies_tracked_until_the_sweep(sub, staged, started)

    async def test_failed_deletion_that_cannot_be_recorded_keeps_the_queue_record(self):
        self.adapter._held.files_supported = self.adapter._asks.episodes = False
        sub = self.call(self.paths[:1])["submission_id"]
        drop = Path(asks.drops.folder(self.socket, "asks")) / (sub + asks.drops.SUBMISSION_SUFFIX)
        with self.unlink_denied(), mock.patch.object(asks.Asks, "retain_staged", side_effect=OSError("disk full")):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        # The queued record still names the copy, for the budget and the next pass.
        self.assertTrue(drop.exists())
        self.assertEqual(len(self.staged()), 1)
        await asks.apply_kept(self.adapter)
        self.assertFalse(drop.exists())
        self.assertEqual(self.staged(), [])
        self.assertIsNone(self.adapter._asks.staged(sub))
        self.assertEqual(self.status(sub)["status"], "applied")

    async def test_failed_deletion_after_a_refusal_before_publication_stays_tracked(self):
        sub = self.call(self.paths[:2])["submission_id"]
        staged = self.staged()

        def replace():
            self.entries["main"] = [entry(**{held_tasks.HOLD: 8})]

        self.on_baseline = replace
        started = time.time()
        with self.unlink_denied():
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        self.assertEqual([frame["type"] for frame in self.frames], ["held_tasks.snapshot"])
        self.entries["main"] = [entry(**{held_tasks.HOLD: 7}, decision_owner="person", waits_on="person")]
        await self.assert_copies_tracked_until_the_sweep(sub, staged, started)

    async def test_failed_deletion_after_a_correlated_rejection_stays_tracked(self):
        sub = self.call(self.paths[:2])["submission_id"]
        staged = self.staged()
        self.failure = "File 2: staged file was not found."
        started = time.time()
        with self.unlink_denied():
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        self.assertEqual([frame["type"] for frame in self.frames],
                         ["held_tasks.snapshot", "held_tasks.attachments"])
        await self.assert_copies_tracked_until_the_sweep(sub, staged, started)

    async def test_deferred_file_ask_does_not_block_unrelated_queued_asks(self):
        self.entries["main"].append(entry("other/t_2", 101, **{held_tasks.HOLD: 9}))
        files = self.call(self.paths[:1])["submission_id"]
        later = json.loads(self.ctx.tools["enclos_ask_person"][0]({**GOOD, "decision": "After the files?"}))
        unrelated = json.loads(self.ctx.tools["enclos_ask_person"][0](
            {**GOOD, "task": "other/t_2", "decision": "Unrelated?"}))
        # A partial board reading defers the file ask, which needs a complete one.
        self.adapter._held.board.current = False
        for _ in range(3):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(files)["status"], "deferred")
        self.assertEqual(self.status(unrelated["submission_id"])["status"], "applied")
        # The same task's later ask keeps its place behind the file ask.
        self.assertEqual(self.status(later["submission_id"])["status"], "queued")
        self.assertEqual(self.frames, [])
        self.assertIsNone(self.current())
        # Recovery: a complete reading publishes the files, then the later ask.
        self.adapter._held.board.current = True
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(files)["status"], "applied")
        self.assertEqual(self.frames[-1]["type"], "held_tasks.attachments")
        self.assertEqual(self.current()["decision"], GOOD["decision"])
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(later["submission_id"])["status"], "applied")
        self.assertEqual(self.current()["decision"], "After the files?")
        self.assertEqual(self.staged(), [])

    async def test_deferred_file_ask_does_not_starve_another_tasks_file_ask(self):
        self.entries["main"].append(entry("other/t_2", 101, **{held_tasks.HOLD: 9},
                                          decision_owner="person", waits_on="person"))
        first = self.call(self.paths[:1])["submission_id"]
        later = json.loads(self.ctx.tools["enclos_ask_person"][0]({**GOOD, "decision": "After the files?"}))
        second = self.call(self.paths[1:2], task="other/t_2", decision="Other files?")["submission_id"]
        # A complete reading shows the first task without a usable hold ID,
        # so its file ask defers on every pass; the other task's hold is valid.
        del self.entries["main"][0][held_tasks.HOLD]
        for _ in range(3):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(first)["status"], "deferred")
        self.assertEqual(self.status(later["submission_id"])["status"], "queued")
        self.assertEqual(self.status(second)["status"], "applied")
        published = [frame for frame in self.frames if frame["type"] == "held_tasks.attachments"]
        self.assertEqual([frame["task"] for frame in published], ["other/t_2"])
        self.assertEqual(len(self.staged()), 1)
        # Recovery: the hold ID is readable again; the files publish, then the later ask.
        self.entries["main"][0][held_tasks.HOLD] = 7
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(first)["status"], "applied")
        self.assertEqual(self.frames[-1]["type"], "held_tasks.attachments")
        self.assertEqual(self.frames[-1]["task"], "t_1")
        self.assertEqual(self.current()["decision"], GOOD["decision"])
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(later["submission_id"])["status"], "applied")
        self.assertEqual(self.current()["decision"], "After the files?")
        self.assertEqual(self.staged(), [])

    async def test_a_clock_set_back_never_expires_staged_copies_early(self):
        sub = self.call(self.paths[:1])["submission_id"]
        staged = self.staged()
        self.failure = "disconnect"
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "sending")
        # Just staged, then the wall clock is set back by more than the retention.
        back = time.time() - asks.STAGED_RETENTION_SECONDS - 5
        with mock.patch.object(asks.time, "time", return_value=back):
            await asks.apply_kept(self.adapter)
            self.assertEqual(self.adapter._asks.expired_staged(back), [])
        self.assertEqual(self.staged(), staged)
        with mock.patch.object(asks.time, "time", return_value=back + asks.STAGED_RETENTION_SECONDS - 5):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.staged(), staged)
        # Not kept until the clock catches up with the record: at most the
        # retention from when the set-back clock was first seen.
        with mock.patch.object(asks.time, "time", return_value=back + asks.STAGED_RETENTION_SECONDS + 5):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.staged(), [])

    def drain(self, error=None, written=None):
        """The bridge answers the file request before its write ends; the
        write then drains past the reply wait, or ends `written`."""
        sent = self.write

        async def write(frame):
            if frame["type"] != "held_tasks.attachments":
                return await sent(frame)
            self.frames.append(frame)
            await self.reply(frame["id"], error)
            if written is not None:
                return written
            await asyncio.sleep(10)
            return True

        self.adapter._held.write = write

    async def test_a_correlated_ack_while_the_write_drains_is_honored(self):
        for written in (None, False):      # the write times out, or ends unconfirmed
            with self.subTest(written=written):
                sub = self.call(self.paths[:2], decision=f"Drained {written}?")["submission_id"]
                self.drain(written=written)
                with mock.patch.object(asks, "_REPLY_SECONDS", 0.05):
                    await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "applied")
                self.assertEqual(self.current()["decision"], f"Drained {written}?")
                self.assertEqual(self.staged(), [])
                self.assertEqual(self.notices, [])
                self.assertEqual(self.adapter._held._file_replies, {})

    async def test_a_correlated_error_while_the_write_drains_is_honored(self):
        self.adapter._asks.put("t_1", 100, {"decision": "Earlier?", "blocked": "Earlier", "choices": []}, hold=7)
        prior = self.current()
        for count, written in enumerate((None, False), 1):
            with self.subTest(written=written):
                sub = self.call(self.paths[:2], decision="Replace?")["submission_id"]
                self.drain("File 2: staged file was not found.", written)
                with mock.patch.object(asks, "_REPLY_SECONDS", 0.05):
                    await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "refused")
                self.assertIn("staged file was not found", self.status(sub)["message"])
                self.assertEqual(len(self.notices), count)
                self.assertEqual(self.current(), prior)
                self.assertEqual(self.staged(), [])
                self.assertEqual(self.adapter._held._file_replies, {})

    async def uncertain_replacement(self):
        """A question published with a file, then a replacement the bridge
        has not answered when the wait ends: the published question, the
        replacement's submission and its request. Reports wait for the result."""
        first = self.call(self.paths[:1], decision="With a file?")["submission_id"]
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(first)["status"], "applied")
        published = self.frames[-1]["snapshot"]["tasks"][0]["ask"]
        self.assertEqual(published, self.current())
        sub = self.call(self.paths[1:2], decision="Replace?")["submission_id"]
        self.failure = "silent"
        with mock.patch.object(asks, "_REPLY_SECONDS", 0.05):
            await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "sending")
        request = self.frames[-1]
        self.assertEqual(request["type"], "held_tasks.attachments")
        before = len(self.frames)
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[before:], [])
        return published, sub, request

    def published_files(self):
        """The bridge took the first file request, and no other."""
        first = next(frame for frame in self.frames if frame["type"] == "held_tasks.attachments")
        return {first["id"]}, [file["file"] for file in first["files"]]

    async def test_a_late_correlated_rejection_keeps_the_question_with_its_files(self):
        published, sub, request = await self.uncertain_replacement()
        taken, files = self.published_files()
        # The bridge refuses the replacement, late but on the same connection.
        await self.reply(request["id"], "File 1: staged file was not found.")
        await asyncio.sleep(0)
        self.assertEqual(self.staged(), [])
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        self.assertIn("staged file was not found", self.status(sub)["message"])
        self.assertEqual(len(self.notices), 1)
        # Every report carries the question exactly as published, so the
        # bridge reads it as the same question and keeps its file.
        before = len(self.frames)
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[before]["tasks"][0]["ask"], published)
        self.assertEqual(bridge_cards(self.frames, taken)["t_1"], {**published, "attachments": files})
        self.assertEqual(self.current(), published)
        self.assertEqual([frame["type"] for frame in self.frames].count("held_tasks.attachments"), 2)

    async def test_a_late_ack_publishes_the_replacement_once_and_keeps_it(self):
        published, sub, request = await self.uncertain_replacement()
        asked = request["snapshot"]["tasks"][0]["ask"]
        taken, files = self.published_files()
        taken.add(request["id"])
        # The bridge took the replacement; its ack comes late, and no report
        # went out meanwhile that could have replaced it there.
        await self.reply(request["id"])
        await asyncio.sleep(0)
        self.assertEqual(self.current(), asked)
        self.assertEqual(self.staged(), [])
        self.failure = None
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertEqual(self.notices, [])
        # Reports go on, carrying the replacement byte for byte, so the
        # bridge keeps it, with its file and any answer, as the same question.
        for _ in range(2):
            before = len(self.frames)
            await self.adapter._held.refresh(force=True)
            self.assertEqual(self.frames[before]["tasks"][0]["ask"], asked)
        await asks.apply_kept(self.adapter)
        self.assertEqual([frame["type"] for frame in self.frames].count("held_tasks.attachments"), 2)
        self.assertEqual(bridge_cards(self.frames, taken)["t_1"],
                         {**asked, "attachments": [file["file"] for file in request["files"]]})
        # Each question published once: never reverted, never published again.
        self.assertEqual(publications(self.frames, taken), [published, asked])

    def queued_question(self, sub):
        """The question fixed for `sub` when it was admitted, as it is queued."""
        path = Path(asks.drops.folder(self.socket, "asks")) / (sub + asks.drops.SUBMISSION_SUFFIX)
        record = json.loads(path.read_text())
        return record["question"], record["legacy"]

    async def test_the_question_is_fixed_when_asked_not_when_the_queue_drains(self):
        asked_at = 1_800_000_000.25
        # Asked in a board run while the bridge can show files; by the time
        # the queue drains, it cannot.
        self.assertTrue(asks.files_shown(self.socket))
        with mock.patch.object(asks.time, "time", return_value=asked_at):
            shown = self.call(self.paths[:1], decision="Shown with its file?")["submission_id"]
        question, legacy = self.queued_question(shown)
        self.assertEqual((question["asked"], legacy), (int(asked_at * 1000), False))
        self.assertNotIn(asks.LEGACY_FILES_WARNING, question["blocked"])
        self.adapter._held.files_supported = self.adapter._asks.episodes = False
        self.assertFalse(asks.files_shown(self.socket))
        await asks.apply_kept(self.adapter)
        # Refused, not changed: the line cannot be added to the question fixed.
        self.assertEqual(self.status(shown)["status"], "refused")
        self.assertIn("cannot be changed", self.status(shown)["message"])
        self.assertIn("cannot be changed", self.notices[-1].text)
        self.assertEqual(self.frames, [])
        self.assertIsNone(self.current())
        self.assertEqual(self.staged(), [])
        # Asked in the gateway while the bridge cannot show files; by the
        # time the queue drains, it can.
        with mock.patch.object(asks.time, "time", return_value=asked_at + 60):
            warned = self.call(self.paths[1:2], ctx=self.gateway, decision="Without its file?")["submission_id"]
        question, legacy = self.queued_question(warned)
        self.assertEqual((question["asked"], legacy), (int((asked_at + 60) * 1000), True))
        self.assertEqual(question["blocked"].splitlines()[0], asks.LEGACY_FILES_WARNING)
        self.adapter._held.files_supported = self.adapter._asks.episodes = True
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(warned)["status"], "applied")
        # Kept as it was fixed, byte for byte, its file never sent.
        self.assertEqual(self.current(), question)
        self.assertEqual(self.frames, [])
        self.assertEqual(self.staged(), [])
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[-1]["tasks"][0]["ask"], question)

    async def test_an_empty_file_list_can_handover_an_agent_owned_hold(self):
        self.entries["main"] = [entry(**{held_tasks.HOLD: 7, held_tasks.WOKEN: True})]
        sub = self.call([])["submission_id"]
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertEqual(self.frames, [])
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[-1]["tasks"][0]["decision_owner"], "person")
        self.assertEqual(self.frames[-1]["tasks"][0]["ask"], self.current())

    async def test_initial_handover_with_files_promotes_woken_and_team_holds_in_one_step(self):
        for name, held, via_gateway in (
            ("left with the agent (worker)", {held_tasks.WOKEN: True, "decision_owner": "team", "waits_on": "team"}, False),
            ("left with the agent (gateway)", {held_tasks.WOKEN: True, "decision_owner": "team", "waits_on": "team"}, True),
            ("the team's (worker)", {"decision_owner": "team", "waits_on": "team"}, False),
            ("the team's (gateway)", {"decision_owner": "team", "waits_on": "team"}, True),
        ):
            with self.subTest(name):
                self.frames.clear()
                self.notices.clear()
                self.adapter._asks = self.adapter._held.asks = asks.Asks(self.socket + f".{abs(hash(name))}.held-asks.json")
                self.adapter._asks.episodes = True
                self.adapter._held._shown = None
                self.adapter._held._shown_order = 0
                self.adapter._held._pending.clear()
                self.entries["main"] = [entry(**{held_tasks.HOLD: 7, **held})]
                await self.adapter._held.refresh(force=True)
                initial = self.frames[-1]["tasks"]
                if held.get(held_tasks.WOKEN):
                    self.assertEqual(initial, [])
                else:
                    self.assertEqual(len(initial), 1)
                    self.assertEqual(initial[0]["decision_owner"], "team")
                    self.assertNotIn("ask", initial[0])

                chosen = self.paths[:3]
                result = self.call(chosen, ctx=self.gateway if via_gateway else self.ctx, decision=f"Promote {name}?")
                sub = result["submission_id"]
                self.assertEqual(self.status(sub)["status"], "queued")
                self.assertIsNone(self.current())
                self.assertEqual(len(self.staged()), 3)

                before = len(self.frames)
                await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "applied")
                self.assertEqual(self.staged(), [])
                self.assertEqual(self.notices, [])
                baseline, update = self.frames[before:]
                self.assertEqual(baseline["type"], "held_tasks.snapshot")
                self.assertEqual(baseline["tasks"], initial)
                self.assertEqual(update["type"], "held_tasks.attachments")
                self.assertEqual(update["base_revision"], baseline["revision"])
                self.assertEqual(update["snapshot"]["revision"], baseline["revision"] + 1)
                self.assertEqual(update["task"], "t_1")
                promoted = update["snapshot"]["tasks"]
                self.assertEqual(len(promoted), 1)
                self.assertEqual(promoted[0]["task"], "t_1")
                self.assertEqual(promoted[0]["decision_owner"], "person")
                self.assertEqual(promoted[0]["waits_on"], "person")
                self.assertEqual(promoted[0]["episode"], {"id": "e:7", "started_at": 100, "reminder_eligible": False})
                self.assertEqual(promoted[0]["ask"], self.current())
                self.assertEqual([file["name"] for file in update["files"]], [Path(p).name for p in chosen])
                self.assertTrue(all(file["status"] == "ready" for file in update["files"]))

                # Subsequent snapshots keep projecting the promoted card with the exact same ask.
                await self.adapter._held.refresh(force=True)
                self.assertEqual(self.frames[-1]["tasks"][0]["decision_owner"], "person")
                self.assertEqual(self.frames[-1]["tasks"][0]["ask"], self.current())
                self.assertEqual(
                    bridge_cards(self.frames[before:], {update["id"]})["t_1"],
                    {**self.current(), "attachments": [file["file"] for file in update["files"]]},
                )

    async def test_woken_handover_respects_max_tasks_limit(self):
        self.entries["main"] = [
            entry(f"t_{i}", 200 - i, **{held_tasks.HOLD: 10 + i}, decision_owner="team", waits_on="team")
            for i in range(held_tasks.MAX_TASKS)
        ] + [entry("t_woken", 100, **{held_tasks.HOLD: 99, held_tasks.WOKEN: True}, decision_owner="team", waits_on="team")]
        sub = self.call(self.paths[:1], task="t_woken", decision="Too many?")["submission_id"]
        before = len(self.frames)
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        self.assertIn("complete held-task snapshot", self.status(sub)["message"])
        self.assertEqual(self.frames[before:], [])
        self.assertEqual(self.staged(), [])
        self.assertNotIn("ask", self.adapter._asks.attach(self.entries["main"], prune=False)[-1])

    async def test_legacy_bridge_initial_handover_with_files_warns_and_promotes(self):
        self.adapter._held.files_supported = self.adapter._asks.episodes = False
        for name, held in (
            ("left with the agent", {held_tasks.WOKEN: True, "decision_owner": "team", "waits_on": "team"}),
            ("the team's", {"decision_owner": "team", "waits_on": "team"}),
        ):
            with self.subTest(name):
                self.frames.clear()
                self.notices.clear()
                self.adapter._asks = self.adapter._held.asks = asks.Asks(self.socket + f".legacy.{abs(hash(name))}.held-asks.json")
                self.adapter._asks.episodes = False
                self.entries["main"] = [entry(**{held_tasks.HOLD: 7, **held})]
                # Missing file still fails strictly without promoting.
                refused = self.call([self.paths[0], str(self.root / "missing")], decision="Missing?")
                self.assertIn("'missing': missing", refused["error"])
                self.assertEqual(self.staged(), [])
                self.assertIsNone(self.current())

                sub = self.call(self.paths[:2], blocked="x" * asks.MAX_BLOCKED_CHARS, decision=f"Legacy {name}?")["submission_id"]
                await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "applied")
                self.assertEqual(self.frames, [])
                self.assertEqual(self.staged(), [])
                self.assertEqual(self.notices, [])
                blocked = self.current()["blocked"]
                self.assertEqual(blocked.splitlines()[0], asks.LEGACY_FILES_WARNING)
                self.assertEqual(len(blocked), asks.MAX_BLOCKED_CHARS)

                await self.adapter._held.refresh(force=True)
                self.assertEqual(self.frames[-1]["type"], "held_tasks.snapshot")
                self.assertEqual(self.frames[-1]["tasks"][0]["decision_owner"], "person")
                self.assertEqual(self.frames[-1]["tasks"][0]["ask"], self.current())

    async def test_a_refusal_leaves_the_hold_as_the_bridge_was_last_sent_it(self):
        large = self.root / "large-initial"
        with large.open("wb") as file:
            file.truncate(asks.MAX_FILE_BYTES + 1)
        non_regular = self.root / "fifo-initial"
        os.mkfifo(non_regular)
        for name, held in (("left with the agent", {held_tasks.WOKEN: True, "decision_owner": "team", "waits_on": "team"}),
                           ("the team's", {"decision_owner": "team", "waits_on": "team"})):
            with self.subTest(name):
                self.frames.clear()
                self.notices.clear()
                self.failure = None
                self.on_baseline = None
                self.entries["main"] = [entry(**{held_tasks.HOLD: 7, **held})]
                await self.adapter._held.refresh(force=True)
                normal = self.frames[-1]["tasks"]

                # Admission failures (missing, oversize, >4 files, non-regular) leave hold unpromoted.
                for bad_files, expected in (
                    ([self.paths[0], str(self.root / "missing")], "'missing': missing"),
                    ([self.paths[0], str(large)], "'large-initial': larger than 25 MiB"),
                    (self.paths + self.paths[:1], "at most 4"),
                    ([str(non_regular)], "'fifo-initial': not a regular file"),
                ):
                    result = self.call(bad_files, decision="Refused at admission?")
                    self.assertIn(expected, result["error"])
                    self.assertEqual(self.staged(), [])
                    self.assertIsNone(self.current())

                # A staged copy gone before drain: refused before anything is sent.
                sub = self.call(self.paths[:1], decision="Gone?")["submission_id"]
                for path in self.staged():
                    path.unlink()
                before = len(self.frames)
                await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "refused")
                self.assertIn("staged copy is unavailable", self.status(sub)["message"])
                self.assertEqual(self.frames[before:], [])
                self.assertIsNone(self.current())

                # Bridge intake rejection: baseline stays unpromoted, failure delivered, no ask kept.
                self.failure = "File 2: staged file was not found."
                sub = self.call(self.paths[:2], decision="Bridge refused?")["submission_id"]
                before = len(self.frames)
                await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "refused")
                self.assertIn(self.failure, self.status(sub)["message"])
                self.assertIn(self.failure, self.notices[-1].text)
                self.assertEqual([f["type"] for f in self.frames[before:]], ["held_tasks.snapshot", "held_tasks.attachments"])
                self.assertEqual(self.frames[before]["tasks"], normal)
                self.assertIsNone(self.current())
                self.assertEqual(self.staged(), [])

                # Stale hold after baseline: attachments frame never sent, hold stays unpromoted.
                self.failure = None
                sub = self.call(self.paths[:1], decision="Stale?")["submission_id"]
                self.on_baseline = lambda: self.entries["main"].__setitem__(0, entry(**{held_tasks.HOLD: 8, **held}))
                before = len(self.frames)
                await asks.apply_kept(self.adapter)
                self.on_baseline = None
                self.assertEqual(self.status(sub)["status"], "refused")
                self.assertEqual([f["type"] for f in self.frames[before:]], ["held_tasks.snapshot"])
                self.assertIsNone(self.current())
                self.assertEqual(self.staged(), [])

                # Restore original hold and verify refresh still reports unpromoted state.
                self.entries["main"] = [entry(**{held_tasks.HOLD: 7, **held})]
                await self.adapter._held.refresh(force=True)
                self.assertEqual(self.frames[-1]["tasks"], normal)
                self.assertEqual(self.entries["main"][0], entry(**{held_tasks.HOLD: 7, **held}))
                self.assertIsNone(self.current())
                self.assertEqual(self.staged(), [])

        # Unknown decision ownership still refuses file attachments cleanly without promotion.
        self.entries["main"] = [entry(**{held_tasks.HOLD: 7}, decision_owner="unknown", waits_on="unknown")]
        sub = self.call(self.paths[:1], decision="Unknown owner?")["submission_id"]
        before = len(self.frames)
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "refused")
        self.assertIn("unknown decision ownership", self.status(sub)["message"])
        self.assertEqual(self.frames[before:], [])
        self.assertIsNone(self.current())
        self.assertEqual(self.staged(), [])

    def put_failing(self, decision):
        """Keeping a question of `decision` here fails while patched."""
        original = asks.Asks.put

        def put(store, task, since, ask, *args, **kwargs):
            if ask.get("decision") == decision:
                raise OSError("disk full")
            return original(store, task, since, ask, *args, **kwargs)

        return mock.patch.object(asks.Asks, "put", put)

    async def test_an_acknowledged_question_that_cannot_be_kept_is_recovered(self):
        for restart in (False, True):
            with self.subTest(restart=restart):
                decision = f"Kept later {restart}?"
                sub = self.call(self.paths[:1], decision=decision)["submission_id"]
                with self.put_failing(decision):
                    await asks.apply_kept(self.adapter)
                    request = self.frames[-1]
                    self.assertEqual(request["type"], "held_tasks.attachments")
                    asked = request["snapshot"]["tasks"][0]["ask"]
                    # Taken by the bridge: its copy stays until it is kept
                    # here, and reports carry it meanwhile.
                    self.assertEqual(self.status(sub)["status"], "sending")
                    self.assertEqual(len(self.staged()), 1)
                    self.assertNotEqual(self.current(), asked)
                    before = len(self.frames)
                    await self.adapter._held.refresh(force=True)
                    self.assertEqual(self.frames[before]["tasks"][0]["ask"], asked)
                if restart:
                    # A new process knows the ack from the submission's status alone.
                    self.adapter._asks = self.adapter._held.asks = asks.Asks(self.socket + ".held-asks.json")
                    self.adapter._asks.episodes = True
                    self.adapter._held._unkept.clear()
                    self.adapter._held.restore_submissions(self.socket)
                    before = len(self.frames)
                    await self.adapter._held.refresh(force=True)
                    self.assertEqual(self.frames[before]["tasks"][0]["ask"], asked)
                await asks.apply_kept(self.adapter)
                self.assertEqual(self.status(sub)["status"], "applied")
                self.assertEqual(self.current(), asked)
                self.assertEqual(self.staged(), [])
                self.assertEqual(self.notices, [])
                self.assertEqual([frame for frame in self.frames if frame["type"] == "held_tasks.attachments"
                                  and frame["snapshot"]["tasks"][0]["ask"]["decision"] == decision], [request])

    async def test_a_late_ack_whose_question_cannot_be_kept_is_recovered(self):
        decision = "Late, kept later?"
        sub = self.call(self.paths[:1], decision=decision)["submission_id"]
        self.failure = "silent"
        with mock.patch.object(asks, "_REPLY_SECONDS", 0.05):
            await asks.apply_kept(self.adapter)
        request = self.frames[-1]
        asked = request["snapshot"]["tasks"][0]["ask"]
        with self.put_failing(decision):
            await self.reply(request["id"])
            await asyncio.sleep(0)
        self.assertEqual(len(self.staged()), 1)
        self.assertIsNone(self.current())
        before = len(self.frames)
        await self.adapter._held.refresh(force=True)
        self.assertEqual(self.frames[before]["tasks"][0]["ask"], asked)
        self.failure = None
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(sub)["status"], "applied")
        self.assertEqual(self.current(), asked)
        self.assertEqual(self.staged(), [])
        self.assertEqual(self.notices, [])
        self.assertEqual([frame["type"] for frame in self.frames].count("held_tasks.attachments"), 1)

    async def test_the_same_words_asked_twice_in_one_millisecond_are_two_questions(self):
        now = 1_800_000_000.0
        for supported in (False, True):
            with self.subTest(files_shown=supported), mock.patch.object(asks.time, "time", return_value=now):
                self.adapter._held.files_supported = self.adapter._asks.episodes = supported
                questions = []
                # One drained before the next is asked, then two queued together.
                for together in (False, True):
                    subs = [self.call(self.paths[:1], decision="Same words?")["submission_id"]
                            for _ in range(1 + together)]
                    for sub in subs:
                        await asks.apply_kept(self.adapter)
                        self.assertEqual(self.status(sub)["status"], "applied")
                        questions.append(self.current())
                stamps = [question["asked"] for question in questions]
                self.assertEqual(stamps, list(range(stamps[0], stamps[0] + 3)))
                self.assertEqual(len({json.dumps({**question, "asked": 0}, sort_keys=True)
                                      for question in questions}), 1)
        # A question kept straight away while one of the same words waits in
        # the queue, asked in the same millisecond: another question.
        with mock.patch.object(asks.time, "time", return_value=now + 60):
            queued = self.call(self.paths[:1], decision="Queued words?")["submission_id"]
            result = json.loads(self.gateway.tools["enclos_ask_person"][0]({**GOOD, "decision": "Queued words?"}))
        self.assertEqual(result["status"], "asked")
        question, _ = self.queued_question(queued)
        kept = self.current()
        self.assertEqual({**kept, "asked": 0}, {**question, "asked": 0})
        self.assertNotEqual(kept["asked"], question["asked"])
        await asks.apply_kept(self.adapter)
        self.assertEqual(self.status(queued)["status"], "applied")
        # A question kept straight away, the same words twice in one millisecond.
        with mock.patch.object(asks.time, "time", return_value=now):
            stamps = []
            for _ in range(2):
                self.adapter._asks.put("t_1", 100, {"decision": "Same?", "blocked": "Same", "choices": []}, hold=7)
                stamps.append(self.current()["asked"])
        self.assertEqual(len(set(stamps)), 2)

    async def test_staged_copies_have_an_aggregate_budget(self):
        # The test files hold 9 or 10 bytes each.
        with mock.patch.object(asks, "MAX_STAGED_BYTES", 25):
            first = self.call(self.paths[:2])["submission_id"]
            self.assertEqual(self.status(first)["status"], "queued")
            refused = self.call(self.paths[2:3])
            self.assertIn("local limit", refused["error"])
            self.assertIn("No new question was sent", refused["error"])
            self.assertEqual(len(self.staged()), 2)
            # Copies kept after an unknown outcome still count.
            self.failure = "disconnect"
            await asks.apply_kept(self.adapter)
            self.assertEqual(self.status(first)["status"], "sending")
            self.assertEqual(len(self.staged()), 2)
            self.assertIn("local limit", self.call(self.paths[2:3])["error"])
            self.assertEqual(len(self.staged()), 2)
            # Released at the bound, they free the budget.
            with mock.patch.object(asks.time, "time", return_value=time.time() + asks.STAGED_RETENTION_SECONDS + 5):
                await asks.apply_kept(self.adapter)
            self.assertEqual(self.staged(), [])
            third = self.call(self.paths[2:3])["submission_id"]
            self.assertEqual(self.status(third)["status"], "queued")
        with mock.patch.object(asks, "MAX_STAGED_FILES", 2):
            self.assertIn("local limit", self.call(self.paths[:2])["error"])
            self.assertEqual(len(self.staged()), 1)
            fourth = self.call(self.paths[:1])["submission_id"]
            self.assertEqual(self.status(fourth)["status"], "queued")
            self.assertEqual(len(self.staged()), 2)
        self.assertEqual(asks.MAX_STAGED_BYTES, 4 * asks.MAX_ATTACHMENTS * asks.MAX_FILE_BYTES)
        self.assertEqual(asks.MAX_STAGED_FILES, 16 * asks.MAX_ATTACHMENTS)

    async def test_failed_cleanup_after_a_budget_refusal_stays_tracked_until_the_bound(self):
        record = Path(self.socket + ".held-asks.json")
        started = time.time()
        # The test files hold 9 or 10 bytes each: two exceed the budget.
        with mock.patch.object(asks, "MAX_STAGED_BYTES", 15), self.unlink_denied():
            refused = self.call(self.paths[:2])
        self.assertIn("local limit", refused["error"])
        self.assertIn("No new question was sent", refused["error"])
        staged = self.staged()
        self.assertEqual(len(staged), 2)
        # Counted by the budget, though no queued submission names them.
        with mock.patch.object(asks, "MAX_STAGED_BYTES", 25):
            self.assertIn("local limit", self.call(self.paths[2:3])["error"])
        self.assertEqual(self.staged(), staged)
        # Released by the expiry sweep alone, which runs with no bridge, at the bound.
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS - 5):
            asks.sweep_staged(self.adapter)
        self.assertEqual(self.staged(), staged)
        with mock.patch.object(asks, "MAX_STAGED_BYTES", 25):
            self.assertIn("local limit", self.call(self.paths[2:3])["error"])
        with mock.patch.object(asks.time, "time", return_value=started + asks.STAGED_RETENTION_SECONDS + 5):
            asks.sweep_staged(self.adapter)
        self.assertEqual(self.staged(), [])
        self.assertFalse([key for key in json.loads(record.read_text()) if key.startswith("\nstaged:")])
        self.assertEqual(sorted(os.listdir(asks.drops.folder(self.socket, "asks"))), [])
        with mock.patch.object(asks, "MAX_STAGED_BYTES", 25):
            self.assertEqual(self.status(self.call(self.paths[2:3])["submission_id"])["status"], "queued")

    async def test_failed_cleanup_that_cannot_be_tracked_after_a_refusal_is_said(self):
        original_write = asks.drops.write

        def write(path, record, **kwargs):
            if str(path).endswith(".clock"):
                return original_write(path, record, **kwargs)
            raise OSError("disk full")

        with (mock.patch.object(asks, "MAX_STAGED_BYTES", 15), self.unlink_denied(),
              mock.patch.object(asks.drops, "write", side_effect=write),
              self.assertLogs("enclos.asks", "WARNING") as logs):
            refused = self.call(self.paths[:2])
        self.assertIn("local limit", refused["error"])
        self.assertIn("No new question was sent", refused["error"])
        staged = self.staged()
        self.assertEqual(len(staged), 2)
        said = "\n".join(logs.output)
        self.assertIn("could not be removed or recorded", said)
        for path in staged:
            self.assertIn(path.name, said)


if __name__ == "__main__":
    unittest.main()
