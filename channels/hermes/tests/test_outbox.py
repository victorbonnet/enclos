"""The outbox keeps messages in order until acknowledged, and survives a restart."""

import json
import os
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from enclos import protocol  # noqa: E402
from enclos.outbox import APPROVAL, Outbox  # noqa: E402
from legacy_outbox import LegacyOutbox  # noqa: E402


class OutboxTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def test_messages_wait_in_order_until_acknowledged(self):
        outbox = Outbox(self.folder)
        first, second = protocol.message_out("c-1", "one"), protocol.message_out("c-1", "two")
        self.assertTrue(outbox.put(first))
        self.assertTrue(outbox.put(second))
        self.assertEqual([m["text"] for m in Outbox(self.folder).pending()], ["one", "two"])
        self.assertTrue(outbox.acknowledge(first["id"]))
        self.assertFalse(outbox.acknowledge(first["id"]))
        self.assertEqual([m["text"] for m in outbox.pending()], ["two"])

    def test_held_text_is_kept_apart_from_the_messages(self):
        # Review 0218, finding 2: text held for want of room is kept beside the messages,
        # neither sent nor counted by this outbox or the plugin before it.
        outbox = Outbox(self.folder, limit=1)
        self.assertIsNone(outbox.held_text())
        message = protocol.message_out("c-1", "one")
        self.assertTrue(outbox.put(message))
        outbox.keep_held_text({"version": 1, "notices": []})
        self.assertEqual(Outbox(self.folder).held_text(), {"version": 1, "notices": []})
        self.assertEqual([m["id"] for m in outbox.pending()], [message["id"]])
        self.assertEqual([m["id"] for m in LegacyOutbox(self.folder, limit=1).pending()], [message["id"]])
        self.assertEqual(outbox.ids(), frozenset({message["id"]}))
        self.assertFalse(outbox.put(protocol.message_out("c-1", "two")))
        outbox.keep_held_text(None)
        self.assertIsNone(outbox.held_text())
        self.assertNotIn("held-text.json", os.listdir(self.folder))

    def test_held_text_that_is_no_json_or_too_large_is_set_aside(self):
        outbox = Outbox(self.folder)
        with self.assertRaises(OSError):
            outbox.keep_held_text("x" * (4 * 1024 * 1024))
        self.assertIsNone(outbox.held_text())
        with open(os.path.join(self.folder, "held-text.json"), "w") as f:
            f.write("{not json")
        with self.assertRaises(ValueError):
            outbox.held_text()
        self.assertIn("held-text.json.set-aside", os.listdir(self.folder))
        self.assertIsNone(outbox.held_text())

    def test_it_refuses_past_its_limit(self):
        outbox = Outbox(self.folder, limit=1)
        self.assertTrue(outbox.put(protocol.message_out("c-1", "one")))
        self.assertFalse(outbox.put(protocol.message_out("c-1", "two")))
        self.assertEqual(len(outbox.pending()), 1)

    def test_messages_of_a_held_kind_are_counted_apart_and_bounded(self):
        # Messages of a kind the connected bridge cannot take, so never acknowledges, are
        # counted apart from the others, so they leave the limit to them, and each side
        # keeps at most `limit`. Their kind is in their name: a reopened outbox knows it.
        outbox = Outbox(self.folder, limit=1)
        outbox.kind_of = lambda m: APPROVAL if m["text"].startswith("approval") else None
        outbox.held = lambda: frozenset({APPROVAL})
        kept = protocol.message_out("c-1", "approval kept for another bridge")
        self.assertTrue(outbox.put(kept))
        self.assertFalse(outbox.put(protocol.message_out("c-1", "approval past its budget")))
        self.assertTrue(outbox.put(protocol.message_out("c-1", "one")))
        self.assertFalse(outbox.put(protocol.message_out("c-1", "two")))
        reopened = Outbox(self.folder, limit=1)
        self.assertEqual([m["text"] for m in reopened.pending()], ["approval kept for another bridge", "one"])
        self.assertEqual(reopened.kept(APPROVAL), frozenset({kept["id"]}))
        # Not held, they count with the others.
        outbox.held = frozenset
        self.assertFalse(outbox.put(protocol.message_out("c-1", "approval three")))
        self.assertTrue(outbox.acknowledge(kept["id"]))
        self.assertFalse(outbox.put(protocol.message_out("c-1", "three")))
        self.assertEqual(reopened.kept(APPROVAL), frozenset())
        # A kind it does not know is refused before anything is kept.
        outbox.kind_of = lambda m: "unknown"
        with self.assertRaises(ValueError):
            outbox.put(protocol.message_out("c-1", "four"))
        self.assertEqual([m["text"] for m in outbox.pending()], ["one"])

    def test_an_unreadable_message_is_set_aside_and_said(self):
        outbox = Outbox(self.folder, limit=1)
        with open(os.path.join(self.folder, "000000000001-" + "0" * 8 + "-0000-0000-0000-" + "0" * 12 + ".json"),
                  "w") as f:
            f.write("{half a mess")
        with self.assertLogs("enclos.outbox", "WARNING") as logs:
            self.assertEqual(outbox.pending(), [])
        self.assertIn("set aside", logs.output[0])
        # Set aside, it no longer counts toward the limit
        self.assertTrue(outbox.put(protocol.message_out("c-1", "one")))
        self.assertEqual([m["text"] for m in outbox.pending()], ["one"])

    def test_a_message_set_aside_is_not_sent_again(self):
        outbox = Outbox(self.folder)
        first, second = protocol.message_out("c-1", "one"), protocol.message_out("c-1", "two")
        outbox.put(first)
        outbox.put(second)
        self.assertTrue(outbox.set_aside(first["id"]))
        self.assertFalse(outbox.set_aside(first["id"]))
        self.assertEqual([m["text"] for m in outbox.pending()], ["two"])

    def test_a_plugin_rolled_back_still_reads_and_acknowledges_every_kept_message(self):
        # Review 1203, finding 2: a message kept under a kind had it in its file's name,
        # a name the plugin before kinds were kept does not read: rolled back to it, a saved
        # approval update was neither sent nor acknowledged. Now every message keeps the
        # name that plugin reads, and its kind is kept beside it.
        outbox = Outbox(self.folder)
        outbox.kind_of = lambda m: APPROVAL if m["text"].startswith("approval") else None
        approval, text = protocol.message_out("c-1", "approval kept"), protocol.message_out("c-1", "a reply")
        self.assertTrue(outbox.put(approval))
        self.assertTrue(outbox.put(text))
        legacy = LegacyOutbox(self.folder)
        self.assertEqual([m["id"] for m in legacy.pending()], [approval["id"], text["id"]])
        self.assertTrue(legacy.acknowledge(approval["id"]))
        # Upgraded again: what the rolled-back plugin acknowledged is gone, its kind too,
        # and a message it kept meanwhile is read in order.
        later = protocol.message_out("c-1", "kept by the rolled-back plugin")
        self.assertTrue(legacy.put(later))
        reopened = Outbox(self.folder)
        self.assertEqual([m["id"] for m in reopened.pending()], [text["id"], later["id"]])
        self.assertEqual(reopened.kept(APPROVAL), frozenset())
        self.assertEqual(len(os.listdir(self.folder)), 2)

    def test_a_kept_record_that_is_no_message_is_set_aside(self):
        # Review 1203, finding 5: a JSON object without a type, or naming another id than
        # its file's, was returned as a message, and the replay raised on it. Now it is
        # set aside and said, as an unreadable file is.
        outbox = Outbox(self.folder)
        good = protocol.message_out("c-1", "one")
        records = [{"id": None}, {"id": None, "type": 1}, {"id": str(uuid.uuid4()), "type": "message.out"}]
        for number, record in enumerate(records, start=1):
            name_id = str(uuid.uuid4())
            if record["id"] is None:
                record["id"] = name_id
            with open(os.path.join(self.folder, f"{number:012d}-{name_id}.json"), "w") as f:
                json.dump(record, f)
        self.assertTrue(outbox.put(good))
        with self.assertLogs("enclos.outbox", "WARNING") as logs:
            self.assertEqual([m["id"] for m in outbox.pending()], [good["id"]])
        self.assertEqual(len(logs.records), 3)
        self.assertEqual(sum(name.endswith(".set-aside") for name in os.listdir(self.folder)), 3)

    def test_its_folder_is_the_users_alone(self):
        folder = os.path.join(self.folder, "new")
        Outbox(folder)
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
