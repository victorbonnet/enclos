"""The plugin's protocol against the enclos-protocol crate's own fixtures.

    python3 -I -m unittest discover -s channels/hermes/tests
"""

import json
import os
import sys
import tempfile
import time
import unicodedata
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))
FIXTURES = os.path.join(HERE, "..", "..", "..", "crates", "enclos-protocol", "tests", "fixtures", "plugin")

from enclos import protocol  # noqa: E402


# The agent's markers for "no reply", as written and as a model damages them.
SILENCES = ["[SILENT]", "SILENT", "NO_REPLY", "NO REPLY", "  [SILENT]\n", "silent", "[silent]",
            "[SILENT", "SILENT]", "[ SILENT ]", "**[SILENT]**", "`[SILENT]`", "SILENT.", "no_reply",
            "No reply.", "NO-REPLY", "NOREPLY", "[NO_REPLY]", "*NO_REPLY*", "\"NO_REPLY\"", "NO__REPLY",
            "[\N{ZERO WIDTH SPACE}SILENT]", "\N{ZERO WIDTH NO-BREAK SPACE}NO_REPLY",
            "NO\N{ZERO WIDTH JOINER}_REPLY", "[\nSILENT\n]", "[\n\nSILENT]"]
# Hermes's localized markers (`LIVE_GATEWAY_SILENT_MARKERS` in its
# gateway/response_filters.py: the translated sentinel and the drifted `审核`
# label), in the forms its own tests read as silence.
LOCALIZED_SILENCES = ["静默", "[静默]", "沉默", "[沉默]", "审核", "[审核]", "**沉默**", "【静默】", "静默。",
                      "【沉默】", "沉默。", "**[静默]**", "[ 审核 ]", "[ 沉默 ]",
                      "[\N{ZERO WIDTH SPACE}静默\N{ZERO WIDTH SPACE}]。"]
# Replies that mention a marker, or are near one, and are the agent's words:
# among them Markdown whose letters alone would spell one (`No`, a rule,
# `Reply`), and `No` and `Reply` on separate lines, which Hermes's own reading
# takes for `NO REPLY`.
NOT_SILENCES = ["", "   ", None, "Silent night", "[SILENT] nothing new since 9:00", "I stayed silent.",
                "No reply from the server yet.", "NO_REPLY_YET", "SILENTLY", "Reply", "no", "OK",
                "No\n---\nReply", "No\n\nReply", "No\nReply", "**No**\n\n---\n\n**Reply**", "NO---REPLY",
                "No\r\nReply", "NO\nREPLY", "No \n Reply", "No\n \nReply", "No\N{LINE SEPARATOR}Reply",
                "SI LENT", "S-I-L-E-N-T", "\N{ZERO WIDTH SPACE}",
                "status: 静默 means the lane is quiet", "audit status: 审核 means the mailbox was reviewed",
                "静\n默", "审\n\n核"]


def hermes_like_silence(text):
    """Hermes's `is_intentional_silence_response` as far as these tests need
    it, for runs without a Hermes checkout: format characters go, every run of
    white space, line breaks included, becomes one space, edge punctuation
    other than brackets goes, and what is left is compared with its markers."""
    markers = {"[SILENT]", "SILENT", "NO_REPLY", "NO REPLY", "[静默]", "静默", "[沉默]", "沉默", "[审核]", "审核"}
    visible = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    canonical = " ".join(visible.upper().split())
    bare = canonical.strip("".join(ch for ch in canonical if ch not in "[]" and unicodedata.category(ch)[0] == "P"))
    return canonical in markers or bare.strip() in markers


def hermes_silence():
    """The real Hermes function when `ENCLOS_HERMES_SOURCE` names a checkout
    that has it, else the stand-in above."""
    source = os.environ.get("ENCLOS_HERMES_SOURCE")
    if source:
        sys.path.insert(0, source)
        try:
            from gateway.response_filters import is_intentional_silence_response
            return is_intentional_silence_response
        except ImportError:
            pass
        finally:
            sys.path.remove(source)
    return hermes_like_silence


def fixture(name: str) -> bytes:
    with open(os.path.join(FIXTURES, name), "rb") as f:
        return f.read()


class FromTheBridge(unittest.TestCase):
    def test_every_fixture_the_bridge_sends_decodes(self):
        names = sorted(n for n in os.listdir(FIXTURES) if n.startswith("from_bridge_"))
        self.assertGreaterEqual(len(names), 6)
        for name in names:
            with self.subTest(name):
                self.assertEqual(protocol.decode_from_bridge(fixture(name)), json.loads(fixture(name)))

    def test_unknown_type_bad_fields_and_other_versions_are_told_apart(self):
        cases = [
            (b'{"v":1,"id":"m1","type":"message.edit"}', "unknown_type"),
            (b'{"v":1,"id":"m1","type":"message.in","text":"no conversation"}', "bad_message"),
            (b'{"v":1,"id":"m1","type":"held_task.resume","task":"t","person":"p","device":"d"}', "bad_message"),
            (b'{"v":1,"id":"m1","type":"held_task.resume","task":"t","revision":"e\\n1","person":"p","device":"d"}',
             "bad_message"),
            (b'{"v":1,"id":"m1","type":"held_task.resume","task":"","revision":"e:1","person":"p","device":"d"}',
             "bad_message"),
            (b'{"v":1,"id":"m1","type":"task.get","task":""}', "bad_message"),
            (b'{"v":1,"id":"m1","type":"task.get"}', "bad_message"),
            (b'{"v":2,"id":"m1","type":"ack","of":"m0"}', "version"),
            (b'{"id":"m1","type":"ack","of":"m0"}', "bad_message"),
            (b'{"v":1,"id":"","type":"ack","of":"m0"}', "bad_message"),
            (b'{"v":1,"id":"m1","type":"message.in","conversation":"c\\u0000","person":"p","text":"t"}', "bad_message"),
            (b"[1,2]", "bad_message"),
            (b" " * (protocol.MAX_MESSAGE_BYTES + 1), "bad_message"),
            (b"[" * 100_000, "bad_message"),
            (b'{"v":1,"id":"m1","type":"error","code":"bad_message","message":"red \\u001b[31m"}', "bad_message"),
            (b'{"v":1,"id":"m1","type":"error","code":"bad_message","message":"two\\nlines"}', "bad_message"),
            (b'{"v":1,"id":"m1","type":"error","code":"bad_message","of":"","message":"x"}', "bad_message"),
        ]
        for line, code in cases:
            with self.subTest(line[:40]):
                with self.assertRaises(protocol.DecodeError) as raised:
                    protocol.decode_from_bridge(line)
                self.assertEqual(raised.exception.code, code)

    def test_unknown_fields_are_ignored(self):
        message = protocol.decode_from_bridge(b'{"v":1,"id":"m1","type":"ack","of":"m0","later":true}')
        self.assertEqual(message["of"], "m0")

    def test_the_hello_names_the_agents_home_or_not(self):
        self.assertEqual(protocol.decode_from_bridge(fixture("from_bridge_hello_home.json"))["home"], "home.lab.main")
        self.assertNotIn("home", protocol.decode_from_bridge(fixture("from_bridge_hello.json")))
        with self.assertRaises(protocol.DecodeError):
            protocol.decode_from_bridge(b'{"v":1,"id":"m1","type":"hello","token":"t","home":""}')


class Home(unittest.TestCase):
    def test_hermes_notices_about_itself_are_told_apart(self):
        notices = [
            "♻️ Gateway online — Hermes is back and ready.",
            "⚠️ Hermes is shutting down — your current task will be interrupted. When it is back online, "
            "send any message and I'll try to pick up where we left off.",
            "⚠️ Hermes is restarting — your current task will be interrupted.",
            "📬 No home channel is set for Enclos. A home channel is where Hermes delivers cron job results.",
            "💾 Self-improvement review: Skill 'sdlc-review' patched · Memory updated",
        ]
        for text in notices:
            with self.subTest(text[:20]):
                self.assertTrue(protocol.is_notice(text))
        for text in ["Gateway online is a nice name", "Hermes is shutting down the server, as asked.",
                     "Self-improvement review: I patched the skill.", ""]:
            with self.subTest(text[:20]):
                self.assertFalse(protocol.is_notice(text))

    def test_a_reply_that_starts_as_a_notice_reads_as_one(self):
        # A notice is told by its first words only, as Hermes marks none: an
        # agent's reply that starts with the same words is taken for one
        # (a quiet line, and no title check). The choice, recorded.
        self.assertTrue(protocol.is_notice(
            "\u267b\ufe0f Gateway online \u2014 that is what the log said at 9:00."))

    def test_a_message_that_comes_while_a_turn_runs_is_told_about_in_a_notice(self):
        tail = "— your message is queued for when it finishes (use /stop to cancel everything)."
        for text in ["⚡ Interrupting current task (iteration 2/60). I'll respond to your message shortly.",
                     "⚡ Interrupting current task. I'll respond to your message shortly.\n\nChange this with /busy queue.",
                     "⏳ Compressing context (1 min elapsed, iteration 2/60) " + tail, "⏳ Subagent working " + tail,
                     "⏳ Queued for the next turn (running: terminal). I'll respond once the current task finishes.",
                     "⏩ Steered into current run and its active subagent(s). Your message arrives after their next tool call."]:
            with self.subTest(text[:40]):
                self.assertTrue(protocol.is_busy_notice(text))
        # The agent's own words, and Hermes's refusals, which nothing follows.
        for text in ["⚡ Interrupting current task: I stopped the build, as asked.", "Interrupting current task.",
                     "⏳ Queued for the next turn", "⏳ Gateway is restarting and is not accepting another turn right now.",
                     "⏳ Another turn is still running on this session.", ""]:
            with self.subTest(text[:40]):
                self.assertFalse(protocol.is_busy_notice(text))

    def test_the_still_working_heartbeat_is_told_apart(self):
        for text in ["⏳ Working — 3 min — iteration 2/60, receiving stream response",
                     "⏳ Working — 0 min", "  ⏳ Working — 12 min — terminal  "]:
            with self.subTest(text[:24]):
                self.assertTrue(protocol.is_heartbeat(text))
                self.assertFalse(protocol.is_notice(text))
        for text in ["⏳ Working — on it, give me a minute.", "Working — 3 min", "⏳ Draining 1 active agent(s)",
                     "⏳ Working —", ""]:
            with self.subTest(text[:24]):
                self.assertFalse(protocol.is_heartbeat(text))

    def test_an_intentional_silence_is_told_apart(self):
        # Without Hermes's gateway, the plugin's own reading alone: the
        # English markers and the localized ones.
        with patch.object(protocol, "_hermes_silence", False):
            for text in SILENCES + LOCALIZED_SILENCES:
                with self.subTest(text):
                    self.assertTrue(protocol.is_silence(text))
            for text in NOT_SILENCES:
                with self.subTest(text):
                    self.assertFalse(protocol.is_silence(text))

    def test_hermess_reading_keeps_words_on_separate_lines(self):
        # Hermes's reading in place (the stand-in, or a real one): it takes
        # `No\nReply` for `NO REPLY`, and the plugin still delivers it.
        hermes = hermes_silence()
        self.assertTrue(hermes("[SILENT]"))
        with patch.object(protocol, "_hermes_silence", hermes):
            for text in SILENCES + LOCALIZED_SILENCES:
                with self.subTest(text):
                    self.assertTrue(protocol.is_silence(text))
            for text in NOT_SILENCES:
                with self.subTest(text):
                    self.assertFalse(protocol.is_silence(text))

    def test_hermess_own_markers_count_on_one_line_only(self):
        # A marker only a later Hermes knows is silent as one line; across
        # lines, or after the plugin's own reading says no to more words, it
        # is not, whatever Hermes says.
        asked = []

        def hermes(text):
            asked.append(text)
            return True

        with patch.object(protocol, "_hermes_silence", hermes):
            self.assertTrue(protocol.is_silence("[QUIET]"))
            self.assertTrue(protocol.is_silence("  [QUIET]\n"))
            self.assertFalse(protocol.is_silence("[QUIET]\nnothing new"))
            self.assertFalse(protocol.is_silence("No\nReply"))
            self.assertFalse(protocol.is_silence("   "))
            # The plugin's own markers need no word from Hermes.
            self.assertTrue(protocol.is_silence("[SILENT]"))
            self.assertTrue(protocol.is_silence("[审核]"))
        self.assertEqual(asked, ["[QUIET]", "  [QUIET]\n"])

    def test_a_failing_hermes_reading_leaves_the_plugins(self):
        def hermes(text):
            raise RuntimeError("synthetic")

        with patch.object(protocol, "_hermes_silence", hermes):
            self.assertTrue(protocol.is_silence("[\N{ZERO WIDTH SPACE}SILENT]"))
            self.assertTrue(protocol.is_silence("静默"))
            self.assertFalse(protocol.is_silence("No\n---\nReply"))
            self.assertFalse(protocol.is_silence("[QUIET]"))

    def test_sethome_is_caught_however_written(self):
        for text in ["/sethome", "  /SetHome ", "/set-home now"]:
            self.assertTrue(protocol.is_home_command(text), text)
        for text in ["sethome", "/sethomes", "how do I /sethome?", ""]:
            self.assertFalse(protocol.is_home_command(text), text)


@unittest.skipUnless(os.environ.get("ENCLOS_HERMES_SOURCE"), "optional real Hermes checkout")
class NativeHermesNotices(unittest.TestCase):
    """Each notice key still names a translation in a real Hermes, and its
    English text still starts as the plugin's own fallback says."""

    def test_every_notice_key_renders_and_starts_as_its_fallback(self):
        home = tempfile.TemporaryDirectory()
        self.addCleanup(home.cleanup)
        env = patch.dict(os.environ, {"HERMES_HOME": home.name, "HERMES_LANGUAGE": "en"})
        env.start()
        self.addCleanup(env.stop)
        sys.path.insert(0, os.environ["ENCLOS_HERMES_SOURCE"])
        self.addCleanup(sys.path.remove, os.environ["ENCLOS_HERMES_SOURCE"])
        starts = protocol._translated_starts()
        self.assertEqual(len(starts), len(protocol.NOTICE_KEYS), starts)
        self.assertEqual(len(protocol.NOTICE_STARTS), len(protocol.NOTICE_KEYS))
        for key, start, fallback in zip(protocol.NOTICE_KEYS, starts, protocol.NOTICE_STARTS):
            with self.subTest(key):
                self.assertTrue(start.startswith(fallback), (start, fallback))
        self.assertEqual(protocol._translated_busy(), list(protocol.BUSY_TEXTS))
        heartbeat = protocol._translated_starts((protocol.HEARTBEAT_KEY,))
        self.assertEqual(heartbeat, [protocol.HEARTBEAT_START])


@unittest.skipUnless(os.environ.get("ENCLOS_HERMES_SOURCE"), "optional real Hermes checkout")
class NativeHermesSilence(unittest.TestCase):
    """What a real Hermes reads as an intentional silence, the plugin reads as
    one too, and the agent's own words stay words for both."""

    def test_the_plugins_markers_cover_hermess(self):
        sys.path.insert(0, os.environ["ENCLOS_HERMES_SOURCE"])
        self.addCleanup(sys.path.remove, os.environ["ENCLOS_HERMES_SOURCE"])
        try:
            from gateway import response_filters
        except ImportError as e:
            self.skipTest(f"this Hermes has no gateway.response_filters: {e}")
        native = response_filters.is_intentional_silence_response
        # Each of Hermes's markers is one of the plugin's own.
        for marker in getattr(response_filters, "LIVE_GATEWAY_SILENT_MARKERS", ()):
            with self.subTest(marker):
                self.assertTrue(protocol._local_silence(marker))
        for text in ["[SILENT]", "NO_REPLY", "[\N{ZERO WIDTH SPACE}SILENT]"] + LOCALIZED_SILENCES:
            with self.subTest(text):
                self.assertTrue(native(text))
        # On one line, what Hermes reads as silence the plugin reads as
        # silence by itself. Across lines Hermes may take words for a marker
        # (`No\nReply`), which the plugin does not.
        for text in SILENCES + LOCALIZED_SILENCES + [t for t in NOT_SILENCES if t is not None]:
            if len(text.strip().splitlines()) <= 1 and native(text):
                with self.subTest(text):
                    self.assertTrue(protocol._local_silence(text))
        self.assertEqual(hermes_silence(), native)


class ToTheBridge(unittest.TestCase):
    def assert_like_fixture(self, message, name):
        expected = json.loads(fixture(name))
        self.assertEqual(set(message), set(expected), name)
        for key in expected:
            if key != "id":
                self.assertEqual(message[key], expected[key], f"{name}: {key}")

    def test_messages_have_the_fixtures_shape(self):
        reply_to = json.loads(fixture("from_plugin_message_out_reply.json"))["reply_to"]
        self.assert_like_fixture(protocol.hello("hermes", "main"), "from_plugin_hello.json")
        self.assert_like_fixture(
            protocol.message_out("c-42", "14 °C and cloudy.", reply_to), "from_plugin_message_out_reply.json")
        self.assert_like_fixture(
            protocol.message_out("c-42", "Good morning: 9 °C in Paris."), "from_plugin_message_out_notify.json")
        self.assert_like_fixture(
            protocol.message_out("home.lab.main", "Gateway online", kind="status"),
            "from_plugin_message_out_status.json")
        self.assert_like_fixture(protocol.typing("c-42", True), "from_plugin_typing.json")
        self.assert_like_fixture(protocol.commands([
            ("new", "Start a new session (fresh session ID + history)", "[name]"),
            ("model", "Switch model for this session", "[model] [--provider name] [--global]"),
            ("stop", "Kill all running background processes", ""),
        ]), "from_plugin_commands.json")
        self.assert_like_fixture(
            protocol.title("c-42", "Paris weather this week"), "from_plugin_conversation_title.json")
        self.assert_like_fixture(
            protocol.tool("c-42", "call_7Hq2", "web_search", "start", label="weather Paris this week"),
            "from_plugin_tool_start.json")
        self.assert_like_fixture(
            protocol.tool("c-42", "call_7Hq2", "web_search", "end", ok=True, duration_ms=1840),
            "from_plugin_tool_end.json")
        self.assert_like_fixture(
            protocol.usage("c-42", {"input": 2104, "output": 96, "cache_read": 31744,
                                    "cache_write": 0, "reasoning": 32}, model="gpt-6.1-sol",
                           model_provider="openai-codex"),
            "from_plugin_usage.json")
        self.assert_like_fixture(
            protocol.agent_usage({"input": 5120, "output": 240, "cache_read": 0}, model="gpt-6.1-sol",
                                 source="cron", model_provider="openai-codex"),
            "from_plugin_usage_agent.json")

    def test_a_spoken_turns_messages_have_the_fixtures_shape(self):
        heard = json.loads(fixture("from_plugin_message_heard.json"))
        self.assert_like_fixture(protocol.heard(heard["of"], protocol.heard_text(heard["text"])),
                                 "from_plugin_message_heard.json")
        said = json.loads(fixture("from_plugin_message_out_spoken.json"))
        self.assert_like_fixture(
            protocol.message_out(said["conversation"], said["text"], said["reply_to"],
                                 [protocol.attachment(**said["attachments"][0])], kind="reply", spoken=True),
            "from_plugin_message_out_spoken.json")
        # Only a spoken turn's answer carries the field
        self.assertNotIn("spoken", protocol.message_out("c-42", "typed", said["reply_to"]))

    def test_what_was_heard_is_plain_trimmed_and_cut(self):
        self.assertEqual(protocol.heard_text("  What is\tthe\x00 weather?\r\nIn Paris. \n"),
                         "What is the  weather? \nIn Paris.")
        self.assertEqual(len(protocol.heard_text("é" * 5000)), protocol.MAX_HEARD_CHARS)
        self.assertEqual(protocol.heard_text("a" * 3999 + " " + "b" * 10), "a" * 3999)
        for nothing in ("", " \n\t ", "\x00\x1b", None, 7):
            self.assertIsNone(protocol.heard_text(nothing))

    def test_a_spoken_message_is_one_voice_clip_or_words(self):
        clip = json.loads(fixture("from_bridge_message_in_spoken.json"))
        words = json.loads(fixture("from_bridge_message_in_spoken_text.json"))
        pdf = {"name": "a.pdf", "mime": "application/pdf", "size": 1}
        for bad in ({**clip, "spoken": False}, {k: v for k, v in clip.items() if k != "spoken"},
                    {**clip, "files": [pdf]}, {**clip, "files": clip["files"] * 2},
                    {**clip, "files": [{**clip["files"][0], "mime": "audio/x-wav"}]},
                    {**clip, "files": [{**clip["files"][0], "name": "turn.mp3", "mime": "audio/mpeg"}]},
                    {**clip, "spoken": 1}, {**words, "text": " "}, {**words, "spoken": "true"}):
            with self.subTest(bad=bad), self.assertRaises(protocol.DecodeError) as raised:
                protocol.decode_from_bridge(json.dumps(bad).encode())
            self.assertEqual((raised.exception.code, raised.exception.message_id), ("bad_message", bad["id"]))

    def test_held_tasks_have_the_fixtures_shape(self):
        tasks = json.loads(fixture("from_plugin_held_tasks.json"))["tasks"]
        self.assert_like_fixture(protocol.held_tasks(tasks), "from_plugin_held_tasks.json")
        of = json.loads(fixture("from_plugin_held_task_resumed.json"))["of"]
        self.assert_like_fixture(protocol.held_task_resumed(of), "from_plugin_held_task_resumed.json")

    def test_hermes_uniqueness_suffix_is_dropped(self):
        self.assertEqual(protocol.runtime_title("Paris weather #2"), "Paris weather")
        self.assertEqual(protocol.runtime_title("  Paris   weather "), "Paris weather")
        self.assertEqual(protocol.runtime_title("Issue #42 triage"), "Issue #42 triage")

    def test_a_title_is_one_short_line(self):
        message = protocol.title("c-1", "  Paris\nweather   " + "x" * 200)
        self.assertNotIn("\n", message["title"])
        self.assertTrue(message["title"].startswith("Paris weather x"))
        self.assertEqual(len(message["title"]), protocol.MAX_TITLE_CHARS)

    def test_a_line_has_no_line_break_inside(self):
        line = protocol.encode_line(protocol.message_out("c-1", "two\nlines"))
        self.assertTrue(line.endswith(b"\n"))
        self.assertNotIn(b"\n", line[:-1])
        self.assertEqual(json.loads(line)["text"], "two\nlines")


class Unsendable(unittest.TestCase):
    def test_what_the_bridge_would_refuse_is_named(self):
        self.assertIsNone(protocol.unsendable(protocol.message_out("c-1", "fine", "m0")))
        self.assertIsNone(protocol.unsendable(protocol.message_out("c-1", "x" * (protocol.MAX_MESSAGE_BYTES - 200))))
        for message in (
            protocol.message_out("", "hi"),
            protocol.message_out("c" * 129, "hi"),
            protocol.message_out("c-1\u0085", "hi"),
            protocol.message_out("c-1", "hi", "m\u0000"),
            protocol.message_out("c-1", "x" * protocol.MAX_MESSAGE_BYTES),
        ):
            with self.subTest(message["conversation"][:8]):
                self.assertIsNotNone(protocol.unsendable(message))


class Token(unittest.TestCase):
    def test_only_the_agents_token_matches(self):
        self.assertTrue(protocol.token_matches("t0ken", "t0ken"))
        self.assertFalse(protocol.token_matches("t0ken2", "t0ken"))
        self.assertFalse(protocol.token_matches(None, "t0ken"))
        self.assertFalse(protocol.token_matches("", ""))


class Hint(unittest.TestCase):
    """The hint promises what the app draws, and nothing it does not."""

    def test_it_names_what_the_app_draws(self):
        for element in ("bold", "italic", "strikethrough", "inline code", "headings", "lists",
                        "quotes", "code blocks", "tables", "links", "newline"):
            with self.subTest(element):
                self.assertIn(element, protocol.PLATFORM_HINT)

    def test_it_says_how_files_go_and_what_is_not_drawn(self):
        self.assertIn("MEDIA:/absolute/path/to/file", protocol.PLATFORM_HINT)
        self.assertIn("remote image in markdown is not loaded", protocol.PLATFORM_HINT)
        self.assertIn("message HTML shows as literal text", protocol.PLATFORM_HINT)
        self.assertIn("clarify with questions", protocol.PLATFORM_HINT)

    def test_it_explains_how_to_send_a_static_artefact_and_its_limits(self):
        for detail in ("static HTML artefact", "self-contained UTF-8 .html", "inline CSS",
                       "data images/fonts", "JavaScript", "external resources, forms or automatic navigation (meant to be blocked)",
                       "A tapped HTTP(S) link opens the browser", "once the person confirms it"):
            self.assertIn(detail, protocol.PLATFORM_HINT)

    def test_it_says_what_an_image_shows_as_the_protocol_does(self):
        # docs/protocol.md, "What the agent says is markdown", and the app's spec
        self.assertIn("an image shows as its alt text, a link to it", protocol.PLATFORM_HINT)

    def test_it_stays_short_for_every_prompt(self):
        self.assertLess(len(protocol.PLATFORM_HINT), 1000)


class Files(unittest.TestCase):
    def test_an_html_artefact_uses_an_ordinary_file_attachment(self):
        expected = json.loads(fixture("from_plugin_message_out_html.json"))
        message = protocol.message_out(
            expected["conversation"], expected["text"], expected["reply_to"],
            [protocol.attachment(**expected["attachments"][0])])
        self.assertEqual({k: v for k, v in message.items() if k != "id"},
                         {k: v for k, v in expected.items() if k != "id"})

    def test_a_reply_with_an_image_has_the_fixtures_shape(self):
        expected = json.loads(fixture("from_plugin_message_out_image.json"))
        a = expected["attachments"][0]
        message = protocol.message_out(
            "c-42", expected["text"], expected["reply_to"],
            [protocol.attachment(a["file"], a["mime"], a["name"], a["size"])])
        self.assertEqual({k: v for k, v in message.items() if k != "id"},
                         {k: v for k, v in expected.items() if k != "id"})

    def test_local_markdown_images_are_taken_out_and_web_ones_stay(self):
        text = ("Here's your unicorn on the moon:\n\n"
                "![Unicorn on the moon](cache/generated/images/krea_1.png)\n\n"
                "And a [link](https://enclos.dev) and ![web](https://x.y/a.png).")
        rest, found = protocol.local_images(text)
        self.assertEqual(found, [("Unicorn on the moon", "cache/generated/images/krea_1.png")])
        self.assertEqual(rest, "Here's your unicorn on the moon:\n\n"
                               "And a [link](https://enclos.dev) and ![web](https://x.y/a.png).")

    def test_a_local_image_that_cannot_be_sent_stays_in_the_text(self):
        text = "Two:\n\n![a](images/a.png)\n\n![b](/etc/b.png)"
        rest, found = protocol.local_images(text, lambda path: path == "images/a.png")
        self.assertEqual(found, [("a", "images/a.png")])
        self.assertEqual(rest, "Two:\n\n![b](/etc/b.png)")

    def test_an_image_in_inline_code_stays_in_the_text(self):
        for text in (
                'Use `![chart](chart.png "title")` here.', "Use `![chart](chart.png)` here.",
                "Use ``![a](<my a.png>) ` ![b](b.png)`` here.", "> Use `a\n> ![chart](chart.png)` here.",
                "- Use `![chart](chart.png)`\n- or `![chart](<my chart.png>)`",
                "| `![chart](chart.png)` | `x` |", "# `![chart](chart.png)`",
                # The image's text starts before the code.
                "Use ![ and `![chart](chart.png)` here."):
            with self.subTest(text):
                self.assertEqual(protocol.local_images(text), (text, []))
        # A real image by it is still taken, with the code left as it was.
        self.assertEqual(protocol.local_images('Use `![a](a.png "A")`:\n\n![b](b.png "B")\n\nor `![` ![c](c.png)'),
                         ('Use `![a](a.png "A")`:\n\nor `![`', [("b", "b.png"), ("c", "c.png")]))

    def test_an_image_in_a_fenced_block_stays_in_the_text(self):
        for text in (
                'Write:\n\n```markdown\n![chart](chart.png "title")\n```\n\nEnd', "~~~\n![chart](chart.png)\n\n![b](b.png)\n~~~",
                # Only a fence as long, of the same kind and in the same quote closes it.
                "````\n```\n![chart](chart.png)\n```\n````", "```\n~~~\n![chart](chart.png)\n```",
                "```\n``` md\n![chart](chart.png)\n```", "```\n> ```\n![chart](chart.png)\n```",
                "```\n    ```\n![chart](chart.png)\n```",
                "> ```\n> ![chart](chart.png)\n>\n> ![b](b.png)\n> ```", "- ```\n  ![chart](chart.png)\n  ```",
                "1. Write:\n\n    ```\n    ![chart](chart.png)\n    ```", "- > ```\n  > ![chart](chart.png)\n  > ```",
                "```\r\n![chart](chart.png)\r\n```\r\n\r\nEnd",
                # Never closed: to the end.
                "```\n![chart](chart.png)\n\n![b](b.png)"):
            with self.subTest(text):
                self.assertEqual(protocol.local_images(text), (text, []))
        for before, after in (
                ("```\ncode\n```\n", ""), ("~~~ `\ncode `\n~~~\n", ""), ("```\n5` long\n```\n", " `x"),
                ("```\n![a](b.png)\n`````\n", "\n```\n![a](b.png)\n```"),
                # The quote's end is its fence's.
                ("> ```\n> code\n\n", ""), ("> ```\n> code\n", ""), ("```\r\ncode\r\n```\r\n", ""),
                # No fence: code in a line, and too short a one.
                ("```code``` ", ""), ("``\n", ""), ("~~x~~\n", "")):
            with self.subTest((before, after)):
                rest, found = protocol.local_images(f'{before}![real](a.png "A"){after}')
                self.assertEqual(found, [("real", "a.png")])
                self.assertEqual(rest, f"{before}{after}".strip())

    def test_a_backtick_that_opens_no_code_hides_no_image(self):
        for before, after in (
                ("5` long\n\n", " `x"), ("- 5` long\n- ", " `x"), ("1. 5` long\n2. ", " `x"), ("# 5` long\n", " `x"),
                ("| 5` | ", " | `x |"), ("5` long\n> ", " `x"), ("5` long\n***\n", " `x"),
                ("\\`", "`"), ("``", "`"), ("`a` ", " `b`"), ("", " `a`")):
            with self.subTest((before, after)):
                rest, found = protocol.local_images(f'{before}![a](a.png "A"){after}')
                self.assertEqual(found, [("a", "a.png")])
                self.assertEqual(rest, f"{before}{after}".strip())
        # Code in the image's own alt text or path.
        self.assertEqual(protocol.local_images("![a `b` c](a.png)"), ("", [("a `b` c", "a.png")]))
        self.assertEqual(protocol.local_images("![a](`a`.png)"), ("", [("a", "`a`.png")]))

    def test_a_web_address_in_any_case_is_no_local_image(self):
        for address in ("https://x.y/a.png", "HTTPS://x.y/a.png", "Http://x.y/a.png"):
            for text in (f"![a]({address})", f"![a](<{address}>)", f'![a]({address} "A")',
                         f"![chart [draft]]({address})", f"![chart `[`]({address})", f"![a][id]\n\n[id]: {address}"):
                with self.subTest(text):
                    self.assertEqual(protocol.local_images(text), (text, []))
                    self.assertFalse(protocol.shows_local_image(text))
        # A file whose name only starts as one does.
        for path in ("HTTPS.png", "https/a.png"):
            with self.subTest(path):
                self.assertEqual(protocol.local_images(f"![a]({path})"), ("", [("a", path)]))
                self.assertTrue(protocol.shows_local_image(f"![a]({path})"))

    def test_a_text_that_shows_a_local_image_is_told_from_one_that_does_not(self):
        for text in (
                "![a](images/a.png)", '![a](<my charts/a.png> "A")',
                # Brackets in the alt text: nested, escaped, in code.
                "![chart [draft]](a.png)", "![a [b [c]] d](<my a.png> 'A')", r"![a \] b](a.png)", "![`]`](a.png)",
                "[![chart [draft]](a.png)](https://x.y)",
                # One bracket alone in code pairs with none outside it.
                "![chart `[`](chart.png)", "![chart `[`][id]\n\n[id]: chart.png",
                "![chart `[` [draft]](chart.png)", "![chart ``[ ` [`` [draft]][id]\n\n[id]: chart.png",
                "![chart `![ [` [draft]](chart.png)", "![chart `\\` [draft] `[`](chart.png)",
                "![chart `[\n[` [draft]](chart.png)",
                # Nor one in the title or the address of a link in the alt text.
                '![chart [link](https://example.org "see [draft")][id]\n\n[id]: chart.png',
                "![chart [link](https://example.org 'see [draft')](chart.png)",
                "![chart [link](<https://example.org/a b> (see [draft))][id]\n\n[id]: chart.png",
                "![chart [link](https://example.org/a_(b)?c[d)](chart.png)",
                '![chart ![w](https://x.y/a.png "see [draft")][id]\n\n[id]: chart.png',
                '![chart `[` [link](https://example.org "see [draft")][id]\n\n[id]: chart.png',
                # Only the inner one is a link there: what follows it is no title.
                '![x [a [b](c) d](e "f](y.png)")',
                # A backtick before the image, in another paragraph, item or cell, opens no code in it.
                "5` long\n\n![chart `[` [draft]](chart.png)", "- 5` long\n- ![chart `[`][id]\n\n[id]: chart.png",
                "| 5` | ![chart `[` [draft]](chart.png) |", "\\` ![chart `[` [draft]](chart.png)",
                # What `local_images` takes for one, even where markdown sees none.
                "![a [b](a.png)", r"![a\](a.png)", "![a](< my a.png>)", "![a](\n\n a.png)", "![![a](a.png)",
                "![w](https://x.y/a.png) ![a [b](a.png)",
                # By reference: full, collapsed, shortcut; labels ignore case and spacing.
                "![a][id]\n\n[id]: a.png", "![a][]\n\n[a]: /tmp/a.png", "![a]\n\n[a]: a.png",
                "![chart [draft]][id]\n\n[id]: a.png", "![a][My  ID]\n\n[my id]: <my a.png> 'A'",
                "[id]: a.png\n\n![a][id]", "![a][id]\r\n\r\n[id]:\r\n  a.png",
                "> ![a][id]\n>\n> [id]: a.png", "- ![a][id]\n\n  [id]: a.png",
                # Spaces before the path between angle brackets.
                "![a][id]\n\n[id]: < my chart.png>", "![a][]\n\n[a]:\n  <\t my chart.png> 'A'",
                "![chart [draft]](< my chart.png>)",
                # Next to a web image.
                "![w](https://x.y/a.png) ![a][id] ![w][web]\n\n[web]: https://x.y/a.png\n[id]: a.png"):
            with self.subTest(text):
                self.assertTrue(protocol.shows_local_image(text))
        for text in (
                "Report", "![]", "]![", "![a]()", "[a](a.md) [b][id]\n\n[id]: a.md",
                "![a](https://x.y/a.png)", "![chart [draft]](<https://x.y/a.png> 'A')",
                "![a][id]\n\n[id]: https://x.y/a.png", "![a][id]\n\n[id]: <HTTPS://x.y/a.png>",
                "![a][]\n\n[a]:\n  http://x.y/a.png", "![a]\n\n[a]: https://x.y/a.png",
                # A local link by an external image, and a reference with no definition.
                "![a][id] and [notes][n]\n\n[id]: https://x.y/a.png\n[n]: notes.md",
                "Done![1] See [notes](notes.md).", "![a][id]", "![a][id]\n\n[id]:\n\nEnd",
                "![a][id]\n\n[id]: <>", "![a][id]\n\n[id]: < >",
                # Code in an external image's alt text, then a local link.
                "![chart `[`](https://x.y/a.png) and [notes](notes.md)",
                "![chart `[` [draft]][id] `[` [notes](notes.md)\n\n[id]: https://x.y/a.png"):
            with self.subTest(text):
                self.assertFalse(protocol.shows_local_image(text))

    def test_reading_a_text_for_local_images_grows_with_its_length_not_its_square(self):
        definition = "\n\n[z]: z.png"  # so that labels are compared too
        shapes = {
            "images never closed": lambda n: "![" * n,
            "images never closed, with text": lambda n: "![a " * n + definition,
            "images and backticks": lambda n: "![`" * n,
            "brackets in code": lambda n: "![`[` " * n + definition,
            "code of every length": lambda n: " ".join("`" * i + "![" for i in range(1, int((2 * n) ** 0.5))),
            "one image, closed over and over": lambda n: "![" + "a" * 1_000 + "]" * n + definition,
            "an image around links": lambda n: "![" + "[]" * n + definition,
            "external images": lambda n: "![a](https://x.y/a.png) " * n,
            "sources with no image": lambda n: "](a" * n,
            "links with a bracket in the title": lambda n: '![a [b](https://x.y "[") ' * n + definition,
            "links whose title never closes": lambda n: '[a](b "c\\" ' * n + definition,
            "links whose title closes in the next": lambda n: "[a](b 'c " * n + definition,
            "links whose address never closes": lambda n: "[a](b(c\\" * n + definition,
            "a link and spaces": lambda n: "[a](b" + " " * n + "[a](b \"" + "\n " * n + definition,
            "definitions": lambda n: "[a]:\n" * n,
            "definitions of spaces": lambda n: ("[a]: <" + " " * 50 + ">\n") * (n // 50) + "[a]: <" + " " * n,
            "blank lines": lambda n: "`" + "\n> " * n + "`",
        }
        sizes = (2_000, 4_000, 8_000, 16_000)
        for name, shape in shapes.items():
            with self.subTest(name):
                took = []
                for size in sizes:
                    text, runs = shape(size), []
                    for _ in range(3):
                        started = time.process_time()
                        shown = protocol.shows_local_image(text)
                        runs.append(time.process_time() - started)
                        self.assertFalse(shown)
                    took.append(min(runs))
                # 8 times the text: 8 times as long, or 64 were it read again from each image on.
                self.assertLess(took[-1] / took[0], 24, took)

    def test_reading_a_text_for_its_code_grows_with_its_length_not_its_square(self):
        shapes = {
            "code": lambda n: "`![a](b.png)` " * n,
            "code of every length": lambda n: " ".join("`" * i for i in range(1, int((2 * n) ** 0.5))),
            "backticks escaped": lambda n: "\\`" * n + "`" * n,
            "fences": lambda n: "```\n![a](b.png)\n```\n" * n,
            "a fence never closed": lambda n: "```\n" + "    ```\n> ``\n" * n,
            "fences too long for a line": lambda n: "`" * n + "x`\n" + "~" * n,
            "quotes in quotes": lambda n: ">" * n + "```\n" + "> `\n" * n,
            "list marks": lambda n: "- " * n + "`\n" + "1. `\n" * n,
            "cells": lambda n: "| ` \\" * n,
            "rules and spaces": lambda n: "-" + " " * n + "x\n" + " " * n + "`",
        }
        for name, shape in shapes.items():
            with self.subTest(name):
                took = []
                for size in (2_000, 4_000, 8_000, 16_000):
                    text, runs = shape(size), []
                    for _ in range(3):
                        started = time.process_time()
                        self.assertEqual(len(protocol._without_images_in_code(text)), len(text))
                        runs.append(time.process_time() - started)
                    took.append(min(runs))
                self.assertLess(took[-1] / took[0], 24, took)

    def test_a_file_that_could_not_be_sent_is_said_in_the_text(self):
        self.assertEqual(protocol.with_files_not_sent("Here", []), "Here")
        self.assertEqual(protocol.with_files_not_sent("Here", ["a.pdf"]),
                         "Here\n\n(A file could not be sent: a.pdf)")
        self.assertEqual(protocol.with_files_not_sent("", ["a.pdf", "b.png"]),
                         "(A file could not be sent: a.pdf)\n(A file could not be sent: b.png)")


class CommandsTest(unittest.TestCase):
    def test_each_once_without_slash_and_without_what_the_app_does_not_offer(self):
        message = protocol.commands([
            ("/new", "Start a new\n session", "[name]"),
            ("new", "again", ""),
            ("sethome", "Set the home channel", ""),
            ("start", "Telegram's start", ""),
            ("usage", "Show token usage", "  "),
        ])
        self.assertEqual(message["commands"], [
            {"name": "new", "description": "Start a new session", "args": "[name]"},
            {"name": "usage", "description": "Show token usage"},
        ])

    def test_hello_says_commands_only_when_listed(self):
        self.assertNotIn("commands", protocol.hello("hermes", "main")["capabilities"])
        self.assertIn("commands", protocol.hello("hermes", "main", ("commands",))["capabilities"])


if __name__ == "__main__":
    unittest.main()
