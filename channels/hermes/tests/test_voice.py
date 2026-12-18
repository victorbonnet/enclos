"""Spoken turns: what the plugin asks of Hermes's speech, with stand-ins for
the Hermes modules it reads, so that a Hermes without them, or whose speech
is off, names no `voice` and a clip it cannot transcribe starts no turn."""

import contextlib
import os
import sys
import types
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from enclos import protocol, voice  # noqa: E402


def hermes(*, stt=True, tts=True, transcribe=None, voice_type=True, seams=voice._ADAPTER_SEAMS) -> dict:
    """Stand-ins for the Hermes modules `voice` reads, their parents included, so
    that they are found with or without a real Hermes beside them."""

    def module(name: str, **fields):
        made = types.ModuleType(name)
        made.__dict__.update(fields)
        return made

    def switch(value):
        if isinstance(value, Exception):
            def call():
                raise value
            return call
        return lambda: value

    adapter = type("BasePlatformAdapter", (), {seam: lambda self, *args, **kwargs: None for seam in seams})
    message_type = type("MessageType", (), {"TEXT": "text", **({"VOICE": "voice"} if voice_type else {})})
    return {
        "gateway": module("gateway"),
        "gateway.platforms": module("gateway.platforms"),
        "gateway.platforms.base": module("gateway.platforms.base", BasePlatformAdapter=adapter),
        "gateway.platforms.event": module("gateway.platforms.event", MessageType=message_type),
        "speech": module("speech"),
        "speech.transcription": module("speech.transcription"),
        "speech.transcription.transcriber": module(
            "speech.transcription.transcriber", is_stt_enabled=switch(stt),
            transcribe_audio=transcribe or (lambda path, model=None, source=None: {"success": True, "transcript": "Hi."})),
        "tools": module("tools"),
        "tools.tts_tool": module("tools.tts_tool", check_tts_requirements=switch(tts)),
    }


ADAPTER = types.SimpleNamespace()


class Available(unittest.TestCase):
    def available(self, adapter=ADAPTER, **fields) -> bool:
        with patch.dict(sys.modules, hermes(**fields)):
            return voice.available(adapter)

    def test_a_hermes_that_hears_and_speaks_takes_spoken_turns(self):
        self.assertTrue(self.available())
        self.assertTrue(self.available(types.SimpleNamespace(
            gateway_runner=types.SimpleNamespace(config=types.SimpleNamespace(stt_enabled=True)))))

    def test_either_one_off_or_unreadable_is_a_no(self):
        for fields in ({"stt": False}, {"tts": False}, {"stt": False, "tts": False},
                       {"stt": RuntimeError("config")}, {"tts": RuntimeError("no provider")},
                       {"voice_type": False}, {"seams": ("play_tts",)}, {"seams": ("_should_auto_tts_for_chat",)}):
            with self.subTest(fields=fields):
                self.assertFalse(self.available(**fields))
        # The gateway's own switch for transcribing what people send
        off = types.SimpleNamespace(gateway_runner=types.SimpleNamespace(config=types.SimpleNamespace(stt_enabled=False)))
        self.assertFalse(self.available(off))

    def test_no_speech_to_text_provider_is_a_no_though_it_is_enabled(self):
        def resolving(provider):
            modules = hermes()
            transcriber = modules["speech.transcription.transcriber"]
            transcriber._load_stt_config = lambda: {"marker": True}
            if isinstance(provider, Exception):
                def resolve(config):
                    raise provider
            else:
                def resolve(config):
                    self.assertEqual(config, {"marker": True})
                    return provider
            transcriber._get_provider = resolve
            return modules

        for provider, named in (("local", True), ("groq", True), ("my-command", True), ("none", False),
                                (" None ", False), ("", False), (None, False), (RuntimeError("keys"), False)):
            with self.subTest(provider=provider), patch.dict(sys.modules, resolving(provider)):
                self.assertEqual(voice.available(ADAPTER), named)
        # A Hermes without the resolver, or without its config reader: the switch decides alone
        for missing in ("_get_provider", "_load_stt_config"):
            modules = resolving("none")
            delattr(modules["speech.transcription.transcriber"], missing)
            with self.subTest(missing=missing), patch.dict(sys.modules, modules):
                self.assertTrue(voice.available(ADAPTER))

    def test_a_hermes_without_a_speech_module_is_a_no_not_an_error(self):
        for missing in ("speech.transcription.transcriber", "tools.tts_tool", "gateway.platforms.base"):
            with self.subTest(missing=missing), patch.dict(sys.modules, {**hermes(), missing: None}):
                self.assertFalse(voice.available(ADAPTER))
        without = hermes()
        del without["speech.transcription.transcriber"].transcribe_audio
        with patch.dict(sys.modules, without):
            self.assertFalse(voice.available(ADAPTER))

    def test_it_is_read_in_the_agents_own_profile_scope(self):
        entered = []

        @contextlib.contextmanager
        def scope(home):
            entered.append(str(home))
            yield
            entered.append("left")

        def tts():
            return entered == ["/profiles/agent"]

        modules = hermes()
        modules["tools.tts_tool"].check_tts_requirements = tts
        modules["gateway.run"] = types.ModuleType("gateway.run")
        modules["gateway.run"]._profile_runtime_scope = scope
        with patch.dict(sys.modules, modules):
            self.assertTrue(voice.available(types.SimpleNamespace(_conversation_home="/profiles/agent")))
        self.assertEqual(entered, ["/profiles/agent", "left"])


class Heard(unittest.TestCase):
    def heard(self, result):
        calls = []

        def transcribe(path, model=None, source=None):
            calls.append((path, model, source))
            if isinstance(result, Exception):
                raise result
            return result

        with patch.dict(sys.modules, hermes(transcribe=transcribe)):
            with self.assertLogs("enclos.voice", "DEBUG") if not (isinstance(result, dict) and result.get("success")) \
                    else contextlib.nullcontext():
                text = voice.heard(ADAPTER, "/clips/1-turn.wav")
        # As Hermes's gateway calls it for a voice message
        self.assertEqual(calls, [("/clips/1-turn.wav", None, "gateway")])
        return text

    def test_the_transcript_is_what_message_heard_carries(self):
        self.assertEqual(self.heard({"success": True, "transcript": "  What is the weather?\n"}), "What is the weather?")
        self.assertEqual(len(self.heard({"success": True, "transcript": "a" * 9000})), protocol.MAX_HEARD_CHARS)

    def test_a_failure_or_no_word_is_none_and_never_raises(self):
        for result in ({"success": False, "transcript": "", "error": "No STT provider available."},
                       {"success": False}, RuntimeError("provider down"), None, "text"):
            with self.subTest(result=result):
                self.assertIsNone(self.heard(result))
        for silent in ("", "  \n ", None):
            with self.subTest(silent=silent):
                with patch.dict(sys.modules, hermes(transcribe=lambda *a: {"success": True, "transcript": silent})):
                    self.assertIsNone(voice.heard(ADAPTER, "/clips/1-turn.wav"))

    def test_a_hermes_without_the_transcriber_hears_nothing(self):
        with patch.dict(sys.modules, {**hermes(), "speech.transcription.transcriber": None}):
            with self.assertLogs("enclos.voice", "WARNING"):
                self.assertIsNone(voice.heard(ADAPTER, "/clips/1-turn.wav"))


class AudioType(unittest.TestCase):
    def test_a_spoken_answers_audio_by_its_extension(self):
        for name, mime in (("a.mp3", "audio/mpeg"), ("a.OGG", "audio/ogg"), ("a.opus", "audio/ogg"),
                           ("a.wav", "audio/wav"), ("a.m4a", "audio/mp4"), ("a.flac", None), ("a.pdf", None),
                           ("mp3", None)):
            with self.subTest(name=name):
                self.assertEqual(voice.audio_type(os.path.join("/tmp/hermes_voice", name)), mime)
                self.assertTrue(mime is None or mime.startswith("audio/"))


@unittest.skipUnless(os.environ.get("ENCLOS_HERMES_SOURCE"), "optional real Hermes checkout")
class RealHermes(unittest.TestCase):
    """The Hermes source the plugin's spoken turns rely on, read as text: a release
    that moves one of these fails here rather than quietly dropping `voice`."""

    def source(self, path: str) -> str:
        with open(os.path.join(os.environ["ENCLOS_HERMES_SOURCE"], path), encoding="utf-8") as f:
            return f.read()

    def test_hermes_still_hears_and_speaks_where_the_plugin_looks(self):
        transcriber = self.source("speech/transcription/transcriber.py")
        self.assertRegex(transcriber, r"(?m)^def is_stt_enabled\(")
        self.assertRegex(transcriber, r"(?m)^def transcribe_audio\(\s*file_path\b[^)]*\bmodel\b[^)]*\bsource\b")
        # Which provider would transcribe, "none" when there is none
        self.assertRegex(transcriber, r"(?m)^def _get_provider\(stt_config\b")
        self.assertRegex(transcriber, r"(?m)^def _load_stt_config\(\)")
        self.assertRegex(transcriber, r'(?m)^    return "none"$')
        self.assertRegex(self.source("tools/tts_tool.py"), r"(?m)^def check_tts_requirements\(\)")
        event = self.source("gateway/platforms/event.py")
        self.assertRegex(event, r'(?m)^    VOICE = "voice"')
        self.assertRegex(event, r"(?m)^    channel_prompt: ")

    def test_hermes_still_speaks_its_answer_to_a_voice_message_through_the_adapter(self):
        base = self.source("gateway/platforms/base.py")
        self.assertRegex(base, r"(?m)^    def _should_auto_tts_for_chat\(self, chat_id\b")
        self.assertRegex(base, r"(?m)^    async def play_tts\(self, chat_id\b[^)]*\baudio_path\b[^)]*\*\*kwargs\)")
        # What decides that an answer is said, how its audio reaches the adapter, and
        # the hook that ends the turn
        self.assertIn("self._should_auto_tts_for_chat(event.source.chat_id)", base)
        self.assertIn("event.message_type == MessageType.VOICE", base)
        self.assertRegex(base, r"await self\.play_tts\(\s*chat_id=event\.source\.chat_id, audio_path=")
        self.assertIn('"on_processing_complete", event', base)


if __name__ == "__main__":
    unittest.main()
