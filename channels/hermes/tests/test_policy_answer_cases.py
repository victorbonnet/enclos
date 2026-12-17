"""Both runtime plugins must cover the shared agent-facing policy cases."""
import asyncio
import importlib
import json
import os
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from enclos import approvals, outbox, protocol

CASES = Path(__file__).parents[2] / "policy-answer-cases.json"
EXPECTED_IDS = {
    "already-allowed",
    "cannot-be-approved-as-asked",
    "waiting-for-person",
    "needs-host",
    "bridge-unreachable-sent-later",
    "unknown-answer",
}


def _load_adapter_module():
    config = types.ModuleType("gateway.config")
    config.Platform = config.PlatformConfig = Mock
    shared = types.ModuleType("gateway.platforms._shared")
    shared.get_scoped_secret = Mock(return_value="")
    base = types.ModuleType("gateway.platforms.base")
    base.BasePlatformAdapter = object
    base.SendResult = Mock
    event = types.ModuleType("gateway.platforms.event")
    event.MessageEvent = event.MessageType = Mock
    modules = {
        "gateway": types.ModuleType("gateway"),
        "gateway.config": config,
        "gateway.platforms": types.ModuleType("gateway.platforms"),
        "gateway.platforms._shared": shared,
        "gateway.platforms.base": base,
        "gateway.platforms.event": event,
    }
    with patch.dict(sys.modules, modules):
        sys.modules.pop("enclos.adapter", None)
        module = importlib.import_module("enclos.adapter")
    sys.modules.pop("enclos.adapter", None)
    return module


class _Connection:
    def __init__(self, adapter_module, loop: asyncio.AbstractEventLoop, socket_path: str, on_write):
        self._adapter_module = adapter_module
        self.name = "enclos"
        self._agent = "main"
        self._path = socket_path
        self._loop = loop
        self._answers = {}
        self._last_in = {"chat-1": 1.0}
        self._routines = types.SimpleNamespace(home_channel="home.lab.main")
        self._outbox = Mock()
        self._outbox.put.return_value = True
        self._outbox.acknowledge.return_value = False
        self._outbox.set_aside.return_value = False
        self._incoming = types.SimpleNamespace(drop=lambda: None)
        self._questions = types.SimpleNamespace(
            acknowledge=Mock(),
            refused=AsyncMock(),
            outbox_freed=AsyncMock(),
        )
        self._held = types.SimpleNamespace(acknowledged=Mock(), refused=Mock())
        self._reporter = types.SimpleNamespace(acknowledged=Mock(), refused=Mock())
        self._on_write = on_write
        self.sent = []
        self.receive_results = []

    async def receive(self, frame: dict) -> bool:
        keep_open = await self._adapter_module.EnclosAdapter._on_line(self, protocol.encode_line(frame))
        self.receive_results.append(keep_open)
        return keep_open

    async def _write(self, message: dict) -> bool:
        self.sent.append(message)
        if message.get("type") == "approval.request":
            return await self._on_write(self, message)
        return True


class PolicyAnswerCases(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.socket_path = str(Path(self._temp.name) / "main.sock")
        self._adapter_module = _load_adapter_module()
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self.addCleanup(self._stop_loop)

    def _stop_loop(self):
        async def cancel_pending():
            current = asyncio.current_task()
            pending = [task for task in asyncio.all_tasks() if task is not current and not task.done()]
            for task in pending:
                task.cancel()
            if pending:
                await asyncio.gather(*pending, return_exceptions=True)

        asyncio.run_coroutine_threadsafe(cancel_pending(), self._loop).result(timeout=2)
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=2)
        self._loop.close()

    def _register(self, on_write):
        adapter = _Connection(self._adapter_module, self._loop, self.socket_path, on_write)
        ctx = Mock()
        approvals.register(ctx, [adapter], lambda: self.socket_path, "enclos", lambda: "main")
        tool = next(
            call.kwargs["handler"]
            for call in ctx.register_tool.call_args_list
            if call.kwargs["name"] == "enclos_request_access"
        )
        return adapter, tool

    def _call_tool(self, tool, args):
        session_mod = types.ModuleType("gateway.session_context")
        session_mod.get_session_env = lambda name: (
            "enclos" if name == "HERMES_SESSION_PLATFORM" else "chat-1" if name == "HERMES_SESSION_CHAT_ID" else None
        )
        with patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": session_mod}):
            return json.loads(tool(args))

    @staticmethod
    def _hermes_queued_message(shared_guidance: str) -> str:
        return "The request is saved, but " + shared_guidance[0].lower() + shared_guidance[1:]

    def _run_on_loop(self, coro):
        return asyncio.run_coroutine_threadsafe(coro, self._loop).result(timeout=5)

    def _exercise_offline_outbox_replay(self, args: dict):
        tests_dir = os.path.dirname(__file__)
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_adapter

        socket_path = str(Path(self._temp.name) / "offline" / "main.sock")
        outbox_dir = f"{socket_path}.outbox"

        async def reconnect_and_replay(expected_id: str) -> dict:
            async def receive_kind(reader: asyncio.StreamReader, kind: str) -> dict:
                while True:
                    raw = await asyncio.wait_for(reader.readline(), 5)
                    self.assertTrue(raw, f"bridge closed before receiving {kind}")
                    frame = json.loads(raw)
                    if frame["type"] == kind:
                        return frame

            reader, writer = await asyncio.open_unix_connection(socket_path, limit=protocol.MAX_MESSAGE_BYTES + 1)
            try:
                writer.write(test_adapter.line("hello", token=test_adapter.TOKEN))
                await writer.drain()
                hello = await receive_kind(reader, "hello")
                self.assertEqual(hello["type"], "hello")
                replayed = await receive_kind(reader, "approval.request")
                writer.write(protocol.encode_line(protocol.ack(expected_id)))
                # Send a follow-up frame whose ack proves the adapter processed the preceding ack.
                barrier = protocol.encode_line(protocol._message("policy.context", text="Active policy."))
                writer.write(barrier)
                await writer.drain()
                await receive_kind(reader, "ack")
                return replayed
            finally:
                writer.close()
                await writer.wait_closed()

        with patch.dict(sys.modules, test_adapter._hermes_stand_ins()):
            sys.modules.pop("enclos.adapter", None)
            try:
                from enclos.adapter import EnclosAdapter
                from gateway.config import PlatformConfig

                adapter = EnclosAdapter(PlatformConfig({"socket": socket_path, "token": test_adapter.TOKEN}))
                self.assertTrue(self._run_on_loop(adapter.connect()))
                try:
                    adapter._last_in["chat-1"] = ("msg-1", 1.0)
                    ctx = Mock()
                    approvals.register(ctx, [adapter], lambda: socket_path, "enclos", lambda: "main")
                    tool = next(
                        call.kwargs["handler"]
                        for call in ctx.register_tool.call_args_list
                        if call.kwargs["name"] == "enclos_request_access"
                    )
                    with patch.object(approvals, "ANSWER_SECONDS", 0.02):
                        result = self._call_tool(tool, args)

                    kept_before_reconnect = outbox.Outbox(outbox_dir).pending()
                    self.assertEqual(len(kept_before_reconnect), 1)
                    saved = kept_before_reconnect[0]
                    replayed = self._run_on_loop(reconnect_and_replay(saved["id"]))
                    kept_after_ack = outbox.Outbox(outbox_dir).pending()
                    return result, saved, replayed, kept_after_ack
                finally:
                    self._run_on_loop(adapter.disconnect())
            finally:
                sys.modules.pop("enclos.adapter", None)

    def test_every_shared_case_is_explicitly_handled(self):
        cases = json.loads(CASES.read_text(encoding="utf-8"))
        self.assertEqual(len(cases), len(EXPECTED_IDS))
        self.assertEqual({case["id"] for case in cases}, EXPECTED_IDS)

        handled = set()
        for case in cases:
            case_id = case["id"]
            with self.subTest(case=case_id):
                self.assertIsInstance(case["trigger"], str)
                self.assertTrue(case["trigger"].strip())
                self.assertIsInstance(case["plugin_outcome"], bool)
                handled.add(case_id)

                if case_id == "waiting-for-person":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "bridge-intake")
                    self.assertIsInstance(case["agent_must_be_told"], str)
                    self.assertTrue(case["agent_must_be_told"].strip())

                    async def send_ack(adapter, msg):
                        await adapter.receive(protocol.ack(msg["id"]))
                        return True

                    adapter, tool = self._register(send_ack)
                    result = self._call_tool(tool, {"kind": "network", "target": "example.com:443", "action": "Fetch docs"})
                    self.assertEqual(len(adapter.sent), 1)
                    self.assertEqual(result["status"], "requested")
                    self.assertEqual(result["message"], case["agent_must_be_told"])

                elif case_id == "cannot-be-approved-as-asked":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "bridge-intake")
                    self.assertIsInstance(case["bridge_reason"], str)
                    self.assertTrue(case["bridge_reason"].strip())
                    self.assertIsInstance(case["agent_must_be_told"], str)
                    self.assertTrue(case["agent_must_be_told"].strip())

                    async def send_refusal_then_ack(adapter, msg):
                        await adapter.receive(protocol.error("not_allowed", case["bridge_reason"], msg["id"]))
                        await adapter.receive(protocol.ack(msg["id"]))
                        return True

                    _, tool = self._register(send_refusal_then_ack)
                    result = self._call_tool(tool, {"kind": "network", "target": "*.example.com:443", "action": "Fetch wildcard"})
                    self.assertNotIn("status", result)
                    self.assertEqual(result["error"], f"The request was not filed: {case['agent_must_be_told']}")
                    self.assertIn(case["agent_must_be_told"], result["error"])

                elif case_id == "already-allowed":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "bridge-intake")
                    self.assertIsInstance(case["bridge_reason"], str)
                    self.assertTrue(case["bridge_reason"].strip())
                    self.assertIsInstance(case["agent_must_be_told"], str)
                    self.assertTrue(case["agent_must_be_told"].strip())

                    async def send_already_allowed_then_ack(adapter, msg):
                        await adapter.receive(protocol.error("not_allowed", case["bridge_reason"], msg["id"]))
                        await adapter.receive(protocol.ack(msg["id"]))
                        return True

                    _, tool = self._register(send_already_allowed_then_ack)
                    result = self._call_tool(tool, {"kind": "network", "target": "api.example.com:443", "action": "Fetch docs"})
                    self.assertNotIn("status", result)
                    self.assertEqual(result["error"], f"The request was not filed: {case['agent_must_be_told']}")
                    self.assertIn(case["agent_must_be_told"], result["error"])

                elif case_id == "bridge-unreachable-sent-later":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "plugin-transport")
                    self.assertIsInstance(case["agent_must_be_told"], str)
                    self.assertTrue(case["agent_must_be_told"].strip())

                    request_args = {"kind": "write", "target": "/work/out.txt", "action": "Write report"}
                    result, saved, replayed, kept_after_ack = self._exercise_offline_outbox_replay(request_args)
                    self.assertEqual(result["status"], "queued")
                    self.assertEqual(result["message"], self._hermes_queued_message(case["agent_must_be_told"]))
                    self.assertIn(case["agent_must_be_told"].lower(), result["message"].lower())
                    self.assertEqual(saved["type"], "approval.request")
                    self.assertEqual(saved["conversation"], "chat-1")
                    self.assertEqual(saved["access"], {"kind": "write", "target": "/work/out.txt", "private": False})
                    self.assertEqual(saved["action"], "Write report")
                    self.assertEqual(replayed["id"], saved["id"])
                    self.assertEqual(replayed["conversation"], "chat-1")
                    self.assertEqual(replayed["access"], saved["access"])
                    self.assertEqual(replayed["action"], saved["action"])
                    self.assertEqual(kept_after_ack, [])

                elif case_id == "unknown-answer":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "plugin-protocol")
                    self.assertNotIn("agent_must_be_told", case)
                    self.assertIsInstance(case["agent_fallback"], str)
                    self.assertTrue(case["agent_fallback"].strip())

                    async def send_unknown_frame(adapter, msg):
                        unknown_frame = {
                            "v": 1,
                            "id": "u-1",
                            "type": "approval.result",
                            "of": msg["id"],
                            "status": "deferred",
                        }
                        await adapter.receive(unknown_frame)
                        return True

                    adapter, tool = self._register(send_unknown_frame)
                    with patch.object(approvals, "ANSWER_SECONDS", 0.02):
                        wire_result = self._call_tool(tool, {"kind": "network", "target": "example.com:443", "action": "Fetch docs"})
                    self.assertEqual(adapter.receive_results, [True])
                    error_replies = [m for m in adapter.sent if m.get("type") == "error"]
                    self.assertEqual(len(error_replies), 1)
                    self.assertEqual(error_replies[0]["code"], "unknown_type")
                    self.assertEqual(error_replies[0]["of"], "u-1")
                    self.assertEqual(wire_result["status"], "queued")
                    self.assertEqual(wire_result["message"], self._hermes_queued_message(case["agent_fallback"]))
                    self.assertIn(case["agent_fallback"].lower(), wire_result["message"].lower())

                elif case_id == "needs-host":
                    self.assertFalse(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "phone-host")
                    self.assertNotIn("agent_must_be_told", case)
                    self.assertIsInstance(case["phone_must_be_told"], str)
                    self.assertTrue(case["phone_must_be_told"].strip())
                    self.assertIsInstance(case["agent_fallback"], str)
                    self.assertTrue(case["agent_fallback"].strip())

                    async def send_ack(adapter, msg):
                        await adapter.receive(protocol.ack(msg["id"]))
                        return True

                    _, tool = self._register(send_ack)
                    result = self._call_tool(tool, {"kind": "write", "target": "/work/host-change.txt", "action": "Write file"})
                    self.assertEqual(result["status"], "requested")
                    self.assertEqual(result["message"], case["agent_fallback"])
                    self.assertNotIn(case["phone_must_be_told"], result["message"])

                else:
                    self.fail(f"Unhandled shared policy-answer case: {case_id}")

        self.assertEqual(handled, EXPECTED_IDS)
