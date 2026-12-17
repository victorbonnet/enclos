"""Both runtime plugins must cover the shared agent-facing policy cases."""
import asyncio
import json
import os
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from enclos import approvals, protocol

CASES = Path(__file__).parents[2] / "policy-answer-cases.json"
EXPECTED_IDS = {
    "already-allowed",
    "cannot-be-approved-as-asked",
    "waiting-for-person",
    "needs-host",
    "bridge-unreachable-sent-later",
    "unknown-answer",
}


class _Connection:
    def __init__(self, loop: asyncio.AbstractEventLoop, socket_path: str, on_write):
        self._agent = "main"
        self._path = socket_path
        self._loop = loop
        self._answers = {}
        self._last_in = {"chat-1": 1.0}
        self._routines = types.SimpleNamespace(home_channel="home.lab.main")
        self._outbox = Mock()
        self._outbox.put.return_value = True
        self._on_write = on_write
        self.sent = []

    async def _write(self, message: dict) -> bool:
        self.sent.append(message)
        return self._on_write(self, message)


class PolicyAnswerCases(unittest.TestCase):
    def setUp(self):
        self._temp = tempfile.TemporaryDirectory()
        self.addCleanup(self._temp.cleanup)
        self.socket_path = str(Path(self._temp.name) / "main.sock")
        self._loop = asyncio.new_event_loop()
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True)
        self._thread.start()
        self.addCleanup(self._stop_loop)

    def _stop_loop(self):
        self._loop.call_soon_threadsafe(self._loop.stop)
        self._thread.join(timeout=2)
        self._loop.close()

    def _register(self, on_write):
        adapter = _Connection(self._loop, self.socket_path, on_write)
        ctx = Mock()
        approvals.register(ctx, [adapter], lambda: self.socket_path, "enclos", lambda: "main")
        tool = next(
            call.kwargs["handler"]
            for call in ctx.register_tool.call_args_list
            if call.kwargs["name"] == "enclos_request_access"
        )
        context_hook = next(
            call.args[1]
            for call in ctx.register_hook.call_args_list
            if call.args[0] == "pre_llm_call"
        )
        return adapter, tool, context_hook

    def _call_tool(self, tool, args):
        session_mod = types.ModuleType("gateway.session_context")
        session_mod.get_session_env = lambda name: (
            "enclos" if name == "HERMES_SESSION_PLATFORM" else "chat-1" if name == "HERMES_SESSION_CHAT_ID" else None
        )
        with patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": session_mod}):
            return json.loads(tool(args))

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
                self.assertIsInstance(case["agent_must_be_told"], str)
                self.assertTrue(case["agent_must_be_told"].strip())
                self.assertIsInstance(case["plugin_outcome"], bool)
                handled.add(case_id)

                if case_id == "waiting-for-person":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "bridge-intake")

                    def send_ack(adapter, msg):
                        frame = protocol.decode_from_bridge(protocol.encode_line(protocol.ack(msg["id"])))
                        approvals.answered(adapter._answers, frame)
                        return True

                    adapter, tool, _ = self._register(send_ack)
                    result = self._call_tool(tool, {"kind": "network", "target": "example.com:443", "action": "Fetch docs"})
                    self.assertEqual(len(adapter.sent), 1)
                    self.assertEqual(result["status"], "requested")
                    self.assertEqual(result["message"], case["agent_must_be_told"])

                elif case_id == "cannot-be-approved-as-asked":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "bridge-intake")

                    def send_refusal_then_ack(adapter, msg):
                        err = protocol.decode_from_bridge(protocol.encode_line(
                            protocol.error("not_allowed", "Name one destination, without a wildcard.", msg["id"])
                        ))
                        ack = protocol.decode_from_bridge(protocol.encode_line(protocol.ack(msg["id"])))
                        approvals.answered(adapter._answers, err)
                        approvals.answered(adapter._answers, ack)
                        return True

                    _, tool, _ = self._register(send_refusal_then_ack)
                    result = self._call_tool(tool, {"kind": "network", "target": "*.example.com:443", "action": "Fetch wildcard"})
                    self.assertNotIn("status", result)
                    self.assertEqual(result["error"], "The request was not filed: Name one destination, without a wildcard.")
                    self.assertIn(case["agent_must_be_told"], result["error"])

                elif case_id == "bridge-unreachable-sent-later":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "plugin-transport")

                    _, tool, _ = self._register(lambda _adapter, _msg: False)
                    with patch.object(approvals, "ANSWER_SECONDS", 0.02):
                        result = self._call_tool(tool, {"kind": "write", "target": "/work/out.txt", "action": "Write report"})
                    self.assertEqual(result["status"], "queued")
                    self.assertEqual(result["message"], case["agent_must_be_told"])

                elif case_id == "unknown-answer":
                    self.assertTrue(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "plugin-protocol")

                    # On the wire, an unknown bridge reply type is rejected by the protocol decoder.
                    unknown_frame = {"v": 1, "id": "u-1", "type": "approval.result", "of": "req-1", "status": "deferred"}
                    with self.assertRaises(protocol.DecodeError) as err:
                        protocol.decode_from_bridge(protocol.encode_line(unknown_frame))
                    self.assertEqual(err.exception.code, "unknown_type")

                    # Even if an unknown message type reached answered(), it must not settle as ack (None).
                    def send_unknown_type(adapter, msg):
                        approvals.answered(adapter._answers, {
                            "v": 1, "id": "u-2", "type": "approval.result", "of": msg["id"], "status": "deferred",
                        })
                        return True

                    _, tool, _ = self._register(send_unknown_type)
                    with patch.object(approvals, "ANSWER_SECONDS", 0.02):
                        wire_result = self._call_tool(tool, {"kind": "network", "target": "example.com:443", "action": "Fetch docs"})
                    self.assertEqual(wire_result["status"], "queued")
                    self.assertIn("Access has not been granted.", wire_result["message"])
                    self.assertIn("Do not retry", wire_result["message"])

                    # Direct outcome() fallback for any unrecognized answer value reports unconfirmed guidance.
                    direct = approvals.outcome([{"status": "deferred"}])
                    self.assertEqual(direct["status"], "unconfirmed")
                    self.assertEqual(direct["message"], case["agent_must_be_told"])

                elif case_id == "already-allowed":
                    # Host/engine short-circuit before plugin delivery; not a plugin-originated reply frame.
                    self.assertFalse(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "host-engine")
                    with self.assertRaises(protocol.DecodeError) as err:
                        protocol.decode_from_bridge(protocol.encode_line({
                            "v": 1, "id": "a-1", "type": "already_allowed", "of": "req-1",
                        }))
                    self.assertEqual(err.exception.code, "unknown_type")

                    # Plugin delivers the host's authoritative policy.context without inventing local grants.
                    approvals.save_context(self.socket_path, "Active policy allows api.example.com:443.")
                    _, _, context_hook = self._register(lambda _adapter, _msg: True)
                    session_mod = types.ModuleType("gateway.session_context")
                    session_mod.get_session_env = lambda _name: None
                    with patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": session_mod}):
                        ctx_text = context_hook()["context"]
                    self.assertIn("Active policy allows api.example.com:443.", ctx_text)
                    self.assertIn("The policy, not this description, enforces access.", ctx_text)

                elif case_id == "needs-host":
                    # Phone/host-side outcome when a pending policy change waits on the host; not a plugin reply.
                    self.assertFalse(case["plugin_outcome"])
                    self.assertEqual(case["boundary"], "phone-host")
                    with self.assertRaises(protocol.DecodeError) as err:
                        protocol.decode_from_bridge(protocol.encode_line({
                            "v": 1, "id": "h-1", "type": "needs_host", "of": "req-1",
                        }))
                    self.assertEqual(err.exception.code, "unknown_type")

                    # On the plugin side, an accepted request still tells the agent truthfully to wait for policy context.
                    def send_ack(adapter, msg):
                        frame = protocol.decode_from_bridge(protocol.encode_line(protocol.ack(msg["id"])))
                        approvals.answered(adapter._answers, frame)
                        return True

                    _, tool, _ = self._register(send_ack)
                    result = self._call_tool(tool, {"kind": "write", "target": "/work/host-change.txt", "action": "Write file"})
                    self.assertEqual(result["status"], "requested")
                    self.assertIn("Access has not been granted.", result["message"])
                    self.assertIn("Do not retry until the active policy context grants it.", result["message"])

                else:
                    self.fail(f"Unhandled shared policy-answer case: {case_id}")

        self.assertEqual(handled, EXPECTED_IDS)
