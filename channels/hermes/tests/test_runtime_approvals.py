"""Runtime approvals: typed transport and optional pinned native-source/Event harness."""

import asyncio
import base64
import collections
import contextlib
import errno
import importlib
import json
import logging
import os
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from enclos import decisions, protocol, questions, runtime_approvals, tasks, visible
from enclos.outbox import Outbox

sys.path.insert(0, str(Path(__file__).resolve().parent))
from legacy_outbox import LegacyOutbox  # noqa: E402

try:
    import cryptography  # noqa: F401  Hermes ships it; the stdlib-only CI job has none
    HAS_CRYPTOGRAPHY = True
except ImportError:
    HAS_CRYPTOGRAPHY = False

# Takes every decision as the bridge's: for the tests of what follows a check.
ACCEPT = types.SimpleNamespace(check=lambda message, card: None)
FIXTURE = Path(__file__).resolve().parents[3] / "crates" / "enclos-protocol" / "tests" / "fixtures" / "decision" / "approval.json"


def signer(agent="lab/main"):
    """A key pair standing in for the bridge's: its public key as the channel is
    given it, and what signs a `question.answer` for a card as the bridge does
    (ADR 0060), with any statement field changed by `changes`."""
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, utils
    private = ec.generate_private_key(ec.SECP256R1())
    public = private.public_key().public_bytes(serialization.Encoding.X962,
                                               serialization.PublicFormat.UncompressedPoint)

    def sign(message, card, at=None, **changes):
        at = int(time.time()) if at is None else at
        approval = card.definition["approval"]
        fields = dict(agent=agent, conversation=card.conversation, question=card.definition["id"],
                      request=message["id"], action=message["answer"]["action"], command=approval["command"],
                      reason=approval["reason"], patterns=list(approval.get("patterns", [])), at=at)
        fields.update(changes)
        r, s = utils.decode_dss_signature(private.sign(decisions.statement(**fields), ec.ECDSA(hashes.SHA256())))
        sig = base64.urlsafe_b64encode(r.to_bytes(32, "big") + s.to_bytes(32, "big")).rstrip(b"=").decode()
        return {**message, "signed": {"at": at, "sig": sig}}
    return base64.urlsafe_b64encode(public).rstrip(b"=").decode(), sign


def prompt(command="echo test", actions=("once", "session", "always", "deny"), **fields):
    return types.SimpleNamespace(chat_id="c", session_key="session", request_id="request-1",
        text="A command needs approval; no answer means it will not run.", command=command,
        description="Native test reason", smart_denied=False, metadata=None,
        actions=[(a.title(), a, "") for a in actions], **fields)


SNAPSHOT = {"request_id": "request-1", "command": "echo test", "description": "Native test reason",
            "pattern_key": "package install scripts", "pattern_keys": ["package install scripts", "pipe to shell"]}


class RuntimeApprovalPatternsAndDisplay(unittest.TestCase):
    def test_session_and_always_name_the_native_patterns_or_are_not_offered(self):
        definition = runtime_approvals.definition(prompt(), "q", SNAPSHOT)
        questions.validate_definition(definition)
        self.assertEqual(definition["approval"]["patterns"], ["package install scripts", "pipe to shell"])
        self.assertEqual(definition["approval"]["actions"], list(runtime_approvals.ACTIONS))
        self.assertEqual(runtime_approvals.patterns({"pattern_key": "recursive delete"}), ["recursive delete"])
        for snapshot in (None, {}, {"pattern_keys": [], "pattern_key": ""}):
            narrowed = runtime_approvals.definition(prompt(), "q", snapshot)
            questions.validate_definition(narrowed)
            self.assertEqual(narrowed["approval"]["actions"], ["once", "deny"])
            self.assertNotIn("patterns", narrowed["approval"])
        deny_only = runtime_approvals.definition(prompt(actions=("deny",)), "q", SNAPSHOT)
        self.assertNotIn("patterns", deny_only["approval"])

    def test_pattern_metadata_is_bounded_visible_and_required_for_grants(self):
        definition = runtime_approvals.definition(prompt(), "q", SNAPSHOT)
        for named in ([], [""], ["a\u202Eb"], ["a", "a"], [f"p{i}" for i in range(17)], "pattern"):
            with self.subTest(named=named), self.assertRaises(ValueError):
                questions.validate_definition({**definition, "approval": {**definition["approval"], "patterns": named}})
        hidden = {**definition["approval"], "command": "\u200B" * 2800}
        with self.assertRaises(ValueError):
            questions.validate_definition({**definition, "approval": hidden})

    def test_revealed_matches_the_shared_rule(self):
        self.assertEqual(runtime_approvals.revealed, visible.revealed)
        self.assertEqual(visible.revealed("ls\u202E -la\tx\ny\r"), "ls⟨U+202E⟩ -la⟨tab⟩x\ny⟨U+000D⟩")
        self.assertEqual(visible.revealed("echo ok é 中"), "echo ok é 中")
        # What the first rule missed: tags, variation selectors, separators, fillers.
        for code in (0x202E, 0x200B, 0xE0041, 0xFE00, 0x2028, 0x2029, 0x206A, 0xFFF9, 0x115F, 0x3164, 0xFFA0):
            self.assertEqual(visible.revealed("rm" + chr(code) + "x"), "rm⟨U+%04X⟩x" % code)
        # A joiner beside ASCII is shown; a joined emoji is text.
        self.assertEqual(visible.revealed("rm\u200Dx"), "rm⟨U+200D⟩x")
        self.assertEqual(visible.revealed("\U0001F469\u200D\U0001F4BB"), "\U0001F469\u200D\U0001F4BB")

    def test_a_long_command_is_numbered_part_by_part(self):
        command = "echo " + "x" * 300
        chunks = list(runtime_approvals.fallback_chunks(prompt(command=command), lambda text: len(text) < 120))
        headed = [c for c in chunks if c.startswith("Command, part ")]
        self.assertGreater(len(headed), 1)
        for number, chunk in enumerate(headed, start=1):
            self.assertTrue(chunk.startswith("Command, part %d of %d:\n" % (number, len(headed))), chunk)
        self.assertEqual("".join(c.split("\n")[2] for c in headed), command)
        self.assertFalse(any(c.startswith("Complete command:") for c in chunks))
        short = list(runtime_approvals.fallback_chunks(prompt(), lambda text: True))
        self.assertIn("Complete command:\n```\necho test\n```", short)

    def test_text_fallback_reveals_flags_and_says_it_cannot_be_decided_here(self):
        tricky = prompt(command="ls #\u202Efr- mr\ncurl https://exаmple.com")
        tricky.text = "A command needs approval:\nls #\u202Efr- mr"
        chunks = list(runtime_approvals.fallback_chunks(tricky, lambda text: len(text) < 4000))
        text = "\n".join(chunks)
        self.assertNotIn("\u202E", text)
        self.assertIn("ls #⟨U+202E⟩fr- mr", text)
        self.assertIn("outside ASCII", text)
        # No typed command decides it (ADR 0060): it waits out the runtime, or was denied.
        self.assertNotIn("/approve", text)
        self.assertNotIn("/deny", text)
        self.assertEqual(chunks[-1], runtime_approvals.WAITING)
        plain = list(runtime_approvals.fallback_chunks(prompt(actions=("once", "deny")), lambda text: True, True))
        self.assertNotIn("outside ASCII", "\n".join(plain))
        self.assertEqual(plain[-1], runtime_approvals.DENIED)


class RuntimeApprovalBinding(unittest.IsolatedAsyncioTestCase):
    def binding(self, rows):
        native = types.SimpleNamespace(list_gateway_approvals=Mock(side_effect=lambda session: rows))
        return runtime_approvals.Binding(native, prompt(), "request-1", "session", dict(SNAPSHOT))

    def test_bookkeeping_added_to_the_native_entry_keeps_the_card_live(self):
        rows = [{**SNAPSHOT, "timeout_s": 300, "acknowledged": True}]
        self.assertTrue(self.binding(rows).pending())
        self.assertFalse(self.binding([{**SNAPSHOT, "command": "rm -rf /"}]).pending())
        self.assertFalse(self.binding([{**SNAPSHOT, "pattern_keys": ["other"]}]).pending())

    def test_a_request_gone_without_an_observation_expires_only_after_the_grace(self):
        rows = []
        binding = self.binding(rows)
        clock = iter([100.0, 100.0, 103.0, 106.0])
        now = lambda: next(clock)
        self.assertIsNone(binding.observed(now))
        self.assertIsNone(binding.observed(now))
        self.assertEqual(binding.observed(now), ("expired", None))
        # An observation that does arrive always wins over the guess.
        late = self.binding([])
        late.reason = "resolved"
        self.assertEqual(late.observed(), ("resolved", None))

    def test_a_report_is_recorded_on_hermes_thread_and_one_after_the_card_closed_changes_nothing(self):
        # Hermes calls the observer on the tool's waiting thread: the report is recorded
        # there, not scheduled on the event loop, so a card that closes next sees it.
        binding = self.binding([dict(SNAPSHOT)])
        thread = threading.Thread(target=binding.report, args=("timeout",))
        thread.start()
        thread.join()
        self.assertFalse(binding.pending())
        self.assertEqual(binding.conclude(("cancelled", None)), ("expired", None))
        self.assertFalse(binding.unreported)
        # The first report holds.
        binding.report("resolved")
        self.assertEqual(binding.observed(), ("expired", None))
        # A card closed before Hermes reports keeps what it committed; the report is logged.
        closed = self.binding([dict(SNAPSHOT)])
        self.assertEqual(closed.conclude(("cancelled", None)), ("cancelled", None))
        self.assertTrue(closed.unreported)
        with self.assertLogs(runtime_approvals.logger, "INFO") as logs:
            closed.report("resolved")
        self.assertIn("after its card closed", logs.output[0])
        self.assertTrue(closed.unreported)

    def test_observe_hands_hermes_the_bindings_own_recorder(self):
        observe = Mock(return_value=True)
        binding = runtime_approvals.Binding(types.SimpleNamespace(observe_gateway_settle=observe), prompt(),
                                            "request-1", "session", dict(SNAPSHOT))
        self.assertTrue(binding.observe())
        observe.assert_called_once_with("session", "request-1", binding.report)

    async def test_an_unbindable_request_is_sent_as_text_not_reported_delivered(self):
        for rows, resolved in (([], 0), ([dict(SNAPSHOT), dict(SNAPSHOT)], 1)):
            adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)),
                                            _outbox=Outbox(tempfile.mkdtemp()), _write=AsyncMock())
            native = types.SimpleNamespace(list_gateway_approvals=Mock(return_value=rows),
                                           resolve_gateway_approval_card=Mock(return_value=resolved))
            manager = questions.Manager(getattr(adapter, "_outbox", None), getattr(adapter, "_write", None), adapter.send, approvals_native=lambda: native, decisions=ACCEPT)
            manager.bridge_runtime_supports = True
            self.assertEqual(await manager.ask_approval(prompt()), (True, None))
            text = "\n".join(call.args[1] for call in adapter.send.await_args_list)
            self.assertIn("echo test", text)
            self.assertNotIn("/approve", text)
            # Nothing in the app can decide it: denied at once, by its exact request.
            native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
            self.assertTrue(text.endswith(runtime_approvals.DENIED if resolved else runtime_approvals.WAITING))
            self.assertFalse(manager.cards)

    async def test_an_unobservable_request_is_sent_as_text_not_reported_delivered(self):
        adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)),
                                        _outbox=Outbox(tempfile.mkdtemp()), _write=AsyncMock())
        native = types.SimpleNamespace(list_gateway_approvals=Mock(return_value=[dict(SNAPSHOT)]),
                                       observe_gateway_settle=Mock(return_value=False),
                                       resolve_gateway_approval_card=Mock(return_value=0))
        manager = questions.Manager(getattr(adapter, "_outbox", None), getattr(adapter, "_write", None), adapter.send, approvals_native=lambda: native, decisions=ACCEPT)
        manager.bridge_runtime_supports = True
        self.assertEqual(await manager.ask_approval(prompt()), (True, None))
        self.assertTrue(adapter.send.await_args_list)
        self.assertFalse(manager.cards)

    async def test_an_answer_to_a_closed_card_replays_its_state_against_that_request(self):
        adapter = types.SimpleNamespace(send=AsyncMock(), _outbox=Outbox(tempfile.mkdtemp()), _write=AsyncMock())
        native = types.SimpleNamespace(list_gateway_approvals=Mock(return_value=[dict(SNAPSHOT)]),
                                       observe_gateway_settle=Mock(return_value=True),
                                       resolve_gateway_approval_card=Mock(return_value=1))
        manager = questions.Manager(getattr(adapter, "_outbox", None), getattr(adapter, "_write", None), adapter.send, approvals_native=lambda: native, decisions=ACCEPT)
        manager.bridge_runtime_supports = True
        saved, question = await manager.ask_approval(prompt())
        self.assertTrue(saved)
        card = manager.cards[question]
        card.entry.reason = "timeout"
        await manager._settle(card, *card.entry.observed())
        request = protocol._message("question.answer", question=question, conversation="c",
                                    answer={"kind": "approval", "action": "once"})
        await manager.answer(request)
        native.resolve_gateway_approval_card.assert_not_called()
        update = adapter._write.call_args.args[0]
        self.assertEqual((update["type"], update["state"], update["of"]), ("question.update", "expired", request["id"]))
        self.assertNotIn("answer", update)
        await manager.close()


class RuntimeApprovalRefusals(unittest.IsolatedAsyncioTestCase):
    def manager(self, write=None):
        adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)),
                                        _outbox=Outbox(tempfile.mkdtemp()), _write=write or AsyncMock())
        native = types.SimpleNamespace(list_gateway_approvals=Mock(return_value=[dict(SNAPSHOT)]),
                                       observe_gateway_settle=Mock(return_value=True),
                                       resolve_gateway_approval_card=Mock(return_value=1))
        manager = questions.Manager(getattr(adapter, "_outbox", None), getattr(adapter, "_write", None), adapter.send, approvals_native=lambda: native, decisions=ACCEPT)
        manager.bridge_runtime_supports = True
        return manager, adapter, native

    def sent(self, adapter):
        return "\n".join(call.args[1] for call in adapter.send.await_args_list)

    async def test_an_ask_refused_where_no_one_may_decide_is_denied_at_once(self):
        manager, adapter, native = self.manager()
        saved, question = await manager.ask_approval(prompt())
        ask = adapter._outbox.pending()[0]
        await manager.refused(ask["id"], "not_allowed")
        native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        self.assertIn("cannot be answered here", self.sent(adapter))
        self.assertNotIn("/approve", self.sent(adapter))
        self.assertFalse(manager.cards)
        self.assertNotIn(question, manager.approval_ids)
        await asyncio.sleep(0.15)  # Its watcher ends without an update to send.
        self.assertFalse([m for m in adapter._outbox.pending() if m["type"] == "question.update"])
        await manager.close()

    async def test_an_ask_refused_otherwise_is_denied_with_its_command_shown(self):
        manager, adapter, native = self.manager()
        await manager.ask_approval(prompt())
        await manager.refused(adapter._outbox.pending()[0]["id"], "bad_message")
        # No typed command could decide it (ADR 0060): denied at once.
        native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        self.assertNotIn("/approve", self.sent(adapter))
        self.assertIn("echo test", self.sent(adapter))
        self.assertTrue(self.sent(adapter).endswith(runtime_approvals.DENIED))
        self.assertFalse(manager.cards)
        # Another message's refusal changes nothing.
        await manager.refused("unrelated", "not_allowed")
        await manager.close()

    async def test_a_refused_ask_whose_deny_is_not_confirmed_says_so_and_raises_nothing(self):
        # The review's probe: the card is dropped, then Hermes's read or its Deny fails.
        # Nothing reaches the connection, and the person is still told, without being
        # told it was denied: Hermes may or may not have taken the Deny.
        def unreadable(card, native):
            card.entry.pending = Mock(side_effect=RuntimeError("synthetic: the queue cannot be read"))
            native.resolve_gateway_approval_card.return_value = 0

        def raises_before_settling(card, native):
            native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic failure before the settle")

        def raises_after_settling(card, native):
            def settled_then_raised(session_key, choice, request_id):
                native.list_gateway_approvals.return_value = []
                raise RuntimeError("synthetic failure after the settle")
            native.resolve_gateway_approval_card.side_effect = settled_then_raised

        def settles_nothing(card, native):
            native.resolve_gateway_approval_card.return_value = 0
        # name: (setup, whether Hermes raised on the Deny, whether a warning is logged)
        cases = {"the request cannot be read, and its Deny settles nothing": (unreadable, False, True),
                 "Hermes raises on the Deny before settling it": (raises_before_settling, True, True),
                 "Hermes settles the Deny, then raises": (raises_after_settling, True, True),
                 "Hermes settles nothing": (settles_nothing, False, False)}
        for code, notice in (("not_allowed", runtime_approvals.NOT_ANSWERABLE_WAITING),
                             ("bad_message", runtime_approvals.WAITING)):
            for name, (setup, raised, logged) in cases.items():
                with self.subTest(name, code=code):
                    manager, adapter, native = self.manager()
                    saved, question = await manager.ask_approval(prompt())
                    card = manager.cards[question]
                    setup(card, native)
                    with self.assertLogs(questions.logger, "WARNING") if logged else contextlib.nullcontext():
                        await manager.refused(card.ask_id, code)
                    # Denied by its exact request all the same: the safe way.
                    native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                    self.assertIs(card.entry.uncertain, raised)
                    text = self.sent(adapter)
                    self.assertTrue(text.endswith(notice), text)
                    self.assertNotIn(runtime_approvals.NOT_ANSWERABLE, text)
                    self.assertNotIn(runtime_approvals.DENIED, text)
                    if code == "bad_message":
                        self.assertIn("echo test", text)
                    self.assertFalse(manager.cards)
                    self.assertNotIn(question, manager.approval_ids)
                    await asyncio.sleep(0.15)  # Its watcher ends without an update to send.
                    self.assertFalse([m for m in adapter._outbox.pending() if m["type"] == "question.update"])
                    await manager.close()

    async def test_a_refused_asks_text_that_cannot_be_sent_raises_nothing(self):
        # Whether the send raises or reports that it failed, the failure is logged.
        unsent = types.SimpleNamespace(success=False, error="synthetic: the conversation cannot be written")
        for code in ("not_allowed", "bad_message"):
            for failure in (ConnectionError("synthetic: the conversation cannot be written"), unsent):
                with self.subTest(code=code, failure=failure):
                    manager, adapter, native = self.manager()
                    saved, question = await manager.ask_approval(prompt())
                    if isinstance(failure, Exception):
                        adapter.send.side_effect = failure
                    else:
                        adapter.send.return_value = failure
                    with self.assertLogs(questions.logger, "ERROR") as logs:
                        await manager.refused(manager.cards[question].ask_id, code)
                    self.assertTrue(any(question in record.getMessage() for record in logs.records
                                        if record.levelname == "ERROR"))
                    native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                    self.assertEqual(adapter.send.await_count, 1)
                    self.assertFalse(manager.cards)
                    await manager.close()

    async def test_a_request_no_card_shows_whose_deny_raises_is_sent_as_text_not_said_denied(self):
        # `_unshown`: Hermes's exact resolver raises on the Deny, before or after
        # settling it. The text still goes, saying the runtime denies it when it stops
        # waiting, not that it was denied.
        for settles in (False, True):
            with self.subTest(settles=settles):
                adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)),
                                                _outbox=Outbox(tempfile.mkdtemp()), _write=AsyncMock())
                rows = []  # unbindable: no card shows it
                native = types.SimpleNamespace(list_gateway_approvals=Mock(side_effect=lambda session: list(rows)))

                def raised(session_key, choice, request_id):
                    raise RuntimeError("synthetic failure after the settle" if settles else "synthetic failure")
                native.resolve_gateway_approval_card = Mock(side_effect=raised)
                manager = questions.Manager(adapter._outbox, adapter._write, adapter.send,
                                            approvals_native=lambda: native, decisions=ACCEPT)
                manager.bridge_runtime_supports = True
                with self.assertLogs(questions.logger, "WARNING"):
                    self.assertEqual(await manager.ask_approval(prompt()), (True, None))
                native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                text = self.sent(adapter)
                self.assertIn("echo test", text)
                self.assertTrue(text.endswith(runtime_approvals.WAITING), text)
                self.assertNotIn(runtime_approvals.DENIED, text)
                self.assertFalse(manager.cards)

    async def test_an_ask_that_could_not_be_sent_leaves_nothing_behind(self):
        # No card, and, as for any approval no card shows (review 1225, finding 3), it is
        # denied by its exact request and sent as text.
        manager, adapter, native = self.manager()
        with patch.object(adapter._outbox, "put", side_effect=OSError("full")), \
                self.assertLogs(questions.logger, "WARNING"):
            self.assertEqual(await manager.ask_approval(prompt()), (True, None))
        self.assertFalse(manager.cards)
        self.assertFalse(manager.approval_ids)
        native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        self.assertIn("echo test", self.sent(adapter))

    def test_approval_commands_are_read_with_hermes_own_parser_and_aliases(self):
        def event(name):
            return types.SimpleNamespace(get_command=lambda: name)
        for name in ("approve", "deny", "yolo", "approvals"):
            self.assertTrue(runtime_approvals.approval_command(event(name)), name)
        for name in (None, "", "new", "approved"):
            self.assertFalse(runtime_approvals.approval_command(event(name)), name)
        commands = types.ModuleType("hermes_cli.commands")
        commands.resolve_command = lambda name: types.SimpleNamespace(name="approve") if name == "ok" else None
        with patch.dict(sys.modules, {"hermes_cli": types.ModuleType("hermes_cli"), "hermes_cli.commands": commands}):
            self.assertTrue(runtime_approvals.approval_command(event("ok")))
            self.assertTrue(runtime_approvals.approval_command(event("yolo")))
            self.assertFalse(runtime_approvals.approval_command(event("new")))

    def test_message_in_says_whether_its_person_is_the_hosts(self):
        base = {"conversation": "c", "person": "guest@example.com", "text": "/approve"}
        for host in (True, False):
            line = protocol.encode_line(protocol._message("message.in", host=host, **base))
            self.assertIs(protocol.decode_from_bridge(line)["host"], host)
        self.assertNotIn("host", protocol.decode_from_bridge(protocol.encode_line(protocol._message("message.in", **base))))
        with self.assertRaises(protocol.DecodeError):
            protocol.decode_from_bridge(protocol.encode_line(protocol._message("message.in", host="yes", **base)))


def hermes_words(words=None, blocked=(), languages=None):
    """Hermes's bare-word approval replies (`gateway.run_busy`, with `agent.i18n` for
    the other languages it has) and its approval queue (its gate, `approval.gate`,
    which `tools.approval` names too), with the session keys in `blocked` waiting on
    an approval."""
    busy = types.ModuleType("gateway.run_busy")

    class GatewayBusySessionMixin:
        _PLAINTEXT_APPROVAL_EXTRA_WORDS = {"\N{THUMBS UP SIGN}": ("approve", "")}
        _PLAINTEXT_APPROVAL_INPUT_KEYS = (("approve", ("approve", "")), ("deny", ("deny", "")))

        def _plaintext_approval_words(self):
            return dict.fromkeys(words if words is not None else ("yes", "always", "tak"), ("approve", ""))
    busy.GatewayBusySessionMixin = GatewayBusySessionMixin
    i18n = types.ModuleType("agent.i18n")
    catalogs = languages if languages is not None else {"en": {"approval.inputs.approve": "yes,Ok"},
                                                        "de": {"approval.inputs.approve": " Ja ,yes"}}
    i18n.supported_languages = lambda: tuple(catalogs)
    i18n.t = lambda key, lang=None: catalogs.get(lang, {}).get(key, key)
    agent = types.ModuleType("agent")
    agent.i18n = i18n
    approval = types.ModuleType("approval.gate")
    approval.has_blocking_approval = lambda key: key in blocked
    tools = types.ModuleType("tools")
    tools.approval = approval
    package = types.ModuleType("approval")
    package.gate = approval
    return {"gateway": types.ModuleType("gateway"), "gateway.run_busy": busy, "agent": agent, "agent.i18n": i18n,
            "tools": tools, "tools.approval": approval, "approval": package, "approval.gate": approval}


def gate_stub(name, blocked=(), exact=True):
    """A stand-in for Hermes's approval gate under `name`: blocking the session keys in
    `blocked`, with the exact-request API (`exact`) or without it."""
    module = types.ModuleType(name)
    module.has_blocking_approval = lambda key: key in blocked
    if exact:
        for function in ("resolve_gateway_approval_card", "list_gateway_approvals", "observe_gateway_settle"):
            setattr(module, function, Mock(name=function))
    return module


def raising_gate(name):
    """A stand-in for Hermes's approval gate under `name` whose blocking check raises."""
    module = types.ModuleType(name)

    def has_blocking_approval(key):
        raise RuntimeError("the approval queue cannot be read")
    module.has_blocking_approval = has_blocking_approval
    return module


def exact_base():
    """Hermes's `gateway.platforms.base` as of the exact approval API: a prompt and a
    `send_exec_approval` that carry the request's ID."""
    import dataclasses
    base = types.ModuleType("gateway.platforms.base")

    @dataclasses.dataclass
    class ExecApprovalPrompt:
        request_id: str = ""

    class BasePlatformAdapter:
        async def send_exec_approval(self, chat_id, command, session_key, request_id=None):
            pass
    base.ExecApprovalPrompt, base.BasePlatformAdapter = ExecApprovalPrompt, BasePlatformAdapter
    platforms = types.ModuleType("gateway.platforms")
    platforms.base = base
    return {"gateway": types.ModuleType("gateway"), "gateway.platforms": platforms, "gateway.platforms.base": base}


class HermesApprovalGate(unittest.TestCase):
    """Hermes v0.23.6 moved its approval gate from `tools.approval` to `approval.gate`,
    keeping the old name for the same module: the channel binds whichever this Hermes
    has, and only when every name it has is that one module."""

    def gates(self, current, legacy):
        package = types.ModuleType("approval")
        tools = types.ModuleType("tools")
        if current is not None:
            package.gate = current
        if legacy is not None:
            tools.approval = legacy
        return {**exact_base(), "approval": package, "approval.gate": current, "tools": tools,
                "tools.approval": legacy}

    def test_the_current_name_the_legacy_name_or_both_for_one_module_are_bound(self):
        current, legacy = gate_stub("approval.gate"), gate_stub("tools.approval")
        for modules, expected in ((self.gates(current, current), current),   # v0.23.6: one module, two names
                                  (self.gates(current, None), current),      # the old name gone
                                  (self.gates(None, legacy), legacy)):       # up to v0.23.5
            with self.subTest(expected=expected.__name__), patch.dict(sys.modules, modules):
                self.assertIs(runtime_approvals.gate(), expected)
                self.assertIs(runtime_approvals.native_api(), expected)

    def test_two_names_for_two_modules_bind_neither(self):
        # Two queues: a card bound to the one the agent does not wait on would show a
        # request that is not there, and its decision would reach nothing.
        with patch.dict(sys.modules, self.gates(gate_stub("approval.gate"), gate_stub("tools.approval"))):
            self.assertIsNone(runtime_approvals.gate())
            self.assertIsNone(runtime_approvals.native_api())

    def test_no_gate_or_one_without_the_exact_api_binds_nothing(self):
        for modules in (self.gates(None, None), self.gates(gate_stub("approval.gate", exact=False), None),
                        self.gates(None, gate_stub("tools.approval", exact=False))):
            with patch.dict(sys.modules, modules):
                self.assertIsNone(runtime_approvals.native_api())

    def test_a_name_that_fails_to_load_is_passed_over_not_raised(self):
        class Broken:
            """Loads no `approval` package: one that raises as it loads beside this Hermes."""
            def find_spec(self, name, path=None, target=None):
                if name == "approval":
                    raise RuntimeError("an approval package that does not load here")
                return None
        legacy = gate_stub("tools.approval")
        with patch.dict(sys.modules, self.gates(None, legacy)), \
                patch.object(sys, "meta_path", [Broken(), *sys.meta_path]):
            del sys.modules["approval"], sys.modules["approval.gate"]
            self.assertIs(runtime_approvals.gate(), legacy)
            self.assertIs(runtime_approvals.native_api(), legacy)

    def test_a_word_is_checked_on_the_gate_of_either_layout_and_on_both_when_they_differ(self):
        for current, legacy in ((gate_stub("approval.gate", {"s-1"}), None),
                                (None, gate_stub("tools.approval", {"s-1"})),
                                # Split: either queue blocking refuses the word.
                                (gate_stub("approval.gate"), gate_stub("tools.approval", {"s-1"})),
                                (gate_stub("approval.gate", {"s-1"}), gate_stub("tools.approval"))):
            with self.subTest(current=current, legacy=legacy), patch.dict(sys.modules, self.gates(current, legacy)):
                self.assertTrue(runtime_approvals.blocking({"s-2", "s-1"}))
                self.assertFalse(runtime_approvals.blocking({"s-2", None}))

    def test_a_check_that_raises_counts_as_a_block_whichever_gate_and_never_raises(self):
        # The first raising used to end the test before the second was asked, and
        # the exception reached the bridge's read loop: never evidence that nothing waits.
        for current, legacy in ((raising_gate("approval.gate"), gate_stub("tools.approval", {"s-1"})),
                                (raising_gate("approval.gate"), gate_stub("tools.approval")),
                                (gate_stub("approval.gate"), raising_gate("tools.approval")),
                                (gate_stub("approval.gate", {"s-1"}), raising_gate("tools.approval")),
                                (raising_gate("approval.gate"), None),
                                (None, raising_gate("tools.approval"))):
            with self.subTest(current=current, legacy=legacy), patch.dict(sys.modules, self.gates(current, legacy)):
                with self.assertLogs(runtime_approvals.logger, "WARNING") as logs:
                    self.assertTrue(runtime_approvals.blocking({"s-1"}))
                    self.assertTrue(runtime_approvals.blocking({"s-2"}))
                    runtime_approvals.logger.warning("logged")  # where the first blocks, it logs nothing
                self.assertTrue(all(record.exc_info for record in logs.records[:-1]))
        # No session key: nothing is asked, so nothing is unknown.
        with patch.dict(sys.modules, self.gates(raising_gate("approval.gate"), None)):
            self.assertFalse(runtime_approvals.blocking({None, ""}))

    def authority_modules(self, resolver=None, listed=True, actor=True):
        """A Hermes that keeps who may answer each request: its gate (with
        `list_gateway_approval_authority` when `listed`) and `gateway.approval_actor`
        (when `actor`), with `resolver` as its card resolver."""
        current = gate_stub("approval.gate")
        if resolver is not None:
            current.resolve_gateway_approval_card = resolver
        if listed:
            current.list_gateway_approval_authority = Mock(return_value=[])
        modules = self.gates(current, current)
        if actor:
            approval_actor = types.ModuleType("gateway.approval_actor")
            approval_actor.may_answer = Mock(return_value=True)
            approval_actor.approval_commands = lambda choice=None: ("deny",) if choice == "deny" else ("approve",)
            modules["gateway.approval_actor"] = approval_actor
        return current, modules

    def test_where_hermes_keeps_who_may_answer_its_check_must_be_reachable_or_nothing_binds(self):
        def with_actor(session_key, choice, request_id, *, actor_id=None, admin_ids=(), extra=None, admitted=True):
            return 1

        def without_actor(session_key, choice, request_id):
            return 1
        # Hermes checks who answers, under its lock: the channel binds.
        current, modules = self.authority_modules(with_actor)
        with patch.dict(sys.modules, modules):
            self.assertIs(runtime_approvals.native_api(), current)
        # A Hermes before per-request authority: nothing to check, the channel binds.
        current, modules = self.authority_modules(without_actor, listed=False, actor=False)
        with patch.dict(sys.modules, modules):
            self.assertIs(runtime_approvals.native_api(), current)
        # Hermes keeps who may answer, but the channel cannot have it checked: nothing
        # binds, and the approval goes as text, which nothing in the app decides.
        broken = types.ModuleType("gateway.approval_actor")
        for name, (resolver, listed, actor) in {
                "the resolver takes no actor": (without_actor, True, True),
                "no per-request authority to read": (with_actor, False, True),
                "no check of who answers": (with_actor, True, False),
                "a check without may_answer": (with_actor, True, broken)}.items():
            current, modules = self.authority_modules(resolver, listed, actor is True)
            if actor is broken:
                modules["gateway.approval_actor"] = broken
            with self.subTest(name), patch.dict(sys.modules, modules), \
                    patch.object(runtime_approvals, "_warned_authority", False), \
                    self.assertLogs(runtime_approvals.logger, "WARNING"):
                self.assertIsNone(runtime_approvals.native_api())

    def test_a_check_of_who_answers_that_does_not_load_binds_nothing(self):
        class Broken:
            def find_spec(self, name, path=None, target=None):
                if name == "gateway.approval_actor":
                    raise RuntimeError("a check that does not load here")
                return None

        def with_actor(session_key, choice, request_id, *, actor_id=None, admin_ids=(), extra=None, admitted=True):
            return 1
        current, modules = self.authority_modules(with_actor, actor=False)
        modules["gateway"].__path__ = []  # a package, whose submodules the finders are asked for
        with patch.dict(sys.modules, modules), patch.object(sys, "meta_path", [Broken(), *sys.meta_path]), \
                patch.object(runtime_approvals, "_warned_authority", False), \
                self.assertLogs(runtime_approvals.logger, "WARNING"):
            self.assertIsNone(runtime_approvals.native_api())


AUTHORITY = {"request_id": "request-1", "requester_id": "synthetic-owner", "requester_name": "synthetic-owner",
             "chat_type": "dm", "approvers": ["synthetic-other"], "approvers_only": True}
# The module Hermes's gate waits in, as `_pins_approvers_only` finds it.
WAIT_MODULE = "synthetic_hermes_gateway_wait"


def same_answerers(keeps_approvers_only=True):
    """Hermes's coalescing test (`_same_answerers`): v0.23.6's, which never lets a request
    raised under `approvers_only` adopt the answer of one raised without it, or the other
    way round, or, when not `keeps_approvers_only`, v0.23.3's, which does not read it."""
    def same(leader, follower):
        if keeps_approvers_only and leader.get("approvers_only") != follower.get("approvers_only"):
            return False
        if "*" in (follower.get("approvers") or []) and "*" in (leader.get("approvers") or []):
            return True
        return (leader.get("requester_id") == follower.get("requester_id")
                and leader.get("approvers") == follower.get("approvers"))
    return same


def settings_read_origin(test_id):
    """Where a read of Hermes's settings came from: the test whose stand-in it reached,
    the thread and asyncio task it ran in, and its stack."""
    thread = threading.current_thread()
    try:
        task = asyncio.current_task()
    except RuntimeError:
        task = None
    return (f"test {test_id}; thread {thread.name!r} (ident {thread.ident}, "
            f"main {thread is threading.main_thread()}); task {task.get_name() if task else None!r}\n"
            + "".join(traceback.format_stack()[:-2]))


class AuthorityFixture(unittest.IsolatedAsyncioTestCase):
    """A Hermes that keeps who may answer each request, as v0.23.6 does by default:
    `older_check` makes it one before v0.23.6. `decisions` checks the bridge's signature."""

    decisions = ACCEPT

    async def asyncSetUp(self):
        self.allowed = {"value": True}
        # A Hermes that keeps `approvers_only` (v0.23.6): asked whether it does
        # (`runtime_approvals._keeps_approvers_only`, a probe with no request id), its
        # check refuses; `older_check` is one before it.
        self.may_answer = Mock(side_effect=lambda authority, *args, **kwargs: (
            False if authority.get("approvers_only") is True and "request_id" not in authority
            else self.allowed["value"]))
        self.approval_actor = approval_actor = types.ModuleType("gateway.approval_actor")
        approval_actor.may_answer = self.may_answer
        approval_actor.approval_commands = lambda choice=None: ("deny",) if choice == "deny" else ("approve",)
        # v0.23.6's reader of the `approvers_only` pinned to a request.
        approval_actor.approval_is_list_only = lambda session_key, request_id: any(
            a.get("request_id") == request_id and a.get("approvers_only") is True for a in self.authority)
        self.wait = types.ModuleType(WAIT_MODULE)
        self.wait._same_answerers = same_answerers()

        def await_gateway_decision(*args, **kwargs):
            raise AssertionError("the channel never waits on an approval")
        await_gateway_decision.__module__ = WAIT_MODULE
        # Hermes's settings: never read by the channel, which takes no settings it reads
        # for those a request was raised under.
        config = types.ModuleType("hermes_cli.config")
        # Each read records where it came from (`settings_read_origin`), so that a read
        # this check finds names its caller, thread and task, not only that one happened.
        self.settings_reads = []

        def read_settings(*args, **kwargs):
            self.settings_reads.append(settings_read_origin(self.id()))
            raise AssertionError("the channel read Hermes's settings")
        config.load_config_readonly = config.load_config = Mock(side_effect=read_settings)
        self.load_config = config.load_config_readonly
        modules = patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"),
                                           "gateway.approval_actor": approval_actor, WAIT_MODULE: self.wait,
                                           "hermes_cli": types.ModuleType("hermes_cli"), "hermes_cli.config": config})
        modules.start()
        self.addCleanup(modules.stop)
        self.rows = [dict(SNAPSHOT)]
        self.authority = [dict(AUTHORITY)]

        def resolve(session_key, choice, request_id, *, actor_id=None, admin_ids=(), extra=None, admitted=True):
            # Hermes's own: the check of who answers and the settle, one critical section.
            if actor_id is not None and not self.allowed["value"]:
                return 0
            self.rows = [row for row in self.rows if row["request_id"] != request_id]
            return 1
        self.resolve = resolve
        self.native = types.SimpleNamespace(
            list_gateway_approvals=Mock(side_effect=lambda session: [r for r in self.rows]),
            list_gateway_approval_authority=Mock(side_effect=lambda session: [dict(a) for a in self.authority]),
            observe_gateway_settle=Mock(return_value=True), resolve_gateway_approval_card=Mock(side_effect=resolve),
            _await_gateway_decision=await_gateway_decision)
        self.adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)),
                                             _outbox=Outbox(tempfile.mkdtemp()), _write=AsyncMock(return_value=True))
        self.extra = {"allow_admin_from": ["synthetic-admin"]}
        self.manager = questions.Manager(self.adapter._outbox, self.adapter._write, self.adapter.send,
                                         approvals_native=lambda: self.native, decisions=self.decisions,
                                         approval_extra=self.extra)
        self.manager.bridge_runtime_supports = True
        self.addAsyncCleanup(self.manager.close)
        self.addCleanup(self.assert_settings_unread)

    def assert_settings_unread(self):
        """No read of Hermes's settings since the last `reset_mock`; one there was is
        reported with where the first of them came from."""
        count = self.load_config.call_count
        if count:
            self.fail(f"Hermes's settings were read {count} time(s); the first:\n"
                      f"{self.settings_reads[-count]}")

    async def card(self, request_id="request-1", command="echo test"):
        asked = prompt(command=command)
        asked.request_id = request_id
        saved, question = await self.manager.ask_approval(asked)
        self.assertTrue(saved)
        return self.manager.cards[question]

    def answer(self, card, action):
        return protocol._message("question.answer", question=card.definition["id"], conversation="c",
                                 answer={"kind": "approval", "action": action})

    def written(self, kind):
        return [call.args[0] for call in self.adapter._write.call_args_list if call.args[0]["type"] == kind]

    def sent(self):
        return [call.args[1] for call in self.adapter.send.await_args_list]

    async def observed_card(self, request_id="request-1"):
        """A card, and the observer Hermes calls with its outcome (`observe_gateway_settle`)."""
        observers = []
        self.native.observe_gateway_settle = Mock(
            side_effect=lambda session_key, request_id, settled: observers.append(settled) or True)
        card = await self.card(request_id)
        self.assertEqual(len(observers), 1)
        return card, observers[0]

    async def closed(self, card, timeout=3.0):
        deadline = time.monotonic() + timeout
        while card.state == "pending" and time.monotonic() < deadline:
            await asyncio.sleep(0.05)

    def unreadable(self):
        self.native.list_gateway_approvals.side_effect = RuntimeError("synthetic: the queue cannot be read")

    def older_check(self):
        """Hermes before v0.23.6: its check of who may answer reads no `approvers_only`
        (where approvers is the wildcard, any admitted member approves), it pins none to a
        request and has no reader of one, and its coalescing does not tell requests apart
        by it."""
        self.may_answer.side_effect = lambda authority, *a, **k: "*" in authority.get("approvers", [])
        self.authority = [{**AUTHORITY, "approvers": ["*"]}]
        del self.authority[0]["approvers_only"]
        if hasattr(self.approval_actor, "approval_is_list_only"):
            del self.approval_actor.approval_is_list_only
        self.wait._same_answerers = same_answerers(keeps_approvers_only=False)


class AppDecisionAuthority(AuthorityFixture):
    """Where Hermes keeps who may answer each request, an app decision that grants
    answers as `APP_ACTOR`, an admitted member who is no listed approver or admin:
    Hermes's own check (`gateway.approval_actor.may_answer`) decides, and the channel
    offers and resolves only what it allows. Deny grants nothing and stays."""

    async def test_a_grant_is_checked_by_hermes_as_the_app_actor_with_the_platforms_admins(self):
        card = await self.card()
        self.assertEqual(card.definition["approval"]["actions"], list(runtime_approvals.ACTIONS))
        # Hermes's check, on the request's own pinned authority, the answer's own command.
        self.may_answer.assert_called_with(AUTHORITY, runtime_approvals.APP_ACTOR, (), self.extra, ("approve",),
                                           admitted=True)
        message = self.answer(card, "always")
        await self.manager.answer(message)
        self.native.resolve_gateway_approval_card.assert_called_once_with(
            "session", "always", "request-1", actor_id=runtime_approvals.APP_ACTOR, extra=self.extra, admitted=True)
        update = self.written("question.update")[-1]
        self.assertEqual((update["of"], update["answer"]["action"]), (message["id"], "always"))

    async def test_where_hermes_reserves_approving_the_card_offers_deny_alone(self):
        self.allowed["value"] = False
        card = await self.card()
        approval = card.definition["approval"]
        self.assertEqual(approval["actions"], ["deny"])
        self.assertNotIn("patterns", approval)
        self.assertEqual(card.definition["text"], runtime_approvals.RESTRICTED_TEXT)
        questions.validate_definition(card.definition)
        # An approval the card does not offer is not an answer to it.
        for action in ("once", "session", "always"):
            message = self.answer(card, action)
            await self.manager.answer(message)
            self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["of"]),
                             ("bad_message", message["id"]))
        self.native.resolve_gateway_approval_card.assert_not_called()
        # Deny stays: it grants nothing, and goes as the channel's own denials do.
        message = self.answer(card, "deny")
        await self.manager.answer(message)
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        update = self.written("question.update")[-1]
        self.assertEqual((update["of"], update["answer"]), (message["id"], {"kind": "approval", "action": "deny"}))

    async def test_a_grant_hermes_refuses_when_answered_is_not_allowed_and_the_request_waits(self):
        card = await self.card()
        self.allowed["value"] = False  # the request's authority, as Hermes reads it now
        message = self.answer(card, "once")
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(message)
        error = self.written("error")[-1]
        self.assertEqual((error["code"], error["of"], error["message"]),
                         ("not_allowed", message["id"], runtime_approvals.NOT_APPROVER))
        self.native.resolve_gateway_approval_card.assert_not_called()
        self.assertEqual(card.state, "pending")
        self.assertFalse(self.written("question.update"))
        # The same decision again is refused again; the app's Deny still answers it.
        await self.manager.answer(message)
        self.assertEqual(self.written("error")[-1]["code"], "not_allowed")
        await self.manager.answer(self.answer(card, "deny"))
        self.assertEqual(card.state, "answered")

    async def test_hermess_own_check_as_it_settles_refuses_what_changed_after_the_channels(self):
        card = await self.card()

        def changed_then_checked(*args, actor_id=None, **kwargs):
            # The authority changes after the channel's check, before Hermes's lock:
            # Hermes's check in that critical section refuses.
            self.allowed["value"] = False
            return 0
        self.native.resolve_gateway_approval_card.side_effect = changed_then_checked
        message = self.answer(card, "session")
        await self.manager.answer(message)
        error = self.written("error")[-1]
        self.assertEqual((error["code"], error["message"]), ("not_allowed", runtime_approvals.NOT_APPROVER))
        self.assertEqual(card.state, "pending")

    async def test_who_may_answer_unread_refuses_grants_only(self):
        keeps = self.may_answer.side_effect

        def bound():
            return runtime_approvals.Binding(self.native, prompt(), "request-1", "session", dict(SNAPSHOT))
        # Hermes's check that fails also fails the channel's question whether it keeps
        # `approvers_only`: grants are then withheld for good.
        for failure, why in (({"may_answer": RuntimeError("check")}, runtime_approvals.NOT_KEPT),
                             ({"authority": RuntimeError("list")}, runtime_approvals.NOT_APPROVER)):
            with self.subTest(failure=failure):
                self.may_answer.side_effect = keeps
                binding = bound()
                self.assertFalse(binding.unkept)
                self.may_answer.side_effect = failure.get("may_answer", keeps)
                self.native.list_gateway_approval_authority.side_effect = failure.get(
                    "authority", lambda session: [dict(a) for a in self.authority])
                with self.assertLogs(runtime_approvals.logger, "WARNING"):
                    self.assertEqual(binding.refusal("once"), why)
                self.assertIsNone(binding.refusal("deny"))
        # Two entries claiming one request cannot be told apart: refused.
        self.may_answer.side_effect = keeps
        self.native.list_gateway_approval_authority.side_effect = lambda session: [dict(AUTHORITY)] * 2
        binding = bound()
        self.assertEqual(binding.refusal("once"), runtime_approvals.NOT_APPROVER)
        # A request gone: nothing to refuse, and the resolver finds nothing either.
        self.native.list_gateway_approval_authority.side_effect = lambda session: []
        self.assertIsNone(binding.refusal("once"))

    async def test_each_request_is_answered_under_its_own_authority(self):
        # Two requests in one session, raised under different settings: each card
        # offers what its own allows, and a decision reaches its own request only.
        self.rows.append({**SNAPSHOT, "request_id": "request-2"})
        self.authority = [{**AUTHORITY, "approvers": ["*"], "approvers_only": False},
                          {**AUTHORITY, "request_id": "request-2"}]
        self.may_answer.side_effect = lambda authority, *a, **k: not authority.get("approvers_only")
        free, reserved = await self.card("request-1"), await self.card("request-2")
        self.assertEqual(free.definition["approval"]["actions"], list(runtime_approvals.ACTIONS))
        self.assertEqual(reserved.definition["approval"]["actions"], ["deny"])
        await self.manager.answer(self.answer(free, "once"))
        self.native.resolve_gateway_approval_card.assert_called_once_with(
            "session", "once", "request-1", actor_id=runtime_approvals.APP_ACTOR, extra=self.extra, admitted=True)
        self.assertEqual([row["request_id"] for row in self.rows], ["request-2"])
        self.assertEqual(reserved.state, "pending")

    async def assert_grants_withheld(self, card):
        """`card` offers Deny alone, no grant reaches Hermes, even on a card that had
        offered one, and the app's Deny still answers it."""
        self.assertTrue(card.entry.unkept)
        self.assertEqual(card.definition["approval"]["actions"], ["deny"])
        self.assertEqual(card.definition["text"], runtime_approvals.UNKEPT_TEXT)
        for action in ("once", "session", "always"):
            message = self.answer(card, action)
            await self.manager.answer(message)
            self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["of"]),
                             ("bad_message", message["id"]))
            self.assertEqual(card.entry.refusal(action), runtime_approvals.NOT_KEPT)
            self.assertFalse(card.entry.resolve(action))
        card.definition["approval"]["actions"] = list(runtime_approvals.ACTIONS)
        for action in ("once", "session", "always"):
            message = self.answer(card, action)
            with self.assertLogs(questions.logger, "WARNING"):
                await self.manager.answer(message)
            self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["of"],
                              self.written("error")[-1]["message"]),
                             ("not_allowed", message["id"], runtime_approvals.NOT_KEPT))
        card.definition["approval"]["actions"] = ["deny"]
        self.assertEqual(card.state, "pending")
        self.assertFalse([c for c in self.native.resolve_gateway_approval_card.call_args_list if c.args[1] != "deny"])
        await self.manager.answer(self.answer(card, "deny"))
        self.native.resolve_gateway_approval_card.assert_called_with("session", "deny", card.native_id)
        self.assertEqual(card.state, "answered")

    async def test_an_older_hermes_gets_no_grant_from_the_app_even_unrestricted(self):
        # Hermes before v0.23.6 keeps who may answer each request but neither pins nor
        # keeps `approvers_only`: its check lets the app's actor approve the wildcard list
        # whatever that setting was when the request was raised. Its settings are never
        # read in its place: the app offers Deny alone on every request.
        self.older_check()
        self.assertTrue(self.may_answer(self.authority[0], runtime_approvals.APP_ACTOR, (), None, ("approve",)))
        with self.assertLogs(runtime_approvals.logger, "WARNING"):
            card = await self.card()
        await self.assert_grants_withheld(card)

    async def test_where_it_cannot_be_told_whether_hermes_pins_and_keeps_approvers_only_the_app_approves_nothing(self):
        def unaskable(authority, *args, **kwargs):
            if authority.get("approvers_only") is True and "request_id" not in authority:
                raise RuntimeError("synthetic: a check that cannot be asked")
            return True

        def raising(*args):
            raise RuntimeError("synthetic: a coalescing test that cannot be asked")
        cases = {
            "its check cannot be asked": lambda: setattr(self.may_answer, "side_effect", unaskable),
            "its check lets a requester approve under approvers_only": lambda: setattr(
                self.may_answer, "side_effect", lambda *a, **k: True),
            "no reader of a pinned approvers_only": lambda: delattr(self.approval_actor, "approval_is_list_only"),
            "a reader that is no function": lambda: setattr(self.approval_actor, "approval_is_list_only", None),
            "no coalescing test": lambda: delattr(self.wait, "_same_answerers"),
            "a coalescing test that raises": lambda: setattr(self.wait, "_same_answerers", raising),
            "a coalescing test that does not tell approvers_only apart": lambda: setattr(
                self.wait, "_same_answerers", same_answerers(keeps_approvers_only=False)),
            "a coalescing test that tells it apart one way only": lambda: setattr(
                self.wait, "_same_answerers", lambda leader, follower: leader.get("approvers_only") is True),
            "no waiting module to ask": lambda: setattr(self.native, "_await_gateway_decision", len),
            "no wait at all": lambda: delattr(self.native, "_await_gateway_decision")}
        for name, setup in cases.items():
            with self.subTest(name):
                await self.asyncSetUp()
                self.authority = [{**AUTHORITY, "approvers": ["*"]}]
                del self.authority[0]["approvers_only"]
                setup()
                with self.assertLogs(runtime_approvals.logger, "WARNING"):
                    card = await self.card()
                await self.assert_grants_withheld(card)

    async def test_where_hermes_pins_and_keeps_approvers_only_it_decides_on_what_it_pinned(self):
        # Hermes v0.23.6 pins `approvers_only` to a request when it is set, and its check
        # refuses the app's actor under it, a wildcard list included. A request raised
        # without it pins none: Hermes, not settings read later, decides each.
        self.may_answer.side_effect = lambda authority, *a, **k: authority.get("approvers_only") is not True
        self.rows.append({**SNAPSHOT, "request_id": "request-2"})
        self.authority = [{**AUTHORITY, "approvers": ["*"]}, {**AUTHORITY, "request_id": "request-2", "approvers": ["*"]}]
        del self.authority[0]["approvers_only"]
        free, reserved = await self.card("request-1"), await self.card("request-2")
        self.assertFalse(free.entry.unkept)
        self.assertFalse(reserved.entry.unkept)
        self.assertEqual(free.definition["approval"]["actions"], list(runtime_approvals.ACTIONS))
        self.assertEqual(reserved.definition["approval"]["actions"], ["deny"])
        await self.manager.answer(self.answer(free, "session"))
        self.native.resolve_gateway_approval_card.assert_called_once_with(
            "session", "session", "request-1", actor_id=runtime_approvals.APP_ACTOR, extra=self.extra, admitted=True)
        self.assertEqual(reserved.state, "pending")

    async def test_a_hermes_that_stops_showing_it_keeps_approvers_only_after_binding_gets_no_grant(self):
        # A card bound while Hermes showed that it pins and keeps `approvers_only`, then
        # Hermes no longer shows it (reloaded, replaced): the grant is asked again before
        # it is passed, refused, and stays refused.
        self.authority = [{**AUTHORITY, "approvers": ["*"]}]
        del self.authority[0]["approvers_only"]
        card = await self.card()
        self.assertFalse(card.entry.unkept)
        self.assertIn("once", card.definition["approval"]["actions"])
        self.older_check()
        message = self.answer(card, "once")
        with self.assertLogs(questions.logger, "WARNING"), self.assertLogs(runtime_approvals.logger, "WARNING"):
            await self.manager.answer(message)
        self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["message"]),
                         ("not_allowed", runtime_approvals.NOT_KEPT))
        self.assertTrue(card.entry.unkept)
        self.native.resolve_gateway_approval_card.assert_not_called()
        self.assertFalse(card.entry.resolve("once"))
        self.native.resolve_gateway_approval_card.assert_not_called()
        self.assertEqual(card.state, "pending")

    async def test_a_resolver_that_raises_answers_unknown_even_where_the_request_still_waits(self):
        # The review's probe: the channel's check passes, then Hermes's exact resolver
        # raises (its check under its lock). The request still shows as waiting, but the
        # plugin cannot see whether Hermes committed the decision before it raised: the
        # decision gets a correlated `unknown`, no action is claimed, and the connection
        # goes on.
        card = await self.card()
        sent = {}
        for action in ("once", "deny"):
            with self.subTest(action):
                self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
                message = sent[action] = self.answer(card, action)
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(message)
                error = self.written("error")[-1]
                self.assertEqual((error["code"], error["of"], error["message"]),
                                 ("unknown", message["id"], runtime_approvals.UNKNOWN_OUTCOME))
                self.assertTrue(card.entry.uncertain)
                self.assertEqual(card.state, "pending")
                self.assertFalse(self.written("question.update"))
                self.assertEqual([row["request_id"] for row in self.rows], ["request-1"])
        # The same decision sent again while the request waits, once the resolver works:
        # Hermes says it settled it, and only then is there a receipt.
        self.native.resolve_gateway_approval_card.side_effect = self.resolve
        message = sent["once"]
        await self.manager.answer(message)
        update = self.written("question.update")[-1]
        self.assertEqual((update["of"], update["answer"]), (message["id"], {"kind": "approval", "action": "once"}))

    async def test_a_resolver_that_may_have_settled_before_raising_claims_no_outcome(self):
        # Hermes commits a decision and removes its request under one lock; a resolver
        # that raised may have done either, or both. Whatever the request then shows,
        # nothing is claimed, and the card closes as Hermes reports.
        for name, settles in (("it settled, then raised", True),
                              ("it committed, raised, and the request still shows", False)):
            with self.subTest(name):
                self.rows = [dict(SNAPSHOT)]
                card = await self.card()

                def raised(session_key, choice, request_id, **kwargs):
                    if settles:
                        self.rows = [row for row in self.rows if row["request_id"] != request_id]
                    raise RuntimeError("synthetic failure after the settle")
                self.native.resolve_gateway_approval_card.side_effect = raised
                message = self.answer(card, "once")
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(message)
                error = self.written("error")[-1]
                self.assertEqual((error["code"], error["of"], error["message"]),
                                 ("unknown", message["id"], runtime_approvals.UNKNOWN_OUTCOME))
                # No action is claimed for it: the card waits for Hermes's report.
                self.assertNotIn(message["id"], [u.get("of") for u in self.written("question.update")])
                self.assertEqual(card.state, "pending")
                card.entry.reason = "resolved"
                for _ in range(20):
                    await asyncio.sleep(0.05)
                    if card.state != "pending":
                        break
                update = self.written("question.update")[-1]
                self.assertEqual((update["question"], update["state"]), (card.definition["id"], "resolved"))
                self.assertNotIn("answer", update)
                self.assertNotIn("of", update)
                # Sent again, it gets the card's state, still with no action.
                await self.manager.answer(message)
                update = self.written("question.update")[-1]
                self.assertEqual((update["of"], update["state"]), (message["id"], "resolved"))
                self.assertNotIn("answer", update)
                self.native.resolve_gateway_approval_card.side_effect = self.resolve

    def test_a_request_a_decision_may_have_settled_is_not_reported_expired_when_it_goes_unreported(self):
        # Gone from Hermes past the grace without Hermes's report: after a resolver that
        # raised, the request may have been decided, so it closes as resolved, naming
        # no action; otherwise, as before, as expired.
        for uncertain, state in ((True, "resolved"), (False, "expired")):
            with self.subTest(uncertain=uncertain):
                self.rows = []
                binding = runtime_approvals.Binding(self.native, prompt(), "request-1", "session", dict(SNAPSHOT),
                                                    unkept=False, uncertain=uncertain)
                self.assertIsNone(binding.observed(now=lambda: 0.0))
                self.assertIsNone(binding.observed(now=lambda: runtime_approvals.MISSING_GRACE_SECONDS - 0.1))
                self.assertEqual(binding.observed(now=lambda: runtime_approvals.MISSING_GRACE_SECONDS),
                                 (state, None))

    async def test_a_refused_decisions_deny_that_raises_claims_no_denial(self):
        card = await self.card()
        self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
        message = self.answer(card, "once")
        refuse = types.SimpleNamespace(check=lambda message, card: "synthetic: not signed")
        with patch.object(self.manager, "decisions", refuse), self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(message)
        self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["of"],
                          self.written("error")[-1]["message"]),
                         ("not_allowed", message["id"], runtime_approvals.NOT_SIGNED_UNCONFIRMED))
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        self.assertTrue(card.entry.uncertain)
        self.assertEqual(card.state, "pending")
        self.assertFalse(self.written("question.update"))

    async def test_a_refused_decision_says_denied_only_where_hermes_confirms_it_then_closes_as_hermes_reports(self):
        # The review's probe: the refusal was said to deny the command before Hermes was
        # read or asked. It is said only once Hermes's resolver reports the Deny settled;
        # unconfirmed, the refusal says so, the card waits, and a native decision that
        # follows (Hermes's own surfaces, its timeout) closes it, naming no action.
        refuse = types.SimpleNamespace(check=lambda message, card: "synthetic: not signed")

        def settles_nothing(*args, **kwargs):
            return 0

        def raises(*args, **kwargs):
            raise RuntimeError("synthetic resolver failure")
        # name: (queue readable, resolver, what the refusal says, Hermes's report, the card's state)
        cases = {"readable, settles nothing, then Hermes times out":
                     (True, settles_nothing, runtime_approvals.NOT_SIGNED_UNCONFIRMED, "timeout", "expired"),
                 "readable, the resolver raises, then Hermes reports a decision":
                     (True, raises, runtime_approvals.NOT_SIGNED_UNCONFIRMED, "resolved", "resolved"),
                 "unreadable, settles nothing, then Hermes reports a decision":
                     (False, settles_nothing, runtime_approvals.NOT_SIGNED_UNCONFIRMED, "resolved", "resolved"),
                 "unreadable, the resolver raises, then Hermes times out":
                     (False, raises, runtime_approvals.NOT_SIGNED_UNCONFIRMED, "timeout", "expired"),
                 "unreadable, Hermes settles the Deny": (False, None, runtime_approvals.NOT_SIGNED, None, "answered")}
        for name, (readable, resolver, said, report, state) in cases.items():
            with self.subTest(name):
                await self.asyncSetUp()
                card, settled = await self.observed_card()
                if not readable:
                    self.unreadable()
                if resolver is not None:
                    self.native.resolve_gateway_approval_card.side_effect = resolver
                message = self.answer(card, "once")
                with patch.object(self.manager, "decisions", refuse), self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(message)
                error = self.written("error")[-1]
                self.assertEqual((error["code"], error["of"], error["message"]), ("not_allowed", message["id"], said))
                # Denied by its exact request, whether or not it could be read; never granted.
                self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                if report is None:
                    update = self.written("question.update")[-1]
                    self.assertEqual((update["state"], update["answer"]), ("answered", {"kind": "approval",
                                                                                         "action": "deny"}))
                    self.assertNotIn("of", update)
                    continue
                self.assertEqual(card.state, "pending")
                self.assertFalse(self.written("question.update"))
                await asyncio.to_thread(settled, report)
                await self.closed(card)
                update = self.written("question.update")[-1]
                self.assertEqual((update["question"], update["state"]), (card.definition["id"], state))
                self.assertNotIn("answer", update)
                self.assertNotIn("of", update)

    async def test_a_refused_decision_for_a_closed_or_settled_approval_says_nothing_changed(self):
        refuse = types.SimpleNamespace(check=lambda message, card: "synthetic: not signed")
        for closed in (True, False):
            with self.subTest(closed=closed):
                await self.asyncSetUp()
                card = await self.card()
                if closed:
                    await self.manager._settle(card, "cancelled")
                else:
                    self.rows = []  # Hermes shows the request settled or gone
                message = self.answer(card, "once")
                with patch.object(self.manager, "decisions", refuse), self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(message)
                self.assertEqual(self.written("error")[-1]["message"], runtime_approvals.NOT_SIGNED_CLOSED)
                self.native.resolve_gateway_approval_card.assert_not_called()

    async def test_a_request_that_cannot_be_read_while_deciding_is_not_settled(self):
        card = await self.card()
        for action, code in (("session", "not_allowed"), ("deny", "internal")):
            with self.subTest(action):
                message = self.answer(card, action)
                with patch.object(card.entry, "pending", side_effect=RuntimeError("unreadable")), \
                        self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(message)
                self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["of"]),
                                 (code, message["id"]))
        self.native.resolve_gateway_approval_card.assert_not_called()
        self.assertEqual(card.state, "pending")

    async def test_an_unknown_decision_then_an_unreadable_queue_closes_as_hermes_reports_never_cancelled(self):
        # The review's probe: Hermes's exact resolver raises (`unknown`), then its queue
        # cannot be read before it reports the outcome. A read that fails says nothing of
        # the outcome: the card waits for Hermes's report, which needs no read.
        card, settled = await self.observed_card()
        self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
        message = self.answer(card, "once")
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(message)
        self.assertEqual(self.written("error")[-1]["code"], "unknown")
        self.unreadable()
        with self.assertLogs(questions.logger, "WARNING"):
            await asyncio.sleep(0.45)  # several of the watcher's reads, each failing
        self.assertEqual(card.state, "pending")
        self.assertFalse(self.written("question.update"))
        # Hermes reports it, from its waiting thread, while its queue still cannot be read.
        await asyncio.to_thread(settled, "resolved")
        await self.closed(card)
        updates = self.written("question.update")
        self.assertEqual([(u["question"], u["state"]) for u in updates], [(card.definition["id"], "resolved")])
        self.assertNotIn("answer", updates[-1])
        self.assertNotIn("of", updates[-1])

    async def test_a_queue_that_cannot_be_read_for_a_while_leaves_the_card_waiting_for_the_apps_deny(self):
        card = await self.card()
        self.unreadable()
        with self.assertLogs(questions.logger, "WARNING"):
            await asyncio.sleep(0.45)
        self.native.list_gateway_approvals.side_effect = lambda session: [r for r in self.rows]
        await asyncio.sleep(0.25)
        self.assertEqual(card.state, "pending")
        self.assertFalse(self.written("question.update"))
        message = self.answer(card, "deny")
        await self.manager.answer(message)
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        update = self.written("question.update")[-1]
        self.assertEqual((update["of"], update["answer"]), (message["id"], {"kind": "approval", "action": "deny"}))

    async def test_a_queue_unreadable_past_its_grace_closes_the_card_and_claims_no_outcome(self):
        # Hermes never reports and its queue never reads again: the card does not stay
        # open for good. It closes as cancelled, which says the card closed, never as
        # resolved, which would say Hermes settled it: Hermes may still be waiting (its
        # resolver may have failed before settling, and its timeout may outlast the
        # grace). After a decision whose outcome is not known, the conversation is told
        # that it is not known; a notice that cannot be sent is logged.
        for uncertain, delivered in ((True, True), (True, False), (False, True)):
            with self.subTest(uncertain=uncertain, delivered=delivered):
                await self.asyncSetUp()
                self.adapter.send.return_value = types.SimpleNamespace(success=delivered, error="synthetic")
                card = await self.card()
                if uncertain:
                    self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
                    with self.assertLogs(questions.logger, "WARNING"):
                        await self.manager.answer(self.answer(card, "once"))
                self.assertIs(card.entry.uncertain, uncertain)
                with patch.object(runtime_approvals, "UNREADABLE_GRACE_SECONDS", 0.6), \
                        self.assertLogs(questions.logger, "WARNING") as logs:
                    self.unreadable()
                    await asyncio.sleep(0.3)
                    self.assertEqual(card.state, "pending")
                    await self.closed(card)
                    await asyncio.sleep(0.1)  # the notice follows the update
                updates = self.written("question.update")
                self.assertEqual([(u["question"], u["state"]) for u in updates],
                                 [(card.definition["id"], "cancelled")])
                self.assertNotIn("answer", updates[-1])
                self.assertNotIn("of", updates[-1])
                self.assertEqual(self.sent(), [runtime_approvals.UNKNOWN_CLOSED] if uncertain else [])
                unsent = [r for r in logs.records if r.levelname == "ERROR" and "could not be sent" in r.getMessage()]
                self.assertEqual(len(unsent), 1 if uncertain and not delivered else 0)
                # Nothing was resolved for it here.
                self.assertEqual([c.args[1] for c in self.native.resolve_gateway_approval_card.call_args_list],
                                 ["once"] if uncertain else [])

    async def test_a_bridge_write_that_fails_as_the_card_closes_still_sends_the_unknown_notice(self):
        # The review's probe: the queue stays unreadable past its grace after a decision
        # whose outcome is not known, and writing the card's update to the bridge raises.
        # The failure is logged, the update stays in the outbox for the bridge's next
        # connection, the notice is still sent, naming whose decision it was, and the
        # watcher ends without raising.
        refuse = types.SimpleNamespace(check=lambda message, card: "synthetic: not signed")
        cases = {"the app's decision": ((runtime_approvals.APP,), runtime_approvals.UNKNOWN_CLOSED),
                 "the channel's own Deny": ((runtime_approvals.AUTOMATIC,), runtime_approvals.UNKNOWN_CLOSED_AUTOMATIC),
                 "both": ((runtime_approvals.APP, runtime_approvals.AUTOMATIC), runtime_approvals.UNKNOWN_CLOSED_BOTH)}
        for name, (made_by, notice) in cases.items():
            with self.subTest(name):
                await self.asyncSetUp()
                card = await self.card()
                watchers = list(self.manager.tasks)
                self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
                for by in made_by:
                    # A signed decision Hermes raises on, or a refused one whose automatic Deny it raises on.
                    checks = patch.object(self.manager, "decisions", refuse) if by == runtime_approvals.AUTOMATIC \
                        else contextlib.nullcontext()
                    with checks, self.assertLogs(questions.logger, "WARNING"):
                        await self.manager.answer(self.answer(card, "once"))
                self.assertEqual(card.entry.uncertain_by, frozenset(made_by))
                self.adapter._write.side_effect = RuntimeError("synthetic: the bridge cannot be written")
                with patch.object(runtime_approvals, "UNREADABLE_GRACE_SECONDS", 0.3), \
                        self.assertLogs(questions.logger, "WARNING") as logs:
                    self.unreadable()
                    await self.closed(card)
                    for _ in range(40):
                        if all(task.done() for task in watchers):
                            break
                        await asyncio.sleep(0.05)
                self.adapter._write.side_effect = None
                self.assertEqual(card.state, "cancelled")
                self.assertEqual(self.sent(), [notice])
                self.assertTrue(all(task.done() and task.exception() is None for task in watchers))
                kept = [m for m in self.adapter._outbox.pending() if m["type"] == "question.update"]
                self.assertEqual([(m["question"], m["state"]) for m in kept], [(card.definition["id"], "cancelled")])
                self.assertTrue(any("could not be delivered" in r.getMessage() for r in logs.records))
                # Only the decisions themselves reached Hermes's resolver: nothing more as it closed.
                self.assertEqual(self.native.resolve_gateway_approval_card.call_count, len(made_by))

    def test_the_unknown_notice_names_whose_decision_it_was(self):
        app, automatic = runtime_approvals.APP, runtime_approvals.AUTOMATIC
        self.assertEqual(runtime_approvals.unknown_closed(frozenset({app})), runtime_approvals.UNKNOWN_CLOSED)
        self.assertEqual(runtime_approvals.unknown_closed(frozenset({automatic})),
                         runtime_approvals.UNKNOWN_CLOSED_AUTOMATIC)
        self.assertEqual(runtime_approvals.unknown_closed(frozenset({app, automatic})),
                         runtime_approvals.UNKNOWN_CLOSED_BOTH)
        self.assertNotIn("from the app", runtime_approvals.UNKNOWN_CLOSED_AUTOMATIC)
        self.assertIn("on its own", runtime_approvals.UNKNOWN_CLOSED_AUTOMATIC)
        self.assertIn("from the app", runtime_approvals.UNKNOWN_CLOSED_BOTH)
        self.assertIn("on its own", runtime_approvals.UNKNOWN_CLOSED_BOTH)


class LifecycleReadFailures(AuthorityFixture):
    """The review's probe: Hermes's approval queue cannot be read while the bridge
    reconnects (`sync`, hello-time `fallback_cards`), while the channel stops (`close`), or
    when an approval is first asked. Nothing Hermes raises reaches the connection or stops
    the adapter's teardown; a waiting card stays under observation, and the native decision
    that follows closes it as Hermes reports."""

    async def test_a_sync_while_the_queue_cannot_be_read_reports_waiting_then_hermes_closes_it(self):
        for report, state in (("resolved", "resolved"), ("timeout", "expired"), ("cancelled", "cancelled")):
            with self.subTest(report):
                await self.asyncSetUp()
                card, settled = await self.observed_card()
                self.unreadable()
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.sync([card.definition["id"]])
                update = self.written("question.update")[-1]
                self.assertEqual((update["question"], update["state"]), (card.definition["id"], "pending"))
                self.assertEqual(card.state, "pending")
                self.native.resolve_gateway_approval_card.assert_not_called()
                # The watcher goes on: Hermes's report, which needs no read, closes it.
                await asyncio.to_thread(settled, report)
                await self.closed(card)
                update = self.written("question.update")[-1]
                self.assertEqual((update["question"], update["state"]), (card.definition["id"], state))
                self.assertNotIn("answer", update)

    async def test_a_hello_time_fallback_that_cannot_read_the_queue_denies_by_the_exact_request_and_goes_on(self):
        # A bridge without runtime approvals connects: it cannot decide the cards, and
        # expires them. Each is denied by its exact request even unread, said denied only
        # where Hermes confirms it, and one card's failure keeps no other from its text.
        def settles_nothing(*args, **kwargs):
            return 0

        def raises(*args, **kwargs):
            raise RuntimeError("synthetic resolver failure")
        for name, resolver, denied in (("Hermes settles the Deny", None, True),
                                       ("Hermes settles nothing", settles_nothing, False),
                                       ("Hermes's resolver raises", raises, False)):
            with self.subTest(name):
                await self.asyncSetUp()
                self.rows.append({**SNAPSHOT, "request_id": "request-2"})
                first, settled = await self.observed_card()
                second = await self.card("request-2")
                self.unreadable()
                if resolver is not None:
                    self.native.resolve_gateway_approval_card.side_effect = resolver
                self.manager.bridge_runtime_supports = False
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.fallback_cards()
                self.assertEqual([c.args for c in self.native.resolve_gateway_approval_card.call_args_list],
                                 [("session", "deny", "request-1"), ("session", "deny", "request-2")])
                # Each approval in one message, which ends with what became of it.
                tails = [tail for text in self.sent() for tail in (runtime_approvals.DENIED, runtime_approvals.WAITING)
                         if text.endswith(tail)]
                self.assertEqual(tails, [runtime_approvals.DENIED if denied else runtime_approvals.WAITING] * 2)
                self.assertEqual(len(self.sent()), 2)
                self.assertEqual(sum("echo test" in text for text in self.sent()), 2)
                for card in (first, second):
                    self.assertEqual(card.state, "answered" if denied else "pending")
                    self.assertIs(card.entry.uncertain, resolver is raises)
                if not denied:
                    # A native decision that follows closes the card as Hermes reports.
                    await asyncio.to_thread(settled, "resolved")
                    await self.closed(first)
                    self.assertEqual(first.state, "resolved")
                    self.assertIsNone(first.answer)

    async def test_a_hello_time_fallback_text_that_cannot_be_sent_is_logged(self):
        for failure in (types.SimpleNamespace(success=False, error="synthetic"), ConnectionError("synthetic")):
            with self.subTest(failure=failure):
                await self.asyncSetUp()
                card = await self.card()
                if isinstance(failure, Exception):
                    self.adapter.send.side_effect = failure
                else:
                    self.adapter.send.return_value = failure
                self.manager.bridge_runtime_supports = False
                with self.assertLogs(questions.logger, "ERROR"):
                    await self.manager.fallback_cards()
                self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                self.assertEqual(card.state, "answered")

    async def test_close_with_an_unreadable_queue_cancels_the_cards_and_stops_every_watcher(self):
        self.rows.append({**SNAPSHOT, "request_id": "request-2"})
        first, second = await self.card(), await self.card("request-2")
        watchers = list(self.manager.tasks)
        self.assertEqual(len(watchers), 2)
        self.unreadable()
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.close()
        self.assertTrue(all(task.done() for task in watchers))
        self.assertEqual((first.state, second.state), ("cancelled", "cancelled"))
        self.assertEqual({(u["question"], u["state"]) for u in self.written("question.update")},
                         {(first.definition["id"], "cancelled"), (second.definition["id"], "cancelled")})
        # A runtime approval still waiting is not resolved as the channel stops.
        self.native.resolve_gateway_approval_card.assert_not_called()

    async def test_close_whose_settle_fails_still_stops_every_watcher(self):
        card = await self.card()
        watchers = list(self.manager.tasks)
        self.unreadable()
        with patch.object(self.manager, "write", AsyncMock(side_effect=RuntimeError("synthetic write failure"))), \
                self.assertLogs(questions.logger, "ERROR"):
            await self.manager.close()
        self.assertTrue(all(task.done() for task in watchers))
        self.assertEqual(card.state, "cancelled")

    async def test_an_outcome_hermes_reported_wins_over_an_unreadable_queue_in_sync_and_close(self):
        # The review's probe: Hermes's observer has recorded the outcome, then its queue
        # cannot be read. A sync, and the channel stopping, report that outcome, which
        # needs no read: never `pending`, never `cancelled`, and nothing is resolved.
        for report, state in (("resolved", "resolved"), ("timeout", "expired")):
            for during in ("sync", "close"):
                with self.subTest(report, during=during):
                    await self.asyncSetUp()
                    card = await self.card()
                    self.unreadable()
                    # As Hermes's observer records it, before the watcher reads it again.
                    card.entry.reason = report
                    with self.assertNoLogs(questions.logger, "WARNING"):
                        if during == "sync":
                            await self.manager.sync([card.definition["id"]])
                        else:
                            await self.manager.close()
                    self.assertEqual(card.state, state)
                    updates = self.written("question.update")
                    self.assertEqual([(u["question"], u["state"]) for u in updates],
                                     [(card.definition["id"], state)])
                    self.assertNotIn("answer", updates[-1])
                    self.native.resolve_gateway_approval_card.assert_not_called()

    async def test_an_approval_asked_unread_whose_text_cannot_be_sent_is_logged_and_not_reported_sent(self):
        # The review's probe: after the queue cannot be read, or the observer cannot be
        # registered, the exact Deny is tried, then the text cannot be sent. Whether the
        # send raises or reports that it failed, nothing escapes, the failure is logged,
        # and Hermes is told the prompt was not delivered.
        def observer_raises(*args):
            raise RuntimeError("synthetic: the observer cannot be registered")
        setups = {"the queue cannot be read": lambda: self.unreadable(),
                  "the observer cannot be registered": lambda: setattr(
                      self.native, "observe_gateway_settle", Mock(side_effect=observer_raises))}
        failures = (ConnectionError("synthetic: the conversation cannot be written"),
                    types.SimpleNamespace(success=False, error="synthetic: the conversation cannot be written"))
        for name, setup in setups.items():
            for failure in failures:
                with self.subTest(name, failure=failure):
                    await self.asyncSetUp()
                    setup()
                    if isinstance(failure, Exception):
                        self.adapter.send.side_effect = failure
                    else:
                        self.adapter.send.return_value = failure
                    with self.assertLogs(questions.logger, "WARNING") as logs:
                        self.assertEqual(await self.manager.ask_approval(prompt()), (False, None))
                    self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                    self.assertEqual(self.adapter.send.await_count, 1)
                    self.assertTrue(any(r.levelname == "ERROR" and "request-1" in r.getMessage()
                                        and "could not be sent" in r.getMessage() for r in logs.records))
                    self.assertFalse(self.manager.cards)
                    self.assertFalse(self.written("question.ask"))

    async def test_an_approval_whose_queue_cannot_be_read_when_asked_goes_as_text_denied_by_its_request(self):
        def observer_raises(*args):
            raise RuntimeError("synthetic: the observer cannot be registered")
        # name: (setup, what Hermes's exact Deny returns, the text's last part)
        cases = {"the queue cannot be read, Hermes settles the Deny": (self.unreadable, 1, runtime_approvals.DENIED),
                 "the queue cannot be read, Hermes settles nothing": (self.unreadable, 0, runtime_approvals.WAITING),
                 "the observer cannot be registered": (
                     lambda: setattr(self.native, "observe_gateway_settle", Mock(side_effect=observer_raises)),
                     1, runtime_approvals.DENIED)}
        for name, (setup, settles, tail) in cases.items():
            with self.subTest(name):
                await self.asyncSetUp()
                setup()
                self.native.resolve_gateway_approval_card.side_effect = lambda *args, **kwargs: settles
                with self.assertLogs(questions.logger, "WARNING"):
                    self.assertEqual(await self.manager.ask_approval(prompt()), (True, None))
                self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                # One message: the command whole, then what became of it.
                self.assertEqual(len(self.sent()), 1)
                self.assertIn("Complete command:\n```\necho test\n```", self.sent()[0])
                self.assertTrue(self.sent()[0].endswith("\n\n" + tail))
                self.assertFalse(self.manager.cards)
                self.assertFalse(self.written("question.ask"))


class ShutdownKeepsWhatHermesReported(AuthorityFixture):
    """Review 1548: the channel stopping (`close`) never loses an outcome Hermes reported
    before the card's update was committed; where it cancels a card after a decision
    whose outcome is not known, it says so in the conversation and decides nothing again;
    and a bridge write that delivers nothing, as the adapter's does on `ConnectionError`,
    is logged like one that raises."""

    def fire(self, settled, reason):
        """Hermes calls the observer from its own waiting thread, and returns, while the
        event loop is held: no loop callback runs between that call and what follows."""
        thread = threading.Thread(target=settled, args=(reason,))
        thread.start()
        thread.join()

    async def uncertain(self, card, made_by=(runtime_approvals.APP,)):
        """Decisions Hermes's exact resolver raises on: the app's signed one, or the Deny
        the channel sends on its own for a refused one (`AUTOMATIC`)."""
        self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
        refuse = types.SimpleNamespace(check=lambda message, card: "synthetic: not signed")
        for by in made_by:
            checks = patch.object(self.manager, "decisions", refuse) if by == runtime_approvals.AUTOMATIC \
                else contextlib.nullcontext()
            with checks, self.assertLogs(questions.logger, "WARNING"):
                await self.manager.answer(self.answer(card, "once"))
        self.assertEqual(card.entry.uncertain_by, frozenset(made_by))

    def updates(self):
        return [(u["question"], u["state"], u.get("answer"), u.get("of")) for u in self.written("question.update")]

    async def test_a_report_made_before_close_is_the_outcome_close_commits(self):
        # The review's probe: Hermes invokes the registered observer, from its thread,
        # before the channel stops, and the event loop runs nothing in between. Whatever
        # the queue then shows (unreadable, the request gone, as Hermes removes it before
        # it calls observers, or still listed), the card closes with Hermes's outcome,
        # never `cancelled` in its place, and nothing is resolved or said.
        for report, state in (("resolved", "resolved"), ("timeout", "expired"), ("cancelled", "cancelled")):
            for queue in ("unreadable", "gone", "still listed"):
                for uncertain in (False, True):
                    with self.subTest(report, queue=queue, uncertain=uncertain):
                        await self.asyncSetUp()
                        card, settled = await self.observed_card()
                        if uncertain:
                            await self.uncertain(card)
                        calls = self.native.resolve_gateway_approval_card.call_count
                        if queue == "unreadable":
                            self.unreadable()
                        elif queue == "gone":
                            self.rows = []
                        self.fire(settled, report)
                        await self.manager.close()
                        self.assertEqual(card.state, state)
                        self.assertEqual(self.updates(), [(card.definition["id"], state, None, None)])
                        self.assertEqual(self.sent(), [])
                        self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)

    async def test_a_report_made_while_close_reads_the_queue_is_the_outcome_close_commits(self):
        # Hermes reports while the channel, stopping, reads its queue, and the read then
        # fails or finds the request gone: the outcome inferred from that read gives way to
        # the report, which reached the observer before the card's update was committed.
        for after in ("the read fails", "the request is gone"):
            with self.subTest(after):
                await self.asyncSetUp()
                card, settled = await self.observed_card()

                def reports(session):
                    self.fire(settled, "resolved")
                    if after == "the read fails":
                        raise RuntimeError("synthetic: the queue cannot be read")
                    return []
                self.native.list_gateway_approvals.side_effect = reports
                logs = self.assertLogs(questions.logger, "WARNING") if after == "the read fails" \
                    else contextlib.nullcontext()
                with logs:
                    await self.manager.close()
                self.assertEqual(card.state, "resolved")
                self.assertEqual(self.updates(), [(card.definition["id"], "resolved", None, None)])
                self.assertEqual(self.sent(), [])

    async def test_a_report_made_as_the_watcher_gives_up_on_an_unreadable_queue_is_the_outcome(self):
        # Past its grace the watcher closes an unreadable card as cancelled; a report of
        # Hermes's that reaches the observer during that last read wins, and no notice
        # says the outcome is unknown, although the app's decision was uncertain.
        card, settled = await self.observed_card()
        await self.uncertain(card)
        # The watcher's clock moves 10 seconds a read: its first failed read is at 10, and
        # the read at 40 is the first past the 30-second grace, during which Hermes reports.
        clock = [0.0]

        def read(session):
            clock[0] += 10.0
            if clock[0] == 10.0 + runtime_approvals.UNREADABLE_GRACE_SECONDS:
                self.fire(settled, "resolved")
            raise RuntimeError("synthetic: the queue cannot be read")
        with patch.object(questions, "time", types.SimpleNamespace(monotonic=lambda: clock[0])), \
                self.assertLogs(questions.logger, "WARNING") as logs:
            self.native.list_gateway_approvals.side_effect = read
            await self.closed(card)
            await asyncio.sleep(0.1)
        # The watcher's own closing path ran: past the grace, on a failed read.
        self.assertTrue(any(r.levelname == "ERROR" and "its card is closed" in r.getMessage() for r in logs.records))
        self.assertEqual(card.state, "resolved")
        self.assertFalse(card.entry.unreported)
        self.assertEqual(self.updates(), [(card.definition["id"], "resolved", None, None)])
        self.assertEqual(self.sent(), [])

    async def test_reports_racing_close_from_hermes_threads_are_kept_or_logged_as_late(self):
        # Hermes's threads report while the channel stops. Every report is recorded; a card
        # is cancelled only where its report came after its update was committed, which is
        # then logged as late, and every card's update says what the card says.
        switch = sys.getswitchinterval()
        sys.setswitchinterval(1e-6)
        self.addCleanup(sys.setswitchinterval, switch)
        late = []
        handler = logging.Handler()
        handler.emit = lambda record: late.append(record.getMessage())
        runtime_approvals.logger.addHandler(handler)
        self.addCleanup(runtime_approvals.logger.removeHandler, handler)
        level = runtime_approvals.logger.level
        runtime_approvals.logger.setLevel(logging.INFO)
        self.addCleanup(runtime_approvals.logger.setLevel, level)
        outcomes = collections.Counter()
        for _ in range(25):
            await self.asyncSetUp()
            late.clear()
            ids = [f"request-{i}" for i in range(6)]
            self.rows = [{**SNAPSHOT, "request_id": request} for request in ids]

            def listed(session):
                time.sleep(0)  # gives Hermes's threads the interpreter mid-read
                return [dict(row) for row in self.rows]
            self.native.list_gateway_approvals.side_effect = listed
            observers = {}
            self.native.observe_gateway_settle = Mock(
                side_effect=lambda session, request, settled: observers.__setitem__(request, settled) or True)
            cards = [await self.card(request) for request in ids]
            start = threading.Barrier(len(ids) + 1)

            def hermes(request):
                start.wait()
                observers[request]("resolved")
            threads = [threading.Thread(target=hermes, args=(request,)) for request in ids]
            for thread in threads:
                thread.start()
            start.wait()
            await self.manager.close()
            for thread in threads:
                thread.join()
            for card in cards:
                self.assertEqual(card.entry.reason, "resolved")
                self.assertEqual(card.state, "cancelled" if card.entry.unreported else "resolved")
                outcomes[card.state] += 1
            cancelled = sum(card.state == "cancelled" for card in cards)
            self.assertEqual(len([text for text in late if "after its card closed" in text]), cancelled)
            self.assertEqual({u[0]: u[1] for u in self.updates()}, {c.definition["id"]: c.state for c in cards})
            self.native.resolve_gateway_approval_card.assert_not_called()
        self.assertEqual(sum(outcomes.values()), 25 * 6)

    async def test_close_after_a_decision_whose_outcome_is_not_known_says_so_and_decides_nothing_again(self):
        # The review's probe: the resolver raised on a decision, then the channel stops
        # with no report of Hermes's. The card is cancelled, and the conversation reads,
        # as from the watcher, that whether Hermes took it is not known, naming whose
        # decision it was and that the channel stopped. Nothing is sent to Hermes's
        # resolver again. A notice that cannot be sent is logged, and close goes on.
        app, automatic = runtime_approvals.APP, runtime_approvals.AUTOMATIC
        cases = {"the app's decision": ((app,), runtime_approvals.UNKNOWN_STOPPED),
                 "the channel's own Deny": ((automatic,), runtime_approvals.UNKNOWN_STOPPED_AUTOMATIC),
                 "both": ((app, automatic), runtime_approvals.UNKNOWN_STOPPED_BOTH)}
        failures = {"sent": types.SimpleNamespace(success=True),
                    "reported unsent": types.SimpleNamespace(success=False, error="synthetic"),
                    "raised": ConnectionError("synthetic: the conversation cannot be written")}
        for queue in ("unreadable", "still listed"):
            for name, (made_by, notice) in cases.items():
                for sent, failure in failures.items():
                    with self.subTest(name, queue=queue, sent=sent):
                        await self.asyncSetUp()
                        card = await self.card()
                        watchers = list(self.manager.tasks)
                        await self.uncertain(card, made_by)
                        calls = self.native.resolve_gateway_approval_card.call_count
                        if queue == "unreadable":
                            self.unreadable()
                        if isinstance(failure, Exception):
                            self.adapter.send.side_effect = failure
                        else:
                            self.adapter.send.return_value = failure
                        logged = queue == "unreadable" or sent != "sent"
                        with (self.assertLogs(questions.logger, "WARNING") if logged
                              else contextlib.nullcontext()) as logs:
                            await self.manager.close()
                        self.assertTrue(all(task.done() for task in watchers))
                        self.assertEqual(card.state, "cancelled")
                        self.assertEqual(self.updates(), [(card.definition["id"], "cancelled", None, None)])
                        self.assertEqual([c.args[1] for c in self.adapter.send.await_args_list], [notice])
                        self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)
                        if sent != "sent":
                            self.assertTrue(any(r.levelname == "ERROR" and "could not be sent" in r.getMessage()
                                                for r in logs.records))

    async def watcher_closing(self, made_by=(runtime_approvals.APP,)):
        """A card its watcher closes cancelled, its queue unreadable past the grace after
        decisions made `made_by` whose outcome is not known, the watcher held inside the
        write of the card's update to the bridge, before any notice: the card, its
        watchers, the held update, and the event that lets the write return."""
        card = await self.card()
        watchers = list(self.manager.tasks)
        self.assertTrue(watchers)
        await self.uncertain(card, made_by)
        entered, release, held = asyncio.Event(), asyncio.Event(), []
        # Run before the manager's own `close` (cleanups run last first): a failing test
        # never leaves that close waiting on a held write.
        self.addCleanup(release.set)

        async def write(message):
            if message["type"] == "question.update":
                held.append(message)
                entered.set()
                await release.wait()
            return True
        self.adapter._write.side_effect = write
        grace = patch.object(runtime_approvals, "UNREADABLE_GRACE_SECONDS", 0.2)
        grace.start()
        self.addCleanup(grace.stop)
        self.unreadable()
        with self.assertLogs(questions.logger, "WARNING"):
            await asyncio.wait_for(entered.wait(), 3.0)
        self.assertEqual(card.state, "cancelled")
        self.assertTrue(card.entry.unreported)
        self.assertEqual(self.sent(), [])
        self.assertFalse(any(task.done() for task in watchers))
        return card, watchers, held, release

    async def test_close_while_the_watcher_delivers_the_update_still_sends_the_unknown_notice_once(self):
        # Review 1634's probe: the watcher closes an uncertain card cancelled and yields
        # inside the write of its update, before its notice. The channel then stops: it
        # skips the closed card, and cancels the watcher. The conversation is still told,
        # once, why the card closed (Hermes could not be read, as the watcher would say),
        # naming whose decision it was; nothing is decided again; the update stays in the
        # outbox. A card the bridge acknowledged, and so released, meanwhile is told too.
        cases = {"the app's decision": ((runtime_approvals.APP,), runtime_approvals.UNKNOWN_CLOSED),
                 "the channel's own Deny": ((runtime_approvals.AUTOMATIC,),
                                            runtime_approvals.UNKNOWN_CLOSED_AUTOMATIC),
                 "both": ((runtime_approvals.APP, runtime_approvals.AUTOMATIC), runtime_approvals.UNKNOWN_CLOSED_BOTH)}
        for name, (made_by, notice) in cases.items():
            for acknowledged in (False, True):
                with self.subTest(name, acknowledged=acknowledged):
                    await self.asyncSetUp()
                    card, watchers, held, _ = await self.watcher_closing(made_by)
                    calls = self.native.resolve_gateway_approval_card.call_count
                    if acknowledged:
                        self.manager.acknowledge(held[0]["id"])
                        self.assertNotIn(card.definition["id"], self.manager.cards)
                    await self.manager.close()
                    self.assertTrue(all(task.done() for task in watchers))
                    self.assertEqual(card.state, "cancelled")
                    self.assertEqual(self.sent(), [notice])
                    self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)
                    self.assertEqual([(m["question"], m["state"]) for m in held], [(card.definition["id"], "cancelled")])
                    kept = [m for m in self.adapter._outbox.pending() if m["type"] == "question.update"]
                    self.assertEqual([(m["question"], m["state"]) for m in kept], [(card.definition["id"], "cancelled")])
                    self.assertEqual(self.manager.untold, {})

    async def test_a_watcher_that_resumes_while_close_sends_the_notice_sends_none_again(self):
        # The channel, stopping, sends the notice the held watcher owed; its write then
        # returns while that send is under way, and the watcher goes on before close
        # cancels it. The notice was taken by close: the watcher sends none.
        card, watchers, _, release = await self.watcher_closing()
        sending, finish = asyncio.Event(), asyncio.Event()
        self.addCleanup(finish.set)

        async def send(conversation, text):
            sending.set()
            await finish.wait()
            return types.SimpleNamespace(success=True)
        self.adapter.send.side_effect = send
        closing = asyncio.create_task(self.manager.close())
        await asyncio.wait_for(sending.wait(), 3.0)
        release.set()
        await asyncio.wait_for(asyncio.gather(*watchers), 3.0)
        finish.set()
        await asyncio.wait_for(closing, 3.0)
        self.assertEqual(self.sent(), [runtime_approvals.UNKNOWN_CLOSED])
        self.assertEqual(self.native.resolve_gateway_approval_card.call_count, 1)

    async def test_close_awaits_a_notice_the_watcher_started_instead_of_cutting_it_off(self):
        # The watcher closed the card and is sending its notice when the channel stops:
        # cancelling the watcher does not cancel that send, which close awaits. It is
        # sent once, the watcher's, never again by close.
        card, watchers, _, release = await self.watcher_closing()
        sending, finish, finished = asyncio.Event(), asyncio.Event(), []
        self.addCleanup(finish.set)

        async def send(conversation, text):
            sending.set()
            await finish.wait()
            finished.append(text)
            return types.SimpleNamespace(success=True)
        self.adapter.send.side_effect = send
        release.set()
        await asyncio.wait_for(sending.wait(), 3.0)
        closing = asyncio.create_task(self.manager.close())
        await asyncio.wait_for(asyncio.wait(watchers), 3.0)
        self.assertTrue(all(task.cancelled() for task in watchers))
        self.assertFalse(closing.done())
        self.assertEqual(finished, [])
        finish.set()
        await asyncio.wait_for(closing, 3.0)
        self.assertEqual(finished, [runtime_approvals.UNKNOWN_CLOSED])
        self.assertEqual(self.sent(), [runtime_approvals.UNKNOWN_CLOSED])
        self.assertEqual(self.native.resolve_gateway_approval_card.call_count, 1)

    async def test_close_without_an_uncertain_decision_says_nothing(self):
        for queue in ("unreadable", "still listed"):
            with self.subTest(queue=queue):
                await self.asyncSetUp()
                card = await self.card()
                if queue == "unreadable":
                    self.unreadable()
                with (self.assertLogs(questions.logger, "WARNING") if queue == "unreadable"
                      else contextlib.nullcontext()):
                    await self.manager.close()
                self.assertEqual(card.state, "cancelled")
                self.assertEqual(self.sent(), [])

    async def test_a_notice_whose_send_saved_nothing_is_sent_by_the_next_close_once(self):
        # Private review 2021, finding 3: the notice was taken from `untold` before its send,
        # and a send that saved nothing (an outbox full) lost it. Now it stays owed: not sent
        # again by the same close, sent by the next one, then never again. A send that raised
        # may have saved it: it is not sent again.
        for failure in ("saved nothing", "raised"):
            with self.subTest(failure):
                await self.asyncSetUp()
                card = await self.card()
                await self.uncertain(card)
                calls = self.native.resolve_gateway_approval_card.call_count
                if failure == "raised":
                    self.adapter.send.side_effect = ConnectionError("synthetic: the conversation cannot be written")
                else:
                    self.adapter.send.return_value = types.SimpleNamespace(
                        success=False, error="synthetic: too many messages waiting for the bridge")
                with self.assertLogs(questions.logger, "ERROR") as logs:
                    await self.manager.close()
                self.assertTrue(any("could not be sent" in r.getMessage() for r in logs.records))
                self.assertEqual(self.sent(), [runtime_approvals.UNKNOWN_STOPPED])
                self.assertEqual(card.definition["id"] in self.manager.untold, failure == "saved nothing")
                self.adapter.send.side_effect = None
                self.adapter.send.return_value = types.SimpleNamespace(success=True)
                await self.manager.close()
                await self.manager.close()
                expected = 2 if failure == "saved nothing" else 1
                self.assertEqual(self.sent(), [runtime_approvals.UNKNOWN_STOPPED] * expected)
                self.assertEqual(self.manager.untold, {})
                self.assertEqual(self.updates(), [(card.definition["id"], "cancelled", None, None)])
                self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)

    async def test_a_notice_owed_is_sent_at_the_next_connection(self):
        # A notice whose send saved nothing, the channel still running, goes out at the
        # bridge's next hello (`resend_owed`), once, without a stop.
        card = await self.card()
        await self.uncertain(card)
        self.adapter.send.return_value = types.SimpleNamespace(success=False, error="synthetic: outbox full")
        with patch.object(runtime_approvals, "UNREADABLE_GRACE_SECONDS", 0.2), \
                self.assertLogs(questions.logger, "WARNING"):
            self.unreadable()
            await self.closed(card)
            for _ in range(40):
                if card.definition["id"] in self.manager.untold and not self.manager.notices:
                    break
                await asyncio.sleep(0.05)
        self.assertEqual(card.state, "cancelled")
        self.assertIn(card.definition["id"], self.manager.untold)
        self.adapter.send.return_value = types.SimpleNamespace(success=True)
        self.manager.resend_owed()
        self.manager.resend_owed()
        while self.manager.notices:
            await asyncio.sleep(0.01)
        self.assertEqual(self.sent(), [runtime_approvals.UNKNOWN_CLOSED] * 2)
        self.assertEqual(self.manager.untold, {})

    async def test_an_ask_written_as_the_channel_stops_is_closed_and_left_unwatched(self):
        # An approval whose ask is being written as the channel begins to stop is among
        # the cards the stop closes, and gets no watcher once its write returns: one
        # started after the stop stopped the others would outlive it, here retrying, with
        # the outbox full, an update the stop could not save. That update is logged and
        # saved at the next connection.
        entered, release = asyncio.Event(), asyncio.Event()
        self.addCleanup(release.set)

        async def write(message):
            if message["type"] == "question.ask":
                entered.set()
                await release.wait()
            return True
        self.adapter._write.side_effect = write
        asking = asyncio.create_task(self.card())
        await asyncio.wait_for(entered.wait(), 3.0)
        (card,) = self.manager.cards.values()
        full = {"value": True}
        put = self.manager.outbox.put
        with patch.object(self.manager.outbox, "put",
                          side_effect=lambda m, **flags: False if full["value"] else put(m, **flags)), \
                self.assertLogs(questions.logger, "ERROR") as logs:
            closing = asyncio.create_task(self.manager.close())
            for _ in range(20):
                await asyncio.sleep(0)
            self.assertEqual(card.state, "cancelled")
            release.set()
            self.assertIs(await asyncio.wait_for(asking, 3.0), card)
            await asyncio.wait_for(closing, 3.0)
            await asyncio.sleep(0.4)
            self.assertEqual(self.manager.tasks, set())
            self.assertFalse(card.queued)
            full["value"] = False
            self.manager.prepare_replay()
        self.assertTrue(any("could not be saved as the channel stopped" in r.getMessage() for r in logs.records))
        self.assertTrue(card.queued)
        kept = [m for m in self.adapter._outbox.pending() if m["type"] == "question.update"]
        self.assertEqual([(m["question"], m["state"]) for m in kept], [(card.definition["id"], "cancelled")])
        self.native.resolve_gateway_approval_card.assert_not_called()

    def test_the_stopped_notice_names_whose_decision_it_was_and_that_the_channel_stopped(self):
        app, automatic = runtime_approvals.APP, runtime_approvals.AUTOMATIC
        self.assertEqual(runtime_approvals.unknown_closed(frozenset({app}), stopped=True),
                         runtime_approvals.UNKNOWN_STOPPED)
        self.assertEqual(runtime_approvals.unknown_closed(frozenset({automatic}), stopped=True),
                         runtime_approvals.UNKNOWN_STOPPED_AUTOMATIC)
        self.assertEqual(runtime_approvals.unknown_closed(frozenset({app, automatic}), stopped=True),
                         runtime_approvals.UNKNOWN_STOPPED_BOTH)
        for name in ("UNKNOWN_STOPPED", "UNKNOWN_STOPPED_AUTOMATIC", "UNKNOWN_STOPPED_BOTH"):
            text = getattr(runtime_approvals, name)
            # Private review 2021: said of the card's close, so still true where the stop
            # is then cancelled and the notice goes out on the channel still running.
            self.assertIn("closed because the agent's channel was stopping", text)
            self.assertNotIn("channel stopped", text)
            self.assertNotIn("could not be read", text)
        self.assertNotIn("from the app", runtime_approvals.UNKNOWN_STOPPED_AUTOMATIC)
        self.assertIn("on its own", runtime_approvals.UNKNOWN_STOPPED_BOTH)
        self.assertIn("from the app", runtime_approvals.UNKNOWN_STOPPED_BOTH)

    async def test_a_bridge_write_that_delivers_nothing_is_logged_and_the_update_kept(self):
        # The adapter's write returns False, without raising, where no bridge is connected
        # or its connection fails (`ConnectionError`). The watcher, and the channel
        # stopping, log that as they log a write that raises; the update stays in the
        # outbox for the next connection, and the notice is still sent.
        for during, notice in (("watcher", runtime_approvals.UNKNOWN_CLOSED),
                               ("close", runtime_approvals.UNKNOWN_STOPPED)):
            with self.subTest(during):
                await self.asyncSetUp()
                card = await self.card()
                await self.uncertain(card)
                self.adapter._write.return_value = False
                with patch.object(runtime_approvals, "UNREADABLE_GRACE_SECONDS", 0.3), \
                        self.assertLogs(questions.logger, "WARNING") as logs:
                    self.unreadable()
                    if during == "watcher":
                        await self.closed(card)
                        await asyncio.sleep(0.1)  # the notice follows the update
                    else:
                        await self.manager.close()
                self.assertEqual(card.state, "cancelled")
                undelivered = [r for r in logs.records if r.levelname == "WARNING"
                               and "could not be delivered to the bridge" in r.getMessage()
                               and card.definition["id"] in r.getMessage()]
                self.assertEqual(len(undelivered), 1)
                kept = [m for m in self.adapter._outbox.pending() if m["type"] == "question.update"]
                self.assertEqual([(m["question"], m["state"]) for m in kept], [(card.definition["id"], "cancelled")])
                self.assertEqual(self.sent(), [notice])

    async def test_a_watcher_retry_whose_write_delivers_nothing_is_logged(self):
        # The update could not be saved at first; once saved, the write delivers nothing.
        card = await self.card()
        self.adapter._write.return_value = False
        saves = iter([False])
        put = self.manager.outbox.put
        with patch.object(self.manager.outbox, "put", side_effect=lambda m, **flags: next(saves, True) and put(m, **flags)), \
                self.assertLogs(questions.logger, "WARNING") as logs:
            self.rows = []
            with patch.object(runtime_approvals, "MISSING_GRACE_SECONDS", 0.0):
                await self.closed(card)
                for _ in range(40):
                    if card.queued:
                        break
                    await asyncio.sleep(0.05)
                await asyncio.sleep(0.05)
        self.assertTrue(card.queued)
        self.assertEqual(card.state, "expired")
        self.assertTrue(any("could not be delivered to the bridge" in r.getMessage() for r in logs.records))


class StallingBridge:
    """A bridge connection that takes every write and reads none of those `stalls`
    names until `reading` is set: their drain waits, as `StreamWriter.drain` waits on a
    peer that stops reading. `held` lists, in order, the frames a drain waited on."""

    def __init__(self, stalls):
        self.stalls = stalls
        self.frames, self.held = [], []
        self.reading, self.stalled = asyncio.Event(), asyncio.Event()
        self.closed = False

    def write(self, data):
        self.frames.append(json.loads(data))

    async def drain(self):
        frame = self.frames[-1]
        if self.stalls(frame) and not self.reading.is_set():
            self.held.append(frame)
            self.stalled.set()
            await self.reading.wait()

    def close(self):
        self.closed = True

    def of(self, kind):
        return [frame for frame in self.frames if frame["type"] == kind]


class QuestionStoreBridge(StallingBridge):
    """A bridge that reads every write and answers question messages as the bridge does
    (`src/bridge/questions.rs`, `question_update` and `acknowledge_question`): an ask is
    stored and acknowledged; an update of a question it stores settles it once (a later
    terminal update keeps the first) and is acknowledged; an update of a question it does
    not know is answered `not_found` and acknowledged all the same, so that outcome is
    gone. Its replies wait in `replies` until `answer` hands them to the adapter, as the
    bridge's own lines would reach it."""

    def __init__(self):
        super().__init__(lambda frame: False)
        self.questions, self.replies = {}, []

    def write(self, data):
        super().write(data)
        frame = self.frames[-1]
        if frame["type"] == "question.ask":
            self.questions.setdefault(frame["question"]["id"], "pending")
        elif frame["type"] == "question.update":
            if frame["question"] not in self.questions:
                self.replies.append(protocol.error("not_found", "Unknown question.", frame["id"]))
            elif self.questions[frame["question"]] == "pending":
                self.questions[frame["question"]] = frame["state"]
        else:
            return
        self.replies.append(protocol.ack(frame["id"]))

    async def answer(self, adapter):
        while self.replies:
            await adapter._on_line(protocol.encode_line(self.replies.pop(0)))


class StoppingAdapterFixture(AuthorityFixture):
    """The adapter's own `_write`, `send` and `disconnect` (`stopping_adapter`), with no
    tests of its own."""

    async def asyncSetUp(self):
        await super().asyncSetUp()
        modules = patch.dict(sys.modules, adapter_modules())
        modules.start()
        self.addCleanup(modules.stop)
        sys.modules.pop("enclos.adapter", None)
        self.addCleanup(sys.modules.pop, "enclos.adapter", None)
        self.adapter_module = importlib.import_module("enclos.adapter")
        # Hermes's translations, which the real `send` asks to tell a heartbeat or a
        # notice of Hermes's from other text. Hermes's own `t` reads its settings for the
        # language, a read about translation, not about who may answer: a stand-in with
        # no text for any key answers here, asked afresh (protocol's starts are read
        # again), so `AuthorityFixture`'s check that the channel reads no settings holds
        # whether or not a real Hermes is importable, has its language cached, or an
        # earlier test filled those starts.
        self.translated = []
        i18n = types.ModuleType("agent.i18n")
        i18n.t = lambda key, lang=None, **values: self.translated.append(key) or key
        agent = types.ModuleType("agent")
        agent.i18n = i18n
        for stand_in in (patch.dict(sys.modules, {"agent": agent, "agent.i18n": i18n}),
                         patch.object(protocol, "_notice_starts", None),
                         patch.object(protocol, "_heartbeat_starts", None)):
            stand_in.start()
            self.addCleanup(stand_in.stop)

    def stopping_adapter(self, bridge, stop_seconds):
        """The adapter with its real write lock, `_write`, `send` and `disconnect`, and a
        real questions channel writing and sending through them; what stopping touches
        besides are stand-ins."""
        adapter = self.adapter_module.EnclosAdapter.__new__(self.adapter_module.EnclosAdapter)
        adapter.name = "enclos"
        adapter.STOP_DRAIN_SECONDS = stop_seconds
        adapter._lock, adapter._drains, adapter._drain_deadline = asyncio.Lock(), set(), None
        adapter._outbox = self.adapter._outbox
        adapter._bridge, adapter._bridge_task_events = bridge, False
        adapter._suggested_replies, adapter._last_in, adapter._pings = {}, {}, None
        adapter._check_title_soon = lambda chat_id: None
        adapter._incoming_cleanup = adapter._incoming_cleanup_pass = None
        adapter._interrupts = Mock()
        adapter._answers = {}
        adapter._reporter = types.SimpleNamespace(stop=AsyncMock(), start=Mock(), acknowledged=Mock(), refused=Mock())
        adapter._held = types.SimpleNamespace(close=AsyncMock(), refused=Mock(), acknowledged=Mock())
        adapter._mark_disconnected = Mock()
        adapter._server, adapter._path = None, None
        adapter._questions = self.manager = questions.Manager(
            adapter._outbox, adapter._write, adapter.send, approvals_native=lambda: self.native,
            decisions=self.decisions, approval_extra=self.extra)
        self.manager.bridge_runtime_supports = True
        # Run first (cleanups run last first): a failing test never leaves its
        # channel's close waiting on a held drain.
        self.addAsyncCleanup(self.manager.close)
        self.addCleanup(bridge.reading.set)
        return adapter


class AdapterStopsPastAStalledBridge(StoppingAdapterFixture):
    """Review 1701: the adapter's own `_write`, `send` and `disconnect`, one write lock
    shared by the watcher's update, the notice and the channel's stopping, over a bridge
    connection that stops reading. Stopping is bounded once the update and the notice
    are in the outbox: each is written once, the notice is sent once, nothing is decided
    again, and the outbox keeps both for the next connection."""

    async def test_disconnect_without_a_socket_path_still_closes_the_bridge(self):
        bridge = StallingBridge(lambda frame: False)
        adapter = self.stopping_adapter(bridge, 0.0)
        self.assertIsNone(adapter._path)

        await self.assert_stops(adapter, bridge)

        self.assertTrue(bridge.closed)
        self.assertIsNone(adapter._bridge)
        adapter._mark_disconnected.assert_called_once()

    async def watcher_held(self, stalls, stop_seconds=0.0):
        """A card whose app decision Hermes's resolver raised on, then whose queue stays
        unreadable past its grace: its watcher closes it cancelled and owes its notice,
        and the first write the bridge does not read (`stalls`) holds the write lock."""
        bridge = StallingBridge(stalls)
        bridge.reading.set()
        adapter = self.stopping_adapter(bridge, stop_seconds)
        card = await self.card()
        watchers = list(self.manager.tasks)
        self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(self.answer(card, "once"))
        self.assertEqual(card.entry.uncertain_by, frozenset({runtime_approvals.APP}))
        calls = self.native.resolve_gateway_approval_card.call_count
        bridge.reading.clear()
        grace = patch.object(runtime_approvals, "UNREADABLE_GRACE_SECONDS", 0.2)
        grace.start()
        self.addCleanup(grace.stop)
        self.unreadable()
        with self.assertLogs(questions.logger, "WARNING"):
            await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        self.assertEqual(card.state, "cancelled")
        self.assertTrue(adapter._lock.locked())
        self.assertFalse(any(task.done() for task in watchers))
        return adapter, bridge, card, watchers, calls

    async def assert_stops(self, adapter, bridge):
        """`disconnect` ends with the bridge still not reading. Where it does not, the
        bridge reads again so the held writes, and the test, end: a regression fails,
        never hangs (`wait_for` would wait on the cancelled stop, which waits on them)."""
        stopping = asyncio.create_task(adapter.disconnect())
        await asyncio.wait({stopping}, timeout=3.0)
        if not stopping.done():
            bridge.reading.set()
            await asyncio.wait({stopping}, timeout=3.0)
            self.fail("Stopping did not end while the bridge stopped reading")
        stopping.result()

    def assert_once_and_kept(self, adapter, bridge, card, calls):
        """The update and the notice each written once, the notice sent once, nothing
        decided again, and both kept in the outbox for the next connection."""
        question = card.definition["id"]
        self.assertEqual([(u["question"], u["state"]) for u in bridge.of("question.update")],
                         [(question, "cancelled")])
        notices = [m for m in bridge.of("message.out") if m["text"] == runtime_approvals.UNKNOWN_CLOSED]
        self.assertEqual(len(notices), 1)
        self.assertEqual(len(bridge.of("message.out")), 1)
        self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)
        kept = adapter._outbox.pending()
        self.assertEqual([(m["question"], m["state"]) for m in kept if m["type"] == "question.update"],
                         [(question, "cancelled")])
        self.assertEqual([m["id"] for m in kept if m["type"] == "message.out"], [notices[0]["id"]])
        self.assertEqual(self.manager.untold, {})
        self.assertEqual(self.manager.notices, set())

    async def test_stopping_while_the_watcher_update_is_held_owes_the_notice_and_still_ends(self):
        # The review's first probe: the bridge stops reading at the watcher's update,
        # which holds the write lock; stopping takes the owed notice, whose write waits
        # on that lock. Before, stopping never ended while the drain waited.
        adapter, bridge, card, watchers, calls = await self.watcher_held(
            lambda frame: frame["type"] in ("question.update", "message.out"))
        self.assertEqual([frame["type"] for frame in bridge.held], ["question.update"])
        self.assertIn(card.definition["id"], self.manager.untold)
        with self.assertLogs(self.adapter_module.logger, "WARNING") as logs:
            await self.assert_stops(adapter, bridge)
        self.assertTrue(bridge.closed)
        self.assertFalse(bridge.reading.is_set())
        self.assertTrue(all(task.done() for task in watchers))
        self.assertEqual([frame["type"] for frame in bridge.held], ["question.update", "message.out"])
        given_up = [r.getMessage() for r in logs.records if "the write was given up" in r.getMessage()]
        self.assertEqual(len(given_up), 2)
        self.assert_once_and_kept(adapter, bridge, card, calls)
        # The notice went through the real `send`, whose heartbeat and notice checks
        # asked the translation stand-in, never a Hermes that reads its settings.
        self.assertIn(protocol.HEARTBEAT_KEY, self.translated)

    async def test_stopping_while_the_watcher_notice_is_held_still_ends(self):
        # The review's second probe: the bridge read the update and stops reading at the
        # notice the watcher started, which close awaits rather than cut off. Before,
        # stopping waited on that notice for as long as the drain waited.
        adapter, bridge, card, watchers, calls = await self.watcher_held(
            lambda frame: frame["type"] == "message.out")
        self.assertEqual([frame["type"] for frame in bridge.held], ["message.out"])
        self.assertEqual(self.manager.untold, {})
        self.assertEqual(len(self.manager.notices), 1)
        with self.assertLogs(self.adapter_module.logger, "WARNING") as logs:
            await self.assert_stops(adapter, bridge)
        self.assertTrue(bridge.closed)
        self.assertFalse(bridge.reading.is_set())
        self.assertTrue(all(task.done() for task in watchers))
        given_up = [r.getMessage() for r in logs.records if "the write was given up" in r.getMessage()]
        self.assertEqual(len(given_up), 1)
        self.assert_once_and_kept(adapter, bridge, card, calls)

    async def test_a_bridge_that_reads_again_within_the_bound_is_not_cut_off(self):
        # The bound is a ceiling, not a cut: a bridge that reads again before it ends
        # gets both writes, none given up, and stopping ends once it has.
        adapter, bridge, card, watchers, calls = await self.watcher_held(
            lambda frame: frame["type"] in ("question.update", "message.out"), stop_seconds=60.0)
        closing = asyncio.create_task(adapter.disconnect())
        for _ in range(20):
            await asyncio.sleep(0)
        self.assertFalse(closing.done())
        self.assertFalse(bridge.closed)
        with self.assertNoLogs(self.adapter_module.logger, "WARNING"):
            bridge.reading.set()
            await asyncio.wait_for(closing, 3.0)
        self.assertTrue(bridge.closed)
        self.assertTrue(all(task.done() for task in watchers))
        self.assert_once_and_kept(adapter, bridge, card, calls)

    async def test_a_write_while_the_channel_runs_waits_for_the_bridge_without_limit(self):
        # No bound before stopping: a write waits for as long as the bridge takes.
        bridge = StallingBridge(lambda frame: True)
        adapter = self.stopping_adapter(bridge, 0.0)
        writing = asyncio.create_task(adapter._write(protocol.ack("m-1")))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        for _ in range(20):
            await asyncio.sleep(0)
        self.assertFalse(writing.done())
        bridge.reading.set()
        self.assertIs(await asyncio.wait_for(writing, 3.0), True)
        self.assertEqual(adapter._drains, set())

    async def test_every_write_is_bounded_at_the_loop_time_stopping_set(self):
        # `_drain_deadline` is a time on the loop's clock, not a delay: a write waiting
        # when the channel stops is rescheduled to it, and one begun after the channel
        # stopped waits until that same time, never that many seconds from its start.
        # Stopping is held before the questions channel closes, with the bridge still
        # connected, where the watchers' updates and the notices are written.
        bridge = StallingBridge(lambda frame: True)
        adapter = self.stopping_adapter(bridge, 60.0)
        stopping, resume = asyncio.Event(), asyncio.Event()
        self.addCleanup(resume.set)

        async def stop():
            stopping.set()
            await resume.wait()
        adapter._reporter.stop.side_effect = stop
        loop = asyncio.get_running_loop()
        under_way = asyncio.create_task(adapter._write(protocol.ack("m-1")))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        (bound,) = adapter._drains
        self.assertIsNone(bound.when())
        before = loop.time()
        closing = asyncio.create_task(adapter.disconnect())
        await asyncio.wait_for(stopping.wait(), 3.0)
        deadline = adapter._drain_deadline
        self.assertTrue(before + 60.0 <= deadline <= loop.time() + 60.0)
        self.assertEqual(bound.when(), deadline)
        # The bridge reads that write, then stops reading again before the next.
        bridge.stalled.clear()
        bridge.reading.set()
        self.assertIs(await asyncio.wait_for(under_way, 3.0), True)
        bridge.reading.clear()
        begun_after = asyncio.create_task(adapter._write(protocol.ack("m-2")))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        (bound,) = adapter._drains
        self.assertEqual(bound.when(), deadline)
        bridge.reading.set()
        self.assertIs(await asyncio.wait_for(begun_after, 3.0), True)
        resume.set()
        await asyncio.wait_for(closing, 3.0)
        self.assertTrue(bridge.closed)
        self.assertEqual(adapter._drains, set())
        self.assertEqual([frame["of"] for frame in bridge.held], ["m-1", "m-2"])

    def held_at_reporter(self, adapter):
        """Holds `disconnect` at the reporter's stop, before it closes the bridge, until
        `resume` is set; `stopping` is set each time a stop gets there."""
        stopping, resume = asyncio.Event(), asyncio.Event()
        self.addCleanup(resume.set)

        async def stop():
            stopping.set()
            await resume.wait()
        adapter._reporter.stop.side_effect = stop
        return stopping, resume

    async def assert_waits_without_bound(self, adapter, bridge, message_id):
        """A write the bridge does not read waits for it as while the channel runs, never
        given up, and is written once the bridge reads."""
        bridge.reading.clear()
        bridge.stalled.clear()
        with self.assertNoLogs(self.adapter_module.logger, "WARNING"):
            writing = asyncio.create_task(adapter._write(protocol.ack(message_id)))
            await asyncio.wait_for(bridge.stalled.wait(), 3.0)
            (bound,) = adapter._drains
            self.assertIsNone(bound.when())
            for _ in range(20):
                await asyncio.sleep(0)
            self.assertFalse(writing.done())
            bridge.reading.set()
            self.assertIs(await asyncio.wait_for(writing, 3.0), True)
        self.assertEqual(adapter._drains, set())

    async def test_a_stop_cancelled_before_it_closes_the_bridge_lifts_its_bound(self):
        # Review: `disconnect` set the bound and, cancelled while it awaited the
        # reporter's stop, left it on the bridge still connected: past that time each
        # write was given up at its first wait, and one the outbox keeps stayed there
        # until another connection. Here the bound is already past when the stop is
        # cancelled: the write under way is given up once, as stopping bounds it; one
        # begun after the cancel waits for the bridge as while the channel runs.
        bridge = StallingBridge(lambda frame: True)
        adapter = self.stopping_adapter(bridge, 0.0)
        stopping, _ = self.held_at_reporter(adapter)
        under_way = asyncio.create_task(adapter._write(protocol.ack("m-1")))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        with self.assertLogs(self.adapter_module.logger, "WARNING") as logs:
            closing = asyncio.create_task(adapter.disconnect())
            await asyncio.wait_for(stopping.wait(), 3.0)
            self.assertIs(await asyncio.wait_for(under_way, 3.0), False)
        self.assertEqual(len([r for r in logs.records if "the write was given up" in r.getMessage()]), 1)
        closing.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await closing
        self.assertIsNone(adapter._drain_deadline)
        self.assertEqual(adapter._stops, 0)
        self.assertIs(adapter._bridge, bridge)
        self.assertFalse(bridge.closed)
        adapter._mark_disconnected.assert_not_called()
        await self.assert_waits_without_bound(adapter, bridge, "m-2")
        self.assertEqual([frame["of"] for frame in bridge.held], ["m-1", "m-2"])

    async def test_a_stop_cancelled_lifts_the_bound_of_a_write_under_way(self):
        # A write already waiting when the stop began, its wait bounded by it, waits
        # without a bound again once the stop is cancelled.
        bridge = StallingBridge(lambda frame: True)
        adapter = self.stopping_adapter(bridge, 60.0)
        stopping, _ = self.held_at_reporter(adapter)
        under_way = asyncio.create_task(adapter._write(protocol.ack("m-1")))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        (bound,) = adapter._drains
        closing = asyncio.create_task(adapter.disconnect())
        await asyncio.wait_for(stopping.wait(), 3.0)
        self.assertEqual(bound.when(), adapter._drain_deadline)
        closing.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await closing
        self.assertIsNone(adapter._drain_deadline)
        self.assertIsNone(bound.when())
        self.assertFalse(under_way.done())
        self.assertFalse(bridge.closed)
        with self.assertNoLogs(self.adapter_module.logger, "WARNING"):
            bridge.reading.set()
            self.assertIs(await asyncio.wait_for(under_way, 3.0), True)
        self.assertEqual(adapter._drains, set())

    async def test_a_stop_cancelled_while_another_runs_keeps_the_bound(self):
        # Two stops under way: cancelling one leaves the other's bound on the writes,
        # so the stop that goes on still ends past a bridge that stops reading.
        bridge = StallingBridge(lambda frame: True)
        adapter = self.stopping_adapter(bridge, 60.0)
        stopping, resume = self.held_at_reporter(adapter)
        first = asyncio.create_task(adapter.disconnect())
        await asyncio.wait_for(stopping.wait(), 3.0)
        stopping.clear()
        second = asyncio.create_task(adapter.disconnect())
        await asyncio.wait_for(stopping.wait(), 3.0)
        deadline = adapter._drain_deadline
        under_way = asyncio.create_task(adapter._write(protocol.ack("m-1")))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        (bound,) = adapter._drains
        second.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await second
        self.assertEqual(adapter._drain_deadline, deadline)
        self.assertEqual(bound.when(), deadline)
        self.assertEqual(adapter._stops, 1)
        bridge.reading.set()
        self.assertIs(await asyncio.wait_for(under_way, 3.0), True)
        resume.set()
        await asyncio.wait_for(first, 3.0)
        self.assertTrue(bridge.closed)
        self.assertEqual(adapter._stops, 0)

    async def assert_cancel_ends(self, stopping, bridge):
        """`stopping`, cancelled, ends at once with the bridge still not reading. Where it
        does not, the bridge reads again so the test fails rather than hangs."""
        stopping.cancel()
        await asyncio.wait({stopping}, timeout=3.0)
        if not stopping.done():
            bridge.reading.set()
            await asyncio.wait({stopping}, timeout=3.0)
            self.fail("A cancelled stop did not end while the bridge stopped reading")
        self.assertTrue(stopping.cancelled())

    async def notices_sent(self, timeout=3.0):
        """Waits for every notice under way to end; fails where one does not."""
        deadline = time.monotonic() + timeout
        while self.manager.notices and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        self.assertEqual(self.manager.notices, set())

    async def test_a_stop_cancelled_mid_close_leaves_the_cards_it_had_not_reached_watched(self):
        # Private re-review, finding 1: `disconnect` cancelled while the channel, stopping,
        # delivered an earlier card's terminal update stopped every watcher, those of the
        # cards it had not reached too. The bridge stayed connected, and such a card stayed
        # pending whatever Hermes then reported. Cancelled at the first card's update or at
        # its notice, the stop now leaves the second card's watcher, which closes it as
        # Hermes reports. The first card's notice is sent once, nothing is decided again,
        # and the outbox keeps every update. Private review 2021, finding 2: cancelled at
        # the update, the notice owed stayed owed, with no frame, until another stop; now
        # it goes out once the bridge reads again, with no other stop, and says the card
        # closed because the channel was stopping, true of the stop that was cancelled.
        for held in ("question.update", "message.out"):
            with self.subTest(held=held):
                await self.asyncSetUp()
                bridge = StallingBridge(lambda frame, held=held: frame["type"] == held)
                bridge.reading.set()
                adapter = self.stopping_adapter(bridge, 60.0)
                self.rows.append({**SNAPSHOT, "request_id": "request-2"})
                observers = []
                self.native.observe_gateway_settle = Mock(
                    side_effect=lambda session_key, request_id, settled: observers.append(settled) or True)
                first = await self.card()
                before = set(self.manager.tasks)
                second = await self.card("request-2")
                (second_watcher,) = set(self.manager.tasks) - before
                self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(self.answer(first, "once"))
                self.assertEqual(first.entry.uncertain_by, frozenset({runtime_approvals.APP}))
                calls = self.native.resolve_gateway_approval_card.call_count
                bridge.reading.clear()
                stopping = asyncio.create_task(adapter.disconnect())
                await asyncio.wait_for(bridge.stalled.wait(), 3.0)
                self.assertEqual([frame["type"] for frame in bridge.held], [held])
                self.assertEqual(first.state, "cancelled")
                self.assertEqual(second.state, "pending")
                await self.assert_cancel_ends(stopping, bridge)
                self.assertIsNone(adapter._drain_deadline)
                self.assertEqual(adapter._stops, 0)
                self.assertIs(adapter._bridge, bridge)
                self.assertFalse(bridge.closed)
                self.assertFalse(second_watcher.done())
                # Nothing is left owed for a stop that may never come: the notice is under
                # way on its own whichever write the stop was cancelled at.
                self.assertEqual(self.manager.untold, {})
                self.assertEqual(self.manager.closing, 0)
                if held == "message.out":
                    (notice,) = self.manager.notices
                    self.assertFalse(notice.done())
                # The bridge reads again; Hermes then times the second request out, removing
                # it from its queue before it calls the observer, from its own thread.
                bridge.reading.set()
                self.rows = [row for row in self.rows if row["request_id"] != "request-2"]
                thread = threading.Thread(target=observers[1], args=("timeout",))
                thread.start()
                thread.join()
                await asyncio.wait_for(second_watcher, 3.0)
                self.assertEqual(second.state, "expired")
                terminal = [(u["question"], u["state"]) for u in bridge.of("question.update") if "of" not in u]
                self.assertEqual(terminal, [(first.definition["id"], "cancelled"),
                                            (second.definition["id"], "expired")])
                # Before any other stop: the notice is written, once, the bridge still open.
                await self.notices_sent()
                self.assertFalse(bridge.closed)
                notices = [m["text"] for m in bridge.of("message.out")]
                self.assertEqual(notices, [runtime_approvals.UNKNOWN_STOPPED])
                self.assertIn("was stopping", notices[0])
                # The next stop closes the channel and sends nothing again.
                await asyncio.wait_for(adapter.disconnect(), 3.0)
                self.assertTrue(bridge.closed)
                self.assertEqual(self.manager.tasks, set())
                self.assertEqual([m["text"] for m in bridge.of("message.out")], notices)
                self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)
                self.assertEqual([(u["question"], u["state"]) for u in bridge.of("question.update")
                                  if "of" not in u], terminal)
                kept = adapter._outbox.pending()
                self.assertEqual([(m["question"], m["state"]) for m in kept
                                  if m["type"] == "question.update" and "of" not in m], terminal)
                self.assertEqual([m["text"] for m in kept if m["type"] == "message.out"], notices)
                self.assertEqual(self.manager.untold, {})
                self.assertEqual(self.manager.notices, set())

    async def test_one_of_two_stops_cancelled_leaves_the_notice_the_other_awaits(self):
        # Private re-review, finding 2: two stops each awaited the watcher's notice through
        # `gather`, and cancelling either cancelled the notice itself: the other then closed
        # the bridge long before its bound. Cancelling either now leaves the notice to the
        # other, which waits for it within its bound and ends once the bridge reads it;
        # the notice is sent once and nothing is decided again.
        for cancelled in (0, 1):
            with self.subTest(cancelled=cancelled):
                await self.asyncSetUp()
                adapter, bridge, card, watchers, calls = await self.watcher_held(
                    lambda frame: frame["type"] == "message.out", stop_seconds=60.0)
                (notice,) = self.manager.notices
                stops = [asyncio.create_task(adapter.disconnect())]
                for _ in range(20):
                    await asyncio.sleep(0)
                stops.append(asyncio.create_task(adapter.disconnect()))
                for _ in range(20):
                    await asyncio.sleep(0)
                self.assertEqual(adapter._stops, 2)
                self.assertFalse(any(stop.done() for stop in stops))
                self.assertTrue(all(task.done() for task in watchers))
                deadline = adapter._drain_deadline
                await self.assert_cancel_ends(stops[cancelled], bridge)
                remaining = stops[1 - cancelled]
                for _ in range(20):
                    await asyncio.sleep(0)
                self.assertFalse(notice.done())
                self.assertFalse(remaining.done())
                self.assertFalse(bridge.closed)
                self.assertEqual(adapter._stops, 1)
                self.assertEqual(adapter._drain_deadline, deadline)
                bridge.reading.set()
                await asyncio.wait_for(remaining, 3.0)
                self.assertTrue(notice.done() and not notice.cancelled())
                self.assertIs(notice.result(), True)
                self.assertTrue(bridge.closed)
                self.assertEqual(adapter._stops, 0)
                self.assert_once_and_kept(adapter, bridge, card, calls)

    async def test_an_approval_asked_while_the_channel_stops_is_never_a_card_its_stop_misses(self):
        # Private review 2021, finding 1: `close` closed the cards it found as it began and
        # then cancelled every watcher; an approval asked meanwhile was published as a card
        # and its watcher cancelled, so a native timeout then left it pending. Now, while a
        # stop is under way, also one of two with the other cancelled, it is no card: it goes
        # as text, denied by its exact request as any approval no card shows, and the stop
        # leaves no card waiting and no watcher. A stop cancelled has not stopped the
        # channel: an approval asked after it is a card again, watched, and the next stop
        # closes it.
        for ending in ("the stop ends", "the stop is cancelled", "one of two stops is cancelled"):
            with self.subTest(ending):
                await self.asyncSetUp()
                bridge = StallingBridge(lambda frame: frame["type"] == "question.update")
                bridge.reading.set()
                adapter = self.stopping_adapter(bridge, 60.0)
                self.rows += [{**SNAPSHOT, "request_id": f"request-{n}"} for n in (2, 3, 4)]
                first, second = await self.card(), await self.card("request-2")
                bridge.reading.clear()
                stops = [asyncio.create_task(adapter.disconnect())]
                await asyncio.wait_for(bridge.stalled.wait(), 3.0)
                self.assertEqual(first.state, "cancelled")
                self.assertEqual(second.state, "pending")
                if ending == "one of two stops is cancelled":
                    stops.append(asyncio.create_task(adapter.disconnect()))
                    for _ in range(20):
                        await asyncio.sleep(0)
                    await self.assert_cancel_ends(stops.pop(), bridge)
                self.assertEqual(self.manager.closing, 1)
                late = prompt()
                late.request_id = "request-3"
                with self.assertLogs(questions.logger, "WARNING") as logs:
                    asking = asyncio.create_task(self.manager.ask_approval(late))
                    for _ in range(20):
                        await asyncio.sleep(0)
                self.assertTrue(any("request-3 came while the channel stops" in r.getMessage() for r in logs.records))
                # Refused before publication: no card, and Hermes's exact request denied.
                self.assertEqual(set(self.manager.cards), {first.definition["id"], second.definition["id"]})
                self.assertEqual([c.args for c in self.native.resolve_gateway_approval_card.call_args_list],
                                 [("session", "deny", "request-3")])
                if ending == "the stop is cancelled":
                    await self.assert_cancel_ends(stops.pop(), bridge)
                    self.assertEqual(self.manager.closing, 0)
                bridge.reading.set()
                self.assertEqual(await asyncio.wait_for(asking, 3.0), (True, None))
                if stops:
                    await asyncio.wait_for(stops.pop(), 3.0)
                else:
                    # The channel goes on: an approval asked now is a card, watched.
                    before = set(self.manager.tasks)
                    fourth = await self.card("request-4")
                    self.assertEqual(len(set(self.manager.tasks) - before), 1)
                    self.assertEqual(fourth.state, "pending")
                    await asyncio.wait_for(adapter.disconnect(), 3.0)
                    self.assertEqual(fourth.state, "cancelled")
                self.assertTrue(bridge.closed)
                self.assertEqual(self.manager.tasks, set())
                self.assertEqual([c.state for c in self.manager.cards.values() if c.state == "pending"], [])
                asked = [frame["question"]["approval"]["command"] for frame in bridge.of("question.ask")]
                self.assertEqual(len(asked), 3 if ending == "the stop is cancelled" else 2)
                texts = [frame["text"] for frame in bridge.of("message.out")]
                self.assertTrue(any(text.endswith(runtime_approvals.DENIED) for text in texts), texts)
                # Nothing decided but the late request's Deny.
                self.assertEqual(self.native.resolve_gateway_approval_card.call_count, 1)

    async def test_one_of_two_stops_cancelled_at_the_update_sends_the_stopped_notice_once(self):
        # The first stop is held writing a card's update, its notice owed; a second stop
        # takes that notice. Cancelling either leaves the other to finish: the notice is
        # written once, nothing is decided again, and nothing stays owed.
        for cancelled in (0, 1):
            with self.subTest(cancelled=cancelled):
                await self.asyncSetUp()
                bridge = StallingBridge(lambda frame: frame["type"] == "question.update")
                bridge.reading.set()
                adapter = self.stopping_adapter(bridge, 60.0)
                card = await self.card()
                self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(self.answer(card, "once"))
                calls = self.native.resolve_gateway_approval_card.call_count
                bridge.reading.clear()
                stops = [asyncio.create_task(adapter.disconnect())]
                await asyncio.wait_for(bridge.stalled.wait(), 3.0)
                self.assertEqual(card.state, "cancelled")
                stops.append(asyncio.create_task(adapter.disconnect()))
                for _ in range(20):
                    await asyncio.sleep(0)
                self.assertEqual(self.manager.closing, 2)
                await self.assert_cancel_ends(stops[cancelled], bridge)
                self.assertEqual(self.manager.closing, 1)
                bridge.reading.set()
                await asyncio.wait_for(stops[1 - cancelled], 3.0)
                await self.notices_sent()
                self.assertTrue(bridge.closed)
                self.assertEqual([m["text"] for m in bridge.of("message.out")], [runtime_approvals.UNKNOWN_STOPPED])
                self.assertEqual([(u["question"], u["state"]) for u in bridge.of("question.update")],
                                 [(card.definition["id"], "cancelled")])
                self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)
                self.assertEqual(self.manager.untold, {})
                self.assertEqual(self.manager.closing, 0)

    async def test_an_outbox_full_as_the_channel_stops_keeps_the_update_and_the_notice(self):
        # Private review 2021, finding 3: with the outbox full as the channel stopped, the
        # card closed but neither its update nor its notice was saved, and a second stop,
        # the outbox no longer full, retried neither. Now both failures are logged; both
        # are kept, and saved once, by the next stop or the bridge's next connection.
        # Nothing is decided again.
        for retry in ("the next stop", "the next connection"):
            with self.subTest(retry):
                await self.asyncSetUp()
                bridge = StallingBridge(lambda frame: False)
                adapter = self.stopping_adapter(bridge, 60.0)
                card = await self.card()
                self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(self.answer(card, "once"))
                calls = self.native.resolve_gateway_approval_card.call_count
                written = len(bridge.frames)
                full = {"value": True}
                put = adapter._outbox.put
                filled = patch.object(adapter._outbox, "put",
                                      side_effect=lambda m, **flags: False if full["value"] else put(m, **flags))
                filled.start()
                self.addCleanup(filled.stop)
                with self.assertLogs(questions.logger, "ERROR") as logs:
                    await asyncio.wait_for(adapter.disconnect(), 3.0)
                self.assertTrue(bridge.closed)
                self.assertEqual(card.state, "cancelled")
                self.assertEqual(bridge.frames[written:], [])
                self.assertFalse(card.queued)
                self.assertIn(card.definition["id"], self.manager.untold)
                said = [r.getMessage() for r in logs.records]
                self.assertTrue(any("could not be saved as the channel stopped" in text for text in said))
                self.assertTrue(any("could not be sent" in text and card.definition["id"] in text for text in said))
                full["value"] = False
                if retry == "the next stop":
                    with self.assertLogs(questions.logger, "WARNING"):  # no bridge to write to
                        await asyncio.wait_for(adapter.disconnect(), 3.0)
                else:
                    self.manager.prepare_replay()
                    self.manager.resend_owed()
                    await self.notices_sent()
                kept = adapter._outbox.pending()
                self.assertEqual([(m["question"], m["state"]) for m in kept if m["type"] == "question.update"],
                                 [(card.definition["id"], "cancelled")])
                self.assertEqual([m["text"] for m in kept if m["type"] == "message.out"],
                                 [runtime_approvals.UNKNOWN_STOPPED])
                self.assertTrue(card.queued)
                self.assertEqual(self.manager.untold, {})
                self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)
                # Neither is saved again.
                await asyncio.wait_for(adapter.disconnect(), 3.0)
                self.manager.prepare_replay()
                self.assertEqual(len(adapter._outbox.pending()), len(kept))

    async def test_a_notice_whose_save_failed_before_it_kept_anything_stays_owed_and_is_sent_once(self):
        # Private review 2039, finding 4: the outbox raising as it saved the notice (its
        # file not written, flushed or synced) was taken for a send that may have saved
        # it, and the notice was dropped: neither the outbox nor `untold` held it. Now
        # the outbox raises only before it keeps anything, and removes its temporary
        # file; the real `send` reports that as a failure that saved nothing, and the
        # notice stays owed, sent once storage recovers. A send that raises past the
        # save ("after the save") still is not sent again: the outbox has it once, for
        # the next connection.
        for failure in ("before the save", "after the save"):
            with self.subTest(failure):
                await self.asyncSetUp()
                bridge = StallingBridge(lambda frame: False)
                adapter = self.stopping_adapter(bridge, 60.0)
                card = await self.card()
                question = card.definition["id"]
                self.native.resolve_gateway_approval_card.side_effect = RuntimeError("synthetic resolver failure")
                with self.assertLogs(questions.logger, "WARNING"):
                    await self.manager.answer(self.answer(card, "once"))
                calls = self.native.resolve_gateway_approval_card.call_count
                put, write = adapter._outbox.put, bridge.write

                def failing_put(message, **flags):
                    if message["type"] != "message.out":
                        return put(message, **flags)
                    with patch("os.fsync", side_effect=OSError(errno.EIO, "synthetic: the disk failed")):
                        return put(message, **flags)

                def failing_write(data):
                    write(data)
                    if bridge.frames[-1]["type"] == "message.out":
                        raise RuntimeError("synthetic: the write failed past the save")
                stand_in = (patch.object(adapter._outbox, "put", side_effect=failing_put)
                            if failure == "before the save" else patch.object(bridge, "write", failing_write))
                with stand_in, self.assertLogs(questions.logger, "ERROR") as logs:
                    await asyncio.wait_for(adapter.disconnect(), 3.0)
                self.assertTrue(bridge.closed)
                self.assertEqual(card.state, "cancelled")
                self.assertTrue(card.queued)
                self.assertTrue(any("could not be sent" in r.getMessage() for r in logs.records))
                notices = lambda: [m for m in adapter._outbox.pending() if m["type"] == "message.out"]
                folder = adapter._outbox._folder
                self.assertEqual([name for name in os.listdir(folder) if name.endswith(".tmp")], [])
                if failure == "before the save":
                    self.assertIn(question, self.manager.untold)
                    self.assertEqual(notices(), [])
                    self.assertEqual(bridge.of("message.out"), [])
                else:
                    self.assertEqual(self.manager.untold, {})
                    self.assertEqual([m["text"] for m in notices()], [runtime_approvals.UNKNOWN_STOPPED])
                # Storage recovers; the bridge connects again and acknowledges what it reads.
                again = StallingBridge(lambda frame: False)
                adapter._bridge = again
                for message in self.manager.prepare_replay():
                    await adapter._write(message)
                self.manager.resend_owed()
                await self.notices_sent()
                for message in adapter._outbox.pending():
                    await adapter._on_line(protocol.encode_line(protocol.ack(message["id"])))
                await self.notices_sent()
                self.manager.resend_owed()
                await self.manager.close()
                self.assertEqual([m["text"] for m in again.of("message.out")], [runtime_approvals.UNKNOWN_STOPPED])
                self.assertEqual(self.manager.untold, {})
                self.assertEqual(adapter._outbox.pending(), [])
                self.assertEqual(self.native.resolve_gateway_approval_card.call_count, calls)

    async def test_a_stop_ended_early_by_a_join_lifts_its_bound_and_a_retry_is_bounded(self):
        # Review: the incoming-files cleanup and native admission joins end `disconnect`
        # on their timeout before it closes the bridge, keeping what they wait on for a
        # retry. They no longer leave the past bound on the bridge still connected; the
        # retry, once what they waited on is done, bounds the writes again and ends.
        loop = asyncio.get_running_loop()
        for join in ("_incoming_cleanup_pass", "_native_admissions"):
            with self.subTest(join):
                bridge = StallingBridge(lambda frame: True)
                adapter = self.stopping_adapter(bridge, 0.0)
                adapter.STOP_JOIN_SECONDS = 0.01
                pending = loop.create_future()
                self.addCleanup(pending.cancel)
                setattr(adapter, join, pending if join == "_incoming_cleanup_pass" else {pending})
                with self.assertRaises(TimeoutError):
                    await adapter.disconnect()
                self.assertFalse(pending.done())
                adapter._mark_disconnected.assert_not_called()
                adapter._reporter.stop.assert_not_awaited()
                self.assertIsNone(adapter._drain_deadline)
                self.assertEqual(adapter._stops, 0)
                self.assertIs(adapter._bridge, bridge)
                self.assertFalse(bridge.closed)
                await self.assert_waits_without_bound(adapter, bridge, "m-1")
                pending.set_result(None)
                bridge.reading.clear()
                bridge.stalled.clear()
                held = asyncio.create_task(adapter._write(protocol.ack("m-2")))
                await asyncio.wait_for(bridge.stalled.wait(), 3.0)
                with self.assertLogs(self.adapter_module.logger, "WARNING") as logs:
                    await self.assert_stops(adapter, bridge)
                    self.assertIs(await asyncio.wait_for(held, 3.0), False)
                self.assertEqual(len([r for r in logs.records if "the write was given up" in r.getMessage()]), 1)
                self.assertTrue(bridge.closed)
                adapter._mark_disconnected.assert_called_once()
                self.assertEqual([frame["of"] for frame in bridge.held], ["m-1", "m-2"])

    async def test_a_server_still_held_once_its_connections_are_cut_off_does_not_hold_the_stop(self):
        # Private review 2101, finding 1: once the first wait for the server timed out, the
        # stop cut off the connections its handlers still held and waited for the server
        # again with no bound. A connection whose handler had ended while its close still
        # flushed to a peer that stopped reading escaped that sweep and held the stop. Now
        # the server's own sweep cuts it off where Python has one, and the second wait is
        # bounded too: the stop ends, its teardown done, whether or not the server ends.
        for sweep in (True, False):
            with self.subTest(server_sweep=sweep):
                bridge = StallingBridge(lambda frame: False)
                adapter = self.stopping_adapter(bridge, 60.0)
                adapter.STOP_JOIN_SECONDS = 0.05
                waits = []

                async def never():
                    waits.append(True)
                    await asyncio.Event().wait()
                server = types.SimpleNamespace(close=Mock(), wait_closed=never)
                if sweep:
                    server.abort_clients = Mock()
                adapter._server = server
                adapter._path = os.path.join(tempfile.mkdtemp(), "main.sock")
                Path(adapter._path).touch()
                connection = Mock()
                adapter._connections = frozenset({connection})
                with self.assertLogs(self.adapter_module.logger, "WARNING") as logs:
                    await self.assert_stops(adapter, bridge)
                self.assertEqual(len(waits), 2)
                server.close.assert_called_once_with()
                connection.close.assert_called_once_with()
                connection.transport.abort.assert_called_once_with()
                if sweep:
                    server.abort_clients.assert_called_once_with()
                self.assertTrue(bridge.closed)
                self.assertIsNone(adapter._server)
                self.assertFalse(os.path.exists(adapter._path))
                said = [r.getMessage() for r in logs.records]
                self.assertTrue(any("it was cut off" in text for text in said))
                self.assertTrue(any("without waiting for it" in text for text in said))

    async def test_a_stop_cancelled_while_the_board_watch_ends_restores_the_channel(self):
        # Private review 2101, finding 3: cancelled while the reporter's stop waited for its
        # watch to end, the stop went on: the reporter's stop took the cancellation for the
        # watch's own. It closed the questions channel and the bridge, past the point where a
        # cancelled stop restores the channel. Now the cancellation is raised there: nothing
        # is closed, the channel is restored with a new watch, and the next stop completes.
        registry = self.adapter_module._ADAPTERS
        bridge = StallingBridge(lambda frame: False)
        adapter = self.stopping_adapter(bridge, 60.0)
        adapter._serving = True
        adapter._incoming = Mock()
        adapter._reporter = tasks.Reporter("agent", adapter._write, board=types.SimpleNamespace())
        unwinding, release = asyncio.Event(), asyncio.Event()
        self.addCleanup(release.set)
        watches = []

        async def watch():
            watches.append(asyncio.current_task())
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                if len(watches) == 1:
                    unwinding.set()
                    await release.wait()
                raise
        with patch.object(adapter._reporter, "_watch", watch), \
                patch.object(self.manager, "close", wraps=self.manager.close) as close:
            adapter._reporter.start()
            await asyncio.sleep(0)
            stopping = asyncio.create_task(adapter.disconnect())
            await asyncio.wait_for(unwinding.wait(), 3.0)
            self.assertIsNotNone(adapter._drain_deadline)
            stopping.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await stopping
            close.assert_not_called()
            self.assertIs(adapter._bridge, bridge)
            self.assertFalse(bridge.closed)
            adapter._mark_disconnected.assert_not_called()
            self.assertTrue(adapter._serving)
            self.assertIn(adapter, registry)
            self.assertIsNone(adapter._drain_deadline)
            self.assertEqual(adapter._stops, 0)
            await asyncio.sleep(0)
            self.assertEqual(len(watches), 2)
            self.assertFalse(watches[1].done())
            release.set()
            await self.assert_stops(adapter, bridge)
        close.assert_awaited_once()
        self.assertTrue(all(task.cancelled() for task in watches))
        self.assertNotIn(adapter, registry)
        self.assertFalse(adapter._serving)
        self.assertTrue(bridge.closed)

    async def test_a_connect_while_the_channel_still_serves_keeps_its_listener(self):
        # Review 1203, finding 4: a stop cancelled before it closed the bridge restores the
        # serving channel, its listener and socket included; a `connect` then removed that
        # socket and bound a second listener without closing the first. Now a `connect`
        # while the channel serves keeps the listener, the socket and the bridge it has.
        bridge = StallingBridge(lambda frame: False)
        adapter = self.stopping_adapter(bridge, 60.0)
        adapter._path = os.path.join(tempfile.mkdtemp(), "main.sock")
        adapter._token = "t" * 64
        Path(adapter._path).touch()
        server = Mock()
        adapter._server, adapter._serving = server, True
        bind = Mock(side_effect=AssertionError("synthetic: a second listener was bound"))
        start = AsyncMock(side_effect=AssertionError("synthetic: a second server was started"))
        with patch.object(self.adapter_module.socket, "socket", bind), \
                patch.object(self.adapter_module.asyncio, "start_unix_server", start):
            self.assertTrue(await adapter.connect())
        bind.assert_not_called()
        start.assert_not_awaited()
        self.assertIs(adapter._server, server)
        server.close.assert_not_called()
        self.assertTrue(os.path.exists(adapter._path))
        self.assertIs(adapter._bridge, bridge)
        self.assertTrue(adapter._serving)

    def startable_adapter(self):
        """A stopped adapter `connect` starts: its listener and server are stand-ins
        (`listening`), so no socket is bound."""
        adapter = self.stopping_adapter(StallingBridge(lambda frame: False), 60.0)
        adapter._bridge = None
        adapter._path = os.path.join(tempfile.mkdtemp(), "main.sock")
        adapter._token = "t" * 64
        adapter._incoming = Mock()
        adapter._mark_connected = Mock()
        adapter._wire_plugin_handlers = Mock()
        adapter._routine_tasks = set()
        registry = self.adapter_module._ADAPTERS
        self.addCleanup(registry.discard, adapter)
        self.addCleanup(lambda: adapter._incoming_cleanup and adapter._incoming_cleanup.cancel())
        return adapter

    @contextlib.contextmanager
    def listening(self, release):
        """Stand-ins for the listening socket, whose bind makes its path, and for asyncio's
        server, which starts once `release` is set: the listeners and servers made, in order."""
        made = types.SimpleNamespace(listeners=[], servers=[])

        def listener(*args):
            sock = Mock()
            sock.bind.side_effect = lambda path: Path(path).touch()
            made.listeners.append(sock)
            return sock

        async def start(callback, sock=None, limit=None):
            server = types.SimpleNamespace(close=Mock(), wait_closed=AsyncMock(), sock=sock)
            made.servers.append(server)
            await release.wait()
            return server
        with patch.object(self.adapter_module.socket, "socket", Mock(side_effect=listener)), \
                patch.object(self.adapter_module.asyncio, "start_unix_server", start), \
                patch.object(runtime_approvals, "approval_words", Mock(return_value=())):
            yield made

    async def started(self, made, count):
        """Waits until `count` servers have begun to start."""
        async with asyncio.timeout(3.0):
            while len(made.servers) < count:
                await asyncio.sleep(0)

    async def test_connects_at_once_share_one_listener(self):
        # Review 1225, finding 2: a second `connect` entered while the first awaited its
        # server, before the channel served; it removed the first's socket and bound a
        # second listener, the first left open. Now connects wait for the start under way
        # and share its listener.
        adapter = self.startable_adapter()
        release = asyncio.Event()
        self.addCleanup(release.set)
        with self.listening(release) as made:
            first = asyncio.create_task(adapter.connect())
            await self.started(made, 1)
            second = asyncio.create_task(adapter.connect())
            for _ in range(10):
                await asyncio.sleep(0)
            self.assertFalse(second.done())
            release.set()
            self.assertEqual(await asyncio.wait_for(asyncio.gather(first, second), 3.0), [True, True])
        self.assertEqual(len(made.listeners), 1)
        self.assertEqual(len(made.servers), 1)
        (server,) = made.servers
        self.assertIs(adapter._server, server)
        server.close.assert_not_called()
        self.assertTrue(adapter._serving)
        self.assertTrue(os.path.exists(adapter._path))
        adapter._mark_connected.assert_called_once_with()
        await asyncio.wait_for(adapter.disconnect(), 3.0)
        server.close.assert_called_once_with()
        self.assertFalse(os.path.exists(adapter._path))

    async def test_a_stop_while_a_connect_starts_stops_what_it_started(self):
        # Review 1225, finding 2, its teardown: a stop that began while `connect` awaited its
        # server found none to close, removed the socket, and ended; the connect then
        # served a listener with no socket, which no stop had closed. Now the stop waits
        # for the start under way, then stops what it started; a connect after that stop
        # waits for it, then starts afresh.
        adapter = self.startable_adapter()
        release = asyncio.Event()
        self.addCleanup(release.set)
        with self.listening(release) as made:
            first = asyncio.create_task(adapter.connect())
            await self.started(made, 1)
            stopping = asyncio.create_task(adapter.disconnect())
            later = asyncio.create_task(adapter.connect())
            for _ in range(10):
                await asyncio.sleep(0)
            self.assertFalse(stopping.done())
            self.assertFalse(later.done())
            self.assertEqual(len(made.servers), 1)
            release.set()
            self.assertTrue(await asyncio.wait_for(first, 3.0))
            await asyncio.wait_for(stopping, 3.0)
            made.servers[0].close.assert_called_once_with()
            self.assertTrue(await asyncio.wait_for(later, 3.0))
        self.assertEqual(len(made.servers), 2)
        self.assertIs(adapter._server, made.servers[1])
        made.servers[1].close.assert_not_called()
        self.assertTrue(adapter._serving)
        self.assertIsNone(adapter._drain_deadline)
        self.assertTrue(os.path.exists(adapter._path))
        await asyncio.wait_for(adapter.disconnect(), 3.0)
        made.servers[1].close.assert_called_once_with()

    def owed_card(self, question="q-1"):
        """A runtime approval's card closed with its update unsaved and its notice owed, as
        a channel that stopped with its outbox full leaves it."""
        update = protocol.message("question.update", question=question, state="cancelled")
        card = questions.Card(definition={"id": question}, conversation="c", native_id="n-1", session_key="s",
                              entry=types.SimpleNamespace(uncertain_by=frozenset({runtime_approvals.APP})),
                              native=None, ask_id="a-1", state="cancelled", update=update, queued=False)
        self.manager.cards[question] = card
        self.manager.approval_ids.add(question)
        self.manager.untold[question] = (card, "stopped")
        return card

    async def test_room_freed_in_a_one_slot_outbox_reaches_the_notice_whatever_the_bridge_takes(self):
        # Private review 2101, finding 2: with room for one message and a bridge without
        # `runtime_approvals`, the ack of the last message saved the unsaved update first:
        # it filled the outbox, this bridge never received it so never acknowledged it,
        # and the notice it can read stayed owed. Now an update the bridge cannot take waits
        # while a notice is owed, then is kept for a bridge that can; a bridge with
        # `runtime_approvals` still gets the update, then the notice. Also the gap beside
        # it: a `bad_message` error sets a message aside, which frees room as an ack does,
        # and now tries what the outbox could not take as an ack does.
        for freed in ("ack", "bad_message"):
            for capable in (False, True):
                with self.subTest(freed=freed, capable=capable):
                    await self.asyncSetUp()
                    bridge = StallingBridge(lambda frame: False)
                    adapter = self.stopping_adapter(bridge, 60.0)
                    self.manager.bridge_runtime_supports = capable
                    outbox = adapter._outbox
                    outbox._limit = 1
                    earlier = protocol.message_out("c", "an earlier reply")
                    self.assertTrue(outbox.put(earlier))
                    card = self.owed_card()

                    async def ack(message):
                        await adapter._on_line(protocol.encode_line(protocol.ack(message["id"])))
                    first = (ack(earlier) if freed == "ack" else adapter._on_line(protocol.encode_line(
                        protocol.error("bad_message", "synthetic: the bridge cannot read it", earlier["id"]))))
                    if capable:
                        # The update goes first; the notice finds the outbox full again.
                        with self.assertLogs(questions.logger, "ERROR"):
                            await first
                            await self.notices_sent()
                        (update,) = bridge.of("question.update")
                        self.assertEqual((update["question"], update["state"]), ("q-1", "cancelled"))
                        self.assertTrue(card.queued)
                        self.assertIn("q-1", self.manager.untold)
                        self.assertEqual(bridge.of("message.out"), [])
                        await ack(update)
                    else:
                        await first
                    await self.notices_sent()
                    (notice,) = bridge.of("message.out")
                    self.assertEqual(notice["text"], runtime_approvals.UNKNOWN_STOPPED)
                    self.assertEqual(self.manager.untold, {})
                    if capable:
                        self.assertEqual([f["type"] for f in bridge.frames], ["question.update", "message.out"])
                    else:
                        self.assertEqual(bridge.of("question.update"), [])
                        # Private review 2150, finding 3: counted apart from the notice
                        # (`Manager.held`), the update is saved once the notice is, after
                        # it, without waiting for the notice's ack; never written here.
                        self.assertTrue(card.queued)
                        self.assertEqual([m["id"] for m in outbox.pending()], [notice["id"], card.update["id"]])
                    await ack(notice)
                    if capable:
                        self.assertEqual(outbox.pending(), [])
                    else:
                        # Room again, no notice owed: the update is kept for a bridge that
                        # can take it, never written to this one.
                        self.assertTrue(card.queued)
                        self.assertEqual(bridge.of("question.update"), [])
                        self.assertEqual([(m["type"], m["question"]) for m in outbox.pending()],
                                         [("question.update", "q-1")])
                    self.assertEqual(len(bridge.of("message.out")), 1)
                    if freed == "bad_message":
                        self.assertTrue(any(name.endswith(".set-aside") for name in os.listdir(outbox._folder)))

    async def test_a_hello_from_a_bridge_without_runtime_approvals_leaves_room_for_the_notice(self):
        # The same at a hello: the replay's retry of an unsaved update this bridge cannot
        # take no longer fills the room the owed notice needs.
        bridge = StallingBridge(lambda frame: False)
        adapter = self.stopping_adapter(bridge, 60.0)
        self.manager.bridge_runtime_supports = False
        adapter._outbox._limit = 1
        card = self.owed_card()
        self.assertEqual(self.manager.prepare_replay(), [])
        self.assertFalse(card.queued)
        self.manager.resend_owed()
        await self.notices_sent()
        (notice,) = bridge.of("message.out")
        self.assertEqual(notice["text"], runtime_approvals.UNKNOWN_STOPPED)
        self.assertEqual(self.manager.untold, {})
        await adapter._on_line(protocol.encode_line(protocol.ack(notice["id"])))
        self.assertTrue(card.queued)
        self.assertEqual(bridge.of("question.update"), [])
        self.assertEqual([m["type"] for m in adapter._outbox.pending()], ["question.update"])
        # A bridge that takes runtime approvals gets it at its replay.
        self.manager.bridge_runtime_supports = True
        self.assertEqual([m["question"] for m in self.manager.prepare_replay()], ["q-1"])

    async def test_a_notice_whose_ack_is_read_while_it_is_still_written_does_not_strand_the_update(self):
        # The notice's ack can be read while its own write still waits: that ack then finds
        # a notice under way and holds the update back. Once written, the notice saves it.
        bridge = StallingBridge(lambda frame: frame["type"] == "message.out")
        adapter = self.stopping_adapter(bridge, 60.0)
        self.manager.bridge_runtime_supports = False
        adapter._outbox._limit = 1
        card = self.owed_card()
        self.manager.resend_owed()
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        (notice,) = bridge.of("message.out")
        await adapter._on_line(protocol.encode_line(protocol.ack(notice["id"])))
        self.assertFalse(card.queued)
        bridge.reading.set()
        await self.notices_sent()
        self.assertTrue(card.queued)
        self.assertEqual(bridge.of("question.update"), [])
        self.assertEqual([m["type"] for m in adapter._outbox.pending()], ["question.update"])

    async def connected(self, adapter, bridge, capabilities):
        """The adapter's real connection handler (`_serve`) over a socket-free bridge that
        says hello with `capabilities`, then reads what it is written (`bridge`). Returns
        the handler and the reader the test feeds the bridge's lines to; the handler has
        written the hello, the replay and what the hello sends after it."""
        adapter._token, adapter._agent = "t" * 64, "main"
        adapter._serving, adapter._bridge = True, None
        adapter._routine_tasks, adapter._incoming = set(), Mock()
        adapter._routines = adapter._model = types.SimpleNamespace(available=False)
        adapter._interrupts.available = False
        adapter._files_available = lambda: False
        adapter._held = types.SimpleNamespace(close=AsyncMock(), refused=Mock(), acknowledged=Mock(), start=Mock(),
                                              stop=Mock(), native=False, bridge_supports=False)
        adapter._reporter = types.SimpleNamespace(stop=AsyncMock(), start=Mock(), acknowledged=Mock(), refused=Mock(),
                                                  connected=AsyncMock(), capabilities=(), bridge=frozenset())
        for stand_in in (patch.object(self.adapter_module, "_hermes_commands", return_value=[]),
                         patch.object(self.adapter_module.conversations, "available", return_value=False)):
            stand_in.start()
            self.addCleanup(stand_in.stop)
        reader = asyncio.StreamReader()
        self.addCleanup(lambda: reader.at_eof() or reader.feed_eof())
        reader.feed_data(protocol.encode_line({"v": 1, "type": "hello", "id": uuid.uuid4().hex,
                                               "token": adapter._token, "capabilities": list(capabilities)}))
        serving = asyncio.create_task(adapter._serve(reader, bridge))
        for _ in range(100):
            if adapter._held.start.called:
                break
            await asyncio.sleep(0.01)
        adapter._held.start.assert_called_once_with()
        adapter._held.start.reset_mock()
        self.assertEqual(bridge.frames[0]["type"], "hello")
        return serving, reader

    async def disconnected(self, adapter, serving, reader):
        """The bridge ends its connection; the handler gives back the slot."""
        reader.feed_eof()
        await asyncio.wait_for(serving, 3.0)
        self.assertIsNone(adapter._bridge)

    async def test_a_saved_update_a_downgraded_bridge_cannot_take_leaves_room_for_the_notice(self):
        # Private review 2138, finding 1: a bridge with `runtime_approvals` got the card's
        # terminal update, saved in the outbox's one slot, and the notice found no room; it
        # went before acknowledging the update. The next bridge, without
        # `runtime_approvals`, skipped the update at its replay, so it never acknowledged
        # it, and the notice it can read found the outbox still full: owed for good. Now an
        # update the connected bridge cannot take does not count toward the limit: the
        # notice is saved and reaches that bridge, and the update stays saved for a bridge
        # that can take it, which gets it, and the notice only once.
        capable = StallingBridge(lambda frame: False)
        adapter = self.stopping_adapter(capable, 60.0)
        outbox = adapter._outbox
        outbox._limit = 1
        card = self.owed_card()
        self.assertTrue(self.manager._save(card))
        # With the bridge that takes the update, the limit holds: the notice stays owed.
        with self.assertLogs(questions.logger, "ERROR"):
            self.manager.resend_owed()
            await self.notices_sent()
        self.assertIn("q-1", self.manager.untold)
        self.assertEqual([m["id"] for m in outbox.pending()], [card.update["id"]])
        downgraded = StallingBridge(lambda frame: False)
        serving, reader = await self.connected(adapter, downgraded, ())
        await self.notices_sent()
        self.assertEqual(downgraded.of("question.update"), [])
        (notice,) = downgraded.of("message.out")
        self.assertEqual(notice["text"], runtime_approvals.UNKNOWN_STOPPED)
        self.assertEqual(self.manager.untold, {})
        self.assertEqual([m["id"] for m in outbox.pending()], [card.update["id"], notice["id"]])
        reader.feed_data(protocol.encode_line(protocol.ack(notice["id"])))
        await self.disconnected(adapter, serving, reader)
        self.assertEqual([m["id"] for m in outbox.pending()], [card.update["id"]])
        self.assertTrue(card.queued)
        # A bridge that takes runtime approvals gets the update at its replay, not the notice.
        again = StallingBridge(lambda frame: False)
        serving, reader = await self.connected(adapter, again, ("runtime_approvals",))
        self.assertEqual([u["id"] for u in again.of("question.update")], [card.update["id"]])
        self.assertEqual(again.of("message.out"), [])
        reader.feed_data(protocol.encode_line(protocol.ack(card.update["id"])))
        await self.disconnected(adapter, serving, reader)
        self.assertEqual(outbox.pending(), [])
        self.assertNotIn("q-1", self.manager.cards)
        self.assertEqual(len(downgraded.of("message.out")) + len(again.of("message.out")), 1)

    async def test_a_record_the_replay_sets_aside_makes_room_for_an_unsaved_update(self):
        # Private review 2138, finding 2: the replay's retry of an unsaved update came
        # before the replay set aside a record the bridge would refuse, the only one in a
        # one-slot outbox. The update stayed unsaved with the outbox then empty, and
        # nothing the bridge could acknowledge to bring it back. Now what the replay frees
        # is used as an ack's room is: the update is saved, and written to a bridge that
        # takes it; a bridge that cannot keeps it saved, unwritten.
        for capabilities in (("runtime_approvals",), ()):
            with self.subTest(capabilities=capabilities):
                await self.asyncSetUp()
                bridge = StallingBridge(lambda frame: False)
                adapter = self.stopping_adapter(bridge, 60.0)
                outbox = adapter._outbox
                outbox._limit = 1
                refused = protocol.message_out("c", "a reply the bridge would refuse")
                refused["conversation"] = "c\x01"
                self.assertIsNotNone(protocol.unsendable(refused))
                self.assertTrue(outbox.put(refused))
                card = self.owed_card()
                del self.manager.untold["q-1"]
                with self.assertLogs(self.adapter_module.logger, "WARNING") as logs:
                    serving, reader = await self.connected(adapter, bridge, capabilities)
                self.assertTrue(any("it was set aside" in r.getMessage() for r in logs.records))
                self.assertTrue(card.queued)
                self.assertEqual([m["id"] for m in outbox.pending()], [card.update["id"]])
                self.assertTrue(any(name.endswith(".set-aside") for name in os.listdir(outbox._folder)))
                self.assertEqual(bridge.of("message.out"), [])
                if capabilities:
                    self.assertEqual([f["type"] for f in bridge.frames], ["hello", "question.update"])
                    self.assertEqual(bridge.of("question.update")[0]["id"], card.update["id"])
                else:
                    self.assertEqual([f["type"] for f in bridge.frames], ["hello"])
                await self.disconnected(adapter, serving, reader)

    async def test_a_stop_that_enters_while_another_closes_the_server_waits_for_it(self):
        # Private review 2138, finding 3: the first stop forgot the server before awaiting
        # its closing, and a second stop entering meanwhile found no server and returned
        # with the first still waiting. Now the server's bounded closing runs once, and
        # every stop under way waits for it; cancelling one of them does not cut it off
        # for the other. Both cancelled, it is given up, as one cancelled stop's wait was.
        for cancelled in (None, "first", "second", "both"):
            with self.subTest(cancelled=cancelled):
                bridge = StallingBridge(lambda frame: False)
                adapter = self.stopping_adapter(bridge, 60.0)
                entered, release = asyncio.Event(), asyncio.Event()
                self.addCleanup(release.set)
                waits = []

                async def wait_closed():
                    waits.append(True)
                    entered.set()
                    await release.wait()
                server = types.SimpleNamespace(close=Mock(), wait_closed=wait_closed)
                adapter._server = server
                adapter._path = os.path.join(tempfile.mkdtemp(), "main.sock")
                Path(adapter._path).touch()
                first = asyncio.create_task(adapter.disconnect())
                await asyncio.wait_for(entered.wait(), 3.0)
                self.assertIsNone(adapter._server)
                second = asyncio.create_task(adapter.disconnect())
                for _ in range(20):
                    await asyncio.sleep(0)
                self.assertFalse(second.done())
                self.assertFalse(first.done())
                self.assertEqual(adapter._stops, 2)
                if cancelled == "both":
                    closing = adapter._server_closing
                    for stop in (first, second):
                        stop.cancel()
                        with self.assertRaises(asyncio.CancelledError):
                            await stop
                    await asyncio.wait({closing}, timeout=3.0)
                    self.assertTrue(closing.cancelled())
                    self.assertEqual(adapter._server_waiters, 0)
                elif cancelled is not None:
                    gone, waiting = (first, second) if cancelled == "first" else (second, first)
                    gone.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await gone
                    for _ in range(20):
                        await asyncio.sleep(0)
                    self.assertFalse(waiting.done())
                    self.assertIsNotNone(adapter._server_closing)
                    self.assertFalse(adapter._server_closing.done())
                release.set()
                for stop in (first, second):
                    if not stop.cancelled():
                        await asyncio.wait_for(stop, 3.0)
                self.assertEqual(len(waits), 1)
                server.close.assert_called_once_with()
                self.assertIsNone(adapter._server_closing)
                self.assertEqual(adapter._stops, 0)
                self.assertTrue(bridge.closed)
                self.assertFalse(os.path.exists(adapter._path))

    async def test_a_fresh_stop_does_not_inherit_the_cancellation_of_a_closing_given_up(self):
        # Private review 2150, finding 5: once the last stop waiting for the server's
        # closing was cancelled, the closing was given up, but kept until it had ended. A
        # stop entering while it still unwound joined it and raised its cancellation,
        # though nothing cancelled that stop. Now a fresh stop lets the given-up closing
        # end, without joining it, and completes.
        bridge = StallingBridge(lambda frame: False)
        adapter = self.stopping_adapter(bridge, 60.0)
        entered, unwinding, release = asyncio.Event(), asyncio.Event(), asyncio.Event()
        self.addCleanup(release.set)

        async def wait_closed():
            entered.set()
            try:
                await asyncio.Event().wait()
            except asyncio.CancelledError:
                unwinding.set()
                await release.wait()
                raise
        adapter._server = types.SimpleNamespace(close=Mock(), wait_closed=wait_closed)
        adapter._path = os.path.join(tempfile.mkdtemp(), "main.sock")
        Path(adapter._path).touch()
        first = asyncio.create_task(adapter.disconnect())
        await asyncio.wait_for(entered.wait(), 3.0)
        first.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await first
        await asyncio.wait_for(unwinding.wait(), 3.0)
        closing = adapter._server_closing
        self.assertIsNotNone(closing)
        self.assertFalse(closing.done())
        fresh = asyncio.create_task(adapter.disconnect())
        for _ in range(20):
            await asyncio.sleep(0)
        # It waits for the given-up closing to end, then completes.
        self.assertFalse(fresh.done())
        release.set()
        await asyncio.wait_for(fresh, 3.0)
        self.assertTrue(closing.done())
        self.assertIsNone(adapter._server_closing)
        self.assertEqual(adapter._stops, 0)
        self.assertTrue(bridge.closed)

    async def test_a_hermes_translation_that_reads_settings_is_not_the_one_asked(self):
        # Review: with Hermes importable, the real `send` asked Hermes's `agent.i18n.t`
        # (`protocol.is_heartbeat`), which read Hermes's settings for the language, and
        # the teardown tests here failed at `AuthorityFixture`'s check, not on what they
        # test. Such a translation layer, importable: without the stand-in it is asked
        # and reads them; with it, `send` asks the stand-in and nothing reads them.
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        root = Path(folder.name)
        (root / "agent").mkdir()
        (root / "agent" / "__init__.py").write_text("")
        (root / "agent" / "i18n.py").write_text(
            "def t(key, lang=None, **values):\n"
            "    from hermes_cli.config import load_config_readonly\n"
            "    load_config_readonly()\n"
            "    return key\n")
        with patch.object(sys, "path", [str(root), *sys.path]):
            with patch.dict(sys.modules), patch.object(protocol, "_heartbeat_starts", None):
                sys.modules.pop("agent", None)
                sys.modules.pop("agent.i18n", None)
                self.assertFalse(protocol.is_heartbeat("a reply"))
                self.assertEqual(sys.modules["agent.i18n"].__file__, str(root / "agent" / "i18n.py"))
            self.assertEqual(self.load_config.call_count, 1)
            self.load_config.reset_mock()
            bridge = StallingBridge(lambda frame: False)
            adapter = self.stopping_adapter(bridge, 0.0)
            sent = await adapter.send("c", "a reply")
        self.load_config.assert_not_called()
        self.assertTrue(sent.success)
        self.assertEqual([frame["text"] for frame in bridge.of("message.out")], ["a reply"])
        self.assertIn(protocol.HEARTBEAT_KEY, self.translated)


class DurableApprovalRecords(unittest.IsolatedAsyncioTestCase):
    """Private review 2150, findings 1, 3 and 4: which kept records are a runtime
    approval's, and so wait for a bridge that takes `runtime_approvals`, is known from
    the outbox itself, across a restart and whatever card the channel still holds; and
    those records have a budget of their own, so the outbox stays bounded."""

    def setUp(self):
        self.folder = tempfile.mkdtemp()

    def channel(self, runtime_approvals_supported, questions_supported=True, limit=1):
        """A questions channel over the outbox in `folder`, opened afresh as a restarted
        process opens it, with room for `limit` messages, and a connected bridge that takes
        what `runtime_approvals_supported` and `questions_supported` say."""
        manager = questions.Manager(Outbox(self.folder, limit=limit), AsyncMock(return_value=True),
                                    AsyncMock(return_value=types.SimpleNamespace(success=True)))
        manager.bridge_supports = questions_supported
        manager.bridge_runtime_supports = runtime_approvals_supported
        return manager

    @staticmethod
    def approval_card(manager, question):
        """A runtime approval's card still waiting, its ask acknowledged and released."""
        card = questions.Card(definition={"id": question}, conversation="c", native_id=f"n-{question}",
                              session_key="s", entry=types.SimpleNamespace(), native=None, ask_id=f"a-{question}")
        manager.cards[question] = card
        manager.approval_ids.add(question)
        return card

    async def test_a_restart_keeps_an_approval_update_from_a_bridge_without_runtime_approvals(self):
        # Finding 4: a `cancelled` update with no answer, its ask acknowledged, carried
        # nothing a restarted channel read as a runtime approval's: replayed to a bridge
        # that takes questions alone.
        live = self.channel(runtime_approvals_supported=True)
        card = self.approval_card(live, "q-1")
        self.assertTrue(await live._settle(card, "cancelled"))
        restarted = self.channel(runtime_approvals_supported=False)
        self.assertEqual([m for m in restarted.prepare_replay() if restarted.can_deliver(m)], [])
        capable = self.channel(runtime_approvals_supported=True)
        self.assertEqual([m["id"] for m in capable.prepare_replay() if capable.can_deliver(m)], [card.update["id"]])

    async def test_a_restart_replays_a_questions_cancellation_to_a_bridge_with_questions_alone(self):
        # Review 1225, finding 1: an ordinary question's `cancelled` update, saved after its
        # ask was acknowledged, was kept with no kind, as the plugin before kinds were kept
        # kept it: a restart read it as one that may be a runtime approval's
        # (`MAYBE_APPROVAL`) and kept it from a bridge with questions alone. Now the channel
        # keeps the kind it knows as it saves the update, and a restart reads that.
        live = self.channel(runtime_approvals_supported=False)
        definition = {"id": "q-1", "text": "Which one?", "choices": ["A", "B"], "multiple": False}
        ask = protocol.message("question.ask", conversation="c", question=definition)
        card = questions.Card(definition=definition, conversation="c", native_id="n-1", session_key="s",
                              entry=types.SimpleNamespace(), native=None, ask_id=ask["id"])
        live.cards["q-1"] = card
        self.assertTrue(await live._emit(ask))
        self.assertTrue(live.outbox.acknowledge(ask["id"]))
        live.acknowledge(ask["id"])
        self.assertTrue(await live._settle(card, "cancelled"))
        for _ in range(2):
            # A second restart reads the same: what the first read is kept.
            restarted = self.channel(runtime_approvals_supported=False)
            self.assertEqual([m["id"] for m in restarted.prepare_replay() if restarted.can_deliver(m)],
                             [card.update["id"]])
            self.assertEqual(restarted.maybe_approvals, frozenset())
            # Counted with text, as the live channel counted it: a one-slot outbox is full.
            self.assertFalse(restarted.outbox.put(protocol.message_out("c", "a reply after the restart")))

    async def test_a_legacy_question_record_keeps_its_kind_once_its_ask_is_acknowledged(self):
        # The same for a record kept before kinds were: an update the first opening read as
        # an ordinary question's from its ask beside it is still one after that ask is
        # acknowledged, so a second restart does not read it as one that may be an approval's.
        clarify = protocol.message("question.ask", conversation="c", question={
            "id": "q-1", "text": "Which one?", "choices": ["A", "B"], "multiple": False})
        update = protocol.message("question.update", question="q-1", state="cancelled")
        self.legacy(clarify, update)
        first = self.channel(runtime_approvals_supported=False, limit=2)
        self.assertEqual([m["id"] for m in first.prepare_replay() if first.can_deliver(m)],
                         [clarify["id"], update["id"]])
        self.assertTrue(first.outbox.acknowledge(clarify["id"]))
        second = self.channel(runtime_approvals_supported=False, limit=2)
        self.assertEqual([m["id"] for m in second.prepare_replay() if second.can_deliver(m)], [update["id"]])

    async def test_a_sync_after_a_restart_leaves_a_kept_outcome_to_the_replay(self):
        # Review 1225, gap: after a restart the replay wrote the kept `cancelled`, then the
        # bridge's sync about the same question, which the channel no longer holds a card
        # for, saved and wrote a redundant `expired`. Now a question whose outcome the
        # outbox keeps for this bridge is left to that outcome; once it is acknowledged, a
        # sync reads `expired` as for any question the channel no longer has. A kept outcome
        # the bridge cannot take still leaves it `expired`
        # (`test_a_bridge_without_runtime_approvals_still_reads_the_end_of_a_question_it_syncs`).
        live = self.channel(runtime_approvals_supported=True, limit=10)
        card = self.approval_card(live, "q-1")
        self.assertTrue(await live._settle(card, "cancelled"))
        restarted = self.channel(runtime_approvals_supported=True, limit=10)
        self.assertEqual([(m["question"], m["state"]) for m in restarted.prepare_replay()
                          if restarted.can_deliver(m)], [("q-1", "cancelled")])
        await restarted.sync(["q-1"])
        restarted.write.assert_not_awaited()
        self.assertEqual([m["id"] for m in restarted.outbox.pending()], [card.update["id"]])
        self.assertTrue(restarted.outbox.acknowledge(card.update["id"]))
        await restarted.sync(["q-1"])
        (written,) = [call.args[0] for call in restarted.write.await_args_list]
        self.assertEqual((written["question"], written["state"]), ("q-1", "expired"))

    async def test_a_restart_does_not_count_an_update_its_bridge_cannot_take(self):
        # Finding 1: the live channel exempted the saved update of a card it held; a
        # restarted one, holding no card, counted it, and refused text in a one-slot outbox.
        live = self.channel(runtime_approvals_supported=False)
        card = self.approval_card(live, "q-1")
        self.assertTrue(await live._settle(card, "resolved"))
        text = protocol.message_out("c", "a reply")
        self.assertTrue(live.outbox.put(text))
        self.assertTrue(live.outbox.acknowledge(text["id"]))
        restarted = self.channel(runtime_approvals_supported=False)
        self.assertEqual([m for m in restarted.prepare_replay() if restarted.can_deliver(m)], [])
        self.assertTrue(restarted.outbox.put(protocol.message_out("c", "a reply after the restart")))

    async def test_a_sync_whose_report_finds_no_room_keeps_the_update_saved(self):
        # Finding 1: `question.sync` on a closed card replaced the update the card tracks
        # even though saving the replacement failed; the saved one, no longer tracked, was
        # then counted once the bridge lacked `runtime_approvals`, and text was refused.
        manager = self.channel(runtime_approvals_supported=True)
        card = self.approval_card(manager, "q-1")
        self.assertTrue(await manager._settle(card, "cancelled"))
        saved = card.update
        await manager.sync(["q-1"])
        self.assertIs(card.update, saved)
        self.assertTrue(card.queued)
        self.assertEqual([m["id"] for m in manager.outbox.pending()], [saved["id"]])
        manager.bridge_runtime_supports = False
        self.assertTrue(manager.outbox.put(protocol.message_out("c", "a reply")))
        # Its acknowledgement still releases the card.
        manager.acknowledge(saved["id"])
        self.assertNotIn("q-1", manager.cards)

    async def test_updates_a_bridge_cannot_take_have_a_bounded_budget(self):
        # Finding 3: the exemption grew with the cards the channel held: 25 cards closed
        # under a bridge without `runtime_approvals` and one reply all went past a limit
        # of one. Now such updates have a budget of their own, the limit: the outbox keeps
        # at most twice its limit, and an update past it waits unsaved, as in a full outbox.
        manager = self.channel(runtime_approvals_supported=False)
        cards = [self.approval_card(manager, f"q-{i}") for i in range(25)]
        for card in cards:
            await manager._settle(card, "cancelled")
        self.assertTrue(manager.outbox.put(protocol.message_out("c", "a reply")))
        self.assertFalse(manager.outbox.put(protocol.message_out("c", "another reply")))
        self.assertEqual(len(manager.outbox.pending()), 2)
        self.assertEqual([card.queued for card in cards], [True] + [False] * 24)
        manager.write.assert_not_awaited()

    def legacy(self, *messages):
        """`messages` kept as the plugin before kinds were kept kept them: no kind."""
        legacy = LegacyOutbox(self.folder)
        for message in messages:
            self.assertTrue(legacy.put(message))
        return [message["id"] for message in messages]

    @staticmethod
    def legacy_approval_ask(question):
        return protocol.message("question.ask", conversation="c", question={
            "id": question, "text": "A command needs approval", "choices": [], "multiple": False,
            "approval": {"command": "echo test", "reason": "Native test reason", "actions": ["once", "deny"]}})

    async def test_an_upgrade_keeps_a_legacy_approval_record_out_of_the_room_text_needs(self):
        # Review 1203, finding 1: a record of a runtime approval's, saved by the plugin
        # before kinds were kept, was counted with text after the upgrade: with a bridge
        # without `runtime_approvals`, which never acknowledges it, a one-slot outbox
        # refused text for good. A `cancelled` update with no ask beside it was also
        # replayed to that bridge. Now the channel reads which legacy records are a runtime
        # approval's as it opens the outbox, and keeps an update it cannot tell (no answer,
        # no ask beside it) for a bridge that takes runtime approvals, apart from text.
        cases = {
            "resolved": [protocol.message("question.update", question="q-1", state="resolved")],
            "approval answer": [protocol.message("question.update", question="q-1", state="answered",
                                                 answer={"kind": "approval", "action": "deny"})],
            "after its ask": [self.legacy_approval_ask("q-1"),
                              protocol.message("question.update", question="q-1", state="cancelled")],
            "cannot tell": [protocol.message("question.update", question="q-1", state="cancelled")],
        }
        for case, messages in cases.items():
            with self.subTest(case=case):
                self.folder = tempfile.mkdtemp()
                kept = self.legacy(*messages)
                restarted = self.channel(runtime_approvals_supported=False)
                self.assertEqual([m for m in restarted.prepare_replay() if restarted.can_deliver(m)], [])
                self.assertTrue(restarted.outbox.put(protocol.message_out("c", "a reply after the upgrade")))
                capable = self.channel(runtime_approvals_supported=True)
                self.assertEqual([m["id"] for m in capable.prepare_replay()
                                  if capable.can_deliver(m) and m["type"].startswith("question.")], kept)

    async def test_a_bridge_without_runtime_approvals_still_reads_the_end_of_a_question_it_syncs(self):
        # The legacy update the channel cannot tell is kept from a bridge without
        # `runtime_approvals`, but its question is not taken for a runtime approval's: such
        # a bridge never kept one, so a question it asks about is a question of its own,
        # and it still reads that it is over, as for any question the channel no longer has.
        self.legacy(protocol.message("question.update", question="q-1", state="cancelled"))
        restarted = self.channel(runtime_approvals_supported=False)
        self.assertEqual([m for m in restarted.prepare_replay() if restarted.can_deliver(m)], [])
        await restarted.sync(["q-1"])
        (written,) = [call.args[0] for call in restarted.write.await_args_list]
        self.assertEqual((written["type"], written["question"], written["state"]), ("question.update", "q-1", "expired"))

    async def test_an_upgrade_still_counts_and_sends_a_legacy_record_of_a_question(self):
        # The other side of the same: a legacy record shown to be no runtime approval's
        # (text, a question's ask or an answer of a question's) still counts with text, and
        # still reaches a bridge that takes questions alone.
        clarify = protocol.message("question.ask", conversation="c", question={
            "id": "q-1", "text": "Which one?", "choices": ["A", "B"], "multiple": False})
        cases = {
            "text": [protocol.message_out("c", "a reply before the upgrade")],
            "answered": [protocol.message("question.update", question="q-1", state="answered",
                                          answer={"kind": "text", "text": "this one"})],
            "skipped": [protocol.message("question.update", question="q-1", state="skipped")],
            "after its ask": [clarify, protocol.message("question.update", question="q-1", state="cancelled")],
        }
        for case, messages in cases.items():
            with self.subTest(case=case):
                self.folder = tempfile.mkdtemp()
                kept = self.legacy(*messages)
                restarted = self.channel(runtime_approvals_supported=False)
                self.assertEqual([m["id"] for m in restarted.prepare_replay() if restarted.can_deliver(m)], kept)
                self.assertFalse(restarted.outbox.put(protocol.message_out("c", "a reply after the upgrade")))

    async def test_a_kept_record_that_is_no_message_is_set_aside_before_the_replay(self):
        # Review 1203, finding 5: a saved JSON object with an id alone made the replay
        # raise `KeyError('type')`, the record still pending, so every hello raised again.
        # Now such a record, and a question message missing what the replay reads, is set
        # aside, and the replay goes on.
        (good,) = self.legacy(protocol.message("question.update", question="q-1", state="resolved"))
        broken = [{}, {"type": "question.update"}, {"type": "question.update", "question": "q-2"},
                  {"type": "question.ask", "question": "not an object"}, {"type": "question.ask", "question": {}}]
        for number, record in enumerate(broken, start=2):
            record["id"] = str(uuid.uuid4())
            with open(os.path.join(self.folder, f"{number:012d}-{record['id']}.json"), "w") as f:
                json.dump(record, f)
        with self.assertLogs("enclos.outbox", "WARNING") as logs:
            manager = self.channel(runtime_approvals_supported=True)
            replay = manager.prepare_replay()
        self.assertEqual([m["id"] for m in replay], [good])
        self.assertEqual(sum("set aside" in r.getMessage() for r in logs.records), len(broken))
        self.assertEqual(sum(name.endswith(".set-aside") for name in os.listdir(self.folder)), len(broken))


class ApprovalOutcomesKeepTheirRoom(AuthorityFixture):
    """Review 1203, finding 3: a runtime approval's card was published whatever room its
    outcome would find. With a bridge that cannot take runtime approvals, so never
    acknowledges their updates, the outcome of a card past the budget waited in memory,
    and a restart, however graceful, lost it: the bridge's next sync read `expired`. Now
    the ask of a runtime approval is saved only where its outcome has room kept too, and
    that room is the outcome's whatever else is saved meanwhile: a card that cannot have it
    is not published, as in a full outbox."""

    async def test_every_published_approval_keeps_its_outcome_across_a_restart(self):
        for limit in (1, 2, 3):
            with self.subTest(limit=limit):
                await self.asyncSetUp()
                outbox = self.adapter._outbox
                outbox._limit = limit
                self.rows = [{**SNAPSHOT, "request_id": f"request-{i}"} for i in range(1, 4)]
                self.authority = [{**AUTHORITY, "request_id": f"request-{i}"} for i in range(1, 4)]
                published = []
                for i in range(1, 4):
                    asked = prompt()
                    asked.request_id = f"request-{i}"
                    with self.assertNoLogs(questions.logger, "ERROR"):
                        saved, question = await self.manager.ask_approval(asked)
                    # One that finds no room for its card goes as text, denied
                    # (`test_an_approval_whose_card_finds_no_room_is_denied_and_explained`).
                    self.assertTrue(saved)
                    if question is None:
                        continue
                    card = self.manager.cards[question]
                    published.append(card)
                    # The bridge keeps the ask and acknowledges it.
                    self.assertTrue(outbox.acknowledge(card.ask_id))
                    self.manager.acknowledge(card.ask_id)
                # The bridge connected next takes no runtime approvals; the channel stops.
                self.manager.bridge_runtime_supports = False
                await self.manager.close()
                self.assertEqual([card.state for card in published], ["cancelled"] * len(published))
                restarted = questions.Manager(Outbox(outbox._folder, limit=limit), AsyncMock(), AsyncMock())
                restarted.bridge_runtime_supports = True
                replayed = {m["question"]: m["state"] for m in restarted.prepare_replay()
                            if m["type"] == "question.update"}
                self.assertEqual(replayed, {card.definition["id"]: "cancelled" for card in published})
                # Each card takes room for its ask and its outcome until the outcome is saved.
                self.assertEqual(len(published), limit - 1)

    async def test_an_approval_whose_card_finds_no_room_is_denied_and_explained(self):
        # Review 1225, finding 3: with room for one message, an empty outbox could never
        # keep an approval's ask and the room for its outcome. The card was not published,
        # and nothing else was done: Hermes was not denied, and the person read nothing.
        # Now such an approval goes as any approval no card shows: denied by its exact
        # request, and sent as text that shows the command and says it was denied.
        for limit, failure in ((1, None), (1000, OSError("synthetic: the disk is full"))):
            with self.subTest(limit=limit, failure=failure):
                await self.asyncSetUp()
                outbox = self.adapter._outbox
                outbox._limit = limit
                with patch.object(outbox, "put", side_effect=failure) if failure else contextlib.nullcontext(), \
                        self.assertLogs(questions.logger, "WARNING") as logs:
                    saved, question = await self.manager.ask_approval(prompt())
                self.assertEqual((saved, question), (True, None))
                self.assertEqual(self.manager.cards, {})
                self.assertEqual(self.manager.approval_ids, set())
                self.assertEqual(self.manager.reserved(), {questions.APPROVAL: 0})
                self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                self.assertEqual(self.written("question.ask"), [])
                self.assertEqual(outbox.pending(), [])
                # One message, which the empty one-slot outbox can take: the outbox's own
                # room is tried in `ApprovalTextThroughABoundedOutbox`.
                self.assertEqual(len(self.sent()), 1)
                self.assertIn("echo test", self.sent()[0])
                self.assertTrue(self.sent()[0].endswith(runtime_approvals.DENIED))
                self.assertTrue(any("no card" in r.getMessage() for r in logs.records))

    async def test_text_cannot_take_the_room_kept_for_an_outcome(self):
        outbox = self.adapter._outbox
        outbox._limit = 2
        card = await self.card()
        self.assertTrue(outbox.acknowledge(card.ask_id))
        self.assertTrue(outbox.put(protocol.message_out("c", "a reply")))
        self.assertFalse(outbox.put(protocol.message_out("c", "another reply")))
        self.manager.bridge_runtime_supports = False
        await self.manager.close()
        self.assertTrue(card.queued)
        self.assertEqual([(m["type"], m.get("state")) for m in outbox.pending()],
                         [("message.out", None), ("question.update", "cancelled")])


class BoundedOutboxFixture(StoppingAdapterFixture):
    """An adapter whose outbox has room for `limit` messages, `fillers` of them taken."""

    def adapter_with(self, limit, fillers=0):
        bridge = StallingBridge(lambda frame: False)
        adapter = self.stopping_adapter(bridge, 60.0)
        adapter._outbox._limit = limit
        filled = [protocol.message_out("c", f"an earlier reply {n}") for n in range(fillers)]
        for message in filled:
            self.assertTrue(adapter._outbox.put(message))
        return adapter, bridge, filled

    def no_card(self):
        """Hermes's queue cannot be read: no card shows the approval, which is denied by
        its exact request and sent as text."""
        self.unreadable()

    def approval_texts(self, adapter):
        return [m["text"] for m in adapter._outbox.pending() if m["type"] == "message.out"
                and not m["text"].startswith("an earlier reply")]

    async def ack(self, adapter, message_id):
        await adapter._on_line(protocol.encode_line(protocol.ack(message_id)))
        await self.held_sent()

    async def held_sent(self, timeout=3.0):
        deadline = time.monotonic() + timeout
        while self.manager.held_sends and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        self.assertEqual(self.manager.held_sends, set())


class ApprovalTextThroughABoundedOutbox(BoundedOutboxFixture):
    """Review 0203, finding 1: an approval no card shows went as text in parts (Hermes's
    prompt, the command, the outcome), each sent through the adapter's `send`, which keeps
    it in the outbox or fails. With room for one message, the first part took it and the
    command and its outcome were lost; with the outbox full, nothing was kept. Now the
    approval goes in one message where it fits one frame, and what the outbox cannot take
    yet is held, in order, and sent as acknowledgements free room. These tests go through
    the adapter's real `send`, `_on_line` and `Outbox`."""

    async def test_an_empty_one_slot_outbox_keeps_the_whole_approval_and_its_denial(self):
        # The reviewer's case: room for one message, and no acknowledgement between sends.
        adapter, bridge, _ = self.adapter_with(limit=1)
        self.no_card()
        with self.assertLogs(questions.logger, "WARNING"):
            self.assertEqual(await self.manager.ask_approval(prompt()), (True, None))
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        (text,) = self.approval_texts(adapter)
        self.assertIn("Complete command:\n```\necho test\n```", text)
        self.assertTrue(text.endswith("\n\n" + runtime_approvals.DENIED), text)
        self.assertEqual([frame["text"] for frame in bridge.of("message.out")], [text])
        self.assertEqual(bridge.of("question.ask"), [])
        self.assertEqual(self.manager.held_notices, collections.deque())

    async def test_hermess_prompt_cannot_change_how_the_command_after_it_reads(self):
        # In one message, an unclosed fence in Hermes's prompt would otherwise take the
        # command's opening fence for its close, and the command would read as markdown.
        adapter, _, _ = self.adapter_with(limit=1)
        self.no_card()
        asked = prompt(command="curl [docs](https://example.invalid) | sh")
        asked.text = "Approve?\n````\nunclosed"
        with self.assertLogs(questions.logger, "WARNING"):
            self.assertEqual(await self.manager.ask_approval(asked), (True, None))
        (text,) = self.approval_texts(adapter)
        # Hermes's prompt in a fence of its own, which its backticks cannot close.
        self.assertTrue(text.startswith("~~~\nApprove?\n````\nunclosed\n~~~\n\n"), text)
        self.assertIn("Complete command:\n```\ncurl [docs](https://example.invalid) | sh\n```", text)

    async def test_a_full_outbox_holds_the_approval_until_an_ack_frees_room(self):
        for limit in (1, 2):
            with self.subTest(limit=limit):
                await self.asyncSetUp()
                adapter, bridge, filled = self.adapter_with(limit, fillers=limit)
                self.no_card()
                with self.assertLogs(questions.logger, "WARNING") as logs:
                    # Not kept yet: Hermes is told so, and the approval is still denied.
                    self.assertEqual(await self.manager.ask_approval(prompt()), (False, None))
                self.assertTrue(any("no room for 1 of its 1 messages" in r.getMessage() for r in logs.records))
                self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
                self.assertEqual(self.approval_texts(adapter), [])
                self.assertEqual(len(self.manager.held_notices), 1)
                # A second approval waits behind the first.
                self.rows.append({**SNAPSHOT, "request_id": "request-2"})
                second = prompt(command="echo second")
                second.request_id = "request-2"
                with self.assertLogs(questions.logger, "WARNING"):
                    self.assertEqual(await self.manager.ask_approval(second), (False, None))
                self.assertEqual(len(self.manager.held_notices), 2)
                # Each acknowledgement frees one slot, which the oldest held approval takes.
                await self.ack(adapter, filled[0]["id"])
                (first,) = self.approval_texts(adapter)
                self.assertIn("```\necho test\n```", first)
                self.assertTrue(first.endswith(runtime_approvals.DENIED))
                self.assertEqual(len(self.manager.held_notices), 1)
                await self.ack(adapter, filled[-1]["id"] if limit == 2 else
                               next(m["id"] for m in adapter._outbox.pending()))
                texts = [frame["text"] for frame in bridge.of("message.out")]
                self.assertEqual(len(texts), 2)
                self.assertIn("```\necho test\n```", texts[0])
                self.assertIn("```\necho second\n```", texts[1])
                self.assertEqual(self.manager.held_notices, collections.deque())
                # Sent once: another acknowledgement sends nothing again.
                await self.ack(adapter, adapter._outbox.pending()[-1]["id"])
                self.assertEqual(len(bridge.of("message.out")), 2)

    async def test_an_approval_too_long_for_one_message_goes_in_parts_as_room_frees(self):
        adapter, bridge, _ = self.adapter_with(limit=1)
        self.no_card()
        command = "echo " + "x" * (questions.MAX_APPROVAL_FRAME_BYTES + 100)
        with self.assertLogs(questions.logger, "WARNING"):
            self.assertEqual(await self.manager.ask_approval(prompt(command=command)), (False, None))
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        held = len(self.manager.held_notices[0].parts)
        self.assertGreaterEqual(held, 3)
        # The bridge acknowledges each part it reads: the next one is kept then, in order.
        for _ in range(held):
            (kept,) = adapter._outbox.pending()
            await self.ack(adapter, kept["id"])
        self.assertEqual(self.manager.held_notices, collections.deque())
        texts = [frame["text"] for frame in bridge.of("message.out")]
        self.assertEqual(len(texts), held + 1)
        commands = [text for text in texts if text.startswith("Command, part ")]
        self.assertEqual("".join(text.split("\n", 2)[2].rsplit("\n", 1)[0] for text in commands), command)
        self.assertEqual(texts[-1], runtime_approvals.DENIED)

    async def test_what_is_held_goes_at_a_hello_and_at_a_stop(self):
        for when in ("hello", "stop"):
            with self.subTest(when):
                await self.asyncSetUp()
                adapter, bridge, filled = self.adapter_with(limit=1, fillers=1)
                self.no_card()
                with self.assertLogs(questions.logger, "WARNING"):
                    self.assertEqual(await self.manager.ask_approval(prompt()), (False, None))
                # The bridge acknowledged it on a connection now gone; nothing was freed here.
                self.assertTrue(adapter._outbox.acknowledge(filled[0]["id"]))
                if when == "hello":
                    self.manager.resend_owed()
                    await self.held_sent()
                else:
                    await self.manager.close()
                (text,) = self.approval_texts(adapter)
                self.assertTrue(text.endswith(runtime_approvals.DENIED))
                self.assertEqual(self.manager.held_notices, collections.deque())

    async def test_a_stop_logs_what_it_still_holds_and_keeps_it(self):
        adapter, _, filled = self.adapter_with(limit=1, fillers=1)
        self.no_card()
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.ask_approval(prompt())
        with self.assertLogs(questions.logger, "WARNING") as logs:
            await self.manager.close()
        # Review 0218, finding 2: kept on disk for the next process too.
        self.assertTrue(any("kept on disk for the next process" in r.getMessage() for r in logs.records))
        self.assertEqual(len(self.manager.held_notices), 1)
        # The channel goes on: the next acknowledgement sends it.
        await self.ack(adapter, filled[0]["id"])
        self.assertEqual(len(self.approval_texts(adapter)), 1)

    async def test_a_stop_awaits_the_held_sends_started_before_it(self):
        # Review 20261203, L1: `close` took the held sends' lock but did not await them. A
        # send started just before it (`resend_owed`), not yet waiting for that lock, ran
        # only after the close had returned, and could be left pending as the loop stopped.
        adapter, _, _ = self.adapter_with(limit=1, fillers=1)
        self.no_card()
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.ask_approval(prompt())
        self.manager.resend_owed()
        (started,) = self.manager.held_sends
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.close()
        self.assertTrue(started.done())
        self.assertEqual(self.manager.held_sends, set())
        # The outbox is still full: the approval stays held, not lost.
        self.assertEqual(len(self.manager.held_notices), 1)
        self.assertEqual(self.approval_texts(adapter), [])

    async def test_a_part_whose_send_raises_is_not_sent_again(self):
        adapter, _, filled = self.adapter_with(limit=1, fillers=1)
        self.no_card()
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.ask_approval(prompt())
        adapter._outbox.acknowledge(filled[0]["id"])
        with patch.object(self.manager, "send", AsyncMock(side_effect=RuntimeError("synthetic"))) as send, \
                self.assertLogs(questions.logger, "ERROR"):
            self.manager.resend_owed()
            await self.held_sent()
        self.assertEqual(send.await_count, 1)
        self.assertEqual(self.manager.held_notices, collections.deque())
        self.manager.resend_owed()
        await self.held_sent()
        self.assertEqual(self.approval_texts(adapter), [])

    async def test_no_more_approvals_are_held_than_the_bound(self):
        adapter, _, _ = self.adapter_with(limit=1, fillers=1)
        self.no_card()
        with self.assertLogs(questions.logger, "WARNING"):
            for _ in range(questions.MAX_HELD_NOTICES):
                self.assertEqual(await self.manager.ask_approval(prompt()), (False, None))
        with self.assertLogs(questions.logger, "ERROR") as logs:
            self.assertEqual(await self.manager.ask_approval(prompt()), (False, None))
        self.assertTrue(any("already wait for room" in r.getMessage() for r in logs.records))
        self.assertEqual(len(self.manager.held_notices), questions.MAX_HELD_NOTICES)


class HeldApprovalTextSurvivesARestart(BoundedOutboxFixture):
    """Review 0218, finding 2: with a full outbox, an approval no card shows was denied at
    once and its text held in memory alone. A process that ended before the outbox had
    room lost it: the next one replayed what the outbox kept and never said the command
    was denied, and of a long command it kept the first parts without the rest. Now what
    is held is kept on disk beside the outbox, each part under the id it is sent with, and
    the next process sends it, in order, once. These go through the adapter's real `send`,
    `_on_line` and `Outbox`; a restart is a new adapter and channel over the same folder,
    the old one holding nothing more in memory."""

    def held_file(self):
        return os.path.join(self.adapter._outbox._folder, "held-text.json")

    def restart(self, limit):
        old = self.manager
        old.held_notices.clear()
        self.adapter._outbox = Outbox(self.adapter._outbox._folder, limit=limit)
        bridge = StallingBridge(lambda frame: False)
        return self.stopping_adapter(bridge, 60.0), bridge

    async def hello(self, adapter):
        """What the adapter does at a bridge's hello, after its own hello (`_serve`)."""
        for message in self.manager.prepare_replay():
            if self.manager.can_deliver(message):
                await adapter._write(protocol.for_bridge(message, False))
        await self.manager.fallback_cards()
        await self.manager.outbox_freed()
        await self.held_sent()

    @staticmethod
    def delivered(*bridges):
        """The texts the bridges stored, once each: the bridge drops an id it has."""
        seen, texts = set(), []
        for bridge in bridges:
            for frame in bridge.of("message.out"):
                if frame["id"] not in seen:
                    seen.add(frame["id"])
                    texts.append(frame["text"])
        return texts

    async def test_a_full_one_slot_outbox_s_whole_approval_and_denial_survive_a_restart(self):
        adapter, first, filled = self.adapter_with(limit=1, fillers=1)
        self.no_card()
        with self.assertLogs(questions.logger, "WARNING") as logs:
            self.assertEqual(await self.manager.ask_approval(prompt()), (False, None))
        self.assertTrue(any("kept on disk until then" in r.getMessage() for r in logs.records))
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        self.assertTrue(os.path.exists(self.held_file()))
        # A plugin rolled back to the one before reads only what the outbox kept.
        self.assertEqual([m["id"] for m in LegacyOutbox(adapter._outbox._folder).pending()], [filled[0]["id"]])
        adapter, second = self.restart(limit=1)
        self.assertEqual(len(self.manager.held_notices), 1)
        await self.hello(adapter)
        # The bridge reads what the outbox kept, and acknowledges it: room for the approval.
        self.assertEqual([frame["id"] for frame in second.of("message.out")], [filled[0]["id"]])
        await self.ack(adapter, filled[0]["id"])
        (text,) = self.approval_texts(adapter)
        self.assertIn("Complete command:\n```\necho test\n```", text)
        self.assertTrue(text.endswith("\n\n" + runtime_approvals.DENIED), text)
        self.assertEqual(self.delivered(first, second), [filled[0]["text"], text])
        self.assertEqual(self.manager.held_notices, collections.deque())
        self.assertFalse(os.path.exists(self.held_file()))
        # Another restart sends it once more only as the outbox's replay, under its id.
        adapter, third = self.restart(limit=1)
        self.assertEqual(self.manager.held_notices, collections.deque())
        await self.hello(adapter)
        self.assertEqual(self.delivered(first, second, third), [filled[0]["text"], text])

    async def test_a_long_approval_s_remaining_parts_survive_a_restart_in_order(self):
        adapter, first, _ = self.adapter_with(limit=1)
        self.no_card()
        command = "echo " + "x" * (questions.MAX_APPROVAL_FRAME_BYTES + 100)
        with self.assertLogs(questions.logger, "WARNING"):
            self.assertEqual(await self.manager.ask_approval(prompt(command=command)), (False, None))
        held = len(self.manager.held_notices[0].parts)
        self.assertGreaterEqual(held, 2)
        # The bridge acknowledges the first part; the second is kept; the process ends.
        (kept,) = adapter._outbox.pending()
        await self.ack(adapter, kept["id"])
        self.assertEqual(len(self.manager.held_notices[0].parts), held - 1)
        adapter, second = self.restart(limit=1)
        self.assertEqual(len(self.manager.held_notices[0].parts), held - 1)
        await self.hello(adapter)
        for _ in range(held - 1):
            (kept,) = adapter._outbox.pending()
            await self.ack(adapter, kept["id"])
        self.assertEqual(self.manager.held_notices, collections.deque())
        self.assertFalse(os.path.exists(self.held_file()))
        texts = self.delivered(first, second)
        self.assertEqual(len(texts), held + 1)
        commands = [text for text in texts if text.startswith("Command, part ")]
        self.assertEqual("".join(text.split("\n", 2)[2].rsplit("\n", 1)[0] for text in commands), command)
        self.assertEqual(texts[-1], runtime_approvals.DENIED)

    async def test_a_part_kept_before_the_disk_said_so_is_not_sent_twice(self):
        # The outbox kept a part, and the process ended before what is held on disk was
        # rewritten without it (here: that rewrite fails). The part's id says it is kept.
        adapter, first, filled = self.adapter_with(limit=1, fillers=1)
        self.no_card()
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.ask_approval(prompt())
        with patch.object(adapter._outbox, "keep_held_text", side_effect=OSError("synthetic: the disk fails")), \
                self.assertLogs(questions.logger, "ERROR") as logs:
            await self.ack(adapter, filled[0]["id"])
        self.assertTrue(any("could not be kept on disk" in r.getMessage() for r in logs.records))
        (text,) = self.approval_texts(adapter)
        self.assertTrue(os.path.exists(self.held_file()))
        adapter, second = self.restart(limit=1)
        self.assertEqual(self.manager.held_notices, collections.deque())
        self.assertFalse(os.path.exists(self.held_file()))
        await self.hello(adapter)
        self.assertEqual(self.approval_texts(adapter), [text])
        self.assertEqual(self.delivered(first, second), [text])

    async def test_an_approval_past_the_disk_bound_is_held_in_memory_and_said_lost_on_a_restart(self):
        adapter, _, filled = self.adapter_with(limit=1, fillers=1)
        self.no_card()
        with patch.object(questions, "MAX_HELD_TEXT_BYTES", 16), self.assertLogs(questions.logger, "WARNING") as logs:
            self.assertEqual(await self.manager.ask_approval(prompt()), (False, None))
        messages = [r.getMessage() for r in logs.records]
        self.assertTrue(any("too long to keep on disk" in m for m in messages), messages)
        self.assertTrue(any("lost if the process ends first" in m for m in messages), messages)
        self.assertFalse(os.path.exists(self.held_file()))
        with self.assertLogs(questions.logger, "ERROR") as logs:
            await self.manager.close()
        self.assertTrue(any("1 of them are lost if the process ends first" in r.getMessage() for r in logs.records))
        # The process goes on: room freed still sends it.
        await self.ack(adapter, filled[0]["id"])
        self.assertEqual(len(self.approval_texts(adapter)), 1)

    async def test_held_text_that_cannot_be_read_is_set_aside_and_said(self):
        self.adapter_with(limit=1)
        with open(self.held_file(), "w") as f:
            f.write('{"version": 1, "notices": [{"chat_id": "c"}]}')
        with self.assertLogs(questions.logger, "ERROR") as logs:
            self.restart(limit=1)
        self.assertTrue(any("could not be read" in r.getMessage() for r in logs.records))
        self.assertEqual(self.manager.held_notices, collections.deque())
        self.assertFalse(os.path.exists(self.held_file()))
        self.assertTrue(os.path.exists(self.held_file() + ".set-aside"))

    async def test_held_text_with_a_part_past_one_approval_frame_is_set_aside_and_said(self):
        # Review 20261203, L3: a part the bridge would take, but past the approval frame the
        # adapter's `send` keeps to, was held again, refused by every send and so held every
        # approval behind it. The channel never holds such a part: a file with one is not
        # what it kept, and is set aside and said, as any other it cannot read.
        self.adapter_with(limit=1)
        past = "x" * (questions.MAX_APPROVAL_FRAME_BYTES + 1)
        self.assertIsNone(protocol.unsendable(protocol.message_out("c", past)))
        held = {"version": questions.HELD_VERSION, "notices": [
            {"request_id": "request-1", "chat_id": "c", "lost": False, "parts": [[protocol.new_id(), past]]},
            {"request_id": "request-2", "chat_id": "c", "lost": False,
             "parts": [[protocol.new_id(), runtime_approvals.DENIED]]}]}
        with open(self.held_file(), "w") as f:
            json.dump(held, f)
        with self.assertLogs(questions.logger, "ERROR") as logs:
            self.restart(limit=1)
        self.assertTrue(any("could not be read" in r.getMessage() for r in logs.records))
        self.assertEqual(self.manager.held_notices, collections.deque())
        self.assertFalse(os.path.exists(self.held_file()))
        # Kept whole for whoever looks into it.
        with open(self.held_file() + ".set-aside") as f:
            self.assertEqual(json.load(f), held)


class PublishedCardsAreWatchedFromTheirSave(StoppingAdapterFixture):
    """Review 0203, finding 2: a card was watched only once the write of its ask ended.
    The caller cancelled while that write waited (the bridge reading slowly) left a card
    saved, its room for the outcome kept, with no watcher: Hermes's outcome never closed
    it, and the room stayed taken. Now a card is watched from the save of its ask on."""

    async def test_a_caller_cancelled_while_the_ask_is_written_leaves_the_card_watched(self):
        bridge = StallingBridge(lambda frame: frame["type"] == "question.ask")
        adapter = self.stopping_adapter(bridge, 60.0)
        observers = []
        self.native.observe_gateway_settle = Mock(
            side_effect=lambda session_key, request_id, settled: observers.append(settled) or True)
        asking = asyncio.create_task(self.manager.ask_approval(prompt()))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        (card,) = self.manager.cards.values()
        self.assertTrue(card.reserved)
        self.assertEqual(len(self.manager.tasks), 1)
        asking.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asking
        (ask,) = [m for m in adapter._outbox.pending() if m["type"] == "question.ask"]
        self.assertEqual(len(self.manager.tasks), 1)
        bridge.reading.set()
        # Hermes settles the request: the watcher closes the card, its outcome taking the
        # room kept for it.
        self.rows.clear()
        await asyncio.to_thread(observers[0], "timeout")
        await self.closed(card)
        self.assertEqual(card.state, "expired")
        self.assertFalse(card.reserved)
        self.assertTrue(card.queued)
        self.assertEqual(self.manager.reserved(), {questions.APPROVAL: 0})
        self.assertEqual([(m["type"], m.get("state")) for m in adapter._outbox.pending()],
                         [("question.ask", None), ("question.update", "expired")])
        self.assertEqual(bridge.of("question.update")[-1]["state"], "expired")
        self.assertEqual(ask["id"], card.ask_id)

    async def test_a_caller_cancelled_before_the_write_lock_still_writes_the_ask_before_its_outcome(self):
        # Review 0218, finding 1: the caller cancelled while its ask waited for the
        # adapter's write lock, not yet written, left the ask unwritten on this connection.
        # The watcher then wrote the card's outcome alone: the bridge, which knows no such
        # question, answered `not_found` and acknowledged it, and the outcome was gone. Now
        # the ask is written by a task of its own, and the outcome only after it.
        bridge = QuestionStoreBridge()
        adapter = self.stopping_adapter(bridge, 60.0)
        observers = []
        self.native.observe_gateway_settle = Mock(
            side_effect=lambda session_key, request_id, settled: observers.append(settled) or True)
        await adapter._lock.acquire()
        try:
            asking = asyncio.create_task(self.manager.ask_approval(prompt()))
            deadline = time.monotonic() + 3.0
            while not self.manager.cards and time.monotonic() < deadline:
                await asyncio.sleep(0)
            (card,) = self.manager.cards.values()
            # Saved, and waiting for the lock: cancelled before anything is written.
            self.assertEqual([m["type"] for m in adapter._outbox.pending()], ["question.ask"])
            await asyncio.sleep(0.01)
            asking.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await asking
            # Hermes's timeout settles the request; the watcher closes the card.
            self.rows.clear()
            await asyncio.to_thread(observers[0], "timeout")
            await self.closed(card)
            self.assertEqual(card.state, "expired")
            self.assertTrue(card.queued)
            self.assertEqual(bridge.frames, [])
        finally:
            adapter._lock.release()
        deadline = time.monotonic() + 3.0
        while len(bridge.frames) < 2 and time.monotonic() < deadline:
            await asyncio.sleep(0.01)
        await bridge.answer(adapter)
        self.assertEqual([frame["type"] for frame in bridge.frames], ["question.ask", "question.update"])
        self.assertEqual(bridge.questions, {card.definition["id"]: "expired"})
        self.assertEqual(adapter._outbox.pending(), [])
        self.assertEqual(self.manager.ask_writes, set())

    async def test_a_question_or_a_confirmation_asked_so_is_watched_too(self):
        # The same for an ordinary question's card: watched from its save.
        bridge = StallingBridge(lambda frame: frame["type"] == "question.ask")
        self.stopping_adapter(bridge, 60.0)
        entry = types.SimpleNamespace(session_key="s", choices=["a", "b"], multi_select=False,
                                      event=asyncio.Event(), response=None)
        native = types.SimpleNamespace(get_pending=Mock(return_value=entry), SKIPPED="SKIPPED",
                                       CANCELLED="CANCELLED", resolve_gateway_clarify=Mock(return_value=True),
                                       mark_awaiting_text=Mock())
        self.manager.native = lambda: native
        self.manager.bridge_supports = True
        asking = asyncio.create_task(self.manager.ask("c", "Which?", ["a", "b"], "clarify-1", "s"))
        await asyncio.wait_for(bridge.stalled.wait(), 3.0)
        (card,) = self.manager.cards.values()
        self.assertEqual(len(self.manager.tasks), 1)
        asking.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await asking
        bridge.reading.set()
        # Hermes answers it elsewhere: its entry is gone, and the watcher closes the card.
        entry.response = "a"
        native.get_pending.return_value = None
        await self.closed(card)
        self.assertEqual((card.state, card.answer), ("answered", {"kind": "choices", "indices": [0]}))
        self.assertTrue(card.queued)


class ConditionalTimeoutWording(unittest.TestCase):
    """Where the channel's Deny is not confirmed, Hermes may still wait, and an authorized
    native decision may still reach it: its timeout denies the command only where none
    does. No such text says the command was denied, or will be whatever happens."""

    def test_unconfirmed_texts_say_the_timeout_denies_only_without_a_decision(self):
        for name in ("WAITING", "NOT_ANSWERABLE_WAITING", "NOT_SETTLED_DENY", "NOT_SIGNED_UNCONFIRMED",
                     "UNKNOWN_CLOSED", "UNKNOWN_CLOSED_AUTOMATIC", "UNKNOWN_CLOSED_BOTH",
                     "UNKNOWN_STOPPED", "UNKNOWN_STOPPED_AUTOMATIC", "UNKNOWN_STOPPED_BOTH"):
            with self.subTest(name):
                text = getattr(runtime_approvals, name)
                self.assertIn("no decision reaches it before it stops waiting", text)
                self.assertNotIn("denies it when it stops waiting", text)
                self.assertNotIn("is denied when it stops waiting", text)
                self.assertNotIn("denied the command", text)
                self.assertNotIn("was denied.", text)
        self.assertIn("denied the command", runtime_approvals.NOT_SIGNED)
        self.assertNotIn("denied", runtime_approvals.NOT_SIGNED_CLOSED)
        self.assertNotIn("resolved", runtime_approvals.UNKNOWN_CLOSED)


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography, which Hermes ships")
class SignedGrantsNeedHermesToPinAndKeepApproversOnly(AuthorityFixture):
    """The bridge's own signature on a grant (ADR 0060) proves the host's person, not that
    Hermes would let them approve: where Hermes does not show that it pins and keeps
    `approvals.approvers_only` for each request, a signed grant settles nothing, whatever
    the request's authority or Hermes's settings say, and a signed Deny still answers.
    Hermes's settings are never read (`AuthorityFixture` fails a test that reads them)."""

    async def asyncSetUp(self):
        key, self.sign = signer()
        self.decisions = decisions.load(key, "lab", "main")
        await super().asyncSetUp()

    def signed(self, card, action):
        return self.sign(self.answer(card, action), card)

    def unrestricted(self, request_id="request-1"):
        """The authority Hermes pins to a request raised with nothing reserved: the
        wildcard list, and no `approvers_only` (Hermes pins it only when it is set)."""
        authority = {**AUTHORITY, "request_id": request_id, "approvers": ["*"]}
        del authority["approvers_only"]
        return authority

    async def assert_signed_grants_settle_nothing(self, card):
        # Why: Hermes does not show that it keeps `approvers_only`, or it reserves approving.
        why = runtime_approvals.NOT_KEPT if card.entry.unkept else runtime_approvals.NOT_APPROVER
        self.assertEqual(card.definition["text"], runtime_approvals.UNKEPT_TEXT if card.entry.unkept
                         else runtime_approvals.RESTRICTED_TEXT)
        self.assertEqual(card.definition["approval"]["actions"], ["deny"])
        for action in ("once", "session", "always"):
            message = self.signed(card, action)
            await self.manager.answer(message)
            self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["of"]),
                             ("bad_message", message["id"]))
        # A card that had offered every grant: the signature holds (the offered actions
        # are not signed), and the grant is still refused before Hermes is asked.
        card.definition["approval"]["actions"] = list(runtime_approvals.ACTIONS)
        for action in ("once", "session", "always"):
            message = self.signed(card, action)
            with self.assertLogs(questions.logger, "WARNING"):
                await self.manager.answer(message)
            # Refused as a grant, not as a decision the bridge did not sign.
            self.assertEqual((self.written("error")[-1]["code"], self.written("error")[-1]["of"],
                              self.written("error")[-1]["message"]), ("not_allowed", message["id"], why))
        card.definition["approval"]["actions"] = ["deny"]
        self.assertFalse([c for c in self.native.resolve_gateway_approval_card.call_args_list
                          if c.args[2] == card.native_id and c.args[1] != "deny"])
        self.assertEqual(card.state, "pending")
        self.assertIn(card.native_id, [row["request_id"] for row in self.rows])

    async def test_unrestricted_on_an_older_hermes_a_signed_grant_settles_nothing(self):
        self.older_check()
        self.authority = [self.unrestricted()]
        with self.assertLogs(runtime_approvals.logger, "WARNING"):
            card = await self.card()
        await self.assert_signed_grants_settle_nothing(card)
        message = self.signed(card, "deny")
        await self.manager.answer(message)
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")
        update = self.written("question.update")[-1]
        self.assertEqual((update["of"], update["answer"]), (message["id"], {"kind": "approval", "action": "deny"}))

    async def test_unrestricted_on_v0_23_6_a_signed_grant_still_approves(self):
        self.authority = [self.unrestricted()]
        card = await self.card()
        self.assertEqual(card.definition["approval"]["actions"], list(runtime_approvals.ACTIONS))
        message = self.signed(card, "always")
        await self.manager.answer(message)
        self.native.resolve_gateway_approval_card.assert_called_once_with(
            "session", "always", "request-1", actor_id=runtime_approvals.APP_ACTOR, extra=self.extra, admitted=True)
        update = self.written("question.update")[-1]
        self.assertEqual((update["of"], update["answer"]), (message["id"], {"kind": "approval", "action": "always"}))

    async def test_a_wildcard_list_under_approvers_only_gets_no_signed_grant(self):
        # v0.23.6 pins `approvers_only` with the wildcard list, and its check refuses the
        # app's actor: Hermes decides. A Hermes before it would let the app's actor approve
        # the wildcard list, and pins nothing that says otherwise: the channel refuses.
        for older in (False, True):
            with self.subTest(older=older):
                await self.asyncSetUp()
                self.may_answer.side_effect = lambda authority, *a, **k: authority.get("approvers_only") is not True
                self.authority = [{**AUTHORITY, "approvers": ["*"]}]
                if older:
                    self.older_check()
                with contextlib.ExitStack() as stack:
                    if older:
                        stack.enter_context(self.assertLogs(runtime_approvals.logger, "WARNING"))
                    card = await self.card()
                self.assertIs(card.entry.unkept, older)
                await self.assert_signed_grants_settle_nothing(card)

    async def test_a_policy_changed_after_the_request_is_not_the_requests(self):
        # The settings may change between a request and its binding, or be another
        # profile's: the channel reads none. v0.23.6 decides on what it pinned when the
        # request was raised: a request raised under `approvers_only` stays reserved after
        # the setting is lifted, and one raised without it stays open after it is set.
        # A Hermes before v0.23.6 pins nothing of it: every request is Deny-only.
        self.may_answer.side_effect = lambda authority, *a, **k: authority.get("approvers_only") is not True
        self.rows.append({**SNAPSHOT, "request_id": "request-2"})
        self.authority = [{**AUTHORITY, "approvers": ["*"]}, self.unrestricted("request-2")]
        reserved, opened = await self.card("request-1"), await self.card("request-2")
        await self.assert_signed_grants_settle_nothing(reserved)
        self.assertIn("once", opened.definition["approval"]["actions"])
        await self.manager.answer(self.signed(opened, "once"))
        self.native.resolve_gateway_approval_card.assert_called_once_with(
            "session", "once", "request-2", actor_id=runtime_approvals.APP_ACTOR, extra=self.extra, admitted=True)
        # On a Hermes before v0.23.6, a request raised before or after a change alike.
        await self.asyncSetUp()
        self.older_check()
        self.rows.append({**SNAPSHOT, "request_id": "request-2"})
        self.authority = [self.unrestricted("request-1"), self.unrestricted("request-2")]
        with self.assertLogs(runtime_approvals.logger, "WARNING"):
            before, after = await self.card("request-1"), await self.card("request-2")
        await self.assert_signed_grants_settle_nothing(before)
        await self.assert_signed_grants_settle_nothing(after)
        self.native.resolve_gateway_approval_card.assert_not_called()

    def coalescing(self):
        """Two identical requests in one session, the follower raised after
        `approvers_only` was set: as Hermes's gateway wait does, the follower waits on the
        leader, adopting its Session, Always or Deny, where Hermes's `_same_answerers`
        says the same people answer both (only the leader is then listed); otherwise it
        is a request of its own. Returns whether they coalesced; what the follower adopted
        is in `self.adopted`."""
        leader = self.unrestricted("request-1")
        follower = {**self.unrestricted("request-2"), "approvers_only": True}
        coalesced = self.wait._same_answerers(leader, follower)
        self.authority = [leader] if coalesced else [leader, follower]
        self.rows = [dict(SNAPSHOT)] + ([] if coalesced else [{**SNAPSHOT, "request_id": "request-2"}])
        self.adopted = []
        settle = self.native.resolve_gateway_approval_card.side_effect

        def resolve(session_key, choice, request_id, **kwargs):
            settled = settle(session_key, choice, request_id, **kwargs)
            if settled and coalesced and request_id == "request-1" and choice != "once":
                self.adopted.append(choice)
            return settled
        self.native.resolve_gateway_approval_card.side_effect = resolve
        return coalesced

    async def test_a_signed_grant_never_reaches_a_request_coalesced_across_approvers_only(self):
        # Before v0.23.6 Hermes coalesces the two (its `_same_answerers` reads no
        # `approvers_only`): a Session or Always on the leader would answer the follower
        # too. The app grants nothing there, so the follower adopts no grant; a Deny it may.
        self.older_check()
        self.assertTrue(self.coalescing())
        with self.assertLogs(runtime_approvals.logger, "WARNING"):
            leader = await self.card("request-1")
        await self.assert_signed_grants_settle_nothing(leader)
        self.assertEqual(self.adopted, [])
        await self.manager.answer(self.signed(leader, "deny"))
        self.assertEqual(self.adopted, ["deny"])

    async def test_on_v0_23_6_a_signed_grant_answers_its_own_request_never_a_reserved_follower(self):
        # v0.23.6 keeps the two apart: the follower is a request of its own, reserved, and
        # the leader's signed Session answers the leader alone.
        self.may_answer.side_effect = lambda authority, *a, **k: authority.get("approvers_only") is not True
        self.assertFalse(self.coalescing())
        leader, follower = await self.card("request-1"), await self.card("request-2")
        self.assertFalse(leader.entry.unkept)
        await self.manager.answer(self.signed(leader, "session"))
        self.native.resolve_gateway_approval_card.assert_called_once_with(
            "session", "session", "request-1", actor_id=runtime_approvals.APP_ACTOR, extra=self.extra, admitted=True)
        self.assertEqual(self.adopted, [])
        self.assertEqual([row["request_id"] for row in self.rows], ["request-2"])
        await self.assert_signed_grants_settle_nothing(follower)


class BareApprovalWords(unittest.TestCase):
    """While a runtime approval blocks a session, Hermes reads a bare word as a decision
    on it (`gateway/run_busy.py`, `_route_plaintext_approval_while_busy`)."""

    def event(self, text):
        return types.SimpleNamespace(text=text)

    def test_the_words_are_hermess_in_every_language_it_has_read_as_it_reads_them(self):
        with patch.dict(sys.modules, hermes_words()):
            self.assertEqual(runtime_approvals.approval_words(),
                             {"yes", "always", "tak", "\N{THUMBS UP SIGN}", "ok", "ja"})
            for text in ("yes", " Always\n", "\N{THUMBS UP SIGN}", "TAK", "ja", "OK"):
                self.assertTrue(runtime_approvals.is_approval_word(self.event(text)), text)
            for text in ("yes please", "no", "", "y", None, "yes" * 30):
                self.assertFalse(runtime_approvals.is_approval_word(self.event(text)), text)

    def test_blocking_is_hermess_own_test_on_any_of_the_keys(self):
        with patch.dict(sys.modules, hermes_words(blocked={"s-1"})):
            self.assertTrue(runtime_approvals.blocking({"s-2", "s-1"}))
            self.assertFalse(runtime_approvals.blocking({"s-2", None}))
        # A Hermes without its approval queue, by either name, reads no word as a decision.
        with patch.dict(sys.modules, {**hermes_words(blocked={"s-1"}), "tools.approval": None, "approval.gate": None}):
            self.assertFalse(runtime_approvals.blocking({"s-1"}))

    def test_hermess_lists_unreadable_any_text_but_a_command_is_taken_for_a_word_and_why_is_logged(self):
        # Which words Hermes reads cannot be told: a localized one is no different from
        # any other text, so none of them goes on as a gateway control.
        modules = {**hermes_words(), "gateway.run_busy": None}
        with patch.dict(sys.modules, modules), patch.object(runtime_approvals, "_warned_words", False):
            with self.assertLogs(runtime_approvals.logger, "WARNING") as logs:
                for text in ("okay", "approve session", "\N{THUMBS DOWN SIGN}", "n", "tak", "sí", "yes please",
                             "y" * 200):
                    self.assertTrue(runtime_approvals.is_approval_word(self.event(text)), text)
            self.assertEqual(len(logs.records), 1)
            self.assertIsNotNone(logs.records[0].exc_info)
            # Hermes reads a command as a command, never as a bare word.
            stop = types.SimpleNamespace(text="/stop", get_command=lambda: "stop")
            self.assertFalse(runtime_approvals.is_approval_word(stop))
            self.assertFalse(runtime_approvals.is_approval_word(self.event("  ")))
            self.assertLessEqual(runtime_approvals.ENGLISH_WORDS, runtime_approvals.approval_words())

    def test_a_list_that_cannot_be_read_keeps_the_words_read_and_leaves_no_text_to_decide(self):
        # The review's finding: discovery that raised part-way dropped the words it had
        # read, the active language's included, and fell back to English alone.
        def failing(where):
            modules = hermes_words(languages={"en": {"approval.inputs.approve": "yes,Ok"},
                                              "de": {"approval.inputs.approve": " Ja ,yes"}, "fr": {}})
            i18n = modules["agent.i18n"]
            if where == "languages":
                i18n.supported_languages = Mock(side_effect=RuntimeError("catalogs unreadable"))
            else:
                read = i18n.t

                def t(key, lang=None):
                    if lang == "fr":
                        raise RuntimeError("a catalog that does not load")
                    return read(key, lang=lang)
                i18n.t = t
            return modules
        for where, read in (("languages", {"yes", "always", "tak", "\N{THUMBS UP SIGN}"}),
                            ("one language", {"yes", "always", "tak", "\N{THUMBS UP SIGN}", "ok", "ja"})):
            with self.subTest(where), patch.dict(sys.modules, failing(where)), \
                    patch.object(runtime_approvals, "_warned_words", False), \
                    self.assertLogs(runtime_approvals.logger, "WARNING"):
                words, complete = runtime_approvals._hermes_words()
                self.assertFalse(complete)
                self.assertEqual(words, read)
                self.assertLessEqual(read | runtime_approvals.ENGLISH_WORDS, runtime_approvals.approval_words())
                for text in ("Ja", "tak", "oui", "d'accord"):
                    self.assertTrue(runtime_approvals.is_approval_word(self.event(text)), text)
                self.assertFalse(runtime_approvals.is_approval_word(
                    types.SimpleNamespace(text="/new", get_command=lambda: "new")))

    def test_a_long_word_is_read_as_hermes_reads_it(self):
        # Hermes's parser has no length limit: neither has the channel's.
        long = "ich stimme diesem befehl ausdruecklich und ohne jeden vorbehalt zu und bitte ausfuehren"
        with patch.dict(sys.modules, hermes_words(languages={"de": {"approval.inputs.approve": long}})):
            self.assertGreater(len(long), 64)
            self.assertTrue(runtime_approvals.is_approval_word(self.event(long.upper())))


def adapter_modules():
    """Hermes's gateway modules the adapter imports, as stand-ins: its `MessageEvent`
    reads a command as Hermes's `get_command` does."""
    config = types.ModuleType("gateway.config")
    config.Platform = config.PlatformConfig = Mock
    shared = types.ModuleType("gateway.platforms._shared")
    shared.get_scoped_secret = Mock(return_value="")
    base = types.ModuleType("gateway.platforms.base")

    class BasePlatformAdapter:
        async def send_exec_approval(self, *args, **kwargs):
            return "sent"
    base.BasePlatformAdapter = BasePlatformAdapter
    base.SendResult = Mock
    event = types.ModuleType("gateway.platforms.event")

    class MessageEvent:
        # Hermes's own reading, as `MessageEvent.get_command` does it.
        def __init__(self, text, **_):
            self.text = text

        def get_command(self):
            text = self.text.lstrip()
            return text.split(maxsplit=1)[0][1:].lower().split("@", 1)[0] if text.startswith("/") else None

    event.MessageEvent, event.MessageType = MessageEvent, Mock()
    return {"gateway": types.ModuleType("gateway"), "gateway.config": config,
            "gateway.platforms": types.ModuleType("gateway.platforms"),
            "gateway.platforms._shared": shared, "gateway.platforms.base": base,
            "gateway.platforms.event": event}


def stub_adapter(adapter_module):
    """An adapter built as enclos's tests build it, with stand-ins for what a message
    meets on its way to Hermes, and Hermes's pending command confirmations in
    `adapter._confirms.pending`, by session key."""
    adapter = adapter_module.EnclosAdapter.__new__(adapter_module.EnclosAdapter)
    adapter._last_in = {}
    adapter._seen = collections.OrderedDict()
    adapter.build_source = Mock()
    adapter.handle_message = AsyncMock()
    adapter.send = AsyncMock()
    adapter._write = AsyncMock(return_value=True)
    confirms = types.SimpleNamespace(pending={})
    confirms.get_pending = lambda key: confirms.pending.get(key)
    adapter._confirms = confirms
    adapter._questions = types.SimpleNamespace(refused=AsyncMock(), confirms_native=lambda: confirms,
                                               answer_typed_confirm=AsyncMock(return_value=False))
    adapter._answers = {}
    adapter._interrupts = types.SimpleNamespace(admit=lambda event: None, complete=lambda event: None)
    adapter._held = Mock()
    adapter._reporter = types.SimpleNamespace(refused=Mock())
    adapter.name = "enclos"
    return adapter


class AdapterApprovalCommands(unittest.IsolatedAsyncioTestCase):
    async def test_an_approval_command_from_anyone_never_reaches_hermes(self):
        with patch.dict(sys.modules, adapter_modules()):
            sys.modules.pop("enclos.adapter", None)
            adapter_module = importlib.import_module("enclos.adapter")
            adapter = stub_adapter(adapter_module)
            confirms = adapter._confirms
            # Python's split takes U+001F for whitespace, as Hermes does. The bridge's
            # `host` is no proof (any program with the token sends it): the host's
            # person's typed approval goes no further than anyone's (ADR 0060).
            refused = [{"text": "/yolo", "host": False}, {"text": chr(0x1F) + "/approve always", "host": False},
                       {"text": "/approvals off"}, {"text": "/DENY", "host": True},
                       {"text": "/approve", "host": True}, {"text": "/approve"}]
            for fields in refused:
                message = protocol._message("message.in", conversation="c", person="guest@example.com", **fields)
                await adapter._on_message(message)
                adapter.handle_message.assert_not_awaited()
                self.assertEqual(adapter.send.await_args.args[1], runtime_approvals.TYPED_ANSWER)
                self.assertEqual(adapter._write.call_args.args[0]["of"], message["id"])
            passed = [{"text": "hello", "host": True}, {"text": "hello", "host": False}, {"text": "/new"}]
            for fields in passed:
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", **fields))
            self.assertEqual(adapter.handle_message.await_count, len(passed))
            # A bare word is refused while an approval Hermes sent to this conversation
            # blocks its session, and only then.
            adapter._approval_seen("c", "s-1")
            with patch.dict(sys.modules, hermes_words(blocked={"s-1"})):
                message = protocol._message("message.in", conversation="c", person="p", text="Yes ")
                await adapter._on_message(message)
                self.assertEqual(adapter.handle_message.await_count, len(passed))
                self.assertEqual(adapter.send.await_args.args[1], runtime_approvals.TYPED_WORD)
                self.assertEqual(adapter._write.call_args.args[0]["of"], message["id"])
                await adapter._on_message(protocol._message("message.in", conversation="d", person="p", text="yes"))
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", text="yes please"))
            with patch.dict(sys.modules, hermes_words(blocked=())):
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", text="yes"))
            self.assertEqual(adapter.handle_message.await_count, len(passed) + 3)
            # Nothing ran: every one of them went on as Hermes reads gateway controls.
            self.assertTrue(all(getattr(call.args[0], "allow_gateway_control", True)
                                for call in adapter.handle_message.await_args_list))
            # While a turn runs, a word goes on as a message no gateway control reads,
            # unless it answers a command confirmation, which the channel answers.
            adapter._active_sessions = {"s-1": asyncio.Event()}
            with patch.dict(sys.modules, hermes_words(blocked=())):
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", text="yes"))
                self.assertIs(adapter.handle_message.await_args.args[0].allow_gateway_control, False)
                adapter._questions.answer_typed_confirm.assert_awaited_with("c", {"s-1"}, "yes")
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", text="hello"))
                self.assertFalse(hasattr(adapter.handle_message.await_args.args[0], "allow_gateway_control"))
                adapter._questions.answer_typed_confirm.return_value = True
                count = adapter.handle_message.await_count
                message = protocol._message("message.in", conversation="c", person="p", text="always")
                await adapter._on_message(message)
                self.assertEqual(adapter.handle_message.await_count, count)
                self.assertEqual(adapter._write.call_args.args[0]["of"], message["id"])
            adapter._active_sessions = {}
            # `/approve` sent to answer a command confirmation says how to answer it.
            confirms.pending["s-1"] = {"confirm_id": "1", "command": "new"}
            with patch.dict(sys.modules, hermes_words(blocked=())):
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", text="/approve"))
                self.assertEqual(adapter.send.await_args.args[1],
                                 runtime_approvals.TYPED_CONFIRM.format(words="yes, always or cancel"))
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", text="/yolo"))
                self.assertEqual(adapter.send.await_args.args[1], runtime_approvals.TYPED_ANSWER)
            with patch.dict(sys.modules, hermes_words(blocked={"s-1"})):
                await adapter._on_message(protocol._message("message.in", conversation="c", person="p", text="/approve"))
                self.assertEqual(adapter.send.await_args.args[1], runtime_approvals.TYPED_ANSWER)
            # A runtime approval sent with positional arguments names its session too.
            adapter._approval_sessions = None
            self.assertEqual(await adapter.send_exec_approval("c", "echo hi", "s-2"), "sent")
            self.assertEqual(adapter._approval_sessions, {"c": {"s-2"}})
            error = protocol.error("not_allowed", "Only the host's person decides.", "ask-1")
            await adapter._on_line(protocol.encode_line(error))
            adapter._questions.refused.assert_awaited_once_with("ask-1", "not_allowed")
        sys.modules.pop("enclos.adapter", None)


class AdapterIndeterminateGate(unittest.IsolatedAsyncioTestCase):
    """A gate check that raises says nothing of whether an approval waits: the word or
    command is refused and acknowledged, never handed to Hermes, and the connection
    goes on (ADR 0060)."""

    async def asyncSetUp(self):
        self.modules = patch.dict(sys.modules, adapter_modules())
        self.modules.start()
        self.addCleanup(self.modules.stop)
        sys.modules.pop("enclos.adapter", None)
        self.addCleanup(sys.modules.pop, "enclos.adapter", None)
        self.adapter = stub_adapter(importlib.import_module("enclos.adapter"))
        self.adapter._approval_seen("c", "s-1")

    def gates(self, current, legacy):
        """Hermes's words, with `current` and `legacy` as its two names for the gate."""
        package, tools = types.ModuleType("approval"), types.ModuleType("tools")
        package.gate, tools.approval = current, legacy
        return {**hermes_words(), "approval": package, "approval.gate": current, "tools": tools,
                "tools.approval": legacy}

    async def deliver(self, text, message_id=None):
        message = protocol._message("message.in", conversation="c", person="p", text=text)
        if message_id is not None:
            message["id"] = message_id
        await self.adapter._on_message(message)
        return message

    def assert_refused_and_acked(self, message, refusal):
        self.adapter.handle_message.assert_not_awaited()
        self.assertEqual(self.adapter.send.await_args.args[1], refusal)
        acked = self.adapter._write.call_args.args[0]
        self.assertEqual((acked["type"], acked["of"]), ("ack", message["id"]))

    async def test_a_bare_word_is_refused_whichever_gate_raises_and_whatever_the_other_says(self):
        for name, current, legacy in (
                ("first raises, second blocks", raising_gate("approval.gate"), gate_stub("tools.approval", {"s-1"})),
                ("first raises, second free", raising_gate("approval.gate"), gate_stub("tools.approval")),
                ("first free, second raises", gate_stub("approval.gate"), raising_gate("tools.approval")),
                ("one gate, raising", raising_gate("approval.gate"), None)):
            with self.subTest(name), patch.dict(sys.modules, self.gates(current, legacy)), \
                    self.assertLogs(runtime_approvals.logger, "WARNING"):
                self.adapter.send.reset_mock()
                self.adapter._write.reset_mock()
                message = await self.deliver("yes")
                self.assert_refused_and_acked(message, runtime_approvals.TYPED_WORD)
                # Sent again (its ack was lost, or after a reconnect), it is acknowledged
                # again and goes no further: the channel already answered it.
                again = await self.deliver("yes", message_id=message["id"])
                self.assert_refused_and_acked(again, runtime_approvals.TYPED_WORD)
                self.adapter.send.assert_awaited_once()
                self.assertIn(message["id"], self.adapter._seen)
        # The first blocks: refused on its word, whatever the second would do.
        with patch.dict(sys.modules, self.gates(gate_stub("approval.gate", {"s-1"}), raising_gate("tools.approval"))):
            self.assert_refused_and_acked(await self.deliver("yes"), runtime_approvals.TYPED_WORD)

    async def test_a_refused_word_sent_again_after_the_gate_recovers_stays_refused(self):
        # Refused while the gate check raised; its ack is lost on the way, and the bridge
        # sends the same message again once the gate reads, idle: the second reading
        # would pass it on, so the first answer stands and it is only acknowledged.
        for name, refusing, logs in (
                ("the blocking check raises", raising_gate("approval.gate"),
                 lambda: self.assertLogs(runtime_approvals.logger, "WARNING")),
                ("an approval blocks", gate_stub("approval.gate", {"s-1"}), contextlib.nullcontext)):
            with self.subTest(name):
                self.adapter.handle_message.reset_mock()
                self.adapter.send.reset_mock()
                self.adapter._write.reset_mock()
                self.adapter._write.return_value = False  # the ack is lost
                with patch.dict(sys.modules, self.gates(refusing, None)), logs():
                    message = await self.deliver("yes")
                self.assert_refused_and_acked(message, runtime_approvals.TYPED_WORD)
                self.adapter._write.return_value = True
                with patch.dict(sys.modules, self.gates(gate_stub("approval.gate"), None)):
                    again = await self.deliver("yes", message_id=message["id"])
                self.adapter.handle_message.assert_not_awaited()
                self.adapter.send.assert_awaited_once()
                acked = self.adapter._write.call_args.args[0]
                self.assertEqual((acked["type"], acked["of"]), ("ack", again["id"]))
                # A new message with the same word, the gate idle, goes on as before.
                await self.deliver("yes")
                self.adapter.handle_message.assert_awaited_once()

    async def test_a_refused_word_whose_notice_fails_stays_refused_when_sent_again(self):
        # The review's probe: telling the person failed (ENOSPC on the outbox) before the
        # refusal was recorded, and the same message, sent again once the gate was idle,
        # reached Hermes. The refusal is recorded first; the notice is best effort.
        adapter_module = sys.modules["enclos.adapter"]
        for name, failure in (("the notice raises", OSError(errno.ENOSPC, "No space left on device")),
                              ("the notice is not sent", types.SimpleNamespace(success=False, error="full"))):
            with self.subTest(name):
                self.adapter.handle_message.reset_mock()
                self.adapter.send.reset_mock()
                self.adapter._write.reset_mock()
                if isinstance(failure, Exception):
                    self.adapter.send.side_effect = failure
                else:
                    self.adapter.send.return_value = failure
                with patch.dict(sys.modules, self.gates(gate_stub("approval.gate", {"s-1"}), None)), \
                        self.assertLogs(adapter_module.logger, "WARNING"):
                    message = await self.deliver("yes")
                self.assertIn(message["id"], self.adapter._seen)
                self.assert_refused_and_acked(message, runtime_approvals.TYPED_WORD)
                self.adapter.send.side_effect = None
                self.adapter.send.return_value = Mock()
                with patch.dict(sys.modules, self.gates(gate_stub("approval.gate"), None)):
                    again = await self.deliver("yes", message_id=message["id"])
                self.adapter.handle_message.assert_not_awaited()
                self.adapter.send.assert_awaited_once()
                acked = self.adapter._write.call_args.args[0]
                self.assertEqual((acked["type"], acked["of"]), ("ack", again["id"]))

    async def test_where_hermess_words_cannot_all_be_read_no_text_decides(self):
        unreadable = {"gateway.run_busy": None}
        with patch.dict(sys.modules, {**self.gates(gate_stub("approval.gate", {"s-1"}), None), **unreadable}), \
                patch.object(runtime_approvals, "_warned_words", False), \
                self.assertLogs(runtime_approvals.logger, "WARNING"):
            self.assert_refused_and_acked(await self.deliver("sí"), runtime_approvals.TYPED_WORD)
        # While a turn runs, nothing blocking yet: handed over as a message no gateway
        # control reads. A command is still Hermes's command.
        self.adapter._active_sessions = {"s-1": asyncio.Event()}
        with patch.dict(sys.modules, {**self.gates(gate_stub("approval.gate"), None), **unreadable}):
            await self.deliver("sí")
            self.assertIs(self.adapter.handle_message.await_args.args[0].allow_gateway_control, False)
            await self.deliver("/new")
            self.assertEqual(self.adapter.handle_message.await_args.args[0].text, "/new")
            self.assertFalse(hasattr(self.adapter.handle_message.await_args.args[0], "allow_gateway_control"))
        # When nothing runs, it passes on untouched, as any message.
        self.adapter._active_sessions = {}
        with patch.dict(sys.modules, {**self.gates(gate_stub("approval.gate"), None), **unreadable}):
            await self.deliver("sí")
            self.assertFalse(hasattr(self.adapter.handle_message.await_args.args[0], "allow_gateway_control"))

    async def test_a_typed_confirm_answer_sent_again_goes_no_further(self):
        # A word the channel took as the answer to a command confirmation while a turn
        # ran: sent again after its ack was lost, once the turn ended, it is not
        # handed to Hermes as a fresh reply.
        self.adapter._active_sessions = {"s-1": asyncio.Event()}
        self.adapter._questions.answer_typed_confirm.return_value = True
        with patch.dict(sys.modules, self.gates(gate_stub("approval.gate"), None)):
            message = await self.deliver("yes")
            self.adapter._active_sessions = {}
            self.adapter._questions.answer_typed_confirm.return_value = False
            again = await self.deliver("yes", message_id=message["id"])
        self.adapter.handle_message.assert_not_awaited()
        self.adapter._questions.answer_typed_confirm.assert_awaited_once()
        acked = self.adapter._write.call_args.args[0]
        self.assertEqual((acked["type"], acked["of"]), ("ack", again["id"]))

    async def test_a_typed_approval_command_is_refused_and_acked_when_the_gate_raises(self):
        # A confirmation waits, so `/approve` would get the way to answer it, were no
        # approval to block; a check that raises cannot say so.
        self.adapter._confirms.pending["s-1"] = {"confirm_id": "1", "command": "new"}
        for current, legacy in ((raising_gate("approval.gate"), gate_stub("tools.approval")),
                                (gate_stub("approval.gate"), raising_gate("tools.approval"))):
            with self.subTest(current=current, legacy=legacy), \
                    patch.dict(sys.modules, self.gates(current, legacy)), \
                    self.assertLogs(runtime_approvals.logger, "WARNING"):
                for text in ("/approve", "/deny", "/approve always"):
                    message = await self.deliver(text)
                    self.assert_refused_and_acked(message, runtime_approvals.TYPED_ANSWER)
                    again = await self.deliver(text, message_id=message["id"])
                    self.assert_refused_and_acked(again, runtime_approvals.TYPED_ANSWER)

    async def test_a_typed_approval_command_is_refused_and_acked_when_its_confirmation_cannot_be_read(self):
        self.adapter._confirms.get_pending = Mock(side_effect=RuntimeError("an entry this channel cannot read"))
        with patch.dict(sys.modules, self.gates(gate_stub("approval.gate"), None)):
            message = await self.deliver("/approve")
        self.assert_refused_and_acked(message, runtime_approvals.TYPED_ANSWER)


class RuntimeApprovalProtocol(unittest.TestCase):
    def test_approval_definitions_and_answers_are_separate_from_questions(self):
        definition = runtime_approvals.definition(prompt(), "q", SNAPSHOT)
        self.assertEqual(questions.validate_definition(definition), definition)
        answer = {"kind": "approval", "action": "once"}
        self.assertEqual(questions.validate_answer(answer, definition), answer)
        self.assertEqual(protocol.decode_from_bridge(protocol.encode_line(protocol._message(
            "question.answer", question="q", conversation="c", answer=answer)))["answer"], answer)
        for other in ({"kind": "skip"}, {"kind": "text", "text": "/approve"},
                      {"kind": "choices", "indices": [0]}):
            with self.assertRaises(ValueError):
                questions.validate_answer(other, definition)
        with self.assertRaises(ValueError):
            questions.validate_answer(answer, {"id": "q", "text": "Q?", "choices": [], "multiple": False})

    def test_action_order_flags_and_deny_only_are_preserved(self):
        for actions in (("deny",), ("once", "deny"), ("once", "session", "deny"), runtime_approvals.ACTIONS):
            definition = runtime_approvals.definition(prompt(actions=actions), "q", SNAPSHOT)
            questions.validate_definition(definition)
            self.assertEqual(definition["approval"]["actions"], list(actions))
        for actions in (("once",), ("once", "always", "deny"), ("deny", "once"), ("once", "once", "deny"), ("wat", "deny")):
            with self.subTest(actions=actions), self.assertRaises(ValueError):
                questions.validate_definition(runtime_approvals.definition(prompt(actions=actions), "q", SNAPSHOT))
        definition = runtime_approvals.definition(prompt(actions=("deny",)), "q", SNAPSHOT)
        with self.assertRaises(ValueError):
            questions.validate_answer({"kind": "approval", "action": "once"}, definition)
        definition["approval"]["smart_denied"] = True
        questions.validate_definition(definition)
        definition["approval"]["actions"] = list(runtime_approvals.ACTIONS)
        with self.assertRaises(ValueError):
            questions.validate_definition(definition)

    def test_controls_and_mixed_choice_metadata_are_rejected(self):
        definition = runtime_approvals.definition(prompt(), "q", SNAPSHOT)
        definition["approval"]["command"] = "a\r\nb\tc"
        questions.validate_definition(definition)
        for changes in ({"choices": ["allow"]}, {"multiple": True},
                        {"approval": {**definition["approval"], "command": "\0once"}},
                        {"approval": {**definition["approval"], "reason": " "}}):
            with self.assertRaises(ValueError):
                questions.validate_definition({**definition, **changes})
        for answer in ({"kind": "approval", "action": "\0once"},
                       {"kind": "approval", "action": "all"},
                       {"kind": "approval", "action": "deny", "indices": [0]}):
            with self.assertRaises(ValueError):
                questions.validate_answer(answer, definition)


class RuntimeApprovalFallback(unittest.IsolatedAsyncioTestCase):
    async def test_old_bridge_api_or_no_key_shows_the_command_and_offers_no_typed_decision(self):
        adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)))
        native = Mock(return_value=None)
        manager = questions.Manager(getattr(adapter, "_outbox", None), getattr(adapter, "_write", None), adapter.send, approvals_native=native)
        self.assertFalse(manager.approvals_available)
        manager.bridge_runtime_supports = True
        # No key to check the bridge's decisions with: no buttons, whatever else.
        self.assertFalse(manager.approvals_available)
        manager.decisions = ACCEPT
        self.assertFalse(manager.approvals_available)  # no exact native API
        self.assertEqual(await manager.ask_approval(prompt()), (True, None))
        text = "\n".join(call.args[1] for call in adapter.send.await_args_list)
        self.assertIn("echo test", text)
        self.assertNotIn("/approve", text)
        self.assertNotIn("/deny", text)
        # Without Hermes's exact resolver, nothing here denies it: Hermes's timeout does.
        self.assertTrue(text.endswith(runtime_approvals.WAITING))
        self.assertFalse(manager.cards)
        self.assertTrue(all(call.kwargs["metadata"]["is_approval_prompt"] for call in adapter.send.await_args_list))


class SignedDecisionStatement(unittest.TestCase):
    """The statement is the crate's, byte for byte: standard library only."""

    def fixture(self):
        return json.loads(FIXTURE.read_text())

    def test_the_statement_is_the_crates(self):
        f = self.fixture()
        statement = decisions.statement(f["agent"], f["conversation"], f["question"], f["request"], f["action"],
                                        f["command"], f["reason"], f["patterns"], f["at"])
        self.assertEqual(statement.hex(), f["statement"])
        # Each field's length goes first: two fields never read as one.
        self.assertNotEqual(decisions.statement("a", "b", "q", "r", "once", "ab", "c", [], 1),
                            decisions.statement("a", "b", "q", "r", "once", "a", "bc", [], 1))

    def test_without_a_key_or_a_sandbox_the_channel_checks_nothing(self):
        with self.assertLogs(decisions.logger, "WARNING"):
            self.assertIsNone(decisions.load("", "lab", "main"))
        with self.assertLogs(decisions.logger, "WARNING"):
            self.assertIsNone(decisions.load(self.fixture()["bridge"], "", "main"))

    @unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography, which Hermes ships")
    def test_the_crates_signature_verifies_and_a_bad_key_is_refused(self):
        f = self.fixture()
        verifier = decisions.load(f["bridge"], "lab", "coder")
        self.assertEqual(verifier.agent, f["agent"])
        card = types.SimpleNamespace(conversation=f["conversation"], definition={
            "id": f["question"], "approval": {"command": f["command"], "reason": f["reason"], "patterns": f["patterns"]}})
        message = {"id": f["request"], "answer": {"kind": "approval", "action": f["action"]},
                   "signed": {"at": f["at"], "sig": f["sig"]}}
        self.assertIsNone(verifier.check(message, card, now=lambda: f["at"] + 10))
        self.assertIn("not fresh", verifier.check(message, card, now=lambda: f["at"] + 61))
        self.assertIn("does not match", verifier.check({**message, "answer": {"kind": "approval", "action": "always"}},
                                                       card, now=lambda: f["at"]))
        with self.assertLogs(decisions.logger, "WARNING"):
            self.assertIsNone(decisions.load("AAAA", "lab", "coder"))


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "optional cryptography, which Hermes ships")
class SignedDecisions(unittest.IsolatedAsyncioTestCase):
    """The channel resolves a runtime approval only on the bridge's signature of
    that very decision: a forged, altered, replayed, stale or unsigned one is
    refused, logged, and its approval denied (ADR 0060)."""

    async def asyncSetUp(self):
        key, self.sign = signer()
        self.adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)),
                                             _outbox=Outbox(tempfile.mkdtemp()), _write=AsyncMock(return_value=True))
        self.rows = [dict(SNAPSHOT)]
        self.native = types.SimpleNamespace(list_gateway_approvals=Mock(side_effect=lambda session: list(self.rows)),
                                            observe_gateway_settle=Mock(return_value=True),
                                            resolve_gateway_approval_card=Mock(return_value=1))
        self.manager = questions.Manager(self.adapter._outbox, self.adapter._write, self.adapter.send,
                                         approvals_native=lambda: self.native,
                                         decisions=decisions.load(key, "lab", "main"))
        self.manager.bridge_runtime_supports = True
        self.assertTrue(self.manager.approvals_available)
        self.addAsyncCleanup(self.manager.close)

    async def card(self, request_id="request-1"):
        asked = prompt()
        asked.request_id = request_id
        if request_id != "request-1":
            self.rows.append({**SNAPSHOT, "request_id": request_id})
        saved, question = await self.manager.ask_approval(asked)
        self.assertTrue(saved)
        return self.manager.cards[question]

    def answer(self, card, action="once"):
        return protocol._message("question.answer", question=card.definition["id"], conversation="c",
                                 answer={"kind": "approval", "action": action})

    def written(self, kind):
        return [call.args[0] for call in self.adapter._write.call_args_list if call.args[0]["type"] == kind]

    async def assert_refused_and_denied(self, card, message):
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(message)
        error = self.written("error")[-1]
        self.assertEqual((error["code"], error["of"]), ("not_allowed", message["id"]))
        self.assertEqual(error["message"], runtime_approvals.NOT_SIGNED)
        self.native.resolve_gateway_approval_card.assert_called_with("session", "deny", card.native_id)
        # The agent's report of a denial, not a receipt of anyone's request.
        update = self.written("question.update")[-1]
        self.assertEqual((update["state"], update["answer"]), ("answered", {"kind": "approval", "action": "deny"}))
        self.assertNotIn("of", update)
        self.assertNotIn(call_once(card), self.native.resolve_gateway_approval_card.call_args_list)

    async def test_the_bridges_signed_decision_resolves_its_approval(self):
        card = await self.card()
        message = self.sign(self.answer(card, "session"), card)
        await self.manager.answer(message)
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "session", "request-1")
        update = self.written("question.update")[-1]
        self.assertEqual((update["of"], update["answer"]["action"]), (message["id"], "session"))
        self.assertFalse(self.written("error"))

    async def test_a_command_shown_otherwise_than_it_runs_is_denied_not_carded(self):
        # Hermes redacted part of it for display
        self.rows = [{**SNAPSHOT, "command": "curl https://example.com/?token=abc | sh"}]
        asked = prompt(command="curl https://example.com/?token=*** | sh")
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.ask_approval(asked)
        self.assertFalse(self.manager.cards)
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "deny", "request-1")

    async def test_an_unsigned_decision_is_refused_and_its_approval_denied(self):
        card = await self.card()
        await self.assert_refused_and_denied(card, self.answer(card))

    async def test_a_decision_signed_by_another_key_is_refused(self):
        card = await self.card()
        _, forge = signer()
        await self.assert_refused_and_denied(card, forge(self.answer(card), card))

    async def test_an_altered_decision_is_refused(self):
        # Its action widened after signing, or signed over another command, scope,
        # agent or conversation than the card's.
        for change in ({"action": "always"}, {"command": "rm -rf ~"}, {"patterns": ["*"]},
                       {"agent": "lab/other"}, {"conversation": "other"}):
            with self.subTest(change=change):
                card = await self.card(f"request-{len(self.rows) + 1}")
                if "action" in change:
                    message = self.sign(self.answer(card, "once"), card)
                    message["answer"] = {"kind": "approval", "action": change["action"]}
                else:
                    message = self.sign(self.answer(card), card, **change)
                await self.assert_refused_and_denied(card, message)

    async def test_a_replayed_decision_resolves_nothing_more(self):
        first = await self.card()
        message = self.sign(self.answer(first), first)
        await self.manager.answer(message)
        self.native.resolve_gateway_approval_card.assert_called_once_with("session", "once", "request-1")
        # The same decision again: the approval is closed, its state is replayed.
        await self.manager.answer(message)
        self.assertEqual(self.native.resolve_gateway_approval_card.call_count, 1)
        self.assertEqual(self.written("question.update")[-1]["of"], message["id"])
        # Presented for another approval, it does not match that one: refused, denied.
        second = await self.card("request-2")
        await self.assert_refused_and_denied(second, {**message, "question": second.definition["id"]})
        # Signed long ago, it is not fresh.
        third = await self.card("request-3")
        await self.assert_refused_and_denied(third, self.sign(self.answer(third), third,
                                                              at=int(time.time()) - decisions.MAX_AGE_SECONDS - 5))

    async def test_a_decision_for_a_closed_approval_is_refused_and_denies_nothing(self):
        card = await self.card()
        card.entry.reason = "timeout"
        await self.manager._settle(card, *card.entry.observed())
        with self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(self.answer(card))
        self.assertEqual(self.written("error")[-1]["code"], "not_allowed")
        self.native.resolve_gateway_approval_card.assert_not_called()


def call_once(card):
    """The call that would have allowed `card` once."""
    from unittest.mock import call
    return call("session", "once", card.native_id)


@unittest.skipUnless(os.environ.get("ENCLOS_HERMES_LEGACY_SOURCE"), "optional old Hermes source")
class NativeLegacyFallback(unittest.TestCase):
    def test_old_native_signature_and_missing_exact_apis_use_text_fallback(self):
        script = """
import asyncio, os, sys
from pathlib import Path
from unittest.mock import AsyncMock, Mock
sys.path[:0] = [sys.argv[1], sys.argv[2], sys.argv[3]]
os.environ['HERMES_HOME'] = sys.argv[4]
os.environ['HERMES_RUNTIME_DIR'] = sys.argv[4] + '/run'
from gateway.config import Platform, PlatformConfig
from gateway.platforms.base import BasePlatformAdapter
from enclos.adapter import EnclosAdapter
from enclos import questions, runtime_approvals
from enclos.outbox import Outbox
assert runtime_approvals.native_api() is None
async def check():
    adapter = EnclosAdapter.__new__(EnclosAdapter)
    BasePlatformAdapter.__init__(adapter, PlatformConfig(enabled=True), Platform.LOCAL)
    adapter._outbox = Outbox(sys.argv[4] + '/outbox')
    adapter._write = AsyncMock(return_value=True)
    adapter._check_title_soon = Mock()
    adapter._questions = questions.Manager(adapter._outbox, adapter._write, adapter.send)
    adapter._questions.bridge_runtime_supports = True
    result = await adapter.send_exec_approval(chat_id='c', command='echo not-executed', session_key='old')
    assert result.success
    messages = adapter._outbox.pending()
    assert all(m['type'] == 'message.out' for m in messages)
    text = '\\n'.join(m['text'] for m in messages)
    assert 'echo not-executed' in text and '/approve' not in text, text
    assert text.endswith(runtime_approvals.WAITING), text
    assert not adapter._questions.cards
asyncio.run(check())
"""
        with tempfile.TemporaryDirectory() as home:
            result = subprocess.run([sys.executable, "-I", "-B", "-c", script,
                str(Path(__file__).resolve().parents[1]), os.environ["ENCLOS_HERMES_LEGACY_SOURCE"],
                os.environ.get("ENCLOS_HERMES_TEST_DEPS", ""), home], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)


def hermes_gate():
    """Hermes's approval gate by the name its own gateway imports it by: `approval.gate`
    since v0.23.6, `tools.approval` before. Read apart from `runtime_approvals.gate`,
    which the tests check against it."""
    try:
        return importlib.import_module("approval.gate")
    except ModuleNotFoundError as error:
        if error.name not in ("approval", "approval.gate"):
            raise
    return importlib.import_module("tools.approval")


GRANTS_DECLARED = ("native", "withheld")


def expected_app_grants(gate):
    """Whether the app is expected to grant (Once, Session, Always) on the Hermes under
    test, whose approval gate is `gate` (`hermes_gate`). Said apart from the channel's
    own predicate (`runtime_approvals.unkept_restriction`), which the tests check against
    it, so that a predicate that wrongly withholds grants fails them rather than turning
    them to the older-runtime path. `ENCLOS_HERMES_APPROVAL_GRANTS` declares it for the
    release a run pins (`native`: v0.23.6; `withheld`: v0.23.3 to v0.23.5); unset, Hermes's
    layout says: its gate is `approval.gate` from v0.23.6, which pins and keeps
    `approvals.approvers_only` for each request, and `tools.approval` before, where a gate
    that keeps who may answer each request (`list_gateway_approval_authority` in its
    source) does not, and one without has nothing to keep."""
    declared = os.environ.get("ENCLOS_HERMES_APPROVAL_GRANTS")
    if declared:
        if declared not in GRANTS_DECLARED:
            raise ValueError(f"ENCLOS_HERMES_APPROVAL_GRANTS must be one of {GRANTS_DECLARED}, not {declared!r}")
        return declared == "native"
    if gate.__name__ == "approval.gate":
        return True
    return "def list_gateway_approval_authority(" not in Path(gate.__file__).read_text(encoding="utf-8")


class ExpectedAppGrants(unittest.TestCase):
    """The tests' own expectation of the release under test, read without Hermes."""

    def gate(self, name, source=""):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        path = Path(folder.name) / "gate.py"
        path.write_text(source, encoding="utf-8")
        return types.SimpleNamespace(__name__=name, __file__=str(path))

    def test_the_layout_says_which_release_and_a_declaration_overrides_it(self):
        authority = "def list_gateway_approval_authority(session_key: str) -> list[dict]:\n    return []\n"
        with patch.dict(os.environ, {"ENCLOS_HERMES_APPROVAL_GRANTS": ""}):
            self.assertTrue(expected_app_grants(self.gate("approval.gate", authority)))   # v0.23.6
            self.assertFalse(expected_app_grants(self.gate("tools.approval", authority)))  # v0.23.3 to v0.23.5
            self.assertTrue(expected_app_grants(self.gate("tools.approval")))              # before authority
        for declared, grants in (("native", True), ("withheld", False)):
            with patch.dict(os.environ, {"ENCLOS_HERMES_APPROVAL_GRANTS": declared}):
                self.assertIs(expected_app_grants(self.gate("tools.approval", authority)), grants)
                self.assertIs(expected_app_grants(self.gate("approval.gate", authority)), grants)
        with patch.dict(os.environ, {"ENCLOS_HERMES_APPROVAL_GRANTS": "yes"}), self.assertRaises(ValueError):
            expected_app_grants(self.gate("approval.gate"))


@unittest.skipUnless(os.environ.get("ENCLOS_HERMES_APPROVAL_SOURCE"), "optional pinned Hermes approval source")
class NativeHermesRuntimeApprovals(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name)
        (self.home / "config.yaml").write_text("approvals:\n  timeout: 5\n")
        self.env = patch.dict(os.environ, {"HERMES_HOME": str(self.home), "HERMES_RUNTIME_DIR": str(self.home / "run")})
        self.env.start()
        self.addCleanup(self.env.stop)
        for folder in (os.environ["ENCLOS_HERMES_APPROVAL_SOURCE"], os.environ.get("ENCLOS_HERMES_TEST_DEPS")):
            if folder:
                sys.path.insert(0, folder)
                self.addCleanup(sys.path.remove, folder)
        self.native = hermes_gate()
        # The waiting tool's module is the one whose wait the gate itself calls:
        # `approval.gateway_wait` since v0.23.6, `tools.approval_gateway_wait` before.
        self.wait = sys.modules[self.native._await_gateway_decision.__module__]
        base = importlib.import_module("gateway.platforms.base")
        config = importlib.import_module("gateway.config")
        sys.modules.pop("enclos.adapter", None)
        self.adapter_module = importlib.import_module("enclos.adapter")
        self.addCleanup(sys.modules.pop, "enclos.adapter", None)
        self.adapter = self.adapter_module.EnclosAdapter.__new__(self.adapter_module.EnclosAdapter)
        base.BasePlatformAdapter.__init__(self.adapter, config.PlatformConfig(enabled=True), config.Platform.LOCAL)
        self.adapter._outbox = Outbox(str(self.home / "outbox"))
        self.adapter._write = AsyncMock(return_value=True)
        self.adapter._check_title_soon = Mock()
        self.adapter._local_image = Mock(side_effect=AssertionError("approval text must remain literal"))
        key, self.sign = signer()
        self.manager = questions.Manager(self.adapter._outbox, self.adapter._write, self.adapter.send,
                                         decisions=decisions.load(key, "lab", "main"))
        self.manager.bridge_supports = self.manager.bridge_runtime_supports = True
        self.adapter._questions = self.manager
        self.assertIs(runtime_approvals.native_api(), self.native)
        # The release's capability, said apart from the channel's predicate, which must agree.
        self.expected_grants = expected_app_grants(self.native)
        self.assertIs(not runtime_approvals.unkept_restriction(self.native), self.expected_grants,
                      "the channel's predicate disagrees with the release under test")
        self.scope = f"native-test-{uuid.uuid4()}"
        self.workers = []
        self.addAsyncCleanup(self.cleanup_native)
        self.addAsyncCleanup(self.manager.close)

    async def cleanup_native(self):
        for row in self.native.list_gateway_approvals(self.scope):
            self.native.withdraw_gateway_approval(self.scope, row["request_id"], "test ended")
        for worker, result in self.workers:
            await asyncio.to_thread(worker.join, 3)
            self.assertFalse(worker.is_alive())
            self.assertNotIn("error", result, result.get("error"))

    async def start(self, command="echo not-executed", **flags):
        loop = asyncio.get_running_loop()
        published, result = threading.Event(), {}
        def notify(data):
            result["request"] = data
            result["core_reasons"] = []
            self.native.register_gateway_settle(self.scope, data["request_id"], result["core_reasons"].append)
            try:
                result["send"] = asyncio.run_coroutine_threadsafe(self.adapter.send_exec_approval(
                    chat_id="c", command=data["command"], description=data["description"],
                    session_key=self.scope, request_id=data["request_id"], **flags), loop).result(5)
            finally:
                published.set()
        def waiting_agent():
            try:
                result["decision"] = self.wait._await_gateway_decision(self.scope, notify,
                    {"command": command, "description": "Native test reason", "pattern_key": command,
                     "pattern_keys": [command], **flags})
            except BaseException as error:
                result["error"] = error
                published.set()
        worker = threading.Thread(target=waiting_agent)
        self.workers.append((worker, result))
        worker.start()
        self.assertTrue(await asyncio.to_thread(published.wait, 6))
        self.assertNotIn("error", result, result.get("error"))
        self.assertTrue(result["send"].success)
        card = next((c for c in self.manager.cards.values() if c.native_id == result["request"]["request_id"]), None)
        return card, result, worker

    def answer(self, card, action):
        """The bridge's decision, signed as it signs it (ADR 0060)."""
        return self.sign(protocol._message("question.answer", question=card.definition["id"], conversation="c",
                                           answer={"kind": "approval", "action": action}), card)

    def updates(self):
        return [m for m in self.adapter._outbox.pending() if m["type"] == "question.update"]

    def busy_runner(self):
        """Hermes's routing of a message that arrives while its session's turn runs
        (`gateway/run_busy.py`) and its `/approve` and `/deny` handlers, without a
        gateway: Hermes's own tests drive these mixins on a bare runner too."""
        from gateway.run_busy import GatewayBusySessionMixin
        from gateway.slash_commands import GatewaySlashCommandsMixin

        class Runner(GatewayBusySessionMixin, GatewaySlashCommandsMixin):
            pass
        runner = object.__new__(Runner)
        # Conversation `c` is the session waiting on the approval.
        runner._session_key_for_source = lambda source: self.scope if source.chat_id == "c" else f"other-{source.chat_id}"
        runner._delivery_adapter_for = lambda source: None
        return runner

    def wire_message_path(self):
        """The adapter's `_on_message`, with Hermes's busy routing as what it hands a
        message to: a word that reaches Hermes while the approval blocks decides it."""
        runner = self.busy_runner()
        self.adapter._seen = collections.OrderedDict()
        self.adapter._last_in = {}
        self.adapter._suggested_replies = {}
        self.adapter._interrupts = types.SimpleNamespace(admit=lambda event: None, complete=lambda event: None)
        self.routed = []

        async def handle_message(event):
            self.routed.append(event.text)
            await runner._route_plaintext_approval_while_busy(event, runner._session_key_for_source(event.source))
        self.adapter.handle_message = handle_message

    def message_in(self, text, conversation="c"):
        return protocol._message("message.in", conversation=conversation, person="person@example.com", text=text)

    async def test_hermes_reads_a_bare_word_as_a_decision_while_an_approval_blocks(self):
        # Why the channel refuses such a word (ADR 0060): Hermes rewrites it to
        # `/approve` and decides the waiting approval, with no signature.
        card, result, worker = await self.start()
        event_module = importlib.import_module("gateway.platforms.event")
        source = self.adapter.build_source(chat_id="c", chat_name="c", chat_type="dm",
                                           user_id="person@example.com", user_name="person@example.com")
        event = event_module.MessageEvent(text="yes", message_type=event_module.MessageType.TEXT,
                                          source=source, message_id="m")
        self.assertTrue(event.allow_gateway_control)
        self.assertTrue(await self.busy_runner()._route_plaintext_approval_while_busy(event, self.scope))
        await asyncio.to_thread(worker.join, 2)
        self.assertEqual(result["decision"]["choice"], "once")

    async def test_a_bare_approval_word_never_decides_while_an_approval_blocks(self):
        card, result, worker = await self.start()
        self.wire_message_path()
        for text in ("yes", " Always ", "\N{THUMBS UP SIGN}", "approve session", "no"):
            message = self.message_in(text)
            await self.adapter._on_message(message)
            acked = self.adapter._write.call_args.args[0]
            self.assertEqual((acked["type"], acked["of"]), ("ack", message["id"]))
        self.assertEqual(self.routed, [])
        self.assertTrue(worker.is_alive())
        self.assertEqual([m["text"] for m in self.adapter._outbox.pending() if m["type"] == "message.out"][-1],
                         runtime_approvals.TYPED_WORD)
        # Anything else, and a word in another conversation, is the person's message.
        await self.adapter._on_message(self.message_in("yes please"))
        await self.adapter._on_message(self.message_in("yes", conversation="elsewhere"))
        self.assertEqual(self.routed, ["yes please", "yes"])
        self.assertTrue(worker.is_alive())
        # The card's signed decision is the way, and once nothing blocks, a word passes.
        await self.manager.answer(self.answer(card, "deny"))
        await asyncio.to_thread(worker.join, 2)
        self.assertEqual(result["decision"]["choice"], "deny")
        await self.adapter._on_message(self.message_in("yes"))
        self.assertEqual(self.routed, ["yes please", "yes", "yes"])

    async def test_a_bare_word_is_refused_by_the_key_hermess_adapter_derives_too(self):
        # A blocking approval whose prompt this channel never saw: the session key
        # Hermes's adapter derives for the conversation still finds it.
        event_module = importlib.import_module("gateway.platforms.event")
        source = self.adapter.build_source(chat_id="c", chat_name="c", chat_type="dm",
                                           user_id="person@example.com", user_name="person@example.com")
        self.scope = self.adapter._event_session_key(event_module.MessageEvent(
            text="", message_type=event_module.MessageType.TEXT, source=source, message_id="m"))
        card, result, worker = await self.start()
        self.adapter._approval_sessions = None
        self.wire_message_path()
        await self.adapter._on_message(self.message_in("ok"))
        self.assertEqual(self.routed, [])
        self.assertTrue(worker.is_alive())
        await self.manager.answer(self.answer(card, "deny"))
        await asyncio.to_thread(worker.join, 2)

    def derived_scope(self):
        """The session key Hermes's adapter derives for conversation `c`, made the one
        the approvals here block."""
        event_module = importlib.import_module("gateway.platforms.event")
        source = self.adapter.build_source(chat_id="c", chat_name="c", chat_type="dm",
                                           user_id="person@example.com", user_name="person@example.com")
        self.scope = self.adapter._event_session_key(event_module.MessageEvent(
            text="", message_type=event_module.MessageType.TEXT, source=source, message_id="m"))
        return self.scope

    async def test_a_word_hermes_holds_in_a_queue_mode_burst_never_decides_an_approval_made_meanwhile(self):
        # Hermes reads a word some time after the channel hands it over: in queue mode
        # it holds a burst of text first (`gateway/session_ingress_burst.py`), and an
        # approval may block by the time the burst commits. While a turn runs, the
        # channel hands a word over as a message no gateway control reads.
        key = self.derived_scope()
        runner = self.busy_runner()
        runner._session_key_for_source = lambda source: key
        runner.session_authority = object()

        async def message_handler(event):
            raise AssertionError("a busy session's input goes through the burst")
        runner._message_handler = types.MethodType(message_handler, runner)
        self.adapter._message_handler = runner._message_handler
        self.adapter._busy_text_mode = "queue"
        self.adapter._busy_text_debounce_seconds, self.adapter._busy_text_hard_cap_seconds = 0.5, 1.0
        self.adapter._seen, self.adapter._last_in = collections.OrderedDict(), {}
        self.adapter._suggested_replies = {}
        self.adapter._interrupts = types.SimpleNamespace(admit=lambda event: None, complete=lambda event: None)
        # A turn runs in the session, as Hermes's adapter guards it.
        turn = asyncio.create_task(asyncio.sleep(30))
        self.addCleanup(turn.cancel)
        self.adapter._active_sessions[key] = asyncio.Event()
        self.adapter._session_tasks[key] = turn
        committed = []

        async def dispatch_shared_busy(adapter, event, session_key, durable=False):
            # What the burst's commit comes to on the busy path: Hermes's own routing.
            committed.append(event.text)
            await runner._route_plaintext_approval_while_busy(event, session_key)
        ingress = importlib.import_module("gateway.session_ingress")
        with patch.object(ingress, "dispatch_shared_busy", dispatch_shared_busy):
            arriving = asyncio.create_task(self.adapter._on_message(self.message_in("yes")))
            await asyncio.sleep(0.05)
            self.assertFalse(arriving.done())  # held in the burst
            card, result, worker = await self.start()
            await arriving
        self.assertEqual(committed, ["yes"])
        self.assertTrue(worker.is_alive())
        await self.manager.answer(self.answer(card, "deny"))
        await asyncio.to_thread(worker.join, 2)
        self.assertEqual(result["decision"]["choice"], "deny")

    def test_the_words_refused_are_hermess_own_and_the_english_fallback_matches_hermess_english(self):
        from agent.i18n import t
        from gateway.run_busy import GatewayBusySessionMixin
        with patch.object(runtime_approvals, "_warned_words", False), \
                patch.object(runtime_approvals.logger, "warning", side_effect=AssertionError("fell back")):
            words = runtime_approvals.approval_words()
        runner = object.__new__(type("Runner", (GatewayBusySessionMixin,), {}))
        self.assertLessEqual(frozenset(runner._plaintext_approval_words()), words)
        english = set(GatewayBusySessionMixin._PLAINTEXT_APPROVAL_EXTRA_WORDS)
        for input_key, _ in GatewayBusySessionMixin._PLAINTEXT_APPROVAL_INPUT_KEYS:
            english.update(word.strip().lower() for word in t(f"approval.inputs.{input_key}", lang="en").split(","))
        self.assertEqual(runtime_approvals.ENGLISH_WORDS, english)
        self.assertLessEqual(english, words)

    async def test_a_word_of_the_agents_language_is_refused_too(self):
        from agent import i18n
        (self.home / "config.yaml").write_text("approvals:\n  timeout: 5\ndisplay:\n  language: de\n")
        i18n.reset_language_cache()
        self.addCleanup(i18n.reset_language_cache)
        self.assertEqual(i18n.get_language(), "de")
        from gateway.run_busy import GatewayBusySessionMixin
        runner = object.__new__(type("Runner", (GatewayBusySessionMixin,), {}))
        self.assertIn("ja", runner._plaintext_approval_words())  # Hermes would decide on it
        card, result, worker = await self.start()
        self.wire_message_path()
        await self.adapter._on_message(self.message_in("Ja"))
        self.assertEqual(self.routed, [])
        self.assertTrue(worker.is_alive())
        await self.manager.answer(self.answer(card, "deny"))
        await asyncio.to_thread(worker.join, 2)

    async def test_a_word_of_the_agents_language_never_decides_when_hermess_languages_cannot_be_read(self):
        # The review's classifier finding, on Hermes's own words and routing: reading the
        # other languages Hermes has fails part-way, while Hermes still reads its active
        # language's words (its busy route holds its own `t`). Before, the channel dropped
        # what it had read and refused English words only, so "Ja" reached Hermes, which
        # approved on it. Now the words read are kept, and, the lists incomplete, any text
        # that is no command is taken for one.
        from agent import i18n
        (self.home / "config.yaml").write_text("approvals:\n  timeout: 5\ndisplay:\n  language: de\n")
        i18n.reset_language_cache()
        self.addCleanup(i18n.reset_language_cache)
        from gateway.run_busy import GatewayBusySessionMixin
        runner = object.__new__(type("Runner", (GatewayBusySessionMixin,), {}))
        self.assertIn("ja", runner._plaintext_approval_words())  # Hermes would decide on it
        self.assertGreater(len(set(i18n.supported_languages()) - {"en", "de"}), 0)
        card, result, worker = await self.start()
        self.wire_message_path()
        read = i18n.t

        def t(key, *args, lang=None, **kwargs):
            if lang not in (None, "en", "de"):
                raise RuntimeError("synthetic: a catalog that does not load")
            return read(key, *args, lang=lang, **kwargs)
        with patch.object(i18n, "t", t), patch.object(runtime_approvals, "_warned_words", False), \
                self.assertLogs(runtime_approvals.logger, "WARNING"):
            words, complete = runtime_approvals._hermes_words()
            self.assertFalse(complete)
            self.assertIn("ja", words)
            for text in ("Ja", "oui", "d'accord"):
                await self.adapter._on_message(self.message_in(text))
        self.assertEqual(self.routed, [])
        await asyncio.sleep(0.15)
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        await self.deny(card, result, worker)

    async def test_own_exact_decision_unblocks_native_wait_with_correlated_receipt(self):
        card, result, worker = await self.start()
        if not self.grants():
            # A Hermes that does not show it pins and keeps `approvers_only`: no grant.
            await self.assert_withheld(card, result, worker)
            return
        request = self.answer(card, "session")
        await self.manager.answer(request)
        await asyncio.to_thread(worker.join, 2)
        self.assertEqual(result["decision"]["choice"], "session")
        self.assertEqual(result["core_reasons"], ["resolved"])
        self.assertEqual(self.updates()[-1]["of"], request["id"])
        self.assertEqual(self.updates()[-1]["answer"], {"kind": "approval", "action": "session"})
        await asyncio.sleep(0.15)
        self.assertEqual(card.state, "answered")

    async def test_the_gate_the_channel_binds_is_the_one_hermes_and_its_waiting_tool_share(self):
        # v0.23.6 moved the gate to `approval.gate` and its wait to
        # `approval.gateway_wait`, keeping `tools.approval` as a name for that same
        # module. Every name the channel may bind is the module the agent waits on.
        names = []
        for name in runtime_approvals.GATE_NAMES:
            try:
                module = importlib.import_module(name)
            except ImportError:
                continue
            names.append(name)
            self.assertIs(module, self.native, name)
        self.assertIn(self.native.__name__, names)
        self.assertIs(runtime_approvals.gate(), self.native)
        self.assertIs(self.wait._await_gateway_decision, self.native._await_gateway_decision)
        card, result, worker = await self.start()
        # The request the agent waits on is the one the card shows, and it blocks the
        # session where the channel checks a bare word, as Hermes's busy path does.
        self.assertEqual([row["request_id"] for row in self.native.list_gateway_approvals(self.scope)],
                         [card.native_id])
        self.assertTrue(runtime_approvals.blocking({self.scope}))
        self.assertTrue(self.native.has_blocking_approval(self.scope))
        await self.manager.answer(self.answer(card, "deny"))
        await asyncio.to_thread(worker.join, 2)
        self.assertEqual(result["decision"]["choice"], "deny")
        self.assertFalse(runtime_approvals.blocking({self.scope}))

    async def test_a_decision_the_bridge_did_not_sign_denies_and_grants_nothing(self):
        # A decision is acted on only with the bridge's signature (ADR 0060), and a
        # grant then only as far as Hermes's own authority allows. One signed with
        # another key is refused, and the waiting request is denied, not granted.
        card, result, worker = await self.start()
        _, forge = signer()

        def forged(action):
            return forge(protocol._message("question.answer", question=card.definition["id"], conversation="c",
                                           answer={"kind": "approval", "action": action}), card)
        if not self.grants():
            # A Hermes that does not show it pins and keeps `approvers_only` offers Deny
            # alone: a forged Always there is no offered action, and is refused as one
            # before its signature is read. It settles nothing.
            self.assertEqual(card.definition["approval"]["actions"], ["deny"])
            request = forged("always")
            await self.manager.answer(request)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"]), ("bad_message", request["id"]))
            self.assertEqual([row["request_id"] for row in self.native.list_gateway_approvals(self.scope)],
                             [card.native_id])
            self.assertTrue(worker.is_alive())
            self.assertNotIn("decision", result)
            # The card made to offer every grant, as one shown where the app grants: the
            # forged Always now reaches the signature check, which refuses it and denies.
            card.definition["approval"]["actions"] = list(runtime_approvals.ACTIONS)
            card.definition["approval"]["patterns"] = runtime_approvals.patterns(card.entry.snapshot)
        self.assertIn("always", card.definition["approval"]["actions"])
        request = forged("always")
        await self.manager.answer(request)
        await asyncio.to_thread(worker.join, 3)
        self.assertFalse(worker.is_alive())
        self.assertEqual((result["decision"]["resolved"], result["decision"]["choice"]), (True, "deny"))
        self.assertEqual(self.native.list_gateway_approvals(self.scope), [])
        written = [call.args[0] for call in self.adapter._write.call_args_list]
        self.assertIn(("error", "not_allowed", request["id"]),
                      [(m["type"], m.get("code"), m.get("of")) for m in written])
        self.assertNotIn({"kind": "approval", "action": "always"}, [m.get("answer") for m in written])
        # The same request signed by the bridge now finds the card closed: nothing to grant.
        await self.manager.answer(self.answer(card, "always"))
        self.assertNotEqual(self.updates()[-1].get("answer"), {"kind": "approval", "action": "always"})

    def settings(self, approvals=""):
        """Hermes's `approvals` settings for the requests raised from now on, which it
        pins to each, with `synthetic-owner` the turn's requester in a direct chat."""
        (self.home / "config.yaml").write_text("approvals:\n  timeout: 5\n" + approvals)
        os.environ.update(HERMES_SESSION_ACTOR_ID="synthetic-owner", HERMES_SESSION_ACTOR_NAME="synthetic-owner",
                          HERMES_SESSION_CHAT_TYPE="dm")

    def pinned(self, card):
        """The authority Hermes pinned to `card`'s request."""
        return next(a for a in self.native.list_gateway_approval_authority(self.scope)
                    if a["request_id"] == card.native_id)

    async def deny(self, card, result, worker):
        await self.manager.answer(self.answer(card, "deny"))
        await asyncio.to_thread(worker.join, 3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result["decision"]["choice"], "deny")

    def last_error(self):
        return [c.args[0] for c in self.adapter._write.call_args_list if c.args[0]["type"] == "error"][-1]

    def grants(self):
        """Whether the app grants anything on this Hermes: v0.23.6, which pins and keeps
        `approvals.approvers_only` for each request, said by the release under test
        (`expected_app_grants`), never by the channel's own predicate."""
        return self.expected_grants

    async def test_the_release_decides_whether_an_unrestricted_signed_grant_settles_natively(self):
        # On v0.23.6, with nothing reserved, the card offers every grant and a signed Once
        # is Hermes's decision, with a correlated receipt; before it, Deny alone.
        card, result, worker = await self.start()
        if not self.grants():
            await self.assert_withheld(card, result, worker)
            return
        from gateway.approval_actor import approval_is_list_only  # noqa: F401  v0.23.6's reader
        self.assertIs(runtime_approvals._keeps_approvers_only(), True)
        self.assertIs(runtime_approvals._pins_approvers_only(self.native), True)
        self.assertIs(card.entry.unkept, False)
        self.assertNotIn("approvers_only", self.pinned(card))
        self.assertEqual(card.definition["approval"]["actions"], list(runtime_approvals.ACTIONS))
        self.assertEqual(card.definition["text"], "Hermes requests runtime approval")
        message = self.answer(card, "once")
        await self.manager.answer(message)
        await asyncio.to_thread(worker.join, 3)
        self.assertFalse(worker.is_alive())
        self.assertEqual(result["decision"]["choice"], "once")
        self.assertEqual(result["core_reasons"], ["resolved"])
        self.assertEqual((self.updates()[-1]["of"], self.updates()[-1]["answer"]),
                         (message["id"], {"kind": "approval", "action": "once"}))
        self.assertEqual(card.state, "answered")

    async def assert_withheld(self, card, result, worker):
        """No signed grant settles `card`'s request, even on a card that had offered every
        grant; the request goes on waiting, and the app's Deny answers it."""
        self.assertTrue(card.entry.unkept)
        self.assertEqual(card.definition["approval"]["actions"], ["deny"])
        self.assertEqual(card.definition["text"], runtime_approvals.UNKEPT_TEXT)
        for action in ("once", "session", "always"):
            message = self.answer(card, action)
            await self.manager.answer(message)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"]), ("bad_message", message["id"]))
        card.definition["approval"]["actions"] = list(runtime_approvals.ACTIONS)
        for action in ("once", "session", "always"):
            message = self.answer(card, action)
            await self.manager.answer(message)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"], self.last_error()["message"]),
                             ("not_allowed", message["id"], runtime_approvals.NOT_KEPT))
            self.assertFalse(card.entry.resolve(action))
        card.definition["approval"]["actions"] = ["deny"]
        await asyncio.sleep(0.15)
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        self.assertEqual(card.state, "pending")
        await self.deny(card, result, worker)

    async def assert_reserved(self, card, result, worker):
        """On a Hermes that pins and keeps `approvers_only` (`grants`), `card`'s request is
        reserved for people Hermes names, and the app's actor is none of them: no signed
        grant settles it, even on a card that had offered every grant, and Hermes's own
        resolver, asked as the app's actor, refuses each grant under its lock. The request
        goes on waiting, and the app's Deny answers it."""
        from gateway.approval_actor import approval_commands, may_answer
        self.assertFalse(card.entry.unkept)
        self.assertEqual(card.definition["approval"]["actions"], ["deny"])
        self.assertEqual(card.definition["text"], runtime_approvals.RESTRICTED_TEXT)
        # Hermes's own reasons, not a card left Deny-only: its card showed the whole
        # command, and its check of the authority it pinned refuses the app's actor.
        with self.native._lock:
            self.assertFalse(self.native._entry_for_request(self.scope, card.native_id).card_deny_only)
        for action in ("once", "session", "always"):
            self.assertFalse(may_answer(self.pinned(card), runtime_approvals.APP_ACTOR, (), card.entry.extra,
                                        approval_commands(action), admitted=True))
        for action in ("once", "session", "always"):
            message = self.answer(card, action)
            await self.manager.answer(message)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"]), ("bad_message", message["id"]))
        card.definition["approval"]["actions"] = list(runtime_approvals.ACTIONS)
        card.definition["approval"]["patterns"] = runtime_approvals.patterns(card.entry.snapshot)
        for action in ("once", "session", "always"):
            message = self.answer(card, action)
            await self.manager.answer(message)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"], self.last_error()["message"]),
                             ("not_allowed", message["id"], runtime_approvals.NOT_APPROVER))
            self.assertEqual(self.native.resolve_gateway_approval_card(
                self.scope, action, card.native_id, actor_id=runtime_approvals.APP_ACTOR, extra=card.entry.extra,
                admitted=True), 0)
            self.assertIn(card.native_id, [row["request_id"] for row in self.native.list_gateway_approvals(self.scope)])
        card.definition["approval"]["actions"] = ["deny"]
        card.definition["approval"].pop("patterns", None)
        await asyncio.sleep(0.15)
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        self.assertEqual(card.state, "pending")
        await self.deny(card, result, worker)

    async def test_the_app_approves_only_where_hermes_lets_any_admitted_member_approve(self):
        # The host's person is no id of Hermes's: the app answers as a member who is
        # neither the requester, a listed approver nor an admin, and Hermes's own
        # check decides. Where it reserves approving, the card offers Deny alone, and no
        # signed grant settles anything. A Hermes before v0.23.6 reads no
        # `approvers_only` (its check lets the app's actor approve under it with a
        # wildcard list) and pins none: there the app approves nothing at all.
        from gateway.approval_actor import approval_commands, may_answer
        keeps = self.grants()  # v0.23.6's check keeps `approvers_only`; an older one does not
        grants = self.grants()
        # name: (settings, platform extra, the app approves, Hermes's own check lets it)
        cases = {
            "default: any admitted member": ("", None, True, True),
            "approvers_only, the requester unlisted": ("  approvers_only: true\n  approvers: [synthetic-other]\n",
                                                       None, False, False),
            "approvers_only with a wildcard, which is no list": ("  approvers_only: true\n  approvers: ['*']\n",
                                                                 None, False, not keeps),
            "approvers narrowed": ("  approvers: [synthetic-other]\n", None, False, False),
            "default, with admins for the platform's chats": ("", {"allow_admin_from": ["synthetic-admin"]},
                                                              False, False),
            "admins, and approving allowed every member": (
                "", {"allow_admin_from": ["synthetic-admin"], "user_allowed_commands": ["approve"]}, True, True)}
        for name, (approvals, extra, approves, native) in cases.items():
            with self.subTest(name, keeps_approvers_only=keeps, grants=grants):
                self.settings(approvals)
                self.manager.approval_extra = extra
                card, result, worker = await self.start(f"echo not-executed {len(name)}")
                authority = self.pinned(card)
                self.assertIs(may_answer(authority, runtime_approvals.APP_ACTOR, (), extra, approval_commands("once")),
                              native)
                self.assertIs(card.entry.unkept, not grants)
                actions = card.definition["approval"]["actions"]
                if approves and grants:
                    self.assertIn("once", actions)
                    await self.manager.answer(self.answer(card, "once"))
                    await asyncio.to_thread(worker.join, 3)
                    self.assertEqual(result["decision"]["choice"], "once")
                    continue
                self.assertEqual(actions, ["deny"])
                why = runtime_approvals.NOT_APPROVER if grants else runtime_approvals.NOT_KEPT
                self.assertEqual(card.definition["text"],
                                 runtime_approvals.RESTRICTED_TEXT if grants else runtime_approvals.UNKEPT_TEXT)
                for action in ("once", "session", "always"):
                    message = self.answer(card, action)
                    await self.manager.answer(message)
                    self.assertEqual((self.last_error()["code"], self.last_error()["of"]),
                                     ("bad_message", message["id"]))
                # A signed grant on a card that had offered Once (one from before the
                # request's settings changed, say) is refused too, and settles nothing.
                card.definition["approval"]["actions"] = ["once", "deny"]
                message = self.answer(card, "once")
                await self.manager.answer(message)
                self.assertEqual((self.last_error()["code"], self.last_error()["of"], self.last_error()["message"]),
                                 ("not_allowed", message["id"], why))
                card.definition["approval"]["actions"] = ["deny"]
                # Hermes's own check, or the channel's on a Hermes that does not show it
                # pins and keeps `approvers_only`, refuses the app's grant as it settles, too.
                self.assertFalse(card.entry.resolve("once"))
                await asyncio.sleep(0.15)
                self.assertTrue(worker.is_alive())
                self.assertNotIn("decision", result)
                self.assertEqual(card.state, "pending")
                self.assertEqual([row["request_id"] for row in self.native.list_gateway_approvals(self.scope)],
                                 [card.native_id])
                await self.deny(card, result, worker)

    async def test_the_channel_never_takes_settings_it_reads_for_a_requests(self):
        # Settings read when a request is bound are not those it was raised under: they
        # may have changed since, or be another profile's. The channel reads none. v0.23.6
        # decides on what it pinned when the request was raised; on a Hermes before it,
        # which pins no `approvers_only`, the app grants nothing, whatever the settings say.
        config = importlib.import_module("hermes_cli.config")
        grants = self.grants()
        self.settings()
        card, result, worker = await self.start()
        self.assertIs(card.entry.unkept, not grants)
        # The settings change after the request: approving reserved for a listed approver.
        self.settings("  approvers_only: true\n  approvers: [synthetic-other]\n")
        here, read = threading.current_thread(), []

        def reader(real):
            def read_settings(*args, **kwargs):
                read.append(threading.current_thread())
                return real(*args, **kwargs)
            return read_settings
        with contextlib.ExitStack() as stack:
            for name in ("load_config_readonly", "load_config"):
                if callable(getattr(config, name, None)):
                    stack.enter_context(patch.object(config, name, reader(getattr(config, name))))
            # The same request bound again, as the channel binds it, and asked of.
            binding = runtime_approvals.Binding(self.native, card.entry.prompt, card.native_id, self.scope,
                                                card.entry.snapshot)
            self.assertIs(binding.unkept, not grants)
            self.assertIs(binding.refusal("once") is None, grants)
        self.assertNotIn(here, read)
        if not grants:
            await self.assert_withheld(card, result, worker)
            return
        # Hermes decides on the authority it pinned when the request was raised.
        message = self.answer(card, "once")
        await self.manager.answer(message)
        await asyncio.to_thread(worker.join, 3)
        self.assertEqual(result["decision"]["choice"], "once")
        self.assertEqual(self.updates()[-1]["of"], message["id"])

    async def test_a_check_that_fails_under_hermess_lock_settles_nothing_and_answers_the_decision(self):
        # The review's probe, on Hermes's own resolver: the channel's check passes, then
        # Hermes's check, inside the lock that settles the request, raises.
        import gateway.approval_actor as approval_actor
        card, result, worker = await self.start()
        if not self.grants():
            await self.assert_withheld(card, result, worker)
            return
        real, calls = approval_actor.may_answer, []

        def fails_under_the_lock(authority, *args, **kwargs):
            if authority.get("requester_id") == runtime_approvals.APP_ACTOR:
                # The channel asking whether Hermes keeps `approvers_only`, not a request.
                return real(authority, *args, **kwargs)
            calls.append(threading.current_thread())
            if len(calls) > 1:
                raise RuntimeError("synthetic authority failure")
            return real(authority, *args, **kwargs)
        message = self.answer(card, "once")
        with patch.object(approval_actor, "may_answer", fails_under_the_lock), \
                self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(message)
        self.assertEqual(len(calls), 2)
        # The plugin cannot see whether Hermes took it: it claims neither way.
        self.assertEqual((self.last_error()["code"], self.last_error()["of"], self.last_error()["message"]),
                         ("unknown", message["id"], runtime_approvals.UNKNOWN_OUTCOME))
        self.assertNotIn(message["id"], [u.get("of") for u in self.updates()])
        # Hermes, which can, did not: its lock was let go, and another thread reads the
        # request, still waiting.
        rows = await asyncio.wait_for(asyncio.to_thread(self.native.list_gateway_approvals, self.scope), 2)
        self.assertEqual([row["request_id"] for row in rows], [card.native_id])
        await asyncio.sleep(0.15)
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        self.assertEqual(card.state, "pending")
        # The same signed decision sent again, once the check works, settles it.
        await self.manager.answer(message)
        await asyncio.to_thread(worker.join, 3)
        self.assertEqual(result["decision"]["choice"], "once")
        self.assertEqual((self.updates()[-1]["of"], self.updates()[-1]["answer"]),
                         (message["id"], {"kind": "approval", "action": "once"}))

    async def test_a_resolver_that_raises_after_settling_claims_no_action(self):
        card, result, worker = await self.start()
        if not self.grants():
            await self.assert_withheld(card, result, worker)
            return
        resolve, settled = self.native.resolve_gateway_approval_card, []

        def settled_then_raised(*args, **kwargs):
            settled.append(resolve(*args, **kwargs))
            raise RuntimeError("synthetic failure after the settle")
        message = self.answer(card, "once")
        with patch.object(self.native, "resolve_gateway_approval_card", side_effect=settled_then_raised), \
                self.assertLogs(questions.logger, "WARNING"):
            await self.manager.answer(message)
        self.assertEqual(settled, [1])
        self.assertEqual((self.last_error()["code"], self.last_error()["of"], self.last_error()["message"]),
                         ("unknown", message["id"], runtime_approvals.UNKNOWN_OUTCOME))
        await asyncio.to_thread(worker.join, 3)
        self.assertEqual(result["decision"]["choice"], "once")
        # Hermes's report closes the card, naming no action and answering no request.
        for _ in range(20):
            await asyncio.sleep(0.05)
            if card.state != "pending":
                break
        self.assertEqual((self.updates()[-1]["question"], self.updates()[-1]["state"]),
                         (card.definition["id"], "resolved"))
        self.assertNotIn("answer", self.updates()[-1])
        self.assertNotIn(message["id"], [u.get("of") for u in self.updates()])

    async def test_an_authority_pinned_after_the_card_is_shown_refuses_the_apps_grant(self):
        # The security review's probe: a card offering Once, then the request's
        # authority set to approvers only, with the requester unlisted. Hermes's check
        # refuses the app's actor, and the app's signed Once is refused: nothing runs.
        # Whether the requester may still approve is Hermes's to say: not since v0.23.6,
        # which keeps `approvers_only`; before, a requester answers a narrowed list. A
        # Hermes before v0.23.6 shows Deny alone from the start: the card is made to offer
        # Once, as one shown before the change would.
        from gateway.approval_actor import approval_commands, may_answer
        keeps = self.grants()  # v0.23.6's check keeps `approvers_only`; an older one does not
        self.settings()
        card, result, worker = await self.start()
        if self.grants():
            self.assertIn("once", card.definition["approval"]["actions"])
        else:
            self.assertEqual(card.definition["approval"]["actions"], ["deny"])
            card.definition["approval"]["actions"] = ["once", "deny"]
        authority = {"approvers_only": True, "requester_id": "synthetic-owner", "approvers": ["synthetic-other"]}
        with self.native._lock:
            self.native._entry_for_request(self.scope, card.native_id).authority = authority
        self.assertFalse(may_answer(authority, runtime_approvals.APP_ACTOR, (), None, approval_commands("once")))
        self.assertIs(may_answer(authority, "synthetic-owner", (), None, approval_commands("once")), not keeps)
        self.assertTrue(may_answer(authority, "synthetic-other", (), None, approval_commands("once")))
        message = self.answer(card, "once")
        await self.manager.answer(message)
        error = [c.args[0] for c in self.adapter._write.call_args_list if c.args[0]["type"] == "error"][-1]
        self.assertEqual((error["code"], error["of"], error["message"]),
                         ("not_allowed", message["id"],
                          runtime_approvals.NOT_APPROVER if self.grants() else runtime_approvals.NOT_KEPT))
        await asyncio.sleep(0.15)
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        self.assertEqual(card.state, "pending")
        # The same decision again changes nothing; the app's Deny, admitted, answers it.
        await self.manager.answer(message)
        self.assertTrue(worker.is_alive())
        await self.deny(card, result, worker)

    async def test_a_listed_approver_or_admin_answers_where_hermes_knows_them_and_the_card_closes_resolved(self):
        from gateway.approval_actor import approval_commands, may_answer
        keeps = self.grants()  # v0.23.6's check keeps `approvers_only`; an older one does not
        grants = self.grants()
        self.settings("  approvers_only: true\n  approvers: [synthetic-other]\n")
        extra = {"allow_admin_from": ["synthetic-admin"]}
        self.manager.approval_extra = extra
        for actor in ("synthetic-other", "synthetic-admin"):
            with self.subTest(actor=actor, keeps_approvers_only=keeps, grants=grants):
                card, result, worker = await self.start(f"echo not-executed by {actor}")
                self.assertEqual(card.definition["approval"]["actions"], ["deny"])
                # A Hermes before v0.23.6 does not pin and keep `approvers_only`: the app
                # grants nothing there.
                self.assertIs(card.entry.unkept, not grants)
                # Hermes's own surface, its button adapters' call: the listed approver and
                # the admin answer. The requester is refused where Hermes keeps
                # `approvers_only`; before, Hermes lets the requester of a narrowed list
                # answer, as it says (asked, not tried: trying would settle the request).
                authority = self.pinned(card)
                self.assertIs(may_answer(authority, "synthetic-owner", (), extra, approval_commands("once")),
                              not keeps)
                if keeps:
                    self.assertEqual(self.native.resolve_gateway_approval_card(
                        self.scope, "once", card.native_id, actor_id="synthetic-owner", extra=extra), 0)
                self.assertEqual(self.native.resolve_gateway_approval_card(
                    self.scope, "once", card.native_id, actor_id=actor, extra=extra), 1)
                await asyncio.to_thread(worker.join, 3)
                self.assertEqual(result["decision"]["choice"], "once")
                await asyncio.sleep(0.15)
                self.assertEqual(card.state, "resolved")
                self.assertNotIn("answer", self.updates()[-1])
                # The app's decision after it finds the card closed: no grant, no action named.
                request = self.answer(card, "deny")
                await self.manager.answer(request)
                self.assertEqual((self.updates()[-1]["of"], self.updates()[-1]["state"]), (request["id"], "resolved"))

    async def test_requests_raised_under_different_settings_are_each_answered_under_their_own(self):
        # Since v0.23.6 Hermes pins `approvers_only` to each request, and decides each on
        # what it pinned. Before, it pins `approvers` only, and its check would let the
        # app's actor approve the wildcard list under `approvers_only`: the app grants
        # nothing there, the request raised before the change included.
        keeps = self.grants()  # v0.23.6's check keeps `approvers_only`; an older one does not
        grants = self.grants()
        for name, approvals in (("a narrowed list", "  approvers_only: true\n  approvers: [synthetic-other]\n"),
                                ("the wildcard list", "  approvers_only: true\n  approvers: ['*']\n")):
            with self.subTest(name, keeps_approvers_only=keeps, grants=grants):
                self.settings()
                free, free_result, free_worker = await self.start(f"echo not-executed first {len(name)}")
                self.settings(approvals)
                reserved, reserved_result, reserved_worker = await self.start(f"echo not-executed second {len(name)}")
                self.assertEqual("once" in free.definition["approval"]["actions"], grants)
                self.assertEqual(reserved.definition["approval"]["actions"], ["deny"])
                self.assertIsNot(self.pinned(free).get("approvers_only"), True)
                self.assertIs(self.pinned(reserved).get("approvers_only") is True, keeps)
                self.assertIs(free.entry.unkept, not grants)
                self.assertIs(reserved.entry.unkept, not grants)
                # A signed grant on the reserved request settles nothing, whatever the card offered.
                reserved.definition["approval"]["actions"] = ["once", "deny"]
                message = self.answer(reserved, "once")
                await self.manager.answer(message)
                self.assertEqual((self.last_error()["code"], self.last_error()["of"]), ("not_allowed", message["id"]))
                reserved.definition["approval"]["actions"] = ["deny"]
                if not grants:
                    await self.assert_withheld(free, free_result, free_worker)
                    await self.deny(reserved, reserved_result, reserved_worker)
                    self.assertEqual(self.native.list_gateway_approvals(self.scope), [])
                    continue
                # Concurrently: each decision reaches its own exact request only.
                await asyncio.gather(self.manager.answer(self.answer(free, "once")),
                                     self.manager.answer(self.answer(reserved, "deny")))
                await asyncio.to_thread(free_worker.join, 3)
                await asyncio.to_thread(reserved_worker.join, 3)
                self.assertEqual((free_result["decision"]["choice"], reserved_result["decision"]["choice"]),
                                 ("once", "deny"))
                self.assertEqual(self.native.list_gateway_approvals(self.scope), [])

    async def test_identical_requests_across_approvers_only_never_share_an_app_grant(self):
        # Hermes coalesces identical requests in a session: a follower waits on its
        # leader and adopts its Session, Always or Deny. v0.23.6 does so only where the
        # same people answer both (`_same_answerers` reads `approvers_only`): a request
        # raised after `approvers_only` was set is a request of its own, and the leader's
        # signed Session answers the leader alone. Before v0.23.6 the two coalesce, and a
        # grant on the leader would answer the follower: the app grants nothing there.
        grants = self.grants()
        command = "echo not-executed coalesced"
        self.settings()
        leader, leader_result, leader_worker = await self.start(command)
        self.settings("  approvers_only: true\n")
        published, follower_result = threading.Event(), {}
        loop = asyncio.get_running_loop()

        def notify(data):
            follower_result["request"] = data
            try:
                follower_result["send"] = asyncio.run_coroutine_threadsafe(self.adapter.send_exec_approval(
                    chat_id="c", command=data["command"], description=data["description"],
                    session_key=self.scope, request_id=data["request_id"]), loop).result(5)
            finally:
                published.set()

        def follower():
            try:
                follower_result["decision"] = self.wait._await_gateway_decision(self.scope, notify, {
                    "command": command, "description": "Native test reason", "pattern_key": command,
                    "pattern_keys": [command]})
            except BaseException as error:
                follower_result["error"] = error
        worker = threading.Thread(target=follower)
        self.workers.append((worker, follower_result))
        worker.start()
        separate = await asyncio.to_thread(published.wait, 2)
        self.assertNotIn("error", follower_result, follower_result.get("error"))
        if grants:
            # v0.23.6: two requests, the follower reserved.
            self.assertTrue(separate)
            reserved = next(c for c in self.manager.cards.values()
                            if c.native_id == follower_result["request"]["request_id"])
            self.assertIs(self.pinned(reserved).get("approvers_only"), True)
            self.assertEqual(reserved.definition["approval"]["actions"], ["deny"])
            await self.manager.answer(self.answer(leader, "session"))
            await asyncio.to_thread(leader_worker.join, 3)
            self.assertEqual(leader_result["decision"]["choice"], "session")
            await asyncio.sleep(0.15)
            self.assertTrue(worker.is_alive())
            self.assertNotIn("decision", follower_result)
            # The follower's own request still waits, alone: the leader's Session
            # answered the leader only.
            self.assertEqual([row["request_id"] for row in self.native.list_gateway_approvals(self.scope)],
                             [reserved.native_id])
            await self.assert_reserved(reserved, follower_result, worker)
            self.assertIsNot(follower_result["decision"].get("coalesced"), True)
            return
        # Before v0.23.6: the follower waits on the leader, with no request of its own.
        self.assertEqual([row["request_id"] for row in self.native.list_gateway_approvals(self.scope)],
                         [leader.native_id])
        self.assertTrue(worker.is_alive())
        for action in ("session", "always"):
            leader.definition["approval"]["actions"] = list(runtime_approvals.ACTIONS)
            message = self.answer(leader, action)
            await self.manager.answer(message)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"], self.last_error()["message"]),
                             ("not_allowed", message["id"], runtime_approvals.NOT_KEPT))
        leader.definition["approval"]["actions"] = ["deny"]
        await asyncio.sleep(0.15)
        self.assertTrue(leader_worker.is_alive())
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", follower_result)
        # The leader's Deny, which the follower adopts.
        await self.deny(leader, leader_result, leader_worker)
        await asyncio.to_thread(worker.join, 3)
        self.assertEqual((follower_result["decision"]["choice"], follower_result["decision"].get("coalesced")),
                         ("deny", True))

    async def test_stale_request_does_not_resolve_the_next_native_request(self):
        old, first, worker = await self.start("first-never-executed")
        self.native.withdraw_gateway_approval(self.scope, old.native_id, "withdrawn")
        await asyncio.to_thread(worker.join, 2)
        new, second, second_worker = await self.start("second-never-executed")
        await self.manager.answer(self.answer(old, "once"))
        self.assertTrue(second_worker.is_alive())
        self.assertEqual([p["request_id"] for p in self.native.list_gateway_approvals(self.scope)], [new.native_id])
        self.assertEqual(self.native.resolve_gateway_approval_card(self.scope, "once", old.native_id), 0)
        await self.manager.answer(self.answer(new, "deny"))
        await asyncio.to_thread(second_worker.join, 2)
        self.assertEqual(second["decision"]["choice"], "deny")

    async def test_external_decision_preserves_core_hook_and_has_no_invented_action(self):
        card, result, worker = await self.start()
        self.assertEqual(self.native.resolve_gateway_approval(self.scope, "always", request_id=card.native_id), 1)
        await asyncio.to_thread(worker.join, 2)
        await asyncio.sleep(0.15)
        self.assertEqual(result["core_reasons"], ["resolved"])
        self.assertEqual(card.state, "resolved")
        self.assertNotIn("answer", self.updates()[-1])
        # Every action the card offers (Deny alone on a Hermes that does not show it pins
        # and keeps `approvers_only`), sent after the card closed: the closed card's own
        # state answers each request; it never names an action.
        offered = card.definition["approval"]["actions"]
        self.assertEqual(offered == ["deny"], not self.grants())
        for action in offered:
            request = self.answer(card, action)
            await self.manager.answer(request)
            self.assertEqual((self.updates()[-1]["of"], self.updates()[-1]["state"]), (request["id"], "resolved"))
            self.assertNotIn("answer", self.updates()[-1])
        if "always" not in offered:
            # An action the card never offered is refused as such, and answers nothing.
            request = self.answer(card, "always")
            await self.manager.answer(request)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"]), ("bad_message", request["id"]))
            self.assertNotIn(request["id"], [u.get("of") for u in self.updates()])

    async def test_external_answer_during_publication_still_closes_the_published_exact_card(self):
        async def delivered(message):
            if message["type"] == "question.ask":
                card = self.manager.cards[message["question"]["id"]]
                self.assertEqual(self.native.resolve_gateway_approval(self.scope, "once", request_id=card.native_id), 1)
            return True
        self.adapter._write.side_effect = delivered
        card, result, worker = await self.start()
        await asyncio.to_thread(worker.join, 2)
        await asyncio.sleep(0.15)
        self.assertEqual(result["decision"]["choice"], "once")
        self.assertEqual(card.state, "resolved")
        self.assertEqual([m["type"] for m in self.adapter._outbox.pending()], ["question.ask", "question.update"])
        self.assertNotIn("answer", self.updates()[-1])

    async def test_smart_deny_and_native_visibility_deny_only_remain_restricted(self):
        grants = self.grants()

        def waiting(card):
            return [row["request_id"] for row in self.native.list_gateway_approvals(self.scope)] == [card.native_id]

        # A smart deny: Hermes offers a one-operation override and Deny. The card keeps
        # that, or offers Deny alone on a Hermes that does not show it pins and keeps
        # `approvers_only`.
        card, result, worker = await self.start(smart_denied=True, allow_session=False, allow_permanent=False)
        self.assertEqual([row[1] for row in card.entry.prompt.actions], ["once", "deny"])
        self.assertTrue(card.definition["approval"]["smart_denied"])
        self.assertEqual(card.definition["approval"]["actions"], ["once", "deny"] if grants else ["deny"])
        self.assertEqual(card.definition["text"], runtime_approvals.UNKEPT_TEXT if not grants
                         else "Hermes requests runtime approval")
        message = self.answer(card, "always")
        await self.manager.answer(message)
        self.assertEqual((self.last_error()["code"], self.last_error()["of"]), ("bad_message", message["id"]))
        self.assertTrue(waiting(card))
        if not grants:
            # Hermes's own override, signed, is refused before Hermes is asked.
            card.definition["approval"]["actions"] = ["once", "deny"]
            message = self.answer(card, "once")
            await self.manager.answer(message)
            self.assertEqual((self.last_error()["code"], self.last_error()["of"], self.last_error()["message"]),
                             ("not_allowed", message["id"], runtime_approvals.NOT_KEPT))
            self.assertTrue(waiting(card))
            card.definition["approval"]["actions"] = ["deny"]
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        await self.deny(card, result, worker)
        # A command no card can show whole (it would close the fence): Hermes keeps its
        # request Deny-only, and so does the card, on every version.
        card, result, worker = await self.start("x" * 4000 + "```")
        self.assertEqual([row[1] for row in card.entry.prompt.actions], ["deny"])
        self.assertEqual(card.definition["approval"]["actions"], ["deny"])
        self.assertEqual(self.native.resolve_gateway_approval_card(self.scope, "once", card.native_id), 0)
        self.assertTrue(waiting(card))
        message = self.answer(card, "once")
        await self.manager.answer(message)
        self.assertEqual((self.last_error()["code"], self.last_error()["of"]), ("bad_message", message["id"]))
        self.assertTrue(waiting(card))
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        await self.deny(card, result, worker)

    async def test_timeout_and_withdrawal_close_cards_without_authorizing(self):
        (self.home / "config.yaml").write_text("approvals:\n  timeout: 0\n")
        card, result, worker = await self.start()
        await asyncio.to_thread(worker.join, 2)
        await asyncio.sleep(0.15)
        self.assertFalse(result["decision"]["resolved"])
        self.assertEqual(card.state, "expired")

    async def test_oversized_literal_fallback_bounds_every_frame_and_keeps_all_command_bytes(self):
        command = 'echo "![x](/test-only/image.png)"\n' + ('"\\`~' * 22000)
        card, result, worker = await self.start(command)
        self.assertIsNone(card)
        messages = self.adapter._outbox.pending()
        self.assertTrue(messages)
        self.assertTrue(all(len(protocol.encode_line(m)) <= questions.MAX_APPROVAL_FRAME_BYTES for m in messages))
        self.assertTrue(all(m["type"] == "message.out" and not m.get("attachments") for m in messages))
        parts = []
        for message in messages:
            text = message["text"]
            if text.startswith("Complete command:\n") or text.startswith("Command, part "):
                block = text.split("\n", 1)[1]
                fence, rest = block.split("\n", 1)
                self.assertTrue(fence.startswith("```") or fence.startswith("~~~"))
                self.assertTrue(rest.endswith("\n" + fence))
                parts.append(rest[:-(len(fence) + 1)])
        self.assertEqual("".join(parts), command)
        # No card shows it and no typed command decides it (ADR 0060): denied at once.
        self.assertEqual(messages[-1]["text"], runtime_approvals.DENIED)
        await asyncio.to_thread(worker.join, 2)
        self.assertEqual(result["decision"]["choice"], "deny")

    async def test_approval_send_preserves_markdown_image_and_notice_looking_command_literals(self):
        command = 'echo "![x](/test-only/image.png)"'
        self.manager.bridge_runtime_supports = False
        card, result, worker = await self.start(command)
        self.assertIsNone(card)
        self.assertTrue(any(command in m["text"] for m in self.adapter._outbox.pending()))
        self.assertTrue(all(m["kind"] == "notify" and not m.get("attachments") for m in self.adapter._outbox.pending()))
        self.native.resolve_gateway_approval(self.scope, "deny", request_id=result["request"]["request_id"])
        with patch.object(protocol, "is_notice", side_effect=AssertionError("approval text must not be classified")):
            result = await self.adapter.send("c", "♻️ Gateway online is literal text", metadata={"is_approval_prompt": True})
            self.assertTrue(result.success)
        before = len(self.adapter._outbox.pending())
        result = await self.adapter.send("c", "x" * 80000, metadata={"is_approval_prompt": True, "_interim_send": True})
        self.assertFalse(result.success)
        self.assertEqual(len(self.adapter._outbox.pending()), before)


if __name__ == "__main__":
    unittest.main()
