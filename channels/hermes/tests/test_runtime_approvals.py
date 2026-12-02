"""Runtime approvals: typed transport and optional pinned native-source/Event harness."""

import asyncio
import base64
import collections
import contextlib
import importlib
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from enclos import decisions, protocol, questions, runtime_approvals, visible
from enclos.outbox import Outbox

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

    async def test_an_ask_that_could_not_be_sent_leaves_nothing_behind(self):
        manager, adapter, native = self.manager()
        with patch.object(adapter._outbox, "put", side_effect=OSError("full")), \
                self.assertLogs(questions.logger, "WARNING"):
            self.assertEqual(await manager.ask_approval(prompt()), (False, None))
        self.assertFalse(manager.cards)
        self.assertFalse(manager.approval_ids)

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


class AppDecisionAuthority(unittest.IsolatedAsyncioTestCase):
    """Where Hermes keeps who may answer each request, an app decision that grants
    answers as `APP_ACTOR`, an admitted member who is no listed approver or admin:
    Hermes's own check (`gateway.approval_actor.may_answer`) decides, and the channel
    offers and resolves only what it allows. Deny grants nothing and stays."""

    async def asyncSetUp(self):
        self.allowed = {"value": True}
        self.may_answer = Mock(side_effect=lambda *args, **kwargs: self.allowed["value"])
        approval_actor = types.ModuleType("gateway.approval_actor")
        approval_actor.may_answer = self.may_answer
        approval_actor.approval_commands = lambda choice=None: ("deny",) if choice == "deny" else ("approve",)
        modules = patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"),
                                           "gateway.approval_actor": approval_actor})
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
        self.native = types.SimpleNamespace(
            list_gateway_approvals=Mock(side_effect=lambda session: [r for r in self.rows]),
            list_gateway_approval_authority=Mock(side_effect=lambda session: [dict(a) for a in self.authority]),
            observe_gateway_settle=Mock(return_value=True), resolve_gateway_approval_card=Mock(side_effect=resolve))
        self.adapter = types.SimpleNamespace(send=AsyncMock(return_value=types.SimpleNamespace(success=True)),
                                             _outbox=Outbox(tempfile.mkdtemp()), _write=AsyncMock(return_value=True))
        self.extra = {"allow_admin_from": ["synthetic-admin"]}
        self.manager = questions.Manager(self.adapter._outbox, self.adapter._write, self.adapter.send,
                                         approvals_native=lambda: self.native, decisions=ACCEPT,
                                         approval_extra=self.extra)
        self.manager.bridge_runtime_supports = True
        self.addAsyncCleanup(self.manager.close)

    async def card(self, request_id="request-1"):
        asked = prompt()
        asked.request_id = request_id
        saved, question = await self.manager.ask_approval(asked)
        self.assertTrue(saved)
        return self.manager.cards[question]

    def answer(self, card, action):
        return protocol._message("question.answer", question=card.definition["id"], conversation="c",
                                 answer={"kind": "approval", "action": action})

    def written(self, kind):
        return [call.args[0] for call in self.adapter._write.call_args_list if call.args[0]["type"] == kind]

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
        binding = runtime_approvals.Binding(self.native, prompt(), "request-1", "session", dict(SNAPSHOT))
        for failure in ({"may_answer": RuntimeError("check")}, {"authority": RuntimeError("list")}):
            with self.subTest(failure=failure):
                self.may_answer.side_effect = failure.get("may_answer", lambda *a, **k: True)
                self.native.list_gateway_approval_authority.side_effect = failure.get(
                    "authority", lambda session: [dict(a) for a in self.authority])
                with self.assertLogs(runtime_approvals.logger, "WARNING"):
                    self.assertEqual(binding.refusal("once"), runtime_approvals.NOT_APPROVER)
                self.assertIsNone(binding.refusal("deny"))
        # Two entries claiming one request cannot be told apart: refused.
        self.may_answer.side_effect = lambda *a, **k: True
        self.native.list_gateway_approval_authority.side_effect = lambda session: [dict(AUTHORITY)] * 2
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

    def test_hermess_lists_unreadable_the_english_one_is_refused_and_why_is_logged(self):
        modules = {**hermes_words(), "gateway.run_busy": None}
        with patch.dict(sys.modules, modules), patch.object(runtime_approvals, "_warned_words", False):
            with self.assertLogs(runtime_approvals.logger, "WARNING") as logs:
                for text in ("okay", "approve session", "\N{THUMBS DOWN SIGN}", "n"):
                    self.assertTrue(runtime_approvals.is_approval_word(self.event(text)), text)
            self.assertEqual(len(logs.records), 1)
            self.assertIsNotNone(logs.records[0].exc_info)
            self.assertFalse(runtime_approvals.is_approval_word(self.event("tak")))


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

    async def test_own_exact_decision_unblocks_native_wait_with_correlated_receipt(self):
        card, result, worker = await self.start()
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
        request = forge(protocol._message("question.answer", question=card.definition["id"], conversation="c",
                                          answer={"kind": "approval", "action": "always"}), card)
        await self.manager.answer(request)
        await asyncio.to_thread(worker.join, 2)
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

    async def test_the_app_approves_only_where_hermes_lets_any_admitted_member_approve(self):
        # The host's person is no id of Hermes's: the app answers as a member who is
        # neither the requester, a listed approver nor an admin, and Hermes's own
        # check decides. Where it reserves approving, the card offers Deny alone.
        from gateway.approval_actor import approval_commands, may_answer
        cases = {
            "default: any admitted member": ("", None, True),
            "approvers_only, the requester unlisted": ("  approvers_only: true\n  approvers: [synthetic-other]\n",
                                                       None, False),
            "approvers_only with a wildcard, which is no list": ("  approvers_only: true\n  approvers: ['*']\n",
                                                                 None, False),
            "approvers narrowed": ("  approvers: [synthetic-other]\n", None, False),
            "default, with admins for the platform's chats": ("", {"allow_admin_from": ["synthetic-admin"]}, False),
            "admins, and approving allowed every member": (
                "", {"allow_admin_from": ["synthetic-admin"], "user_allowed_commands": ["approve"]}, True)}
        for name, (approvals, extra, approves) in cases.items():
            with self.subTest(name):
                self.settings(approvals)
                self.manager.approval_extra = extra
                card, result, worker = await self.start(f"echo not-executed {len(name)}")
                authority = self.pinned(card)
                self.assertIs(may_answer(authority, runtime_approvals.APP_ACTOR, (), extra, approval_commands("once")),
                              approves)
                actions = card.definition["approval"]["actions"]
                if approves:
                    self.assertIn("once", actions)
                    await self.manager.answer(self.answer(card, "once"))
                    await asyncio.to_thread(worker.join, 3)
                    self.assertEqual(result["decision"]["choice"], "once")
                    continue
                self.assertEqual(actions, ["deny"])
                self.assertEqual(card.definition["text"], runtime_approvals.RESTRICTED_TEXT)
                for action in ("once", "session", "always"):
                    message = self.answer(card, action)
                    await self.manager.answer(message)
                    error = [c.args[0] for c in self.adapter._write.call_args_list if c.args[0]["type"] == "error"][-1]
                    self.assertEqual((error["code"], error["of"]), ("bad_message", message["id"]))
                # Hermes's own check refuses the app's grant as it settles, too.
                self.assertFalse(card.entry.resolve("once"))
                self.assertTrue(worker.is_alive())
                self.assertEqual(card.state, "pending")
                await self.deny(card, result, worker)

    async def test_an_authority_pinned_after_the_card_is_shown_refuses_the_apps_grant(self):
        # The security review's probe: a card offering Once, then the request's
        # authority set to approvers only, with the requester unlisted. Hermes says
        # the requester may not approve; the app's signed Once is refused, nothing runs.
        from gateway.approval_actor import approval_commands, may_answer
        self.settings()
        card, result, worker = await self.start()
        self.assertIn("once", card.definition["approval"]["actions"])
        authority = {"approvers_only": True, "requester_id": "synthetic-owner", "approvers": ["synthetic-other"]}
        with self.native._lock:
            self.native._entry_for_request(self.scope, card.native_id).authority = authority
        self.assertFalse(may_answer(authority, "synthetic-owner", (), None, approval_commands("once")))
        message = self.answer(card, "once")
        await self.manager.answer(message)
        error = [c.args[0] for c in self.adapter._write.call_args_list if c.args[0]["type"] == "error"][-1]
        self.assertEqual((error["code"], error["of"], error["message"]),
                         ("not_allowed", message["id"], runtime_approvals.NOT_APPROVER))
        await asyncio.sleep(0.15)
        self.assertTrue(worker.is_alive())
        self.assertNotIn("decision", result)
        self.assertEqual(card.state, "pending")
        # The same decision again changes nothing; the app's Deny, admitted, answers it.
        await self.manager.answer(message)
        self.assertTrue(worker.is_alive())
        await self.deny(card, result, worker)

    async def test_a_listed_approver_or_admin_answers_where_hermes_knows_them_and_the_card_closes_resolved(self):
        self.settings("  approvers_only: true\n  approvers: [synthetic-other]\n")
        extra = {"allow_admin_from": ["synthetic-admin"]}
        self.manager.approval_extra = extra
        for actor in ("synthetic-other", "synthetic-admin"):
            with self.subTest(actor=actor):
                card, result, worker = await self.start(f"echo not-executed by {actor}")
                self.assertEqual(card.definition["approval"]["actions"], ["deny"])
                # Hermes's own surface, its button adapters' call: the requester is refused,
                # the listed approver and the admin are not.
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
        self.settings()
        free, free_result, free_worker = await self.start("echo not-executed first")
        self.settings("  approvers_only: true\n  approvers: [synthetic-other]\n")
        reserved, reserved_result, reserved_worker = await self.start("echo not-executed second")
        self.assertIn("once", free.definition["approval"]["actions"])
        self.assertEqual(reserved.definition["approval"]["actions"], ["deny"])
        self.assertIsNot(self.pinned(free).get("approvers_only"), True)
        self.assertIs(self.pinned(reserved).get("approvers_only"), True)
        # Concurrently: each decision reaches its own exact request only.
        await asyncio.gather(self.manager.answer(self.answer(free, "once")),
                             self.manager.answer(self.answer(reserved, "deny")))
        await asyncio.to_thread(free_worker.join, 3)
        await asyncio.to_thread(reserved_worker.join, 3)
        self.assertEqual((free_result["decision"]["choice"], reserved_result["decision"]["choice"]), ("once", "deny"))
        self.assertEqual(self.native.list_gateway_approvals(self.scope), [])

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
        request = self.answer(card, "always")
        await self.manager.answer(request)
        # The closed card's own state answers that request; it never names an action.
        self.assertEqual(self.updates()[-1]["of"], request["id"])
        self.assertEqual(self.updates()[-1]["state"], "resolved")
        self.assertNotIn("answer", self.updates()[-1])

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
        card, result, worker = await self.start(smart_denied=True, allow_session=False, allow_permanent=False)
        self.assertEqual(card.definition["approval"]["actions"], ["once", "deny"])
        await self.manager.answer(self.answer(card, "always"))
        self.assertTrue(worker.is_alive())
        await self.manager.answer(self.answer(card, "deny"))
        await asyncio.to_thread(worker.join, 2)
        card, result, worker = await self.start("x" * 4000 + "```")
        self.assertEqual(card.definition["approval"]["actions"], ["deny"])
        self.assertEqual(self.native.resolve_gateway_approval_card(self.scope, "once", card.native_id), 0)
        await self.manager.answer(self.answer(card, "once"))
        self.assertTrue(worker.is_alive())
        await self.manager.answer(self.answer(card, "deny"))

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
