import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
import types
from unittest.mock import Mock, patch
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from enclos import approvals, drops, protocol

class Approvals(unittest.TestCase):
    def test_only_a_concrete_denied_file_operation_is_automatically_reported(self):
        self.assertEqual(approvals.blocked_file("write_file", {"path": "/work/a.txt"}, {"error": "Permission denied"}), ("write", "/work/a.txt"))
        for name, args, result in [("terminal", {"command": "cat secret"}, {"error": "Permission denied"}), ("write_file", {"path": "relative"}, {"error": "Permission denied"}), ("read_file", {"path": "/work/a"}, {"error": "File not found"}), ("read_file", {"path": "/work/a"}, {"content": "Permission denied is a phrase"})]:
            self.assertIsNone(approvals.blocked_file(name, args, result))

    def test_context_is_durable_and_replaced_not_appended(self):
        with tempfile.TemporaryDirectory() as d:
            socket = str(Path(d) / "main.sock")
            approvals.save_context(socket, "policy 1")
            approvals.save_context(socket, "policy 2: example.com is allowed")
            self.assertEqual(Path(socket + ".policy-context").read_text(), "policy 2: example.com is allowed")
            decoded = protocol.decode_from_bridge(protocol.encode_line({"v": 1, "id": "m", "type": "policy.context", "text": "policy 2"}))
            self.assertEqual(decoded["text"], "policy 2")

    def test_context_read_os_error_uses_safe_fallback_and_keeps_notice_processing(self):
        module = types.ModuleType("gateway.session_context")
        module.get_session_env = lambda name: None
        with tempfile.TemporaryDirectory() as d, patch.dict(
            sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": module}
        ):
            socket = str(Path(d) / "main.sock")
            drops.put(
                approvals.folder(socket),
                {"notice": approvals.PENDING, "action": "Write /work/a"},
                approvals.MAX_DROPS,
                durable=True,
            )
            adapter = Mock(_path=socket, _agent="designer", _last_in={})
            ctx = Mock()
            approvals.register(ctx, [adapter], lambda: socket, "enclos", lambda: "designer")
            context = next(call.args[1] for call in ctx.register_hook.call_args_list
                           if call.args[0] == "pre_llm_call")
            with patch.object(approvals.Path, "read_text", side_effect=PermissionError("denied")):
                value = context()["context"]
                second = context()["context"]
            self.assertIn("policy context is not available", value)
            self.assertIn("never grants access", value)
            self.assertIn("Sandbox access request (Write /work/a): " + approvals.PENDING, value)
            self.assertNotIn("Write /work/a", second)

    def test_notice_folder_os_error_propagates_from_pre_llm_call(self):
        module = types.ModuleType("gateway.session_context")
        module.get_session_env = lambda name: None
        with tempfile.TemporaryDirectory() as d, patch.dict(
            sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": module}
        ):
            socket = str(Path(d) / "main.sock")
            adapter = Mock(_path=socket, _agent="designer", _last_in={})
            ctx = Mock()
            approvals.register(ctx, [adapter], lambda: socket, "enclos", lambda: "designer")
            context = next(call.args[1] for call in ctx.register_hook.call_args_list
                           if call.args[0] == "pre_llm_call")
            with patch.object(approvals.drops, "locked", side_effect=PermissionError("denied")):
                with self.assertRaises(PermissionError):
                    context()

    def test_save_context_os_error_preserves_old_context_and_propagates(self):
        with tempfile.TemporaryDirectory() as d:
            socket = str(Path(d) / "main.sock")
            approvals.save_context(socket, "previous policy")
            with patch.object(approvals.os, "replace", side_effect=PermissionError("denied")):
                with self.assertRaises(PermissionError):
                    approvals.save_context(socket, "new policy")
            self.assertEqual(Path(socket + ".policy-context").read_text(), "previous policy")

    def test_handler_uses_hermes_dictionary_call_contract(self):
        ctx = Mock()
        approvals.register(ctx, set(), lambda: "/absent/main.sock")
        handler = ctx.register_tool.call_args.kwargs["handler"]
        result = json.loads(handler({"kind": "write", "target": "/work/a"}))
        self.assertIn("error", result)  # no active Hermes conversation

    def test_a_request_goes_through_the_agents_the_conversation_reached(self):
        main, coder = Mock(_last_in={"c-main": ("m1", 0.0)}), Mock(_last_in={"g": ("m2", 0.0)})
        main._last_in["g"] = ("m3", 0.0)
        self.assertEqual(approvals.routes({main, coder}, "c-main"), [main])
        self.assertCountEqual(approvals.routes({main, coder}, "g"), [main, coder])
        # Before any message came: every connected agent; the bridge keeps it for the right one.
        self.assertCountEqual(approvals.routes({main, coder}, "new"), [main, coder])

    def test_a_request_outside_the_app_never_names_another_platforms_chat(self):
        env = {"HERMES_SESSION_PLATFORM": "telegram", "HERMES_SESSION_CHAT_ID": "12345"}
        module = types.ModuleType("gateway.session_context")
        module.get_session_env = lambda name: env.get(name)
        with patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": module}):
            self.assertIsNone(approvals.session("enclos"))
            adapter = Mock(_last_in={"12345": ("m", 0.0)})
            ctx = Mock()
            # Hermes cannot say which agent runs: no one to file it for.
            approvals.register(ctx, {adapter}, lambda: "/absent/main.sock", "enclos")
            handler = ctx.register_tool.call_args.kwargs["handler"]
            self.assertIn("which agent", json.loads(handler({"kind": "write", "target": "/work/a"}))["error"])
            adapter._outbox.put.assert_not_called()
            env["HERMES_SESSION_PLATFORM"] = "enclos"
            self.assertEqual(approvals.session("enclos"), "12345")

    def test_the_tool_says_what_the_bridge_answered(self):
        import asyncio
        import threading

        class Bridge:
            """An agent's connection whose bridge answers each request with `reply`."""
            def __init__(self, loop, reply):
                self._loop, self._reply, self._answers = loop, reply, {}
                self._path = "/absent/main.sock"
                self._last_in = {"c1": ("m", 0.0)}
                self._outbox = Mock()
                self._outbox.put.return_value = True

            async def _write(self, message):
                if self._reply == "silent":
                    return True
                if self._reply:
                    approvals.answered(self._answers, protocol.error("not_allowed", self._reply, message["id"]))
                approvals.answered(self._answers, protocol.ack(message["id"]))
                return True

        loop = asyncio.new_event_loop()
        threading.Thread(target=loop.run_forever, daemon=True).start()
        self.addCleanup(loop.call_soon_threadsafe, loop.stop)
        env = {"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "c1"}
        module = types.ModuleType("gateway.session_context")
        module.get_session_env = lambda name: env.get(name)

        def ask(*replies):
            ctx = Mock()
            approvals.register(ctx, [Bridge(loop, r) for r in replies], lambda: "/absent/main.sock", "enclos")
            result = json.loads(ctx.register_tool.call_args.kwargs["handler"]({"kind": "network", "target": "example.com:443"}))
            hooks = dict(call.args for call in ctx.register_hook.call_args_list)
            self.assertNotIn("Sandbox access request (", hooks["pre_llm_call"]()["context"])
            return result

        with patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": module}):
            self.assertEqual(ask(None)["status"], "requested")
            closed = ask("A request for this scope was already closed.")
            self.assertNotIn("status", closed)
            self.assertIn("already closed", closed["error"])
            denied = ask("A request for this scope was already denied.")
            self.assertNotIn("status", denied)
            self.assertIn("already denied", denied["error"])
            # One connection kept it: it is in the inbox.
            self.assertEqual(ask("Not this agent's conversation.", None)["status"], "requested")
            with patch.object(approvals, "ANSWER_SECONDS", 0.05):
                self.assertEqual(ask("silent")["status"], "queued")

    def test_request_has_no_authority_or_raw_tool_output(self):
        request = approvals.request("c1", "write", "/work/a")
        self.assertEqual(request["type"], "approval.request")
        self.assertNotIn("approve", request)
        with self.assertRaises(ValueError): approvals.request("c1", "exec", "rm")


class OutsideAConversation(unittest.TestCase):
    """A policy request made while the agent works on a task or runs a routine,
    with no app conversation: the calling agent's, under its Home."""

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.dir = Path(folder.name)
        # A worker's settings may name the sandbox's first agent's socket.
        self.first_socket = str(self.dir / "default.sock")
        # The agents' channels listen: their sockets exist.
        for agent in ("default", "designer"):
            (self.dir / f"{agent}.sock").touch()
        self.board = self.dir / "kanban.db"
        conn = sqlite3.connect(self.board)
        conn.execute("CREATE TABLE tasks (id TEXT PRIMARY KEY, title TEXT)")
        conn.execute("INSERT INTO tasks VALUES ('t_1', 'Draw the  onboarding\nscreens')")
        conn.commit()
        conn.close()
        # A kanban run's worker process: no app session, the task named in its environment.
        self.session = {}
        module = types.ModuleType("gateway.session_context")
        module.get_session_env = lambda name: self.session.get(name)
        modules = patch.dict(sys.modules, {"gateway": types.ModuleType("gateway"), "gateway.session_context": module})
        modules.start()
        self.addCleanup(modules.stop)
        environment = patch.dict(os.environ, {"HERMES_KANBAN_TASK": "t_1", "HERMES_KANBAN_DB": str(self.board)})
        environment.start()
        self.addCleanup(environment.stop)

    def register(self, adapters=(), agent="designer"):
        ctx = Mock()
        approvals.register(ctx, list(adapters), lambda: self.first_socket, "enclos", lambda: agent)
        return ctx

    def tool(self, ctx, args):
        return json.loads(ctx.register_tool.call_args.kwargs["handler"](args))

    def kept(self, agent="designer"):
        folder = Path(approvals.folder(str(self.dir / f"{agent}.sock")))
        return [json.loads(p.read_text()) for p in sorted(folder.glob("*.json"))] if folder.exists() else []

    def test_a_kanban_runs_request_is_kept_for_the_agents_connection_naming_its_task(self):
        answer = self.tool(self.register(), {"kind": "write", "target": "/work/design", "action": "Save the mockups"})
        self.assertEqual(answer["status"], "queued")
        self.assertIn("Access has not been granted", answer["message"])
        [kept] = self.kept()
        self.assertEqual(kept["kind"], "write")
        self.assertEqual(kept["target"], "/work/design")
        self.assertFalse(kept["private"])
        self.assertEqual(kept["action"], "Save the mockups (for the task \u201cDraw the onboarding screens\u201d)")
        # The agent's own folder, never the first agent's.
        self.assertEqual(self.kept("default"), [])
        folder = approvals.folder(str(self.dir / "designer.sock"))
        self.assertEqual(os.stat(folder).st_mode & 0o777, 0o700)
        self.assertEqual([n for n in os.listdir(folder) if not n.endswith(".json")], [])

    def test_a_refused_file_operation_in_a_kanban_run_is_kept_too(self):
        ctx = self.register()
        after = next(c.args[1] for c in ctx.register_hook.call_args_list if c.args[0] == "post_tool_call")
        after(tool_name="write_file", args={"path": "/work/a.svg"}, result={"error": "Permission denied"})
        [kept] = self.kept()
        self.assertEqual((kept["kind"], kept["target"]), ("write", "/work/a.svg"))
        self.assertIn("Draw the onboarding screens", kept["action"])
        context = dict(c.args for c in ctx.register_hook.call_args_list)["pre_llm_call"]
        self.assertNotIn("/work/a.svg", context()["context"])
        socket = str(self.dir / "designer.sock")
        [message] = approvals.pending_drops(socket, "home-1", set())
        approvals.answer_kept(socket, protocol.error("not_allowed", "Already closed.", message["id"]))
        approvals.answer_kept(socket, protocol.ack(message["id"]))
        notice = context()["context"]
        self.assertIn("Already closed.", notice)
        self.assertIn("/work/a.svg", notice)
        self.assertNotIn("Already closed.", context()["context"])

    def test_a_task_without_a_readable_title_is_named_by_its_id(self):
        with patch.dict(os.environ, {"HERMES_KANBAN_DB": str(self.dir / "absent.db")}):
            self.tool(self.register(), {"kind": "network", "target": "example.com:443"})
        self.assertEqual(self.kept()[0]["action"], "Network example.com:443 (for the task \u201ct_1\u201d)")

    def test_the_task_name_is_kept_whole_and_the_action_cut(self):
        action = approvals.for_task("x" * 300, "write", "/w", "A title")
        self.assertEqual(len(action), 240)
        self.assertTrue(action.endswith("(for the task \u201cA title\u201d)"))
        self.assertEqual(approvals.for_task("", "read", "/w", None), "Read /w")

    def test_without_an_agent_or_a_socket_nothing_is_kept(self):
        self.assertIn("which agent", self.tool(self.register(agent=None), {"kind": "write", "target": "/w"})["error"])
        ctx = Mock()
        approvals.register(ctx, [], lambda: "", "enclos", lambda: "designer")
        self.assertIn("no enclos socket", self.tool(ctx, {"kind": "write", "target": "/w"})["error"])
        self.assertIn("error", self.tool(self.register(), {"kind": "exec", "target": "rm"}))
        self.assertIn("error", self.tool(self.register(), {"kind": "write", "target": "/w", "private": "yes"}))
        self.assertEqual(self.kept(), [])

    def test_without_the_agents_channel_running_nothing_is_kept(self):
        (self.dir / "designer.sock").unlink()
        self.assertIn("not running", self.tool(self.register(), {"kind": "write", "target": "/w"})["error"])
        self.assertEqual(self.kept(), [])

    def test_a_full_drop_folder_refuses_the_request(self):
        ctx = self.register()
        with patch.object(approvals, "MAX_DROPS", 2):
            for n in range(2):
                self.assertEqual(self.tool(ctx, {"kind": "write", "target": f"/w/{n}"})["status"], "queued")
            self.assertIn("wait for them to decide", self.tool(ctx, {"kind": "write", "target": "/w/2"})["error"])
        self.assertEqual(len(self.kept()), 2)

    def test_legacy_drops_use_stable_ids_and_the_agents_home(self):
        ctx = self.register()
        for target in ("/w/a", "/w/b"):
            self.tool(ctx, {"kind": "write", "target": target})
        socket = str(self.dir / "designer.sock")
        folder = Path(approvals.folder(socket))
        ids = {file.stem for file in folder.glob("*.json")}
        for file in folder.glob("*.json"):
            record = drops.read(str(file))
            del record["wait_notified"]
            drops.write(str(file), record)
        (folder / ("0" * 32 + ".json")).write_text("not json")
        (folder / "notes.txt").write_text("left alone")
        sent = approvals.pending_drops(socket, "home-1", set())
        self.assertCountEqual([m["access"]["target"] for m in sent], ["/w/a", "/w/b"])
        self.assertTrue(all(m["type"] == "approval.request" and m["conversation"] == "home-1" for m in sent))
        self.assertIn("Draw the onboarding screens", sent[0]["action"])
        self.assertEqual({m["id"] for m in sent}, ids)
        self.assertEqual(approvals.pending_drops(socket, "home-1", ids), [])
        self.assertEqual(approvals.pending_drops(socket, "home-1", set()), sent)
        self.assertFalse((folder / ("0" * 32 + ".json")).exists())
        self.assertTrue((folder / "notes.txt").exists())

    def test_the_watch_sends_once_a_home_is_known(self):
        import asyncio
        self.tool(self.register(), {"kind": "write", "target": "/w/a"})
        written = []

        class Connection:
            name = "enclos"
            _path = str(self.dir / "designer.sock")
            _routines = types.SimpleNamespace(home_channel=None)

            async def _write(self, message):
                written.append(message)
                adapter._bridge = None   # the connection ends after one send
                return True

        adapter = Connection()
        adapter._bridge = writer = object()
        sent = set()

        async def run():
            task = asyncio.ensure_future(drops.watch(adapter, writer, [
                lambda adapter: approvals.send_kept(adapter, writer, sent)]))
            await asyncio.sleep(0.05)
            self.assertEqual(written, [])        # no Home yet: it waits
            adapter._routines.home_channel = "home-1"
            await asyncio.wait_for(task, 1)

        with patch.object(drops, "SECONDS", 0.01):
            asyncio.run(run())
        [message] = written
        self.assertEqual(message["conversation"], "home-1")
        self.assertEqual(sent, {message["id"]})
        self.assertEqual(len(self.kept()), 1)

    def test_next_turn_gets_a_wait_notice_only_if_the_tool_did_not_already_give_one(self):
        ctx = self.register()
        after = next(c.args[1] for c in ctx.register_hook.call_args_list if c.args[0] == "post_tool_call")
        context = next(c.args[1] for c in ctx.register_hook.call_args_list if c.args[0] == "pre_llm_call")
        answer = self.tool(ctx, {"kind": "write", "target": "/w/explicit"})
        self.assertIn("Do not retry", answer["message"])
        after(tool_name="write_file", args={"path": "/w/automatic"}, result={"error": "Permission denied"})
        socket = str(self.dir / "designer.sock")
        sent = approvals.pending_drops(socket, "home-1", set())
        self.assertEqual(len(sent), 2)
        for message in sent:
            approvals.answer_kept(socket, protocol.ack(message["id"]))
            approvals.answer_kept(socket, protocol.ack(message["id"]))
        notice = context()["context"]
        self.assertEqual(notice.count("The bridge accepted the sandbox access request for consideration."), 1)
        self.assertIn("/w/automatic", notice)
        self.assertNotIn("/w/explicit", notice)
        self.assertNotIn("/w/automatic", context()["context"])

    def test_a_routine_in_the_gateway_goes_straight_to_the_agents_home(self):
        import asyncio
        import threading
        loop = asyncio.new_event_loop()
        threading.Thread(target=loop.run_forever, daemon=True).start()
        self.addCleanup(loop.call_soon_threadsafe, loop.stop)
        sent = []

        class Connection:
            def __init__(self, agent, home):
                self._agent, self._loop, self._answers = agent, loop, {}
                self._routines = types.SimpleNamespace(home_channel=home)
                self._outbox = Mock()
                self._outbox.put.return_value = True

            async def _write(self, message):
                sent.append((self._agent, message))
                approvals.answered(self._answers, protocol.ack(message["id"]))
                return True

        with patch.dict(os.environ, {"HERMES_KANBAN_TASK": ""}):
            ctx = self.register([Connection("default", "home-0"), Connection("designer", "home-1")])
            answer = self.tool(ctx, {"kind": "network", "target": "example.com:443", "action": "Fetch fonts"})
        self.assertEqual(answer["status"], "requested")
        [(agent, message)] = sent
        self.assertEqual((agent, message["conversation"], message["action"]), ("designer", "home-1", "Fetch fonts"))
        self.assertEqual(self.kept(), [])

    def test_the_policy_context_outside_the_app_is_the_agents_own(self):
        Path(str(self.dir / "designer.sock") + ".policy-context").write_text("designer may write /work")
        Path(self.first_socket + ".policy-context").write_text("default's")
        ctx = self.register()
        context = next(c.args[1] for c in ctx.register_hook.call_args_list if c.args[0] == "pre_llm_call")
        self.assertTrue(context()["context"].startswith("designer may write /work"))
