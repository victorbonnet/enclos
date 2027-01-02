"""The adapter over a real Unix socket, with stand-ins for the Hermes classes
it uses: long messages, one bridge at a time, bad lines, and messages the
bridge cannot read."""

import asyncio
import fcntl
import json
import os
import sys
import tempfile
import types
from pathlib import Path
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))


def _hermes_stand_ins() -> dict:
    """Stand-ins for the gateway modules adapter.py imports, and no other
    Hermes module: where a real Hermes is importable too (the hermes-latest
    job), the adapter would list its commands after the hello, which these
    tests do not expect."""

    class Platform(str):
        pass

    class PlatformConfig:
        def __init__(self, extra=None):
            self.extra = extra or {}

    class SendResult:
        def __init__(self, success, message_id=None, error=None):
            self.success, self.message_id, self.error = success, message_id, error

    class BasePlatformAdapter:
        def __init__(self, config, platform):
            self.config, self.platform, self.name = config, platform, str(platform)
            self.received = []
            self.failures = []

        def _mark_connected(self):
            pass

        def _mark_disconnected(self):
            pass

        def _wire_plugin_handlers(self, _):
            pass

        def build_source(self, **fields):
            return fields

        async def handle_message(self, event):
            if self.failures:
                raise self.failures.pop(0)
            self.received.append(event)

        @staticmethod
        def extract_media(content):
            # Hermes's reading of its file tags, in short.
            lines = content.splitlines()
            return ([(line[6:], False) for line in lines if line.startswith("MEDIA:")],
                    "\n".join(line for line in lines if not line.startswith("MEDIA:")))

        @staticmethod
        def validate_media_delivery_path(path):
            # Hermes's check of a file it may send, in short: one that exists.
            return os.path.realpath(path) if os.path.isfile(path) else None

    class MessageEvent:
        def __init__(self, **fields):
            self.__dict__.update(fields)

        def get_command(self):
            # Hermes's reading of a command message, in short.
            text = self.text.lstrip()
            return text.split(maxsplit=1)[0][1:].lower() if text.startswith("/") else None

    class MessageType:
        TEXT = "text"
        PHOTO = "photo"
        DOCUMENT = "document"
        VOICE = "voice"

    modules = {
        "gateway": types.ModuleType("gateway"),
        "gateway.config": types.ModuleType("gateway.config"),
        "gateway.platforms": types.ModuleType("gateway.platforms"),
        "gateway.platforms._shared": types.ModuleType("gateway.platforms._shared"),
        "gateway.platforms.base": types.ModuleType("gateway.platforms.base"),
        "gateway.platforms.event": types.ModuleType("gateway.platforms.event"),
    }
    modules["gateway.config"].Platform = Platform
    modules["gateway.config"].PlatformConfig = PlatformConfig
    modules["gateway.platforms._shared"].get_scoped_secret = lambda name, default: default
    modules["gateway.platforms.base"].BasePlatformAdapter = BasePlatformAdapter
    modules["gateway.platforms.base"].SendResult = SendResult
    modules["gateway.platforms.event"].MessageEvent = MessageEvent
    modules["gateway.platforms.event"].MessageType = MessageType
    # The other Hermes packages the plugin reaches for, absent as they are
    # outside a gateway.
    for name in ("agent", "cron", "hermes_cli", "hermes_constants", "hermes_state", "hermes_time", "tools", "toolsets"):
        modules[name] = None
    return modules


def setUpModule():
    # For this module's tests only: left in `sys.modules`, the stand-ins would
    # hide the real Hermes from every test that runs after these.
    #
    # Two things this relies on. Stopping the patch puts back `sys.modules` as
    # it was, so a module first imported during these tests is dropped while
    # the `enclos` package still names it: keep every `enclos` submodule the
    # adapter imports imported at module level by some test file, so that
    # discovery loads it before this runs (only `enclos.adapter` is imported
    # here, and a later test imports it again with `importlib`). And a `None`
    # hides a package, not its submodules already loaded: none of the Hermes
    # packages hidden here may be imported at module level by a test file.
    global EnclosAdapter, PlatformConfig
    stand_ins = patch.dict(sys.modules, _hermes_stand_ins())
    stand_ins.start()
    unittest.addModuleCleanup(stand_ins.stop)
    sys.modules.pop("enclos.adapter", None)
    from enclos.adapter import EnclosAdapter
    from gateway.config import PlatformConfig


from enclos import approvals, asks, drops, held_tasks, protocol, questions, runtime_approvals, task_events, voice  # noqa: E402
from test_protocol import hermes_like_silence  # noqa: E402

TOKEN = "t" * 64


def line(message_type: str, **fields) -> bytes:
    return (json.dumps({"v": 1, "type": message_type, "id": os.urandom(8).hex(), **fields}) + "\n").encode()


from enclos import suggested_replies

class AdapterTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "app", "main.sock")
        self.adapter = EnclosAdapter(PlatformConfig({"socket": self.path, "token": TOKEN}))
        self.assertTrue(await self.adapter.connect())

    async def asyncTearDown(self):
        # A connection the adapter failed to close would hold this up
        await asyncio.wait_for(self.adapter.disconnect(), 5)

    async def bridge(self):
        reader, writer = await asyncio.open_unix_connection(self.path, limit=protocol.MAX_MESSAGE_BYTES + 1)
        return reader, writer

    async def hello(self, reader, writer):
        writer.write(line("hello", token=TOKEN))
        await writer.drain()
        answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(answer["type"], "hello")

    async def test_a_ping_is_answered_while_a_message_is_still_being_handed_over(self):
        from enclos import incoming
        from test_incoming import message_in, part

        given, release, received = asyncio.Event(), asyncio.Event(), asyncio.Event()
        delivered = []
        data = b"x" * incoming.MAX_FILE_BYTES

        async def slow(message, media=None):
            delivered.append(message["text"])
            if message["text"] == "hi":
                given.set()
                await release.wait()
            elif media:
                for path in media[0]:
                    self.assertEqual(Path(path).read_bytes(), data)
                self.assertEqual(len(media[0]), incoming.MAX_FILES)
            else:
                received.set()

        self.adapter._on_message = slow
        reader, writer = await self.bridge()
        self.addCleanup(writer.close)
        writer.write(line("hello", token=TOKEN, capabilities=["ping"]))
        answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertIn("ping", answer["capabilities"])
        writer.write(line("message.in", conversation="c", person="p", text="hi"))
        try:
            await asyncio.wait_for(given.wait(), 5)
            files = [{"name": f"{n}.txt", "mime": "text/plain", "size": len(data)}
                     for n in range(incoming.MAX_FILES)]
            writer.write(protocol.encode_line(message_in(files)))
            async with asyncio.timeout(30):
                for n in range(len(files)):
                    for offset in range(0, len(data), incoming.MAX_PART_BYTES):
                        chunk = data[offset:offset + incoming.MAX_PART_BYTES]
                        writer.write(protocol.encode_line(part(n, offset, chunk)))
                        await writer.drain()
                writer.write(line("ping", id="p1"))
                writer.write(line("message.in", conversation="other", person="p", text="after"))
                writer.write(line("ping", id="p2"))
                pongs = []
                while len(pongs) < 2:
                    said = json.loads(await reader.readline())
                    if said["type"] == "pong":
                        pongs.append(said["of"])
                self.assertEqual(pongs, ["p1", "p2"])
                self.assertEqual(delivered, ["hi"])
        finally:
            release.set()
        await asyncio.wait_for(received.wait(), 15)
        self.assertEqual(delivered, ["hi", "look", "after"])

    async def test_next_message_after_a_pong_outlasts_the_first_handler(self):
        await self.check_next_message(ping=True, gate=True)

    async def test_next_message_after_an_immediate_pong(self):
        await self.check_next_message(ping=True, gate=False)

    async def test_next_message_without_a_ping(self):
        await self.check_next_message(ping=False, gate=False)

    async def check_next_message(self, *, ping, gate):
        first, release_first, finished = asyncio.Event(), asyncio.Event(), asyncio.Event()
        answering, release_pong, answered = asyncio.Event(), asyncio.Event(), asyncio.Event()
        second = asyncio.Event()
        events = []
        write = self.adapter._write

        async def send(message):
            if message["type"] != "pong":
                return await write(message)
            answering.set()
            if gate:
                await release_pong.wait()
            sent = await write(message)
            events.append(("pong", message["of"], sent))
            answered.set()
            return sent

        async def handle(message, media=None):
            if message["text"] == "first":
                first.set()
                await release_first.wait()
                events.append("first")
                finished.set()
            else:
                events.append(message["text"])
                second.set()

        self.adapter._write = send
        self.adapter._on_message = handle
        reader, writer = await self.bridge()
        try:
            async with asyncio.timeout(5):
                writer.write(line("hello", token=TOKEN, capabilities=["ping"] if ping else []))
                hello = json.loads(await reader.readline())
                self.assertEqual("ping" in hello["capabilities"], ping)
                writer.write(line("message.in", conversation="c", person="p", text="first"))
                await first.wait()
                writer.write((line("ping", id="p1") if ping else b"") +
                             line("message.in", conversation="c", person="p", text="second"))
                await writer.drain()
                if ping:
                    await answering.wait()
                    if not gate:
                        await answered.wait()
                release_first.set()
                await finished.wait()
                if gate:
                    self.assertEqual(events, ["first"])
                    release_pong.set()
                if ping:
                    self.assertEqual((await self.frames_until(reader, "pong", []))["of"], "p1")
                # The socket stays open and idle until delivery.
                await second.wait()
                expected = ["first", "second"]
                if ping:
                    expected.insert(1 if gate else 0, ("pong", "p1", True))
                self.assertEqual(events, expected)
        finally:
            release_first.set()
            release_pong.set()
            writer.close()
            await writer.wait_closed()

    async def test_a_bridge_that_sends_no_ping_is_not_told_of_it(self):
        reader, writer = await self.bridge()
        writer.write(line("hello", token=TOKEN))
        answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertNotIn("ping", answer["capabilities"])

    async def test_automatic_file_refusal_reaches_next_model_call(self):
        # A synthetic bridge peer (test double) over the adapter's real Unix socket.
        reader, writer = await self.bridge()
        self.addCleanup(writer.close)
        await self.hello(reader, writer)
        ctx = Mock()
        agent = Mock(return_value="main")
        approvals.register(ctx, [self.adapter], lambda: self.path, current_agent=agent)
        hooks = dict(call.args for call in ctx.register_hook.call_args_list)
        schedule = asyncio.run_coroutine_threadsafe
        observer = None

        def capture_observer(coro, loop):
            nonlocal observer
            observer = schedule(coro, loop)
            return observer

        bound = {"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "chat"}
        with patch.object(approvals, "session", return_value="chat") as session:
            with patch.object(approvals, "bound_session_env", side_effect=bound.get):
                with patch.object(asyncio, "run_coroutine_threadsafe", capture_observer):
                    await asyncio.wait_for(asyncio.to_thread(
                        hooks["post_tool_call"], tool_name="write_file", args={"path": "/work/a"},
                        result={"error": "Permission denied"}), 2)
                report = await self.frames_until(reader, "approval.request", [])
                self.assertEqual(report["conversation"], "chat")
                self.assertEqual(report["access"], {"kind": "write", "target": "/work/a", "private": False})
                reason = "Too many pending policy requests."
                writer.write(line("error", of=report["id"], code="not_allowed", message=reason))
                writer.write(line("ack", of=report["id"]))
                # The next frame's ack confirms the adapter processed both responses.
                writer.write(line("policy.context", id="barrier", text="Current policy"))
                await writer.drain()
                self.assertEqual((await self.frames_until(reader, "ack", []))["of"], "barrier")
                await asyncio.wait_for(asyncio.wrap_future(observer), 2)
                session.return_value = "other"
                bound["HERMES_SESSION_CHAT_ID"] = "other"
                self.assertNotIn(reason, hooks["pre_llm_call"]()["context"])
                session.return_value = "chat"
                bound["HERMES_SESSION_CHAT_ID"] = "chat"
                agent.return_value = "designer"
                self.assertNotIn(reason, hooks["pre_llm_call"]()["context"])
                agent.return_value = "main"
                context = hooks["pre_llm_call"]()["context"]
                self.assertIn("Current policy", context)
                self.assertIn("Write /work/a", context)
                self.assertIn(reason, context)
                self.assertNotIn(reason, hooks["pre_llm_call"]()["context"])

    async def test_observer_returns_before_write_and_ack_adds_no_refusal(self):
        reader, writer = await self.bridge()
        self.addCleanup(writer.close)
        await self.hello(reader, writer)
        ctx = Mock()
        approvals.register(ctx, [self.adapter], lambda: self.path, current_agent=lambda: "main")
        hooks = dict(call.args for call in ctx.register_hook.call_args_list)
        bound = {"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "chat"}
        # Hermes passes the turn's session to both hooks.
        session_id = "session-1"
        write = self.adapter._write
        schedule = asyncio.run_coroutine_threadsafe

        async def observe(response, **fields):
            started, release = asyncio.Event(), asyncio.Event()
            observer = None

            def capture_observer(coro, loop):
                nonlocal observer
                observer = schedule(coro, loop)
                return observer

            async def gated_write(message):
                if message["type"] == "approval.request":
                    started.set()
                    await release.wait()
                return await write(message)

            with (
                patch.object(self.adapter, "_write", gated_write),
                patch.object(asyncio, "run_coroutine_threadsafe", capture_observer),
            ):
                worker = asyncio.create_task(asyncio.to_thread(
                    hooks["post_tool_call"], tool_name="write_file", args={"path": "/work/b"},
                    result={"error": "Permission denied"}, session_id=session_id))
                try:
                    await asyncio.wait_for(started.wait(), 2)
                    self.assertIsNone(await asyncio.wait_for(asyncio.shield(worker), 2))
                    release.set()
                    report = await self.frames_until(reader, "approval.request", [])
                    writer.write(line(response, of=report["id"], **fields))
                    await asyncio.wait_for(writer.drain(), 2)
                finally:
                    release.set()
                    await asyncio.wait_for(worker, 2)
                    if observer is not None:
                        await asyncio.wait_for(asyncio.wrap_future(observer), 2)
                return report["id"]

        with (
            patch.object(approvals, "session", return_value="chat"),
            patch.object(approvals, "bound_session_env", side_effect=bound.get),
        ):
            before = hooks["pre_llm_call"](session_id=session_id)["context"]
            acknowledged = await observe("ack")
            self.assertEqual(hooks["pre_llm_call"](session_id=session_id)["context"], before)

            reason = "Too many pending policy requests."
            refused = await observe("error", code="not_allowed", message=reason)
            self.assertNotEqual(refused, acknowledged)
            context = hooks["pre_llm_call"](session_id=session_id)["context"]
            self.assertIn("Write /work/b", context)
            self.assertIn(reason, context)

    async def test_saved_policy_refusals_reach_only_the_originating_agents_next_turn(self):
        other_path = os.path.join(self.dir, "app", "designer.sock")
        other = EnclosAdapter(PlatformConfig({"socket": other_path, "token": TOKEN}))
        self.addAsyncCleanup(other.disconnect)
        self.assertTrue(await other.connect())

        def hooks(agent, adapters):
            ctx = Mock()
            approvals.register(ctx, adapters, lambda: self.path, current_agent=lambda: agent)
            return dict(call.args for call in ctx.register_hook.call_args_list), ctx.register_tool.call_args.kwargs["handler"]

        async def handshake(path, home):
            reader, writer = await asyncio.open_unix_connection(path)
            self.addAsyncCleanup(writer.wait_closed)
            self.addAsyncCleanup(writer.close)
            writer.write(line("hello", token=TOKEN, home=home))
            await writer.drain()
            await receive(reader, "hello")
            return reader, writer

        async def receive(reader, kind):
            async with asyncio.timeout(2):
                while True:
                    data = await reader.readline()
                    self.assertTrue(data)
                    message = json.loads(data)
                    if message["type"] == kind:
                        return message

        _, ask = hooks("main", [])
        reasons = {"/w/a": "Too many pending policy requests.",
                   "/w/b": "The active policy already allows writing this path."}
        with patch.object(approvals, "session", return_value=None), patch.object(drops, "SECONDS", 0.02):
            for target in reasons:
                self.assertEqual(json.loads(ask({"kind": "write", "target": target}))["status"], "queued")
            await handshake(other_path, "other-home")
            reader, _ = await handshake(self.path, "main-home")
            sent = {m["access"]["target"]: m for m in
                    [await receive(reader, "approval.request") for _ in reasons]}

            await self.adapter.disconnect()
            self.adapter = EnclosAdapter(PlatformConfig({"socket": self.path, "token": TOKEN}))
            self.assertTrue(await self.adapter.connect())
            reader, writer = await handshake(self.path, "main-home")
            replayed = {m["access"]["target"]: m for m in
                        [await receive(reader, "approval.request") for _ in reasons]}
            self.assertEqual(replayed, sent)
            for target, reason in reasons.items():
                request_id = sent[target]["id"]
                writer.write(line("error", of=request_id, code="not_allowed", message=reason))
                writer.write(line("ack", of=request_id))
            writer.write(line("policy.context", text="Current policy"))
            await writer.drain()
            await receive(reader, "ack")
            await self.adapter.disconnect()
            self.adapter = EnclosAdapter(PlatformConfig({"socket": self.path, "token": TOKEN}))
            self.assertTrue(await self.adapter.connect())
            reader, _ = await handshake(self.path, "main-home")
            with self.assertRaises(TimeoutError):
                await asyncio.wait_for(receive(reader, "approval.request"), 0.10)

            adapters = [other, self.adapter]
            wrong, _ = hooks("designer", adapters)
            origin, _ = hooks("main", adapters)
            self.assertNotIn("rejected", wrong["pre_llm_call"]()["context"])
            notice = origin["pre_llm_call"]()["context"]
            for reason in reasons.values():
                self.assertEqual(notice.count("The bridge rejected the sandbox access request. " + reason), 1)
            self.assertNotIn("accepted", notice)
            self.assertNotIn("rejected", origin["pre_llm_call"]()["context"])

    async def test_a_connect_while_a_stop_closes_the_server_waits_for_that_stop(self):
        # Private review 2150, finding 2: `connect` bound the new listener while the old
        # stop still waited for its server to close; that stop then cut off the
        # connections the new listener had handed over, and removed the new socket. Now
        # `connect` waits for the stop under way to end its teardown first: the new
        # socket stays, and a bridge connecting to it stays connected.
        self.adapter.STOP_JOIN_SECONDS = 0.2
        old = self.adapter._server
        entered = asyncio.Event()

        async def stalled():
            entered.set()
            await asyncio.Event().wait()
        self.adapter._server = types.SimpleNamespace(close=old.close, wait_closed=stalled)
        stopping = asyncio.create_task(self.adapter.disconnect())
        await asyncio.wait_for(entered.wait(), 5)
        with self.assertLogs("enclos.adapter", "WARNING"):
            self.assertTrue(await asyncio.wait_for(self.adapter.connect(), 5))
            self.assertTrue(stopping.done())
            await stopping
        self.assertTrue(os.path.exists(self.path))
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        self.assertIsNotNone(self.adapter._bridge)
        self.assertTrue(self.adapter._serving)
        writer.close()

    async def test_a_question_update_whose_bridge_connection_fails_is_logged(self):
        # Review 1548: the adapter's write returns False on `ConnectionError` instead of
        # raising. A watcher's delivery of a question update logs that as it logs a write
        # that raises; nothing is raised.
        class Broken:
            def write(self, data):
                raise ConnectionResetError("synthetic: the bridge went away")

            async def drain(self):
                pass

            def close(self):
                pass
        self.adapter._bridge = Broken()
        update = protocol.message("question.update", question="synthetic-question", state="cancelled")
        self.assertFalse(await self.adapter._write(update))
        with self.assertLogs("enclos.questions", "WARNING") as logs:
            await self.adapter._questions._deliver_watched(update)
        self.assertTrue(any("synthetic-question" in r.getMessage() and "could not be delivered to the bridge"
                            in r.getMessage() for r in logs.records))
        self.adapter._bridge = None

    async def test_runtime_consumed_text_needs_no_file_receiver(self):
        from collections import OrderedDict
        from unittest.mock import AsyncMock
        from gateway.platforms.base import BasePlatformAdapter

        adapter = EnclosAdapter.__new__(EnclosAdapter)
        BasePlatformAdapter.__init__(adapter, PlatformConfig(), "enclos")
        adapter._seen = OrderedDict()
        adapter._last_in = {}
        adapter._interrupts = types.SimpleNamespace(admit=Mock(), complete=Mock())
        adapter._write = AsyncMock(return_value=True)

        async def consume(event):
            event._gateway_accepted = False
        adapter.handle_message = AsyncMock(side_effect=consume)
        message = protocol._message("message.in", conversation="c", person="person", text="yes please")
        self.assertFalse(hasattr(adapter, "_incoming"))
        await adapter._on_message(message)
        event = adapter.handle_message.call_args.args[0]
        adapter._interrupts.admit.assert_called_once_with(event)
        adapter._interrupts.complete.assert_called_once_with(event)
        self.assertIn(message["id"], adapter._seen)
        self.assertEqual(adapter._write.call_args.args[0]["type"], "ack")
        self.assertEqual(adapter._write.call_args.args[0]["of"], message["id"])
        # A repeated delivery retains the ordinary text deduplication contract.
        await adapter._on_message(message)
        adapter.handle_message.assert_awaited_once()
        self.assertEqual(adapter._write.await_count, 2)

    async def test_image_check_canonicalizes_in_owning_profile_scope(self):
        from contextlib import asynccontextmanager
        source = types.SimpleNamespace(profile=None)
        entered = []
        @asynccontextmanager
        async def scope(adapter, event):
            self.assertIs(event.source, source)
            source.profile = "secondary"
            entered.append(True)
            yield object()
            entered.pop()
        def check(actual):
            self.assertIs(actual, source)
            self.assertEqual(actual.profile, "secondary")
            self.assertEqual(entered, [True])
            return True
        self.adapter._images_available = check
        with patch.dict(sys.modules, {"gateway.platforms.webhook_ingress": types.SimpleNamespace(producer_scope=scope)}):
            self.assertTrue(await self.adapter._conversation_images_available(source))
        self.assertEqual(entered, [])

    async def test_disconnect_joins_cancelled_native_admission(self):
        started, release = asyncio.Event(), asyncio.Event()
        async def producer(adapter, event):
            started.set()
            await release.wait()
            return object()
        modules = {
            "gateway.platforms.webhook_ingress": types.SimpleNamespace(admit_producer=producer),
            "gateway.session_authority": types.SimpleNamespace(native_write_started=__import__("contextvars").ContextVar("writing", default=False)),
        }
        with patch.dict(sys.modules, modules), patch.object(self.adapter._incoming, "captured"):
            waiter = asyncio.create_task(self.adapter._admit_files(types.SimpleNamespace(media_urls=[])))
            await started.wait()
            waiter.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await waiter
            worker = next(iter(self.adapter._native_admissions))
            with patch.object(self.adapter, "_mark_disconnected") as teardown:
                closing = asyncio.create_task(self.adapter.disconnect())
                try:
                    await asyncio.sleep(0.03)
                    self.assertFalse(closing.done())
                    teardown.assert_not_called()
                finally:
                    release.set()
                    await closing
                self.assertTrue(worker.done())

    async def test_disconnect_native_timeout_retains_ownership(self):
        release = asyncio.Event()
        worker = asyncio.create_task(release.wait())
        self.adapter._native_admissions = {worker}
        with patch.object(self.adapter, "_mark_disconnected") as teardown:
            try:
                with self.assertRaises(TimeoutError):
                    await self.adapter.disconnect()
                teardown.assert_not_called()
                self.assertIn(worker, self.adapter._native_admissions)
                self.assertFalse(worker.done())
            finally:
                release.set()
                await worker
            await self.adapter.disconnect()

    @staticmethod
    async def ended(reader) -> bytes:
        """What the connection reads next, b"" where the adapter closed it."""
        try:
            return await asyncio.wait_for(reader.readline(), 3)
        except ConnectionError:
            return b""

    @staticmethod
    async def frames_until(reader, kind, seen):
        """Reads frames into `seen` up to the first of `kind`, which it returns."""
        while True:
            frame = json.loads(await asyncio.wait_for(reader.readline(), 5))
            seen.append(frame)
            if frame["type"] == kind:
                return frame

    @staticmethod
    async def frames_within(reader, seconds):
        """The frames the bridge reads within `seconds`."""
        frames = []
        try:
            while True:
                frames.append(json.loads(await asyncio.wait_for(reader.readline(), seconds)))
        except TimeoutError:
            return frames

    async def test_an_ack_that_frees_the_outbox_sends_the_update_and_notice_it_could_not_take(self):
        # Private review 2039, finding 1: with the outbox full, a runtime approval's card
        # closed and neither its terminal update nor its notice could be saved. The hello
        # tried both before its replay was acknowledged, and nothing tried them again once
        # the acknowledgements freed room: each needed another connection. Now each ack
        # that frees room tries them, update first: one connection, the real hello and
        # ack handlers, delivers both, each once, with room for one message at a time.
        manager = self.adapter._questions
        outbox = self.adapter._outbox
        outbox._limit = 1
        earlier = protocol.message_out("c", "an earlier reply")
        self.assertTrue(outbox.put(earlier))
        update = protocol.message("question.update", question="q-1", state="cancelled")
        card = questions.Card(definition={"id": "q-1"}, conversation="c", native_id="n-1", session_key="s",
                              entry=types.SimpleNamespace(uncertain_by=frozenset({runtime_approvals.APP})),
                              native=None, ask_id="a-1", state="cancelled", update=update, queued=False)
        manager.cards["q-1"] = card
        manager.approval_ids.add("q-1")
        manager.untold["q-1"] = (card, "stopped")
        reader, writer = await self.bridge()
        self.addCleanup(writer.close)
        seen = []
        with self.assertLogs("enclos.questions", "ERROR") as logs:
            writer.write(line("hello", token=TOKEN, capabilities=["runtime_approvals"]))
            await writer.drain()
            await self.frames_until(reader, "hello", seen)
            replayed = await self.frames_until(reader, "message.out", seen)
            self.assertEqual(replayed["id"], earlier["id"])
            # The hello tried both: the outbox, full, took neither.
            for _ in range(100):
                if "q-1" in manager.untold and not manager.notices:
                    break
                await asyncio.sleep(0.01)
            self.assertIn("q-1", manager.untold)
            self.assertFalse(card.queued)
            # Its ack frees room for one: the update, which goes first.
            writer.write(protocol.encode_line(protocol.ack(earlier["id"])))
            await writer.drain()
            written = await self.frames_until(reader, "question.update", seen)
            self.assertEqual((written["id"], written["state"]), (update["id"], "cancelled"))
            self.assertTrue(card.queued)
            # The update's ack frees room for the notice.
            writer.write(protocol.encode_line(protocol.ack(update["id"])))
            await writer.drain()
            notice = await self.frames_until(reader, "message.out", seen)
            self.assertEqual(notice["text"], runtime_approvals.UNKNOWN_STOPPED)
            writer.write(protocol.encode_line(protocol.ack(notice["id"])))
            await writer.drain()
            seen.extend(await self.frames_within(reader, 0.3))
        self.assertTrue(any("could not be sent" in r.getMessage() for r in logs.records))
        self.assertEqual([(f["type"], f["id"]) for f in seen if f["type"] in ("question.update", "message.out")],
                         [("message.out", earlier["id"]), ("question.update", update["id"]),
                          ("message.out", notice["id"])])
        self.assertEqual(manager.untold, {})
        self.assertEqual(outbox.pending(), [])

    async def test_a_hello_that_comes_as_the_server_closes_takes_no_bridge_and_holds_no_stop(self):
        # Private review 2039, finding 2: a connection still waiting for its hello as the
        # channel stopped could send it while the stop waited for the server to close,
        # take the bridge, be answered, and hold the stop until it ended. Now the stop
        # closes such a connection, and a hello read while a stop is under way takes nothing.
        reader, writer = await self.bridge()
        self.addCleanup(writer.close)
        for _ in range(100):
            if self.adapter._connections:
                break
            await asyncio.sleep(0.01)
        self.assertEqual(len(self.adapter._connections), 1)
        server = self.adapter._server
        wait_closed = server.wait_closed
        entered, release = asyncio.Event(), asyncio.Event()
        self.addCleanup(release.set)

        async def held():
            entered.set()
            await release.wait()
            await wait_closed()
        with patch.object(server, "wait_closed", held):
            stopping = asyncio.create_task(self.adapter.disconnect())
            await asyncio.wait_for(entered.wait(), 3)
            try:
                writer.write(line("hello", token=TOKEN))
                await writer.drain()
            except ConnectionError:
                pass
            self.assertEqual(await self.ended(reader), b"")
            self.assertIsNone(self.adapter._bridge)
            release.set()
            await asyncio.wait_for(stopping, 3)
        self.assertIsNone(self.adapter._bridge)
        self.assertEqual(self.adapter._connections, frozenset())

    async def test_a_hello_while_a_stop_is_under_way_takes_no_bridge(self):
        # The same before the stop closes anything: a hello that comes while the questions
        # channel closes is refused rather than adopted by a channel about to close it.
        entered, release = asyncio.Event(), asyncio.Event()
        self.addCleanup(release.set)
        close = self.adapter._questions.close

        async def held():
            entered.set()
            await release.wait()
            await close()
        with patch.object(self.adapter._questions, "close", held):
            stopping = asyncio.create_task(self.adapter.disconnect())
            await asyncio.wait_for(entered.wait(), 3)
            reader, writer = await self.bridge()
            self.addCleanup(writer.close)
            writer.write(line("hello", token=TOKEN))
            await writer.drain()
            self.assertEqual(await self.ended(reader), b"")
            self.assertIsNone(self.adapter._bridge)
            release.set()
            await asyncio.wait_for(stopping, 3)

    def held_closes(self):
        """Holds each stop at the questions channel's close until `release` is set;
        `entered` counts the stops held there."""
        entered, release = [], asyncio.Event()
        self.addCleanup(release.set)
        close = self.adapter._questions.close

        async def held():
            entered.append(True)
            await release.wait()
            await close()
        return patch.object(self.adapter._questions, "close", held), entered, release

    async def until(self, condition):
        for _ in range(300):
            if condition():
                return
            await asyncio.sleep(0.01)
        self.fail("The condition did not come")

    async def test_a_stop_cancelled_before_it_closes_the_bridge_restores_the_channel(self):
        # Private review 2039, finding 3: a stop cancelled before it closed the bridge left
        # the bridge served but the adapter out of the plugin hooks' routing (`_ADAPTERS`),
        # its board watch and incoming-files expiry stopped, until another stop. Now the
        # channel is restored as it was, and the next stop completes the teardown.
        registry = EnclosAdapter.disconnect.__globals__["_ADAPTERS"]
        reader, writer = await self.bridge()
        self.addCleanup(writer.close)
        await self.hello(reader, writer)
        self.assertIn(self.adapter, registry)
        holding, entered, _ = self.held_closes()
        with holding, patch.object(self.adapter._reporter, "start", wraps=self.adapter._reporter.start) as start:
            stopping = asyncio.create_task(self.adapter.disconnect())
            await self.until(lambda: entered)
            self.assertNotIn(self.adapter, registry)
            self.assertIsNone(self.adapter._incoming_cleanup)
            stopping.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await stopping
            start.assert_called_once_with()
        self.assertIn(self.adapter, registry)
        self.assertTrue(self.adapter._serving)
        self.assertFalse(self.adapter._incoming_cleanup.done())
        self.assertIsNone(self.adapter._drain_deadline)
        self.assertEqual(self.adapter._stops, 0)
        self.assertTrue(os.path.exists(self.path))
        # The bridge is still served: a second hello is answered as one.
        writer.write(line("hello", token=TOKEN))
        await writer.drain()
        answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((answer["type"], answer["code"]), ("error", "bad_message"))
        # The next stop completes the teardown.
        await asyncio.wait_for(self.adapter.disconnect(), 5)
        self.assertNotIn(self.adapter, registry)
        self.assertFalse(self.adapter._serving)
        self.assertIsNone(self.adapter._bridge)
        self.assertIsNone(self.adapter._server)
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(await self.ended(reader), b"")

    async def test_overlapping_stops_restore_only_once_none_goes_on(self):
        # Two stops under way: cancelling one leaves the other stopping, and restores
        # nothing; cancelling the last restores the channel. A stop that ends early once
        # another has completed the teardown restores nothing either.
        registry = EnclosAdapter.disconnect.__globals__["_ADAPTERS"]
        holding, entered, _ = self.held_closes()
        with holding:
            first = asyncio.create_task(self.adapter.disconnect())
            second = asyncio.create_task(self.adapter.disconnect())
            await self.until(lambda: len(entered) == 2)
            first.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await first
            self.assertNotIn(self.adapter, registry)
            self.assertIsNone(self.adapter._incoming_cleanup)
            self.assertEqual(self.adapter._stops, 1)
            self.assertIsNotNone(self.adapter._drain_deadline)
            second.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await second
        self.assertIn(self.adapter, registry)
        self.assertTrue(self.adapter._serving)
        self.assertFalse(self.adapter._incoming_cleanup.done())
        # A stop completes the teardown; one cancelled after it restores nothing.
        await asyncio.wait_for(self.adapter.disconnect(), 5)
        holding, entered, _ = self.held_closes()
        with holding:
            late = asyncio.create_task(self.adapter.disconnect())
            await self.until(lambda: entered)
            late.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await late
        self.assertNotIn(self.adapter, registry)
        self.assertFalse(self.adapter._serving)
        self.assertIsNone(self.adapter._incoming_cleanup)
        self.assertFalse(os.path.exists(self.path))

    async def test_a_stop_cancelled_once_it_closed_the_bridge_completes_its_teardown(self):
        # Past the questions channel's close, nothing is restored: a stop cancelled while
        # the server closes has closed the bridge, forgets the server and removes the socket.
        registry = EnclosAdapter.disconnect.__globals__["_ADAPTERS"]
        reader, writer = await self.bridge()
        self.addCleanup(writer.close)
        await self.hello(reader, writer)
        server = self.adapter._server
        entered = asyncio.Event()

        async def held():
            entered.set()
            await asyncio.Event().wait()
        with patch.object(server, "wait_closed", held):
            stopping = asyncio.create_task(self.adapter.disconnect())
            await asyncio.wait_for(entered.wait(), 3)
            stopping.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await stopping
        self.assertNotIn(self.adapter, registry)
        self.assertFalse(self.adapter._serving)
        self.assertIsNone(self.adapter._bridge)
        self.assertIsNone(self.adapter._server)
        self.assertIsNone(self.adapter._incoming_cleanup)
        self.assertFalse(os.path.exists(self.path))
        self.assertEqual(await self.ended(reader), b"")

    async def test_unknown_admission_releases_completed_capture_for_expiry(self):
        from test_incoming import message_in, part
        from enclos import incoming
        import contextvars
        import time
        receiver = self.adapter._incoming
        self.assertTrue(receiver._capture_only)
        receiver.begin(message_in([{"name": "a.txt", "mime": "text/plain", "size": 5}]))
        _, paths, _, _ = receiver.part(part(0, 0, b"hello"))
        receiver.admit(paths)
        folder = Path(paths[0]).parent
        native = Path(self.dir) / "immutable-native.txt"
        writing = contextvars.ContextVar("writing", default=False)
        async def producer(adapter, event):
            native.write_bytes(Path(paths[0]).read_bytes())
            writing.set(True)
            raise RuntimeError("unknown outcome after capture")
        modules = {
            "gateway.platforms.webhook_ingress": types.SimpleNamespace(admit_producer=producer),
            "gateway.session_authority": types.SimpleNamespace(native_write_started=writing),
            "hermes_state_runtime": types.SimpleNamespace(RuntimeStoreError=type("RuntimeStoreError", (Exception,), {})),
        }
        with patch.dict(sys.modules, modules), patch.object(self.adapter, "send") as emit:
            with self.assertRaisesRegex(RuntimeError, "unknown outcome"):
                await self.adapter._admit_files(types.SimpleNamespace(media_urls=paths))
            self.assertFalse(self.adapter._native_admissions)
            self.assertTrue((folder / ".pending").exists())
            receiver.cleanup(now=time.time() + 86401)
            self.assertFalse(folder.exists())
            self.assertEqual(native.read_bytes(), b"hello")
            emit.assert_not_called()

    async def test_native_capture_cancellation_and_marker_failure(self):
        started, finish = asyncio.Event(), asyncio.Event()
        receipt = object()
        async def producer(adapter, event):
            started.set()
            await finish.wait()
            return receipt
        marks = []
        receiver = types.SimpleNamespace(
            captured=lambda paths, value: marks.append(value),
            admission_ended=lambda paths: None,
            release=lambda paths: self.fail("capture still owns staging"))
        owner = types.SimpleNamespace(_incoming=receiver, name="test")
        event = types.SimpleNamespace(media_urls=["staging"])
        modules = {
            "gateway.platforms.webhook_ingress": types.SimpleNamespace(admit_producer=producer),
            "gateway.session_authority": types.SimpleNamespace(native_write_started=__import__("contextvars").ContextVar("writing", default=False)),
        }
        with patch.dict(sys.modules, modules):
            task = asyncio.create_task(EnclosAdapter._admit_files(owner, event))
            await started.wait()
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertEqual(marks, [])
            finish.set()
            for _ in range(5):
                await asyncio.sleep(0)
            self.assertEqual(marks, [receipt])
            def marker_failure(*args):
                raise OSError("full marker disk after commit")
            receiver.captured = marker_failure
            self.assertIs(await EnclosAdapter._admit_files(owner, event), receipt)

    async def test_suggested_replies_survive_outbox_replay_and_do_not_attach_to_notices(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        now = asyncio.get_running_loop().time()
        self.adapter._last_in["c-1"] = ("m1", now)
        replies = ["Fix Inbox filters", "Keep paused"]
        self.adapter._suggested_replies["c-1"] = suggested_replies.Pending(("m1", now), now, replies)
        await self.adapter.send("c-1", "♻️ Gateway online", None)
        notice = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(notice["kind"], "status")
        self.assertNotIn("suggested_replies", notice)
        await self.adapter.send("c-1", "💾 Self-improvement review: Skill 'sdlc-review' patched", None)
        review = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(review["kind"], "status")
        self.assertNotIn("suggested_replies", review)
        # Said as an answer to the message, and not the reply to it: that one comes after.
        await self.adapter.send("c-1", "⚡ Interrupting current task (iteration 2/60). I'll respond to your message shortly.", "m1")
        busy = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(busy["kind"], "status")
        self.assertNotIn("suggested_replies", busy)
        await self.adapter.send("c-1", "Inbox filters reset. Allow a fix?", "m1")
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(sent["suggested_replies"], replies)
        self.assertEqual(self.adapter._outbox.pending()[-1]["suggested_replies"], replies)
        await self.adapter.send("c-1", "Another message", "m1")
        following = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertNotIn("suggested_replies", following)
        writer.close()

    async def test_cron_outcome_follows_only_the_matching_delivery_across_threads(self):
        from enclos import routines
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        loop = asyncio.get_running_loop()

        def deliver(job, content, *, for_failure=False):
            self.assertEqual(routines.routine_ref("another"), {"id": "another"})
            send = self.adapter.send("c-1", content, metadata={"job_id": job["id"]})
            return asyncio.run_coroutine_threadsafe(send, loop).result(5)

        scheduler = types.SimpleNamespace(_deliver_result=deliver)
        with patch.dict(sys.modules, {"cron": types.SimpleNamespace(scheduler=scheduler)}):
            routines.observe_deliveries()
            observed = scheduler._deliver_result
            routines.observe_deliveries()
            self.assertIs(scheduler._deliver_result, observed)

        def run(kwargs):
            result = observed({"id": "job"}, "Same text", **kwargs)
            self.assertTrue(result.success)
            self.assertEqual(routines.routine_ref("job"), {"id": "job"})

        with patch.object(self.adapter._routines, "name_of", return_value=None):
            for kwargs, expected in [({"for_failure": True}, False), ({"for_failure": False}, True),
                                     ({}, None), ({"for_failure": "false"}, None)]:
                await asyncio.to_thread(run, kwargs)
                sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
                self.assertIs(sent["routine"].get("success"), expected)
        writer.close()
        await writer.wait_closed()

    async def test_a_cron_report_whose_files_go_apart_is_no_plain_success(self):
        from enclos import routines
        from gateway.platforms.base import BasePlatformAdapter
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        loop = asyncio.get_running_loop()
        path = os.path.join(self.dir, "chart.pdf")
        Path(path).write_bytes(b"pdf")

        def wait(send):
            return asyncio.run_coroutine_threadsafe(send, loop).result(5)

        def deliver(job, content, adapters=None, loop=None, *, for_failure=False):
            # As Hermes does: the text names the job, its files after it do not.
            files, text = BasePlatformAdapter.extract_media(content)
            wait(self.adapter.send("c-1", text, metadata={"job_id": job["id"]}))
            for file, _ in files:
                wait(self.adapter.send_document("c-1", file, metadata={"notify": True}))

        scheduler = types.SimpleNamespace(_deliver_result=deliver)
        with patch.dict(sys.modules, {"cron": types.SimpleNamespace(scheduler=scheduler)}):
            routines.observe_deliveries()
        report = f"Report\nMEDIA:{path}"
        by_name = lambda job, **kwargs: scheduler._deliver_result(job=job, content=report, **kwargs)
        by_place = lambda job, **kwargs: scheduler._deliver_result(job, report, **kwargs)
        with patch.object(self.adapter._routines, "name_of", return_value=None):
            for call in (by_place, by_name):
                for failure, expected in [(False, None), (True, False)]:
                    await asyncio.to_thread(call, {"id": "job"}, for_failure=failure)
                    text = json.loads(await asyncio.wait_for(reader.readline(), 5))
                    file = json.loads(await asyncio.wait_for(reader.readline(), 5))
                    self.assertEqual((text["text"], text["routine"]["id"]), ("Report", "job"))
                    self.assertIs(text["routine"].get("success"), expected)
                    self.assertEqual(len(file["attachments"]), 1)
                    self.assertNotIn("routine", file)
            # Not known to be without files: not said a success.
            with patch.object(BasePlatformAdapter, "extract_media", side_effect=[ValueError, ([], "Report")]):
                await asyncio.to_thread(by_place, {"id": "job"}, for_failure=False)
            text = json.loads(await asyncio.wait_for(reader.readline(), 5))
            self.assertNotIn("success", text["routine"])
        writer.close()
        await writer.wait_closed()

    async def cron_report(self, reader, text, success):
        """What the bridge gets for a routine's report, sent with that outcome."""
        from enclos import routines
        token = routines._delivery.set(("job", success))
        try:
            with patch.object(self.adapter._routines, "name_of", return_value=None):
                result = await self.adapter.send("c-1", text, metadata={"job_id": "job"})
        finally:
            routines._delivery.reset(token)
        self.assertTrue(result.success)
        message = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(self.adapter._outbox.pending()[-1]["routine"], message["routine"])
        return message

    def sendable_chart(self):
        """An image file the adapter would send."""
        chart = os.path.join(self.dir, "chart.png")
        Path(chart).write_bytes(b"png")
        self.assertIsNotNone(self.adapter._local_image(chart))
        return chart

    async def test_a_cron_report_with_a_simple_local_image_attaches_it_and_keeps_its_routine(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        chart = self.sendable_chart()
        # The person wrote just before: the report does not become the answer to it.
        self.adapter._last_in["c-1"] = ("m1", asyncio.get_running_loop().time())
        for text, rest in (
                (f"Report\n\n![chart]({chart})", "Report"),
                (f"Report\n\n![chart]({chart})\n\n\n\nEnd\n", "Report\n\nEnd"),
                # `local_images` does not tell code from text, here as in any message.
                (f"Use `![chart]({chart})` here.", "Use `` here."),
                (f"```\n![chart]({chart})\n```", "```\n\n```"),
                (f"- ```\n  example\n\n![chart]({chart})", "- ```\n  example")):
            for success, expected in [(True, None), (False, False), (None, None)]:
                with self.subTest(text, success=success):
                    message = await self.cron_report(reader, text, success)
                    self.assertEqual([a["name"] for a in message.get("attachments", [])], ["chart.png"])
                    self.assertEqual((message["kind"], message["text"]), ("notify", rest))
                    self.assertNotIn("reply_to", message)
                    self.assertEqual(message["routine"]["id"], "job")
                    self.assertIs(message["routine"].get("success"), expected)
        writer.close()
        await writer.wait_closed()

    async def test_a_cron_report_with_any_other_image_mark_keeps_its_text_and_routine_and_is_no_plain_success(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        chart = self.sendable_chart()
        # The person wrote just before: no report becomes the answer to it.
        self.adapter._last_in["c-1"] = ("m1", asyncio.get_running_loop().time())
        for text in (
                f'![chart]({chart} "Q3")', f"![chart](<{chart}>)",
                "Report\n\n![chart](gone.png)", f"![chart [draft]]({chart})",
                # By reference: a label over two quoted lines, a parenthesis in the address.
                f"![chart][q3]\n\n[q3]: {chart}", f"![chart][]\n\n[chart]: {chart}", f"![chart]\n\n[chart]: {chart}",
                f"> ![chart][sales\n> chart]\n\n[sales chart]: {chart}", "![chart][id]\n\n[id]: <)chart.png>",
                # In code.
                f'Example:\n\n    ![chart]({chart} "title")',
                # No local image, or none at all: in doubt, no plain success either.
                "![chart](https://x.y/a.png)", "Done![1]"):
            for success, expected in [(True, None), (False, False), (None, None)]:
                with self.subTest(text, success=success):
                    message = await self.cron_report(reader, text, success)
                    self.assertEqual((message["kind"], message["text"]), ("notify", text))
                    self.assertEqual(message["routine"]["id"], "job")
                    self.assertIs(message["routine"].get("success"), expected)
                    self.assertNotIn("attachments", message)
                    self.assertIsNone(message.get("reply_to"))
        writer.close()
        await writer.wait_closed()

    async def test_a_cron_report_without_an_image_mark_keeps_its_outcome(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        self.adapter._last_in["c-1"] = ("m1", asyncio.get_running_loop().time())
        for text in ("Report", "All clear! [Notes](notes.md)\n\n- `a[0]`\n\n    code", "Wow! [x] done"):
            for success in (True, False, None):
                with self.subTest(text, success=success):
                    message = await self.cron_report(reader, text, success)
                    self.assertEqual((message["kind"], message["text"]), ("notify", text))
                    self.assertEqual(message["routine"]["id"], "job")
                    self.assertIs(message["routine"].get("success"), success)
        writer.close()
        await writer.wait_closed()

    async def test_only_a_plain_local_image_of_an_ordinary_message_goes_as_a_file(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        chart = self.sendable_chart()
        await self.adapter.send("c-1", f"Here:\n\n![chart]({chart})", "m1")
        message = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((message["kind"], message["text"], message["reply_to"]), ("reply", "Here:", "m1"))
        self.assertEqual([a["name"] for a in message["attachments"]], ["chart.png"])
        # Without saying what it answers: the person's message when they just wrote, none otherwise.
        now = asyncio.get_running_loop().time()
        for at, kind, reply_to in ((now, "reply", "m1"),
                                   (now - self.adapter.FILES_ANSWER_SECONDS - 1, "notify", None)):
            with self.subTest(kind):
                self.adapter._last_in["c-1"] = ("m1", at)
                await self.adapter.send("c-1", f"Here:\n\n![chart]({chart})")
                message = json.loads(await asyncio.wait_for(reader.readline(), 5))
                self.assertEqual((message["kind"], message.get("reply_to")), (kind, reply_to))
                self.assertEqual(len(message["attachments"]), 1)
                self.assertNotIn("routine", message)
        for text in (f'Example:\n\n    ![chart]({chart} "title")', f'![chart]({chart} "Q3")',
                     f"![chart][q3]\n\n[q3]: {chart}", f'```\n![chart]({chart} "title")\n```',
                     "![chart](https://x.y/a.png)"):
            with self.subTest(text):
                await self.adapter.send("c-1", text)
                message = json.loads(await asyncio.wait_for(reader.readline(), 5))
                self.assertEqual((message["kind"], message["text"]), ("notify", text))
                self.assertNotIn("attachments", message)
        writer.close()
        await writer.wait_closed()

    async def test_a_routines_result_goes_without_hermes_wrapper_and_names_its_routine(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        wrapped = ("Cronjob Response: runtime-daily-check\n(job_id: 86bd7f8a34da)\n-------------\n\n"
                   "OpenClaw 2026.12.12 failed its runtime check.\n\n"
                   "To stop or manage this job, send me a new message "
                   "(e.g. \"stop reminder runtime-daily-check\").")
        result = await self.adapter.send("c-1", wrapped, None, metadata={"job_id": "86bd7f8a34da", "notify": True})
        self.assertTrue(result.success)
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(
            (sent["kind"], sent["text"], sent["routine"]),
            ("notify", "OpenClaw 2026.12.12 failed its runtime check.",
             {"id": "86bd7f8a34da", "name": "runtime-daily-check"}))
        # Delivered unwrapped (`cron.wrap_response: false`): its name from Hermes's store.
        with patch.object(self.adapter._routines, "name_of", return_value="nightly") as name_of:
            await self.adapter.send("c-1", "All clear.", None, metadata={"job_id": "j2"})
        name_of.assert_called_once_with("j2")
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((sent["text"], sent["routine"]), ("All clear.", {"id": "j2", "name": "nightly"}))
        # A header that names another job is the agent's own text, kept whole.
        with patch.object(self.adapter._routines, "name_of", return_value=None):
            await self.adapter.send("c-1", wrapped, None, metadata={"job_id": "other"})
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((sent["text"], sent["routine"]), (wrapped, {"id": "other"}))
        # Without Hermes's job id, nothing is taken from the text.
        await self.adapter.send("c-1", wrapped, None)
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(sent["text"], wrapped)
        self.assertNotIn("routine", sent)
        writer.close()

    async def test_the_still_working_heartbeat_is_kept_back(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        before = len(self.adapter._outbox.pending())
        result = await self.adapter.send("c-1", "⏳ Working — 3 min — iteration 2/60, receiving stream response")
        self.assertTrue(result.success)
        self.assertIsNone(result.message_id)
        self.assertEqual(len(self.adapter._outbox.pending()), before)
        await self.adapter.send("c-1", "Done.", "m1")
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(sent["text"], "Done.")
        writer.close()

    async def test_an_intentional_silence_reaches_no_app(self):
        # The agent's `[SILENT]` or `NO_REPLY` (a cron job with nothing to say)
        # is no message: not kept, not written, said sent with no id. The
        # agent's next words go as ever, and are the next line the bridge reads.
        # Read without Hermes's gateway: the plugin's own markers, among them
        # one with a zero-width space a model pasted in.
        no_hermes = patch.object(protocol, "_hermes_silence", False)
        no_hermes.start()
        self.addCleanup(no_hermes.stop)
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        before = len(self.adapter._outbox.pending())
        for text in ["[SILENT]", "SILENT", "NO_REPLY", "NO REPLY", "  **[silent**\n", "No-reply.",
                     "[\N{ZERO WIDTH SPACE}SILENT]", "[静默]", "沉默。", "【审核】"]:
            with self.subTest(text):
                result = await self.adapter.send("c-1", text, "m1")
                self.assertTrue(result.success)
                self.assertIsNone(result.message_id)
                self.assertEqual(len(self.adapter._outbox.pending()), before)
        # Words, and Markdown whose letters alone spell a marker, go as written.
        for n, text in enumerate(["Nothing new since 9:00; I stay silent.", "No\n---\nReply"], 1):
            with self.subTest(text):
                result = await self.adapter.send("c-1", text, "m1")
                self.assertIsNotNone(result.message_id)
                sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
                self.assertEqual(sent["text"], text)
                self.assertEqual(len(self.adapter._outbox.pending()), before + n)
        writer.close()

    async def test_with_hermess_reading_words_on_separate_lines_still_go(self):
        # Hermes's own reading in place, which takes `No\nReply` for
        # `NO REPLY`: genuine silences, English and localized, are still not
        # sent, and `No` and `Reply` on separate lines reach the app as written.
        native = patch.object(protocol, "_hermes_silence", hermes_like_silence)
        native.start()
        self.addCleanup(native.stop)
        self.assertTrue(hermes_like_silence("No\nReply"))
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        before = len(self.adapter._outbox.pending())
        for text in ["[SILENT]", "NO_REPLY", "[\nSILENT\n]", "[静默]", "[审核]"]:
            with self.subTest(text):
                result = await self.adapter.send("c-1", text, "m1")
                self.assertTrue(result.success)
                self.assertIsNone(result.message_id)
                self.assertEqual(len(self.adapter._outbox.pending()), before)
        for n, text in enumerate(["No\nReply", "No\n\nReply", "No\r\nReply"], 1):
            with self.subTest(text):
                result = await self.adapter.send("c-1", text, "m1")
                self.assertIsNotNone(result.message_id)
                sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
                self.assertEqual(sent["text"], text)
                self.assertEqual(len(self.adapter._outbox.pending()), before + n)
        writer.close()

    async def test_a_files_silence_caption_goes_without_the_marker(self):
        no_hermes = patch.object(protocol, "_hermes_silence", False)
        no_hermes.start()
        self.addCleanup(no_hermes.stop)
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        path = os.path.join(self.dir, "report.txt")
        with open(path, "w") as f:
            f.write("synthetic report")
        for caption, text in [("[SILENT]", ""), ("[\N{ZERO WIDTH SPACE}SILENT]", ""), ("[静默]", ""),
                              ("No\n---\nReply", "No\n---\nReply")]:
            with self.subTest(caption):
                result = await self.adapter.send_document("c-1", path, caption=caption)
                self.assertTrue(result.success)
                sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
                self.assertEqual(sent["text"], text)
                self.assertEqual(len(sent["attachments"]), 1)
        writer.close()

    def kanban_pings(self):
        """A board on which this agent's chat `c-1` is subscribed to a task that
        Hermes's loop breaker routed to triage, and the plugin reading it."""
        from test_task_events import Scratch
        scratch = Scratch(self.dir)
        scratch.task("t_a09759c7", title="S2a", assignee="reviewer", status="triage")
        scratch.event("t_a09759c7", "block_loop_detected")
        scratch.subscribe("t_a09759c7", chat_id="c-1")
        self.adapter._pings = task_events.Recogniser(lambda: [("enclos-org", Path(scratch.path))], "enclos")

    async def test_a_kanban_ping_is_a_task_event_and_the_agents_own_words_stay_its_message(self):
        from test_task_events import TRIAGE
        self.kanban_pings()
        reader, writer = await self.bridge()
        writer.write(line("hello", token=TOKEN, capabilities=["task_events"]))
        await writer.drain()
        hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertIn("task_events", hello["capabilities"])
        now = asyncio.get_running_loop().time()
        self.adapter._suggested_replies["c-1"] = suggested_replies.Pending(("m1", now), now, ["Fix it"])
        await self.adapter.send("c-1", TRIAGE)
        ping = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((ping["kind"], ping["text"]), ("task_event", TRIAGE))
        self.assertEqual(ping["task_event"], {"task": "t_a09759c7", "title": "S2a", "assignee": "reviewer",
                                              "event": "triage", "state": "queued"})
        self.assertNotIn("suggested_replies", ping)
        self.assertEqual(self.adapter._outbox.pending()[-1]["kind"], "task_event")
        # The same words for a chat with no subscription, or a task the board
        # never routed to triage: the agent's own.
        await self.adapter.send("c-2", TRIAGE)
        other = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(other["kind"], "notify")
        self.assertNotIn("task_event", other)
        await self.adapter.send("c-1", TRIAGE.replace("t_a09759c7", "t_00000000"))
        unknown = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(unknown["kind"], "notify")
        writer.close()

    async def test_an_older_bridge_gets_a_kanban_ping_as_a_notify_then_and_on_replay(self):
        from test_task_events import TRIAGE
        self.kanban_pings()
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        await self.adapter.send("c-1", TRIAGE)
        ping = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((ping["kind"], ping["text"]), ("notify", TRIAGE))
        self.assertNotIn("task_event", ping)
        # Kept as the line it is: unacknowledged, it goes again after the next
        # hello, as the bridge then connected takes it.
        self.assertEqual(self.adapter._outbox.pending()[-1]["kind"], "task_event")
        writer.close()
        await asyncio.sleep(0.1)
        for capabilities, kind in (([], "notify"), (["task_events"], "task_event")):
            reader, writer = await self.bridge()
            writer.write(line("hello", token=TOKEN, capabilities=capabilities))
            await writer.drain()
            json.loads(await asyncio.wait_for(reader.readline(), 5))
            again = json.loads(await asyncio.wait_for(reader.readline(), 5))
            self.assertEqual((again["id"], again["kind"]), (ping["id"], kind))
            writer.close()
            await asyncio.sleep(0.1)

    async def test_a_reply_is_never_a_task_event(self):
        from test_task_events import TRIAGE
        self.kanban_pings()
        reader, writer = await self.bridge()
        writer.write(line("hello", token=TOKEN, capabilities=["task_events"]))
        await writer.drain()
        json.loads(await asyncio.wait_for(reader.readline(), 5))
        await self.adapter.send("c-1", TRIAGE, "m1")
        reply = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((reply["kind"], reply["reply_to"]), ("reply", "m1"))
        self.assertNotIn("task_event", reply)
        writer.close()

    async def test_staged_suggested_replies_wait_past_a_ping_for_the_agents_next_message(self):
        from test_task_events import TRIAGE
        self.kanban_pings()
        reader, writer = await self.bridge()
        writer.write(line("hello", token=TOKEN, capabilities=["task_events"]))
        await writer.drain()
        json.loads(await asyncio.wait_for(reader.readline(), 5))
        now = asyncio.get_running_loop().time()
        self.adapter._last_in["c-1"] = ("m1", now)
        replies = ["Fix it", "Leave it"]
        self.adapter._suggested_replies["c-1"] = suggested_replies.Pending(("m1", now), now, replies)
        await self.adapter.send("c-1", TRIAGE)
        ping = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(ping["kind"], "task_event")
        self.assertNotIn("suggested_replies", ping)
        await self.adapter.send("c-1", "Task t_a09759c7 needs your call: fix it or leave it?", "m1")
        answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(answer["suggested_replies"], replies)
        writer.close()

    async def test_an_adapter_built_without_init_sends_a_ping_shaped_text_as_the_agents(self):
        from unittest.mock import AsyncMock
        from enclos.outbox import Outbox
        from test_task_events import TRIAGE
        adapter = EnclosAdapter.__new__(EnclosAdapter)
        adapter.name = "enclos"
        adapter._outbox = Outbox(os.path.join(self.dir, "bare-outbox"))
        adapter._write = AsyncMock(return_value=True)
        adapter._check_title_soon = Mock()
        adapter._suggested_replies, adapter._last_in = {}, {}
        result = await adapter.send("c-1", TRIAGE)
        self.assertTrue(result.success)
        [sent] = [call.args[0] for call in adapter._write.await_args_list]
        self.assertEqual((sent["kind"], sent["text"]), ("notify", TRIAGE))
        self.assertNotIn("task_event", sent)

    async def test_a_hermes_without_a_board_announces_no_task_events(self):
        self.assertIsNone(self.adapter._pings)
        reader, writer = await self.bridge()
        writer.write(line("hello", token=TOKEN, capabilities=["task_events"]))
        await writer.drain()
        hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertNotIn("task_events", hello["capabilities"])
        writer.close()

    async def test_review_replies_remain_staged_after_outbox_rejection(self):
        for with_files in (False, True):
            now = asyncio.get_running_loop().time()
            self.adapter._last_in["c-review"] = ("m-review", now)
            self.adapter._suggested_replies["c-review"] = suggested_replies.Pending(("m-review", now), now, ["Fix it"])
            with patch.object(self.adapter._outbox, "put", return_value=False):
                result = await (self.adapter._send_files("c-review", [], "Decision", "m-review") if with_files
                                else self.adapter.send("c-review", "Decision", "m-review"))
            self.assertFalse(result.success)
            self.assertIn("c-review", self.adapter._suggested_replies)
            result = await self.adapter.send("c-review", "Decision", "m-review")
            self.assertTrue(result.success)
            self.assertEqual(self.adapter._outbox.pending()[-1]["suggested_replies"], ["Fix it"])
            self.assertNotIn("c-review", self.adapter._suggested_replies)

    async def test_a_message_longer_than_64_kib_reaches_the_runtime(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        text = "x" * 70_000
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text=text))
        await writer.drain()
        ack = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(ack["type"], "ack")
        self.assertEqual([e.text for e in self.adapter.received], [text])
        writer.close()

    async def test_a_message_sent_again_reaches_the_runtime_once(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        again = line("message.in", conversation="c-1", person="alice@example.com", text="hi")
        for _ in range(2):
            writer.write(again)
            await writer.drain()
            ack = json.loads(await asyncio.wait_for(reader.readline(), 5))
            self.assertEqual(ack["of"], json.loads(again)["id"])
        self.assertEqual([e.text for e in self.adapter.received], ["hi"])
        writer.close()

    async def test_disconnect_joins_blocked_cleanup_before_teardown(self):
        import threading
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()
        def blocked():
            entered.set()
            release.wait()
            finished.set()
        # Replace the initial periodic pass with an exactly controlled pass.
        self.adapter._incoming_cleanup.cancel()
        await asyncio.gather(self.adapter._incoming_cleanup, return_exceptions=True)
        with patch.object(self.adapter._incoming, "cleanup", side_effect=blocked):
            self.adapter._incoming_cleanup = asyncio.create_task(self.adapter._expire_incoming())
            while not entered.is_set():
                await asyncio.sleep(0.001)
            task = asyncio.create_task(self.adapter.disconnect())
            try:
                await asyncio.sleep(0.03)
                self.assertFalse(task.done(), "disconnect returned with cleanup still running")
            finally:
                release.set()
                await task
            self.assertTrue(finished.is_set())

    async def test_disconnect_timeout_keeps_worker_owned_and_defers_teardown(self):
        import threading
        entered, release = threading.Event(), threading.Event()
        def blocked():
            entered.set()
            release.wait()
        self.adapter._incoming_cleanup.cancel()
        await asyncio.gather(self.adapter._incoming_cleanup, return_exceptions=True)
        with patch.object(self.adapter._incoming, "cleanup", side_effect=blocked):
            self.adapter._incoming_cleanup = asyncio.create_task(self.adapter._expire_incoming())
            while not entered.is_set():
                await asyncio.sleep(0.001)
            with patch.object(self.adapter, "_mark_disconnected") as teardown:
                try:
                    with self.assertRaises(TimeoutError):
                        await self.adapter.disconnect()
                    teardown.assert_not_called()
                    self.assertFalse(self.adapter._incoming_cleanup_pass.done())
                finally:
                    release.set()
                await self.adapter.disconnect()
                teardown.assert_called_once()
            self.assertIsNone(self.adapter._incoming_cleanup_pass)

    async def test_staged_held_question_copies_expire_after_the_bridge_left(self):
        # The kept-asks watcher runs only while a bridge is connected; the
        # channel's own periodic expiry releases staged copies without one.
        import time
        import uuid
        asks = sys.modules[EnclosAdapter.__module__].asks
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.close()
        for _ in range(500):
            if self.adapter._bridge is None:
                break
            await asyncio.sleep(0.01)
        self.assertIsNone(self.adapter._bridge)
        media = Path(self.path).parent / "media"
        media.mkdir(mode=0o700, exist_ok=True)
        copy = media / f"{uuid.uuid4()}.txt"
        copy.write_text("x")
        submission = "a" * 32
        self.adapter._asks.stage(submission, {"task": "t_1", "since": 100, "hold": 7}, [copy.name])
        staged_at = time.time()

        async def expiry_pass(now):
            self.adapter._incoming_cleanup.cancel()
            await asyncio.gather(self.adapter._incoming_cleanup, return_exceptions=True)
            before = self.adapter._incoming_cleanup_pass
            with patch.object(asks, "time", types.SimpleNamespace(time=lambda: now)):
                self.adapter._incoming_cleanup = asyncio.create_task(self.adapter._expire_incoming())
                for _ in range(500):
                    await asyncio.sleep(0.01)
                    done = self.adapter._incoming_cleanup_pass
                    if done is not None and done is not before and done.done():
                        break
                self.assertIsNot(self.adapter._incoming_cleanup_pass, before)
                self.assertTrue(self.adapter._incoming_cleanup_pass.done())

        await expiry_pass(staged_at + asks.STAGED_RETENTION_SECONDS - 5)
        self.assertTrue(copy.exists())
        self.assertEqual(self.adapter._asks.staged(submission), [copy.name])
        await expiry_pass(staged_at + asks.STAGED_RETENTION_SECONDS + 5)
        self.assertFalse(copy.exists())
        self.assertIsNone(self.adapter._asks.staged(submission))
        # The stop cancels and joins the periodic expiry it owns.
        await self.adapter.disconnect()
        self.assertIsNone(self.adapter._incoming_cleanup)
        self.assertIsNone(self.adapter._incoming_cleanup_pass)

    async def test_a_message_with_files_reaches_the_runtime_whole_with_its_media(self):
        # Transport fixture; native capture has separate public-runtime tests.
        self.adapter._admit_files = self.adapter.handle_message
        import base64
        files = [{"name": "doc.pdf", "mime": "application/pdf", "size": 3}]
        begin = line("message.in", conversation="c-1", person="alice@example.com", text="read", files=files)
        message_id = json.loads(begin)["id"]
        data = base64.urlsafe_b64encode(b"%PD").decode().rstrip("=")

        def part(data: str) -> bytes:
            return line("message.part", message=message_id, file=0, offset=0, data=data)

        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        root = os.path.join(self.dir, "app", "incoming", "main")
        # A part that cannot be read drops the whole message
        writer.write(begin + part("a+b/"))
        errors = [json.loads(await asyncio.wait_for(reader.readline(), 5)) for _ in range(2)]
        self.assertEqual((errors[1]["code"], errors[1]["of"]), ("bad_message", message_id))
        self.assertEqual(os.listdir(root), [])
        # The connection ends before the last byte: nothing reaches the runtime, nothing stays
        writer.write(begin + part(data[:2]))
        await writer.drain()
        writer.close()
        for _ in range(250):
            if self.adapter._bridge is None:
                break
            await asyncio.sleep(0.02)
        self.assertEqual(os.listdir(root), [])
        self.assertEqual(self.adapter.received, [])
        # Sent again whole, then once more after it was taken: one turn
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        for _ in range(2):
            writer.write(begin + part(data))
            await writer.drain()
            ack = json.loads(await asyncio.wait_for(reader.readline(), 5))
            self.assertEqual((ack["type"], ack["of"]), ("ack", message_id))
        [event] = self.adapter.received
        self.assertEqual((event.text, event.message_type, event.media_types), ("read", "document", ["application/pdf"]))
        with open(event.media_urls[0], "rb") as f:
            self.assertEqual(f.read(), b"%PD")
        self.assertTrue(event.media_urls[0].startswith(root + os.sep))
        self.adapter._incoming.cleanup(now=10**12)
        self.assertTrue(os.path.isfile(event.media_urls[0]))
        await self.adapter.on_processing_start(event)
        await self.adapter.on_processing_complete(event, None)
        self.adapter._incoming.cleanup(now=10**12)
        self.assertFalse(os.path.exists(event.media_urls[0]))
        self.assertEqual(os.listdir(root), [])
        writer.close()

    # Spoken turns (ADR 0085, proposed), with a stand-in for Hermes's speech.

    async def spoken_hello(self, reader, writer, bridge=("voice",), hermes=True) -> list:
        """The hello of a bridge that sends spoken turns, and the capabilities named back.
        Whether Hermes hears and speaks is `hermes`, never read from an installed Hermes:
        reading it imports Hermes's speech modules into every later test."""
        writer.write(line("hello", token=TOKEN, capabilities=list(bridge)))
        await writer.drain()
        if hermes is None:
            answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
        else:
            with patch.object(voice, "available", return_value=hermes):
                answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(answer["type"], "hello")
        return answer["capabilities"]

    def clip(self, data: bytes = b"RIFF", **fields) -> tuple[bytes, str]:
        """A spoken `message.in` with its voice clip's bytes, and its id."""
        import base64
        begin = line("message.in", conversation="c-1", person="alice@example.com", text="",
                     files=[{"name": "turn.wav", "mime": "audio/wav", "size": len(data)}], **{"spoken": True, **fields})
        message_id = json.loads(begin)["id"]
        part = line("message.part", message=message_id, file=0, offset=0,
                    data=base64.urlsafe_b64encode(data).decode().rstrip("="))
        return begin + part, message_id

    async def frames(self, reader, count: int) -> list:
        return [json.loads(await asyncio.wait_for(reader.readline(), 5)) for _ in range(count)]

    def audio(self, name: str) -> str:
        path = os.path.join(self.dir, name)
        with open(path, "wb") as f:
            f.write(b"ID3")
        return path

    async def test_voice_is_named_only_when_the_bridge_and_hermes_both_allow(self):
        for bridge, hermes, named in ((("voice",), True, True), (("voice",), False, False), ((), True, False)):
            with self.subTest(bridge=bridge, hermes=hermes):
                reader, writer = await self.bridge()
                self.assertEqual("voice" in await self.spoken_hello(reader, writer, bridge, hermes), named)
                writer.close()
                for _ in range(250):
                    if self.adapter._bridge is None:
                        break
                    await asyncio.sleep(0.02)

    async def test_hermes_without_its_speech_modules_names_no_voice(self):
        # No speech module of Hermes's can be imported, whatever is installed.
        absent = {name: None for name in ("speech", "speech.transcription", "speech.transcription.transcriber",
                                          "tools", "tools.tts_tool")}
        with patch.dict(sys.modules, absent):
            self.assertFalse(voice.available(self.adapter))
            reader, writer = await self.bridge()
            self.assertNotIn("voice", await self.spoken_hello(reader, writer, hermes=None))
            writer.close()

    async def test_a_voice_clip_is_heard_then_given_to_the_runtime_as_the_persons_words(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        sent, message_id = self.clip()
        heard_paths = []

        def hear(adapter, path):
            with open(path, "rb") as f:
                heard_paths.append((path, f.read()))
            return "What is the weather in Paris?"

        with patch.object(voice, "heard", side_effect=hear):
            writer.write(sent)
            await writer.drain()
            heard, ack = await self.frames(reader, 2)
        root = os.path.join(self.dir, "app", "incoming", "main")
        self.assertTrue(heard_paths[0][0].startswith(root + os.sep))
        self.assertEqual(heard_paths[0][1], b"RIFF")
        self.assertEqual({k: v for k, v in heard.items() if k not in ("v", "id")},
                         {"type": "message.heard", "of": message_id, "text": "What is the weather in Paris?"})
        self.assertEqual((ack["type"], ack["of"]), ("ack", message_id))
        # Not kept: the bridge does not acknowledge it
        self.assertEqual(self.adapter._outbox.pending(), [])
        [event] = self.adapter.received
        self.assertEqual((event.text, event.message_type, event.message_id),
                         ("What is the weather in Paris?", "voice", message_id))
        self.assertEqual(event.channel_prompt, protocol.SPOKEN_PROMPT)
        self.assertFalse(hasattr(event, "media_urls"))
        # The words it was given are the message's, as a typed one's are
        self.assertEqual(event.raw_message["text"], event.text)
        self.assertNotIn("signed", event.raw_message)
        # Sent again once the runtime has it: acknowledged, not heard twice
        with patch.object(voice, "heard", side_effect=AssertionError("heard twice")):
            writer.write(sent)
            await writer.drain()
            [again] = await self.frames(reader, 1)
        self.assertEqual((again["type"], again["of"]), ("ack", message_id))
        self.assertEqual(len(self.adapter.received), 1)
        writer.close()

    async def test_a_clip_that_cannot_be_transcribed_is_refused_and_starts_no_turn(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        sent, message_id = self.clip()
        with patch.object(voice, "heard", return_value=None):
            writer.write(sent)
            await writer.drain()
            [error] = await self.frames(reader, 1)
        self.assertEqual((error["type"], error["code"], error["of"]), ("error", "unsupported", message_id))
        self.assertEqual(error["message"], voice.NOT_HEARD)
        self.assertEqual(self.adapter.received, [])
        self.assertIsNone(self.adapter._spoken_turn("c-1"))
        self.assertNotIn(message_id, self.adapter._seen)
        writer.close()

    async def test_a_voice_clip_outside_a_spoken_message_or_another_file_in_one_is_refused(self):
        import base64
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        wav = {"name": "turn.wav", "mime": "audio/wav", "size": 4}
        pdf = {"name": "doc.pdf", "mime": "application/pdf", "size": 4}
        with patch.object(voice, "heard", side_effect=AssertionError("heard")):
            for fields in ({"files": [wav]}, {"files": [wav], "spoken": False}, {"files": [pdf], "spoken": True},
                           {"files": [wav, wav], "spoken": True}, {"spoken": True}, {"files": [wav], "spoken": "yes"}):
                with self.subTest(fields=fields):
                    begin = line("message.in", conversation="c-1", person="alice@example.com", text="", **fields)
                    writer.write(begin)
                    await writer.drain()
                    [error] = await self.frames(reader, 1)
                    self.assertEqual((error["type"], error["code"], error["of"]),
                                     ("error", "bad_message", json.loads(begin)["id"]))
                    # Its bytes, which follow, are passed over
                    writer.write(line("message.part", message=json.loads(begin)["id"], file=0, offset=0,
                                      data=base64.urlsafe_b64encode(b"RIFF").decode().rstrip("=")))
            writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="typed"))
            await writer.drain()
            [ack] = await self.frames(reader, 1)
        self.assertEqual(ack["type"], "ack")
        self.assertEqual([e.text for e in self.adapter.received], ["typed"])
        self.assertEqual(os.listdir(os.path.join(self.dir, "app")).count("incoming"), 0)
        writer.close()

    async def test_spoken_words_need_no_transcription(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        begin = line("message.in", conversation="c-1", person="alice@example.com", text="Catch me up.", spoken=True)
        with patch.object(voice, "heard", side_effect=AssertionError("heard")):
            writer.write(begin)
            await writer.drain()
            # No `message.heard`: the bridge has the words
            [ack] = await self.frames(reader, 1)
        self.assertEqual((ack["type"], ack["of"]), ("ack", json.loads(begin)["id"]))
        [event] = self.adapter.received
        self.assertEqual((event.text, event.message_type, event.channel_prompt),
                         ("Catch me up.", "voice", protocol.SPOKEN_PROMPT))
        self.assertEqual(self.adapter._spoken_turn("c-1"), json.loads(begin)["id"])
        writer.close()

    async def test_the_answer_to_a_spoken_turn_is_sent_said_and_only_while_it_is_answered(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        begin = line("message.in", conversation="c-1", person="alice@example.com", text="Catch me up.", spoken=True)
        message_id = json.loads(begin)["id"]
        writer.write(begin)
        await writer.drain()
        await self.frames(reader, 1)
        [event] = self.adapter.received
        self.assertTrue(self.adapter._should_auto_tts_for_chat("c-1"))
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-2"))
        # Hermes's automatic speech, as its adapter calls it, then the answer's text
        result = await self.adapter.play_tts(chat_id="c-1", audio_path=self.audio("tts_reply_1.mp3"),
                                             caption=None, metadata={"notify": True})
        self.assertTrue(result.success)
        await self.adapter.send("c-1", "Sunny, around twenty degrees.", reply_to=message_id)
        said, text = await self.frames(reader, 2)
        self.assertEqual((said["type"], said["kind"], said["reply_to"], said["text"], said["spoken"]),
                         ("message.out", "reply", message_id, "", True))
        [audio] = said["attachments"]
        self.assertEqual((audio["mime"], audio["name"], audio["size"]), ("audio/mpeg", "tts_reply_1.mp3", 3))
        self.assertTrue(os.path.isfile(os.path.join(self.dir, "app", "media", audio["file"])))
        self.assertEqual((text["text"], text["reply_to"]), ("Sunny, around twenty degrees.", message_id))
        self.assertNotIn("spoken", text)
        self.assertNotIn("attachments", text)
        # Kept until the bridge acknowledges it, as every message of the agent's
        self.assertIn(said["id"], [kept["id"] for kept in self.adapter._outbox.pending()])
        # An Ogg file the agent sends meanwhile is said too; a file that is no audio goes as a file
        await self.adapter.send_voice("c-1", self.audio("own.ogg"), caption="Listen")
        await self.adapter.send_voice("c-1", self.audio("notes.bin"))
        own, other = await self.frames(reader, 2)
        self.assertEqual((own["spoken"], own["text"], own["attachments"][0]["mime"]), (True, "Listen", "audio/ogg"))
        self.assertNotIn("spoken", other)
        # The turn ended: nothing is said any more
        await self.adapter.on_processing_complete(event, None)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        await self.adapter.play_tts(chat_id="c-1", audio_path=self.audio("later.mp3"))
        [later] = await self.frames(reader, 1)
        self.assertNotIn("spoken", later)
        self.assertEqual(len(later["attachments"]), 1)
        writer.close()

    async def test_a_spoken_message_that_comes_while_a_turn_runs_is_said_only_from_its_own_turn(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        with patch.object(self.adapter, "_session_busy", return_value=True):
            begin = line("message.in", conversation="c-1", person="alice@example.com", text="And then?", spoken=True)
            writer.write(begin)
            await writer.drain()
            await self.frames(reader, 1)
        [event] = self.adapter.received
        # The turn that runs is another message's: its answer is not said
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        await self.adapter.on_processing_complete(types.SimpleNamespace(message_id="another"), None)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        # Hermes starts the spoken message's own turn: said from here, until it ends
        await self.adapter.on_processing_start(event)
        self.assertTrue(self.adapter._should_auto_tts_for_chat("c-1"))
        await self.adapter.on_processing_complete(event, None)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        self.assertFalse(self.adapter._spoken_waiting)
        writer.close()

    async def test_a_final_answer_hermes_did_not_say_is_said_by_the_channel(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="Catch me up.", spoken=True))
        await writer.drain()
        await self.frames(reader, 1)
        [event] = self.adapter.received
        await self.adapter.on_processing_start(event)
        asked = []

        async def synthesize(text, source=None):
            asked.append((text, source))
            path = self.audio("final.mp3")
            return [path], path
        self.adapter._synthesize_auto_tts = synthesize
        # What the agent says on the way is not its answer
        await self.adapter.send("c-1", "Looking.")
        [way] = await self.frames(reader, 1)
        self.assertEqual((way["text"], asked), ("Looking.", []))
        await self.adapter.send("c-1", "All done.", metadata={"notify": True})
        said, text = await self.frames(reader, 2)
        self.assertEqual((said["spoken"], said["text"], said["reply_to"]), (True, "", event.message_id))
        self.assertEqual(text["text"], "All done.")
        self.assertEqual(asked, [("All done.", event.source)])
        # Said once: the rest of a long answer, or one Hermes said itself, is not said again
        await self.adapter.send("c-1", "And more.", metadata={"notify": True})
        [more] = await self.frames(reader, 1)
        self.assertEqual((more["text"], len(asked)), ("And more.", 1))
        writer.close()

    async def test_an_answer_no_speech_can_be_made_of_goes_as_text_and_the_log_says_why(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)

        async def none(text, source=None):
            return [], None

        async def fails(text, source=None):
            raise RuntimeError("no speech")
        for synthesize, why in ((none, "text-to-speech is not available"), (fails, "could not be said")):
            writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="Catch me up.", spoken=True))
            await writer.drain()
            await self.frames(reader, 1)
            self.adapter._synthesize_auto_tts = synthesize
            with self.assertLogs(level="WARNING") as logs:
                await self.adapter.send("c-1", "All done.", metadata={"notify": True})
            self.assertIn(why, "".join(logs.output))
            [text] = await self.frames(reader, 1)
            self.assertEqual(text["text"], "All done.")
            self.assertNotIn("spoken", text)
        writer.close()

    async def test_a_spoken_turn_is_said_to_its_end_while_a_second_one_waits(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        first = line("message.in", conversation="c-1", person="alice@example.com", text="First.", spoken=True)
        writer.write(first)
        await writer.drain()
        await self.frames(reader, 1)
        self.assertEqual(self.adapter._spoken_turn("c-1"), json.loads(first)["id"])
        with patch.object(self.adapter, "_session_busy", return_value=True):
            second = line("message.in", conversation="c-1", person="alice@example.com", text="Second.", spoken=True)
            writer.write(second)
            await writer.drain()
            await self.frames(reader, 1)
        a, b = self.adapter.received
        # The first is still the one answered: its reply is said as its own
        self.assertEqual(self.adapter._spoken_turn("c-1"), a.message_id)
        await self.adapter.play_tts(chat_id="c-1", audio_path=self.audio("first.mp3"))
        [said] = await self.frames(reader, 1)
        self.assertEqual((said["spoken"], said["reply_to"]), (True, a.message_id))
        # It ends while the second waits: nothing is said until the second starts
        await self.adapter.on_processing_complete(a, None)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        await self.adapter.on_processing_start(b)
        self.assertEqual(self.adapter._spoken_turn("c-1"), b.message_id)
        await self.adapter.on_processing_complete(b, None)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        # A typed message that comes while a spoken turn runs leaves it said; its own
        # turn, once Hermes starts it, is not
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="Third.", spoken=True))
        await writer.drain()
        await self.frames(reader, 1)
        with patch.object(self.adapter, "_session_busy", return_value=True):
            writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="typed"))
            await writer.drain()
            await self.frames(reader, 1)
        c, d = self.adapter.received[2:]
        self.assertEqual(self.adapter._spoken_turn("c-1"), c.message_id)
        await self.adapter.on_processing_start(d)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        writer.close()

    async def test_a_spoken_turn_stopped_while_its_clip_is_transcribed_starts_no_turn(self):
        import threading
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        sent, message_id = self.clip()
        transcribing, go_on = threading.Event(), threading.Event()

        def hear(adapter, path):
            transcribing.set()
            go_on.wait(5)
            return "Never mind."

        with patch.object(voice, "heard", side_effect=hear):
            writer.write(sent)
            await writer.drain()
            await asyncio.to_thread(transcribing.wait, 5)
            stop = line("turn.abort", conversation="c-1", of=message_id)
            writer.write(stop)
            await writer.drain()
            [stopped] = await self.frames(reader, 1)
            self.assertEqual((stopped["type"], stopped["of"]), ("ack", json.loads(stop)["id"]))
            go_on.set()
            heard, ack = await self.frames(reader, 2)
        # The person sees what was heard; the runtime is given nothing, and the
        # message is done with
        self.assertEqual((heard["type"], heard["text"]), ("message.heard", "Never mind."))
        self.assertEqual((ack["type"], ack["of"]), ("ack", message_id))
        self.assertEqual(self.adapter.received, [])
        self.assertFalse(self.adapter._unheard)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        writer.close()

    async def test_a_typed_message_or_a_turn_the_runtime_did_not_take_ends_the_spoken_turn(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="Go on.", spoken=True))
        await writer.drain()
        await self.frames(reader, 1)
        self.assertTrue(self.adapter._should_auto_tts_for_chat("c-1"))
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="typed instead"))
        await writer.drain()
        await self.frames(reader, 1)
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        # The runtime fails to take a spoken message: the connection ends, and nothing is said
        self.adapter.failures.append(RuntimeError("no room"))
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="Again.", spoken=True))
        await writer.drain()
        self.assertEqual(await asyncio.wait_for(reader.readline(), 5), b"")
        self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        writer.close()

    async def test_a_clip_the_runtime_did_not_take_closes_the_connection_to_be_sent_again(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        sent, message_id = self.clip()
        self.adapter.failures.append(RuntimeError("no room"))
        with patch.object(voice, "heard", return_value="Hello."):
            writer.write(sent)
            await writer.drain()
            [heard] = await self.frames(reader, 1)
            self.assertEqual(heard["type"], "message.heard")
            self.assertEqual(await asyncio.wait_for(reader.readline(), 5), b"")
            writer.close()
            self.assertNotIn(message_id, self.adapter._seen)
            self.assertIsNone(self.adapter._spoken_turn("c-1"))
            # Sent again whole on the next connection: one turn
            for _ in range(250):
                if self.adapter._bridge is None:
                    break
                await asyncio.sleep(0.02)
            reader, writer = await self.bridge()
            await self.spoken_hello(reader, writer)
            writer.write(sent)
            await writer.drain()
            heard, ack = await self.frames(reader, 2)
        self.assertEqual((ack["type"], ack["of"]), ("ack", message_id))
        self.assertEqual([e.text for e in self.adapter.received], ["Hello."])
        writer.close()

    async def test_a_transcript_is_checked_as_the_typed_text_it_would_be(self):
        reader, writer = await self.bridge()
        await self.spoken_hello(reader, writer)
        for transcript, answer in (("/approve", runtime_approvals.TYPED_ANSWER), ("/deny always", runtime_approvals.TYPED_ANSWER),
                                   ("/sethome", protocol.HOME_ANSWER)):
            with self.subTest(transcript=transcript):
                sent, message_id = self.clip()
                with patch.object(voice, "heard", return_value=transcript):
                    writer.write(sent)
                    await writer.drain()
                    heard, refusal, ack = await self.frames(reader, 3)
                self.assertEqual((heard["type"], heard["text"]), ("message.heard", transcript))
                self.assertEqual((refusal["type"], refusal["text"], refusal["reply_to"]),
                                 ("message.out", answer, message_id))
                self.assertNotIn("spoken", refusal)
                self.assertEqual((ack["type"], ack["of"]), ("ack", message_id))
                self.assertEqual(self.adapter.received, [])
                self.assertFalse(self.adapter._should_auto_tts_for_chat("c-1"))
        writer.close()

    async def test_a_line_over_the_limit_closes_the_connection(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.write(b"x" * (protocol.MAX_MESSAGE_BYTES + 10) + b"\n")
        await writer.drain()
        error = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((error["type"], error["code"]), ("error", "bad_message"))
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        self.assertEqual(self.adapter.received, [])

    async def test_two_bridges_waiting_for_their_hello_do_not_both_get_in(self):
        first = await self.bridge()
        second = await self.bridge()
        # Both are past the first check before either says hello
        await asyncio.sleep(0.05)
        await self.hello(*first)
        second[1].write(line("hello", token=TOKEN))
        await second[1].drain()
        self.assertEqual(await asyncio.wait_for(second[0].read(), 5), b"")
        # The second one closing leaves the first one's connection in place
        await asyncio.sleep(0.05)
        self.assertIs(self.adapter._bridge is not None, True)
        result = await self.adapter.send("c-1", "hello", None)
        self.assertTrue(result.success)
        sent = json.loads(await asyncio.wait_for(first[0].readline(), 5))
        self.assertEqual((sent["type"], sent["text"]), ("message.out", "hello"))
        first[1].close()

    async def test_the_socket_is_the_users_alone(self):
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o600)

    async def test_a_first_line_over_the_limit_or_nested_too_deep_is_closed(self):
        for first in (b"x" * (protocol.MAX_MESSAGE_BYTES + 10) + b"\n", b"[" * 100_000 + b"\n"):
            with self.subTest(len(first)):
                reader, writer = await self.bridge()
                writer.write(first)
                await writer.drain()
                self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
                writer.close()
        # The slot is free: a bridge with the token still gets in
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.close()

    async def test_a_line_nested_too_deep_after_the_hello_is_answered_and_the_connection_goes_on(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.write(b"[" * 100_000 + b"\n")
        await writer.drain()
        error = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((error["type"], error["code"]), ("error", "bad_message"))
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="still here"))
        await writer.drain()
        ack = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(ack["type"], "ack")
        writer.close()

    async def test_a_version_it_does_not_speak_ends_the_connection(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.write(b'{"v":2,"id":"m9","type":"ack","of":"m0"}\n')
        await writer.drain()
        error = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((error["code"], error["of"]), ("version", "m9"))
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        writer.close()

    async def test_a_hermes_without_a_board_does_not_announce_held_tasks(self):
        reader, writer = await self.bridge()
        writer.write(line("hello", token=TOKEN, capabilities=["held_tasks"]))
        await writer.drain()
        hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertNotIn("held_tasks", hello["capabilities"])
        writer.close()

    async def test_a_held_task_resume_is_unsupported_not_a_second_hello(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.write(line("held_task.resume", task="t_1", revision="e:1", person="p@example.com", device="d1")
                     .replace(b'"id": "', b'"id": "resume-', 1))
        await writer.drain()
        while True:
            answer = json.loads(await asyncio.wait_for(reader.readline(), 5))
            if answer["type"] == "error" and answer.get("of", "").startswith("resume-"):
                break
        self.assertEqual(answer["code"], "unsupported")
        writer.close()

    async def test_a_message_the_runtime_did_not_take_is_not_a_duplicate_when_sent_again(self):
        self.adapter.failures.append(RuntimeError("the runtime is busy"))
        again = line("message.in", conversation="c-1", person="alice@example.com", text="hi")
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.write(again)
        await writer.drain()
        # The runtime raised: no ack, and the connection ends
        with self.assertLogs("enclos.adapter", "ERROR"):
            self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        writer.close()
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.write(again)
        await writer.drain()
        ack = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(ack["of"], json.loads(again)["id"])
        self.assertEqual([e.text for e in self.adapter.received], ["hi"])
        writer.close()

    async def test_a_value_error_of_the_runtime_is_not_taken_for_a_long_line(self):
        self.adapter.failures.append(ValueError("the runtime's own"))
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="hi"))
        await writer.drain()
        with self.assertLogs("enclos.adapter", "ERROR") as logs:
            self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        writer.close()
        self.assertNotIn("1 MiB", "\n".join(logs.output))
        self.assertIn("could not be handed to the runtime", logs.output[0])

    async def test_a_message_the_bridge_could_not_read_is_never_kept(self):
        for chat_id, text in (("", "hi"), ("c" * 129, "hi"), ("c-1\n", "hi"),
                              ("c-1", "x" * (protocol.MAX_MESSAGE_BYTES + 1))):
            with self.subTest(chat_id[:8]):
                with self.assertLogs("enclos.adapter", "WARNING"):
                    result = await self.adapter.send(chat_id, text, None)
                self.assertFalse(result.success)
                self.assertIn("cannot carry", result.error)
        self.assertEqual(self.adapter._outbox.pending(), [])

    async def test_a_message_the_bridge_refused_leaves_the_outbox(self):
        result = await self.adapter.send("c-1", "first", None)
        self.assertTrue(result.success)
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(sent["text"], "first")
        with self.assertLogs("enclos.adapter", "WARNING") as logs:
            writer.write(line("error", of=sent["id"], code="bad_message", message="cannot read it"))
            await writer.drain()
            await asyncio.sleep(0.05)
        self.assertIn("set aside", logs.output[-1])
        writer.close()
        self.assertEqual(self.adapter._outbox.pending(), [])
        # The next bridge does not get it again
        await asyncio.sleep(0.05)
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        await self.adapter.send("c-1", "second", None)
        sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(sent["text"], "second")
        writer.close()

    async def test_activity_follows_typing_for_a_bridge_that_reads_it(self):
        reader, writer = await self.bridge()
        writer.write(line("hello", token=TOKEN, capabilities=["activity", "tasks"]))
        await writer.drain()
        hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
        # No board in this Hermes: activity, and no tasks
        self.assertIn("activity", hello["capabilities"])
        self.assertNotIn("tasks", hello["capabilities"])
        idle = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual((idle["type"], idle["doing"], idle["since"]), ("agent.activity", [], 0))
        await self.adapter.send_typing("c-1")
        typing, activity = [json.loads(await asyncio.wait_for(reader.readline(), 5)) for _ in range(2)]
        self.assertEqual((typing["type"], typing["on"]), ("typing", True))
        self.assertEqual(activity["doing"], [{"kind": "answering", "conversation": "c-1"}])
        # The bridge acknowledges it, which changes nothing
        writer.write(line("ack", of=activity["id"]))
        await writer.drain()
        await self.adapter.stop_typing("c-1")
        typing, activity = [json.loads(await asyncio.wait_for(reader.readline(), 5)) for _ in range(2)]
        self.assertEqual((typing["on"], activity["doing"], activity["since"]), (False, [], 0))
        writer.close()

    async def test_an_older_bridge_gets_no_activity(self):
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        await self.adapter.send_typing("c-1")
        await self.adapter.stop_typing("c-1")
        sent = [json.loads(await asyncio.wait_for(reader.readline(), 5))["type"] for _ in range(2)]
        self.assertEqual(sent, ["typing", "typing"])
        writer.close()

    async def test_the_board_hooks_hermes_knows_are_registered_as_cues(self):
        adapter_module = sys.modules[EnclosAdapter.__module__]
        plugins = types.ModuleType("hermes_cli.plugins")
        # An older Hermes: two of the board's hooks, and not the others.
        plugins.VALID_HOOKS = {"pre_tool_call", "post_tool_call", "kanban_task_claimed", "on_kanban_task_updated"}
        package = types.ModuleType("hermes_cli")
        package.plugins = plugins
        ctx = Mock()
        with patch.dict(sys.modules, {"hermes_cli": package, "hermes_cli.plugins": plugins}):
            adapter_module.register(ctx)
        board_hooks = [c.args[0] for c in ctx.register_hook.call_args_list
                       if c.args[1] is adapter_module._board_changed]
        self.assertEqual(board_hooks, ["kanban_task_claimed", "on_kanban_task_updated"])
        self.assertTrue(set(board_hooks) <= set(adapter_module.tasks.HOOKS))

    async def test_a_board_hook_cues_each_connected_adapters_reporter(self):
        adapter_module = sys.modules[EnclosAdapter.__module__]
        self.assertFalse(self.adapter._reporter._cue.is_set())
        # From the thread that wrote the board, as Hermes calls it.
        await asyncio.to_thread(adapter_module._board_changed, task_id="t-1")
        for _ in range(100):
            if self.adapter._reporter._cue.is_set():
                break
            await asyncio.sleep(0.01)
        self.assertTrue(self.adapter._reporter._cue.is_set())

    async def test_a_bridge_error_for_a_task_message_has_it_sent_again(self):
        reporter = self.adapter._reporter
        reporter._unanswered["m-1"] = ["t-1"]
        reporter._sent["t-1"] = {"id": "t-1"}
        reader, writer = await self.bridge()
        await self.hello(reader, writer)
        with self.assertLogs("enclos.adapter", "WARNING"):
            writer.write(line("error", of="m-1", code="bad_message", message="the sandbox already has 100 tasks"))
            writer.write(line("ack", of="m-1"))
            await writer.drain()
            for _ in range(100):
                if "m-1" not in reporter._unanswered:
                    break
                await asyncio.sleep(0.01)
        self.assertNotIn("t-1", reporter._sent)
        writer.close()

    async def test_a_kept_message_the_bridge_could_not_read_is_set_aside_not_sent(self):
        bad = protocol.message_out("c" * 129, "kept by an older plugin")
        good = protocol.message_out("c-1", "fine")
        self.assertTrue(self.adapter._outbox.put(bad))
        self.assertTrue(self.adapter._outbox.put(good))
        reader, writer = await self.bridge()
        with self.assertLogs("enclos.adapter", "WARNING"):
            await self.hello(reader, writer)
            sent = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertEqual(sent["id"], good["id"])
        self.assertEqual([m["id"] for m in self.adapter._outbox.pending()], [good["id"]])
        writer.close()

    async def test_a_model_calls_usage_reaches_only_a_bridge_that_takes_it(self):
        module = sys.modules[type(self.adapter).__module__]
        env = {"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "c-42"}
        session = types.ModuleType("gateway.session_context")
        session.get_session_env = lambda name: env.get(name)
        # Hermes's buckets: `reasoning_tokens` not reported, and a count
        # that is not a whole number left out.
        call = {"input_tokens": 2104, "output_tokens": 96, "cache_read_tokens": 31744,
                "cache_write_tokens": True, "prompt_tokens": 33848}

        async def next_usage(reader):
            while True:
                message = json.loads(await asyncio.wait_for(reader.readline(), 5))
                if message["type"] == "usage":
                    return message

        def marker():
            # Sent last: if it comes next, nothing was sent before it.
            env.update({"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "marker"})
            module._usage(False, usage={"input_tokens": 1}, model="m")

        with patch.dict(sys.modules, {"gateway.session_context": session}), \
                patch.object(module, "_USAGE_HOOKS", True):
            reader, writer = await self.bridge()
            writer.write(line("hello", token=TOKEN, capabilities=["usage"]))
            await writer.drain()
            hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
            self.assertIn("usage", hello["capabilities"])
            module._usage(False, usage=call, model="gpt-6.1-sol", provider="openai-codex")
            message = await next_usage(reader)
            self.assertEqual(message["conversation"], "c-42")
            self.assertEqual(message["model"], "gpt-6.1-sol")
            self.assertEqual(message["model_provider"], "openai-codex")
            self.assertEqual(message["tokens"], {"input": 2104, "output": 96, "cache_read": 31744})
            self.assertNotIn("background", message)
            # Another platform's turn is not an app conversation's, and a
            # failed call carries no usage.
            env["HERMES_SESSION_PLATFORM"] = "telegram"
            module._usage(True, usage=call, model="m")
            env["HERMES_SESSION_PLATFORM"] = "enclos"
            module._usage(True, usage=None, model="m")
            marker()
            self.assertEqual((await next_usage(reader))["conversation"], "marker")
            writer.close()
            # The bridge gone, the next one must say again that it takes usage.
            for _ in range(50):
                if not self.adapter._bridge_usage:
                    break
                await asyncio.sleep(0.02)
            self.assertFalse(self.adapter._bridge_usage)

            # A bridge that does not name `usage` gets none.
            reader, writer = await self.bridge()
            writer.write(line("hello", token=TOKEN))
            await writer.drain()
            await asyncio.wait_for(reader.readline(), 5)
            module._usage(False, usage=call, model="m")
            self.adapter._bridge_usage = True
            marker()
            self.assertEqual((await next_usage(reader))["conversation"], "marker")
            writer.close()

    async def test_a_call_outside_the_app_goes_to_its_agents_connection_alone(self):
        module = sys.modules[type(self.adapter).__module__]
        env = {"HERMES_SESSION_PLATFORM": "cron"}
        session = types.ModuleType("gateway.session_context")
        session.get_session_env = lambda name: env.get(name)
        call = {"input_tokens": 5120, "output_tokens": 240}

        async def next_usage(reader):
            while True:
                message = json.loads(await asyncio.wait_for(reader.readline(), 5))
                if message["type"] in ("usage", "usage.agent"):
                    return message

        with patch.dict(sys.modules, {"gateway.session_context": session}), \
                patch.object(module, "_USAGE_HOOKS", True), patch.object(module, "_AGENT_USAGE", True):
            reader, writer = await self.bridge()
            writer.write(line("hello", token=TOKEN, capabilities=["usage", "agent_usage"]))
            await writer.drain()
            hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
            self.assertIn("agent_usage", hello["capabilities"])
            # A call of another agent of the gateway is not this one's.
            with patch.object(module, "_current_agent", lambda: "scout"):
                module._usage(False, usage=call, model="m")
            # This agent's routine: to its connection, with where it came from.
            with patch.object(module, "_current_agent", lambda: self.adapter._agent):
                module._usage(True, usage=call, model="gpt")
            message = await next_usage(reader)
            self.assertEqual(message["type"], "usage.agent")
            self.assertEqual(message["source"], "cron")
            self.assertEqual(message["model"], "gpt")
            self.assertTrue(message["background"])
            self.assertNotIn("conversation", message)
            self.assertEqual(message["tokens"], {"input": 5120, "output": 240})
            # An agent Hermes cannot name: nothing, and a warning says so;
            # an app call with no conversation: nothing either. Then an app
            # call shows nothing came before it.
            with patch.object(module, "_current_agent", lambda: None), \
                    patch.object(module, "_WARNED", set()), self.assertLogs("enclos.adapter", "WARNING") as said:
                module._usage(False, usage=call, model="m")
            self.assertIn("home of no agent", said.output[0])
            env.update({"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": None})
            module._usage(True, usage=call, model="m")
            env.update({"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "c-1"})
            module._usage(False, usage=call, model="m")
            self.assertEqual((await next_usage(reader))["type"], "usage")
            writer.close()

            # A bridge that takes app usage but not the rest gets none of it.
            reader, writer = await self.bridge()
            writer.write(line("hello", token=TOKEN, capabilities=["usage"]))
            await writer.drain()
            await asyncio.wait_for(reader.readline(), 5)
            env.update({"HERMES_SESSION_PLATFORM": "cron", "HERMES_SESSION_CHAT_ID": None})
            with patch.object(module, "_current_agent", lambda: self.adapter._agent):
                module._usage(False, usage=call, model="m")
            env.update({"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "c-2"})
            module._usage(False, usage=call, model="m")
            self.assertEqual((await next_usage(reader))["conversation"], "c-2")
            writer.close()

    async def test_an_app_call_goes_to_the_connection_of_the_agent_that_made_it(self):
        # In a group of several Hermes agents the bridge counts a report
        # from each member's connection as that member's, so a call is
        # written to its own agent's connection alone.
        module = sys.modules[type(self.adapter).__module__]
        env = {"HERMES_SESSION_PLATFORM": "enclos", "HERMES_SESSION_CHAT_ID": "g-1"}
        session = types.ModuleType("gateway.session_context")
        session.get_session_env = lambda name: env.get(name)
        display = types.ModuleType("agent.display")
        display.build_tool_preview = lambda name, args, max_len=0: name
        call = {"input_tokens": 7}

        async def next_of(reader, kinds):
            while True:
                message = json.loads(await asyncio.wait_for(reader.readline(), 5))
                if message["type"] in kinds:
                    return message

        with patch.dict(sys.modules, {"gateway.session_context": session, "agent.display": display}), \
                patch.object(module, "_USAGE_HOOKS", True), patch.object(module, "_AGENT_USAGE", True):
            reader, writer = await self.bridge()
            writer.write(line("hello", token=TOKEN, capabilities=["usage"]))
            await writer.drain()
            await asyncio.wait_for(reader.readline(), 5)
            # Another member's call and tool step: not on this connection.
            with patch.object(module, "_current_agent", lambda: "scout"):
                module._usage(False, usage=call, model="theirs")
                module._tool_step("start", "terminal", {}, tool_call_id="t-theirs")
            with patch.object(module, "_current_agent", lambda: self.adapter._agent):
                module._usage(False, usage=call, model="ours")
                module._tool_step("start", "terminal", {}, tool_call_id="t-ours")
            first = await next_of(reader, ("usage", "tool"))
            second = await next_of(reader, ("usage", "tool"))
            self.assertEqual({first["type"], second["type"]}, {"usage", "tool"})
            for message in (first, second):
                if message["type"] == "usage":
                    self.assertEqual(message["model"], "ours")
                else:
                    self.assertEqual(message["call"], "t-ours")
            writer.close()

    async def test_the_hooks_platform_names_a_call_whose_session_does_not(self):
        module = sys.modules[type(self.adapter).__module__]
        session = types.ModuleType("gateway.session_context")
        session.get_session_env = lambda name: None
        with patch.dict(sys.modules, {"gateway.session_context": session}), \
                patch.object(module, "_USAGE_HOOKS", True), patch.object(module, "_AGENT_USAGE", True), \
                patch.object(module, "_current_agent", lambda: self.adapter._agent):
            reader, writer = await self.bridge()
            writer.write(line("hello", token=TOKEN, capabilities=["usage", "agent_usage"]))
            await writer.drain()
            await asyncio.wait_for(reader.readline(), 5)
            module._usage(True, usage={"input_tokens": 1}, model="m", platform="cron")
            while True:
                message = json.loads(await asyncio.wait_for(reader.readline(), 5))
                if message["type"] == "usage.agent":
                    break
            self.assertEqual(message["source"], "cron")
            writer.close()

    async def test_a_plugin_names_only_the_usage_its_hermes_can_report(self):
        module = sys.modules[type(self.adapter).__module__]
        for hooks, agent, expected in ((False, False, []), (True, False, ["usage"]), (True, True, ["usage", "agent_usage"])):
            with patch.object(module, "_USAGE_HOOKS", hooks), patch.object(module, "_AGENT_USAGE", agent):
                reader, writer = await self.bridge()
                writer.write(line("hello", token=TOKEN))
                await writer.drain()
                hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
                self.assertEqual([c for c in hello["capabilities"] if "usage" in c], expected)
                writer.close()
                for _ in range(50):
                    if self.adapter._bridge is None:
                        break
                    await asyncio.sleep(0.02)

    async def test_usage_is_not_sent_by_a_plugin_whose_hermes_lacks_the_hooks(self):
        module = sys.modules[type(self.adapter).__module__]
        with patch.object(module, "_USAGE_HOOKS", False), patch.object(module, "_ADAPTERS", {self.adapter}):
            self.adapter._bridge_usage = True
            with patch.object(self.adapter, "_write") as write:
                module._usage(False, usage={"input_tokens": 1}, model="m")
                write.assert_not_called()


class UsageHooks(unittest.TestCase):
    """Which hooks the plugin registers, by the hooks Hermes lists."""

    def register(self, hooks, names_agents=True):
        module = sys.modules["enclos.adapter"]
        recorded = []
        ctx = types.SimpleNamespace(register_hook=lambda name, callback: recorded.append(name))
        listing = {}
        if hooks is not None:
            plugins = types.ModuleType("hermes_cli.plugins")
            plugins.VALID_HOOKS = set(hooks)
            listing = {"hermes_cli": types.ModuleType("hermes_cli"), "hermes_cli.plugins": plugins}
        constants = types.ModuleType("hermes_constants")
        if names_agents:
            constants.get_hermes_home = lambda: None
            constants.profile_name_for_home = lambda home: None
        listing["hermes_constants"] = constants
        with patch.dict(sys.modules, listing), patch.object(module, "_USAGE_HOOKS", False), \
                patch.object(module, "_AGENT_USAGE", False):
            if hooks is None:
                sys.modules["hermes_cli"] = None
            module._register_usage_hooks(ctx)
            self.agent_usage = module._AGENT_USAGE
            return recorded, module._USAGE_HOOKS

    def test_both_hooks_where_hermes_has_both(self):
        self.assertEqual(self.register({"post_api_request", "post_auxiliary_call", "pre_tool_call"}),
                         (["post_api_request", "post_auxiliary_call"], True))

    def test_the_agents_calls_alone_where_hermes_has_no_background_hook(self):
        self.assertEqual(self.register({"post_api_request"}), (["post_api_request"], True))

    def test_calls_outside_the_app_only_where_hermes_can_name_their_agent(self):
        self.register({"post_api_request"})
        self.assertTrue(self.agent_usage)
        self.register({"post_api_request"}, names_agents=False)
        self.assertFalse(self.agent_usage)

    def test_none_and_no_usage_where_hermes_lacks_the_hook_or_lists_none(self):
        # Hermes would take an unknown name with a warning: it is not tried.
        self.assertEqual(self.register({"post_auxiliary_call"}), ([], False))
        self.assertEqual(self.register(None), ([], False))


class StubBoard:
    """A kanban board that holds what the test says (held_tasks.Board's methods)."""

    def __init__(self):
        self.tasks = [{"task": "t_1", "title": "Write the report", "reason": "Which client?", "since": 1,
                       "revision": "e:2", "resume": held_tasks.RESUME}]
        self.resumed = []

    def read(self, profile):
        return list(self.tasks) if profile == "main" else []

    def resume(self, profile, ref, revision):
        if revision != "e:2":
            raise held_tasks.HeldTaskError("conflict", "The task changed since; it was not resumed.")
        self.resumed.append((profile, ref))
        self.tasks = []


class HeldTasksOverTheSocket(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.dir = tempfile.mkdtemp()
        self.path = os.path.join(self.dir, "app", "main.sock")
        self.board = StubBoard()
        with patch.object(held_tasks, "native", return_value=self.board):
            self.adapter = EnclosAdapter(PlatformConfig({"socket": self.path, "token": TOKEN}))
        self.assertTrue(await self.adapter.connect())

    async def asyncTearDown(self):
        await asyncio.wait_for(self.adapter.disconnect(), 5)

    async def connect(self, capabilities):
        reader, writer = await asyncio.open_unix_connection(self.path, limit=protocol.MAX_MESSAGE_BYTES + 1)
        writer.write(line("hello", token=TOKEN, capabilities=capabilities))
        await writer.drain()
        hello = json.loads(await asyncio.wait_for(reader.readline(), 5))
        self.assertIn("held_tasks", hello["capabilities"])
        return reader, writer

    async def next(self, reader):
        return json.loads(await asyncio.wait_for(reader.readline(), 5))

    async def test_one_list_after_the_hello_written_to_the_bridge_not_kept_in_the_outbox(self):
        reader, writer = await self.connect(["held_tasks"])
        self.assertEqual((await self.next(reader))["type"], "held_tasks")
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="hi"))
        await writer.drain()
        # Nothing changed on the board: the next line is the message's ack
        self.assertEqual((await self.next(reader))["type"], "ack")
        self.assertEqual(self.adapter._outbox.pending(), [])
        writer.close()

    def worker_tools(self):
        ctx = Mock()
        asks.register(ctx, [], lambda: "main", lambda: self.path, lambda: self.board)
        return {call.kwargs["name"]: call.kwargs["handler"] for call in ctx.register_tool.call_args_list}

    async def test_failed_readiness_unlink_refuses_workers_until_healthy_reconnect(self):
        self.board.current = True
        self.board.tasks[0][held_tasks.HOLD] = 2
        worker = self.worker_tools()
        answer = {"task": "t_1"}
        question = {**answer, "decision": "Proceed?", "blocked": "Waiting for a decision."}
        marker = self.path + ".held-ready"
        remove = drops._remove

        def fail_marker_unlink(path):
            if path == marker:
                raise PermissionError("could not unlink readiness file")
            return remove(path)

        reader, writer = await self.connect(["held_tasks"])
        self.addAsyncCleanup(writer.wait_closed)
        self.addCleanup(writer.close)
        self.assertEqual((await self.next(reader))["type"], "held_tasks")
        await self.acknowledged_in_order(reader, writer)
        asks._require_worker_ready(self.path)
        with patch.object(drops, "_remove", side_effect=fail_marker_unlink):
            with self.assertLogs("enclos.asks", "WARNING") as logged:
                writer.write_eof()
                self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
            self.assertIn("Could not remove held-task readiness file", logged.output[0])
            self.assertTrue(Path(marker).is_file())
            self.assertTrue(Path(self.path).is_socket())
            for name, args in (("enclos_ask_person", question), ("enclos_person_answered", answer)):
                self.assertIn(asks._STATUS_UNAVAILABLE, json.loads(worker[name](args))["error"])
            folder = Path(drops.folder(self.path, "asks"))
            self.assertEqual(list(folder.glob("*.json")), [])

            # The next healthy hello can reuse the file even while unlink fails.
            reader, writer = await self.connect(["held_tasks"])
            self.addAsyncCleanup(writer.wait_closed)
            self.addCleanup(writer.close)
            self.assertEqual((await self.next(reader))["type"], "held_tasks")
            await self.acknowledged_in_order(reader, writer)
            self.assertEqual(json.loads(worker["enclos_ask_person"](question))["submission_status"], "queued")
            self.assertEqual(json.loads(worker["enclos_person_answered"](answer))["status"], "answered")
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        self.assertFalse(Path(marker).exists())

    async def test_corrupt_submission_status_disables_held_tasks_across_hellos(self):
        folder = drops.folder(self.path, "asks")
        damaged = "a" * 32
        pending = "b" * 32
        self.board.tasks[0][held_tasks.HOLD] = 2
        drops.put(folder, {"op": "ask", "task": "t_1", "since": 1, "hold": 2,
                           "ask": {"decision": "Continue?", "blocked": "Waiting for a decision."},
                           "submission_id": pending, "status": "queued"}, asks.MAX_KEPT,
                  submission=pending)
        queued = Path(folder, pending + drops.SUBMISSION_SUFFIX)
        before = queued.read_bytes()
        status = Path(folder, damaged + ".status")
        status.write_bytes(b"not JSON")
        ctx = Mock()
        asks.register(ctx, [self.adapter], lambda: "main")
        handlers = {call.kwargs["name"]: call.kwargs["handler"] for call in ctx.register_tool.call_args_list}
        worker = self.worker_tools()

        for _ in range(2):
            reader, writer = await asyncio.open_unix_connection(self.path)
            self.addAsyncCleanup(writer.wait_closed)
            self.addCleanup(writer.close)
            with self.assertLogs("enclos.adapter", "WARNING") as logged:
                writer.write(line("hello", token=TOKEN, capabilities=sorted(asks.ATTACHMENT_CAPABILITIES)))
                await writer.drain()
                hello = await self.next(reader)
            self.assertEqual(hello["type"], "hello")
            self.assertTrue(asks.ATTACHMENT_CAPABILITIES.isdisjoint(hello["capabilities"]))
            self.assertIn("submission status could not be restored", logged.output[0])

            resume = line("held_task.resume", task="t_1", revision="e:2", person="alice@example.com", device="d-1")
            writer.write(resume)
            await writer.drain()
            answer = await self.next(reader)
            self.assertEqual((answer["type"], answer["code"], answer["of"]),
                             ("error", "unsupported", json.loads(resume)["id"]))
            await self.acknowledged_in_order(reader, writer)

            result = json.loads(handlers["enclos_ask_status"]({"submission_id": damaged}))
            self.assertEqual(result, {"error": "The local submission status store is unavailable."})
            for tools in (handlers, worker):
                refused = json.loads(tools["enclos_ask_person"](
                    {"task": "t_1", "decision": "Continue?", "blocked": "Waiting for a decision."}))
                self.assertIn("status store is unavailable", refused["error"])
            self.assertEqual(self.board.resumed, [])
            self.assertEqual(status.read_bytes(), b"not JSON")
            self.assertEqual(queued.read_bytes(), before)
            self.assertFalse(Path(folder, pending + ".status").exists())
            writer.write_eof()
            self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
            writer.close()

    async def test_hello_with_a_busy_submission_lock_disables_held_tasks_until_reconnect(self):
        manager = self.adapter._held
        folder = drops.folder(self.path, "asks")
        submission = "a" * 32
        identity = {"task": "t_1", "since": 1, "hold": 2, "submission_id": submission}
        self.board.current = True
        self.board.tasks[0][held_tasks.HOLD] = 2
        drops.put(folder, {**identity, "op": "ask", "status": "queued",
                           "ask": {"decision": "Continue?", "blocked": "Waiting for a decision."}},
                  asks.MAX_KEPT, submission=submission)
        pending = Path(folder, submission + drops.SUBMISSION_SUFFIX)
        status = Path(folder, submission + ".status")
        drops.write(str(status), {**identity, "status": "deferred"})
        pending_before, status_before = pending.read_bytes(), status.read_bytes()
        capabilities = sorted(asks.ATTACHMENT_CAPABILITIES | {"hold_snapshot_limits"})
        worker = self.worker_tools()
        question = {"task": "t_1", "decision": "Proceed?", "blocked": "Waiting for a decision."}

        reader, writer = await asyncio.open_unix_connection(self.path)
        self.addAsyncCleanup(writer.wait_closed)
        self.addCleanup(writer.close)
        async with manager.submission_lock:
            writer.write(line("hello", token=TOKEN, capabilities=capabilities))
            await writer.drain()
            hello = json.loads(await asyncio.wait_for(reader.readline(), 3))
            self.assertEqual(hello["type"], "hello")
            self.assertTrue(set(capabilities).isdisjoint(hello["capabilities"]))

        # Releasing the lock does not enable held tasks on this connection.
        await self.acknowledged_in_order(reader, writer)
        refused = json.loads(await asyncio.to_thread(worker["enclos_ask_person"], question))
        self.assertIn("status store is unavailable", refused["error"])
        refused = json.loads(await asyncio.to_thread(worker["enclos_person_answered"], {"task": "t_1"}))
        self.assertIn("status store is unavailable", refused["error"])
        self.assertEqual(list(Path(folder).glob("*.ask.json")), [pending])
        await asks.apply_kept(self.adapter)
        self.assertEqual(pending.read_bytes(), pending_before)
        self.assertEqual(status.read_bytes(), status_before)
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        writer.close()

        # A healthy hello reopens admission and the live watcher drains both
        # the preserved record and the worker's new submission.
        with patch.object(drops, "SECONDS", 0.01):
            reader, writer = await self.connect(capabilities)
            self.addAsyncCleanup(writer.wait_closed)
            self.addCleanup(writer.close)
            self.assertEqual((await self.next(reader))["type"], "held_tasks.snapshot")
            queued = json.loads(await asyncio.to_thread(worker["enclos_ask_person"], question))
            self.assertEqual((queued["status"], queued["submission_status"]), ("asked", "queued"))
            async with asyncio.timeout(5):
                while True:
                    result = json.loads(await asyncio.to_thread(
                        worker["enclos_ask_status"], {"submission_id": queued["submission_id"]}))
                    if result["status"] != "queued":
                        break
                    await asyncio.sleep(0.01)
            self.assertEqual(result["status"], "applied")
            self.assertEqual(json.loads(status.read_bytes())["status"], "applied")
            self.assertFalse(pending.exists())

    def hold_shared_readiness(self):
        """A worker's shared readiness check (`asks._require_worker_ready`),
        kept open across the hello: the moment it overlaps the gateway's
        exclusive open, made to last until the test closes it."""
        fd = os.open(self.path + ".held-ready", os.O_CREAT | os.O_RDONLY | os.O_NOFOLLOW, 0o600)
        marker = os.fdopen(fd, "rb")
        self.addCleanup(marker.close)
        fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        return marker

    def quick_readiness_retries(self):
        module = sys.modules[EnclosAdapter.__module__]
        for name, seconds in (("WORKER_READINESS_RETRY_SECONDS", 0.01),
                              ("WORKER_READINESS_MAX_RETRY_SECONDS", 0.02)):
            patcher = patch.object(module, name, seconds)
            patcher.start()
            self.addCleanup(patcher.stop)

    def assert_workers_refused(self, worker, error=asks._STATUS_UNAVAILABLE):
        """Worker ask and answer refused, and nothing more kept for the gateway."""
        folder = Path(drops.folder(self.path, "asks"))
        kept = sorted(folder.glob("*.json"))
        answer = {"task": "t_1"}
        question = {**answer, "decision": "Proceed?", "blocked": "Waiting for a decision."}
        for name, args in (("enclos_ask_person", question), ("enclos_person_answered", answer)):
            self.assertIn(error, json.loads(worker[name](args))["error"])
        self.assertEqual(sorted(folder.glob("*.json")), kept)

    def assert_workers_admitted(self, worker):
        answer = {"task": "t_1"}
        question = {**answer, "decision": "Proceed?", "blocked": "Waiting for a decision."}
        self.assertEqual(json.loads(worker["enclos_ask_person"](question))["submission_status"], "queued")
        self.assertEqual(json.loads(worker["enclos_person_answered"](answer))["status"], "answered")

    async def readiness_taken(self):
        async with asyncio.timeout(5):
            while self.adapter._worker_readiness is None:
                await asyncio.sleep(0.01)

    async def test_healthy_hello_takes_readiness_at_once(self):
        self.board.current = True
        self.board.tasks[0][held_tasks.HOLD] = 2
        worker = self.worker_tools()
        reader, writer = await self.connect(["held_tasks"])
        self.addAsyncCleanup(writer.wait_closed)
        self.addCleanup(writer.close)
        self.assertEqual((await self.next(reader))["type"], "held_tasks")
        await self.acknowledged_in_order(reader, writer)
        self.assertIsNotNone(self.adapter._worker_readiness)
        self.assertIsNone(self.adapter._worker_readiness_retry)
        self.assert_workers_admitted(worker)
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        self.assertIsNone(self.adapter._worker_readiness)
        self.assert_workers_refused(worker)

    async def test_worker_check_overlapping_the_readiness_open_recovers_on_the_same_connection(self):
        self.board.current = True
        self.board.tasks[0][held_tasks.HOLD] = 2
        self.quick_readiness_retries()
        worker = self.worker_tools()
        shared = self.hold_shared_readiness()

        with self.assertLogs("enclos.adapter", "INFO") as logged:
            reader, writer = await self.connect(["held_tasks"])
            self.addAsyncCleanup(writer.wait_closed)
            self.addCleanup(writer.close)
            self.assertEqual((await self.next(reader))["type"], "held_tasks")
            await self.acknowledged_in_order(reader, writer)
        self.assertTrue(any("readiness for board workers is busy" in entry for entry in logged.output))
        self.assertIsNone(self.adapter._worker_readiness)
        self.assertIsNotNone(self.adapter._worker_readiness_retry)
        # While readiness is uncertain, workers are refused and nothing is kept,
        # however many retries meet the same lock.
        self.assert_workers_refused(worker)
        await asyncio.sleep(0.1)
        self.assertIsNone(self.adapter._worker_readiness)
        self.assert_workers_refused(worker)

        shared.close()
        await self.readiness_taken()
        self.assertIsNone(self.adapter._worker_readiness_retry)
        self.assertIsNotNone(self.adapter._bridge)
        self.assert_workers_admitted(worker)
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        self.assertIsNone(self.adapter._worker_readiness)
        self.assertFalse(Path(self.path + ".held-ready").exists())

    async def test_listener_loss_while_readiness_is_held_off_keeps_workers_refused(self):
        self.board.current = True
        self.board.tasks[0][held_tasks.HOLD] = 2
        self.quick_readiness_retries()
        worker = self.worker_tools()
        marker = self.path + ".held-ready"
        shared = self.hold_shared_readiness()
        remove = drops._remove

        def fail_marker_unlink(path):
            if path == marker:
                raise PermissionError("could not unlink readiness file")
            return remove(path)

        reader, writer = await self.connect(["held_tasks"])
        self.addAsyncCleanup(writer.wait_closed)
        self.addCleanup(writer.close)
        self.assertEqual((await self.next(reader))["type"], "held_tasks")
        await self.acknowledged_in_order(reader, writer)
        retry = self.adapter._worker_readiness_retry
        self.assertIsNotNone(retry)
        with patch.object(drops, "_remove", side_effect=fail_marker_unlink):
            with self.assertLogs("enclos.asks", "WARNING") as logged:
                writer.write_eof()
                self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
            self.assertIn("Could not remove held-task readiness file", logged.output[0])
            await asyncio.wait({retry}, timeout=5)
            self.assertTrue(retry.cancelled())

            # The worker's check ends after the connection: nothing reopens readiness.
            shared.close()
            await asyncio.sleep(0.1)
            self.assertIsNone(self.adapter._worker_readiness)
            self.assertIsNone(self.adapter._worker_readiness_retry)
            self.assertTrue(Path(marker).is_file())
            self.assert_workers_refused(worker)

            # The next healthy hello takes readiness at once, reusing the file.
            reader, writer = await self.connect(["held_tasks"])
            self.addAsyncCleanup(writer.wait_closed)
            self.addCleanup(writer.close)
            self.assertEqual((await self.next(reader))["type"], "held_tasks")
            await self.acknowledged_in_order(reader, writer)
            self.assertIsNotNone(self.adapter._worker_readiness)
            self.assert_workers_admitted(worker)
        writer.write_eof()
        self.assertEqual(await asyncio.wait_for(reader.read(), 5), b"")
        self.assertFalse(Path(marker).exists())

    async def test_stop_while_readiness_is_held_off_opens_nothing_later(self):
        self.board.current = True
        self.board.tasks[0][held_tasks.HOLD] = 2
        self.quick_readiness_retries()
        worker = self.worker_tools()
        shared = self.hold_shared_readiness()
        reader, writer = await self.connect(["held_tasks"])
        self.addAsyncCleanup(writer.wait_closed)
        self.addCleanup(writer.close)
        self.assertEqual((await self.next(reader))["type"], "held_tasks")
        await self.acknowledged_in_order(reader, writer)
        retry = self.adapter._worker_readiness_retry
        self.assertIsNotNone(retry)
        await asyncio.wait_for(self.adapter.disconnect(), 5)
        await asyncio.wait({retry}, timeout=5)
        self.assertTrue(retry.cancelled())
        shared.close()
        await asyncio.sleep(0.1)
        self.assertIsNone(self.adapter._worker_readiness)
        self.assertFalse(Path(self.path + ".held-ready").exists())
        # With the socket gone too, workers meet the not-connected refusal.
        self.assert_workers_refused(worker, "not connected")

    async def test_unusable_readiness_file_is_not_retried_and_refuses_workers(self):
        self.board.current = True
        self.board.tasks[0][held_tasks.HOLD] = 2
        worker = self.worker_tools()
        os.mkdir(self.path + ".held-ready")
        with self.assertLogs("enclos.asks", "WARNING") as logged:
            reader, writer = await self.connect(["held_tasks"])
            self.addAsyncCleanup(writer.wait_closed)
            self.addCleanup(writer.close)
            self.assertEqual((await self.next(reader))["type"], "held_tasks")
            await self.acknowledged_in_order(reader, writer)
        self.assertIn("Could not record held-task availability", logged.output[0])
        self.assertIsNone(self.adapter._worker_readiness)
        self.assertIsNone(self.adapter._worker_readiness_retry)
        self.assert_workers_refused(worker)
        writer.close()

    async def acknowledged_in_order(self, reader, writer):
        """A message the adapter acknowledges, read back: every line the bridge
        sent before it was handled."""
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="hi"))
        await writer.drain()
        self.assertEqual((await self.next(reader))["type"], "ack")

    async def test_only_the_bridge_s_ack_of_a_list_shows_its_holds(self):
        reader, writer = await self.connect(["held_tasks"])
        listed = await self.next(reader)
        await self.acknowledged_in_order(reader, writer)
        self.assertIsNone(self.adapter._held._shown)
        writer.write(line("ack", of=listed["id"]))
        await writer.drain()
        await self.acknowledged_in_order(reader, writer)
        self.assertEqual(set(self.adapter._held._shown), {"t_1"})
        writer.close()

    async def test_a_list_unanswered_when_the_connection_ends_shows_nothing(self):
        reader, writer = await self.connect(["held_tasks"])
        listed = await self.next(reader)
        writer.close()
        for _ in range(500):
            if self.adapter._bridge is None:
                break
            await asyncio.sleep(0.01)
        self.assertIsNone(self.adapter._bridge)
        # An `ack` of it can no longer come; one made up for it shows nothing.
        self.adapter._held.acknowledged(listed["id"])
        self.assertIsNone(self.adapter._held._shown)

    async def test_a_bridge_without_the_capability_gets_no_list(self):
        reader, writer = await self.connect([])
        writer.write(line("message.in", conversation="c-1", person="alice@example.com", text="hi"))
        await writer.drain()
        self.assertEqual((await self.next(reader))["type"], "ack")
        writer.close()

    async def test_the_list_after_the_hello_then_a_resume_and_a_fresh_list(self):
        reader, writer = await self.connect(["held_tasks"])
        listed = await self.next(reader)
        self.assertEqual((listed["type"], [t["task"] for t in listed["tasks"]]), ("held_tasks", ["t_1"]))
        resume = line("held_task.resume", task="t_1", revision="e:2", person="alice@example.com", device="d-1")
        writer.write(resume)
        await writer.drain()
        resumed = await self.next(reader)
        self.assertEqual((resumed["type"], resumed["of"]), ("held_task.resumed", json.loads(resume)["id"]))
        self.assertEqual((await self.next(reader))["tasks"], [])
        self.assertEqual(self.board.resumed, [("main", "t_1")])
        writer.close()

    async def test_a_kanban_tick_from_another_thread_reads_the_board_again(self):
        reader, writer = await self.connect(["held_tasks"])
        await self.next(reader)
        self.board.tasks = []
        ticked = sys.modules[EnclosAdapter.__module__]._kanban_ticked
        await asyncio.to_thread(ticked, board="default", profile_name="default", outcome="idle")
        self.assertEqual((await self.next(reader))["tasks"], [])
        writer.close()


class Registration(unittest.TestCase):
    def registered(self, valid_hooks):
        plugins = types.ModuleType("hermes_cli.plugins")
        plugins.VALID_HOOKS = set(valid_hooks)
        package = types.ModuleType("hermes_cli")
        package.plugins = plugins
        ctx = Mock()
        module = sys.modules[EnclosAdapter.__module__]
        with patch.dict(sys.modules, {"hermes_cli": package, "hermes_cli.plugins": plugins}):
            module.register(ctx)
        return {c.args[0]: c.args[1] for c in ctx.register_hook.call_args_list}

    def test_the_dispatch_tick_hook_is_registered_only_when_hermes_knows_it(self):
        module = sys.modules[EnclosAdapter.__module__]
        hooks = self.registered({"on_kanban_dispatch_tick"})
        self.assertIs(hooks["on_kanban_dispatch_tick"], module._kanban_ticked)
        with self.assertLogs("enclos.adapter", "INFO"):
            self.assertNotIn("on_kanban_dispatch_tick", self.registered(set()))

    def writing_hooks(self, valid_hooks, board="board", profile="engineer"):
        """The `pre_llm_call` callbacks registered. `board` is "board", "no functions" (a
        `kanban_db` without `list_tasks` and `list_boards`) or "no module"; `profile` is what
        Hermes names the process's home, None when it is not a profile's."""
        plugins = types.ModuleType("hermes_cli.plugins")
        plugins.VALID_HOOKS = set(valid_hooks)
        package = types.ModuleType("hermes_cli")
        package.plugins = plugins
        modules = {"hermes_cli": package, "hermes_cli.plugins": plugins}
        if board != "no module":
            kanban_db = types.ModuleType("hermes_cli.kanban_db")
            if board == "board":
                kanban_db.list_tasks = kanban_db.list_boards = lambda *a, **k: []
            package.kanban_db = modules["hermes_cli.kanban_db"] = kanban_db
        constants = types.ModuleType("hermes_constants")
        constants.get_hermes_home = lambda: "/home/alice/.hermes/profiles/engineer"
        constants.profile_name_for_home = lambda home: profile
        modules["hermes_constants"] = constants
        ctx = Mock()
        module = sys.modules[EnclosAdapter.__module__]
        with patch.dict(sys.modules, modules):
            module.register(ctx)
        return [c.args[1] for c in ctx.register_hook.call_args_list if c.args[0] == "pre_llm_call"]

    def test_an_agent_with_a_board_is_told_how_the_app_draws_its_tasks(self):
        tasks = sys.modules[EnclosAdapter.__module__].tasks
        self.assertIn(tasks.writing_context, self.writing_hooks({"pre_llm_call"}))
        self.assertEqual(tasks.writing_context(session_id="s", is_first_turn=False),
                         {"context": tasks.WRITING_HINT})

    def test_the_hint_goes_only_where_tasks_are_on(self):
        tasks = sys.modules[EnclosAdapter.__module__].tasks
        for case in ({"board": "no functions"}, {"board": "no module"}, {"profile": None}):
            with self.subTest(**case), self.assertLogs("enclos.tasks", "INFO") as logs:
                self.assertNotIn(tasks.writing_context, self.writing_hooks({"pre_llm_call"}, **case))
            self.assertIn("Tasks are off", logs.output[0])
        self.assertNotIn(tasks.writing_context, self.writing_hooks(set()))


if __name__ == "__main__":
    unittest.main()
