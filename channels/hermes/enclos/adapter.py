"""The Hermes side of enclos's channel: a gateway platform adapter.

It listens on MOBILE_APP_SOCKET, a Unix socket in the sandbox home, for
enclos's bridge, which must open with a `hello` holding the agent's token
(MOBILE_APP_TOKEN). The token keeps the host's other programs out, and
nothing more: the agent can read it too (docs/protocol.md, the plugin
leg). Each conversation is a
Hermes chat, so a cron job created in one delivers back to it. What the
agent says is kept on disk until the bridge acknowledges it.

The bridge decides who may talk to the agent (docs/protocol.md), so every
person it names is accepted here: `register` sets the allow-all switch to
this channel's own variable, which `enclos runtime configure` turns on.
"""

import asyncio
import collections
import contextvars
import logging
import mimetypes
import os
import shutil
import socket
import uuid
from datetime import UTC, datetime
from typing import Any, Optional

from gateway.config import Platform, PlatformConfig
from gateway.platforms._shared import get_scoped_secret
from gateway.platforms.base import BasePlatformAdapter, SendResult
from gateway.platforms.event import MessageEvent, MessageType

from . import conversations
from . import incoming
from . import lines, protocol
from .outbox import Outbox
from . import approvals
from . import decisions
from . import drops
from . import asks
from . import held_tasks
from . import model, image_eligibility
from . import voice
from . import routines
from . import questions
from . import suggested_replies
from . import interrupts
from . import runtime_approvals
from . import slash_confirms
from . import tasks
from . import task_events

logger = logging.getLogger(__name__)

PLATFORM = "enclos"
HELLO_TIMEOUT_SECONDS = 10
# Leave room to send the reply before the bridge's 10-second hello deadline.
SUBMISSION_LOCK_TIMEOUT_SECONDS = 1.0
# A worker's readiness check holds a shared lock for an instant: the
# connection's exclusive lock is tried again after it, backing off to the cap.
WORKER_READINESS_RETRY_SECONDS = 0.05
WORKER_READINESS_MAX_RETRY_SECONDS = 1.0
_APPROVAL_SEND = contextvars.ContextVar("enclos_runtime_approval_send", default=False)
# The bridge sends a message again, with its id, until it has the ack: the
# ids of the last ones the runtime had, to drop one that comes again
SEEN_MESSAGES = 1024

# The connected adapters and their event loops, for the tool hooks, which
# Hermes calls from the agent's worker threads.
_ADAPTERS: "set[EnclosAdapter]" = set()


def _setting(config: Optional[PlatformConfig], key: str, env: str) -> str:
    extra = (getattr(config, "extra", None) or {}) if config else {}
    return str(extra.get(key) or get_scoped_secret(env, "") or "").strip()


def check_requirements() -> bool:
    return bool(_setting(None, "socket", "MOBILE_APP_SOCKET") and _setting(None, "token", "MOBILE_APP_TOKEN"))


def validate_config(config) -> bool:
    return bool(_setting(config, "socket", "MOBILE_APP_SOCKET") and _setting(config, "token", "MOBILE_APP_TOKEN"))


class FileAdmissionRefused(Exception):
    """The native ingress definitively did not admit this delivery."""


class EnclosAdapter(BasePlatformAdapter):
    # Defaults for an adapter that did not run `__init__` (enclos's tests build
    # it with EnclosAdapter.__new__): no kanban pings to tell apart, and a
    # bridge that does not take task events (ADR 0071).
    _pings: Optional["task_events.Recogniser"] = None
    _bridge_task_events = False
    _worker_readiness: Optional[int] = None
    _worker_readiness_retry: Optional[asyncio.Task] = None
    # By conversation: the session keys Hermes sent its runtime approvals with, so
    # that a bare approval word is refused while one of them blocks.
    _approval_sessions: Optional[dict[str, set[str]]] = None
    # By conversation: the spoken turn being answered there (its `message.in`'s id),
    # whose answer Hermes says and the channel sends as spoken (ADR 0085, proposed).
    _spoken: Optional[dict[str, str]] = None
    # By conversation: a spoken message that came while another turn ran there, whose
    # answer is said only once its own turn starts.
    _spoken_waiting: Optional[dict[str, str]] = None
    # By conversation: the turn Hermes runs there and its source, and the last spoken
    # turn whose answer was said, so that one Hermes did not say is told (`_say_final`).
    _turn_source: Optional[dict[str, Any]] = None
    _said: Optional[dict[str, str]] = None
    # The spoken turns stopped while their voice clip was transcribed.
    _unheard: Optional[set[str]] = None
    # The spoken turns whose voice clip Hermes is transcribing, by `message.in` id.
    _hearing: Optional[set[str]] = None
    # Once the channel stops, how long its writes may wait for the bridge to read them.
    STOP_DRAIN_SECONDS = 5.0
    # How long stopping waits for an incoming-files cleanup pass or a native
    # admission under way before it ends early, its teardown not done.
    STOP_JOIN_SECONDS = 5.0
    # The `disconnect` calls under way. While one is, no bridge is taken (`_on_connection`),
    # and `connect` waits (`_teardown_ended`) for `_stopped`, set once none is.
    _stops = 0
    _stopped: Optional[asyncio.Event] = None
    # Whether the channel serves: from `connect` until a stop passes the point where it
    # closes the bridge. A stop that ends before then restores what it stopped.
    _serving = False
    # The connections the listener handed over and their handlers still hold, a hello
    # still awaited among them: a stop closes them, as `Server.wait_closed` waits on each.
    _connections: frozenset = frozenset()
    # The server's bounded closing (`_close_server`) while it runs: every stop under way
    # waits for it. `_server_waiters` counts those stops.
    _server_closing: Optional[asyncio.Task] = None
    _server_waiters = 0
    # The start under way (`connect`), which every `connect` waits for before its own, and
    # the part of it that binds and starts the listener (`_binding`), past every stop that
    # began before it: a stop that begins then waits for it, then stops what it started.
    _starting: Optional[asyncio.Task] = None
    _binding: Optional[asyncio.Future] = None

    def __init__(self, config: PlatformConfig):
        super().__init__(config=config, platform=Platform(PLATFORM))
        self._path = _setting(config, "socket", "MOBILE_APP_SOCKET")
        self._token = _setting(config, "token", "MOBILE_APP_TOKEN")
        # enclos names each agent's socket `<agent>.sock`; the process's own
        # environment would name the gateway's first agent for every one
        self._agent = os.path.basename(self._path).removesuffix(".sock") or "default"
        self._outbox = Outbox(os.path.join(os.path.dirname(self._path), f"{os.path.basename(self._path)}.outbox"))
        self._server: Optional[asyncio.base_events.Server] = None
        self._bridge: Optional[asyncio.StreamWriter] = None
        # Whether the connected bridge takes `usage` (its hello says so).
        self._bridge_usage = False
        self._bridge_agent_usage = False
        self._lock = asyncio.Lock()
        # The bound on each write's wait for the bridge to read it (`_drain`), and
        # when those waits end: never while the channel runs; once it stops, at
        # `STOP_DRAIN_SECONDS` after `disconnect` began, a time on the loop's clock.
        self._drains: set[asyncio.Timeout] = set()
        self._drain_deadline: Optional[float] = None
        # By conversation: the title last sent to the bridge, and the pending look.
        self._titles: dict[str, str] = {}
        self._title_checks: dict[str, asyncio.Task] = {}
        # By conversation: the person's last message, and when it came, so a
        # file Hermes delivers after a reply (with no reply_to) answers it too.
        self._last_in: dict[str, tuple[str, float]] = {}
        self._suggested_replies: dict[str, suggested_replies.Pending] = {}
        # Whether a failure to read a session's title was logged at info already.
        self._title_failure_told = False
        self._seen: collections.OrderedDict[str, None] = collections.OrderedDict()
        # The files a person sends with a message, written beside the socket
        # (ADR 0076, proposed).
        self._incoming = incoming.Receiver(self._path, self._agent, capture_only=True)
        self._incoming_cleanup = None
        self._incoming_cleanup_pass = None
        # Work beside the connection (routine controls, deletions, the report
        # after a hello), kept so that none is collected early.
        self._routine_tasks: set[asyncio.Task] = set()
        self._conversation_home = conversations.capture_home()
        self._routines = routines.Manager(self._path)
        routines.observe_deliveries()
        self._routines.dispatch = self._dispatch_routine
        self._routines.runtime = self._routine_runtime
        self._model = model.Manager(self._agent)
        # What checks the bridge's signature of each runtime-approval decision
        # (ADR 0060): its public key comes from `runtime configure`, never this
        # socket, which the agent can speak on too.
        self._questions = questions.Manager(
            self._outbox, self._write, self.send,
            decisions=decisions.load(_setting(config, "bridge_key", "MOBILE_APP_BRIDGE_KEY"),
                                     os.environ.get("ENCLOS_SANDBOX", ""), self._agent),
            # Where Hermes reads who administers this platform's chats, as its own
            # button adapters pass it when they resolve a runtime approval.
            approval_extra=getattr(config, "extra", None))
        # By message id: a policy request's tool call waiting for the bridge.
        self._answers: dict[str, asyncio.Future] = {}
        self._interrupts = interrupts.Manager(self, self._interrupt_session_key,
            lifecycle=all(callable(getattr(BasePlatformAdapter, hook, None))
                          for hook in ("on_processing_start", "on_processing_complete")))
        # This agent's blocked tasks on Hermes's kanban board (ADR 0066): the
        # agent is the Hermes profile its socket names.
        self._held = asks.AttachmentManager(self._agent, self._write)
        # What the agent writes for the person on those tasks (ADR 0073),
        # kept beside its socket so a restart keeps it.
        self._held.files_marker = f"{self._path}.held-files"
        self._held.files_supported = False
        self._asks = asks.Asks(f"{self._path}.held-asks.json")
        self._held.asks = self._asks
        # What the agent is doing, and its tasks on Hermes's board (ADR 0068).
        self._reporter = tasks.Reporter(self._agent, self._write,
                                        tasks.hermes_board(self._conversation_home, PLATFORM))
        # Hermes's kanban pings, told from the agent's messages (ADR 0071);
        # None when this Hermes has no board to read, and they stay messages.
        self._pings = task_events.hermes(PLATFORM)
        # Whether the connected bridge takes `kind: task_event` (its hello says so).
        self._bridge_task_events = False

    async def connect(self, *, is_reconnect: bool = False) -> bool:
        """Listens for the bridge. Starts run one at a time: a `connect` waits for the one
        under way, then finds the channel serving and keeps its listener, or starts one
        where a stop closed it meanwhile. A start runs as a task of its own, so a caller
        cancelled does not cut it off half bound: the channel then serves, and the next
        `disconnect` stops it."""
        if not (self._path and self._token):
            logger.warning("[%s] MOBILE_APP_SOCKET or MOBILE_APP_TOKEN not set", self.name)
            return False
        # No await between finding no start under way and recording this one.
        while (starting := self._starting) is not None and not starting.done():
            await asyncio.wait({starting})
        starting = self._starting = asyncio.create_task(self._start())
        starting.add_done_callback(self._start_ended)
        return await asyncio.shield(starting)

    def _start_ended(self, starting: asyncio.Task) -> None:
        if self._starting is starting:
            self._starting = None

    async def _start(self) -> bool:
        await self._teardown_ended()
        if self._serving and self._server is not None:
            # A stop that ended before it closed the bridge restored the channel, its
            # listener, socket and bridge included (`disconnect`), or a start just before
            # this one started it: it goes on serving them. Binding again would remove the
            # socket that listener serves and leave it open.
            logger.info("[%s] Already listening for the bridge", self.name)
            return True
        # No stop is under way, and none awaits between that check and this: a stop that
        # begins from here waits for the listener to be bound and started (`_binding`),
        # then closes it, rather than find no server and remove the socket it is bound to.
        binding = self._binding = asyncio.get_running_loop().create_future()
        try:
            return await self._listen()
        finally:
            binding.set_result(None)
            if self._binding is binding:
                self._binding = None

    async def _listen(self) -> bool:
        try:
            os.makedirs(os.path.dirname(self._path), mode=0o700, exist_ok=True)
            if os.path.exists(self._path):
                os.unlink(self._path)
            asks.clear_worker_readiness(self._path)
            # Bound and made the user's alone before it listens, so no
            # connection gets in under the mode the process's umask gives
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            try:
                listener.bind(self._path)
                os.chmod(self._path, 0o600)
            except OSError:
                listener.close()
                raise
            # A line as long as the protocol allows, not asyncio's 64 KiB.
            self._server = await asyncio.start_unix_server(
                self._on_connection, sock=listener, limit=lines.LIMIT)
        except OSError as e:
            logger.error("[%s] Cannot listen on %s: %s", self.name, self._path, e)
            return False
        if not self._stops:
            # The bound a past stop left. One under way, which waits for this start, keeps its own.
            self._drain_deadline = None
        self._incoming_cleanup = asyncio.create_task(self._expire_incoming())
        self._mark_connected()
        self._loop = asyncio.get_running_loop()
        self._serving = True
        _ADAPTERS.add(self)
        self._reporter.start()
        # Hermes's approval words in every language it has: their catalogs load once,
        # in a thread, rather than on the loop when the first short message comes.
        warm = asyncio.create_task(asyncio.to_thread(runtime_approvals.approval_words))
        self._routine_tasks.add(warm)
        warm.add_done_callback(self._routine_tasks.discard)
        self._wire_plugin_handlers(None)
        logger.info("[%s] Listening for the bridge", self.name)
        return True

    async def _teardown_ended(self) -> None:
        """Waits until no stop is under way and no server closing a stop began still
        runs, one every stop gave up included. Until then a stop owns the socket path,
        which it removes, and the connections the listener handed over, which it cuts
        off: a listener bound before would lose both to it. This waits no longer than
        those stops, whose waits on the bridge and the server are bounded
        (`STOP_DRAIN_SECONDS`, `STOP_JOIN_SECONDS`)."""
        while True:
            closing = self._server_closing
            if self._stops:
                await self._stopped.wait()
            elif closing is not None and not closing.done():
                await asyncio.wait({closing})
            else:
                return

    async def _expire_incoming(self):
        while True:
            try:
                # A pass a stop gave up waiting for is still running: restarted after that
                # stop, this waits for it rather than start a second beside it.
                if self._incoming_cleanup_pass is None or self._incoming_cleanup_pass.done():
                    self._incoming_cleanup_pass = asyncio.create_task(asyncio.to_thread(self._expiry_pass))
                await asyncio.shield(self._incoming_cleanup_pass)
            except Exception:
                logger.exception("Incoming expiry pass failed")
            await asyncio.sleep(60)

    def _expiry_pass(self) -> None:
        """One pass of the channel's periodic expiry, which runs while it
        listens, a bridge connected or not: expired incoming files, then the
        staged copies of held questions past their bound (`asks.sweep_staged`),
        which the kept-asks watcher, running only while a bridge is
        connected, may never reach. The sweep never fails the pass: a stop
        joins it (`_stop`)."""
        try:
            self._incoming.cleanup()
        finally:
            if getattr(self, "_asks", None) is not None:
                try:
                    asks.sweep_staged(self)
                except Exception:
                    logger.warning("[%s] Staged held-question files could not be swept", self.name, exc_info=True)

    async def disconnect(self) -> None:
        # A bridge that stops reading would hold every write, each waiting on the
        # lock the stalled one holds, and so the channel's stopping: from here, a
        # write waits for the bridge to read it until STOP_DRAIN_SECONDS from now
        # at most, those already waiting included. What the outbox keeps is
        # written again at the next connection; nothing is decided again.
        if self._drain_deadline is None:
            self._drain_deadline = asyncio.get_running_loop().time() + self.STOP_DRAIN_SECONDS
            for bound in tuple(self._drains):
                bound.reschedule(self._drain_deadline)
        if not self._stops:
            self._stopped = asyncio.Event()
        self._stops += 1
        try:
            # A start binding the listener (`_binding`) is let finish, so that this stop
            # closes what it starts. A start not yet binding waits for this stop instead
            # (`_teardown_ended`), as does any `connect` from here: neither waits on the other.
            while (binding := self._binding) is not None and not binding.done():
                await asyncio.wait({binding})
            await self._stop()
        except BaseException:
            # A stop cancelled, or ended early (a join below timed out, a step
            # raised), before it closed the bridge leaves the bridge connected and
            # the channel listening: its writes then wait for the bridge as while it
            # runs, not up to a deadline that would give each up at its first wait,
            # and what the stop had stopped is restarted (`_resume`). The next
            # `disconnect` sets a new deadline. Another stop still under way keeps
            # the deadline and goes on stopping.
            if self._stops == 1:
                self._lift_drain_bound()
                self._resume()
            raise
        finally:
            self._stops -= 1
            if not self._stops:
                self._stopped.set()

    def _resume(self) -> None:
        """The last stop under way ended before it closed the bridge (`_serving` still
        holds): the channel goes on serving it as before that stop, the plugin hooks'
        routing to this adapter (`_ADAPTERS`), the board reporter's watch and the
        incoming-files expiry restarted. After a stop that closed the bridge, nothing."""
        if not self._serving:
            return
        _ADAPTERS.add(self)
        self._reporter.start()
        if self._incoming_cleanup is None:
            self._incoming_cleanup = asyncio.create_task(self._expire_incoming())

    def _lift_drain_bound(self) -> None:
        self._drain_deadline = None
        for bound in tuple(self._drains):
            # One already expired has cancelled its write, which gives it up.
            if not bound.expired():
                bound.reschedule(None)

    async def _stop(self) -> None:
        # Two parts. Up to the questions channel's close, a stop that ends early
        # (cancelled at an await, a join timed out, a step raised) has not stopped the
        # channel: the bridge, the listening socket and the watchers of cards `close` had
        # not reached stay, cards it reached stay closed, and `disconnect` restarts what
        # was stopped (`_resume`). Past that close the stop completes its teardown: nothing
        # awaits until the bridge is closed (the held tasks' close awaits nothing), and a
        # stop cancelled while the server closes still forgets it and removes the socket.
        if self._incoming_cleanup is not None:
            self._incoming_cleanup.cancel()
            await asyncio.gather(self._incoming_cleanup, return_exceptions=True)
            self._incoming_cleanup = None
        if self._incoming_cleanup_pass is not None:
            # Cancellation of to_thread does not join its worker. Keep ownership
            # on timeout and fail before lifecycle teardown; a caller may retry.
            await asyncio.wait_for(asyncio.shield(self._incoming_cleanup_pass), self.STOP_JOIN_SECONDS)
            self._incoming_cleanup_pass = None
        admissions = tuple(getattr(self, "_native_admissions", ()))
        if admissions:
            # Join actual capture/admission, even if its original waiter was
            # cancelled. Timeout preserves ownership and defers resource teardown.
            await asyncio.wait_for(
                asyncio.shield(asyncio.gather(*admissions)), self.STOP_JOIN_SECONDS)
        _ADAPTERS.discard(self)
        await self._reporter.stop()
        await self._questions.close()
        # No return from here: a stop that ends early no longer restores anything.
        self._serving = False
        self._interrupts.close()
        await self._held.close()
        self._mark_disconnected()
        if self._bridge:
            self._clear_worker_readiness()
            self._bridge.close()
            self._bridge = None
            self._bridge_usage = False
            self._bridge_agent_usage = False
            self._bridge_task_events = False
        # A connection still waiting for its hello would hold `wait_closed` until its
        # timeout, and one past it is refused while a stop is under way (`_on_connection`):
        # each is closed now.
        for writer in self._connections:
            writer.close()
        # The server's bounded closing runs once, as a task of its own: a stop that enters
        # while another waits for it, the server already forgotten, waits for that same
        # closing rather than return before it ends. Cancelling one stop does not cut it
        # off for another still waiting; once every stop waiting for it is cancelled, it is
        # given up, as a cancelled stop gave up its own wait before. A stop that enters
        # while a closing given up still unwinds lets it end without joining it: its
        # cancellation is not that stop's.
        server, self._server = self._server, None
        try:
            if server:
                server.close()
                self._server_closing = asyncio.create_task(self._close_server(server))
                self._server_closing.add_done_callback(self._server_closed)
            closing = self._server_closing
            if closing is not None and closing.cancelling():
                await asyncio.wait({closing})
            elif closing is not None:
                self._server_waiters += 1
                try:
                    await asyncio.shield(closing)
                finally:
                    self._server_waiters -= 1
                    if not self._server_waiters and not closing.done():
                        closing.cancel()
        finally:
            if self._path and os.path.exists(self._path):
                os.unlink(self._path)

    def _server_closed(self, closing: asyncio.Task) -> None:
        if self._server_closing is closing:
            self._server_closing = None

    async def _close_server(self, server: asyncio.base_events.Server) -> None:
        """Waits for `server`, closed, to end: at most `STOP_JOIN_SECONDS`, then cuts its
        connections off and waits that long again at most."""
        try:
            # It waits for every connection to end, the bridge's included, whose
            # close waits for the bridge to read what is left: bounded, as writes are,
            # and the wait after cutting them off too.
            await asyncio.wait_for(server.wait_closed(), self.STOP_JOIN_SECONDS)
        except TimeoutError:
            logger.warning("[%s] A connection did not end as the channel stopped; it was cut off",
                           self.name)
            for writer in self._connections:
                writer.transport.abort()
            # A connection whose handler has ended while its close still waits for
            # a peer that stopped reading is no longer among those: the server's own
            # sweep (Python 3.13 on) reaches it. Where something still holds the
            # server, the stop does not wait for it past a second bound.
            abort_clients = getattr(server, "abort_clients", None)
            if callable(abort_clients):
                abort_clients()
            try:
                await asyncio.wait_for(server.wait_closed(), self.STOP_JOIN_SECONDS)
            except TimeoutError:
                logger.error("[%s] A connection still had not ended once cut off; the channel stopped "
                             "without waiting for it", self.name)

    async def _on_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # Kept while its handler runs, for a stop to close (`_stop`).
        self._connections = self._connections | {writer}
        try:
            await self._serve(reader, writer)
        finally:
            self._connections = self._connections - {writer}

    def _clear_worker_readiness(self) -> None:
        retry, self._worker_readiness_retry = self._worker_readiness_retry, None
        if retry is not None:
            retry.cancel()
        fd, self._worker_readiness = self._worker_readiness, None
        asks.clear_worker_readiness(self._path, fd)

    def _open_worker_readiness(self, writer: asyncio.StreamWriter) -> None:
        """Takes the lock board workers check before they submit. When a
        worker's momentary check holds it off, it is tried again while this
        connection holds the slot; workers are refused meanwhile."""
        try:
            self._worker_readiness = asks.open_worker_readiness(self._path)
        except BlockingIOError:
            logger.info("[%s] Held-task readiness for board workers is busy; trying again", self.name)
            retry = asyncio.create_task(self._retry_worker_readiness(writer))
            self._worker_readiness_retry = retry
            self._routine_tasks.add(retry)
            retry.add_done_callback(self._routine_tasks.discard)

    async def _retry_worker_readiness(self, writer: asyncio.StreamWriter) -> None:
        delay = WORKER_READINESS_RETRY_SECONDS
        while True:
            await asyncio.sleep(delay)
            # A connection that ended, or a clear, cancels this; checked again
            # so nothing is opened for a connection that no longer holds the slot.
            if self._bridge is not writer or self._worker_readiness_retry is not asyncio.current_task():
                return
            try:
                fd = asks.open_worker_readiness(self._path)
            except BlockingIOError:
                delay = min(delay * 2, WORKER_READINESS_MAX_RETRY_SECONDS)
                continue
            self._worker_readiness_retry = None
            self._worker_readiness = fd
            return

    def _accepts_bridge(self) -> bool:
        """Whether a connection may become the bridge: none holds the slot, the channel
        serves (`connect`, not yet stopped) and no stop is under way."""
        return self._bridge is None and self._serving and not self._stops

    async def _serve(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not self._accepts_bridge():
            writer.close()  # one bridge at a time, and none while the channel stops
            return
        try:
            first = await asyncio.wait_for(reader.readline(), HELLO_TIMEOUT_SECONDS)
            hello = protocol.decode_from_bridge(first)
        except (asyncio.TimeoutError, protocol.DecodeError, ConnectionError, ValueError, RecursionError):
            # ValueError: a first line over the limit; RecursionError: one
            # nested too deep. Either way, said by whoever, without the token
            writer.close()
            return
        if hello["type"] != "hello" or not protocol.token_matches(hello.get("token"), self._token):
            logger.warning("[%s] A connection without the agent's token was closed", self.name)
            writer.close()
            return
        # Checked again once the hello is in: two connections may both have
        # passed the first check while waiting for theirs, and a stop may have
        # begun meanwhile, one that has closed the bridge already among them,
        # which waits for this connection to end. Nothing awaits between this
        # check and taking the slot, so only one takes it, and none while a stop
        # is under way or has stopped the channel: such a bridge connects again
        # once the channel serves.
        if not self._accepts_bridge():
            writer.close()
            return
        self._bridge = writer
        bridge_capabilities = set(hello.get("capabilities", []))
        logger.info("[%s] Bridge connected", self.name)
        self._adopt_home(hello.get("home"))
        self._questions.bridge_supports = "questions" in hello.get("capabilities", [])
        self._questions.bridge_runtime_supports = "runtime_approvals" in hello.get("capabilities", [])
        self._held.decision_snapshots = "held_task_decisions" in hello.get("capabilities", [])
        self._held.snapshot_limits = "hold_snapshot_limits" in hello.get("capabilities", [])
        self._reporter.bridge = frozenset(hello.get("capabilities", []))
        # An older bridge would answer each `usage` as an unknown type.
        self._bridge_usage = "usage" in hello.get("capabilities", [])
        self._bridge_agent_usage = "agent_usage" in hello.get("capabilities", [])
        self._bridge_task_events = "task_events" in hello.get("capabilities", [])
        ahead = lines.Ahead(reader, lambda of: self._write(protocol.pong(of)))
        try:
            # Recover uncertain submissions before advertising or reporting
            # held tasks. A busy lock or failed restore disables that feature for this
            # connection while the rest of the bridge can serve.
            status_available = True
            if isinstance(self._held, asks.AttachmentManager):
                try:
                    async with asyncio.timeout(SUBMISSION_LOCK_TIMEOUT_SECONDS):
                        await self._held.submission_lock.acquire()
                except TimeoutError:
                    status_available = False
                    logger.warning("[%s] Held tasks are unavailable: timed out waiting for the submission lock",
                                   self.name)
                else:
                    try:
                        await asyncio.to_thread(self._held.restore_submissions, self._path)
                    except OSError:
                        status_available = False
                        logger.warning("[%s] Held tasks are unavailable: submission status could not be restored",
                                       self.name, exc_info=True)
                    finally:
                        self._held.submission_lock.release()
                self._held.status_available = status_available
            self._held.bridge_supports = status_available and "held_tasks" in bridge_capabilities
            listed = _hermes_commands()
            capabilities = ["commands"] if listed else []
            if _USAGE_HOOKS:
                capabilities.append("usage")
                if _AGENT_USAGE:
                    capabilities.append("agent_usage")
            if conversations.available(self):
                capabilities.append("conversation_delete")
            if self._routines.available:
                capabilities.append("routines")
            if self._model.available:
                capabilities.append("model")
            if self._questions.available:
                capabilities.append("questions")
            if self._questions.approvals_available:
                capabilities.append("runtime_approvals")
            if self._interrupts.available:
                capabilities.append("abort")
            if status_available and self._held.native:
                capabilities.append("held_tasks")
                if self._held.decision_snapshots:
                    capabilities.append("held_task_decisions")
                    if asks.ATTACHMENT_CAPABILITIES <= bridge_capabilities:
                        capabilities.extend(("hold_episodes", asks.ATTACHMENT_CAPABILITY))
                        self._held.files_supported = self._asks.episodes = True
                    if self._held.snapshot_limits:
                        capabilities.append("hold_snapshot_limits")
            if self._pings is not None:
                capabilities.append("task_events")
            capabilities.extend(self._reporter.capabilities)
            if self._files_available():
                capabilities.append("incoming_files")
                if await asyncio.to_thread(self._images_available):
                    capabilities.append("incoming_images")
            # A spoken turn is heard and answered by Hermes's own speech: named to a
            # bridge that sends one, while Hermes has both set up (ADR 0085, proposed).
            if "voice" in hello.get("capabilities", []) and await asyncio.to_thread(voice.available, self):
                capabilities.append("voice")
            if "ping" in bridge_capabilities:
                capabilities.append("ping")
            hello_sent = await self._write(protocol.hello("hermes", self._agent, tuple(capabilities)))
            async with ahead.meanwhile():
                if listed:
                    await self._write(protocol.commands(listed))
                for message in self._questions.prepare_replay():
                    if not self._questions.can_deliver(message):
                        continue
                    reason = protocol.unsendable(message)
                    if reason:
                        # Sent again after every hello, it would be refused every time
                        logger.warning("[%s] Outbox: %s cannot be sent (%s); it was set aside",
                                       self.name, message.get("id"), reason)
                        self._outbox.set_aside(str(message.get("id")))
                        continue
                    await self._write(protocol.for_bridge(message, self._bridge_task_events))
                await self._questions.fallback_cards()
                # The replay may have set records aside, which frees room as an ack does: an
                # update the replay's own retry found no room for is saved and written now,
                # then a runtime approval's notice its send saved nothing of (an outbox full)
                # goes, beside the connection. Each is saved once (`outbox_freed`).
                await self._questions.outbox_freed()
            # The board is read beside the connection, so the bridge's
            # messages are read meanwhile.
            report = asyncio.create_task(self._reporter.connected())
            self._routine_tasks.add(report)
            report.add_done_callback(self._routine_tasks.discard)
            # The agent's held tasks, the whole list now when the bridge takes
            # them, then on changes.
            self._held.start()
            # What the agent's turns kept where this connection is not (a
            # task's worker process): policy requests and asks on held tasks,
            # at once and then every few seconds.
            sent_requests: set[str] = set()

            async def send_requests(adapter):
                await approvals.send_kept(adapter, writer, sent_requests)

            kept = asyncio.create_task(drops.watch(self, writer, (send_requests, asks.apply_kept)))
            self._routine_tasks.add(kept)
            kept.add_done_callback(self._routine_tasks.discard)
            if hello_sent and self._bridge is writer and self._held.bridge_supports and "held_tasks" in capabilities:
                self._open_worker_readiness(writer)
            while True:
                try:
                    line = await ahead.next()
                except lines.TooLong as e:
                    # Said at once, naming it when its first bytes do, then
                    # the end: no message of the bridge's is this long, so
                    # the connection is not one to go on with
                    # (`docs/protocol.md`, Messages)
                    logger.warning("[%s] The bridge sent a line over 1 MiB; the connection was closed", self.name)
                    await self._write(protocol.error("bad_message", str(e), e.message_id))
                    break
                if not line:
                    break
                async with ahead.meanwhile():
                    goes_on = await self._on_line(line, sent_requests)
                if not goes_on:
                    break
        except ConnectionError:
            pass
        except Exception:
            # The runtime did not take a message: the bridge, not acknowledged,
            # sends it again on its next connection
            logger.exception("[%s] A message could not be handed to the runtime; the connection was closed",
                             self.name)
        finally:
            # Only the connection that holds the slot gives it back
            if self._bridge is writer:
                self._clear_worker_readiness()
                # A message whose bytes did not all come: the bridge sends it again
                self._incoming.drop()
                self._held.stop()
                self._held.bridge_supports = False
                if isinstance(self._held, asks.AttachmentManager):
                    self._held.files_supported = self._asks.episodes = False
                self._bridge = None
                self._bridge_usage = False
                self._bridge_agent_usage = False
                self._bridge_task_events = False
            writer.close()
            logger.info("[%s] Bridge disconnected", self.name)

    def _adopt_home(self, home: Optional[str]) -> None:
        """Makes the agent's Home conversation, which the bridge names, this
        platform's home channel (ADR 0044): in the running gateway, where its
        notices and `send_message` look, in the environment, where cron looks
        first, and in Hermes's config, as /sethome would, so it holds after a
        restart. What a /sethome set before is replaced."""
        if not home:
            return
        self._routines.home_channel = home
        os.environ["MOBILE_APP_HOME_CHANNEL"] = home
        try:
            from gateway.config import HomeChannel, persist_home_channel
            channel = HomeChannel(platform=self.platform, chat_id=home, name="Home")
            config = getattr(getattr(self, "gateway_runner", None), "config", None)
            if config is not None:
                current = config.platforms.setdefault(self.platform, PlatformConfig(enabled=True))
                stale = getattr(current.home_channel, "chat_id", None) != home
                current.home_channel = channel
                if stale:
                    persist_home_channel(channel)
            if self.config is not None:
                self.config.home_channel = channel
        except Exception:
            # Hermes internals, not a plugin API: when a release moves them,
            # Hermes asks for /sethome again, and this line says why.
            logger.info("[%s] Cannot set Home as the home channel", self.name, exc_info=True)

    async def _write(self, message: dict[str, Any]) -> bool:
        writer = self._bridge
        if writer is None:
            return False
        async with self._lock:
            try:
                writer.write(protocol.encode_line(message))
                return await self._drain(writer, message)
            except ConnectionError:
                return False

    async def _drain(self, writer: asyncio.StreamWriter, message: dict[str, Any]) -> bool:
        """Waits for the bridge to read what `_write` wrote: as long as it takes while
        the channel runs, and once it stops, until `_drain_deadline` at most. A wait
        that reaches it is given up, and False says so: the message is not known to
        have reached the bridge. One the outbox keeps is written again at the next
        connection. The deadline is a time on the loop's clock (`loop.time()`), not a
        delay: a write begun after the channel stopped keeps the deadline stopping set,
        and one begun past it is given up at its first wait."""
        bound = None
        try:
            async with asyncio.timeout_at(self._drain_deadline) as bound:
                # `disconnect` reschedules the waits under way to the same loop time
                # (`Timeout.reschedule` takes one too); none awaits before this.
                self._drains.add(bound)
                try:
                    await writer.drain()
                finally:
                    self._drains.discard(bound)
            return True
        except TimeoutError:
            if bound is None or not bound.expired():
                raise
            logger.warning("[%s] The bridge did not read %s %s before the channel stopped; the write was given up",
                           self.name, message.get("type"), message.get("id"))
            return False

    async def _on_line(self, line: bytes, sent_requests: set[str] | None = None) -> bool:
        """Acts on one line; False when the connection is to end."""
        try:
            message = protocol.decode_from_bridge(line)
        except protocol.DecodeError as e:
            await self._write(protocol.error(e.code, str(e), e.message_id))
            # A line unread, a bad part or any other, drops the message with files whole
            dropped = self._incoming.drop()
            if dropped is not None:
                await self._write(protocol.error("bad_message", "a line could not be read during its files", dropped))
            # A version this plugin does not speak ends the connection
            # (docs/protocol.md, Errors); any other bad message does not
            return e.code != "version"
        kind = message["type"]
        if kind in ("ack", "error") and sent_requests and message.get("of") in sent_requests:
            await asyncio.to_thread(approvals.answer_kept, self._path, message)
            sent_requests.discard(message["of"])
        if kind == "ack":
            if isinstance(self._held, asks.AttachmentManager):
                self._held.file_reply(message["of"])
            freed = self._outbox.acknowledge(message["of"])
            self._questions.acknowledge(message["of"])
            approvals.answered(self._answers, message)
            self._reporter.acknowledged(message["of"])
            # A held tasks' list the bridge stored: its holds are shown.
            self._held.acknowledged(message["of"])
            if freed:
                # Room in the outbox: what it could not take goes now, on this connection,
                # not at the next one.
                await self._questions.outbox_freed()
        elif kind == "policy.context":
            approvals.save_context(self._path, message["text"])
            await self._write(protocol.ack(message["id"]))
        elif kind == "message.in":
            if message.get("files") and message["id"] not in self._seen:
                # Given to the runtime once its files' last byte came
                try:
                    self._incoming.begin(message)
                except incoming.Refused as e:
                    await self._write(protocol.error(e.code, str(e), e.message_id))
            else:
                await self._on_message(message)
        elif kind == "message.part":
            try:
                received = self._incoming.part(message)
            except incoming.Refused as e:
                await self._write(protocol.error(e.code, str(e), e.message_id))
                return True
            if received is not None and received[0].get("spoken") is True:
                self._hear(received[0], received[1][0])
            elif received is not None:
                await self._on_message(received[0], received[1:])
        elif kind == "turn.abort":
            try:
                if message.get("of") in (self._hearing or ()):
                    # Its voice clip is still being transcribed: no turn exists to
                    # stop yet, so none is started once the words are known.
                    _stopped_while_heard(self, message["of"])
                else:
                    await self._interrupts.abort(message)
                await self._write(protocol.ack(message["id"]))
            except protocol.DecodeError as e:
                await self._write(protocol.error(e.code, str(e), message["id"]))
        elif kind == "conversation.delete":
            task = asyncio.create_task(conversations.handle(self, message))
            self._routine_tasks.add(task)
            task.add_done_callback(self._routine_tasks.discard)
        elif kind == "conversation.rename":
            await self._rename(message["conversation"], message["title"])
        elif kind == "question.answer":
            await self._questions.answer(message)
        elif kind == "question.sync":
            await self._questions.sync(message["questions"])
            await self._write(protocol.ack(message["id"]))
        elif kind == "routine.request":
            # A routine control can wait on Hermes's cron lock, its model
            # catalogue or its scheduler: it runs beside the connection, so
            # the person's messages and the bridge's acks are read meanwhile.
            task = asyncio.create_task(self._routine(message))
            self._routine_tasks.add(task)
            task.add_done_callback(self._routine_tasks.discard)
        elif kind == "model.request":
            # Hermes's inventory and model check can take a while: beside
            # the connection, as a routine control.
            task = asyncio.create_task(self._model_request(message))
            self._routine_tasks.add(task)
            task.add_done_callback(self._routine_tasks.discard)
        elif kind == "held_task.resume":
            # Hermes's unblock waits on the board's write lock: it runs
            # beside the connection, as a routine control does.
            self._held.track(asyncio.create_task(self._held.resume(message)))
        elif kind == "task.get":
            # A read of every board: beside the connection too.
            task = asyncio.create_task(self._reporter.detail(message))
            self._routine_tasks.add(task)
            task.add_done_callback(self._routine_tasks.discard)
        elif kind == "error":
            approvals.answered(self._answers, message)
            # A task it refused is sent again at the board's next reading.
            self._reporter.refused(message.get("of"))
            logger.warning("[%s] The bridge reported %s: %s", self.name, message["code"], message["message"])
            if isinstance(self._held, asks.AttachmentManager):
                self._held.file_reply(message.get("of"), message["message"])
            # A question or runtime approval the bridge refused would wait unseen: a
            # question goes as text, an approval is denied or sent as text.
            await self._questions.refused(message.get("of"), message.get("code"))
            self._held.refused(message.get("of"), message.get("code"))
            of = message.get("of")
            if message["code"] == "bad_message" and of and self._outbox.set_aside(of):
                # The bridge cannot read it: sent again, it would be refused again
                logger.warning("[%s] Outbox: %s was refused by the bridge; it was set aside", self.name, of)
                # Set aside, it frees room as an ack does: what the outbox could not
                # take goes now, on this connection.
                await self._questions.outbox_freed()
        else:
            await self._write(protocol.error("bad_message", "hello comes once", message["id"]))
        return True

    async def _routine(self, message: dict[str, Any]) -> None:
        """Answers one routine control; the manager serializes them."""
        try:
            result = await asyncio.to_thread(self._routines.handle, message)
            await self._write(protocol._message("routine.response", of=message["id"], **result))
        except routines.RoutineError as error:
            await self._write(protocol.error(error.code, str(error), message["id"]))
        except Exception:
            logger.warning("[%s] A routine control could not answer", self.name, exc_info=True)
            await self._write(protocol.error(
                "unknown", "The operation's outcome is unknown. Refresh before trying again.", message["id"]))

    async def _model_request(self, message: dict[str, Any]) -> None:
        """Answers one request about the agent's model (`model.request`)."""
        try:
            result = await asyncio.to_thread(self._model.handle, message)
            sent = await self._write(protocol._message("model.response", of=message["id"], **result))
            if not sent and result.get("result") == "set":
                # The change is saved; only its confirmation is lost.
                logger.error("[%s] The agent's model was set to %s, but the bridge could not be told",
                             self.name, result.get("current"))
        except model.ModelError as error:
            await self._write(protocol.error(error.code, str(error), message["id"]))
        except Exception:
            logger.error("[%s] A model request could not answer", self.name, exc_info=True)
            await self._write(protocol.error("unknown", model.UNKNOWN, message["id"]))

    def _hear(self, message: dict[str, Any], path: str) -> None:
        """A spoken turn's voice clip came whole, written at `path`: Hermes transcribes
        it beside the connection, as its speech-to-text can take seconds and the
        bridge's other messages are read meanwhile. One sent again while it is
        transcribed is passed over: the first is answered."""
        if self._hearing is None:
            self._hearing = set()
        if message["id"] in self._hearing:
            return
        self._hearing.add(message["id"])
        task = asyncio.create_task(self._heard(message, path, self._bridge))
        self._routine_tasks.add(task)
        task.add_done_callback(self._routine_tasks.discard)

    async def _heard(self, message: dict[str, Any], path: str, bridge: Optional[asyncio.StreamWriter]) -> None:
        """Gives the runtime the words of a spoken turn's voice clip as the person's
        message, once the bridge is told them (`message.heard`, which it does not
        acknowledge). A clip Hermes cannot transcribe, or hears no word in, is answered
        as a file the plugin could not take is, and starts no turn. The clip stays in
        the channel's folder until it expires, as a file whose turn ended does."""
        try:
            text = await asyncio.to_thread(voice.heard, self, path)
            if text is None:
                await self._write(protocol.error("unsupported", voice.NOT_HEARD, message["id"]))
                return
            await self._write(protocol.heard(message["id"], text))
            if message["id"] in (getattr(self, "_unheard", None) or ()):
                # Stopped while it was transcribed (`turn.abort`): the person sees what
                # was heard, and the runtime is given nothing.
                await _settled(self, message["id"])
                return
            await self._on_message(message, heard=text)
        except Exception:
            # The runtime did not take the message. As for one handed over on the
            # connection (`_serve`), the connection is closed: the bridge, not
            # acknowledged, sends it again on its next one.
            logger.exception("[%s] A spoken message could not be handed to the runtime; the connection was closed",
                             self.name)
            if bridge is not None and self._bridge is bridge:
                bridge.close()
        finally:
            self._hearing.discard(message["id"])
            (getattr(self, "_unheard", None) or set()).discard(message["id"])

    async def _on_message(self, message: dict[str, Any], media: Optional[tuple] = None,
                          heard: Optional[str] = None) -> None:
        """Gives the runtime a person's message; `media` is its files' paths in
        the sandbox, their media types and their names, when it has files. A
        spoken turn's text is `heard`, what Hermes heard in its voice clip, or the
        message's own when it came with words; it gets every check a typed message
        of that text gets, and is no more the person's signed word than one."""
        if message["id"] in self._seen:
            # The runtime has it: the ack was lost on the way
            await self._write(protocol.ack(message["id"]))
            return
        spoken = message.get("spoken") is True
        text = message["text"] if heard is None else heard
        if spoken and voice.voice_type() is None:
            # Named in no hello of this plugin's: this Hermes has no voice message.
            await self._write(protocol.error("unsupported", voice.NOT_SPOKEN, message["id"]))
            return
        # enclos keeps the home channel (the agent's Home): /sethome is
        # answered here, not run, which would move it into this conversation.
        if protocol.is_home_command(text):
            # The bridge refuses files with it; any that came are said to go nowhere
            answer = protocol.HOME_ANSWER + (" The files sent with it were not given to the agent." if media else "")
            await self.send(message["conversation"], answer, reply_to=message["id"])
            await self._write(protocol.ack(message["id"]))
            return
        self._last_in[message["conversation"]] = (message["id"], asyncio.get_running_loop().time())
        source = self.build_source(
            chat_id=message["conversation"], chat_name=message["conversation"], chat_type="dm",
            user_id=message["person"], user_name=message["person"], message_id=message["id"])
        if media and any(t.startswith("image/") for t in media[1]) and not await self._conversation_images_available(source):
            await self._write(protocol.error("unsupported", "This conversation cannot receive images.", message["id"]))
            return
        if media:
            # As Hermes's own platforms hand it media: paths it reads, each with
            # its type, so a photo goes to vision and a document is noted by path
            paths, types, names = media
            kind = MessageType.PHOTO if any(t.startswith("image/") for t in types) else MessageType.DOCUMENT
            event = MessageEvent(
                text=message["text"], message_type=kind, source=source, message_id=message["id"],
                # The bridge supplies no producer timestamp. Native receipts hash
                # this field: use the producer contract's epoch convention so
                # a lost ACK/restart reconstructs the same immutable request.
                raw_message=message, timestamp=datetime.fromtimestamp(0, tz=UTC),
                media_urls=list(paths), media_types=list(types))
            if hasattr(event, "media_filenames"):
                # A newer Hermes shows the person's own names
                event.media_filenames = list(names)
            if hasattr(event, "media_text_inlined"):
                # None of their text is in `text`: unflagged, Hermes says it is
                event.media_text_inlined = [False] * len(paths)
        elif spoken:
            # As Hermes hands itself a voice message it has the words of: the words, with
            # no media left to transcribe, so that its adapter speaks the answer
            # (`_wants_auto_tts`), and told for this turn alone that it is said aloud.
            # The message as it would have come typed: the words Hermes is given are
            # the ones a `turn.abort` finds its turn by (`interrupts.Manager.start`).
            event = MessageEvent(
                text=text, message_type=voice.voice_type(), source=source, message_id=message["id"],
                raw_message={**message, "text": text}, timestamp=datetime.now(tz=UTC))
            event.channel_prompt = protocol.SPOKEN_PROMPT
        else:
            event = MessageEvent(
                text=text, message_type=MessageType.TEXT, source=source, message_id=message["id"],
                raw_message=message, timestamp=datetime.now(tz=UTC))
        # Hermes reads its approval commands from whoever it is told speaks, and a
        # message carries no proof of its person: `host` is the bridge's word, which
        # any program with the token can send. So none is passed on, read with
        # Hermes's own parser: runtime approvals are decided with the app's buttons,
        # whose decisions the bridge signs (ADR 0060).
        conversation = message["conversation"]
        refusal = None
        command = runtime_approvals.approval_command_name(event)
        if command is not None:
            refusal = self._approval_command_answer(event, conversation, command)
        elif runtime_approvals.is_approval_word(event):
            # Nor is a bare word Hermes would read as a decision ("yes", "always",
            # "👍"...): refused while an approval blocks the session, and while a turn
            # runs, handed over as a message no gateway control reads, since Hermes
            # reads it later, when an approval may block. A reply to a command
            # confirmation the channel then answers itself. When nothing runs, it
            # passes on untouched. Where Hermes's words could not all be read, any
            # message that is no command is taken for one.
            keys = self._approval_session_keys(event, conversation)
            if runtime_approvals.blocking(keys):
                refusal = runtime_approvals.TYPED_WORD
            elif self._session_busy(keys):
                if await self._questions.answer_typed_confirm(conversation, keys, event.text):
                    await _settled(self, message["id"])
                    return
                event.allow_gateway_control = False
        if refusal is not None:
            # Settled here, as one the runtime has, before the person is told: sent again
            # once its ack is lost, or after telling them failed, it is acknowledged, never
            # read afresh, when the gate may have changed.
            _remember(self, message["id"])
            try:
                sent = await self.send(conversation, refusal, reply_to=message["id"])
                if not getattr(sent, "success", True):
                    logger.warning("[%s] Why a message was not passed to the agent could not be sent: %s",
                                   self.name, getattr(sent, "error", None))
            except Exception:
                logger.warning("[%s] Why a message was not passed to the agent could not be sent",
                               self.name, exc_info=True)
            await self._write(protocol.ack(message["id"]))
            return
        if not media and held_tasks.is_answer(event.text) and self._queues_answer(event, conversation):
            # A held task's answer never interrupts the turn in progress: Hermes's own /queue
            # runs it as a turn of its own after that one, behind what is already queued.
            event.text = f"/queue {event.text}"
        try:
            self._interrupts.admit(event)
        except protocol.DecodeError as e:
            await self._write(protocol.error(e.code, str(e), message["id"]))
            return
        if media:
            self._incoming.admit(event.media_urls)
        # The conversation's answer is said from here until this turn ends
        # (`on_processing_complete`); a typed message there ends that, and its own
        # answer is not said.
        # Asked only where it matters: for a spoken message, or where a spoken turn is
        # answered or waits.
        concerned = spoken or any(conversation in (getattr(self, name, None) or {})
                                  for name in ("_spoken", "_spoken_waiting"))
        if concerned and self._session_busy(self._approval_session_keys(event, conversation)):
            # Another turn runs there, and stays what it is: a spoken one is still
            # said to its end. This message's answer is said, or not, from the moment
            # Hermes starts its own turn (`on_processing_start`). A spoken one merged
            # into the running turn instead is answered as text.
            _spoken_turn_waits(self, conversation, message["id"] if spoken else None)
        else:
            _spoken_turn_ended(self, conversation)
            if spoken:
                _spoken_turn_began(self, conversation, message["id"])
        try:
            if media:
                await self._admit_files(event)
            else:
                await self.handle_message(event)
        except FileAdmissionRefused:
            self._interrupts.complete(event)
            await self._write(protocol.error("unsupported", "The files could not be saved for the agent.", message["id"]))
            return
        except BaseException:
            self._interrupts.complete(event)
            _spoken_turn_ended(self, conversation)
            raise
        if getattr(event, "_gateway_accepted", True) is False:
            self._interrupts.complete(event)
            _spoken_turn_ended(self, conversation)
            if media:
                self._incoming.release(event.media_urls)
        # Only once the runtime has it: if handle_message raised, the bridge
        # sends it again and it must not read as a duplicate
        await _settled(self, message["id"])

    def _files_available(self):
        try:
            from gateway.platforms.webhook_ingress import admit_producer
            return callable(admit_producer)
        except ImportError:
            return False

    async def _admit_files(self, event):
        # Receipt ingress captures independent immutable bytes before committing.
        # Handler return alone never establishes consumption of staging paths.
        paths = list(event.media_urls)
        async def admission():
            # Shield the entire capture, including its off-loop worker: cancellation
            # must not make staging collectible while the worker is still reading.
            try:
                from gateway.session_authority import native_write_started
                native_write_started.set(False)
                from gateway.platforms.webhook_ingress import admit_producer
                receipt = await admit_producer(self, event)
            except ImportError as error:
                # Once ingress is called, even an import error can follow a write.
                if 'admit_producer' in locals():
                    raise
                self._incoming.release(paths)
                raise FileAdmissionRefused() from error
            except OSError:
                # Prepared ingress restores its ContextVar on exit. A false
                # marker here cannot prove that a write never started.
                raise
            except Exception as error:
                from importlib.util import find_spec
                if find_spec("persistence_assembly") is not None:
                    from persistence.core.errors import AuthorityRefusal as RuntimeStoreError
                else:
                    from hermes_state_runtime import RuntimeStoreError
                if isinstance(error, RuntimeStoreError) and not native_write_started.get():
                    self._incoming.release(paths)
                    raise FileAdmissionRefused() from error
                # Unknown errors may follow a commit. Retain the diagnostic
                # marker; never announce definite failure.
                raise
            try:
                if receipt is not None:
                    self._incoming.captured(paths, receipt)
                else:
                    self._incoming.release(paths)
            except OSError:
                logger.warning("[%s] Admission completed; staging marker could not be saved", self.name)
            return receipt

        task = asyncio.create_task(admission())
        tasks = getattr(self, "_native_admissions", None)
        if tasks is None:
            tasks = self._native_admissions = set()
        tasks.add(task)
        def finished(done):
            tasks.discard(done)
            if not done.cancelled():
                done.exception()  # observe errors even after the caller disconnects
                self._incoming.admission_ended(paths)
        task.add_done_callback(finished)
        return await asyncio.shield(task)

    async def _conversation_images_available(self, source):
        try:
            from gateway.platforms.webhook_ingress import producer_scope
            from types import SimpleNamespace
            async with producer_scope(self, SimpleNamespace(source=source)):
                return await asyncio.to_thread(self._images_available, source)
        except Exception:
            return False

    def _images_available(self, source=None):
        return image_eligibility.available(self, source)

    def _interrupt_session_key(self, event) -> str:
        from gateway.session import build_session_key
        return build_session_key(event.source, profile=self._session_key_profile(event.source))

    def _runner(self):
        """Hermes's gateway runner serving this adapter, or None."""
        return (getattr(self, "gateway_runner", None)
                or getattr(getattr(self, "_message_handler", None), "__self__", None))

    def _approval_session_keys(self, event, conversation: str) -> set[str]:
        """The keys Hermes may give the session `event` goes to: the runner's own
        (`_session_key_for_source`, which its routing and its runtime approvals use, and
        which this conversation's approvals were sent with), and those Hermes's adapter
        (`_event_session_key`) and this channel derive. One more key only refuses more."""
        keys = set((self._approval_sessions or {}).get(conversation, ()))
        runner = self._runner()
        derivations = (getattr(runner, "_session_key_for_source", None) and
                       (lambda e: runner._session_key_for_source(e.source)),
                       getattr(self, "_event_session_key", None), self._interrupt_session_key)
        for derive in derivations:
            if callable(derive):
                try:
                    keys.add(derive(event))
                except Exception:
                    _warn_once(f"session-key-{getattr(derive, '__name__', 'runner')}",
                               "[%s] A session key could not be derived for a bare approval word",
                               self.name, exc_info=True)
        return {key for key in keys if isinstance(key, str) and key}

    def _session_busy(self, keys) -> bool:
        """Whether a turn runs in the session: Hermes's adapter guard (`_active_sessions`)
        or its runner's running-turn slot (`_is_session_running`), the two tests its
        routing makes; a test that fails counts as busy."""
        active = getattr(self, "_active_sessions", None) or {}
        running = getattr(self._runner(), "_is_session_running", None)
        for key in keys:
            if key in active:
                return True
            if callable(running):
                try:
                    if running(key):
                        return True
                except Exception:
                    _warn_once("session-running", "[%s] Whether a turn runs could not be read; counted as running",
                               self.name, exc_info=True)
                    return True
        return False

    def _queues_answer(self, event, conversation: str) -> bool:
        """Whether a held task's answer goes to Hermes as its `/queue`: a turn runs in its
        session (`_session_busy`) and this Hermes's `/queue` queues while one runs (its busy
        handler). Otherwise it is an ordinary message, and starts a turn when none runs."""
        try:
            from hermes_cli.commands import resolve_command
            queue = resolve_command("queue")
        except Exception:
            _warn_once("queue-command", "[%s] Hermes's /queue could not be read; a held task's answer "
                       "is an ordinary message", self.name, exc_info=True)
            return False
        return (getattr(queue, "busy_handler", None) == "queue"
                and self._session_busy(self._approval_session_keys(event, conversation)))

    def _approval_command_answer(self, event, conversation: str, command: str) -> str:
        """Why a typed approval command was not passed on: `/approve` or `/deny` sent
        to answer a command confirmation, while no runtime approval blocks, gets the
        way to answer that instead. It is never passed on, whichever answer it gets: one
        that cannot be read (a check that raises) gets the plain one, so that the
        command is still refused and acknowledged."""
        if command in ("approve", "deny"):
            try:
                keys = self._approval_session_keys(event, conversation)
                native = self._questions.confirms_native()
                entry = next((slash_confirms.pending(native, key) for key in keys
                              if native is not None and slash_confirms.pending(native, key)), None)
                # `blocking` counts a check it cannot read as a block.
                if entry is not None and not runtime_approvals.blocking(keys):
                    choices = slash_confirms.offered(str(entry.get("command") or ""))
                    return runtime_approvals.TYPED_CONFIRM.format(words=slash_confirms.reply_words(choices))
            except Exception:
                _warn_once("typed-approval-command", "[%s] A typed approval command's pending confirmation "
                           "could not be read; it is refused as an approval command", self.name, exc_info=True)
        return runtime_approvals.TYPED_ANSWER

    def _approval_seen(self, chat_id, session_key) -> None:
        """Hermes sent a runtime approval for `session_key` to this conversation."""
        if chat_id and isinstance(session_key, str) and session_key:
            if self._approval_sessions is None:
                self._approval_sessions = {}
            self._approval_sessions.setdefault(str(chat_id), set()).add(session_key)

    async def on_processing_start(self, event) -> None:
        self._interrupts.start(event)
        source = getattr(event, "source", None)
        chat_id = source.get("chat_id") if isinstance(source, dict) else getattr(source, "chat_id", None)
        _spoken_turn_started(self, getattr(event, "message_id", None), chat_id)
        if chat_id is not None and self._spoken_turn(chat_id) is not None:
            if self._turn_source is None:
                self._turn_source = {}
            self._turn_source[str(chat_id)] = source
        native_hook = getattr(super(), "on_processing_start", None)
        if callable(native_hook):
            await native_hook(event)

    async def on_processing_complete(self, event, outcome) -> None:
        self._interrupts.complete(event)
        # A spoken turn ended, answered, aborted or failed: its answer was said by now.
        self._spoken_turn_ended(message_id=getattr(event, "message_id", None))
        self._incoming.release(getattr(event, "media_urls", None))
        native_hook = getattr(super(), "on_processing_complete", None)
        if callable(native_hook):
            await native_hook(event, outcome)

    def _routine_runtime(self):
        runner = getattr(self, "gateway_runner", None)
        adapters = {self.platform: self}
        if runner is not None and callable(getattr(runner, "_adapters_for_profile", None)):
            try:
                from hermes_constants import profile_name_for_home
                scoped = runner._adapters_for_profile(profile_name_for_home(self._routines.home))
                if scoped.get(self.platform) is self:
                    adapters = scoped
            except Exception:
                # An older gateway's launch-profile map may name another
                # agent's adapter. App-owned jobs can always use this one.
                logger.debug("[%s] Using this app adapter for routine delivery", self.name)
        return adapters, self._loop

    def _dispatch_routine(self, provider, claimed) -> None:
        future = asyncio.run_coroutine_threadsafe(
            asyncio.to_thread(self._routines.execute, provider, claimed), self._loop)

        def finished(result):
            try:
                result.result()
            except Exception:
                logger.warning("[%s] A native routine worker could not finish", self.name, exc_info=True)

        future.add_done_callback(finished)

    async def send_clarify(self, chat_id, question, choices, clarify_id, session_key, metadata=None):
        saved = await self._questions.ask(chat_id, question, choices, clarify_id, session_key, metadata)
        return SendResult(success=saved, message_id=clarify_id if saved else None,
                          error=None if saved else "The question could not be saved.")

    async def retire_clarify_card(self, clarify_id, notice):
        await self._questions.retire(clarify_id)

    async def send_slash_confirm(self, chat_id, title, message, session_key, confirm_id, metadata=None):
        # Hermes asks the person to confirm some commands (`/new`, `/undo`,
        # `/reload mcp` or `/reload-mcp` on older Hermes, a guarded `/model`):
        # a question card, answered through Hermes's own
        # `tools.slash_confirm.resolve`, or the channel's own text. Neither
        # shown, Hermes sends its text.
        shown = await self._questions.ask_confirm(chat_id, title, message, session_key, confirm_id)
        return SendResult(success=shown, message_id=confirm_id if shown else None,
                          error=None if shown else "Not supported")

    async def _send_exec_approval_prompt(self, prompt):
        self._approval_seen(prompt.chat_id, prompt.session_key)
        saved, question_id = await self._questions.ask_approval(prompt)
        return SendResult(success=saved, message_id=question_id,
                          error=None if saved else "The runtime approval could not be saved or sent.")

    async def send_exec_approval(self, *args, **kwargs):
        # The session a typed reply could decide, whichever way the prompt is shown:
        # Hermes's (self, chat_id, command, session_key, ...).
        self._approval_seen(kwargs.get("chat_id", args[0] if args else None),
                            kwargs.get("session_key", args[2] if len(args) > 2 else None))
        # Keep the native visibility/Deny-only flow and old call signatures. Its
        # ordinary full-command pre-send must stay literal and frame-bounded too.
        token = _APPROVAL_SEND.set(True)
        try:
            return await super().send_exec_approval(*args, **kwargs)
        finally:
            _APPROVAL_SEND.reset(token)

    # Files the agent sends. Hermes finds them in a reply (MEDIA:/path tags,
    # bare absolute paths) and calls the method for their kind; each is copied
    # at once into the channel's media folder, beside the socket, where the
    # bridge takes it (Hermes sweeps some of its caches after a day, and the
    # message may wait in the outbox longer).

    MAX_FILE_BYTES = asks.MAX_FILE_BYTES
    # How long after the person's message a file without reply_to still answers it.
    FILES_ANSWER_SECONDS = 600

    def _stage(self, path: str, name: Optional[str] = None) -> Optional[dict[str, Any]]:
        """A copy of the file in the media folder, as an attachment; None if it cannot be sent."""
        try:
            size = os.path.getsize(path)
            if not os.path.isfile(path) or size > self.MAX_FILE_BYTES:
                logger.info("[%s] Not sent: %s is not a file of at most 25 MiB", self.name, path)
                return None
            media = os.path.join(os.path.dirname(self._path), "media")
            os.makedirs(media, mode=0o700, exist_ok=True)
            extension = os.path.splitext(path)[1].lower()[:10]
            file = f"{uuid.uuid4()}{extension}"
            # A new file of the folder, never through a link left there.
            fd = os.open(os.path.join(media, file), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with open(path, "rb") as source, os.fdopen(fd, "wb") as target:
                shutil.copyfileobj(source, target)
            mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
            return protocol.attachment(file, mime, name or os.path.basename(path), size)
        except OSError as e:
            logger.info("[%s] Not sent: %s: %s", self.name, path, e)
            return None

    async def _held_file_failure(self, task: str, submission: str, reason: str) -> None:
        """Wake this profile in its Home with a local channel event."""
        home = self._routines.home_channel
        if not home:
            raise OSError("the agent Home is unavailable for the held-question result")
        source = self.build_source(chat_id=home, chat_name=home, chat_type="dm",
                                   user_id="enclos", user_name="Enclos", message_id=submission)
        event = MessageEvent(
            text=f"Held question {submission} for {task}: {reason}",
            message_type=MessageType.TEXT, source=source, message_id=submission,
            timestamp=datetime.now(tz=UTC))
        event.allow_gateway_control = False
        await self.handle_message(event)
        if getattr(event, "_gateway_accepted", True) is False:
            raise OSError("Hermes did not accept the held-question result")

    async def _send_files(self, chat_id: str, paths: list[tuple[str, Optional[str]]], text: str,
                          reply_to: Optional[str], routine: Optional[dict[str, Any]] = None) -> SendResult:
        # A file whose caption is a silence marker goes without the marker.
        if protocol.is_silence(text):
            text = ""
        staged = [(p, n, self._stage(p, n)) for p, n in paths]
        files = [a for _, _, a in staged if a]
        if not files and not text:
            return SendResult(success=False, error="the file could not be sent")
        # The person sees that a file is missing, not only the log.
        text = protocol.with_files_not_sent(
            text, [n or os.path.basename(p) for p, n, a in staged if not a])
        # Hermes delivers a reply's files apart from its text, without saying
        # what they answer: within minutes of the person's message, they answer
        # it; otherwise (a cron job's) they come on their own.
        if reply_to is None and chat_id in self._last_in:
            last, at = self._last_in[chat_id]
            if asyncio.get_running_loop().time() - at < self.FILES_ANSWER_SECONDS:
                reply_to = last
        # Even with no file left to send, it is no plain report.
        message = protocol.message_out(chat_id, text, reply_to, files,
                                       routine=None if reply_to else routines.without_success(routine))
        pending_replies = suggested_replies.peek(self, chat_id, reply_to)
        replies = pending_replies.replies if pending_replies else []
        if replies:
            message["suggested_replies"] = replies
        if not self._outbox.put(message):
            return SendResult(success=False, error="too many messages waiting for the bridge")
        suggested_replies.consume(self, chat_id, pending_replies)
        await self._write(message)
        self._check_title_soon(chat_id)
        return SendResult(success=True, message_id=message["id"])

    async def send_image_file(self, chat_id: str, image_path: str, caption: Optional[str] = None,
                              reply_to: Optional[str] = None, metadata: Optional[dict[str, Any]] = None,
                              **kwargs) -> SendResult:
        return await self._send_files(chat_id, [(image_path, None)], caption or "", reply_to)

    async def send_document(self, chat_id: str, file_path: str, caption: Optional[str] = None,
                            file_name: Optional[str] = None, reply_to: Optional[str] = None,
                            metadata: Optional[dict[str, Any]] = None, **kwargs) -> SendResult:
        return await self._send_files(chat_id, [(file_path, file_name)], caption or "", reply_to)

    async def send_video(self, chat_id: str, video_path: str, caption: Optional[str] = None,
                         reply_to: Optional[str] = None, metadata: Optional[dict[str, Any]] = None,
                         **kwargs) -> SendResult:
        return await self._send_files(chat_id, [(video_path, None)], caption or "", reply_to)

    async def send_voice(self, chat_id: str, audio_path: str, caption: Optional[str] = None,
                         reply_to: Optional[str] = None, metadata: Optional[dict[str, Any]] = None,
                         **kwargs) -> SendResult:
        # During a spoken turn, the audio Hermes sends is its answer, said: its own
        # automatic speech (`play_tts`), its runner's after a streamed answer, or the
        # agent's own use of the text-to-speech tool.
        of = self._spoken_turn(chat_id)
        if of is not None:
            sent = await self._send_spoken(chat_id, audio_path, caption or "", of)
            if sent is not None:
                return sent
        return await self._send_files(chat_id, [(audio_path, None)], caption or "", reply_to)

    # Spoken turns (ADR 0085, proposed). Hermes's adapter speaks its answer to a voice
    # message where `_should_auto_tts_for_chat` says so: it synthesizes the answer,
    # hands each audio file to `play_tts`, then sends the answer's text as its own
    # message. These are Hermes internals, not a plugin API: `voice.available` reads
    # them before the hello names `voice`.

    def _spoken_turn(self, chat_id: Any) -> Optional[str]:
        """The spoken turn being answered in a conversation: its `message.in`'s id, or None."""
        return (self._spoken or {}).get(str(chat_id))

    def _spoken_turn_ended(self, conversation: Optional[str] = None, message_id: Optional[str] = None) -> None:
        _spoken_turn_ended(self, conversation, message_id)

    def _should_auto_tts_for_chat(self, chat_id: str) -> bool:
        # A spoken turn is answered aloud whatever the conversation's `/voice` setting,
        # which decides alone for every other turn.
        if self._spoken_turn(chat_id) is not None:
            return True
        native = getattr(super(), "_should_auto_tts_for_chat", None)
        return bool(native(chat_id)) if callable(native) else False

    async def play_tts(self, chat_id: str, audio_path: str, **kwargs) -> SendResult:
        # Hermes's automatic speech, called with (chat_id=, audio_path=, caption=, metadata=).
        of = self._spoken_turn(chat_id)
        if of is not None:
            sent = await self._send_spoken(chat_id, audio_path, kwargs.get("caption") or "", of)
            if sent is not None:
                return sent
        native = getattr(super(), "play_tts", None)
        if callable(native):
            return await native(chat_id=chat_id, audio_path=audio_path, **kwargs)
        return await self.send_voice(chat_id=chat_id, audio_path=audio_path, **kwargs)

    async def _send_spoken(self, chat_id: str, audio_path: str, text: str, of: str) -> Optional[SendResult]:
        """Sends the audio of the answer to the spoken turn `of`: one `message.out` marked
        `spoken`, that audio its one attachment, `text` empty when the answer's text follows
        in a message of its own, as Hermes sends it. None when the file is not audio a
        spoken answer may be, which then goes as any file does."""
        mime = voice.audio_type(audio_path)
        if mime is None:
            return None
        audio = self._stage(audio_path)
        if audio is None:
            return SendResult(success=False, error="the audio could not be sent")
        # Its type by the extension Hermes's synthesis gave it, not this host's table.
        message = protocol.message_out(chat_id, text, of, [{**audio, "mime": mime}], kind="reply", spoken=True)
        if not self._outbox.put(message):
            return SendResult(success=False, error="too many messages waiting for the bridge")
        if self._said is None:
            self._said = {}
        self._said[str(chat_id)] = of
        await self._write(message)
        self._check_title_soon(chat_id)
        return SendResult(success=True, message_id=message["id"])

    async def _say_final(self, chat_id: str, content: str) -> None:
        """Says the final answer to a spoken turn where Hermes did not: its automatic speech
        comes before the answer's text, and gives no reason when it makes none. Tried once
        more with Hermes's own synthesis; the log has why when that makes none either. It
        never raises: the answer's text goes whatever happens here."""
        of = self._spoken_turn(chat_id)
        if of is None or (self._said or {}).get(str(chat_id)) == of:
            return
        paths, requested = [], None
        try:
            synthesize = getattr(self, "_synthesize_auto_tts", None)
            if not callable(synthesize):
                logger.warning("[%s] A spoken turn's answer goes as text: this Hermes has no speech to call", self.name)
                return
            paths, requested = await synthesize(content, (self._turn_source or {}).get(str(chat_id)))
            if not paths:
                logger.warning("[%s] A spoken turn's answer goes as text: Hermes's speech made no audio (%s)", self.name,
                               "its provider was asked" if requested else "its text-to-speech is not available")
                return
            logger.info("[%s] A spoken turn's answer that Hermes did not say was said by the channel", self.name)
            for path in paths:
                await self._send_spoken(chat_id, path, "", of)
        except Exception:
            logger.warning("[%s] A spoken turn's answer could not be said; it goes as text", self.name, exc_info=True)
        finally:
            for path in {*paths, requested} - {None}:
                try:
                    os.remove(path)
                except OSError:
                    pass

    def _local_image(self, path: str) -> Optional[str]:
        """A markdown image's file, when it is one Hermes may send: by its path,
        absolute or relative to the agent's Hermes home (where its tools save)."""
        try:
            from hermes_constants import get_hermes_home
            home = str(get_hermes_home())
        except Exception:
            home = os.environ.get("HERMES_HOME", "")
        candidate = path if os.path.isabs(path) else os.path.join(home, path) if home else ""
        if not candidate or os.path.splitext(candidate)[1].lower() not in (".png", ".jpg", ".jpeg", ".webp", ".gif"):
            return None
        safe = self.validate_media_delivery_path(candidate)
        return str(safe) if safe and os.path.isfile(str(safe)) else None

    async def send(
        self, chat_id: str, content: str, reply_to: Optional[str] = None,
        metadata: Optional[dict[str, Any]] = None,
    ) -> SendResult:
        literal_approval = _APPROVAL_SEND.get() or bool((metadata or {}).get("is_approval_prompt"))
        if not literal_approval and protocol.is_silence(content):
            # The agent chose not to reply (`[SILENT]`, `NO_REPLY`): nothing
            # reaches the app. Said sent, with no id, as the heartbeat is.
            logger.debug("[%s] An intentional silence for %r was not sent", self.name, chat_id)
            return SendResult(success=True)
        if not literal_approval and protocol.is_heartbeat(content):
            # Kept back, said sent: the working indicator shows it. No id, so
            # Hermes does not try to edit it and sends the next one here too.
            return SendResult(success=True)
        # A routine's result: Hermes names the cron job it delivers for. It goes
        # without the header and footer Hermes wraps it in, naming its routine.
        routine = None
        job = (metadata or {}).get("job_id")
        if not literal_approval and reply_to is None and isinstance(job, str):
            content, name = routines.cron_result(content, job)
            if name is None:
                name = await asyncio.to_thread(self._routines.name_of, job)
            routine = routines.routine_ref(job, name)
            if protocol.is_silence(content):
                return SendResult(success=True)
        if literal_approval and len(protocol.encode_line(protocol.message_out(chat_id, content, reply_to))) > questions.MAX_APPROVAL_FRAME_BYTES:
            # Refuse before persistence. Base's visibility gate then keeps Deny
            # alone; our fallback sends complete, independently fenced parts.
            return SendResult(success=False, error="The approval text exceeds one safe message frame.")
        # A local markdown image (`![x](cache/generated/images/y.png)`), which
        # Hermes does not take for a file: sent as one, out of the text.
        # An image Hermes may not send stays in the text, as the agent wrote it.
        sendable: dict[str, str] = {}

        def take(path: str) -> bool:
            found = self._local_image(path)
            if found:
                sendable[path] = found
            return found is not None

        rest, images = (content, []) if literal_approval else protocol.local_images(content, take)
        files = [(sendable[p], None) for _, p in images]
        if files:
            return await self._send_files(chat_id, files, rest, reply_to, routine=routine)
        # An image left in the text, one it may not send or does not take for a
        # file (by reference, brackets in its alt text): no plain report either.
        if routine and protocol.shows_local_image(content):
            routine = routines.without_success(routine)
        # Hermes about itself (gateway online, shutting down), or about a message that
        # came while a turn runs, whose reply is still to come: a quiet line.
        notice = False if literal_approval or routine else (
            protocol.is_notice(content) or protocol.is_busy_notice(content))
        # Hermes about one of its tasks (its kanban ping): a task line, with
        # the task as the board has it (ADR 0071).
        event = None if literal_approval or notice or reply_to or routine else await self._task_event(chat_id, content)
        if not (literal_approval or routine or notice or event) and (metadata or {}).get("notify"):
            await self._say_final(chat_id, content)
        message = protocol.message_out(chat_id, content, reply_to, kind="status" if notice else None,
                                       task_event=event, routine=routine)
        # A part of a runtime approval held as text (`questions.Manager._send_held`): kept
        # under the id it was held with, and said kept as soon as the outbox keeps it, before
        # the write below lets the bridge acknowledge it.
        held_part = questions.HELD_PART.get()
        if held_part is not None and not (literal_approval and reply_to is None and held_part.chat_id == chat_id
                                          and held_part.text == content):
            held_part = None
        if held_part is not None:
            message["id"] = held_part.id
        notice = notice or event is not None
        pending_replies = None
        if not notice and not literal_approval:
            pending_replies = suggested_replies.peek(self, chat_id, reply_to)
            if pending_replies:
                message["suggested_replies"] = pending_replies.replies
        reason = protocol.unsendable(message)
        if reason:
            # The bridge would refuse it, and kept, it would come first in
            # the outbox after every hello
            logger.warning("[%s] A message for %r was not sent: %s", self.name, chat_id, reason)
            return SendResult(success=False, error=f"the enclos app cannot carry this message: {reason}")
        try:
            saved = self._outbox.put(message)
        except OSError:
            # The outbox raises only before it keeps anything (`Outbox.put`): a failure
            # that saved nothing, as a full one is, which a caller may try again without
            # sending the message twice. Raised past here, the message is saved.
            logger.warning("[%s] A message for %r could not be saved for the bridge", self.name, chat_id,
                           exc_info=True)
            return SendResult(success=False, error="the message could not be saved for the bridge")
        if not saved:
            return SendResult(success=False, error="too many messages waiting for the bridge")
        if held_part is not None:
            held_part.kept()
        suggested_replies.consume(self, chat_id, pending_replies)
        # If it is not connected, it gets the message on its next hello
        await self._write(protocol.for_bridge(message, self._bridge_task_events))
        if not notice:
            self._check_title_soon(chat_id)
        return SendResult(success=True, message_id=message["id"])

    async def _task_event(self, chat_id: str, content: str) -> Optional[dict[str, Any]]:
        """The task event `content` is, when it is Hermes's kanban ping for a
        task this chat is subscribed to, read from the board off the loop;
        None for the agent's own text, or when the board cannot be read."""
        # Hermes does not mark its pings in `metadata` yet (ADR 0071); a mark
        # would be read here first. Told by their text, read in the language
        # of the context send() runs in (that this is the ping's language is
        # to verify, design §14), and by the board.
        if self._pings is None:
            return None
        try:
            found = task_events.candidates(content)
            if not found:
                return None
            return await asyncio.to_thread(held_tasks._fresh, self._pings.read, chat_id, found)
        except Exception:
            logger.warning("[%s] Cannot tell whether a message is a kanban ping; it is sent as the agent's message",
                           self.name, exc_info=True)
            return None

    # Conversation titles. Hermes names each session (a title cut from the
    # first message at once, then a model's summary about a second later) but
    # tells only its Telegram and Discord adapters when it does: the adapter
    # looks after each reply, and again a little later. What it reads goes
    # through the gateway's session store and database, which are not a
    # plugin API: when they are not there, the conversation has no title.

    # Seconds after a reply to look at the title: at once, and after the
    # model's summary usually lands.
    TITLE_LOOKS = (0, 5, 20)

    def _check_title_soon(self, chat_id: str) -> None:
        pending = self._title_checks.get(chat_id)
        if pending is not None and not pending.done():
            pending.cancel()
        self._title_checks[chat_id] = asyncio.ensure_future(self._look_for_title(chat_id))

    async def _look_for_title(self, chat_id: str) -> None:
        waited = 0
        for at in self.TITLE_LOOKS:
            await asyncio.sleep(at - waited)
            waited = at
            found = await self._session_title(chat_id)
            # The model's summary, or a name the person set in Hermes; not the
            # cut of the first message, which the summary replaces a second later.
            if found is None or found[1] not in ("llm", "user"):
                continue
            title = protocol.runtime_title(found[0])
            if title and title != self._titles.get(chat_id):
                if await self._write(protocol.title(chat_id, title)):
                    self._titles[chat_id] = title

    def _session_id(self, chat_id: str) -> Optional[str]:
        """The Hermes session behind a conversation now: it changes when Hermes
        compresses or resets one, so it is looked up each time."""
        try:
            from gateway.session import build_session_key
            source = self.build_source(chat_id=chat_id, chat_name=chat_id, chat_type="dm")
            self._canonicalize(source)
            key = build_session_key(source, profile=self._session_key_profile(source))
            store = getattr(self, "_session_store", None)
            if store is None:
                self._cannot_read_titles("the gateway has no session store")
                return None
            return store.peek_session_id(key)
        except Exception:
            self._cannot_read_titles(f"no session for {chat_id}")
            return None

    def _cannot_read_titles(self, why: str) -> None:
        """Titles are read through Hermes internals, not a plugin API: the first
        failure is logged at info, so a Hermes release that moves them shows why
        conversations stop getting names; later ones at debug."""
        if not self._title_failure_told:
            self._title_failure_told = True
            logger.info("[%s] Cannot read session titles (%s); conversations keep no name from Hermes", self.name, why, exc_info=True)
        else:
            logger.debug("[%s] Cannot read session titles (%s)", self.name, why, exc_info=True)

    async def _session_db_call(self, method: str, *args: Any) -> Any:
        db = getattr(getattr(self, "gateway_runner", None), "_session_db", None)
        sessions = getattr(db, "sessions", None) if db is not None else None
        methods = {"get_session_title": "get_title", "get_session_title_source": "get_title_source", "set_session_title": "set_title"}
        call = getattr(sessions, methods[method], None) if sessions is not None else getattr(db, method, None) if db is not None else None
        if call is None:
            raise LookupError("no session database")
        result = call(*args)
        return await result if asyncio.iscoroutine(result) else result

    async def _session_title(self, chat_id: str) -> Optional[tuple[str, str]]:
        session_id = self._session_id(chat_id)
        if not session_id:
            return None
        try:
            title = await self._session_db_call("get_session_title", session_id)
            source = await self._session_db_call("get_session_title_source", session_id)
        except Exception:
            self._cannot_read_titles(f"the title of {chat_id}")
            return None
        return (title, getattr(source, "value", source) or "") if title else None

    async def _rename(self, chat_id: str, title: str) -> None:
        """The person named the conversation in the app (or cleared its name): the
        session takes it with the person's authority, so Hermes names it no more."""
        self._titles[chat_id] = title
        session_id = self._session_id(chat_id)
        if not session_id:
            return
        try:
            db = getattr(getattr(self, "gateway_runner", None), "_session_db", None)
            if getattr(db, "sessions", None) is not None:
                from persistence.conversation.sessions import sanitize_title
            else:
                from hermes_state import SessionDB
                sanitize_title = SessionDB.sanitize_title
            await self._session_db_call("set_session_title", session_id, sanitize_title(title) or "")
        except Exception as e:
            # Another session holds that title (Hermes keeps them unique), or no
            # database: the app shows the bridge's name all the same.
            logger.info("[%s] The session keeps its title: %s", self.name, e)

    # Hermes keeps a turn's typing on until the turn ends, which is also what
    # the agent's activity says of the conversation.

    async def send_typing(self, chat_id: str, metadata=None) -> None:
        await self._write(protocol.typing(chat_id, True))
        await self._reporter.answering(chat_id, True)

    async def stop_typing(self, chat_id: str) -> None:
        await self._write(protocol.typing(chat_id, False))
        await self._reporter.answering(chat_id, False)

    async def get_chat_info(self, chat_id: str) -> dict[str, Any]:
        return {"name": chat_id, "type": "dm"}


# The tools the agent runs. Hermes reports a tool's start and end to plugin
# hooks, with its name, arguments, call id and outcome, but not which chat it
# is for: that is the turn's session context, which the hooks run in. Hooks
# fire for every platform, the CLI and cron alike: only this channel's are
# kept. `pre_tool_call` is also a policy hook (a slow or failing one blocks the
# tool), so both only hand the step to the adapter's loop and return None.

def _hermes_commands() -> list[tuple[str, str, str]]:
    """(name, description, args) of the commands a person may type to this gateway: Hermes's
    own that are not for its terminal UI only, then those its plugins register, as its
    gateway's menus (Telegram, Slack) list them. Empty outside a gateway, or on any error."""
    try:
        from hermes_cli.commands import COMMAND_REGISTRY
    except Exception:
        return []
    rows: list[tuple[str, str, str]] = []
    try:
        for cmd in COMMAND_REGISTRY:
            if getattr(cmd, "cli_only", False):
                continue
            describe = getattr(cmd, "describe", None)
            description = describe() if callable(describe) else getattr(cmd, "description", "")
            rows.append((cmd.name, description, getattr(cmd, "args_hint", "")))
    except Exception:
        logger.debug("Cannot read Hermes's commands", exc_info=True)
        return []
    try:
        from hermes_cli.plugins import get_plugin_commands
        for name, meta in (get_plugin_commands() or {}).items():
            if isinstance(name, str) and isinstance(meta, dict):
                rows.append((name, str(meta.get("description") or ""), str(meta.get("args_hint") or "")))
    except Exception:
        logger.debug("Cannot read the plugins' commands", exc_info=True)
    return rows


def _tool_step(phase: str, tool_name: str = "", args: Any = None, tool_call_id: Optional[str] = None,
               status: Optional[str] = None, duration_ms: Any = None, **_: Any) -> None:
    try:
        from gateway.session_context import get_session_env
        if get_session_env("HERMES_SESSION_PLATFORM") != PLATFORM:
            return None
        chat_id = get_session_env("HERMES_SESSION_CHAT_ID")
        # Without the call's id, its end cannot be matched to its start, and
        # the app would show the step running for good: it is not sent.
        if not chat_id or not tool_call_id or not _ADAPTERS:
            return None
        label = None
        if phase == "start":
            from agent.display import build_tool_preview
            label = build_tool_preview(tool_name, args if isinstance(args, dict) else {}, max_len=protocol.MAX_TOOL_LABEL_CHARS)
        message = protocol.tool(
            chat_id, tool_call_id, tool_name, phase, label=label,
            # Hermes says ok, error or blocked (a policy refused it).
            ok=None if phase == "start" else status in (None, "ok"),
            duration_ms=duration_ms if phase == "end" and isinstance(duration_ms, (int, float)) else None)
        for adapter in _adapters_of_the_call():
            adapter._loop.call_soon_threadsafe(lambda a=adapter: asyncio.ensure_future(a._write(message)))
    except Exception:
        logger.debug("[enclos] A tool step was not passed on", exc_info=True)
    return None


def _board_changed(**_: Any) -> None:
    """A kanban hook, in whichever thread wrote the board: a cue for each
    adapter to read it now. The board, not the hook, says what changed."""
    for adapter in list(_ADAPTERS):
        adapter._loop.call_soon_threadsafe(adapter._reporter.cue)
        adapter._loop.call_soon_threadsafe(adapter._held.poke)
    return None


def _kanban_ticked(**_: Any) -> None:
    """Hermes's kanban dispatcher ticked, in whichever thread runs it: each
    connected adapter reads its held tasks again, on its own loop. A task the
    dispatcher gave up on fires no hook (docs/research/hermes-tasks.md), and a
    worker's block fires its hook in the worker, so this and the held tasks'
    timer are what notice one. Returns at once."""
    for adapter in list(_ADAPTERS):
        try:
            adapter._loop.call_soon_threadsafe(adapter._held.poke)
        except Exception:
            logger.debug("[enclos] A kanban tick was not passed on", exc_info=True)
    return None


def _usage(background: bool, usage: Any = None, model: Any = None, platform: Any = None,
           provider: Any = None, **_: Any) -> None:
    """Passes on what a model call used, from Hermes's `post_api_request`
    (the agent's own calls) or `post_auxiliary_call` (a title, a summary of
    a long context: background). A call of a turn in an app conversation
    goes as `usage`, with its conversation. A call outside the app (a
    routine's run, a talk in the sandbox, another channel's chat) goes as
    `usage.agent`, to the connection of the agent whose home Hermes runs it
    in, when this Hermes can name that agent. An app call whose conversation
    is unknown, as a background call made off the turn's context may be, is
    not sent: it is neither the conversation's nor outside the app, and
    `enclos usage` still counts it from Hermes's records. A failed call
    carries no usage.

    A board task's run is made in a worker process of Hermes's own, where
    no connection is (`_ADAPTERS` is empty): its calls are not sent, and the
    bridge counts them for the host's person from Hermes's records instead
    (docs/protocol.md, Usage, issue #366).

    It never fails the turn: what goes wrong is logged, as a warning the
    first time, so that a Hermes whose hooks changed says so once."""
    if not _USAGE_HOOKS:
        return None
    try:
        from gateway.session_context import get_session_env
        if usage is None or not _ADAPTERS:
            return None
        if not isinstance(usage, dict):
            _warn_once("usage", "[enclos] Hermes passed a model call's usage as %s, not a dict: "
                       "the app gets no usage", type(usage).__name__)
            return None
        # Hermes's normalized buckets (`agent/usage_pricing.CanonicalUsage`).
        tokens = {name: usage.get(name + "_tokens") for name in protocol.USAGE_TOKENS}
        model = model if isinstance(model, str) else None
        # The model provider Hermes called, so that the bridge prices the
        # call (`openai-codex`, a subscription, costs nothing in dollars).
        provider = provider if isinstance(provider, str) else None
        platform = get_session_env("HERMES_SESSION_PLATFORM") or platform
        chat_id = get_session_env("HERMES_SESSION_CHAT_ID")
        if platform == PLATFORM:
            if not chat_id:
                return None
            message = protocol.usage(chat_id, tokens, model=model, background=background,
                                     model_provider=provider)
            for adapter in _adapters_of_the_call():
                if getattr(adapter, "_bridge_usage", False):
                    adapter._loop.call_soon_threadsafe(lambda a=adapter: asyncio.ensure_future(a._write(message)))
            return None
        if not _AGENT_USAGE:
            return None
    except Exception:
        _warn_once("app", "[enclos] A model call's usage was not passed on", exc_info=True)
        return None
    try:
        # Outside any app conversation: the agent whose home Hermes runs
        # this call in (one gateway serves every profile), to its own
        # connection alone, as the bridge counts it under that agent.
        agent = _current_agent()
        if agent is None:
            _warn_once("agent", "[enclos] Hermes ran a model call in a home of no agent: "
                       "its usage outside the app is not passed on")
            return None
        message = protocol.agent_usage(tokens, model=model, background=background,
                                       source=platform if isinstance(platform, str) else None,
                                       model_provider=provider)
        for adapter in list(_ADAPTERS):
            if adapter._agent == agent and getattr(adapter, "_bridge_agent_usage", False):
                adapter._loop.call_soon_threadsafe(lambda a=adapter: asyncio.ensure_future(a._write(message)))
    except Exception:
        _warn_once("outside", "[enclos] A model call's usage outside the app was not passed on",
                   exc_info=True)
    return None


def _adapters_of_the_call() -> list:
    """The adapters a call in an app conversation is reported on: the one of
    the agent Hermes runs the call for. In a group of several Hermes agents
    the bridge takes a report from each member's connection as that member's
    own, so a call written to every adapter would count once per member.

    A Hermes that cannot name the agent (`_AGENT_USAGE`), or names none,
    gets every connected adapter, as before: the bridge still keeps a report
    only for a conversation its connection's agent is in."""
    agent = None
    if _AGENT_USAGE:
        try:
            agent = _current_agent()
        except Exception:
            _warn_once("call-agent", "[enclos] Hermes did not name the agent of a call: "
                       "it is reported on every connection", exc_info=True)
    if agent is None:
        return list(_ADAPTERS)
    return [adapter for adapter in list(_ADAPTERS) if adapter._agent == agent]


def _current_agent() -> Optional[str]:
    """The agent (Hermes profile) a call runs for: the profile owning the
    home Hermes has for it, which a gateway serving several sets per turn."""
    from hermes_constants import get_hermes_home, profile_name_for_home
    return profile_name_for_home(get_hermes_home())



def _spoken_turn_began(adapter, conversation: str, message_id: str) -> None:
    """A spoken turn is being answered in `conversation` (ADR 0085, proposed). On the
    adapter as it is given, which a test may stand in for, as `_remember` is."""
    spoken = getattr(adapter, "_spoken", None)
    if spoken is None:
        spoken = adapter._spoken = {}
    spoken[conversation] = message_id


def _spoken_turn_waits(adapter, conversation: str, message_id: Optional[str]) -> None:
    """A message came while another turn runs in `conversation`: the turn that runs
    keeps what it is. A spoken message (`message_id`) is said only once its own turn
    starts (`_spoken_turn_started`); one per conversation, a later message replaces it,
    and a typed one (None) leaves none waiting."""
    waiting = getattr(adapter, "_spoken_waiting", None)
    if waiting is None:
        waiting = adapter._spoken_waiting = {}
    if message_id is None:
        waiting.pop(conversation, None)
    else:
        waiting[conversation] = message_id


def _spoken_turn_started(adapter, message_id: Optional[str], conversation: Optional[str] = None) -> None:
    """Hermes starts the turn of `message_id` in `conversation`: when it is a spoken
    message that waited, its answer is said from here; when it is any other message,
    the spoken turn answered there before it is over."""
    if message_id is None:
        return
    waiting = getattr(adapter, "_spoken_waiting", None) or {}
    for chat, of in tuple(waiting.items()):
        if of == message_id:
            del waiting[chat]
            _spoken_turn_began(adapter, chat, of)
            return
    spoken = getattr(adapter, "_spoken", None) or {}
    if conversation is not None and spoken.get(str(conversation)) not in (None, message_id):
        del spoken[str(conversation)]


def _spoken_turn_ended(adapter, conversation: Optional[str] = None, message_id: Optional[str] = None) -> None:
    """No spoken turn is answered any more in `conversation`, and none waits there; or,
    by `message_id` alone, that message's turn is over, whichever it was."""
    for name in ("_spoken", "_spoken_waiting"):
        spoken = getattr(adapter, name, None) or {}
        for chat, of in tuple(spoken.items()):
            if chat == conversation or (message_id is not None and of == message_id):
                del spoken[chat]


def _stopped_while_heard(adapter, message_id: str) -> None:
    """The person stopped a spoken turn whose voice clip is still transcribed."""
    unheard = getattr(adapter, "_unheard", None)
    if unheard is None:
        unheard = adapter._unheard = set()
    unheard.add(message_id)


def _remember(adapter, message_id: str) -> None:
    """Remembers a person's message the channel is done with (the runtime has it, or
    the channel answered it), so that one sent again goes no further."""
    adapter._seen[message_id] = None
    while len(adapter._seen) > SEEN_MESSAGES:
        adapter._seen.popitem(last=False)


async def _settled(adapter, message_id: str) -> None:
    """Acknowledges a person's message the channel is done with (`_remember`): sent
    again after a lost ack, it is acknowledged and goes no further."""
    _remember(adapter, message_id)
    await adapter._write(protocol.ack(message_id))


_WARNED: set = set()


def _warn_once(key: str, message: str, *args: Any, exc_info: bool = False) -> None:
    """Warns the first time, then logs at debug: a hook runs at every call."""
    if key in _WARNED:
        logger.debug(message, *args, exc_info=exc_info)
    else:
        _WARNED.add(key)
        logger.warning(message, *args, exc_info=exc_info)


# Whether this Hermes calls the plugin with the agent's model calls
# (`post_api_request`), so that its `hello` names `usage`.
_USAGE_HOOKS = False
# Whether it can also name the agent a call outside the app is for
# (`hermes_constants.profile_name_for_home`), so that its `hello` names
# `agent_usage`.
_AGENT_USAGE = False


def _register_usage_hooks(ctx) -> None:
    """Registers each hook this Hermes has. Hermes takes a hook name it does
    not know with only a warning (`track_hook`), so its list is read first:
    a Hermes without `post_api_request` registers nothing, and its plugin
    does not name `usage`."""
    global _USAGE_HOOKS, _AGENT_USAGE
    try:
        from hermes_constants import get_hermes_home, profile_name_for_home  # noqa: F401
        _AGENT_USAGE = True
    except Exception:
        logger.info("[enclos] This Hermes cannot name a call's agent: the app gets no usage outside it")
    try:
        from hermes_cli.plugins import VALID_HOOKS
    except Exception:
        logger.info("[enclos] This Hermes does not list its hooks: the app gets no usage")
        return
    if "post_api_request" not in VALID_HOOKS:
        logger.info("[enclos] This Hermes has no model call hooks: the app gets no usage")
        return
    try:
        ctx.register_hook("post_api_request", lambda **kwargs: _usage(False, **kwargs))
        _USAGE_HOOKS = True
        if "post_auxiliary_call" in VALID_HOOKS:
            ctx.register_hook("post_auxiliary_call", lambda **kwargs: _usage(True, **kwargs))
    except Exception:
        logger.warning("[enclos] The model call hooks could not be registered", exc_info=True)


def _env_enablement() -> dict | None:
    """On for an agent whose secrets give it a socket and a token."""
    socket_path = _setting(None, "socket", "MOBILE_APP_SOCKET")
    token = _setting(None, "token", "MOBILE_APP_TOKEN")
    if not (socket_path and token):
        return None
    seed: dict[str, Any] = {"socket": socket_path, "token": token}
    home = _setting(None, "home", "MOBILE_APP_HOME_CHANNEL")
    if home:
        seed["home_channel"] = {"chat_id": home, "name": "Home"}
    return seed


def register(ctx) -> None:
    questions.register_skill(ctx)
    suggested_replies.register(ctx, _ADAPTERS, PLATFORM)
    asks.register(ctx, _ADAPTERS, _current_agent, lambda: _setting(None, "socket", "MOBILE_APP_SOCKET"))
    approvals.register(ctx, _ADAPTERS, lambda: _setting(None, "socket", "MOBILE_APP_SOCKET"), PLATFORM,
                       _current_agent)
    ctx.register_platform(
        name=PLATFORM, label="enclos app", adapter_factory=lambda cfg: EnclosAdapter(cfg),
        check_fn=check_requirements, validate_config=validate_config,
        required_env=["MOBILE_APP_SOCKET", "MOBILE_APP_TOKEN"],
        install_hint="Set up with `enclos runtime configure <sandbox>/<agent> --channel app` on the host",
        env_enablement_fn=_env_enablement,
        cron_deliver_env_var="MOBILE_APP_HOME_CHANNEL",
        allow_all_env="MOBILE_APP_ALLOW_ALL",
        emoji="📱",
        platform_hint=protocol.PLATFORM_HINT)
    ctx.register_hook("pre_tool_call", lambda **kwargs: _tool_step("start", **kwargs))
    ctx.register_hook("post_tool_call", lambda **kwargs: _tool_step("end", **kwargs))
    try:
        from hermes_cli.plugins import VALID_HOOKS
    except Exception:
        VALID_HOOKS = ()
    for hook in tasks.HOOKS:
        # A Hermes without the board, or an older one, has not these hooks.
        if hook in VALID_HOOKS:
            ctx.register_hook(hook, _board_changed)
    if "on_kanban_dispatch_tick" in VALID_HOOKS:
        ctx.register_hook("on_kanban_dispatch_tick", _kanban_ticked)
    else:
        logger.info("[enclos] This Hermes has no kanban dispatch hook; held tasks are read on a timer only")
    # Every turn that may write a task gets it, wherever Hermes runs it: the
    # gateway's conversations, its cron runs and its board's tasks alike. Only
    # where tasks are on, for this process's own profile, as the adapter checks.
    if "pre_llm_call" in VALID_HOOKS and tasks.has_board(conversations.capture_home()):
        ctx.register_hook("pre_llm_call", tasks.writing_context)
        # And how to hand a held task to the person (ADR 0073).
        ctx.register_hook("pre_llm_call", asks.context)
    _register_usage_hooks(ctx)
