"""Answers to held tasks while a turn runs, through Hermes's own in-process busy-session lane: each is
queued by Hermes's `/queue` behind the turn in progress, never interrupting it, and runs as a turn of
its own (run by `test_held_tasks.NativeHermesQueuedAnswers`, with a real Hermes checkout).

Real: the enclos adapter's `_on_message` over Hermes's `BasePlatformAdapter` (`handle_message`, the
session guard and task it starts, `_handle_message_while_active` and its inline dispatch of a command),
Hermes's busy-session handler and busy command route (`_handle_active_session_busy_message`, its
interrupt, `_hm_busy_slash_or_photo`, `_busy_queue_command`, `_enqueue_fifo`) over its own
`SessionState`, and its post-turn drain (`GatewayTurnMixin._run_agent_drain_pending`).

Stand-ins: the bridge (writes and sends are recorded); the agent and its turn (a turn records its
event and runs until the fixture ends it or the agent is interrupted); the runner's routing (a command
to its busy route, anything else to a turn) and the step that runs each follow-up its drain hands
back; its checks before a busy input is queued (authorization, bot, mute and plugin commands,
compression in flight, the busy ack, the busy mode: Hermes's default `interrupt`) and its session map.
No gateway is bootstrapped, no model runs and no session authority is set up.

Prints one JSON object: the turns run in order, the queue and interrupts at each step, the replies,
the messages acknowledged and what was left once the session's task ended."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

SOURCE = Path(os.environ["ENCLOS_HERMES_SOURCE"]).resolve()
sys.path[:0] = [str(SOURCE), str(Path(__file__).resolve().parents[1]), str(Path(__file__).resolve().parent)]

ANSWERS = ('About held task t_1 "Write the weekly report": Which client is it for?\nMy answer: Acme',
           'About held task t_2 "Book the venue": Which venue?\nMy answer: The library',
           'About held task t_3 "Pay the invoice"\nMy answer: Yes',
           'About held task t_4 "Call the plumber": look into it and tell me what you need from me.')


async def main(folder: Path) -> dict:
    from enclos.adapter import EnclosAdapter
    from gateway.config import Platform, PlatformConfig
    from gateway.platforms.base import SendResult
    from gateway.run import GatewayRunner
    from gateway.run_busy import GatewayBusySessionMixin
    from gateway.run_inbound import GatewayInboundMixin
    from gateway.run_inbound_transcription import GatewayInboundTranscriptionMixin as Transcription
    from gateway.run_turn import GatewayTurnMixin
    from gateway.run_turn_prepare import GatewayTurnPrepareMixin
    from gateway.session_state import SessionState
    from native_source_fixture import verify

    class Agent:
        def __init__(self):
            self.interrupts, self.release = [], None

        def interrupt(self, text=None):
            self.interrupts.append(text)
            self.release.set()

    async def nothing(*_):
        return False, None

    class Runner(GatewayBusySessionMixin, Transcription):
        _BUSY_QUEUE_MAX_PENDING, _BusySteerOutcome = 32, GatewayRunner._BusySteerOutcome
        _run_agent_drain_pending = GatewayTurnMixin._run_agent_drain_pending
        _run_still_current_fn = GatewayTurnPrepareMixin._run_still_current_fn
        _hm_busy_slash_or_photo = GatewayInboundMixin._hm_busy_slash_or_photo
        # Admit the fixture's person on both the legacy and prepared busy paths.
        _is_user_authorized_for_source = lambda *args, **kwargs: True

        async def _authorize_source_prepared(self, *args, **kwargs):
            return True

        _admit_bot_message_for_source = _admit_bot_chain = lambda *_: True
        _mute_drops = lambda *_: False
        _effective_busy_input_mode = _effective_busy_text_mode = lambda *_: "interrupt"  # Hermes's default
        _hm_busy_plugin_command = nothing

        def __init__(self, adapter):
            self.adapter, self._sessions, self._draining, self.agent = adapter, {}, False, Agent()
            self.turns, self.running = [], asyncio.Event()

        def _session_state(self, key):
            return self._sessions.setdefault(key, SessionState())

        def _peek_session_state(self, key):
            return self._sessions.get(key)

        def _delivery_adapter_for(self, source):
            return self.adapter

        async def _session_has_compression_in_flight(self, key):
            return False

        async def handle(self, event):
            """A command to Hermes's busy route; else a turn, then each follow-up the post-turn drain
            hands back, as `GatewayTurnMixin._run_agent` runs them."""
            source, key = event.source, self.adapter._event_session_key(event)
            if event.get_command():
                return (await self._hm_busy_slash_or_photo(event, source, key))[1]
            while event is not None:
                self._session_state(key).turn.agent = self.agent
                self.turns.append({"text": event.text, "key": key})
                self.agent.release = asyncio.Event()
                self.running.set()
                await self.agent.release.wait()
                self.running.clear()
                event, _ = await self._run_agent_drain_pending({"final_response": ""}, self.adapter, source, key)
            self._session_state(key).turn.agent = None

    Platform._add_pseudo_member("enclos")  # as Hermes names a registered plugin platform
    adapter = EnclosAdapter(PlatformConfig(enabled=True, extra={"socket": str(folder / "main.sock"),
                                                                "token": "fixture"}))
    runner = Runner(adapter)
    adapter.set_message_handler(runner.handle)
    adapter.set_busy_session_handler(runner._handle_active_session_busy_message)
    written, replies = [], []

    async def write(message):
        written.append(message)
        return True

    async def send(chat_id, content, **_):
        replies.append(content)
        return SendResult(success=True, message_id=f"r-{len(replies)}")
    adapter._write, adapter.send = write, send

    ids = iter(range(1, 100))

    async def deliver(text):
        await adapter._on_message({"type": "message.in", "id": f"m-{next(ids)}", "conversation": "home",
                                   "person": "person", "text": text})

    async def until(test):
        for _ in range(1000):
            if test():
                return
            await asyncio.sleep(0.01)
        raise AssertionError(runner.turns)

    async def next_turn(count):
        runner.agent.release.set()
        await until(lambda: len(runner.turns) == count and runner.running.is_set())

    def step():
        key = runner.turns[0]["key"]
        slot, overflow = adapter._pending_messages.get(key), runner._overflow_queue(key) or []
        return {"queued": [event.text for event in ([slot] if slot else []) + list(overflow)],
                "interrupts": list(runner.agent.interrupts)}

    # The person's message starts a turn; two answers come while it runs, then an ordinary message.
    await deliver("Plan my week")
    await until(runner.running.is_set)
    await deliver(ANSWERS[0])
    await deliver(ANSWERS[1])
    steps = {"answered": step()}
    # Only the ordinary input's interrupt should release the first turn.
    # Calling next_turn here would also release it if admission failed.
    await deliver("Actually, plan only Monday")
    await until(lambda: len(runner.turns) == 2 and runner.running.is_set())
    steps["redirected"] = step()
    await next_turn(3)
    await next_turn(4)
    # Nothing runs: an answer starts the turn, and another comes while it runs.
    key = runner.turns[0]["key"]
    runner.agent.release.set()
    await until(lambda: key not in adapter._active_sessions)
    await deliver(ANSWERS[2])
    await until(lambda: len(runner.turns) == 5 and runner.running.is_set())
    await deliver(ANSWERS[3])
    steps["answer_runs"] = step()
    await next_turn(6)
    runner.agent.release.set()
    await until(lambda: key not in adapter._active_sessions
                and (adapter._session_tasks.get(key) is None or adapter._session_tasks[key].done()))
    left = {"slot": key in adapter._pending_messages, "overflow": len(runner._overflow_queue(key) or []),
            "active": key in adapter._active_sessions, "interrupt_records": sorted(adapter._interrupts.pending)}
    verify()
    return {"key": key, "steps": steps, "turns": runner.turns, "interrupts": runner.agent.interrupts,
            "replies": replies, "acked": [m["of"] for m in written if m.get("type") == "ack"], "left": left}


with tempfile.TemporaryDirectory() as temporary:
    home = Path(temporary) / "hermes"
    home.mkdir()
    os.environ.update(HERMES_HOME=str(home), HERMES_KANBAN_HOME=str(home),
                      HERMES_GATEWAY_BUSY_ACK_ENABLED="false")  # the busy ack, stood in for: none
    for pin in ("HERMES_KANBAN_DB", "HERMES_KANBAN_BOARD", "HERMES_KANBAN_TASK", "HERMES_PROFILE"):
        os.environ.pop(pin, None)
    print(json.dumps(asyncio.run(main(Path(temporary)))))
