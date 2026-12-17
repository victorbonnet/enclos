"""Answers to held tasks, woken through Hermes's own in-process busy-session lane and run after
the turn in progress (run by `test_held_tasks.NativeHermesAnswerWakes`, with a real Hermes checkout).

Real: the enclos adapter over Hermes's `BasePlatformAdapter` (`handle_message`, the session
guard and background task it starts for the person's message, `_handle_message_while_active`, its
pending slot, and its drain once the handler returns), Hermes's kanban board in a temporary home,
the busy-session handler of Hermes's `GatewayRunner` (`GatewayBusySessionMixin`: its
internal-event admission, `_queue_or_replace_pending_event`, `_enqueue_fifo`) over its own
`SessionState`, and what Hermes runs after a turn ends: `GatewayTurnMixin._run_agent_drain_pending`
(the slot dequeued, the FIFO's next event promoted into it).

Stand-ins: the agent's turn (it records the event it was given; the person's turn waits until the
fixture ends it) and the step that runs the follow-up `_run_agent_drain_pending` hands back
(`_run_agent_queued_followup`, which prepares and runs a model turn); the runner's configuration
checks before a busy input is queued (authorization, bot and mute gates, the busy mode) and its
session map. No gateway is bootstrapped, no model runs, and no session authority is set up: this
shows the in-process lane only, not a gateway whose profile has a session authority.

Prints one JSON object: the session keys, the FIFO after each step, the turns the stand-in ran, and
what was left queued once the session's task ended."""
import asyncio
import json
import os
import sys
import tempfile
from pathlib import Path

SOURCE = Path(os.environ["ENCLOS_HERMES_SOURCE"]).resolve()
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SOURCE), str(ROOT), str(Path(__file__).resolve().parent)]


async def main(folder: Path) -> dict:
    from enclos import asks, held_tasks
    from enclos.adapter import EnclosAdapter
    from gateway.config import Platform, PlatformConfig
    from gateway.platforms.event import MessageEvent, MessageType
    from gateway.run_busy import GatewayBusySessionMixin
    from gateway.run_inbound_transcription import GatewayInboundTranscriptionMixin
    from gateway.run_turn import GatewayTurnMixin
    from gateway.run_turn_prepare import GatewayTurnPrepareMixin
    from gateway.session_state import SessionState
    from hermes_cli.kanban_db_connect import connect
    from native_source_fixture import verify

    class Runner(GatewayBusySessionMixin):
        """Hermes's busy-session handler and post-turn drain, as `GatewayRunner` has them."""
        _BUSY_QUEUE_MAX_PENDING = 32           # GatewayRunner's
        _run_agent_drain_pending = GatewayTurnMixin._run_agent_drain_pending
        _run_still_current_fn = GatewayTurnPrepareMixin._run_still_current_fn
        _pending_event_audio_paths = GatewayInboundTranscriptionMixin._pending_event_audio_paths

        def __init__(self, adapter):
            self.adapter, self._sessions, self._draining = adapter, {}, False
            # Each turn the stand-in agent ran, in order.
            self.turns: list[dict] = []
            self.person_turn_runs, self.end_person_turn = asyncio.Event(), asyncio.Event()

        # GatewayRunner's session map (gateway/run.py).
        def _session_state(self, key):
            return self._sessions.setdefault(key, SessionState())

        def _peek_session_state(self, key):
            return self._sessions.get(key)

        def _delivery_adapter_for(self, source):
            return self.adapter

        # Configuration a gateway checks before it queues a busy input: passed.
        def _is_user_authorized_for_source(self, source, **_):
            return True

        def _admit_bot_message_for_source(self, source):
            return True

        def _admit_bot_chain(self, event):
            return True

        def _mute_drops(self, event):
            return False

        def _effective_busy_input_mode(self, source):
            return "interrupt"                 # Hermes's default `display.busy_input_mode`

        async def handle(self, event):
            """The adapter's message handler: a turn, then each follow-up Hermes's post-turn drain
            hands back, as `GatewayTurnMixin._run_agent` runs them (its recursion stood in for)."""
            source, key = event.source, self.adapter._event_session_key(event)
            while event is not None:
                result = await self.turn(event)
                event, _ = await self._run_agent_drain_pending(result, self.adapter, source, key)
            return None

        async def turn(self, event):
            """The agent's turn, stood in for: it records the event it was given."""
            self.turns.append({"text": event.text, "internal": bool(event.internal),
                               "key": self.adapter._event_session_key(event)})
            if not event.internal:
                self.person_turn_runs.set()
                await self.end_person_turn.wait()
            return {"final_response": "", "messages": []}

    # As Hermes names a registered plugin platform (`Platform._missing_`); the plugin's
    # `register` is not run here.
    Platform._add_pseudo_member("enclos")
    adapter = EnclosAdapter(PlatformConfig(enabled=True, extra={"socket": str(folder / "main.sock"),
                                                                "token": "fixture"}))
    runner = Runner(adapter)
    adapter.set_message_handler(runner.handle)
    adapter.set_busy_session_handler(runner._handle_active_session_busy_message)
    adapter._routines.home_channel = "home"

    # Two of the agent's tasks, held on Hermes's board, each asked about.
    kb = adapter._held.board.kb
    with connect() as conn:
        tasks = [kb.create_task(conn, title=title, assignee="writer", created_by="main")
                 for title in ("Write the weekly report", "Book the venue")]
        for task in tasks:
            assert kb.block_task(conn, task, reason="Which one?", kind="needs_input")
    held = {entry["task"]: entry for entry in adapter._held.board.read("main")}
    for task, decision in zip(tasks, ("Which client is the report for?", "Which venue?")):
        entry = held[task]
        adapter._asks.put(task, entry["since"], asks.validate(
            {"task": task, "decision": decision, "blocked": "It cannot go on without it."})[1],
            hold=entry[held_tasks.HOLD])

    async def write(message):
        if message["type"] in ("held_tasks", "held_tasks.snapshot"):
            adapter._held.acknowledged(message["id"])
        return True
    adapter._held.write = write
    adapter._held.bridge_supports = True

    # A turn of the agent's Home conversation runs: the person's message started it, through
    # Hermes's own dispatch.
    person = MessageEvent(text="Plan my week", message_type=MessageType.TEXT, source=adapter.build_source(
        chat_id="home", chat_name="home", chat_type="dm", user_id="person", user_name="person"))
    key = adapter._event_session_key(person)
    await adapter.handle_message(person)
    await asyncio.wait_for(runner.person_turn_runs.wait(), 10)

    def fifo():
        slot = adapter._pending_messages.get(key)
        overflow = runner._overflow_queue(key) or []
        return [{"text": event.text, "internal": event.internal, "control": event.allow_gateway_control,
                 "key": adapter._event_session_key(event)} for event in ([slot] if slot else []) + list(overflow)]

    steps = {}
    await adapter._held.refresh(force=True)
    steps["asked"] = fifo()
    # The person answers both, one after the other, while that turn runs.
    for task in tasks:
        entry = held[task]
        adapter._asks.settle(task, entry["since"], entry["title"], hold=entry[held_tasks.HOLD])
    await adapter._held.refresh(force=True)
    steps["answered"] = fifo()
    # Read again, then a reconnect (the bridge's connection ends; a new one is read), then a
    # restart (a new manager over the same asks file).
    await adapter._held.refresh(force=True)
    steps["read_again"] = fifo()
    adapter._held.stop()
    adapter._held.bridge_supports = True
    await adapter._held.refresh(force=True)
    steps["reconnected"] = fifo()
    restarted = asks.AttachmentManager("main", write, board=adapter._held.board)
    restarted.asks, restarted.bridge_supports = adapter._asks, True
    restarted.answered = adapter._held.answered
    adapter._held = restarted
    await restarted.refresh(force=True)
    steps["restarted"] = fifo()
    turns_before_end = len(runner.turns)

    # The person's turn ends: Hermes's post-turn drain decides what runs next, and the session's
    # task ends once nothing is left.
    runner.end_person_turn.set()
    for _ in range(1000):
        owner = adapter._session_tasks.get(key)
        if key not in adapter._active_sessions and (owner is None or owner.done()):
            break
        await asyncio.sleep(0.01)
    left = {"slot": key in adapter._pending_messages, "overflow": len(runner._overflow_queue(key) or []),
            "active": key in adapter._active_sessions}
    verify()
    return {"tasks": tasks, "key": key, "steps": steps, "turns_before_end": turns_before_end,
            "turns": runner.turns, "left": left}


with tempfile.TemporaryDirectory() as temporary:
    home = Path(temporary) / "hermes"
    home.mkdir()
    os.environ.update(HERMES_HOME=str(home), HERMES_KANBAN_HOME=str(home))
    for pin in ("HERMES_KANBAN_DB", "HERMES_KANBAN_BOARD", "HERMES_KANBAN_TASK", "HERMES_PROFILE"):
        os.environ.pop(pin, None)
    print(json.dumps(asyncio.run(main(Path(temporary)))))
