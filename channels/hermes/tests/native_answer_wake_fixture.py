"""Answers to held tasks, woken through Hermes's own busy-session admission (run by
`test_held_tasks.NativeHermesAnswerWakes`, with a real Hermes checkout).

Real: the enclos adapter over Hermes's `BasePlatformAdapter` (`handle_message`,
`_handle_message_while_active`, its pending slot), Hermes's kanban board in a temporary home,
and the busy-session handler of Hermes's `GatewayRunner` (`GatewayBusySessionMixin`: its
internal-event admission, `_queue_or_replace_pending_event`, `_enqueue_fifo`,
`_promote_queued_event`) over its own `SessionState`. Stand-ins: the runner's configuration
checks before a busy input is queued (authorization, bot and mute gates, the busy mode), and its
session map. No gateway is bootstrapped and no model runs; the turn in progress is the base
adapter's guard of a running session. The session authority's durable FIFO (a gateway with a
`state.db`) is not set up here, so this shows the in-process lane only.

Prints one JSON object: the session keys, the FIFO after each step, and the turns drained."""
import asyncio
import json
import os
import sys
import tempfile
import types
from pathlib import Path

SOURCE = Path(os.environ["ENCLOS_HERMES_SOURCE"]).resolve()
ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(SOURCE), str(ROOT), str(Path(__file__).resolve().parent)]
# Never bootstrap a gateway: the busy handler reads only this sentinel from it.
run = sys.modules["gateway.run"] = types.ModuleType("gateway.run")
run._AGENT_PENDING_SENTINEL = object()


async def main(folder: Path) -> dict:
    from enclos import asks, held_tasks
    from enclos.adapter import EnclosAdapter
    from gateway.config import Platform, PlatformConfig
    from gateway.platforms.event import MessageEvent, MessageType
    from gateway.run_busy import GatewayBusySessionMixin
    from gateway.session_state import SessionState
    from hermes_cli.kanban_db_connect import connect
    from native_source_fixture import verify

    class Runner(GatewayBusySessionMixin):
        """Hermes's busy-session handler, as `GatewayRunner` has it."""
        _BUSY_QUEUE_MAX_PENDING = 32           # GatewayRunner's

        def __init__(self, adapter):
            self.adapter, self._sessions, self._draining = adapter, {}, False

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
            raise AssertionError("no turn starts while one runs")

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

    # A turn of the agent's Home conversation runs: the person's message started it.
    person = MessageEvent(text="Plan my week", message_type=MessageType.TEXT, source=adapter.build_source(
        chat_id="home", chat_name="home", chat_type="dm", user_id="person", user_name="person"))
    key = adapter._event_session_key(person)
    adapter._active_sessions[key] = asyncio.Event()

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

    # The turn ends: Hermes takes what is pending, one turn each, as its turn runner does
    # (gateway/run.py `_dequeue_pending_event`, then run_turn.py `_promote_queued_event`).
    turns = []
    pending = runner._promote_queued_event(key, adapter, adapter.get_pending_message(key))
    while pending is not None:
        turns.append(pending.text)
        pending = runner._promote_queued_event(key, adapter, adapter.get_pending_message(key))
    verify()
    return {"tasks": tasks, "key": key, "steps": steps, "turns": turns}


with tempfile.TemporaryDirectory() as temporary:
    home = Path(temporary) / "hermes"
    home.mkdir()
    os.environ.update(HERMES_HOME=str(home), HERMES_KANBAN_HOME=str(home))
    for pin in ("HERMES_KANBAN_DB", "HERMES_KANBAN_BOARD", "HERMES_KANBAN_TASK", "HERMES_PROFILE"):
        os.environ.pop(pin, None)
    print(json.dumps(asyncio.run(main(Path(temporary)))))
