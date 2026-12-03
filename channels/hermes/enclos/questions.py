"""Native Hermes clarify cards; Hermes owns the wait, this channel owns delivery."""

import asyncio
import collections
import contextvars
import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import protocol, runtime_approvals, slash_confirms, visible
from .outbox import APPROVAL, MAYBE_APPROVAL, QUESTION

MAX_DEFINITION_BYTES = 24 * 1024
MAX_ANSWER_BYTES = 8 * 1024
MAX_CHOICES = 12
MAX_NATIVE_CHOICES = 4
TEXT_CHUNK_BYTES = 24 * 1024
MAX_APPROVAL_FRAME_BYTES = 24 * 1024
# Runtime approvals sent as text whose parts the outbox could not take yet, held for when
# it has room (`Manager.held_notices`): at most this many, as many as one agent's
# approvals may wait at once in the bridge.
MAX_HELD_NOTICES = 32
# The most of their text kept on disk (`Manager._store_held`), so a restart still sends
# it: encoded, under the outbox's bound for the file (`outbox.MAX_HELD_FILE_BYTES`). An
# approval past it is held in memory only, which the log says.
MAX_HELD_TEXT_BYTES = 2 * 1024 * 1024
HELD_VERSION = 1
_MESSAGE_ID = re.compile(r"^[0-9a-f-]{36}$")
# What the channel calls in Hermes's clarify registry (`tools/clarify_gateway.py`).
NATIVE_FUNCTIONS = ("get_pending", "resolve_gateway_clarify", "mark_awaiting_text")
NATIVE_SENTINELS = ("SKIPPED", "CANCELLED")
logger = logging.getLogger(__name__)


def _size(value) -> int:
    return len(json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))


def _text(value, name, lines):
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be nonblank text")
    if visible.has_hidden(value, lines):
        raise ValueError(f"{name} holds a hidden or control character")
    return value


def _command_text(value, name):
    """A runtime approval's command or reason: nonblank, no control character. Hidden
    characters are allowed: the app shows them written out, so the person reads the
    command that runs."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be nonblank text")
    if any((ord(c) < 32 and c not in "\r\n\t") or 127 <= ord(c) <= 159 for c in value):
        raise ValueError(f"{name} contains a control character")
    return value


def validate_definition(value):
    if not isinstance(value, dict):
        raise ValueError("question must be an object")
    protocol.check_id(value.get("id"), "question.id")
    _text(value.get("text"), "question.text", lines=True)
    choices = value.get("choices", [])
    if not isinstance(choices, list) or len(choices) > MAX_CHOICES:
        raise ValueError("question supports at most 12 choices")
    for index, label in enumerate(choices):
        _text(label, "choice", lines=False)
        if visible.bare(label) in (visible.bare(other) for other in choices[:index]):
            raise ValueError("choice labels must be distinct")
    if not isinstance(value.get("multiple", False), bool):
        raise ValueError("multiple must be a boolean")
    approval = value.get("approval")
    if approval is not None:
        if choices or value.get("multiple", False) or not isinstance(approval, dict):
            raise ValueError("runtime approvals have no question choices")
        _command_text(approval.get("command"), "approval.command")
        _command_text(approval.get("reason"), "approval.reason")
        actions = approval.get("actions")
        if (not isinstance(actions, list) or not actions or any(a not in runtime_approvals.ACTIONS for a in actions)
                or actions != [a for a in runtime_approvals.ACTIONS if a in actions] or "deny" not in actions
                or (actions != ["deny"] and "once" not in actions)
                or ("always" in actions and "session" not in actions)):
            raise ValueError("runtime approval actions must preserve the native order and scopes")
        if not isinstance(approval.get("smart_denied", False), bool):
            raise ValueError("smart_denied must be a boolean")
        if approval.get("smart_denied", False) and actions not in (["deny"], ["once", "deny"]):
            raise ValueError("smart deny only offers a one-operation override")
        # Shown with its hidden characters written out, the command must still fit.
        if len(visible.revealed(approval["command"]).encode("utf-8")) > MAX_DEFINITION_BYTES:
            raise ValueError("approval.command is too long to show in full")
        named = approval.get("patterns", [])
        if (not isinstance(named, list) or len(named) > runtime_approvals.MAX_PATTERNS
                or len(set(map(str, named))) != len(named)):
            raise ValueError("an approval names at most 16 distinct patterns")
        for pattern in named:
            _text(pattern, "approval.patterns", lines=False)
        if any(a in runtime_approvals.PATTERN_GRANTS for a in actions) and not named:
            raise ValueError("a session or always grant must name the patterns it covers")
    if _size(value) > MAX_DEFINITION_BYTES:
        raise ValueError("question exceeds 24 KiB")
    return value


def validate_answer(value, definition=None):
    if not isinstance(value, dict) or _size(value) > MAX_ANSWER_BYTES:
        raise ValueError("answer must be an object of at most 8 KiB")
    kind = value.get("kind")
    approval = definition.get("approval") if definition else None
    if kind == "approval":
        if (set(value) != {"kind", "action"} or value.get("action") not in runtime_approvals.ACTIONS
                or (definition is not None and (approval is None or value["action"] not in approval["actions"]))):
            raise ValueError("select an offered native approval action")
        return value
    if approval is not None:
        raise ValueError("runtime approval requires an explicit native approval action")
    if kind == "skip" and set(value) == {"kind"}:
        return value
    if kind == "text" and set(value) == {"kind", "text"}:
        _text(value.get("text"), "answer.text", lines=True)
        return value
    if kind != "choices" or set(value) != {"kind", "indices"}:
        raise ValueError("answer must select choices, supply text or skip")
    indices = value.get("indices")
    if (not isinstance(indices, list) or not indices or len(indices) > MAX_CHOICES
            or any(type(i) is not int or i < 0 or i >= MAX_CHOICES for i in indices)
            or len(set(indices)) != len(indices)):
        raise ValueError("select distinct choice indices")
    if definition is not None:
        if any(i >= len(definition["choices"]) for i in indices):
            raise ValueError("choice index is out of range")
        if not definition["multiple"] and len(indices) != 1:
            raise ValueError("select exactly one choice")
    return {"kind": "choices", "indices": sorted(indices)}


_warned_native = False


def _native():
    """Hermes's clarify registry, when it has everything the channel calls; else None,
    said once in the log, and questions go as text."""
    global _warned_native
    try:
        from tools import clarify_gateway
    except ImportError:
        clarify_gateway = None
    missing = [name for name in NATIVE_FUNCTIONS if not callable(getattr(clarify_gateway, name, None))]
    missing += [name for name in NATIVE_SENTINELS if not isinstance(getattr(clarify_gateway, name, None), str)]
    if clarify_gateway is not None and not missing:
        return clarify_gateway
    if not _warned_native:
        _warned_native = True
        logger.warning("Hermes's clarify registry lacks %s: app questions are sent as text",
                       ", ".join(missing) if clarify_gateway is not None else "tools.clarify_gateway")
    return None


def _hermes_text(key, default, **values):
    """Hermes's own translated text for `key`, or `default` where it has none."""
    try:
        from agent.i18n import t
        text = t(key, **values)
        return default if not isinstance(text, str) or text == key else text
    except Exception:
        return default


def _card_text(question):
    # Only Hermes's exact translated suffix is presentation, never prose/markdown inference.
    suffix = _hermes_text("gateway.clarify.skip_hint", "")
    return question.removesuffix("\n" + suffix) if suffix else question


def _chunks(text):
    chunk, size = [], 0
    for char in text:
        width = len(char.encode("utf-8"))
        if size + width > TEXT_CHUNK_BYTES:
            yield "".join(chunk)
            chunk, size = [], 0
        chunk.append(char)
        size += width
    if chunk:
        yield "".join(chunk)


def _confirm(card):
    """Whether `card` shows a command confirmation of Hermes's."""
    return isinstance(card.entry, slash_confirms.Binding)


async def _join(tasks):
    """Waits for each of `tasks` to end. Unlike `asyncio.gather`, a waiter cancelled
    cancels none of them: two stops may await the same task, and cancelling one leaves it
    to the other. What each raised is retrieved and dropped, as `gather` with
    `return_exceptions` would."""
    tasks = set(tasks)
    if not tasks:
        return
    done, _ = await asyncio.wait(tasks)
    for task in done:
        if not task.cancelled():
            task.exception()


@dataclass
class Card:
    definition: dict
    conversation: str
    native_id: str
    session_key: str
    entry: Any
    native: Any
    ask_id: str
    state: str = "pending"
    answer: dict | None = None
    update: dict | None = None
    queued: bool = False
    # Whether the outbox keeps room for this card's outcome (`Manager.reserved`): from
    # the save of its ask to the save of its first update.
    reserved: bool = False
    # The write of its ask to the bridge (`Manager._emit`), a task of its own that the
    # caller, cancelled, does not cut off; its updates are written after it ends.
    ask_write: asyncio.Task | None = None


@dataclass
class HeldNotice:
    """A runtime approval sent as text (`Manager.approval_text_fallback`): the parts the
    outbox has not taken yet, in order, each (its message's id, its text), and whether a
    part was lost (a send that raised, which may or may not have kept it). `stored`:
    whether the last keep of those held on disk (`Manager._store_held`) kept it; `said`,
    whether the log said it could not be."""
    request_id: str | None
    chat_id: str
    metadata: dict
    parts: collections.deque = field(default_factory=collections.deque)
    lost: bool = False
    stored: bool = False
    said: bool = False


@dataclass
class HeldPart:
    """The part of a held approval a `send` is for (`HELD_PART`): the adapter's `send`
    keeps it under `id`, and calls `kept` the moment its outbox keeps it, before it writes
    it to the bridge, so the part leaves what is held on disk before the bridge can
    acknowledge it."""
    chat_id: str
    id: str
    text: str
    kept: Any


# Set by `Manager._send_held` around each send of a held part: read by the adapter's
# `send` (`EnclosAdapter.send`), for that very text alone.
HELD_PART: contextvars.ContextVar[HeldPart | None] = contextvars.ContextVar("enclos_held_part", default=None)


class Manager:
    """Questions of one channel. `outbox` keeps what the bridge has not acknowledged,
    `write` sends a message to the connected bridge, `send` delivers chat text, and
    `decisions` checks the bridge's signature of each runtime-approval decision
    (`decisions.Verifier`, ADR 0060): without it, runtime approvals have no buttons.
    `approval_extra` is the platform's settings, where Hermes reads who administers the
    chat a runtime approval belongs to."""

    def __init__(self, outbox, write, send, native=_native,
                 approvals_native=runtime_approvals.native_api, decisions=None,
                 confirms_native=slash_confirms.native, approval_extra=None):
        self.outbox = outbox
        self.write = write
        self.send = send
        self.native = native
        self.bridge_supports = False
        self.bridge_runtime_supports = False
        self.approvals_native = approvals_native
        self.decisions = decisions
        self.approval_extra = approval_extra
        self.confirms_native = confirms_native
        self.approval_ids: set[str] = set()
        self.cards: dict[str, Card] = {}
        self.tasks: set[asyncio.Task] = set()
        # A confirmed command running: not cancelled when the channel closes.
        self.confirm_runs: set[asyncio.Task] = set()
        self.orphan_retries: set[str] = set()
        # Runtime approvals whose card closed with the outcome not known
        # (`_outcome_unknown`) and whose conversation is not told so yet, by question:
        # the card, and why it closed (`_settle`'s `unknown`). Whoever sends the notice
        # takes it from here first, so it is sent once (`_tell_unknown`).
        self.untold: dict[str, tuple[Card, str]] = {}
        # Those notices being sent: not cancelled when the channel closes, which awaits them.
        self.notices: set[asyncio.Task] = set()
        # Runtime approvals sent as text whose parts the outbox could not take (it was
        # full), oldest first: sent, in order, as it frees room (`outbox_freed`), at the
        # bridge's next hello (`resend_owed`) and at the next `close`. Kept on disk beside
        # the outbox while any is held (`_store_held`), and held again by the next process
        # (`_load_held`), within `MAX_HELD_TEXT_BYTES`.
        self.held_notices: collections.deque[HeldNotice] = collections.deque()
        # Whether the outbox may keep held text on disk (`_store_held`): what the last
        # keep kept, or what it found as this channel began.
        self.held_on_disk = False
        # One sender of those at a time, so their parts keep their order; and the tasks
        # that send them beside the connection, which `close` awaits.
        self.held_lock = asyncio.Lock()
        self.held_sends: set[asyncio.Task] = set()
        # The writes of cards' asks (`Card.ask_write`), which `close` awaits.
        self.ask_writes: set[asyncio.Task] = set()
        # The `close` calls under way. While one is, no card is published: a card asked
        # for then would follow the snapshot of the cards `close` closes, and its watcher
        # be cancelled with the others, leaving it waiting with nothing to close it.
        self.closing = 0
        # The ids of kept updates the outbox has as `MAYBE_APPROVAL` (`legacy_kinds`), read
        # at each replay: replayed only to a bridge that takes runtime approvals.
        self.maybe_approvals: frozenset[str] = frozenset()
        if outbox is not None:
            outbox.kind_of, outbox.held = self.kind_of, self.held
            outbox.reserved, outbox.check = self.reserved, self.check_record
            try:
                outbox.adopt(self.legacy_kinds)
            except OSError:
                # Its records keep counting as before: a runtime approval's record kept
                # with no kind may take the room of text until it is acknowledged.
                logger.warning("The outbox could not be read for the records kept before their kinds were; "
                               "those count as text", exc_info=True)
            self._load_held()

    def _load_held(self):
        """Holds again the approvals the process before this one held as text
        (`_store_held`), in order, for the bridge's next hello (`resend_owed`). A part the
        outbox keeps already was kept by that process just before it could say so: it is
        not sent twice. What cannot be read is set aside and said: it is not sent."""
        try:
            value = self.outbox.held_text()
            if value is None:
                return
            self.held_on_disk = True
            notices = self._held_from(value)
            kept = self.outbox.ids()
        except (OSError, ValueError):
            logger.error("The runtime approvals held as text before this process could not be read; they are "
                         "not sent", exc_info=True)
            if self.held_on_disk:
                self.outbox.set_held_text_aside()
                self.held_on_disk = False
            return
        for notice in notices:
            notice.parts = collections.deque(part for part in notice.parts if part[0] not in kept)
            if notice.parts:
                self.held_notices.append(notice)
        if self.held_notices:
            logger.warning("%d runtime approvals held as text before this process are sent as the outbox has room",
                           len(self.held_notices))
        self._store_held()

    @staticmethod
    def _held_from(value):
        """The held approvals `value`, read from disk (`_store_held`); ValueError where it
        is not what this channel keeps. Each part fits one approval frame
        (`MAX_APPROVAL_FRAME_BYTES`), as each it holds does (`approval_text_fallback`): one
        past it, which the adapter's `send` refuses every time, would hold every approval
        behind it."""
        if (not isinstance(value, dict) or value.get("version") != HELD_VERSION
                or not isinstance(value.get("notices"), list) or len(value["notices"]) > MAX_HELD_NOTICES):
            raise ValueError("not the held approvals this channel keeps")
        notices = []
        for record in value["notices"]:
            if not isinstance(record, dict):
                raise ValueError("a held approval is no object")
            chat_id, request_id, parts = record.get("chat_id"), record.get("request_id"), record.get("parts")
            if (not isinstance(chat_id, str) or not (request_id is None or isinstance(request_id, str))
                    or not isinstance(record.get("lost"), bool) or not isinstance(parts, list) or not parts):
                raise ValueError("a held approval without its conversation, request or parts")
            for part in parts:
                if (not isinstance(part, list) or len(part) != 2 or not isinstance(part[0], str)
                        or not _MESSAGE_ID.match(part[0]) or not isinstance(part[1], str)
                        or protocol.unsendable(message := protocol.message_out(chat_id, part[1]))
                        or len(protocol.encode_line(message)) > MAX_APPROVAL_FRAME_BYTES):
                    raise ValueError("a held approval's part is not one the bridge takes in one approval frame")
            notices.append(HeldNotice(request_id, chat_id, {"is_approval_prompt": True},
                                      collections.deque(tuple(part) for part in parts), record["lost"],
                                      stored=True))
        return notices

    def _store_held(self):
        """Keeps on disk the approvals held as text (`held_notices`), in order, each with
        the parts not kept yet, within `MAX_HELD_TEXT_BYTES`: one that would take it past
        is held in memory only, said once in the log, and lost if the process ends first;
        so is every one where the disk fails, said each time. Nothing is written where
        nothing is held, or was: the outbox keeps no file then."""
        if self.outbox is None or not (self.held_notices or self.held_on_disk):
            return
        records, size = [], 0
        for notice in self.held_notices:
            record = {"request_id": notice.request_id, "chat_id": notice.chat_id, "lost": notice.lost,
                      "parts": [list(part) for part in notice.parts]}
            width = len(json.dumps(record, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
            notice.stored = size + width <= MAX_HELD_TEXT_BYTES
            if notice.stored:
                records.append(record)
                size += width
            elif not notice.said:
                notice.said = True
                logger.error("Runtime approval %s, held as text, is too long to keep on disk beside the others "
                             "held: it is lost if the process ends before the outbox has room for it",
                             notice.request_id)
        try:
            self.outbox.keep_held_text({"version": HELD_VERSION, "notices": records} if records else None)
            self.held_on_disk = bool(records)
        except OSError:
            for notice in self.held_notices:
                notice.stored = False
            if self.held_notices:
                logger.error("The runtime approvals held as text could not be kept on disk: %d are lost if the "
                             "process ends before the outbox has room for them", len(self.held_notices),
                             exc_info=True)
            else:
                # The file still names parts the outbox has kept since: the next process
                # finds them kept (`_load_held`), unless the bridge acknowledged them first.
                logger.error("What is held as text could not be kept on disk as it is now: a part the bridge "
                             "has acknowledged since may be sent again by the next process", exc_info=True)

    def kind_of(self, message):
        """The kind the outbox keeps `message` under (`Outbox.put`): a runtime
        approval's ask or update is kept as one (`APPROVAL`), so a restarted channel,
        holding no card, still knows it for one (`prepare_replay`); any other question
        message as an ordinary question's (`QUESTION`), so a restarted channel, its ask
        acknowledged, does not read it as one that may be a runtime approval's
        (`legacy_kinds`), and sends it to the bridges this channel sends it to now
        (`can_deliver`). Text has no kind."""
        if not message["type"].startswith("question."):
            return None
        return APPROVAL if self._approval(message) else QUESTION

    def held(self):
        """The kinds of kept messages the bridge last connected cannot take, so never
        acknowledges (`Outbox.held`): a runtime approval's, without `runtime_approvals`,
        and those that may be one (`MAYBE_APPROVAL`). The outbox counts them apart,
        whichever card, if any, they are of: saved for a bridge that takes runtime
        approvals, they would otherwise keep a bridge without them from ever saving the
        notice it can read, with an outbox of one slot full of them. They stay kept for a
        bridge that can take them, and the outbox keeps at most its limit of them; one
        past it waits unsaved, as in a full outbox, unless room was kept for it
        (`reserved`)."""
        return frozenset() if self.bridge_runtime_supports else frozenset({APPROVAL, MAYBE_APPROVAL})

    def reserved(self):
        """By kind, the room the outbox keeps for outcomes not saved yet (`Outbox.put`'s
        `reserve`): one for each runtime approval's card from the save of its ask to the
        save of its first update. A card published is so never closed with its outcome
        unsaved for want of room, which a restart would lose: the bridge would then read
        `expired`, not what Hermes or the app decided."""
        return {APPROVAL: sum(1 for card in self.cards.values() if card.reserved)}

    @staticmethod
    def check_record(message):
        """Raises ValueError for a kept question message the replay cannot read
        (`Outbox.check`): an ask without its question and its id, an update without its
        question, its state, or with an answer that is no object. The outbox sets it aside."""
        if message["type"] == "question.ask":
            question = message.get("question")
            if not isinstance(question, dict) or not isinstance(question.get("id"), str):
                raise ValueError("a question's ask without its question")
        elif message["type"] == "question.update":
            if not isinstance(message.get("question"), str) or not isinstance(message.get("state"), str):
                raise ValueError("a question's update without its question or state")
            if message.get("answer") is not None and not isinstance(message["answer"], dict):
                raise ValueError("a question's update whose answer is no object")

    @staticmethod
    def legacy_kinds(records):
        """By id, the kind of each question message kept with none (by the plugin before
        kinds were kept), from what it says (`Outbox.adopt`; `records` is every kept message,
        as (kind, message), oldest first). A runtime approval's: an ask with an approval,
        an update `resolved` or with an approval's answer, or one of a question whose ask
        is a runtime approval's. Another question's (`QUESTION`): its ask, an update with
        another answer, `skipped`, or one of a question whose ask is not a runtime
        approval's; kept so, it is still read as one once that ask is acknowledged. Any
        other update (`cancelled`, `expired` or `pending`, no answer, no ask kept) may be
        either: it is kept as `MAYBE_APPROVAL`, held like a runtime approval's for a bridge
        that takes them, as its being an approval's outcome sent to a bridge that took none
        is what this channel does not do; its question is not taken for a runtime
        approval's for all that (`prepare_replay`), so a bridge that asks about it still
        reads that it is over (`sync`). Only records kept with no kind are read so: one the
        channel kept since (`kind_of`) has the kind it knew."""
        approvals, others = set(), set()
        for kind, message in records:
            if message["type"] == "question.ask":
                question = message["question"]
                (approvals if kind == APPROVAL or question.get("approval") else others).add(question["id"])
            elif message["type"] == "question.update" and kind == APPROVAL:
                approvals.add(message["question"])
        kinds = {}
        for kind, message in records:
            if kind is not None:
                continue
            if message["type"] == "question.ask":
                kinds[message["id"]] = APPROVAL if message["question"].get("approval") else QUESTION
            elif message["type"] == "question.update":
                answer = message.get("answer") or {}
                if (message["question"] in approvals or message["state"] == "resolved"
                        or answer.get("kind") == "approval"):
                    kinds[message["id"]] = APPROVAL
                elif message["question"] in others or answer or message["state"] == "skipped":
                    kinds[message["id"]] = QUESTION
                else:
                    kinds[message["id"]] = MAYBE_APPROVAL
        return kinds

    @property
    def available(self):
        return self.bridge_supports and self.native() is not None

    @property
    def confirms_available(self):
        return self.bridge_supports and self.confirms_native() is not None

    @property
    def approvals_available(self):
        return (self.bridge_runtime_supports and self.decisions is not None
                and self.approvals_native() is not None)

    def _approval(self, message):
        """Whether `message`, a question message, is a runtime approval's."""
        if message["type"] == "question.ask":
            return bool(message["question"].get("approval"))
        return (message.get("question") in self.approval_ids or message.get("state") == "resolved"
                or (message.get("answer") or {}).get("kind") == "approval")

    def can_deliver(self, message):
        if not message["type"].startswith("question."):
            return True
        if self._approval(message) or message["id"] in self.maybe_approvals:
            return self.bridge_runtime_supports
        if message["type"] == "question.ask":
            return self.bridge_supports
        return self.bridge_supports or self.bridge_runtime_supports

    def _queue(self, message, reserve=False, reserved=False):
        flags = {name: True for name, value in (("reserve", reserve), ("reserved", reserved)) if value}
        try:
            return self.outbox.put(message, **flags)
        except OSError:
            logger.warning("A question update could not be saved", exc_info=True)
            return False

    async def _emit(self, message, card=None, reserve=False):
        """Saves `message` and writes it where the bridge takes it. With `card`, whose ask
        `message` is, the card is watched from its save on (`_watch_published`), before
        the write is awaited: a caller cancelled while the write waits leaves a card the
        bridge may keep, which its watcher still closes with what Hermes reports, its kept
        room (`reserved`) then taken by that outcome. With `reserve`, it is saved only with
        room kept for the card's outcome, which the card holds from then on. No await
        separates the save, the room kept and the watch.

        The ask is written by a task of its own (`Card.ask_write`), which the caller,
        cancelled before or while it waits for the adapter's write lock, does not cut off;
        the card's updates are written only once it ends (`_ask_written`). The bridge
        acknowledges, and so drops, an update of a question it does not know (`not_found`):
        an update written before its ask would lose the card's outcome."""
        if not self._queue(message, reserve=reserve):
            return False
        if card is None:
            if self.can_deliver(message):
                await self.write(message)
            return True
        card.reserved = reserve
        self._watch_published(card)
        if self.can_deliver(message):
            card.ask_write = task = asyncio.create_task(self.write(message))
            self.ask_writes.add(task)
            task.add_done_callback(self._ask_write_ended)
            await asyncio.shield(task)
        return True

    def _ask_write_ended(self, task):
        self.ask_writes.discard(task)
        if not task.cancelled() and task.exception() is not None:
            # Raised to the caller too, where it still waits: logged for the one cancelled.
            logger.warning("A question's ask could not be written to the bridge; it is kept for its next "
                           "connection", exc_info=task.exception())

    @staticmethod
    async def _ask_written(card):
        """Waits until `card`'s ask has been written (`_emit`), or its write has ended
        otherwise, so its update follows it on the connection. Cancelling the waiter does
        not cancel that write."""
        task = card.ask_write if card is not None else None
        if task is not None and not task.done():
            await asyncio.wait({task})

    def _queue_update(self, card, update):
        """Saves `update`, an update of `card`, in the room kept for its outcome where
        the card holds it (`reserved`), which this save then takes."""
        saved = self._queue(update, reserved=card.reserved)
        if saved:
            card.reserved = False
        return saved

    def _track(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def approval_text_fallback(self, prompt, denied=False):
        """The approval as text, for a runtime approval no card shows: the command
        whole, and that the app cannot decide it (typed approval commands are not
        passed on), so that it was denied (`denied`), or that the runtime denies it if
        no decision reaches it before it stops waiting. In one message where it fits one
        frame (`runtime_approvals.fallback_message`), so it takes one slot of the outbox;
        else in parts (`runtime_approvals.fallback_chunks`).

        True once the outbox keeps all of it. A part the outbox cannot take now (it is
        full, or failed before it kept it: `send` reports a failure only where it kept
        nothing) is held, with the parts after it, behind the approvals held before
        (`held_notices`), and sent as the outbox frees room: False then, as it is not
        kept yet. Held on disk beside the outbox too (`_store_held`), so the next process
        sends it where this one ends first; where it cannot be (past
        `MAX_HELD_TEXT_BYTES`, or the disk fails), the log says it is lost then. False
        too, held nowhere, for text the bridge would refuse whatever the room, or past
        `MAX_HELD_NOTICES`."""
        def fits(text):
            return len(protocol.encode_line(protocol.message_out(prompt.chat_id, text))) <= MAX_APPROVAL_FRAME_BYTES
        request_id = getattr(prompt, "request_id", None)
        whole = runtime_approvals.fallback_message(prompt, fits, denied)
        parts = [whole] if whole is not None else list(runtime_approvals.fallback_chunks(prompt, fits, denied))
        reason = next(filter(None, (protocol.unsendable(protocol.message_out(prompt.chat_id, part))
                                    for part in parts)), None)
        if reason:
            logger.error("Runtime approval %s cannot be sent as text: %s", request_id, reason)
            return False
        if len(self.held_notices) >= MAX_HELD_NOTICES:
            logger.error("Runtime approval %s cannot be sent as text: %d approvals already wait for room in "
                         "the outbox", request_id, len(self.held_notices))
            return False
        notice = HeldNotice(request_id, prompt.chat_id, {**(prompt.metadata or {}), "is_approval_prompt": True},
                            collections.deque((protocol.new_id(), part) for part in parts))
        self.held_notices.append(notice)
        await self._send_held()
        if notice.parts:
            logger.warning("Runtime approval %s could not be sent as text whole: the outbox has no room for %d "
                           "of its %d messages, which are sent as it frees room%s", request_id, len(notice.parts),
                           len(parts), ", and kept on disk until then" if notice.stored
                           else ", and lost if the process ends first")
        return not notice.parts and not notice.lost

    def _part_kept(self, notice, part):
        """`part` of `notice`, which `send` was given, is kept by the outbox: it leaves
        what is held, on disk too, before any await. Once only: the adapter's `send` says
        so as its outbox keeps it (`HELD_PART`), and `_send_held` once `send` reports it."""
        if notice.parts and notice.parts[0] is part:
            notice.parts.popleft()
            if not notice.parts and self.held_notices and self.held_notices[0] is notice:
                self.held_notices.popleft()
            self._store_held()

    async def _send_held(self):
        """Sends the parts of the approvals held as text (`held_notices`), oldest first,
        until the outbox takes no more: one sender at a time (`held_lock`), so each part
        follows the one before it. A part is let go once the outbox keeps it (`_part_kept`),
        or once its send raised or was cancelled, which may have kept it: never sent twice,
        it is then lost (`HeldNotice.lost`), said in the log. Each is sent under the id it
        was given when held, so the next process, finding it kept already, does not send it
        again (`_load_held`). What the outbox cannot take now stays held, on disk too
        (`_store_held`)."""
        async with self.held_lock:
            while self.held_notices:
                notice = self.held_notices[0]
                while notice.parts:
                    part = notice.parts[0]
                    token = HELD_PART.set(HeldPart(notice.chat_id, part[0], part[1],
                                                   lambda notice=notice, part=part: self._part_kept(notice, part)))
                    try:
                        result = await self.send(notice.chat_id, part[1], metadata=notice.metadata)
                    except BaseException as error:
                        if notice.parts and notice.parts[0] is part:
                            notice.lost = True
                            self._part_kept(notice, part)
                        if not isinstance(error, Exception):
                            raise
                        logger.exception("A part of runtime approval %s, sent as text, could not be sent; it is not "
                                         "sent again, as it may have been kept", notice.request_id)
                        continue
                    finally:
                        HELD_PART.reset(token)
                    if not getattr(result, "success", False):
                        if any(not (held.stored or held.said) for held in self.held_notices):
                            self._store_held()
                        return
                    self._part_kept(notice, part)
                if self.held_notices and self.held_notices[0] is notice:
                    self.held_notices.popleft()
                    self._store_held()

    def _start_held(self):
        """Sends what is held (`_send_held`) beside the caller, which goes on reading the
        bridge: a task `close` awaits."""
        if not self.held_notices:
            return
        task = asyncio.create_task(self._send_held())
        self.held_sends.add(task)
        task.add_done_callback(self.held_sends.discard)

    async def _unshown(self, prompt):
        """No card shows `prompt`, and nothing else in the app can decide it: it is
        denied at once where Hermes resolves its exact request, else by Hermes's timeout
        if no decision reaches it before; the person reads which, with the command. A
        Deny Hermes fails on is not said to be denied: Hermes may or may not have taken it.
        False, logged, when the text could not be sent, whether the send failed or raised;
        nothing it raises leaves here."""
        request_id = getattr(prompt, "request_id", None)
        try:
            native = self.approvals_native() if request_id else None
            denied = native is not None and native.resolve_gateway_approval_card(
                prompt.session_key, "deny", request_id) == 1
        except Exception:
            logger.warning("Hermes failed denying runtime approval %s, which no card shows; its text does not "
                           "say it was denied", request_id, exc_info=True)
            denied = False
        try:
            if await self.approval_text_fallback(prompt, denied):
                return True
            logger.error("Runtime approval %s, which no card shows, could not be sent as text whole", request_id)
        except Exception:
            logger.exception("Runtime approval %s, which no card shows, could not be sent as text", request_id)
        return False

    async def ask_approval(self, prompt):
        if not self.approvals_available or not getattr(prompt, "request_id", None):
            return await self._unshown(prompt), None
        if self.closing:
            # The channel is stopping: no card is published that its teardown would not
            # close. Nothing else in the app can decide it, as for any approval no card
            # shows. No await separates this check from the card's registration below.
            logger.warning("Runtime approval %s came while the channel stops; it is sent as text",
                           prompt.request_id)
            return await self._unshown(prompt), None
        native = self.approvals_native()
        try:
            matching = [row for row in native.list_gateway_approvals(prompt.session_key)
                        if row.get("request_id") == prompt.request_id]
        except Exception:
            # Which request this is cannot be read: no card is bound to it, and the person
            # still reads it, denied by its exact request where Hermes confirms that.
            logger.warning("Hermes's approval queue could not be read for runtime approval %s; sending it as text",
                           prompt.request_id, exc_info=True)
            return await self._unshown(prompt), None
        if len(matching) != 1:
            # Never bind to another pending request, and never report a card nobody
            # sees as delivered: Hermes believes the whole command was shown.
            logger.warning("Runtime approval %s has %d native matches; sending it as text",
                           prompt.request_id, len(matching))
            return await self._unshown(prompt), None
        if matching[0].get("command") != prompt.command:
            # Hermes's display command is redacted: a card shows only one
            # that is the very command its request runs. Otherwise the person
            # would approve what they did not read.
            logger.warning("Runtime approval %s shows a command other than the one it runs; it is denied",
                           prompt.request_id)
            return await self._unshown(prompt), None
        binding = runtime_approvals.Binding(native, prompt, prompt.request_id, prompt.session_key, matching[0],
                                            extra=self.approval_extra)
        # Only what Hermes lets the app answer is offered: where it reserves approving
        # for people it names, the card offers Deny alone.
        definition = runtime_approvals.definition(prompt, protocol.new_id(), matching[0], binding.refusal)
        try:
            validate_definition(definition)
        except ValueError as error:
            logger.warning("Runtime approval %s cannot be a card (%s); it is denied", prompt.request_id, error)
            return await self._unshown(prompt), None
        try:
            observing = binding.observe()
        except Exception:
            logger.warning("Hermes failed registering an observer of runtime approval %s; sending it as text",
                           prompt.request_id, exc_info=True)
            return await self._unshown(prompt), None
        if not observing:
            logger.warning("Runtime approval %s settled before it could be observed; sending it as text",
                           prompt.request_id)
            return await self._unshown(prompt), None
        ask = protocol.message("question.ask", conversation=prompt.chat_id, question=definition)
        card = Card(definition, prompt.chat_id, prompt.request_id, prompt.session_key, binding, native, ask["id"])
        self.cards[definition["id"]] = card
        self.approval_ids.add(definition["id"])
        # Saved only with room kept for its outcome (`reserved`): a card whose outcome could
        # find no room is not published, as in a full outbox. Once saved, it is watched
        # whether or not this call, awaiting its write, is cancelled (`_emit`).
        if not await self._emit(ask, card=card, reserve=True):
            # Nothing was sent: no card, and nothing of it to send later. Hermes has no way
            # to remove the observer, which goes with its request; it now updates a dropped
            # binding. As any approval no card shows, nothing else in the app can decide it:
            # it is denied by its exact request and sent as text, which says so where Hermes
            # confirms the Deny. An outbox of one slot never has room for an ask and its
            # outcome, so every approval it is asked for goes so; text, which needs one
            # slot, still finds it while the outbox is empty.
            self.cards.pop(definition["id"], None)
            self.approval_ids.discard(definition["id"])
            logger.warning("Runtime approval %s found no room in the outbox for its card and its outcome, or "
                           "could not be saved: no card shows it, so it is denied and sent as text",
                           prompt.request_id)
            return await self._unshown(prompt), None
        return True, definition["id"]

    def _watch_published(self, card):
        """Watches `card`, its ask just saved (`_emit`), before that ask is written: a
        `close` then under way cancels this watcher with the others, and none outlives it.
        A card closed already is not watched."""
        if card.state == "pending":
            self._track(self._watch(card))

    async def ask(self, chat_id, question, choices, clarify_id, session_key, metadata=None):
        native = self.native()
        if not self.available or self.closing:
            # While the channel stops, as Hermes's own text: no card its teardown would miss.
            return await self.text_fallback(chat_id, question, choices, clarify_id, metadata)
        entry = native.get_pending(clarify_id)
        if entry is None:
            return True  # An interrupt already retired the native wait before delivery.
        if entry.session_key != session_key or list(entry.choices or []) != list(choices or []):
            # Not the waiter Hermes describes: no card to bind, but the person still sees it.
            logger.warning("A clarify call does not match its pending entry: sent as text")
            return await self.text_fallback(chat_id, question, choices, clarify_id, metadata)
        definition = {"id": protocol.new_id(), "text": _card_text(question),
                      "choices": list(choices or []), "multiple": bool(entry.multi_select)}
        try:
            if len(definition["choices"]) > MAX_NATIVE_CHOICES:
                raise ValueError("native clarify supports at most four choices")
            validate_definition(definition)
        except ValueError:
            return await self.text_fallback(chat_id, question, choices, clarify_id, metadata)
        message = protocol.message("question.ask", conversation=chat_id, question=definition)
        card = Card(definition, chat_id, clarify_id, session_key, entry, native, message["id"])
        self.cards[definition["id"]] = card
        # The entry stays as Hermes made it: a choice question takes an option's number
        # or text, or "skip", from the composer, and other prose cancels it (the app's
        # Other answers through `question.answer`); an open question takes any text.
        if not await self._emit(message, card=card):
            self.cards.pop(definition["id"], None)
            return False
        return True

    async def ask_confirm(self, chat_id, title, message, session_key, confirm_id):
        """A command confirmation of Hermes's (`slash_confirms`) as a question card or,
        where no card can show it, as the channel's own text, which a reply in the
        composer answers. False when Hermes has no such confirmation pending, or the
        text could not be sent either: Hermes then sends its own text."""
        native = self.confirms_native()
        entry = slash_confirms.pending(native, session_key, confirm_id) if native is not None else None
        if entry is None:
            if native is not None:
                logger.warning("Command confirmation %s is not pending in Hermes; Hermes sends its text", confirm_id)
            return False
        choices = slash_confirms.offered(str(entry.get("command") or ""))
        text = slash_confirms.prompt_text(title, message, choices)
        # While the channel stops, as text: no card its teardown would miss.
        if (self.bridge_supports and not self.closing
                and await self._confirm_card(chat_id, text, session_key, confirm_id, native)):
            return True
        return await self._confirm_text(chat_id, text, choices, confirm_id)

    async def _confirm_card(self, chat_id, text, session_key, confirm_id, native):
        binding = slash_confirms.bind(native, session_key, confirm_id)
        if binding is None:
            return False
        definition = slash_confirms.definition(protocol.new_id(), text, binding.choices)
        try:
            validate_definition(definition)
        except ValueError as error:
            logger.warning("Command confirmation %s cannot be a card (%s); it is sent as text", confirm_id, error)
            return False
        ask = protocol.message("question.ask", conversation=chat_id, question=definition)
        card = Card(definition, chat_id, confirm_id, session_key, binding, native, ask["id"])
        self.cards[definition["id"]] = card
        # Hermes drops a confirmation without telling its adapter (a session reset, a
        # newer one), and stops taking an answer after five minutes: the watcher
        # closes the card when either happens.
        if not await self._emit(ask, card=card):
            self.cards.pop(definition["id"], None)
            return False
        return True

    async def answer_typed_confirm(self, chat_id, session_keys, text):
        """A reply typed in the composer to a command confirmation of one of
        `session_keys`, while a turn runs and the channel keeps the reply from Hermes
        (an approval word, which Hermes could read as a runtime approval's decision by
        the time it reads it): answered as Hermes would answer it, through the card's
        binding when there is a card. False when no confirmation waits or the text is
        no reply to it, and the message goes on to Hermes."""
        native = self.confirms_native()
        if native is None:
            return False
        for key in session_keys:
            entry = slash_confirms.pending(native, key) if key else None
            if entry is None:
                continue
            choices = slash_confirms.offered(str(entry.get("command") or ""))
            choice = slash_confirms.typed_choice(text, choices)
            if choice is None:
                return False
            card = next((c for c in self.cards.values() if _confirm(c) and c.state == "pending"
                         and c.session_key == key and c.native_id == entry.get("confirm_id")), None)
            try:
                if card is not None:
                    # The agent's report, as for any reply typed in the composer.
                    reply = await card.entry.resolve(choice)
                else:
                    reply = await native.resolve(key, entry.get("confirm_id"), choice)
            except Exception:
                logger.exception("Hermes could not resolve command confirmation %s", entry.get("confirm_id"))
                return True
            await self._confirm_reply(chat_id, reply, entry.get("confirm_id"), entry.get("command"))
            return True
        return False

    async def text_fallback(self, chat_id, question, choices, clarify_id, metadata=None):
        """Hermes's own numbered text (`BasePlatformAdapter.send_clarify`), with every
        label whole: an oversized question is split across messages, never cut."""
        native = self.native()
        if choices:
            entry = None
            if native is not None:
                native.mark_awaiting_text(clarify_id)
                entry = native.get_pending(clarify_id)
            else:
                try:
                    from tools.clarify_gateway import mark_awaiting_text
                    mark_awaiting_text(clarify_id)
                except ImportError:
                    pass
            multi = bool(getattr(entry, "multi_select", False))
            hint = (_hermes_text("gateway.clarify.hint_multi",
                                 "Reply with choice numbers (for example 1,3), or type your answer.")
                    if multi else _hermes_text("gateway.clarify.hint_single",
                                               "Reply with a choice number, or type your answer."))
            numbered = [_hermes_text("gateway.clarify.option_line", f"{i}. {c}", index=i, choice=c)
                        for i, c in enumerate(choices, start=1)]
            body = "\n".join([_hermes_text("gateway.clarify.question", question, question=question),
                              "", *numbered, "", hint])
        else:
            body = _hermes_text("gateway.clarify.question", question, question=question)
        for chunk in _chunks(body):
            result = await self.send(chat_id, chunk, metadata=metadata)
            if not result.success:
                return False
        return True

    def _live(self, card):
        if card.definition.get("approval") or _confirm(card):
            return card.entry.pending()
        return (card.native.get_pending(card.native_id) is card.entry
                and card.entry.session_key == card.session_key and not card.entry.event.is_set()
                and list(card.entry.choices or []) == card.definition["choices"]
                and bool(card.entry.multi_select) == card.definition["multiple"])

    def _observed(self, card):
        """What the runtime made of the card; for a runtime approval or a confirmation,
        None while it waits."""
        if card.definition.get("approval") or _confirm(card):
            return card.entry.observed()
        raw = card.entry.response
        if raw == card.native.SKIPPED:
            return "skipped", None
        if raw == card.native.CANCELLED:
            return "cancelled", None
        if raw is None:
            return "expired", None
        labels = card.definition["choices"]
        selected = None
        if card.definition["multiple"]:
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, list) and parsed and all(isinstance(label, str) and label in labels for label in parsed):
                    selected = [labels.index(label) for label in parsed]
            except (ValueError, TypeError):
                pass
        elif raw in labels:
            selected = [labels.index(raw)]
        answer = {"kind": "choices", "indices": selected} if selected else {"kind": "text", "text": raw}
        try:
            answer = validate_answer(answer, card.definition)
        except ValueError:
            # Hermes accepted text outside the app's bounded contract: the agent has its
            # answer, so the card says answered, without the text it cannot carry.
            return "answered", None
        return "answered", answer

    async def _settle(self, card, state, answer=None, of=None, unknown=None):
        """Closes `card` with `state` and `answer` where it is pending, and sends its
        update, answering `of`. `unknown` says why the channel closes it, where it does so
        without the runtime's outcome: "unread" (Hermes's queue could not be read) or
        "stopped" (the channel stops). A runtime approval this commit closes with the
        outcome not known (`_outcome_unknown`) is then owed its notice (`untold`), recorded
        with the commit, before any await: a watcher or a stopping channel that the
        update's delivery lets run first finds it owed."""
        if card.state == "pending":
            if isinstance(card.entry, runtime_approvals.Binding):
                # A runtime approval: an outcome the channel inferred (a request gone, a
                # queue that cannot be read, the channel stopping) gives way to Hermes's
                # report where that reached the observer before this commit, which no
                # await separates from it. The app's own decision, which Hermes's resolver
                # confirmed (`answered`), stays.
                concluded = card.entry.conclude((state, answer))
                if state != "answered":
                    state, answer = concluded
            card.state, card.answer = state, answer
            if unknown is not None and self._outcome_unknown(card):
                self.untold[card.definition["id"]] = card, unknown
        fields = {"question": card.definition["id"], "state": card.state}
        if card.answer is not None:
            fields["answer"] = card.answer
        if of is not None:
            fields["of"] = of
        update = protocol.message("question.update", **fields)
        saved = self._queue_update(card, update)
        if saved or of is not None or card.update is None or not card.queued:
            card.update, card.queued = update, saved
        # Otherwise a report answering no request (a sync's) found no room, after an
        # update saved before, which says the same: the card keeps that one, which its
        # acknowledgement releases, rather than one saved nowhere and tried again.
        if saved and self.can_deliver(update):
            await self._write_update(update, card)
        return saved

    def _save(self, card):
        """Saves `card`'s update in the outbox where it could not be saved before: True
        where this call saved it. One already saved is never saved twice: the watcher,
        the channel stopping and the next connection each try it, none awaiting between
        the check and the save."""
        if card.update is None or card.queued:
            return False
        card.queued = self._queue_update(card, card.update)
        return card.queued

    def _save_unsaved(self, leave_room=False):
        """Tries again to save each card's update that could not be saved (an outbox
        full or failing): those saved now, which the caller writes to the bridge.

        With `leave_room` (the outbox freed room, or a bridge said hello), an update the
        connected bridge cannot take (`can_deliver`) waits while a notice is owed or
        being sent: saved first, it would take the room the notice needs, and this
        bridge, which can take the notice, would never acknowledge the update to free
        it again. It is saved once no notice is owed (`_notice_sent`, `outbox_freed`),
        at the next connection or at the next `close`."""
        hold = leave_room and self._notices_owed()
        return [card for card in list(self.cards.values())
                if not (hold and card.update is not None and not self.can_deliver(card.update))
                and self._save(card)]

    def _notices_owed(self):
        """Whether a notice is owed (`untold`), or being sent by a task other than the
        caller's (`notices`)."""
        if self.untold:
            return True
        current = asyncio.current_task() if self.notices else None
        return any(task is not current and not task.done() for task in self.notices)

    async def _write_update(self, update, card=None):
        """Writes `update`, a question update of `card` saved in the outbox, to the bridge,
        once `card`'s ask has been written (`_ask_written`). A write that delivers nothing
        (`write` returns False: no bridge connected, or its connection failed) is logged;
        the update reaches the bridge at its next connection. What `write` raises is raised."""
        await self._ask_written(card)
        if await self.write(update) is False:
            logger.warning("The update of question %s could not be delivered to the bridge; it is kept for its "
                           "next connection", update.get("question"))

    @staticmethod
    def _outcome_unknown(card):
        """Whether `card`, a runtime approval, closed as cancelled with no report of
        Hermes's, after a decision Hermes's resolver raised on (`uncertain`): whether
        Hermes took that decision is not known."""
        entry = card.entry
        return (isinstance(entry, runtime_approvals.Binding) and card.state == "cancelled" and entry.uncertain
                and entry.unreported)

    def _unread(self, card, since, now):
        """A runtime approval whose request Hermes's queue could not be read for, failing
        since `since` (None at the first failure): None while the card may still wait for
        Hermes's report, which needs no read, else the outcome it closes with. A read that
        fails says nothing of the outcome, and Hermes may still be waiting: the card closes
        as cancelled, which says the card closed, never as resolved, which would say Hermes
        settled it. After a decision whose outcome is not known (`uncertain`: one sent from
        the app, or the channel's own Deny), the watcher also says so in the conversation,
        naming whose decision it was (`runtime_approvals.unknown_closed`)."""
        if since is None:
            logger.warning("Runtime approval %s could not be read; its card waits for Hermes's report",
                           card.definition["id"], exc_info=True)
            return None
        if now - since < runtime_approvals.UNREADABLE_GRACE_SECONDS:
            return None
        logger.error("Runtime approval %s could not be read for %.0f seconds; its card is closed%s",
                     card.definition["id"], now - since,
                     ", and whether Hermes took the decision its resolver failed on is not known"
                     if card.entry.uncertain else "", exc_info=True)
        return "cancelled", None

    async def _settle_watched(self, card, state, answer=None, unknown=None):
        """`_settle` from a watcher, which nothing awaits: a delivery to the bridge that
        raises is logged, never raised, as is one that delivers nothing (`_write_update`).
        An update saved in the outbox reaches the bridge at its next connection; one that
        could not be saved is retried by the watcher."""
        try:
            await self._settle(card, state, answer, unknown=unknown)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("The update of question %s could not be delivered to the bridge%s",
                             card.definition["id"], "; it is kept for its next connection" if card.queued else "")

    async def _deliver_watched(self, message, card=None):
        """`_write_update` from a watcher: a delivery that raises is logged, never raised,
        as is one that delivers nothing."""
        try:
            await self._write_update(message, card)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("The update of question %s could not be delivered to the bridge; it is kept for "
                             "its next connection", message.get("question"))

    async def _notice(self, card, text, what):
        """Sends `text` to `card`'s conversation. A send that fails, or raises, is logged
        as `what` that could not be sent, and never raised. Whether it was sent."""
        try:
            result = await self.send(card.conversation, text)
        except Exception:
            logger.exception("%s of runtime approval %s could not be sent", what, card.definition["id"])
            return False
        if not getattr(result, "success", False):
            logger.error("%s of runtime approval %s could not be sent: %s", what, card.definition["id"],
                         getattr(result, "error", None))
            return False
        return True

    async def _tell_unknown(self, card):
        """Tells `card`'s conversation that whether Hermes took the decision its resolver
        failed on is not known, naming whose decision it was and why the card closed,
        where its close left that owed (`untold`); else nothing. The notice is taken from
        `untold` before any await, so a watcher and the channel stopping never both send
        it. Its send runs as a task of its own that cancelling the watcher does not cut
        off: the channel, stopping, awaits it (`close`), as long as the adapter's write
        waits for the bridge to read it, which is bounded once the channel stops."""
        task = self._start_notice(card)
        if task is not None:
            await asyncio.shield(task)

    def _start_notice(self, card):
        """Starts sending the notice `card` is owed (`_tell_unknown`), taken from `untold`
        with no await: the task sending it, or None where none is owed."""
        owed = self.untold.pop(card.definition["id"], None)
        if owed is None:
            return None
        task = asyncio.create_task(self._send_owed(card, owed[1]))
        self.notices.add(task)
        task.add_done_callback(self.notices.discard)
        return task

    async def _send_owed(self, card, why):
        """Sends the notice `card` was owed, closed for `why`. The adapter's `send` saves
        the message in the outbox before it reports success, and reports a failure only
        where it saved nothing (an outbox full, or one that failed before it kept the
        message, `Outbox.put`): such a notice is owed again (`untold`), sent once the
        bridge acknowledges a message the outbox kept (`outbox_freed`), at its next
        connection (`resend_owed`) or the next `close`, so it is never lost to a failure
        that kept nothing, nor sent twice. A send that raises may have saved it: it is
        logged and not sent again."""
        question = card.definition["id"]
        text = runtime_approvals.unknown_closed(card.entry.uncertain_by, stopped=why == "stopped")
        try:
            result = await self.send(card.conversation, text)
        except Exception:
            logger.exception("Why the card of runtime approval %s closed could not be sent; it is not sent again, "
                             "as it may have been saved", question)
            return False
        if getattr(result, "success", False):
            self._notice_sent()
            return True
        self.untold.setdefault(question, (card, why))
        logger.error("Why the card of runtime approval %s closed could not be sent: %s; it is sent once the "
                     "outbox has room, at the bridge's next connection or when the channel stops again",
                     question, getattr(result, "error", None))
        return False

    def _notice_sent(self):
        """A notice was saved and written: the last owed, an update held back for it
        (`_save_unsaved`'s `leave_room`) is saved now where the outbox has room, its
        acknowledgement perhaps read while this notice was still being written. Only
        such an update: the connected bridge cannot take it, so nothing is written."""
        if self._notices_owed():
            return
        for card in list(self.cards.values()):
            if card.update is not None and not self.can_deliver(card.update):
                self._save(card)

    def resend_owed(self):
        """At a bridge's hello: sends each notice still owed, one whose send saved nothing,
        or one a `close` cancelled had not sent, then the approvals held as text
        (`held_notices`). Not awaited: the connection goes on reading the bridge, and
        `close` awaits it."""
        for card, _ in list(self.untold.values()):
            self._start_notice(card)
        self._start_held()

    async def outbox_freed(self):
        """The bridge acknowledged a message the outbox kept, or refused one it set aside
        (`bad_message`), or its hello's replay is written, which may have set records
        aside, and it has room again: an update it could not take is saved now
        and written, before the notices still owed are started, so they follow it in the
        outbox. With no watcher left to retry them (the channel stopped once), they would
        otherwise wait for another connection or stop. An update this bridge cannot take
        (it lacks `runtime_approvals`) waits for the notices instead (`_save_unsaved`'s
        `leave_room`): this bridge reads a notice, never that update. Each is saved once
        (`_save`, `_start_notice`): where the outbox is full again, what it cannot take
        stays for the next acknowledgement. The approvals held as text (`held_notices`)
        go last, in order."""
        for card in self._save_unsaved(leave_room=True):
            if self.can_deliver(card.update):
                await self._deliver_watched(card.update, card)
        self.resend_owed()

    async def _approval_text(self, card, denied, what):
        """`card`'s approval as text (`approval_text_fallback`); a send that fails, or
        raises, is logged as `what` that could not be sent, and never raised."""
        try:
            if await self.approval_text_fallback(card.entry.prompt, denied):
                return True
            logger.error("%s of runtime approval %s could not be sent as text", what, card.definition["id"])
        except Exception:
            logger.exception("%s of runtime approval %s could not be sent as text", what, card.definition["id"])
        return False

    async def _watch(self, card):
        unread_since = None
        try:
            while card.state == "pending":
                # A runtime approval or a confirmation is watched for its outcome; a
                # question, for its end.
                approval = card.definition.get("approval")
                watched = approval or _confirm(card)
                unread = False
                try:
                    observed = self._observed(card) if watched or not self._live(card) else None
                    unread_since = None
                except Exception:
                    if not approval:
                        raise
                    now = time.monotonic()
                    observed = self._unread(card, unread_since, now)
                    unread_since = now if unread_since is None else unread_since
                    unread = True
                if observed is not None:
                    # A delivery that fails keeps neither the notice nor the watcher from
                    # going on. Where the card closes cancelled with the outcome not known,
                    # the person reads that, and whose decision it was; a report of
                    # Hermes's that reached the observer meanwhile closed it instead, and
                    # says the outcome. The notice is owed from the commit on: the channel,
                    # stopping while the update is delivered, sends it in the watcher's place.
                    await self._settle_watched(card, *observed, unknown="unread" if unread else None)
                    await self._tell_unknown(card)
                    break
                await asyncio.sleep(0.1)
        except asyncio.CancelledError:
            raise
        except Exception:
            # Hermes's entry is no longer what this channel reads (an upgrade changed it):
            # the card closes instead of staying open with nothing to answer it.
            logger.exception("A question's native entry could not be read; its card is cancelled")
            await self._settle_watched(card, "cancelled")
        # A refused card has no update: the bridge never kept it. One saved meanwhile by
        # the next connection (`prepare_replay`) is not saved again.
        while card.update is not None and not card.queued:
            await asyncio.sleep(0.25)
            if self._save(card) and self.can_deliver(card.update):
                await self._deliver_watched(card.update, card)

    async def answer(self, message):
        card = self.cards.get(message["question"])
        if card is None or card.conversation != message["conversation"]:
            await self.write(protocol.error("not_found", "Question is not available.", message["id"]))
            return
        try:
            answer = validate_answer(message["answer"], card.definition)
        except ValueError as error:
            await self.write(protocol.error("bad_message", str(error), message["id"]))
            return
        if card.definition.get("approval"):
            # Acted on only with the bridge's signature of this very decision
            # (ADR 0060): the agent can speak on this socket too.
            why = ("this channel has no key to check it with" if self.decisions is None
                   else self.decisions.check(message, card))
            if why is not None:
                await self._refuse_decision(card, message["id"], why)
                return
            await self._answer_approval(card, answer, message["id"])
            return
        if _confirm(card):
            await self._answer_confirm(card, answer, message["id"])
            return
        if card.state != "pending":
            await self._settle(card, card.state, card.answer, of=message["id"])
            return
        if not self._live(card):
            await self._settle(card, *self._observed(card), of=message["id"])
            return
        if answer["kind"] == "skip":
            raw, state, confirmed = card.native.SKIPPED, "skipped", None
        elif answer["kind"] == "text":
            raw, state, confirmed = answer["text"], "answered", answer
        else:
            labels = [card.entry.choices[i] for i in answer["indices"]]
            raw = json.dumps(labels, ensure_ascii=False) if card.entry.multi_select else labels[0]
            state, confirmed = "answered", answer
        if card.native.resolve_gateway_clarify(card.native_id, raw):
            await self._settle(card, state, confirmed, of=message["id"])
        else:
            await self._settle(card, *self._observed(card), of=message["id"])

    async def _answer_confirm(self, card, answer, request_id):
        """A confirmation answered from its card: resolved through Hermes's own
        `tools.slash_confirm.resolve`, as its button adapters do. A choice is the one
        it names; a skip cancels; text is read as Hermes reads a typed reply, or refused."""
        if card.state != "pending":
            await self._settle(card, card.state, card.answer, of=request_id)
            return
        observed = card.entry.observed()
        if observed is not None:
            await self._settled_then(card, observed, request_id)
            return
        if answer["kind"] == "skip":
            choice, settled = "cancel", ("skipped", None, request_id)
        elif answer["kind"] == "text":
            choice = slash_confirms.typed_choice(answer["text"], card.entry.choices)
            settled = ("answered", answer, request_id)
        else:
            choice, settled = card.entry.choices[answer["indices"][0]], ("answered", answer, request_id)
        if choice is None:
            await self.write(protocol.error("bad_message", slash_confirms.UNKNOWN_ANSWER, request_id))
            return
        # The command runs beside the connection, which goes on reading the bridge.
        task = asyncio.create_task(self._run_confirm(card, choice, settled))
        self.confirm_runs.add(task)
        task.add_done_callback(self.confirm_runs.discard)

    async def _run_confirm(self, card, choice, settled):
        try:
            reply = await card.entry.resolve(choice, settled)
        except Exception:
            logger.exception("Hermes could not resolve command confirmation %s", card.native_id)
            reply = None
        if card.entry.settled == settled:
            # The card closes before the command's reply, unless the watcher closed it already.
            if card.state == "pending":
                await self._settle(card, *settled)
        else:
            # Hermes took nothing from this answer (it expired, or was answered or dropped
            # meanwhile): the card's own state answers the request.
            await self._settled_then(card, card.entry.observed() or ("cancelled", None), settled[2])
        await self._confirm_reply(card.conversation, reply, card.native_id, card.entry.command)

    async def _settled_then(self, card, observed, request_id):
        """Closes `card` as Hermes left it, with the receipt of the answer that settled it
        when that was a device's, then answers `request_id` with the card's state."""
        if card.state == "pending":
            await self._settle(card, *observed)
        if observed[2:] != (request_id,):
            await self._settle(card, card.state, card.answer, of=request_id)

    async def _confirm_reply(self, chat_id, reply, confirm_id, command):
        """The confirmed command's own reply, when Hermes's resolver returns text, sent as
        Hermes's button adapters send it."""
        if not reply:
            return
        try:
            result = await self.send(chat_id, reply)
            sent = getattr(result, "success", False)
        except Exception:
            logger.exception("The reply of /%s (confirmation %s) could not be sent", command, confirm_id)
            return
        if not sent:
            logger.error("The reply of /%s (confirmation %s) could not be sent: %s", command, confirm_id,
                         getattr(result, "error", None))

    def _deny_exact(self, card, after):
        """Denies `card`'s request by its exact id, as the channel does wherever the app
        cannot decide it, `after` naming why. True where Hermes's resolver reports that it
        settled the Deny; False where Hermes shows the request settled or gone, so there
        is nothing to deny; None where the Deny is not confirmed: the request could not be
        read (it is denied all the same: the exact request's Deny settles nothing where it
        is gone), Hermes's resolver raised (it may have taken the Deny: `uncertain`), or it
        settled nothing. Nothing Hermes raises leaves here."""
        try:
            live = self._live(card)
        except Exception:
            logger.warning("Runtime approval %s could not be read after %s; it is denied by its exact request",
                           card.definition["id"], after, exc_info=True)
            live = None
        if live is False:
            return False
        try:
            if card.entry.resolve("deny"):
                return True
        except Exception:
            card.entry.unsure(runtime_approvals.AUTOMATIC)
            logger.warning("Hermes failed denying runtime approval %s after %s; its outcome is not known",
                           card.definition["id"], after, exc_info=True)
        return None

    async def _refuse_decision(self, card, request_id, why):
        """A decision without the bridge's signature, forged, altered or replayed: it
        is refused and logged, and its approval, while it waits, is denied, so that
        what was asked does not run on the word of whoever spoke on this socket. The
        refusal says the command was denied only where Hermes confirms the Deny; where
        it is not confirmed, the watcher closes the card as Hermes reports it."""
        logger.warning("A decision on runtime approval %s was refused: %s; the command is denied while it waits",
                       card.definition["id"], why)
        denied = self._deny_exact(card, "a refused decision") if card.state == "pending" else False
        if denied:
            # The agent's report, not the person's: no receipt of their request.
            await self._settle(card, "answered", {"kind": "approval", "action": "deny"})
        said = {True: runtime_approvals.NOT_SIGNED, False: runtime_approvals.NOT_SIGNED_CLOSED,
                None: runtime_approvals.NOT_SIGNED_UNCONFIRMED}[denied]
        await self.write(protocol.error("not_allowed", said, request_id))

    async def _unsettled(self, card, action, request_id):
        """Hermes was not asked to settle `card`'s request with `action`, or its resolver
        returned nothing settled, and its state cannot be read now: nothing was changed
        by this decision. A grant is refused, as one whose authority cannot be checked."""
        logger.warning("Runtime approval %s could not be read while deciding it; nothing was settled",
                       card.definition["id"], exc_info=True)
        if action == "deny":
            await self.write(protocol.error("internal", runtime_approvals.NOT_SETTLED_DENY, request_id))
        else:
            await self.write(protocol.error("not_allowed", runtime_approvals.NOT_SETTLED_GRANT, request_id))

    async def _resolver_failed(self, card, action, request_id):
        """Hermes's exact resolver raised on `action`. It may have settled the request
        with it before it raised, and a request that still shows as waiting does not say
        otherwise: the plugin cannot see whether Hermes committed the decision. The
        outcome is unknown, and no action is claimed; the watcher closes the card as Hermes
        reports it, and while it waits a decision may be sent again."""
        card.entry.unsure(runtime_approvals.APP)
        logger.warning("Hermes's resolver failed on a decision on runtime approval %s; its outcome is not "
                       "known", card.definition["id"], exc_info=True)
        await self.write(protocol.error("unknown", runtime_approvals.UNKNOWN_OUTCOME, request_id))

    async def _answer_approval(self, card, answer, request_id):
        if card.state != "pending":
            # A known outcome is replayed against this request: the bridge answers
            # the device with the card's state instead of leaving it uncertain.
            await self._settle(card, card.state, card.answer, of=request_id)
            return
        action = answer["action"]
        try:
            live = self._live(card)
        except Exception:
            await self._unsettled(card, action, request_id)
            return
        if live:
            why = card.entry.refusal(action)
            if why is not None:
                # Hermes reserves this answer for people it names, and nothing ties the
                # host's person to one, or Hermes does not show that it keeps who may
                # answer: refused, and the request goes on waiting for them (or the app's
                # Deny), as Hermes leaves it after a refused tap.
                logger.warning("A decision on runtime approval %s was refused: %s", card.definition["id"], why)
                await self.write(protocol.error("not_allowed", why, request_id))
                return
            try:
                resolved = card.entry.resolve(action)
            except Exception:
                await self._resolver_failed(card, action, request_id)
                return
            if resolved:
                # No await separates the exact resolver from durable correlated settlement.
                await self._settle(card, "answered", answer, of=request_id)
                return
            why = card.entry.refusal(action)
            if why is not None:
                # Hermes's own check, as it settled, refused it: the request still waits.
                await self.write(protocol.error("not_allowed", why, request_id))
                return
        try:
            observed = self._observed(card)
        except Exception:
            await self._unsettled(card, action, request_id)
            return
        if observed is not None:
            await self._settle(card, *observed, of=request_id)
            return
        # It reached the plugin, so not `agent_unavailable` (nothing sent);
        # this answer changed nothing, which `conflict` says
        await self.write(protocol.error("conflict",
            "The runtime approval was already resolved or is no longer available. Refresh to see it.", request_id))

    async def refused(self, of, code=None):
        """The bridge refused the message `of`. A refused ask (a conversation it does not
        know, too many questions waiting) would leave the agent waiting on a question
        nobody sees: the card is dropped and the question goes as Hermes's text. A refused
        runtime approval would leave Hermes waiting the same way, and nothing else in the
        app can decide it: it is denied at once, and the text says why."""
        card = next((c for c in self.cards.values() if c.ask_id == of), None)
        if card is None:
            return
        self.cards.pop(card.definition["id"], None)
        self.approval_ids.discard(card.definition["id"])
        card.state, card.reserved = "refused", False
        if _confirm(card):
            if self._live(card):
                await self._confirm_text(card.conversation, card.definition["text"], card.entry.choices,
                                         card.native_id)
            return
        if card.definition.get("approval"):
            await self._refused_approval(card, code)
            return
        if self._live(card):
            entry = card.entry
            await self.text_fallback(card.conversation, entry.question, entry.choices, card.native_id)

    async def _refused_approval(self, card, code):
        """The bridge refused `card`'s ask: no card shows the runtime approval, and nothing
        else in the app can decide it. It is denied at once, by its exact request, and the
        person is told, with what Hermes confirmed: denied where its resolver says it
        settled the Deny; otherwise (Hermes cannot be read, fails on the Deny, or settles
        nothing) that Hermes may or may not have taken it, and that the runtime denies it
        if no decision reaches it before it stops waiting. A request Hermes shows settled
        or gone has nothing to say. Nothing Hermes raises here reaches the connection, and
        a text that cannot be sent is logged."""
        denied = self._deny_exact(card, "its card was refused")
        if denied is False:
            return
        if code == "not_allowed":
            await self._notice(card, runtime_approvals.NOT_ANSWERABLE if denied
                               else runtime_approvals.NOT_ANSWERABLE_WAITING, "Why its card was refused")
        else:
            await self._approval_text(card, bool(denied), "The refused card")

    async def sync(self, ids):
        """The state of each of `ids` the bridge asks about. An outcome the runtime has
        already reported for a runtime approval (`Binding.observe`) needs no read and is
        reported first. A card whose runtime entry cannot be read otherwise is reported
        waiting: a read that fails says nothing of its outcome, and its watcher, which goes
        on, closes it as the runtime reports. Nothing the runtime raises here reaches the
        connection.

        A question the channel holds no card for is over: it reads `expired`, unless the
        outbox keeps its outcome for this bridge (`_kept_outcomes`), kept before a restart
        and written at its hello's replay, which this `expired` would only contradict."""
        kept = None
        for question_id in ids:
            card = self.cards.get(question_id)
            if card is None:
                if kept is None:
                    kept = self._kept_outcomes()
                if question_id not in kept:
                    await self._emit(protocol.message("question.update", question=question_id, state="expired"))
                continue
            if card.state != "pending":
                await self._settle(card, card.state, card.answer)
                continue
            try:
                live = self._live(card)
                observed = None if live else self._observed(card)
            except Exception:
                logger.warning("Question %s could not be read during a sync; it is reported waiting, and its "
                               "watcher closes it as the runtime reports", question_id, exc_info=True)
                live, observed = True, None
            if live:
                await self._emit(protocol.message("question.update", question=question_id, state="pending"))
            elif observed is not None:
                await self._settle(card, *observed)

    def _kept_outcomes(self):
        """The questions whose outcome the outbox keeps for the connected bridge: a
        terminal update it can take (`can_deliver`), so written to it at its hello's replay
        or as it was saved, and kept until it acknowledges it. None where the outbox cannot
        be listed: a question the channel holds no card for then reads `expired`."""
        try:
            pending = self.outbox.pending() if self.outbox is not None else []
        except OSError:
            logger.warning("The outbox could not be read during a sync; a question with no card reads expired",
                           exc_info=True)
            pending = []
        return frozenset(m["question"] for m in pending if m["type"] == "question.update"
                         and m["state"] != "pending" and self.can_deliver(m))

    def prepare_replay(self):
        # An update that could not be saved (the channel stopping with its outbox full
        # among others) is saved now where it can be, and replayed with the rest; one this
        # bridge cannot take waits while a notice it can take is owed (`_save_unsaved`).
        self._save_unsaved(leave_room=True)
        # A record the replay cannot read is set aside here (`check_record`).
        pending = self.outbox.pending()
        # A runtime approval's update the outbox kept as one (`kind_of`, `legacy_kinds`) is
        # known for one after a restart too, its ask acknowledged or not: replayed only to a
        # bridge that takes `runtime_approvals` (`can_deliver`). So is one that may be one
        # (`MAYBE_APPROVAL`), whose question is not taken for a runtime approval's for all that.
        approvals = self.outbox.kept(APPROVAL)
        self.maybe_approvals = self.outbox.kept(MAYBE_APPROVAL)
        self.approval_ids.update(m["question"] for m in pending
                                 if m["type"] == "question.update" and m["id"] in approvals)
        settled = {m["question"] for m in pending if m["type"] == "question.update" and m["state"] != "pending"}
        # A restarted adapter has no watcher for an ask the bridge has never seen.
        # Put its expiry after the ask, so even a hello-time empty sync cannot strand it.
        for message in pending:
            if message["type"] == "question.ask":
                question_id = message["question"]["id"]
                if message["question"].get("approval"):
                    self.approval_ids.add(question_id)
                if question_id not in self.cards and question_id not in settled:
                    update = protocol.message("question.update", question=question_id, state="expired")
                    if not self._queue(update) and question_id not in self.orphan_retries:
                        self.orphan_retries.add(question_id)
                        self._track(self._retry_orphan(update))
                    settled.add(question_id)
        return self.outbox.pending()

    async def _retry_orphan(self, update):
        try:
            while True:
                await asyncio.sleep(0.25)
                if self._queue(update):
                    if self.can_deliver(update):
                        await self.write(update)
                    return
        finally:
            self.orphan_retries.discard(update["question"])

    async def fallback_cards(self):
        """At a bridge's hello, each waiting card it cannot show goes as text. Nothing the
        runtime raises for one card reaches the connection, or keeps the others."""
        for card in list(self.cards.values()):
            if card.state != "pending":
                continue
            try:
                await self._fallback_card(card)
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Question %s, which this bridge cannot show, could not be sent as text; its "
                                 "watcher closes it as the runtime reports", card.definition["id"])

    async def _fallback_card(self, card):
        if card.definition.get("approval"):
            if self.approvals_available:
                return
            # This bridge cannot decide it, and expires its card: denied by its exact
            # request, also when it cannot be read, and said denied only where Hermes
            # confirms it.
            denied = self._deny_exact(card, "a bridge that cannot decide it connected")
            if denied is False:
                return
            if denied:
                await self._settle(card, "answered", {"kind": "approval", "action": "deny"})
            await self._approval_text(card, bool(denied), "The card this bridge cannot show")
        elif _confirm(card):
            if not self.confirms_available and self._live(card):
                await self._confirm_text(card.conversation, card.definition["text"],
                                         card.entry.choices, card.native_id)
        elif not self.available and self._live(card):
            await self.text_fallback(card.conversation, card.entry.question, card.entry.choices,
                                     card.native_id)

    def acknowledge(self, message_id):
        # Once the bridge persisted a terminal update, it no longer includes this
        # question in reconnect sync. Release completed cards' potentially long labels.
        for question_id, card in list(self.cards.items()):
            if card.state != "pending" and card.update and card.update["id"] == message_id:
                self.cards.pop(question_id)
                # Its terminal update is stored: nothing of this approval is sent again.
                self.approval_ids.discard(question_id)

    async def _confirm_text(self, chat_id, text, choices, confirm_id):
        """A confirmation no card shows, as text a reply in the composer answers."""
        for chunk in _chunks(slash_confirms.fallback_text(text, choices)):
            result = await self.send(chat_id, chunk)
            if not getattr(result, "success", False):
                logger.warning("Command confirmation %s could not be sent to conversation %s as text: %s",
                               confirm_id, chat_id, getattr(result, "error", None))
                return False
        return True

    async def retire(self, native_id):
        for card in self.cards.values():
            if (card.native_id == native_id and card.state == "pending" and not card.definition.get("approval")
                    and not _confirm(card)):
                await self._settle(card, *self._observed(card))

    async def close(self):
        """The channel stops: a question still waiting is cancelled in Hermes too, so the
        agent is not left waiting on a card that says it was cancelled. A runtime approval
        still waiting is not resolved here: its card says cancelled; one whose outcome the
        runtime has already reported closes with it, whether or not its queue can be read,
        as does one whose report reached the channel before its card closed here
        (`runtime_approvals.Binding.conclude`). A card whose runtime entry cannot be read
        otherwise is cancelled too, and the watchers stop whatever the runtime raises, so
        the adapter goes on closing its bridge and server. A runtime approval cancelled
        here after a decision whose outcome is not known (`_outcome_unknown`) is explained
        in its conversation, as its watcher explains it; nothing is decided again. So is
        one its watcher closed so just before, unread, whose notice the watcher had not yet
        sent (`untold`), and a notice the watcher had started is awaited, not cut off: each
        is sent once. How long a write to the bridge waits for it to read the write is the
        adapter's to bound (`EnclosAdapter._drain`): a bridge that stops reading holds
        neither these sends nor the watchers' writes, which share its lock, for longer.

        While a close is under way no card is published (`closing`): a runtime approval
        asked for meanwhile goes as text, denied by its exact request where Hermes confirms
        it (`_unshown`), and a question or a confirmation as text. A card whose ask was
        being written as the close began is closed with the others.

        A close cancelled before it has closed every card has not stopped the channel: the
        adapter keeps its bridge (`EnclosAdapter.disconnect`). It stops no watcher then, so
        a card it had not reached still closes as Hermes reports; a notice it owes for a
        card it closed is started then, on its own, and goes out when the bridge reads it,
        without another stop; one under way goes on. The notice says the card closed
        because the channel was stopping, which stays true when that stop is cancelled.
        Watchers and notices are awaited without being cancelled by the wait (`_join`):
        one of two stops cancelled does not cut off a notice the other awaits.

        An update or a notice the outbox could not take (it is full) is not lost with the
        watcher that would have retried it: the close tries the update again once the
        watchers are stopped, and logs one still unsaved, which the card keeps for the
        next acknowledgement that frees room (`outbox_freed`), the next connection
        (`prepare_replay`) or close; a notice whose send saved nothing stays owed
        (`_send_owed`), and an approval sent as text stays held (`held_notices`). The
        update and the notice live in memory only: a process that ends first loses them,
        as it does an update its outbox could not take while it runs. An approval held as
        text is kept on disk too, within its bound (`_store_held`), and sent by the next
        process (`_load_held`); one past that bound is lost so, which the log says. A
        runtime approval's first update never finds the outbox full: room was kept for it
        when its ask was saved (`reserved`), so only a storage failure leaves it unsaved."""
        self.closing += 1
        try:
            await self._close()
        except BaseException:
            # Cancelled, or failed: the channel goes on with the bridge it has, and the
            # notices owed for the cards closed so far go out as it reads them.
            for card, _ in list(self.untold.values()):
                self._start_notice(card)
            raise
        finally:
            self.closing -= 1

    async def _close(self):
        closed, told = set(), set()
        while True:
            # Cards published as this close began are among those it closes.
            pending = [c for c in self.cards.values()
                       if c.state == "pending" and c.definition["id"] not in closed]
            if not pending:
                break
            for card in pending:
                closed.add(card.definition["id"])
                if card.state == "pending":
                    try:
                        await self._close_card(card)
                    except asyncio.CancelledError:
                        raise
                    except Exception:
                        logger.warning("Question %s could not be read as the channel stopped; its card is "
                                       "cancelled", card.definition["id"], exc_info=True)
                        if card.state == "pending":
                            try:
                                await self._settle(card, "cancelled", unknown="stopped")
                            except Exception:
                                logger.exception("Question %s could not be cancelled as the channel stopped",
                                                 card.definition["id"])
                told.add(card.definition["id"])
                await self._tell_unknown(card)
        # A card the bridge acknowledged, and so released, while its notice was owed, a
        # card its watcher closed, and a notice an earlier send saved nothing of: each
        # tried once here, never again by this close where its send saves nothing again.
        for question, (card, _) in list(self.untold.items()):
            if question not in told:
                told.add(question)
                await self._tell_unknown(card)
        # Only here, every card closed, are the watchers stopped: a close cancelled above
        # leaves each, so a card it had not reached, the bridge still connected, still
        # closes as Hermes reports.
        for task in list(self.tasks):
            task.cancel()
        await _join(self.tasks)
        # The asks still being written, each before its card's update (`_ask_written`),
        # are not cut off: the adapter bounds their wait once it stops (`_drain`).
        await _join(self.ask_writes)
        # No watcher retries now: an update the outbox could not take is tried again here.
        for card in self._save_unsaved():
            if self.can_deliver(card.update):
                await self._deliver_watched(card.update, card)
        for card in self.cards.values():
            if card.update is not None and not card.queued:
                logger.error("The update of question %s could not be saved as the channel stopped; it is saved "
                             "at the bridge's next connection or the next stop, and lost if the process ends "
                             "first", card.definition["id"])
        # A notice a watcher started before it was cancelled goes on: it is awaited, as is
        # one a concurrent close cancelled started on its own.
        while under_way := {task for task in self.notices if not task.done()}:
            await _join(under_way)
        # The approvals held as text, after the sends of them under way, which this waits
        # for (`held_lock`): what the outbox still cannot take stays held. A send started
        # beside the connection (`_start_held`), before this or while it sends, is awaited
        # too, not cut off, so none runs on after the close: the adapter bounds its writes
        # once it stops (`_drain`), as it does the notices'.
        await self._send_held()
        while under_way := {task for task in self.held_sends if not task.done()}:
            await _join(under_way)
        if self.held_notices:
            unstored = sum(1 for notice in self.held_notices if not notice.stored)
            (logger.error if unstored else logger.warning)(
                "%d runtime approvals sent as text could not be kept whole as the channel stopped; they are sent as "
                "the outbox frees room, at the bridge's next connection or the next stop%s",
                len(self.held_notices), f", and {unstored} of them are lost if the process ends first" if unstored
                else ", and are kept on disk for the next process until then")

    async def _close_card(self, card):
        if card.definition.get("approval"):
            observed = self._observed(card) if not self._live(card) else None
            await self._settle(card, *(observed or ("cancelled", None)), unknown="stopped")
            return
        if _confirm(card):
            # As a question's wait: the confirmation is dropped with its card.
            observed = card.entry.observed()
            if observed is None:
                card.entry.clear()
            await self._settle(card, *(observed or ("cancelled", None))[:2])
            return
        if self._live(card):
            card.native.resolve_gateway_clarify(card.native_id, card.native.CANCELLED)
        await self._settle(card, *self._observed(card))


def register_skill(ctx):
    register = getattr(ctx, "register_skill", None)
    if callable(register):
        register("app-questions", Path(__file__).parent / "skills" / "app-questions" / "SKILL.md",
                 "Use when asking a person for a choice or missing information, or sending a digest of blocked work with reply buttons, through the enclos mobile app.")
