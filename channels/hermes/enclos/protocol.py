"""The plugin leg of enclos's protocol (docs/protocol.md), standard library only.

The same rules as the `enclos-protocol` crate: every message is one JSON
object on one line with `v`, `id` and `type`; unknown fields are ignored;
an unknown `type` is told apart from a known one with bad fields.
"""

import hmac
import json
import re
import unicodedata
import uuid
from bisect import bisect_left
from typing import Any, Callable

VERSION = 1
MAX_MESSAGE_BYTES = 1024 * 1024
MAX_ID_BYTES = 128

FROM_BRIDGE_TYPES = ("policy.context", "hello", "message.in", "message.part", "conversation.rename", "turn.abort", "conversation.delete", "routine.request", "model.request",
                     "question.answer", "question.sync", "held_task.resume", "task.get", "ping", "ack", "error")
CAPABILITIES = ("typing", "titles", "tools", "approval")
# The longest label of a tool step: a line on a phone.
MAX_TOOL_LABEL_CHARS = 120
MAX_MODEL_CHARS = 120
# The most characters of a model provider's name passed on.
MAX_MODEL_PROVIDER_CHARS = 64
# The token counts a `usage` message may carry; one the runtime does not
# keep is left out, which the bridge reads as not counted, not 0.
USAGE_TOKENS = ("input", "output", "cache_read", "cache_write", "reasoning")
# The longest conversation title sent (Hermes' own limit is 100 characters).
MAX_TITLE_CHARS = 100

# What the app draws of an agent's markdown, in a message and in a task's body
# and comments ("What the agent says is markdown" in docs/protocol.md). Both
# hints name it (PLATFORM_HINT, tasks.WRITING_HINT), so it changes once when
# the app's list does.
MARKDOWN_ELEMENTS = (
    "bold, italic, strikethrough, inline code, headings, lists, quotes, fenced code blocks, tables and links"
)

# What the runtime tells the agent about this channel, in its system prompt
# (Hermes: the platform's `platform_hint`): where the person is, and what the
# app draws of the markdown it writes ("What the agent says is markdown" in
# docs/protocol.md). Short, as it is in every prompt; it changes when the
# app's list does.
PLATFORM_HINT = (
    "You talk with the user through the enclos mobile app on their phone. "
    f"Markdown renders: {MARKDOWN_ELEMENTS}. Keep tables narrow. A newline is a line break. "
    "Send MEDIA:/absolute/path/to/file on its own line: images show inline, "
    "other files as attachments; both can be shared. "
    "For decisions use clarify with questions:[{question,choices,multi_select?}]; "
    "the app adds Other and Skip. Wait for it. Approval buttons answer "
    "Hermes's own gate; questions never replace them or change sandbox policy. "
    "For a static HTML artefact send a self-contained UTF-8 .html file the same way: "
    "it opens in the app. Use inline CSS and data images/fonts, not JavaScript, external "
    "resources, forms or automatic navigation (meant to be blocked). A tapped HTTP(S) link opens "
    "the browser once the person confirms it. "
    "A remote image in markdown is not loaded: an image shows as its alt text, a link to it, and "
    "message HTML shows as literal text."
)

# What the agent is told for the one turn that answers a spoken turn (Hermes: the
# event's `channel_prompt`), beside PLATFORM_HINT: its answer is said aloud.
SPOKEN_PROMPT = (
    "This turn is spoken: the user said this message aloud and your reply is read aloud to them. "
    "Answer in a few short, plain sentences, as you would say them. No markdown, lists, tables, "
    "code or links. Offer the details and let the user ask for them."
)
# The most characters of what the runtime heard in a voice clip (`message.heard`).
MAX_HEARD_CHARS = 4000


HOME_COMMANDS = ("/sethome", "/set-home")
# Commands of the runtime the app does not offer: /sethome is answered here,
# /start and /topic are Telegram's.
COMMANDS_LEFT_OUT = ("sethome", "set-home", "start", "topic")
# The answer to /sethome: enclos keeps the agent's home channel (ADR 0044).
HOME_ANSWER = (
    "In the enclos app, this agent's home channel is its **Home** conversation, which enclos "
    "keeps: cron jobs that belong to no conversation, messages with no other place to go, and "
    "Hermes's own notices land there. There is nothing to set."
)

# Hermes's own notices (gateway online, shutting down, restarting, no home
# channel, and the summary of its self-improvement review after a turn or a
# `/review` or `/refine`, such as a skill it patched), by their keys in its
# translations, sent as `status`.
# Hermes marks them as such for Discord only, so they are told by their
# text, in the gateway's own language.
NOTICE_KEYS = (
    "gateway.startup.online",
    "gateway.shutdown.notice_shutdown",
    "gateway.shutdown.notice_restart",
    "gateway.restart.restarting",
    "gateway.notify.no_home_channel",
    "display.review.summary_callback",
)
# Their English beginnings, for when Hermes's translations cannot be read.
NOTICE_STARTS = (
    "♻️ Gateway online",
    "⚠️ Hermes is shutting down",
    "⚠️ Hermes is restarting",
    "♻ Restarting gateway",
    "📬 No home channel is set",
    "💾 Self-improvement review:",
)
_notice_starts: tuple[str, ...] | None = None

# Hermes's answer to a message that comes while a turn runs ("⚡ Interrupting
# current task (iteration 2/60). I'll respond to your message shortly."): a
# head, a detail it may add, and a tail. The agent's reply to that message is
# still to come, so it is sent as `status`, never as the reply: a spoken turn
# (ADR 0085, proposed) would take it for its answer. Hermes's refusals of such
# a message are not among them: nothing follows those, so they stay replies.
BUSY_KEYS = (
    ("gateway.busy.interrupting_head", "gateway.busy.interrupting_tail"),
    ("gateway.busy.queued_head", "gateway.busy.queued_tail"),
    ("gateway.busy.compressing_head", "gateway.busy.demoted_tail"),
    ("gateway.busy.subagent_working_head", "gateway.busy.demoted_tail"),
    ("gateway.busy.redirected_head", "gateway.busy.redirected_tail"),
    ("gateway.busy.steered_subagents_head", "gateway.busy.steered_subagents_tail"),
    ("gateway.busy.steered_head", "gateway.busy.steered_tail"),
)
# Their English, for when Hermes's translations cannot be read.
_DEMOTED = "— your message is queued for when it finishes (use /stop to cancel everything)."
BUSY_TEXTS = (
    ("⚡ Interrupting current task", ". I'll respond to your message shortly."),
    ("⏳ Queued for the next turn", ". I'll respond once the current task finishes."),
    ("⏳ Compressing context", _DEMOTED),
    ("⏳ Subagent working", _DEMOTED),
    ("↪ Redirected current run", ". I'll adjust using your correction."),
    ("⏩ Steered into current run and its active subagent(s)", ". Your message arrives after their next tool call."),
    ("⏩ Steered into current run", ". Your message arrives after the next tool call."),
)
_busy_texts: tuple[tuple[str, str], ...] | None = None

# Hermes's "still working" heartbeat ("⏳ Working — 3 min — iteration 2/60, …"),
# which its gateway sends every few minutes of a long turn and edits in place
# where a platform can. The app cannot edit a message, so each would be a new
# one, and the agent's working indicator (`activity`) already says it: the
# plugin keeps it back. Told by its text up to the minutes, then a number.
HEARTBEAT_KEY = "gateway.progress.working_heartbeat"
HEARTBEAT_START = "⏳ Working —"
_heartbeat_starts: tuple[str, ...] | None = None
_MINUTES = re.compile(r"\d+\b")


def _translated_starts(keys: tuple[str, ...] = NOTICE_KEYS) -> list[str]:
    """Each text's beginning up to its first placeholder, from Hermes's `t`."""
    try:
        from agent.i18n import t  # Hermes's; absent outside the gateway
    except Exception:
        return []
    mark = "\x00"
    starts = []
    for key in keys:
        try:
            text = t(key, platform=mark, sethome_cmd=mark, name=mark, chat_id=mark, summary=mark,
                     minutes=mark, detail=mark)
        except Exception:
            continue
        start = str(text).split(mark)[0].strip()
        if len(start) >= 8 and start != key:
            starts.append(start)
    return starts


def is_notice(text: str) -> bool:
    """Whether `text` is one of Hermes's notices about itself."""
    global _notice_starts
    if _notice_starts is None:
        _notice_starts = tuple(dict.fromkeys([*_translated_starts(), *NOTICE_STARTS]))
    stripped = text.strip()
    return any(stripped.startswith(start) for start in _notice_starts)


def _translated_busy() -> list[tuple[str, str]]:
    """`BUSY_KEYS` in the gateway's own language, from Hermes's `t`."""
    try:
        from agent.i18n import t  # Hermes's; absent outside the gateway
    except Exception:
        return []
    texts = []
    for keys in BUSY_KEYS:
        try:
            head, tail = (str(t(key)).strip() for key in keys)
        except Exception:
            continue
        if head and tail and (head, tail) != keys:
            texts.append((head, tail))
    return texts


def is_busy_notice(text: str) -> bool:
    """Whether `text` is Hermes saying what becomes of a message that came
    while a turn runs, whose reply is still to come."""
    global _busy_texts
    if _busy_texts is None:
        _busy_texts = tuple(dict.fromkeys([*_translated_busy(), *BUSY_TEXTS]))
    stripped = text.strip()
    for head, tail in _busy_texts:
        if not stripped.startswith(head):
            continue
        # Between them nothing, or the detail in parentheses, on the first line: a hint may follow it.
        rest = stripped[len(head):].split("\n", 1)[0].strip()
        if rest == tail or (rest.startswith(("(", "（")) and rest.endswith(tail)):
            return True
    return False


def is_heartbeat(text: str) -> bool:
    """Whether `text` is Hermes's "still working" heartbeat during a long turn."""
    global _heartbeat_starts
    if _heartbeat_starts is None:
        _heartbeat_starts = tuple(dict.fromkeys([*_translated_starts((HEARTBEAT_KEY,)), HEARTBEAT_START]))
    stripped = text.strip()
    return any(stripped.startswith(start) and _MINUTES.match(stripped[len(start):].lstrip())
               for start in _heartbeat_starts)


# The agent's way to say nothing: a turn whose whole reply is a marker such
# as `[SILENT]` or `NO_REPLY` (a cron job with nothing to report, a group
# message not addressed to it). Hermes's gateway drops these before most
# platforms (`gateway/response_filters.is_intentional_silence_response`);
# the plugin drops them too, so the app never shows one as a message. Told
# by the whole text, so a reply that only mentions a marker stays.
#
# The plugin's own reading carries Hermes's whole marker set
# (`LIVE_GATEWAY_SILENT_MARKERS`): the English markers, the translated
# sentinel (`静默`, `沉默`) a lane that does not think in English writes, and
# the `审核` label a cron lane drifted to. Markers a later Hermes adds are
# silent here only when its function can be imported.
# The marker itself, once its wrapping is gone: `SILENT`, `NO` and `REPLY`
# joined by at most two spaces, underscores or hyphens, or one of the Chinese
# markers. Nothing else inside it is dropped, so text that only spells a
# marker across a line break or a Markdown rule (`No\nReply`,
# `No\n---\nReply`) stays text.
_SILENCE_CORE = re.compile(r"SILENT|NO[ _\-]{0,2}REPLY|静默|沉默|审核")
# What a model wraps a marker in, besides white space and punctuation
# (brackets, fullwidth `【】`, emphasis, quotes, a closing `.` or `。`):
# angle brackets, a strikethrough tilde and code backticks.
_SILENCE_WRAPPING_SYMBOLS = "<>~`"
_SILENCE_MAX_CHARS = 64
_hermes_silence: Any = None


def _is_silence_wrapping(ch: str) -> bool:
    return ch.isspace() or ch in _SILENCE_WRAPPING_SYMBOLS or unicodedata.category(ch).startswith("P")


def _local_silence(text: str) -> bool:
    # Invisible format characters (zero-width space and joiners, BOM, bidi
    # marks) are no part of a marker: `[SILENT]` with a zero-width space
    # after the bracket is `[SILENT]`, as for Hermes.
    visible = "".join(ch for ch in text if unicodedata.category(ch) != "Cf")
    if len(visible) > _SILENCE_MAX_CHARS:
        return False
    start, end = 0, len(visible)
    while start < end and _is_silence_wrapping(visible[start]):
        start += 1
    while end > start and _is_silence_wrapping(visible[end - 1]):
        end -= 1
    core = visible[start:end]
    return bool(core) and _SILENCE_CORE.fullmatch(core.upper()) is not None


def _hermes_reading(text: str) -> bool:
    """Hermes's own verdict on `text`, or False when its gateway function
    cannot be imported or fails."""
    global _hermes_silence
    if _hermes_silence is None:
        try:
            from gateway.response_filters import is_intentional_silence_response  # Hermes's; may be absent
            _hermes_silence = is_intentional_silence_response
        except Exception:
            _hermes_silence = False
    if not _hermes_silence:
        return False
    try:
        return bool(_hermes_silence(text))
    except Exception:
        return False


def is_silence(text: str | None) -> bool:
    """Whether `text` is the agent choosing not to reply (`[SILENT]`,
    `SILENT`, `NO_REPLY`, `NO REPLY`, `[静默]`, `沉默`, `[审核]`, and damaged
    forms of them such as `[SILENT`, `**no_reply**`, `NO-REPLY.`, `【静默】`
    or `[SILENT]` with a zero-width space in it). The plugin's own reading
    decides first, so these stay silent whatever Hermes release runs, or
    none. Hermes's reading is asked next, for markers a later release adds,
    and only for a reply on one line: it turns every run of white space into
    one space before comparing, so for it `No\\nReply` is `NO REPLY`, and a
    reply whose words sit on separate lines is the agent's words."""
    if not isinstance(text, str) or not text.strip():
        return False
    if _local_silence(text):
        return True
    if len(text.strip().splitlines()) > 1:
        return False
    return _hermes_reading(text)


def is_home_command(text: str) -> bool:
    """Whether the person's `text` is `/sethome` (or `/set-home`), with or without arguments."""
    words = text.strip().split()
    return bool(words) and words[0].lower() in HOME_COMMANDS


class DecodeError(Exception):
    """Why a line is not a message to act on. `code` is the protocol's."""

    def __init__(self, code: str, reason: str, message_id: str | None = None):
        super().__init__(reason)
        self.code = code
        self.message_id = message_id


def new_id() -> str:
    return str(uuid.uuid4())


def _check_id(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field} is missing or empty")
    if len(value.encode("utf-8")) > MAX_ID_BYTES:
        raise ValueError(f"{field} is longer than {MAX_ID_BYTES} bytes")
    if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value):
        raise ValueError(f"{field} holds a control character")
    return value


def _check_text(value: Any, field: str) -> str:
    if not isinstance(value, str):
        raise ValueError(f"{field} is not a string")
    return value


def _check_line(value: Any, field: str) -> str:
    """Text for people that the host may print: no control character."""
    _check_text(value, field)
    if any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in value):
        raise ValueError(f"{field} holds a control character")
    return value


def decode_from_bridge(line: bytes) -> dict[str, Any]:
    """One message the bridge sent, checked; raises DecodeError."""
    if len(line) > MAX_MESSAGE_BYTES:
        raise DecodeError("bad_message", "larger than 1 MiB")
    try:
        message = json.loads(line)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise DecodeError("bad_message", f"not JSON: {e}") from None
    except RecursionError:
        raise DecodeError("bad_message", "nested too deep") from None
    if not isinstance(message, dict):
        raise DecodeError("bad_message", "not a JSON object")
    raw_id = message.get("id") if isinstance(message.get("id"), str) else None
    if message.get("v") != VERSION:
        if isinstance(message.get("v"), int):
            raise DecodeError("version", f"version {message['v']} is not spoken here", raw_id)
        raise DecodeError("bad_message", "no version", raw_id)
    kind = message.get("type")
    if not isinstance(kind, str):
        raise DecodeError("bad_message", "no type", raw_id)
    if kind not in FROM_BRIDGE_TYPES:
        raise DecodeError("unknown_type", f"unknown type {kind!r}", raw_id)
    try:
        _check_id(message.get("id"), "id")
        if kind == "hello":
            _check_text(message.get("token"), "token")
            capabilities = message.get("capabilities", [])
            if not isinstance(capabilities, list) or not all(isinstance(c, str) for c in capabilities):
                raise ValueError("capabilities must be a list of strings")
            if message.get("home") is not None:
                _check_id(message.get("home"), "home")
        elif kind == "policy.context":
            _check_text(message.get("text"), "text")
        elif kind == "message.in":
            _check_id(message.get("conversation"), "conversation")
            _check_id(message.get("person"), "person")
            _check_text(message.get("text"), "text")
            if not isinstance(message.get("host", False), bool):
                raise ValueError("host must be a boolean")
            spoken = message.get("spoken", False)
            if not isinstance(spoken, bool):
                raise ValueError("spoken must be a boolean")
            if message.get("files") is not None:
                from .incoming import check_files
                check_files(message["files"], spoken)
            elif spoken and not message["text"].strip():
                raise ValueError("a spoken message holds one voice clip or a text")
        elif kind == "message.part":
            from .incoming import check_part
            check_part(message)
        elif kind == "conversation.delete":
            _check_id(message.get("conversation"), "conversation")
        elif kind == "conversation.rename":
            _check_id(message.get("conversation"), "conversation")
            _check_text(message.get("title"), "title")
        elif kind == "turn.abort":
            _check_id(message.get("conversation"), "conversation")
            _check_id(message.get("of"), "of")
        elif kind == "routine.request":
            from .routines import RoutineError, validate_request
            try:
                validate_request(message)
            except RoutineError as error:
                raise ValueError(str(error)) from None
        elif kind == "model.request":
            from .model import ModelError, validate_request as validate_model
            try:
                validate_model(message)
            except ModelError as error:
                raise ValueError(str(error)) from None
        elif kind == "question.answer":
            from .questions import validate_answer
            _check_id(message.get("conversation"), "conversation")
            _check_id(message.get("question"), "question")
            validate_answer(message.get("answer"))
        elif kind == "question.sync":
            ids = message.get("questions")
            if not isinstance(ids, list) or len(ids) > 128:
                raise ValueError("questions must contain at most 128 ids")
            for question_id in ids:
                _check_id(question_id, "question")
        elif kind == "held_task.resume":
            for field in ("task", "revision", "person", "device"):
                _check_id(message.get(field), field)
        elif kind == "task.get":
            _check_id(message.get("task"), "task")
        elif kind == "ack":
            _check_id(message.get("of"), "of")
        elif kind == "error":
            _check_text(message.get("code"), "code")
            _check_line(message.get("message"), "message")
            if message.get("of") is not None:
                _check_id(message.get("of"), "of")
    except ValueError as e:
        raise DecodeError("bad_message", str(e), raw_id) from None
    return message


def unsendable(message: dict[str, Any]) -> str | None:
    """Why the bridge would refuse this message of the plugin's, or None.

    The bridge's decoder refuses a conversation or id that breaks the id
    rule and a line over 1 MiB; such a message, kept in the outbox, would
    be sent again after every hello and refused every time.
    """
    try:
        _check_id(message.get("id"), "id")
        for field in ("conversation", "reply_to"):
            if message.get(field) is not None:
                _check_id(message.get(field), field)
    except ValueError as e:
        return str(e)
    if len(encode_line(message)) > MAX_MESSAGE_BYTES + 1:
        return "larger than 1 MiB"
    return None


def token_matches(presented: Any, expected: str) -> bool:
    """Constant-time; an empty expected token never matches."""
    if not expected or not isinstance(presented, str):
        return False
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def encode_line(message: dict[str, Any]) -> bytes:
    """Compact JSON and a line break; json.dumps escapes every line break inside."""
    return (json.dumps(message, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8")


def _message(message_type: str, /, **fields: Any) -> dict[str, Any]:
    return {"v": VERSION, "id": new_id(), "type": message_type, **fields}


def message(message_type: str, /, **fields: Any) -> dict[str, Any]:
    """A new message of `message_type` with `fields`, for the plugin's other modules."""
    return _message(message_type, **fields)


def check_id(value: Any, field: str) -> str:
    """`value` if it is an id the protocol accepts; raises ValueError otherwise."""
    return _check_id(value, field)


def hello(runtime: str, agent: str, extra: tuple[str, ...] = ()) -> dict[str, Any]:
    """The plugin's hello; `extra` adds capabilities it has this time (`commands`, once listed)."""
    return _message("hello", runtime=runtime, agent=agent, capabilities=[*CAPABILITIES, *extra])


def commands(listed: list[tuple[str, str, str]]) -> dict[str, Any]:
    """The commands a person may type to the runtime, from (name, description, args)
    rows: each name once, without its `/`, those in COMMANDS_LEFT_OUT left out. The
    bridge keeps names, lengths and the total within what a device takes."""
    seen: set[str] = set()
    rows = []
    for name, description, args in listed:
        name = str(name).strip().lstrip("/")
        if not name or name in seen or name in COMMANDS_LEFT_OUT:
            continue
        seen.add(name)
        row: dict[str, Any] = {"name": name, "description": " ".join(str(description or "").split())}
        if args and str(args).strip():
            row["args"] = " ".join(str(args).split())
        rows.append(row)
    return _message("commands", commands=rows)


def message_out(conversation: str, text: str, reply_to: str | None = None,
                attachments: list[dict[str, Any]] | None = None,
                kind: str | None = None, task_event: dict[str, Any] | None = None,
                routine: dict[str, Any] | None = None, spoken: bool = False) -> dict[str, Any]:
    """A reply when it answers a message, `notify` otherwise (a cron job, background work),
    or the `kind` given (`status`: the runtime about itself); with the files it carries,
    each already in the channel's media folder (`attachment`). With `task_event` (the
    runtime about one of its tasks, `task_events.py`), its kind is `task_event`. A
    `notify` may name the `routine` whose result it is (`routines.routine_ref`). With
    `spoken`, it is a spoken turn's answer, said: its one attachment is the audio."""
    fields: dict[str, Any] = {"conversation": conversation, "text": text,
                              "kind": "task_event" if task_event else kind or ("reply" if reply_to else "notify")}
    if reply_to:
        fields["reply_to"] = reply_to
    if attachments:
        fields["attachments"] = attachments
    if task_event:
        fields["task_event"] = task_event
    if routine and fields["kind"] == "notify":
        fields["routine"] = routine
    if spoken:
        fields["spoken"] = True
    return _message("message.out", **fields)


def heard_text(text: Any) -> str | None:
    """What a runtime heard in a voice clip, as `message.heard` carries it and as the
    runtime gets it: no control character but a line break, no space at either end, at
    most MAX_HEARD_CHARS characters; None when no word is left."""
    if not isinstance(text, str):
        return None
    plain = "".join(" " if c != "\n" and (ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F) else c for c in text)
    return plain.strip()[:MAX_HEARD_CHARS].strip() or None


def heard(of: str, text: str) -> dict[str, Any]:
    """The words the runtime heard in the voice clip of the spoken `message.in` `of`
    (`heard_text`). The bridge does not acknowledge it, and it is not kept."""
    return _message("message.heard", of=of, text=text)


def for_bridge(message: dict[str, Any], task_events: bool) -> dict[str, Any]:
    """`message` as the connected bridge takes it: a task event, to a bridge
    whose hello does not name `task_events`, is its text as a `notify`, under
    the same id, as before task events (an older bridge would refuse its kind
    at every hello). Anything else as it is."""
    if task_events or message.get("type") != "message.out" or message.get("kind") != "task_event":
        return message
    older = {key: value for key, value in message.items() if key != "task_event"}
    older["kind"] = "notify"
    return older


def attachment(file: str, mime: str, name: str, size: int) -> dict[str, Any]:
    """A file of the media folder, by its name there, for message_out."""
    return {"file": file, "mime": mime, "name": name, "size": size}


# A markdown image whose source is not a web address: a file the agent made,
# by its path (`![Unicorn](cache/generated/images/x.png)`), which is between
# angle brackets when it has spaces, with or without a title after it. The path
# is group 2 between angle brackets, else group 3.
LOCAL_IMAGE = re.compile(
    r"!\[([^\]]*)\]\(\s*(?:<(?!(?i:https?://))([^<>\n]+)>|(?!<|(?i:https?://))([^)\s]+))"
    r"(?:\s+(?:\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|\((?:\\.|[^()\\])*\)))?\s*\)")


def local_images(text: str, sendable: Callable[[str], bool] = lambda path: True) -> tuple[str, list[tuple[str, str]]]:
    """The text without the local markdown images whose path `sendable` takes,
    and each taken one's (alt, path). An image it does not take stays in the
    text, so that nothing the agent wrote goes missing without a sign; so does
    one in code, which is an example."""
    found: list[tuple[str, str]] = []
    rest, at = [], 0
    # Read without the images in code, each other character at its place.
    for m in LOCAL_IMAGE.finditer(_without_images_in_code(text)):
        alt, path = (text[slice(*m.span(group))] for group in (1, 2 if m.group(2) else 3))
        if sendable(path):
            found.append((alt, path))
            rest.append(text[at:m.start()])
            at = m.end()
    rest.append(text[at:])
    return re.sub(r"\n{3,}", "\n\n", "".join(rest)).strip(), found


# As far as the source of each image LOCAL_IMAGE takes, read from the last `![`
# before it: the alt text ends at the next one, so that no text is read again
# from every `![` before it.
_LOCAL_IMAGE_START = re.compile(
    r"!\[(?:(?!!\[)[^\]])*\]\(\s*(?:<(?!(?i:https?://))[^<>\n]|(?!<|(?i:https?://))[^)\s])")
# Where an image or a definition points, group 1 (2 in a definition) being there
# for a web address only. Between angle brackets a path may start with spaces,
# and is then no web address.
_SOURCE = r"[ \t]*(?:\r?\n[ \t>]*)?(?:<[^\S\r\n]+|<?((?i:https?://))?)[^\s<>)]"
_INLINE_SOURCE = re.compile(r"\(" + _SOURCE)
_LABEL = re.compile(r"\[((?:\\[\s\S]|[^\[\]\\]){0,999})\]")
# `[id]: chart.png` on its own line, in a quote or a list too.
_DEFINITION = re.compile(r"^[ \t]*(?:(?:>|[-*+]|\d+[.)])[ \t]*)*" + _LABEL.pattern + ":" + _SOURCE, re.MULTILINE)
# All that follows an inline link's text: `(address "title")`, whose title holds
# no blank line and whose address may hold a pair of parentheses.
_LINK_END = re.compile(
    r"\(\s*(?:<(?:\\.|[^<>\n\\])*>|(?!<)(?:[^\s()\\]|\\(?:\S|(?=\s))|\((?:[^\s()\\]|\\(?:\S|(?=\s)))*\))+)"
    r"(?:\s+(?:\"(?:[^\"\\\n]|\\(?:.|(?=\n))|\n(?![ \t]*\n))*\"|'(?:[^'\\\n]|\\(?:.|(?=\n))|\n(?![ \t]*\n))*'"
    r"|\((?:[^()\\\n]|\\(?:.|(?=\n))|\n(?![ \t]*\n))*\)))?\s*\)")
_BRACKET = re.compile(r"\\[\s\S]|`+|!\[|\[|\]")
_BACKTICKS = re.compile(r"`+")
# The end of a line that a blank one follows, in a quote too.
_PARAGRAPH_END = re.compile(r"\n[ \t>]*(?=\r?\n)")


def _same_label(label: str) -> str:
    """A reference's label as markdown compares it: without case or spacing."""
    return " ".join(label.split()).casefold()


def _code_ends(text: str) -> Callable[[re.Match], int | None]:
    """Where the inline code that a run of backticks opens ends: after the next
    run as long in its paragraph, if there is one."""
    runs: dict[int, list[int]] = {}
    for m in _BACKTICKS.finditer(text):
        runs.setdefault(len(m.group()), []).append(m.start())
    paragraphs = [m.start() for m in _PARAGRAPH_END.finditer(text)]

    def end(run: re.Match) -> int | None:
        size = len(run.group())
        starts = runs.get(size, [])
        closing, paragraph = bisect_left(starts, run.end()), bisect_left(paragraphs, run.end())
        if closing == len(starts) or (paragraph < len(paragraphs) and paragraphs[paragraph] < starts[closing]):
            return None
        return starts[closing] + size

    return end


_LINE = re.compile(r"[^\n]*\n|[^\n]+")
# A line's quote and list marks (group 1), then what makes it a block of its
# own (group 2): the fence that opens a code block, a heading, a table's row, or
# a rule.
_LINE_START = re.compile(
    r"((?:[ \t]*(?:>|(?:[-*+]|\d{1,9}[.)])(?=[ \t])))*)[ \t]*"
    r"(`{3,}(?=[^`\n]*$)|~{3,}|#{1,6}[ \t]|\||[-=*_][-=*_ \t]*\r?$)?", re.MULTILINE)
_QUOTE_MARKS = re.compile(r"(?:[ \t]*>)*")
_CELL = re.compile(r"(?:\\[\s\S]|[^|\\])+")
_ESCAPE_OR_BACKTICKS = re.compile(r"\\[\s\S]|`+")
# What starts an image, and what ends its alt text.
_IMAGE_MARK = re.compile(r"!(?=\[)|\](?=\()")


def _code(text: str) -> list[tuple[int, int]]:
    """Where the text's code is, in order, its backticks included: fenced
    blocks and inline code. A backtick pairs with none in another paragraph,
    list item, heading or table cell. It takes time in proportion to the
    text's length."""
    found: list[tuple[int, int]] = []
    blocks: list[tuple[int, int]] = []
    start = quotes = None  # of the paragraph being read
    fence = None  # that opened the block being read: where, its marks, how deep in quotes and indented
    for line in _LINE.finditer(text):
        if fence:
            opened, fence_marks, depth, indent = fence
            quote = _QUOTE_MARKS.match(text, line.start())
            quoted = quote.group().count(">")
            if quoted >= depth:
                rest = text[quote.end():line.end()]
                closing = rest.strip()
                if (quoted == depth and closing.startswith(fence_marks) and not closing.strip(fence_marks[0])
                        and len(rest) - len(rest.lstrip(" \t")) < indent + 4):
                    found.append((opened, line.end()))
                    fence = None
                continue
            # The quote it is in ends, and so does it.
            found.append((opened, line.start()))
            fence = None
        marks = _LINE_START.match(text, line.start())
        depth, own = marks.group(1).count(">"), marks.group(2)
        blank = not text[marks.end(1):line.end()].strip()
        if start is not None and (blank or own or depth > quotes or marks.group(1).strip("> \t")):
            blocks.append((start, line.start()))
            start = None
        if own and own[0] in "`~":
            quote_end = line.start() + marks.group(1).rfind(">") + 1
            fence = (line.start(), own, depth, marks.start(2) - quote_end)
        elif own == "|":
            blocks += (cell.span() for cell in _CELL.finditer(text, line.start(), line.end()))
        elif own:
            blocks.append(line.span())
        elif start is None and not blank:
            start, quotes = line.start(), depth
    if start is not None:
        blocks.append((start, len(text)))
    if fence:  # never closed: to the end
        found.append((fence[0], len(text)))
    for start, end in blocks:
        block, at = text[start:end], 0
        code_end = _code_ends(block)
        while m := _ESCAPE_OR_BACKTICKS.search(block, at):
            at = m.end()
            if m.group()[0] == "`" and (closed := code_end(m)) is not None:
                found.append((start + m.start(), start + closed))
                at = closed
    return sorted(found)


def _without_images_in_code(text: str) -> str:
    """The text, as long as it was, with no image mark in its code."""
    parts, at = [], 0
    for start, end in _code(text):
        parts += (text[at:start], _IMAGE_MARK.sub("\0", text[start:end]))
        at = end
    return "".join(parts) + text[at:]


def shows_local_image(text: str) -> bool:
    """Whether the text has a markdown image whose source is not a web address:
    one LOCAL_IMAGE finds, one with brackets in its alt text, or one by
    reference (`![alt][id]`, `![alt][]`, `![alt]`) to a definition in the text.
    Only `local_images` says which are sent as files. In doubt, it is one.
    It takes time in proportion to the text's length."""
    if _LOCAL_IMAGE_START.search(text):
        return True
    local = {_same_label(m.group(1)) for m in _DEFINITION.finditer(text) if not m.group(2)}
    # A bracket in inline code pairs with none outside it. A backtick before an
    # image may open code that hides it, or be in another list item or table
    # cell, which is not read here: code is also read anew from each image on.
    ways: list[dict[str, Any]] = [{}]
    if "`" in text:
        code_end = _code_ends(text)
        ways += [{"code_end": code_end}, {"code_end": code_end, "anew": True}]
    # Nor does one in a link's address or title. What looks like a link may be
    # none (one around another is not), so its end is also read as text.
    return any(_brackets_show_local_image(text, local, links=links, **way) for links in (False, True) for way in ways)


def _brackets_show_local_image(text: str, local: set[str], code_end: Callable[[re.Match], int | None] | None = None,
                               anew: bool = False, links: bool = False) -> bool:
    """`shows_local_image` by pairing the text's brackets: `local` has the
    labels of its local definitions. With `code_end` (`_code_ends`), inline code
    is passed over, up to the first image in it when `anew`. With `links`, the
    address and title of each inline link or web image are passed over."""
    opened: list[tuple[bool, int]] = []  # each open bracket: an image's or not, and where its text starts
    at = 0
    while m := _BRACKET.search(text, at):
        at = m.end()
        if m.group()[0] == "`":
            end = code_end(m) if code_end else None
            if end is not None:
                image_at = text.find("![", at, end) if anew else -1
                at = end if image_at < 0 else image_at
        elif m.group() in ("[", "!["):
            opened.append((m.group() == "![", m.end()))
        elif m.group() == "]" and opened:
            image, start = opened[-1]
            if image:
                source, label = _INLINE_SOURCE.match(text, m.end()), _LABEL.match(text, m.end())
                if source and not source.group(1):
                    return True
                if not text.startswith("(", m.end()):
                    # The alt text is the label when none is given. A label has at most 999 characters.
                    alt = text[start:min(m.start(), start + 1000)]
                    if _same_label(label.group(1) if label and label.group(1).strip() else alt) in local:
                        return True
                    if not label:
                        continue  # maybe a bracket within the alt text (in code): the image is still open
            opened.pop()
            if links and (link_end := _LINK_END.match(text, at)):
                at = link_end.end()
    return False


def with_files_not_sent(text: str, names: list[str]) -> str:
    """The text, with a line for each file the agent sent that could not be
    passed on, so the person knows one is missing."""
    if not names:
        return text
    note = "\n".join(f"(A file could not be sent: {name})" for name in names)
    return f"{text}\n\n{note}" if text else note


def typing(conversation: str, on: bool) -> dict[str, Any]:
    return _message("typing", conversation=conversation, on=on)


def title(conversation: str, text: str) -> dict[str, Any]:
    """The runtime's name for a conversation, on one line, at most MAX_TITLE_CHARS."""
    one_line = " ".join(text.split())[:MAX_TITLE_CHARS]
    return _message("conversation.title", conversation=conversation, title=one_line)


def tool(conversation: str, call: str, name: str, phase: str, label: str | None = None,
         ok: bool | None = None, duration_ms: int | None = None) -> dict[str, Any]:
    """A tool the agent starts (`phase` "start", with what it does as `label`)
    or ends ("end", with whether it worked and how long it took)."""
    fields: dict[str, Any] = {"conversation": conversation, "call": call, "name": name, "phase": phase}
    if label:
        fields["label"] = " ".join(label.split())[:MAX_TOOL_LABEL_CHARS]
    if ok is not None:
        fields["ok"] = ok
    if duration_ms is not None:
        fields["duration_ms"] = max(0, int(duration_ms))
    return _message("tool", **fields)


def usage(conversation: str, tokens: dict[str, Any], model: str | None = None,
          background: bool = False, model_provider: str | None = None) -> dict[str, Any]:
    """What one model call of the agent consumed: `tokens` by the names of
    `USAGE_TOKENS`, each a whole number of at least 0, the others left out;
    `model_provider`, the model provider that served it, as Hermes names it,
    so that the bridge prices it."""
    counts = {k: int(v) for k, v in tokens.items()
              if k in USAGE_TOKENS and isinstance(v, int) and not isinstance(v, bool) and v >= 0}
    fields: dict[str, Any] = {"conversation": conversation}
    if model:
        fields["model"] = " ".join(str(model).split())[:MAX_MODEL_CHARS]
    if model_provider:
        fields["model_provider"] = " ".join(str(model_provider).split())[:MAX_MODEL_PROVIDER_CHARS]
    if background:
        fields["background"] = True
    fields["tokens"] = counts
    return _message("usage", **fields)


MAX_SOURCE_CHARS = 32


def agent_usage(tokens: dict[str, Any], model: str | None = None, background: bool = False,
                source: str | None = None, model_provider: str | None = None) -> dict[str, Any]:
    """What a model call of the agent outside any app conversation used (a
    routine's run, a talk in the sandbox, another channel's chat): `source`
    says where it came from, in Hermes's words (`cron`, `cli`, `telegram`)."""
    message = usage("", tokens, model=model, background=background, model_provider=model_provider)
    del message["conversation"]
    message["type"] = "usage.agent"
    if source:
        message["source"] = " ".join(str(source).split())[:MAX_SOURCE_CHARS]
    return message


def runtime_title(text: str) -> str:
    """A Hermes session title as the app should show it: without the ` #2`
    Hermes adds to keep its titles unique, which says nothing to the person."""
    return re.sub(r"\s+#\d+$", "", " ".join(text.split()))


def held_tasks(tasks: list[dict[str, Any]]) -> dict[str, Any]:
    """Every task of this agent's runtime held now, whole (`held_tasks.py` builds each)."""
    return _message("held_tasks", tasks=tasks)


def held_task_snapshot(revision: int, observed_at: int, tasks: list[dict[str, Any]],
                       *, truncated: bool = False) -> dict[str, Any]:
    return _message("held_tasks.snapshot", revision=revision, observed_at=observed_at,
                    tasks=tasks, **({"truncated": True} if truncated else {}))


def held_task_resumed(of: str) -> dict[str, Any]:
    """The runtime resumed the task the bridge's `held_task.resume` `of` named."""
    return _message("held_task.resumed", of=of)


def ack(of: str) -> dict[str, Any]:
    return _message("ack", of=of)


def pong(of: str) -> dict[str, Any]:
    """The answer to the bridge's `ping`."""
    return _message("pong", of=of)


def error(code: str, text: str, of: str | None = None) -> dict[str, Any]:
    fields: dict[str, Any] = {"code": code, "message": text}
    if of:
        fields["of"] = of
    return _message("error", **fields)
