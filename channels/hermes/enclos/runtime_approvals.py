"""Exact Hermes approval bindings; durable cards and receipts stay in questions.Manager."""

import importlib
import inspect
import logging
import re
import threading
import time
from dataclasses import dataclass, field

from .visible import revealed


ACTIONS = ("once", "session", "always", "deny")

# Hermes's approval gate, the module that holds its approval queue, by each name it has
# had, the current one first: `approval.gate` since v0.23.6, which keeps `tools.approval`
# as another name for that same module, and `tools.approval` alone before. Hermes's
# gateway, its busy path and its waiting tools use the name of their own release.
GATE_NAMES = ("approval.gate", "tools.approval")


def _gates():
    """The distinct modules Hermes's names for its approval gate import as, current
    name first: one on any single release."""
    found = []
    for name in GATE_NAMES:
        try:
            module = importlib.import_module(name)
        except Exception:
            # Not a name this Hermes has, or one that does not load beside it.
            continue
        if not any(module is seen for seen in found):
            found.append(module)
    return found


def gate():
    """Hermes's approval gate: the one module whose queue the agent waits on. None when
    no name imports, or when two import as different modules: which queue the agent
    waits on cannot then be told, and a card bound to the other would neither show
    nor decide what it waits for."""
    found = _gates()
    return found[0] if len(found) == 1 else None


# Who may answer a request is Hermes's to say, and it pins that to each request when it
# is made (`approvals.approvers`, `approvals.approvers_only`, the platform's admins:
# `gateway.approval_actor`). A decision the bridge signs is the host's person's, but
# nothing ties that person to one of Hermes's own user ids. So an app decision answers
# as `APP_ACTOR`, an admitted member of the chat who is neither the request's requester,
# a listed approver nor an admin, and Hermes decides, under its own lock, whether such a
# member may answer: where it lets any admitted member approve (its default,
# `approvers: ["*"]`), the app approves; where it reserves approving for named people,
# the app does not. No id Hermes gives a person starts with NUL. Where Hermes does not
# show that it pins and keeps `approvals.approvers_only` for each request (before
# v0.23.6, or when that cannot be asked), the app approves nothing (`unkept_restriction`).
APP_ACTOR = "\0enclos-app"
NOT_APPROVER = ("Hermes's approval settings reserve approving this command for people it names, and the "
                "enclos app does not answer as one of them, so it was not approved. It can still be denied "
                "here, or approved where Hermes knows its approvers.")
# Hermes's request could not be read while deciding, and its resolver was not asked, or
# answered that it settled nothing: this decision changed nothing.
NOT_SETTLED_GRANT = ("Hermes could not be read while taking this decision, so it was not approved. It can "
                     "still be denied here.")
NOT_SETTLED_DENY = ("Hermes could not be read while taking this decision, so it was not taken. Try again; "
                    "if Hermes still waits on the command and no decision reaches it before it stops waiting, "
                    "it denies it.")
# Hermes's resolver raised on an app decision: it may have settled the request, with this
# decision, before it raised, whether or not the request still shows as waiting. Nothing
# is claimed; the card says what Hermes reports.
UNKNOWN_OUTCOME = ("Hermes failed while taking this decision, and whether it took it is not known. The "
                   "approval shows the runtime's outcome once it is known; refresh before deciding again.")
# Whose decision Hermes's resolver raised on (`Binding.unsure`): one sent from the app, or
# the Deny the channel sends on its own wherever the app cannot decide (a refused card or
# decision, a bridge that cannot decide it).
APP = "app"
AUTOMATIC = "automatic"
# After such a decision, Hermes reported nothing and the card closed: Hermes's queue
# stayed unreadable, or the agent's channel was stopping. The card closes as `cancelled`,
# which says the card closed, not what Hermes did, and the conversation is told that the
# outcome is not known, naming whose decision it was. Hermes may still be waiting.
_UNKNOWN_CLOSED = ("A runtime approval's card was closed because {cause}, and whether Hermes "
                   "took {what} is not known: the command may have been allowed, denied, or may still be waiting. "
                   "If Hermes still waits on it and no decision reaches it before it stops waiting, it denies it.")
_UNREAD = "Hermes could not be read"
# Said of the card's close, which stays true where that stop is then cancelled and the
# notice goes out on the channel still running (`questions.Manager.close`).
_STOPPED = "the agent's channel was stopping"
_BY_APP = "the decision sent from the app"
_BY_AUTOMATIC = "the Deny the agent's channel sent on its own (the app could not decide it)"
_BY_BOTH = "the decision sent from the app, or the Deny the agent's channel sent on its own,"
UNKNOWN_CLOSED = _UNKNOWN_CLOSED.format(cause=_UNREAD, what=_BY_APP)
UNKNOWN_CLOSED_AUTOMATIC = _UNKNOWN_CLOSED.format(cause=_UNREAD, what=_BY_AUTOMATIC)
UNKNOWN_CLOSED_BOTH = _UNKNOWN_CLOSED.format(cause=_UNREAD, what=_BY_BOTH)
# The same, where the card closed because the channel was stopping (`questions.Manager.close`).
UNKNOWN_STOPPED = _UNKNOWN_CLOSED.format(cause=_STOPPED, what=_BY_APP)
UNKNOWN_STOPPED_AUTOMATIC = _UNKNOWN_CLOSED.format(cause=_STOPPED, what=_BY_AUTOMATIC)
UNKNOWN_STOPPED_BOTH = _UNKNOWN_CLOSED.format(cause=_STOPPED, what=_BY_BOTH)


def unknown_closed(by, stopped=False):
    """What the conversation is told when a card closes after decisions made `by`
    (`Binding.uncertain_by`) whose outcome is not known: because Hermes could not be
    read, or, `stopped`, because the agent's channel was stopping."""
    if APP in by and AUTOMATIC in by:
        return UNKNOWN_STOPPED_BOTH if stopped else UNKNOWN_CLOSED_BOTH
    if AUTOMATIC in by:
        return UNKNOWN_STOPPED_AUTOMATIC if stopped else UNKNOWN_CLOSED_AUTOMATIC
    return UNKNOWN_STOPPED if stopped else UNKNOWN_CLOSED
RESTRICTED_TEXT = ("Hermes requests runtime approval. Its approval settings reserve approving it for people "
                   "it names, so it can only be denied here.")
# Hermes keeps who may answer each request but does not show that it pins and keeps
# `approvals.approvers_only` for each (`unkept_restriction`): the app approves nothing.
NOT_KEPT = ("This version of Hermes does not show that it keeps, for each command, who may approve it, so "
            "the enclos app does not approve commands on it. It can still be denied here, or approved where "
            "Hermes knows its approvers.")
UNKEPT_TEXT = ("Hermes requests runtime approval. This version of Hermes does not show that it keeps who may "
               "approve each command, so it can only be denied here.")


def checks_authority(native):
    """Whether `native` keeps who may answer each request (Hermes's per-request
    authority, `list_gateway_approval_authority`): an app decision must then pass it."""
    return callable(getattr(native, "list_gateway_approval_authority", None))


def _keeps_approvers_only():
    """Whether Hermes's own check of who may answer (`gateway.approval_actor.may_answer`)
    keeps `approvals.approvers_only`, asked of it as it is: under that setting it lets no
    one approve who is not a listed approver or an admin, the request's own requester
    and a wildcard list included (Hermes v0.23.6). An older check reads no such setting,
    and lets that requester approve. Raises when the check cannot be asked."""
    from gateway.approval_actor import may_answer
    probe = {"requester_id": APP_ACTOR, "requester_name": "", "chat_type": "dm", "approvers": ["*"],
             "approvers_only": True}
    return may_answer(probe, APP_ACTOR, (), None, ("approve",), admitted=True) is False


def _pins_approvers_only(native):
    """Whether Hermes pins `approvals.approvers_only` to each request and keeps it apart
    when it coalesces requests, asked of its code as it is (Hermes v0.23.6). Two signs,
    both needed: its reader of the setting pinned to a request
    (`gateway.approval_actor.approval_is_list_only`), and its coalescing, which lets one
    waiting request adopt another's Session, Always or Deny only where the same people may
    answer both (`_same_answerers` of the module its gate waits in,
    `_await_gateway_decision`): asked whether a request raised under the setting and one
    raised without it, both with the wildcard list, are answered by the same people, it
    says no. Before v0.23.6 Hermes pins no such setting, and coalesces the two, so a grant
    on the one would answer the other. Raises when either cannot be asked.

    This reads Hermes's code, not the request: Hermes pins the setting only when it is set,
    so a request with no `approvers_only` in its pinned authority is one raised without it
    only on a Hermes that pins it."""
    from gateway.approval_actor import approval_is_list_only
    if not callable(approval_is_list_only):
        return False
    same_answerers = importlib.import_module(native._await_gateway_decision.__module__)._same_answerers
    free = {"requester_id": APP_ACTOR, "requester_name": "", "chat_type": "dm", "approvers": ["*"]}
    reserved = {**free, "approvers_only": True}
    return same_answerers(free, reserved) is False and same_answerers(reserved, free) is False


def unkept_restriction(native):
    """Whether the app approves nothing on `native` because Hermes keeps who may answer
    each request but does not show that it pins and keeps `approvals.approvers_only` for
    each (`_keeps_approvers_only`, `_pins_approvers_only`): a Hermes before v0.23.6, whose
    check would let the app's actor approve under that setting with the wildcard list and
    whose coalescing would let a grant on one request answer another raised under it.
    True then, whatever Hermes's settings say: settings read by the plugin are not those
    a request was raised under (they may have changed since, or be another profile's), so
    they are never taken for the request's. True too when either cannot be asked. False
    on a Hermes before per-request authority, which has no such setting."""
    if not checks_authority(native):
        return False
    try:
        if _keeps_approvers_only() and _pins_approvers_only(native):
            return False
        reason = "it does not pin and keep approvals.approvers_only for each request"
    except Exception as error:
        reason = f"{type(error).__name__} asking whether it pins and keeps approvals.approvers_only"
    logger.warning("Hermes keeps who may answer each runtime approval, but %s: the app offers Deny alone", reason)
    return True


def _approval_actor():
    """Hermes's check of who may answer a request (`gateway.approval_actor`), or None
    on a Hermes without one, which keeps no per-request authority. Raises when it is
    there but does not load: whether an app decision may answer cannot then be told."""
    try:
        return importlib.import_module("gateway.approval_actor")
    except ModuleNotFoundError as error:
        if error.name == "gateway.approval_actor":
            return None
        raise


_warned_authority = False


def native_api():
    """Hermes's approval gate when the channel can bind a card to its exact request
    and, where Hermes keeps who may answer each request, have Hermes check that for
    every app decision that grants something (`APP_ACTOR`). None otherwise: the
    approval then goes as text, and nothing in the app decides it."""
    global _warned_authority
    approval = gate()
    if approval is None:
        return None
    try:
        from gateway.platforms.base import BasePlatformAdapter, ExecApprovalPrompt
        fields = getattr(ExecApprovalPrompt, "__dataclass_fields__", {})
        if not ("request_id" in fields and "request_id" in inspect.signature(BasePlatformAdapter.send_exec_approval).parameters
                and all(callable(getattr(approval, name, None)) for name in
                        ("resolve_gateway_approval_card", "list_gateway_approvals", "observe_gateway_settle"))):
            return None
    except (ImportError, TypeError, ValueError):
        return None
    try:
        actor = _approval_actor()
        if actor is None and not checks_authority(approval):
            # A Hermes before per-request authority: any admitted member answers.
            return approval
        parameters = inspect.signature(approval.resolve_gateway_approval_card).parameters
        if (actor is not None and checks_authority(approval)
                and all(name in parameters for name in ("actor_id", "extra", "admitted"))
                and all(callable(getattr(actor, name, None)) for name in ("may_answer", "approval_commands"))):
            return approval
        reason = "its resolver cannot check who answers"
    except Exception as error:
        reason = f"{type(error).__name__} reading who may answer"
    if not _warned_authority:
        _warned_authority = True
        logger.warning("Hermes keeps who may answer each runtime approval, but the channel cannot have it "
                       "checked (%s): runtime approvals are sent as text", reason)
    return None


# Hermes's commands that decide or skip approvals: answering one, and turning the
# gate off for a session (`/yolo`) or for good (`/approvals off`). None is passed on,
# whoever the bridge says sent it: runtime approvals are decided with the app's
# buttons, whose decisions the bridge signs (ADR 0060).
APPROVAL_COMMANDS = frozenset(("approve", "deny", "yolo", "approvals"))
TYPED_ANSWER = ("Runtime approvals are decided with the enclos app's buttons, so this command was not "
                "passed to the agent.")
_NOT_THEIRS = ("A command needed runtime approval. Only the host's person decides runtime approvals, "
               "and this conversation is not theirs, so it cannot be answered here")
NOT_ANSWERABLE = _NOT_THEIRS + ": the command was denied."
# What follows a Deny the channel could not confirm: Hermes may still be waiting, and a
# decision made on its own surfaces may still reach it, so its timeout denies the command
# only where none does.
STILL_WAITING = ("if the runtime still waits on it and no decision reaches it before it stops waiting, it "
                 "denies it.")
# The channel's Deny of it was not confirmed: Hermes could not be read, failed, or settled nothing.
NOT_ANSWERABLE_WAITING = (_NOT_THEIRS + ". Whether it was denied at once could not be confirmed; "
                          + STILL_WAITING)
_RECONFIGURE = " If it happens again, run `enclos runtime configure <sandbox>/<agent> --channel app` on the host."
_UNSIGNED = "This decision does not carry the bridge's signature, so the agent's channel refused it"
# Said only where Hermes's resolver reports that it settled the channel's Deny.
NOT_SIGNED = _UNSIGNED + " and denied the command." + _RECONFIGURE
# The channel's Deny was not confirmed: Hermes could not be read, failed, or settled nothing.
NOT_SIGNED_UNCONFIRMED = (_UNSIGNED + ". Whether the command was denied could not be confirmed; "
                          + STILL_WAITING + _RECONFIGURE)
# The approval's card was closed, or Hermes shows its request settled or gone: nothing to deny.
NOT_SIGNED_CLOSED = _UNSIGNED + ". The approval was already closed, so nothing was changed." + _RECONFIGURE
NO_BUTTONS = ("This runtime approval cannot be decided in the app: it has no buttons here, and typed "
              "approval commands are not passed to the agent.")
DENIED = NO_BUTTONS + " It was denied."
WAITING = (NO_BUTTONS + " If the runtime still waits on it and no decision reaches it before it stops waiting, "
           "it denies it.")


def approval_command_name(event):
    """Which of `APPROVAL_COMMANDS` Hermes reads `event` as, or None: its own parser
    (`MessageEvent.get_command`) and its own aliases (`hermes_cli.commands.resolve_command`)."""
    name = event.get_command()
    if not name:
        return None
    try:
        from hermes_cli.commands import resolve_command
        found = resolve_command(name)
        if found is not None:
            name = found.name
    except ImportError:
        pass
    return name if name in APPROVAL_COMMANDS else None


def approval_command(event):
    """Whether Hermes reads `event` as one of `APPROVAL_COMMANDS`."""
    return approval_command_name(event) is not None


# While a runtime approval blocks the session key Hermes uses for a conversation, Hermes
# reads a bare word as a decision on it: its busy path (`gateway/run_busy.py`,
# `_route_plaintext_approval_while_busy`) rewrites "yes", "always", "👍", "no"... into
# `/approve [always|session]` or `/deny` and runs it. It reads the word some time after
# the channel hands it over (queue mode holds a burst of messages first), so whether an
# approval blocks when the channel looks says nothing of when Hermes reads it. The
# adapter therefore refuses such a word while an approval blocks, and, while a turn
# runs, hands it over as a message no gateway control reads
# (`allow_gateway_control = False`), which Hermes's route requires.
TYPED_WORD = ("A runtime approval is waiting, and it is decided with the enclos app's buttons, so this "
              "reply was not passed to the agent.")
TYPED_CONFIRM = ("`/approve` and `/deny` are kept for runtime approvals, which the enclos app's buttons decide, "
                 "so this command was not passed to the agent. To answer Hermes's confirmation of a command, "
                 "use its card in the app, or reply {words}.")
# Hermes's English words (`approval.inputs.approve`, `deny`, `always`, `session`, and its
# thumbs), which it always reads, kept beside what was read when its lists cannot all be.
ENGLISH_WORDS = frozenset((
    "approve", "yes", "ok", "okay", "confirm", "y", "deny", "no", "reject", "cancel", "n",
    "always", "approve always", "always approve", "session", "approve session", "session approve",
    "\N{THUMBS UP SIGN}", "\N{THUMBS DOWN SIGN}"))
logger = logging.getLogger(__name__)
_warned_words = False


def _unread_words(what):
    """Says once in the log that Hermes's words could not all be read (`what`)."""
    global _warned_words
    if not _warned_words:
        _warned_words = True
        logger.warning("Hermes's bare-word approval replies could not all be read (%s): while a runtime "
                       "approval waits or a turn runs, every message that is no command is taken for one",
                       what, exc_info=True)


def _hermes_words():
    """Every word Hermes reads as a decision, in every language it has, and whether they
    could all be read: its own list in the language in force here
    (`GatewayBusySessionMixin._plaintext_approval_words`: English and the active
    language's `approval.inputs.*`, and the thumbs), and the same keys in each language
    Hermes supplies (`agent.i18n.supported_languages`), since the agent's profile may set
    another language than the gateway's. Normalised as Hermes normalises them
    (`approval_input_words`: split on commas, stripped, lower-cased). A list that cannot
    be read leaves the others: what was read is kept, and the words are not complete."""
    words = set()
    try:
        from gateway.run_busy import GatewayBusySessionMixin as mixin
        words.update(mixin._plaintext_approval_words(mixin))
        words.update(mixin._PLAINTEXT_APPROVAL_EXTRA_WORDS)
        input_keys = [input_key for input_key, _ in mixin._PLAINTEXT_APPROVAL_INPUT_KEYS]
    except Exception:
        _unread_words("Hermes's own list")
        return frozenset(words), False
    try:
        from agent.i18n import supported_languages, t
        languages = list(supported_languages())
    except Exception:
        _unread_words("Hermes's languages")
        return frozenset(words), False
    complete = True
    for language in languages:
        for input_key in input_keys:
            key = f"approval.inputs.{input_key}"
            try:
                raw = t(key, lang=language)
                if raw != key:
                    words.update(word.strip().lower() for word in raw.split(",") if word.strip())
            except Exception:
                _unread_words(f"{key} in {language!r}")
                complete = False
    return frozenset(words), complete and bool(words)


def approval_words():
    """The words Hermes may read as a decision (`_hermes_words`), with `ENGLISH_WORDS`
    when they could not all be read."""
    words, complete = _hermes_words()
    return words if complete else words | ENGLISH_WORDS


def _command(event):
    """Whether Hermes reads `event` as a command (`MessageEvent.get_command`), which it
    never reads as a bare word."""
    try:
        return bool(event.get_command())
    except Exception:
        return False


def is_approval_word(event):
    """Whether `event`'s text, normalised as Hermes normalises it (`.strip().lower()`),
    is a word Hermes may read as a decision on a runtime approval. Where Hermes's words
    could not all be read, a word of a list that was not read cannot be told from any
    other text: every text that is no command counts as one."""
    text = (getattr(event, "text", None) or "")
    text = text.strip().lower() if isinstance(text, str) else ""
    if not text:
        return False
    words, complete = _hermes_words()
    if text in words:
        return True
    return not complete and not _command(event)


def blocking(session_keys):
    """Whether a runtime approval blocks one of `session_keys`: Hermes's
    `has_blocking_approval` on its approval gate (`gate`), the test its busy path
    makes. Where Hermes's names for the gate import as different modules, a block in
    either counts: the word is refused rather than risked. A check that raises cannot
    say that nothing blocks, so it counts as a block too, whichever gate it is and
    whatever the others say. A Hermes without it has no bare-word decisions either.
    (A name that does not import is passed over: Hermes, in this same process, would
    have it in `sys.modules`, where `importlib` finds it, if it held an approval there.)"""
    keys = [key for key in session_keys if key]
    for module in _gates():
        check = getattr(module, "has_blocking_approval", None)
        if not callable(check):
            continue
        for key in keys:
            try:
                if check(key):
                    return True
            except Exception:
                logger.warning("Whether a runtime approval blocks a session could not be read (%s); "
                               "counted as blocking", getattr(module, "__name__", "the approval gate"),
                               exc_info=True)
                return True
    return False


MAX_PATTERNS = 16
PATTERN_GRANTS = ("session", "always")
# What a pending native request is: an entry still matching these is the one shown.
IDENTITY = ("request_id", "command", "description", "pattern_key", "pattern_keys")
# How long a request may be missing from Hermes before its card closes as expired.
MISSING_GRACE_SECONDS = 5.0
# How long Hermes's approval queue may fail to be read before a card's watcher stops
# waiting for it: a read that fails says nothing of the request's outcome, and Hermes's
# report of it (`observe`) needs no read, so until then the card waits for that report.
# Past it, the card closes as `cancelled` (the card closed, Hermes may still wait).
UNREADABLE_GRACE_SECONDS = 30.0


def patterns(snapshot):
    """The native pattern keys a session or always grant of this request records."""
    keys = list((snapshot or {}).get("pattern_keys") or [(snapshot or {}).get("pattern_key")])
    return list(dict.fromkeys(key for key in keys if isinstance(key, str) and key.strip()))


def definition(prompt, question_id, snapshot=None, refusal=None):
    """The card of `prompt`, offering its actions that `refusal` (why the app may not
    decide an action, or None: `Binding.refusal`) allows the app; Deny stays."""
    named = patterns(snapshot)
    actions = [row[1] for row in prompt.actions]
    if not named:
        # A grant whose reach cannot be shown is not offered; Once and Deny stay.
        actions = [action for action in actions if action not in PATTERN_GRANTS]
    text = "Hermes requests runtime approval"
    refused = [] if refusal is None else [refusal(action) for action in actions if action != "deny"]
    if any(why is not None for why in refused):
        # Hermes reserves approving it for people it names, or does not show that it keeps
        # who may: the app offers Deny alone.
        actions = [action for action in actions if action == "deny"]
        text = UNKEPT_TEXT if NOT_KEPT in refused else RESTRICTED_TEXT
    approval = {"command": prompt.command, "reason": prompt.description,
                "actions": actions, "smart_denied": bool(prompt.smart_denied)}
    if named and any(action in PATTERN_GRANTS for action in actions):
        approval["patterns"] = named
    return {"id": question_id, "text": text, "choices": [], "multiple": False,
            "approval": approval}


def _fenced(text):
    lengths = [(max((len(run) for run in re.findall(re.escape(char) + "+", text)), default=0), char)
               for char in ("`", "~")]
    length, char = min(lengths)
    fence = char * max(3, length + 1)
    return f"{fence}\n{text}\n{fence}"


def _parts(text, render, fits):
    """`text` cut into the longest parts that each fit once rendered."""
    while text:
        lo, hi = 1, len(text)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if fits(render(text[:mid])):
                lo = mid
            else:
                hi = mid - 1
        if not fits(render(text[:lo])):
            raise ValueError("an approval text chunk cannot fit")
        yield text[:lo]
        text = text[lo:]


def _bounded(text, render, fits):
    for part in _parts(text, render, fits):
        yield render(part)


# The longest heading a command part can have: parts are cut to fit under it.
_WIDEST_HEADING = "Command, part 9999 of 9999:\n"
NON_ASCII = "The command holds characters outside ASCII, some of which look like others. Check each one."


def fallback_message(prompt, fits, denied=False):
    """The approval as text in one message, where that fits (`fits`), else None
    (`fallback_chunks` then cuts it into parts): Hermes's prompt, the command whole,
    the warning `fallback_chunks` gives a command outside ASCII, and that it was
    `denied`, or that the runtime denies it if no decision reaches it before it stops
    waiting. One message takes one slot of the outbox, so an outbox that has room for
    one more message keeps all of it, never its first part alone. Hermes's prompt is
    fenced too, as each part is: nothing in it (an unclosed fence, say) can change how
    the command after it reads. Hidden characters are written out in both."""
    parts = [_fenced(revealed(prompt.text)), "Complete command:\n" + _fenced(revealed(prompt.command))]
    if not prompt.command.isascii():
        parts.append(NON_ASCII)
    parts.append(DENIED if denied else WAITING)
    text = "\n\n".join(parts)
    return text if fits(text) else None


def fallback_chunks(prompt, fits, denied=False):
    # Every command part is a complete literal Markdown block, including when a
    # long backtick/tilde run or JSON escapes changes the available byte budget.
    # Hidden characters are written out, so nothing in the command is hidden. No typed
    # command decides it (ADR 0060): the last part says it was `denied`, or that the
    # runtime denies it if no decision reaches it before it stops waiting.
    text = revealed(prompt.text)
    if fits(text):
        yield text
    else:
        yield from _bounded(text, _fenced, fits)
    # A long command is numbered, part i of n, so the first part is never read as all of it.
    parts = list(_parts(revealed(prompt.command), lambda part: _WIDEST_HEADING + _fenced(part), fits))
    if len(parts) == 1:
        yield "Complete command:\n" + _fenced(parts[0])
    else:
        for number, part in enumerate(parts, start=1):
            yield f"Command, part {number} of {len(parts)}:\n" + _fenced(part)
    if not prompt.command.isascii():
        yield NON_ASCII
    yield DENIED if denied else WAITING


@dataclass
class Binding:
    native: object
    prompt: object
    request_id: str
    session_key: str
    snapshot: dict
    reason: str | None = None
    missing_since: float | None = None
    # The platform's settings (`config.extra`), where Hermes reads the admins and the
    # command policy of the chat an approval belongs to, as its button adapters pass them.
    extra: object = None
    # Whether the app approves nothing of this request because Hermes does not show that it
    # pins and keeps `approvals.approvers_only` (`unkept_restriction`): asked when the
    # request is bound and again before each grant, and once true, true for good.
    unkept: bool | None = None
    # Hermes's resolver raised on a decision (`questions.Manager`): it may have settled the
    # request. Gone without Hermes's report, it is then not taken for one that expired.
    uncertain: bool = False
    # Whose decisions those were (`unsure`): `APP`, one the bridge signed, and
    # `AUTOMATIC`, the Deny the channel sends on its own where the app cannot decide.
    uncertain_by: frozenset = frozenset()
    # Whether the card committed its terminal state (`conclude`): a report Hermes makes
    # after that reaches no card.
    closed: bool = False
    # Whether it committed one without Hermes's report, which had not reached the observer.
    unreported: bool = False
    # Guards `reason` and `closed` between Hermes's observer, which runs on the tool's
    # waiting thread, and the event loop, which closes the card.
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False, repr=False, compare=False)

    def _reported(self):
        """The outcome Hermes reported (`reason`), or None. Read under `_lock`."""
        if self.reason is None:
            return None
        if self.reason == "resolved":
            return "resolved", None
        return ("expired" if self.reason == "timeout" else "cancelled"), None

    def report(self, reason):
        """Hermes reported the request settled with `reason` (`observe`). Recorded at
        once, under `_lock`, from whichever thread Hermes calls on: a card that closes
        after this call closes with it (`conclude`). The first report holds."""
        with self._lock:
            if self.reason is None:
                self.reason = reason
            late = self.closed
        if late:
            logger.info("Hermes reported runtime approval %s settled (%s) after its card closed",
                        self.request_id, reason)

    def conclude(self, outcome):
        """The outcome the card commits now, in place of `outcome` (`(state, answer)`),
        which the channel inferred without Hermes's report (a request gone, a queue that
        cannot be read, the channel stopping): Hermes's report where it has reached the
        observer by now, else `outcome`. Read and marked `closed` in one hold of `_lock`,
        so no report falls between the two; the caller commits the result with no await
        in between."""
        with self._lock:
            reported = self._reported()
            self.closed, self.unreported = True, reported is None
        return reported or outcome

    def unsure(self, by):
        """Hermes's resolver raised on a decision made `by` (`APP` or `AUTOMATIC`)."""
        self.uncertain = True
        self.uncertain_by = self.uncertain_by | {by}

    def __post_init__(self):
        if self.unkept is None:
            self.unkept = unkept_restriction(self.native)

    def _withheld(self):
        """Whether grants are withheld from this request (`unkept`), asked again of Hermes
        now: a grant is never passed on what was shown only when the request was bound."""
        if not self.unkept and unkept_restriction(self.native):
            self.unkept = True
        return self.unkept

    def _matching(self):
        return [row for row in self.native.list_gateway_approvals(self.session_key)
                if row.get("request_id") == self.request_id]

    def pending(self):
        with self._lock:
            reported = self.reason
        if reported is not None:
            # Hermes reported the outcome (`observe`): that needs no read of its queue,
            # and a queue that cannot be read now does not hide it.
            return False
        matching = self._matching()
        # The ID was supplied by the native prompt; the snapshot only verifies it
        # remains the same request, by the fields that say what it would allow.
        # Bookkeeping Hermes may add to its entry later never makes a card dead.
        return (len(matching) == 1
                and all(matching[0].get(key) == self.snapshot.get(key) for key in IDENTITY))

    def observed(self, now=time.monotonic):
        with self._lock:
            reported = self._reported()
        if reported is None:
            # Hermes removes an entry before it calls its observers, so a missing
            # entry is only taken as gone (a teardown path that skips observers)
            # once it has stayed missing past the grace period: never a guess
            # standing in for a decision that is about to be reported. Where a
            # decision Hermes's resolver raised on may have settled it (`uncertain`:
            # the app's, or the channel's own Deny), it closes as
            # resolved, naming no action: it may have been taken, not expired.
            if self._matching():
                self.missing_since = None
                return None
            if self.missing_since is None:
                self.missing_since = now()
            if now() - self.missing_since < MISSING_GRACE_SECONDS:
                return None
            return ("resolved" if self.uncertain else "expired"), None
        return reported

    def observe(self):
        """Registers with Hermes the observer of this request's outcome. Hermes invokes
        observers on the tool's waiting thread, outside its lock: the report is recorded
        there and then (`report`), not scheduled on the event loop, where a card closing
        first (the channel stopping) would not see it."""
        return self.native.observe_gateway_settle(self.session_key, self.request_id, self.report)

    def refusal(self, action):
        """Why the app's decision `action` cannot answer this request under the
        authority Hermes pinned to it, or None. Deny is never refused: it grants
        nothing, and the channel denies a waiting request on its own wherever the app
        cannot decide it (ADR 0060). A grant is asked of Hermes's own check
        (`gateway.approval_actor.may_answer`) as `APP_ACTOR`; one that cannot be read,
        or raises, refuses. `resolve` has Hermes check it again as it settles. Every grant
        on a Hermes that does not show that it pins and keeps `approvals.approvers_only`
        (`_withheld`) is refused before Hermes is asked."""
        if action == "deny" or not checks_authority(self.native):
            return None
        if self._withheld():
            return NOT_KEPT
        try:
            from gateway.approval_actor import approval_commands, may_answer
            rows = [row for row in self.native.list_gateway_approval_authority(self.session_key)
                    if row.get("request_id") == self.request_id]
            if not rows:
                # Settled meanwhile: `resolve` finds nothing to answer either.
                return None
            if len(rows) == 1 and may_answer(rows[0], APP_ACTOR, (), self.extra, approval_commands(action),
                                             admitted=True):
                return None
        except Exception:
            logger.warning("Who may answer runtime approval %s could not be read; the app does not approve it",
                           self.request_id, exc_info=True)
        return NOT_APPROVER

    def resolve(self, action):
        """Settles Hermes's exact request with the app's `action`. A grant goes with
        `APP_ACTOR`, so Hermes checks it against the request's own authority in the
        same hold of its lock that settles it; Deny, which grants nothing, goes as the
        channel's own denials do. A grant on a Hermes that does not show that it pins and
        keeps `approvals.approvers_only` (`_withheld`) is never passed to it. Raises what
        Hermes's resolver raises: the request may then have been settled, or not."""
        if action != "deny" and checks_authority(self.native):
            if self._withheld():
                return False
            return self.native.resolve_gateway_approval_card(
                self.session_key, action, self.request_id, actor_id=APP_ACTOR, extra=self.extra,
                admitted=True) == 1
        return self.native.resolve_gateway_approval_card(self.session_key, action, self.request_id) == 1
