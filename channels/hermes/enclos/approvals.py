"""Policy context is advisory knowledge; only enclos on the host can grant access.

Requests made on a live adapter use its durable outbox. No command, file
contents or full tool output is sent to the host or the phone.

A request made outside an app conversation (the agent works on a task or runs
a routine) is the calling agent's, filed under its Home conversation and naming
the task it works on. Hermes runs a kanban task's turn in a worker process of
its own (`gateway/session_managed_worker.py`), where the plugin is loaded but
has no connection to the bridge: there the request is written to the agent's
drop folder (`folder`, beside its socket; `drops`), which the agent's
connection in the gateway reads (`send_kept`). The drop itself is the durable
outbox for these requests, and becomes the next-turn notice when answered.
"""
import asyncio
import json
import logging
import os
import re
import threading
from collections import deque
from pathlib import Path
from typing import Any, Callable, Optional
from . import drops, protocol

logger = logging.getLogger(__name__)

# How long the tool waits for the bridge to keep or refuse a request.
ANSWER_SECONDS = 10
# The bridge keeps at most 50 pending requests per sandbox: a drop folder
# holding as many takes no more.
MAX_DROPS = 50
# How much of a task's title a request names.
MAX_TASK_CHARS = 80
PENDING = ("The bridge accepted the sandbox access request for consideration. "
           "It grants no access. Wait for the person's decision and updated policy context before trying again.")


def save_context(socket: str, text: str) -> None:
    path = socket + ".policy-context"
    temp = path + ".new"
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text[:48000])
    os.replace(temp, path)


def _checked(kind: Any, target: Any, private: Any = False) -> None:
    if (kind not in ("network", "write", "read") or not isinstance(target, str) or not target
            or len(target) > 4096 or any(ord(c) < 32 for c in target) or not isinstance(private, bool)):
        raise ValueError("Name one destination or absolute path, with kind network, write or read.")


def request(conversation: str, kind: str, target: str, action: str = "", private: bool = False) -> dict:
    _checked(kind, target, private)
    return protocol._message("approval.request", conversation=conversation,
        access={"kind": kind, "target": target, "private": private},
        action=(str(action or "") or f"{kind.capitalize()} {target}")[:240])


def for_task(action: str, kind: str, target: str, title: Optional[str]) -> str:
    """The request's action, naming the task it was made for: the person decides
    from it, so the task's name is kept whole and the action cut instead."""
    action = " ".join(str(action or "").split()) or f"{kind.capitalize()} {target}"
    if not title:
        return action[:240]
    suffix = f" (for the task \u201c{title}\u201d)"
    return action[:240 - len(suffix)].rstrip() + suffix


def current_task() -> Optional[str]:
    """The title of the task this run works on, read from the runtime's own
    state, or None outside a task. Hermes names a kanban run's task and board in
    the run's environment (`gateway/session_kanban.py`, `bind_worker_context`)."""
    task, board = os.environ.get("HERMES_KANBAN_TASK", "").strip(), os.environ.get("HERMES_KANBAN_DB", "")
    if not task:
        return None
    if board:
        try:
            from . import tasks
            with tasks.read_only(board) as conn:
                row = conn.execute("SELECT title FROM tasks WHERE id = ?", (task,)).fetchone()
            title = " ".join(str(row[0] or "").split())[:MAX_TASK_CHARS].rstrip() if row else ""
            if title:
                return title
        except Exception:
            logger.debug("[enclos] Cannot read the title of task %s", task, exc_info=True)
    return task[:MAX_TASK_CHARS]


agent_socket = drops.agent_socket


def folder(socket: str) -> str:
    """The folder of requests made where the agent's connection is not."""
    return drops.folder(socket, "requests")


def drop(socket: str, kind: str, target: str, action: str, private: bool = False, *,
         wait_notified: bool = False) -> None:
    """Keeps a request for the agent's connection to send (`drops.put`).
    Raises when the folder holds `MAX_DROPS`."""
    _checked(kind, target, private)
    try:
        drops.put(folder(socket), {"kind": kind, "target": target, "action": action[:240],
                                   "private": private, "wait_notified": wait_notified},
                  MAX_DROPS, durable=True)
    except drops.Full:
        raise RuntimeError(f"{MAX_DROPS} requests already wait to reach the person; wait for them to decide.") from None


def pending_drops(socket: str, home: str, sent: set[str]) -> list[dict]:
    """Prepare unanswered drops for this connection, using their filenames as IDs."""
    messages = []
    path = folder(socket)

    def handle(kept: dict, name: str) -> bool:
        entry_id = name.removesuffix(".json")
        if not drops.SUBMISSION_ID.fullmatch(entry_id):
            raise drops.Deferred
        if "notice" in kept or entry_id in sent:
            raise drops.Deferred
        if not isinstance(kept.get("action", ""), str):
            raise ValueError("not a request")
        message = request(home, kept.get("kind"), kept.get("target"), kept.get("action", ""),
                          kept.get("private", False))
        message["id"] = entry_id
        messages.append(message)
        raise drops.Deferred

    try:
        with drops.locked(path):
            drops.take(path, handle, MAX_DROPS, "policy request", named=True)
    except FileNotFoundError:
        pass
    return messages


def home_of(adapter) -> Optional[str]:
    """The agent's Home conversation, as its bridge named it (ADR 0044)."""
    return getattr(getattr(adapter, "_routines", None), "home_channel", None) or None


async def send_kept(adapter, writer, sent: set[str]) -> None:
    """A pass of the agent's connection (`drops.watch`): sends what its drop
    folder holds, filed under its Home. Without a Home the requests wait."""
    home = home_of(adapter)
    if not home:
        return
    for message in await asyncio.to_thread(pending_drops, adapter._path, home, sent.copy()):
        if adapter._bridge is not writer:
            break
        sent.add(message["id"])
        if not await adapter._write(message):
            break


def refusal(reason: str) -> str:
    reason = " ".join(re.sub(r"[\x00-\x1f\x7f-\x9f]", " ", reason).split())[:512]
    return f"The bridge rejected the sandbox access request. {reason}".rstrip()


def answer_kept(socket: str, message: dict) -> None:
    """Record the first response before a worker can consume it."""
    entry_id = message.get("of")
    if not isinstance(entry_id, str) or not drops.SUBMISSION_ID.fullmatch(entry_id):
        return
    path = folder(socket)
    file = os.path.join(path, entry_id + ".json")
    try:
        with drops.locked(path):
            kept = drops.read(file)
            if "notice" in kept:
                return
            if message["type"] == "error":
                notice = refusal(message["message"])
            elif kept.get("wait_notified") is True:
                os.unlink(file)
                drops.sync_folder(path)
                return
            else:
                notice = PENDING
            drops.write(file, {"notice": notice, "action": kept.get("action", "")})
    except FileNotFoundError:
        pass
    except (ValueError, RecursionError):
        logger.warning("[enclos] A policy request could not be read for its response", exc_info=True)


def take_notices(socket: str) -> list[str]:
    path = folder(socket)
    notices = []

    def handle(kept: dict, name: str) -> bool:
        notice = kept.get("notice")
        if not name.endswith(".ask.json") and isinstance(notice, str):
            action = kept.get("action")
            notices.append(f"Sandbox access request ({action}): {notice}" if action else notice)
            return True
        raise drops.Deferred

    try:
        with drops.locked(path):
            if drops.take(path, handle, MAX_DROPS, "policy request", named=True):
                drops.sync_folder(path)
    except FileNotFoundError:
        pass
    return notices


def answered(answers: dict, message: dict) -> None:
    """Settles the wait for the message a bridge `ack` or `error` names.

    The bridge sends an `error` before the `ack` of a request it refused, so
    the first answer wins: the error's text, or None when it kept it.
    Unrecognized message types are ignored so they never count as an `ack`.
    """
    kind = message.get("type")
    if kind not in ("ack", "error"):
        return
    future = answers.pop(message.get("of"), None) if kind == "ack" else answers.get(message.get("of"))
    if future is not None and not future.done():
        future.set_result(message["message"] if kind == "error" else None)


def outcome(answers: list) -> dict:
    """The tool's answer from each connection's: None (kept), an error's
    text, or TimeoutError (the bridge did not answer in time)."""
    if any(a is None for a in answers):
        return {"status": "requested", "message": "Waiting for approval in the person's inbox. Access has not been granted. Do not retry until the active policy context grants it."}
    refused = [a for a in answers if isinstance(a, str)]
    if refused and len(refused) == len(answers):
        return {"error": "The request was not filed: " + " ".join(dict.fromkeys(refused))}
    if any(not isinstance(a, (TimeoutError, str)) for a in answers):
        return {"status": "unconfirmed", "message": "The bridge returned an unrecognized answer. No access is granted; do not retry until the active policy context grants it."}
    return {"status": "queued", "message": "The request is saved, but the bridge has not answered yet, so it may not be in the person's inbox. Access has not been granted. Do not retry until the active policy context grants it."}


def blocked_file(tool_name, args, result, error_message=""):
    """A concrete file tool refused one path. Shell commands cannot be parsed safely:
    their network refusals are recorded by the proxy, and the agent can request a
    filesystem scope explicitly with enclos_request_access.
    """
    kinds = {"write_file": "write", "patch": "write", "read_file": "read"}
    kind = kinds.get(tool_name)
    if not kind or not isinstance(args, dict):
        return None
    target = args.get("path") or args.get("file_path")
    if not isinstance(target, str) or not os.path.isabs(target):
        return None
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except ValueError:
            return None
    if not isinstance(result, dict):
        return None
    error = str(result.get("error") or error_message or "").lower()
    if not any(s in error for s in ("permission denied", "operation not permitted", "read-only file system")):
        return None
    return kind, target


def routes(adapters, conversation):
    """The agents' connections a request for `conversation` goes through.

    One gateway serves every agent of the sandbox, and its process
    environment names only the first agent's socket. So a request goes
    through the agents the conversation reached (one, or a group's members),
    or, before any message came, through every connected agent: the bridge
    keeps it only for an agent of that conversation.
    """
    live = list(adapters)
    return [a for a in live if conversation in getattr(a, "_last_in", {})] or live


def bound_session_env(name):
    """A session value bound in this context, or "" when it is not bound or this
    Hermes cannot say: unlike `get_session_env`, never the process environment's,
    which can be another conversation's."""
    try:
        from gateway.session_context import bound_session_env as read_bound
        return read_bound(name)
    except Exception:
        logger.debug("[enclos] Cannot read bound session identity %s", name, exc_info=True)
        return ""


def session(platform):
    """The current turn's conversation, if it is an enclos one. It routes a
    request; it does not prove whose turn this is (`origin` in `register`)."""
    from gateway.session_context import get_session_env
    if get_session_env("HERMES_SESSION_PLATFORM") != platform:
        return None
    return get_session_env("HERMES_SESSION_CHAT_ID") or None


def register(ctx, adapters, socket_path, platform="enclos", current_agent: Optional[Callable[[], Optional[str]]] = None):
    # Live automatic reports are advisory and local to the originating turn's
    # agent and conversation (`origin`). Bound retention even if they never run again.
    refusals = deque(maxlen=MAX_DROPS)
    refusal_lock = threading.Lock()

    def agent():
        """The agent this run is for, or None when Hermes cannot say."""
        try:
            return current_agent() if current_agent else None
        except Exception:
            logger.debug("[enclos] Cannot tell which agent a run is for", exc_info=True)
            return None

    def origin(name, session_id):
        """Whose turn a hook runs in, or None when any part of that is unknown:
        a live refusal is then neither kept nor given to anyone.

        Only values bound in this context count, for the app's conversations
        too. An app conversation is its own identity. On another platform one
        chat can hold several sessions (a topic's, a group member's), so the
        turn's session must match too: the one Hermes passes the hook.
        """
        where, chat = bound_session_env("HERMES_SESSION_PLATFORM"), bound_session_env("HERMES_SESSION_CHAT_ID")
        if not (name and where and chat):
            return None
        if where == platform:
            return name, where, chat, None
        return (name, where, chat, session_id) if session_id else None

    def context(session_id="", **_):
        conversation = session(platform)
        through = routes(adapters, conversation) if conversation else []
        name, socket = agent(), socket_path()
        own = next((a._path for a in list(adapters) if name and getattr(a, "_agent", None) == name),
                   agent_socket(socket, name) if socket and name else None)
        path = through[0]._path if through else own or socket
        try:
            text = Path(path + ".policy-context").read_text()[:48000]
        except OSError:
            text = "Enclos policy context is not available yet. A request never grants access."
        text += " If an action is blocked, call enclos_request_access with its exact destination or path, then wait for the person to approve in their inbox. Do not repeatedly retry or bypass the sandbox. The policy, not this description, enforces access."
        if own:
            text = "\n".join([text, *take_notices(own)])
        reader = origin(name, session_id)
        if reader:
            with refusal_lock:
                for _ in range(len(refusals)):
                    sender, notice = refusals.popleft()
                    if sender == reader:
                        text += "\n" + notice
                    else:
                        refusals.append((sender, notice))
        return {"context": text}

    async def enqueue(adapter, message):
        if not adapter._outbox.put(message):
            raise RuntimeError("The request outbox is full; the request was not saved.")
        await adapter._write(message)

    async def submit(adapter, message):
        """Sends a request and waits for the bridge to keep or refuse it."""
        answer = asyncio.get_running_loop().create_future()
        adapter._answers[message["id"]] = answer
        try:
            await enqueue(adapter, message)
            return await asyncio.wait_for(asyncio.shield(answer), ANSWER_SECONDS)
        except asyncio.TimeoutError:
            return TimeoutError()
        finally:
            adapter._answers.pop(message["id"], None)

    def outside(kind, target, action="", private=False, *, wait_notified=False):
        """Where a request made outside an app conversation goes: the calling
        agent's connection with its Home, when it runs in this process, or
        else the agent's drop folder (None)."""
        _checked(kind, target, private)
        name = agent()
        if not name:
            raise RuntimeError("Hermes did not say which agent this run is for, so the request has no one to come from.")
        action = for_task(action, kind, target, current_task())
        for adapter in list(adapters):
            if getattr(adapter, "_agent", None) == name and home_of(adapter):
                return adapter, request(home_of(adapter), kind, target, action, private)
        socket = socket_path()
        if not socket:
            raise RuntimeError("This agent has no enclos socket set, so the request cannot reach the person.")
        own = agent_socket(socket, name)
        # The agent's connection listens there: without it, nothing would ever send the request.
        if not os.path.exists(own):
            raise RuntimeError("This agent's enclos channel is not running, so the request cannot reach the person.")
        drop(own, kind, target, action, private, wait_notified=wait_notified)
        return None

    def ask(args, **_):
        kind, target, action, private = args.get("kind"), args.get("target"), args.get("action", ""), args.get("private", False)
        try:
            conversation = session(platform)
            if conversation:
                through = routes(adapters, conversation)
                if not through:
                    return json.dumps({"error": "This agent is not connected to the enclos app."})
                message = request(conversation, kind, target, action, private)
            else:
                filed = outside(kind, target, action, private, wait_notified=True)
                if filed is None:
                    return json.dumps({"status": "queued", "message": (
                        "The request is saved for sending from your Home conversation. "
                        "Access has not been granted. Do not retry until the active policy context "
                        "grants it; go on with other work, or say in your result that the work waits on this access.")})
                through, message = [filed[0]], filed[1]
            # The bridge may refuse it (a scope already decided or closed
            # under this policy, too many pending): the agent is told, not left waiting.
            waits = [asyncio.run_coroutine_threadsafe(submit(adapter, message), adapter._loop) for adapter in through]
            return json.dumps(outcome([w.result(timeout=ANSWER_SECONDS + 5) for w in waits]))
        except Exception as e:
            return json.dumps({"error": str(e)})

    def after(tool_name="", args=None, result=None, error_message="", session_id="", **_):
        scope = blocked_file(tool_name, args, result, error_message)
        if scope:
            # Observer hooks return promptly; no network or wait on their worker.
            try:
                conversation = session(platform)
                if conversation:
                    message = request(conversation, *scope)
                    through = routes(adapters, conversation)
                else:
                    filed = outside(*scope)
                    if filed is None:
                        return
                    through, message = [filed[0]], filed[1]
                # Read here: the observer runs outside the turn's context.
                sender = origin(agent(), session_id)
                reasons = []

                async def observe(adapter):
                    answer = await submit(adapter, message)
                    # As for the explicit tool, only a refusal from every
                    # route is definitive. An ack or a timeout is not one.
                    if sender and isinstance(answer, str):
                        with refusal_lock:
                            reasons.append(answer)
                            if len(reasons) == len(through):
                                notice = refusal(" ".join(dict.fromkeys(reasons)))
                                refusals.append((sender, f"Sandbox access request ({message['action']}): {notice}"))

                for adapter in through:
                    asyncio.run_coroutine_threadsafe(observe(adapter), adapter._loop)
            except Exception:
                logger.info("[enclos] A refused file operation was not reported", exc_info=True)

    ctx.register_hook("pre_llm_call", context)
    ctx.register_hook("post_tool_call", after)
    ctx.register_tool(name="enclos_request_access", toolset="enclos", description="Ask the person to approve one sandbox policy scope in their mobile inbox; does not grant access or retry the action.", handler=ask,
        schema={"name": "enclos_request_access", "description": "Request access after a sandbox refusal. The person may approve or deny; wait for approval. Network: one host:port, write/read: one absolute path. Never send secrets or file contents.",
                "parameters": {"type": "object", "properties": {
                    "kind": {"type": "string", "enum": ["network", "write", "read"]},
                    "target": {"type": "string"}, "action": {"type": "string", "description": "Short description of the attempted action, without secrets."},
                    "private": {"type": "boolean", "description": "Also request private network addresses for this exact destination."}}, "required": ["kind", "target"]}})
