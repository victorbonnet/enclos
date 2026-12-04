"""Messages for the bridge kept on disk until it acknowledges them.

One file per message, named by a sequence number then the message's id, so
they are sent again in order after each connection. Written to a temporary
name and renamed, so a crash never leaves half a message.

A message's kind, where it has one (`KINDS`), is kept beside it, in an empty
file of the same number and id named after the kind, so a restarted process
still knows it. The message's own name stays the one the plugin read before
kinds were kept: rolled back to it, the plugin still sends and acknowledges
every kept message, leaving a kind file with no message, which is removed
when the outbox is opened again. A message kept with no kind (by that plugin,
or by a crash between the two files) is given one by `adopt`.

A question's message is kept under the kind the channel knows as it keeps it: a
runtime approval's, or an ordinary question's. So a restart reads it as the
running channel did, whether or not its ask is still kept.

Text the outbox had no room for yet, which the channel promised to keep in order
(`questions.Manager.held_notices`), is kept beside the messages in one file,
`HELD_TEXT` (`held_text`, `keep_held_text`): its name is no message's, so this outbox and
the plugin before it neither send nor count it.
"""

import json
import logging
import os
import re
from typing import Any, Callable

logger = logging.getLogger(__name__)

# A runtime approval's question message, which only a bridge that takes
# `runtime_approvals` takes.
APPROVAL = "approval"
# A question's update kept by the plugin before kinds were kept that may be a
# runtime approval's, or another question's: nothing in it tells (`adopt`,
# `questions.Manager.legacy_kinds`).
MAYBE_APPROVAL = "maybe-approval"
# A question's message the channel knew to be no runtime approval's as it kept it,
# or one kept before kinds were that `adopt` reads as an ordinary question's: never
# read as one that may be an approval's once its ask is acknowledged.
QUESTION = "question"
KINDS = (APPROVAL, MAYBE_APPROVAL, QUESTION)
_NAME = re.compile(r"^(\d{12})-([0-9a-f-]{36})\.json$")
# The text held for want of room (`held_text`), and the most of it read back: a larger
# file is no file this outbox wrote (`questions.MAX_HELD_TEXT_BYTES` bounds it).
HELD_TEXT = "held-text.json"
MAX_HELD_FILE_BYTES = 4 * 1024 * 1024
_KIND = re.compile(r"^(\d{12})-([0-9a-f-]{36})\.(" + "|".join(KINDS) + r")$")


class Outbox:
    def __init__(self, folder: str, limit: int = 1000):
        self._folder = folder
        self._limit = limit
        # The kind of a message (one of `KINDS`, or None, as for text), kept beside it
        # (`questions.Manager.kind_of`).
        self.kind_of = lambda message: None
        # The kinds of kept messages the bridge last connected cannot take, so never
        # acknowledges (`questions.Manager.held`): counted apart from the others, they
        # take none of the room that bridge's own messages need (`put`).
        self.held = frozenset
        # By kind: room promised to messages not kept yet (`put`'s `reserve`), counted
        # as kept until they are (`questions.Manager.reserved`).
        self.reserved = dict
        # Raises ValueError for a kept message the channel cannot read as one
        # (`questions.Manager.check_record`): `pending` sets it aside.
        self.check = lambda message: None
        os.makedirs(folder, mode=0o700, exist_ok=True)
        self._remove_lone_kinds()

    def _listing(self) -> tuple[list[tuple[int, str, str]], dict[tuple[int, str], tuple[str, str]]]:
        """The messages' files, and by number and id the kind files: (kind, name)."""
        messages, kinds = [], {}
        for name in os.listdir(self._folder):
            match = _NAME.match(name)
            if match:
                messages.append((int(match.group(1)), match.group(2), name))
                continue
            match = _KIND.match(name)
            if match:
                kinds[(int(match.group(1)), match.group(2))] = (match.group(3), name)
        return messages, kinds

    def _entries(self) -> list[tuple[int, str, str, str | None]]:
        messages, kinds = self._listing()
        return sorted((number, entry_id, name, kinds.get((number, entry_id), (None, None))[0])
                      for number, entry_id, name in messages)

    def _remove_lone_kinds(self) -> None:
        """Removes each kind file whose message is gone: acknowledged or set aside by a
        plugin that keeps no kinds, or left by a crash before its message was kept."""
        messages, kinds = self._listing()
        for key in kinds.keys() - {(number, entry_id) for number, entry_id, _ in messages}:
            try:
                os.unlink(os.path.join(self._folder, kinds[key][1]))
            except OSError as e:
                logger.warning("[Enclos] Outbox: %s could not be removed: %s", kinds[key][1], e)

    def put(self, message: dict[str, Any], reserve: bool = False, reserved: bool = False) -> bool:
        """Keeps the message, under its kind (`kind_of`) where it has one; False,
        keeping nothing, once `limit` are waiting of those it is counted with. Those of
        a kind the bridge last connected cannot take (`held`) are counted apart from the
        others, so the outbox keeps at most `limit` of each, twice `limit` in all. Room
        promised (`reserved`) counts as kept.

        With `reserve`, the message is kept only where there is room for it and one more
        message of its kind, promised to it: the caller counts that promise in `reserved`
        until it takes it. With `reserved`, the message takes such a promise, and is kept
        whatever the count: the promise was counted as kept since it was made, so the
        outbox stays bounded, though a bridge connected meanwhile may have changed how
        messages are counted together.

        What it raises (the folder cannot be listed, a file cannot be written, flushed or
        synced, or the rename fails) it raises before the rename that publishes the
        message, its temporary file and its kind file removed: a raise means nothing was
        kept, so a caller may try again without sending the message twice. Nothing raises
        after that rename."""
        kind = self.kind_of(message)
        if kind is not None and kind not in KINDS:
            raise ValueError(f"no outbox kind {kind!r}")
        entries = self._entries()
        if not reserved:
            held = self.held()
            apart = kind in held
            promised = sum(count for promised_kind, count in self.reserved().items()
                           if (promised_kind in held) == apart)
            kept = sum(1 for *_, entry_kind in entries if (entry_kind in held) == apart)
            if kept + promised + (2 if reserve else 1) > self._limit:
                return False
        number = entries[-1][0] + 1 if entries else 1
        name = f"{number:012d}-{message['id']}.json"
        temporary = os.path.join(self._folder, f".{name}.tmp")
        kind_file = os.path.join(self._folder, f"{number:012d}-{message['id']}.{kind}") if kind else None
        try:
            if kind_file:
                # Before the message: a crash between the two leaves a kind with no
                # message, removed at the next opening, never a message without its kind.
                with open(kind_file, "w", encoding="utf-8") as f:
                    os.fsync(f.fileno())
            with open(temporary, "w", encoding="utf-8") as f:
                json.dump(message, f, ensure_ascii=False)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, os.path.join(self._folder, name))
        except BaseException:
            for path in (temporary, kind_file):
                try:
                    if path:
                        os.unlink(path)
                except OSError:
                    pass
            raise
        return True

    def _read(self, name: str, entry_id: str) -> dict[str, Any]:
        """The message kept as `name`; ValueError where it is no message the channel can
        read: not JSON, not an object, no type, another id than its name's, or what
        `check` refuses."""
        with open(os.path.join(self._folder, name), encoding="utf-8") as f:
            message = json.load(f)
        if not isinstance(message, dict):
            raise ValueError("not a JSON object")
        if not isinstance(message.get("type"), str):
            raise ValueError("no type")
        if message.get("id") != entry_id:
            raise ValueError("its id is not its name's")
        self.check(message)
        return message

    def pending(self) -> list[dict[str, Any]]:
        """Every message not acknowledged yet, oldest first. One that cannot be read
        (`_read`) is set aside and said."""
        messages = []
        for _, entry_id, name, _ in self._entries():
            try:
                messages.append(self._read(name, entry_id))
            except (OSError, ValueError) as e:
                logger.warning("[Enclos] Outbox: %s cannot be read (%s); it was set aside", name, e)
                self._set_aside(name)
        return messages

    def adopt(self, classify: Callable[[list[tuple[str | None, dict[str, Any]]]], dict[str, str]]) -> None:
        """Gives each message kept with no kind the kind `classify` reads in it.
        `classify` takes every kept message that can be read, as (kind, message) oldest
        first, and returns by id the kind of those kept with none that have one. One that
        cannot be read is left to `pending`, which sets it aside. A kind that cannot be
        kept is logged: the message keeps counting as one of no kind, as before."""
        entries = self._entries()
        records = []
        for _, entry_id, name, kind in entries:
            try:
                records.append((kind, self._read(name, entry_id)))
            except (OSError, ValueError):
                continue
        kinds = classify(records)
        for number, entry_id, name, kind in entries:
            adopted = kinds.get(entry_id)
            if kind is not None or adopted is None:
                continue
            if adopted not in KINDS:
                raise ValueError(f"no outbox kind {adopted!r}")
            try:
                with open(os.path.join(self._folder, f"{number:012d}-{entry_id}.{adopted}"), "w",
                          encoding="utf-8") as f:
                    os.fsync(f.fileno())
            except OSError as e:
                logger.warning("[Enclos] Outbox: the kind of %s could not be kept: %s", name, e)

    def kept(self, kind: str) -> frozenset[str]:
        """The ids of the messages kept under `kind`."""
        return frozenset(entry_id for _, entry_id, _, entry_kind in self._entries() if entry_kind == kind)

    def ids(self) -> frozenset[str]:
        """The ids of every message kept."""
        return frozenset(entry_id for _, entry_id, _, _ in self._entries())

    def held_text(self) -> Any:
        """What `keep_held_text` kept last, None where nothing is. A file that cannot be read,
        is not JSON or is larger than `MAX_HELD_FILE_BYTES` is set aside (it keeps its
        content for whoever looks into it) and ValueError says so: what it held is not
        sent. OSError where the folder cannot be read."""
        path = os.path.join(self._folder, HELD_TEXT)
        try:
            with open(path, "rb") as f:
                data = f.read(MAX_HELD_FILE_BYTES + 1)
        except FileNotFoundError:
            return None
        try:
            if len(data) > MAX_HELD_FILE_BYTES:
                raise ValueError(f"larger than {MAX_HELD_FILE_BYTES} bytes")
            return json.loads(data.decode("utf-8"))
        except ValueError as e:
            self.set_held_text_aside()
            raise ValueError(f"{HELD_TEXT} cannot be read ({e}); it was set aside") from e

    def set_held_text_aside(self) -> None:
        path = os.path.join(self._folder, HELD_TEXT)
        try:
            os.replace(path, f"{path}.set-aside")
        except FileNotFoundError:
            pass
        except OSError as e:
            logger.warning("[Enclos] Outbox: %s could not be set aside: %s", HELD_TEXT, e)

    def keep_held_text(self, value: Any) -> None:
        """Keeps `value`, JSON, in place of what `held_text` read, or removes it where `value`
        is None: written to a temporary name, synced and renamed, so a crash leaves the old
        file or the new one, never half of one. Raises OSError, keeping the old file, where
        it cannot be written."""
        path = os.path.join(self._folder, HELD_TEXT)
        if value is None:
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            return
        data = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        if len(data) > MAX_HELD_FILE_BYTES:
            raise OSError(f"the held text exceeds {MAX_HELD_FILE_BYTES} bytes")
        temporary = os.path.join(self._folder, f".{HELD_TEXT}.tmp")
        try:
            with open(temporary, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(temporary, path)
        except BaseException:
            try:
                os.unlink(temporary)
            except OSError:
                pass
            raise

    def set_aside(self, message_id: str) -> bool:
        """Takes a message out of the queue without sending it, keeping its
        file under another name for whoever looks into it."""
        for _, entry_id, name, _ in self._entries():
            if entry_id == message_id:
                self._set_aside(name)
                return True
        return False

    def _set_aside(self, name: str) -> None:
        # A name `_NAME` does not match: neither sent nor counted. Its kind file, if
        # any, is set aside with it.
        try:
            os.replace(os.path.join(self._folder, name), os.path.join(self._folder, f"{name}.set-aside"))
        except OSError as e:
            logger.warning("[Enclos] Outbox: %s could not be set aside: %s", name, e)
            return
        self._remove_kinds_of(name, set_aside=True)

    def _remove_kinds_of(self, name: str, set_aside: bool = False) -> None:
        stem = name.removesuffix(".json")
        for kind in KINDS:
            path = os.path.join(self._folder, f"{stem}.{kind}")
            try:
                if set_aside:
                    os.replace(path, f"{path}.set-aside")
                else:
                    os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as e:
                # Left alone, it is removed at the next opening (`_remove_lone_kinds`).
                logger.warning("[Enclos] Outbox: the kind file of %s could not be removed: %s", name, e)

    def acknowledge(self, message_id: str) -> bool:
        for _, entry_id, name, _ in self._entries():
            if entry_id == message_id:
                os.unlink(os.path.join(self._folder, name))
                self._remove_kinds_of(name)
                return True
        return False
