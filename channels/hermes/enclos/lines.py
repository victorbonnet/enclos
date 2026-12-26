"""The bridge's lines, as the plugin reads them off its socket.

A line may be as long as the protocol allows (1 MiB), past asyncio's 64 KiB
default. One longer than that is read to its end and dropped, so the next
line reads as it should, and the plugin answers it with an `error` naming
its id, when its first bytes hold one: the bridge then knows at once that
the message did not arrive, instead of waiting for an answer.
"""

import asyncio
import collections
import contextlib
import re

from . import incoming, protocol

# What the plugin's socket reads of one line: the protocol's most, and its
# line break.
LIMIT = protocol.MAX_MESSAGE_BYTES + 1

# A message's id, which the bridge writes second, after `v`.
_ID = re.compile(rb'"id"\s*:\s*"([^"\\\x00-\x1f]{1,128})"')
_HEAD = 512


class TooLong(Exception):
    """A line longer than the reader's limit, read to its end and dropped.
    `message_id` is its id, when its first bytes say it."""

    def __init__(self, message_id: str | None):
        super().__init__(f"a line longer than {protocol.MAX_MESSAGE_BYTES} bytes")
        self.message_id = message_id


async def read_line(reader: asyncio.StreamReader) -> bytes:
    """The next line, with its line break; what is left at the end, `b""`
    once nothing is. Raises TooLong for a line over the reader's limit."""
    try:
        return await reader.readuntil(b"\n")
    except asyncio.IncompleteReadError as e:
        return e.partial
    except asyncio.LimitOverrunError as e:
        consumed = e.consumed
    # Too long: what asyncio left in its buffer is read and dropped, a
    # piece at a time, up to the line's end.
    head = b""
    while True:
        try:
            piece = await reader.readexactly(consumed)
        except asyncio.IncompleteReadError as e:
            piece = e.partial
            head += piece[: max(0, _HEAD - len(head))]
            break
        head += piece[: max(0, _HEAD - len(head))]
        try:
            await reader.readuntil(b"\n")
            break
        except asyncio.IncompleteReadError:
            break
        except asyncio.LimitOverrunError as again:
            consumed = again.consumed
    found = _ID.search(head)
    raise TooLong(found.group(1).decode("utf-8", "replace") if found else None)


# Ordinary lines kept by `Ahead`; the last read can cross this threshold.
AHEAD_BYTES = 2 * LIMIT

# send_with_files fills each part except the last of each file. Reserve
# space for one such transfer beside the ordinary lines. Bound both the
# number of parts and their wire size (base64 plus the envelope and ids).
_PARTS_PER_FILE = (incoming.MAX_FILE_BYTES + incoming.MAX_PART_BYTES - 1) // incoming.MAX_PART_BYTES
_PARTS = incoming.MAX_FILES * _PARTS_PER_FILE
_PART_LINE = 4 * ((incoming.MAX_PART_BYTES + 2) // 3) + 1024


def _is_part(line: bytes) -> bool:
    if len(line) > _PART_LINE or b'"message.part"' not in line[:_HEAD]:
        return False
    try:
        return protocol.decode_from_bridge(line)["type"] == "message.part"
    except (protocol.DecodeError, ValueError):
        return False


class Ahead:
    """The bridge's lines, in their order, with each `ping` among them given to
    `answer` at once: also while one before it is acted on, which may take as
    long as Hermes does (`meanwhile`). The bridge learns that this loop runs,
    however busy the agent is."""

    def __init__(self, reader: asyncio.StreamReader, answer):
        self._reader = reader
        self._answer = answer
        self._answering = False
        self._kept: collections.deque[tuple[bytes, int]] = collections.deque()
        self._bytes = self._parts = 0

    def _keep(self, line: bytes) -> None:
        if self._parts < _PARTS and _is_part(line):
            self._parts += 1
            charge = 0
        else:
            # Even an empty line takes a queue entry.
            charge = max(32, len(line))
            self._bytes += charge
        self._kept.append((line, charge))

    async def next(self) -> bytes:
        """As `read_line`, for the next line that is no `ping`."""
        if self._kept:
            line, charge = self._kept.popleft()
            if not charge:
                self._parts -= 1
            self._bytes -= charge
            return line
        while True:
            line = await read_line(self._reader)
            if (of := ping_id(line)) is None:
                return line
            await self._answer(of)

    @contextlib.asynccontextmanager
    async def meanwhile(self):
        """Reads on for as long as the block runs, answering each `ping` and
        keeping the other lines for `next`."""
        stop = asyncio.Event()
        reading = asyncio.create_task(self._read_on(stop))
        try:
            yield
        finally:
            # Finish a pong already under way, but never start another read
            # after the handler returns. A pending read has consumed nothing.
            stop.set()
            if not self._answering:
                reading.cancel()
            # Cancellation during the join must also stop the child.
            await asyncio.gather(reading, return_exceptions=True)
            if not reading.cancelled() and (error := reading.exception()):
                raise error

    async def _read_on(self, stop: asyncio.Event) -> None:
        while not stop.is_set() and self._bytes < AHEAD_BYTES:
            try:
                line = await self._reader.readuntil(b"\n")
            except asyncio.IncompleteReadError as e:
                if e.partial:
                    self._keep(e.partial)
                return
            except (asyncio.LimitOverrunError, OSError):
                return  # the reader says it again to `next`
            if (of := ping_id(line)) is None:
                self._keep(line)
                continue
            self._answering = True
            try:
                await self._answer(of)
            finally:
                self._answering = False


def ping_id(line: bytes) -> str | None:
    """The id of a `ping`; None for any other line, which is not parsed here
    unless it is short and may be one."""
    if len(line) > _HEAD or b'"ping"' not in line:
        return None
    try:
        message = protocol.decode_from_bridge(line)
    except protocol.DecodeError:
        return None
    return message["id"] if message["type"] == "ping" else None
