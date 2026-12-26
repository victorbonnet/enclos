"""Reading the bridge's lines: long ones read, too long ones dropped whole.

    python3 -I -m unittest discover -s channels/hermes/tests
"""

import asyncio
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, ".."))

from enclos import incoming, lines, protocol  # noqa: E402
from test_incoming import message_in, part  # noqa: E402


def read_all(pieces: list[bytes], limit: int) -> list:
    """What `read_line` makes of `pieces`, arriving one after the other."""

    async def go() -> list:
        reader = asyncio.StreamReader(limit=limit)

        async def feed() -> None:
            for piece in pieces:
                reader.feed_data(piece)
                await asyncio.sleep(0)
            reader.feed_eof()

        feeding = asyncio.ensure_future(feed())
        out: list = []
        while True:
            try:
                line = await lines.read_line(reader)
            except lines.TooLong as e:
                out.append(("too long", e.message_id))
                continue
            if not line:
                break
            out.append(line)
        await feeding
        return out

    return asyncio.run(go())


class ReadLineTest(unittest.TestCase):
    def test_the_socket_reads_lines_up_to_the_protocols_limit(self):
        self.assertEqual(lines.LIMIT, protocol.MAX_MESSAGE_BYTES + 1)
        long = b'{"v":1,"id":"m-1","type":"message.in","text":"' + b"x" * 100_000 + b'"}\n'
        self.assertEqual(read_all([long], lines.LIMIT), [long])

    def test_a_line_too_long_is_dropped_whole_and_named_by_its_id(self):
        long = b'{"v":1,"id":"m-1","type":"message.in","text":"' + b"x" * 300 + b'"}\n'
        nxt = b'{"v":1,"id":"m-2","type":"ack","of":"x"}\n'
        # At once, and in pieces with no line break in the first.
        for pieces in ([long + nxt], [long[:100], long[100:250], long[250:] + nxt]):
            self.assertEqual(read_all(pieces, 64), [("too long", "m-1"), nxt], pieces)

    def test_a_line_too_long_without_an_id_or_an_end(self):
        self.assertEqual(read_all([b"y" * 300], 64), [("too long", None)])
        self.assertEqual(read_all([b"y" * 300 + b"\n", b"ok\n"], 64), [("too long", None), b"ok\n"])

    def test_the_last_line_without_a_break_is_read(self):
        self.assertEqual(read_all([b"a\n", b"b"], 64), [b"a\n", b"b"])


class AheadTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.reader = asyncio.StreamReader(limit=lines.LIMIT)
        self.answered = []

        async def answer(of):
            self.answered.append(of)

        self.ahead = lines.Ahead(self.reader, answer)

    async def test_pings_are_answered_while_a_line_is_acted_on_and_the_rest_keeps_its_order(self):
        self.reader.feed_data(b'{"v":1,"id":"a","type":"ack","of":"x"}\n')
        self.assertIn(b'"id":"a"', await self.ahead.next())
        async with self.ahead.meanwhile():
            self.reader.feed_data(b'{"v":1,"id":"p1","type":"ping"}\n{"v":1,"id":"b","type":"ack","of":"ping"}\n'
                                  b'{"v":1,"id":"p2","type":"ping"}\n{"v":1,"id":"c"')
            await asyncio.sleep(0.05)
            self.assertEqual(self.answered, ["p1", "p2"])
        self.reader.feed_data(b',"type":"ack","of":"y"}\n{"v":1,"id":"p3","type":"ping"}\n')
        self.reader.feed_eof()
        self.assertIn(b'"id":"b"', await self.ahead.next())
        self.assertIn(b'"id":"c","type":"ack"', await self.ahead.next())
        self.assertEqual(await self.ahead.next(), b"")
        self.assertEqual(self.answered, ["p1", "p2", "p3"])

    async def test_cancelling_the_join_stops_the_in_flight_answer(self):
        started, leaving, stopped = asyncio.Event(), asyncio.Event(), asyncio.Event()

        async def answer(of):
            started.set()
            try:
                await asyncio.Future()
            finally:
                stopped.set()

        ahead = lines.Ahead(self.reader, answer)

        async def handle():
            async with ahead.meanwhile():
                await started.wait()
                leaving.set()

        self.reader.feed_data(b'one\n{"v":1,"id":"p","type":"ping"}\ntwo\n')
        handler = asyncio.create_task(handle())
        async with asyncio.timeout(2):
            await leaving.wait()
            handler.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await handler
            self.assertTrue(stopped.is_set())
            self.assertEqual(await ahead.next(), b"one\n")
            self.assertEqual(await ahead.next(), b"two\n")

    async def test_answer_failure_propagates_and_kept_lines_stay_in_order(self):
        started = asyncio.Event()

        async def answer(of):
            started.set()
            raise ConnectionResetError()

        ahead = lines.Ahead(self.reader, answer)
        self.reader.feed_data(b'one\n{"v":1,"id":"p","type":"ping"}\ntwo\n')
        async with asyncio.timeout(2):
            with self.assertRaises(ConnectionResetError):
                async with ahead.meanwhile():
                    await started.wait()
            self.assertEqual(await ahead.next(), b"one\n")
            self.assertEqual(await ahead.next(), b"two\n")

    async def test_pings_behind_a_full_message_with_files_and_backpressure_beyond_it(self):
        def transfer():
            files = [{"name": f"{n}.txt", "mime": "text/plain", "size": incoming.MAX_FILE_BYTES}
                     for n in range(incoming.MAX_FILES)]
            yield protocol.encode_line(message_in(files))
            for n, file in enumerate(files):
                for offset in range(0, file["size"], incoming.MAX_PART_BYTES):
                    size = min(incoming.MAX_PART_BYTES, file["size"] - offset)
                    frame = part(n, offset, b"x" * size)
                    frame["id"] = f"part-{n}-{offset}"
                    yield protocol.encode_line(frame)

        async with self.ahead.meanwhile():
            for index, frame in enumerate(transfer()):
                protocol.decode_from_bridge(frame)
                self.reader.feed_data(frame)
                if index % 32 == 0:
                    await asyncio.sleep(0)
            self.reader.feed_data(b'{"v":1,"id":"p1","type":"ping"}\n')
            # More parts must eventually apply backpressure, even if each
            # one is well formed. With EOF the reader never awaits more data.
            extra = protocol.encode_line(part(0, 0, b"x" * incoming.MAX_PART_BYTES))
            for _ in range(100):
                self.reader.feed_data(extra)
            self.reader.feed_data(b'{"v":1,"id":"p2","type":"ping"}\n')
            self.reader.feed_eof()
            await asyncio.sleep(0)
            self.assertEqual(self.answered, ["p1"])
            self.assertEqual(self.ahead._parts, incoming.MAX_FILES * len(
                range(0, incoming.MAX_FILE_BYTES, incoming.MAX_PART_BYTES)))
            self.assertLess(self.ahead._bytes, lines.AHEAD_BYTES + len(extra))

        for index, frame in enumerate(transfer()):
            self.assertEqual(await self.ahead.next(), frame)
            if index % 32 == 0:
                await asyncio.sleep(0)
        self.assertEqual(self.ahead._parts, 0)
        for _ in range(100):
            self.assertEqual(await self.ahead.next(), extra)
        self.assertEqual(await self.ahead.next(), b"")
        self.assertEqual(self.answered, ["p1", "p2"])
        self.assertEqual(self.ahead._bytes, 0)

    async def test_invalid_or_padded_parts_count_as_ordinary_lines(self):
        bad = protocol.encode_line(dict(part(0, 0, b"x"), data="!"))
        padded = protocol.encode_line(dict(part(0, 0, b"x"), extra="x" * 62_000))
        async with self.ahead.meanwhile():
            self.reader.feed_data(bad + padded)
            self.reader.feed_eof()
            await asyncio.sleep(0)
            self.assertEqual(self.ahead._parts, 0)
            self.assertEqual(self.ahead._bytes, len(bad) + len(padded))
        self.assertEqual(await self.ahead.next(), bad)
        self.assertEqual(await self.ahead.next(), padded)

    async def test_what_ends_the_reading_comes_after_what_was_read(self):
        async with self.ahead.meanwhile():
            self.reader.feed_data(b"one\n")
            await asyncio.sleep(0)
            self.reader.set_exception(ConnectionResetError())
            await asyncio.sleep(0.05)
        self.assertEqual(await self.ahead.next(), b"one\n")
        with self.assertRaises(ConnectionResetError):
            await self.ahead.next()

    async def test_a_line_too_long_met_while_reading_on_is_still_refused(self):
        async with self.ahead.meanwhile():
            self.reader.feed_data(b'{"v":1,"id":"long","type":"ack"' + b" " * lines.LIMIT + b"}\nnext\n")
            await asyncio.sleep(0.05)
        with self.assertRaises(lines.TooLong) as refused:
            await self.ahead.next()
        self.assertEqual(refused.exception.message_id, "long")
        self.assertEqual(await self.ahead.next(), b"next\n")

    async def test_it_reads_no_further_than_its_bound_until_lines_are_taken(self):
        big = b"x" * (lines.AHEAD_BYTES // 4) + b"\n"
        async with self.ahead.meanwhile():
            for _ in range(8):
                self.reader.feed_data(big)
            self.reader.feed_eof()
            await asyncio.sleep(0.05)
        self.assertEqual(len(self.ahead._kept), 4)
        for _ in range(8):
            self.assertEqual(await self.ahead.next(), big)
        self.assertEqual(await self.ahead.next(), b"")


if __name__ == "__main__":
    unittest.main()
