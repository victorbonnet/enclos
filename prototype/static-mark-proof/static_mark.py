"""A parse-only prototype of the proposed v1 static build mark (standard
library only).

PROPOSED FORMAT, NOT A DECISION. The v1 layout below is a test contract from
an architecture proposal; no accepted ADR adopts it, and no enclos build
carries it. See README.md.

What this does: given bytes, decide whether they are a gzip-compressed tar
holding exactly one regular member named `enclos` whose last 99 bytes are
exactly one well-formed v1 mark, and say why not. It reads bytes in memory
only: it writes nothing, extracts nothing to disk and executes nothing.

What a "parsed" outcome does NOT mean: that the archive is authentic, that its
provenance was verified, that it is a real enclos build or a genuine marked
Dev build or release, that it suits any platform, or that it is safe to
install or run. No signature, attestation or trust root is consulted.

v1 mark, 99 bytes, the exact end of the executable:

    offset  size  field
         0     8  b"ENCLMK01"             start magic (schema 01)
         8     1  b"D" | b"R"             track: Dev or Release
         9    40  [0-9a-f]{40}            full commit, lowercase
        49    10  [0-9]{10}               build number, 1..4294967295
        59    32  target, ASCII, then NUL padding to 32 bytes
        91     8  b"ENDLMK01"             end magic

Every refusal is a `Refusal` with a stable reason code, raised on purpose by a
check below and turned into an `Outcome` by `inspect_archive` and
`inspect_executable`. Those two catch `Refusal` only: any other exception is a
defect of this prototype and propagates, so it can never pass for a refusal.
"""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass

START = b"ENCLMK01"
END = b"ENDLMK01"
START_STEM = b"ENCLMK"
END_STEM = b"ENDLMK"
SCHEMA = b"01"

MARK_LEN = 99
TRACK_AT, COMMIT_AT, NUMBER_AT, TARGET_AT, END_AT = 8, 9, 49, 59, 91
TARGET_LEN = 32

TRACKS = {b"D": "dev", b"R": "release"}
TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
)
MAX_BUILD_NUMBER = 4294967295  # u32::MAX

COMMIT_RE = re.compile(rb"[0-9a-f]{40}")
DIGITS = frozenset(b"0123456789")

MEMBER_NAME = b"enclos"
BLOCK = 512
REGULAR_TYPES = (b"0", b"\0")
# The two header magics a plain member may carry: POSIX ustar, and the one GNU
# tar writes by default (which `scripts/package-release.sh` runs on Linux).
TAR_MAGICS = (b"ustar\x0000", b"ustar  \x00")


@dataclass(frozen=True)
class Limits:
    """Resource bounds, prototype values only (no decision behind them)."""

    max_compressed: int = 64 * 1024 * 1024
    max_uncompressed: int = 256 * 1024 * 1024
    max_executable: int = 192 * 1024 * 1024


DEFAULT_LIMITS = Limits()


@dataclass(frozen=True)
class Mark:
    track: str  # "dev" or "release"
    commit: str
    build_number: int
    target: str
    payload_length: int


@dataclass(frozen=True)
class Outcome:
    """`parsed` means only that the bytes have the proposed shape."""

    parsed: bool
    reason: str
    mark: Mark | None = None


PARSED = "parsed"


class Refusal(Exception):
    def __init__(self, reason: str, detail: str = ""):
        super().__init__(reason, detail)
        self.reason = reason
        self.detail = detail


# --- the mark ---------------------------------------------------------------


def parse_mark(executable: bytes) -> Mark:
    """The v1 mark at the end of `executable`, or a `Refusal`."""
    n = len(executable)
    if n < MARK_LEN:
        raise Refusal("mark.truncated", f"{n} bytes, fewer than {MARK_LEN}")
    tail = executable[n - MARK_LEN :]

    # An unknown schema is named before the magics are counted, since its
    # magic is not v1's and would otherwise read as "missing".
    if (tail[:6] == START_STEM and tail[6:8] != SCHEMA) or (
        tail[-8:-2] == END_STEM and tail[-2:] != SCHEMA
    ):
        raise Refusal("mark.schema_unknown")

    starts = _occurrences(executable, START)
    ends = _occurrences(executable, END)
    if not starts:
        raise Refusal("mark.start_magic_missing")
    if not ends:
        raise Refusal("mark.end_magic_missing")
    # Exactly one of each anywhere in the file: a copy inside the payload is a
    # collision, refused even when the trailer itself is well formed.
    if len(starts) > 1:
        raise Refusal("mark.start_magic_duplicate", f"at {starts}")
    if len(ends) > 1:
        raise Refusal("mark.end_magic_duplicate", f"at {ends}")
    if ends[0] + len(END) != n:
        raise Refusal("mark.bytes_after_end_magic", f"{n - ends[0] - len(END)} bytes")
    if starts[0] != n - MARK_LEN:
        raise Refusal("mark.wrong_length", f"start magic {n - starts[0]} bytes from the end")
    if n == MARK_LEN:
        raise Refusal("mark.empty_payload")

    track = TRACKS.get(tail[TRACK_AT : TRACK_AT + 1])
    if track is None:
        raise Refusal("mark.track_invalid")

    commit = tail[COMMIT_AT:NUMBER_AT]
    if not COMMIT_RE.fullmatch(commit):
        raise Refusal("mark.commit_invalid")

    number = tail[NUMBER_AT:TARGET_AT]
    if not all(b in DIGITS for b in number):
        raise Refusal("mark.build_number_not_digits")
    value = int(number.decode("ascii"))
    if value == 0:
        raise Refusal("mark.build_number_zero")
    if value > MAX_BUILD_NUMBER:
        raise Refusal("mark.build_number_overflow")

    field = tail[TARGET_AT:END_AT]
    nul = field.find(b"\0")
    name, padding = (field, b"") if nul < 0 else (field[:nul], field[nul:])
    # An interior NUL leaves non-NUL bytes after the first NUL, as nonzero
    # padding does; a known target followed by other bytes (spaces, say) is
    # padding too. All three are this one reason. No target is a prefix of
    # another, so the prefix test is unambiguous.
    target = name.decode("latin-1")
    if padding.strip(b"\0") or (
        target not in TARGETS and any(target.startswith(t) for t in TARGETS)
    ):
        raise Refusal("mark.target_padding_invalid")
    if target not in TARGETS:
        raise Refusal("mark.target_unknown")

    return Mark(
        track=track,
        commit=commit.decode("ascii"),
        build_number=value,
        target=target,
        payload_length=n - MARK_LEN,
    )


def _occurrences(data: bytes, needle: bytes) -> list[int]:
    # Neither magic overlaps itself, so a non-overlapping scan finds them all.
    found, at = [], data.find(needle)
    while at >= 0:
        found.append(at)
        at = data.find(needle, at + len(needle))
    return found


# --- the archive ------------------------------------------------------------


def read_member(archive: bytes, limits: Limits = DEFAULT_LIMITS) -> bytes:
    """The bytes of the archive's only member, or a `Refusal`."""
    return _read_tar(_gunzip(archive, limits), limits)


def _gunzip(archive: bytes, limits: Limits) -> bytes:
    if len(archive) > limits.max_compressed:
        raise Refusal("archive.compressed_too_large")
    if archive[:2] != b"\x1f\x8b":
        raise Refusal("archive.not_gzip")
    inflater = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        # Never inflate more than one byte past the limit.
        data = inflater.decompress(archive, limits.max_uncompressed + 1)
    except zlib.error as error:
        # zlib's own signal that the stream is invalid, named here; the tests
        # assert this reason, never a bare exception.
        raise Refusal("archive.gzip_malformed", str(error)) from None
    if len(data) > limits.max_uncompressed:
        raise Refusal("archive.uncompressed_too_large")
    if not inflater.eof:
        raise Refusal("archive.gzip_truncated")
    if inflater.unused_data:
        # A second gzip member or other bytes after the first.
        raise Refusal("archive.gzip_trailing_data")
    return data


def _read_tar(tar: bytes, limits: Limits) -> bytes:
    if len(tar) % BLOCK:
        raise Refusal("archive.tar_truncated", f"{len(tar)} bytes, not whole blocks")
    member: bytes | None = None
    at = 0
    while True:
        if at + BLOCK > len(tar):
            raise Refusal("archive.tar_truncated", "no end-of-archive blocks")
        header = tar[at : at + BLOCK]
        if header == bytes(BLOCK):
            # The end: two zero blocks, then nothing but zero padding.
            if tar[at + BLOCK : at + 2 * BLOCK] != bytes(BLOCK):
                raise Refusal("archive.tar_truncated", "one end-of-archive block")
            if tar[at + 2 * BLOCK :].strip(b"\0"):
                raise Refusal("archive.data_after_end")
            break
        _check_header(header)
        name = _member_name(header)
        if member is not None:
            reason = "archive.duplicate_member" if name == MEMBER_NAME else "archive.unexpected_member"
            raise Refusal(reason)
        if name != MEMBER_NAME:
            raise Refusal("archive.unexpected_member")
        kind = header[156:157]
        if kind not in REGULAR_TYPES:
            raise Refusal("archive.member_not_regular", f"type {kind!r}")
        if header[157:257].strip(b"\0"):
            raise Refusal("archive.member_not_regular", "link name set")
        size = _octal(header[124:136], "size")
        if size > limits.max_executable:
            raise Refusal("archive.executable_too_large")
        start = at + BLOCK
        if start + size > len(tar):
            raise Refusal("archive.tar_truncated", "member data cut short")
        member = tar[start : start + size]
        at = start + -(-size // BLOCK) * BLOCK
    if member is None:
        raise Refusal("archive.no_member")
    return member


def _check_header(header: bytes) -> None:
    if header[257:265] not in TAR_MAGICS:
        raise Refusal("archive.header_unsupported", "not a ustar header")
    stored = _octal(header[148:156], "checksum")
    if stored != sum(header[:148]) + 8 * 0x20 + sum(header[156:]):
        raise Refusal("archive.header_checksum")
    kind = header[156:157]
    # Extended headers (pax, GNU long names) change how the next header reads:
    # unsupported rather than half-interpreted.
    if kind in (b"x", b"g", b"L", b"K"):
        raise Refusal("archive.header_unsupported", f"extended header type {kind!r}")
    if header[257:265] == TAR_MAGICS[1] and header[345:500].strip(b"\0"):
        raise Refusal("archive.header_unsupported", "GNU extension fields are not interpreted")


def _member_name(header: bytes) -> bytes:
    name = _cstring(header[0:100])
    prefix = _cstring(header[345:500]) if header[257:265] == TAR_MAGICS[0] else b""
    if prefix:
        name = prefix + b"/" + name
    if name == MEMBER_NAME:
        return name
    parts = name.split(b"/")
    # Absolute names, parent references and `./enclos`-style aliases of the
    # one expected name are unsafe; anything else is merely unexpected.
    if name.startswith(b"/") or b".." in parts or b"." in parts or b"" in parts or b"\\" in name:
        raise Refusal("archive.unsafe_member_name")
    return name


def _cstring(field: bytes) -> bytes:
    nul = field.find(b"\0")
    if nul < 0:
        return field
    if field[nul:].strip(b"\0"):
        raise Refusal("archive.unsafe_member_name", "nonzero bytes after NUL in path field")
    return field[:nul]


def _octal(field: bytes, what: str) -> int:
    # Octal digits, then NUL or space terminators only. GNU base-256 numbers
    # (high bit set) are unsupported. Require an actual terminator so a
    # full-width digit string cannot be accepted as a canonical tar number.
    if not field or field[-1:] not in (b"\0", b" "):
        raise Refusal("archive.header_unsupported", f"{what} is unterminated")
    digits = field.rstrip(b"\0 ").lstrip(b" ")
    if not digits or not all(0x30 <= b <= 0x37 for b in digits):
        raise Refusal("archive.header_unsupported", f"{what} is not octal")
    return int(digits, 8)


# --- the two entry points ---------------------------------------------------


def inspect_executable(executable: bytes) -> Outcome:
    try:
        return Outcome(True, PARSED, parse_mark(executable))
    except Refusal as refusal:
        return Outcome(False, refusal.reason)


def inspect_archive(archive: bytes, limits: Limits = DEFAULT_LIMITS) -> Outcome:
    try:
        return Outcome(True, PARSED, parse_mark(read_member(archive, limits)))
    except Refusal as refusal:
        return Outcome(False, refusal.reason)
