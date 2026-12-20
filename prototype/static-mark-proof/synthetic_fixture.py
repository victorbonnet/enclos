"""Synthetic fixture v1 for the static mark parser prototype (standard
library only).

EVERYTHING HERE IS SYNTHETIC. The payload is plain text, not a program; the
commits are SHA-1 digests of fixed labels, not commits of enclos; no build,
release, signature or attestation stands behind any of it. Bytes are built in
memory and nothing is written to disk.

    python3 -I prototype/static-mark-proof/synthetic_fixture.py

prints the SHA-256 of each positive fixture, for the record.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import sys
import tarfile
import zlib

FIXTURE_VERSION = "enclos-static-mark-synthetic-fixture/1"

START = b"ENCLMK01"
END = b"ENDLMK01"

PAYLOAD = (
    b"SYNTHETIC TEST PAYLOAD. NOT AN ENCLOS BUILD. NOT A PROGRAM. "
    + FIXTURE_VERSION.encode("ascii")
    + b"\n"
) * 32

TARGETS = (
    "aarch64-apple-darwin",
    "x86_64-unknown-linux-musl",
    "aarch64-unknown-linux-musl",
)


def synthetic_commit(label: str) -> str:
    return hashlib.sha1(f"{FIXTURE_VERSION} {label}".encode("ascii")).hexdigest()


DEV_COMMIT = synthetic_commit("dev")
RELEASE_COMMIT = synthetic_commit("release")

# (track byte, expected track, commit, build number) x every target, with the
# build number's two bounds and one ordinary value on both tracks.
POSITIVES = [
    (b"D", "dev", DEV_COMMIT, 1, TARGETS[0]),
    (b"D", "dev", DEV_COMMIT, 452, TARGETS[1]),
    (b"D", "dev", DEV_COMMIT, 4294967295, TARGETS[2]),
    (b"R", "release", RELEASE_COMMIT, 4294967295, TARGETS[0]),
    (b"R", "release", RELEASE_COMMIT, 1, TARGETS[1]),
    (b"R", "release", RELEASE_COMMIT, 452, TARGETS[2]),
]


# --- the mark ---------------------------------------------------------------


def mark(
    track: bytes = b"D",
    commit: bytes = DEV_COMMIT.encode("ascii"),
    number: bytes = b"0000000452",
    target: bytes = b"x86_64-unknown-linux-musl",
    pad_target: bool = True,
    start: bytes = START,
    end: bytes = END,
) -> bytes:
    """Raw v1 bytes from raw fields; malformed fields are passed through as
    given, so a test can break one field at a time."""
    if pad_target:
        target = target.ljust(32, b"\0")
    return start + track + commit + number + target + end


def number_field(value: int) -> bytes:
    return str(value).zfill(10).encode("ascii")


def executable(payload: bytes = PAYLOAD, **fields) -> bytes:
    return payload + mark(**fields)


def positive_executable(track: bytes, commit: str, number: int, target: str) -> bytes:
    return executable(
        track=track,
        commit=commit.encode("ascii"),
        number=number_field(number),
        target=target.encode("ascii"),
    )


VALID = executable()

# --- the archive ------------------------------------------------------------


def member(name: str = "enclos", data: bytes = b"", kind: bytes = tarfile.REGTYPE, linkname: str = "", pax: dict | None = None) -> tuple:
    return (name, data, kind, linkname, pax)


def tar(members: list[tuple], fmt: int = tarfile.GNU_FORMAT, global_pax: dict | None = None) -> bytes:
    """A deterministic tar written by the standard library's `tarfile`, an
    implementation independent of the parser under test."""
    out = io.BytesIO()
    options = {"pax_headers": global_pax} if global_pax else {}
    with tarfile.open(fileobj=out, mode="w", format=fmt, **options) as archive:
        for name, data, kind, linkname, pax in members:
            info = tarfile.TarInfo(name)
            info.type = kind
            info.mtime = 0
            info.mode = 0o644
            info.uid = info.gid = 0
            info.uname = info.gname = ""
            info.linkname = linkname
            if pax:
                info.pax_headers = pax
            if kind == tarfile.REGTYPE:
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))
            else:
                archive.addfile(info)
    return out.getvalue()


def gz(data: bytes) -> bytes:
    # mtime 0 fixes the gzip header; the deflate bytes depend on zlib's
    # version, so the tests pin the tar bytes, not these.
    return gzip.compress(data, compresslevel=9, mtime=0)


def archive(exe: bytes = VALID, fmt: int = tarfile.GNU_FORMAT) -> bytes:
    return gz(tar([member(data=exe)], fmt))


def rechecksum(header: bytes) -> bytes:
    """A tar header with its checksum recomputed, after a deliberate edit."""
    header = bytearray(header)
    header[148:156] = b" " * 8
    header[148:156] = b"%06o\0 " % sum(header)
    return bytes(header)


def edit_first_header(tar_bytes: bytes, at: int, value: bytes, fix_checksum: bool = True) -> bytes:
    header = bytearray(tar_bytes[:512])
    header[at : at + len(value)] = value
    header = rechecksum(bytes(header)) if fix_checksum else bytes(header)
    return header + tar_bytes[512:]


def manifest() -> dict:
    entries = []
    for track, name, commit, number, target in POSITIVES:
        exe = positive_executable(track, commit, number, target)
        t = tar([member(data=exe)])
        entries.append(
            {
                "track": name,
                "commit": commit,
                "build_number": number,
                "target": target,
                "executable_sha256": hashlib.sha256(exe).hexdigest(),
                "tar_sha256": hashlib.sha256(t).hexdigest(),
                "tar_gz_sha256": hashlib.sha256(gz(t)).hexdigest(),
            }
        )
    return {
        "fixture": FIXTURE_VERSION,
        "synthetic": True,
        "python": sys.version.split()[0],
        "zlib": zlib.ZLIB_RUNTIME_VERSION,
        "payload_sha256": hashlib.sha256(PAYLOAD).hexdigest(),
        "positives": entries,
    }


if __name__ == "__main__":
    json.dump(manifest(), sys.stdout, indent=2)
    sys.stdout.write("\n")
