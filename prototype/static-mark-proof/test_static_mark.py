"""Tests for the static mark parser prototype, on synthetic fixture v1
(standard library only).

    python3 -I -m unittest discover -s prototype/static-mark-proof -v

Each case is one test, named after it, so a verbose run lists every case.
A refusal counts only as an `Outcome` with `parsed` false and the exact reason
expected; any exception reaching a test is an error, never a refusal. A parsed
outcome here means the synthetic bytes have the proposed shape, nothing more:
not authenticity, provenance, a real build or platform compatibility.
"""

import ast
import hashlib
import re
import tarfile
import unittest
from pathlib import Path

import static_mark as sm
import synthetic_fixture as fx

HERE = Path(__file__).resolve().parent


class Checks(unittest.TestCase):
    def assertRefused(self, outcome, reason):
        self.assertIsInstance(outcome, sm.Outcome)
        self.assertEqual((outcome.parsed, outcome.reason, outcome.mark), (False, reason, None))

    def assertParsed(self, outcome, track, commit, number, target, payload_length):
        self.assertIsInstance(outcome, sm.Outcome)
        self.assertEqual((outcome.parsed, outcome.reason), (True, sm.PARSED))
        self.assertEqual(outcome.mark, sm.Mark(track, commit, number, target, payload_length))


# --- positives ----------------------------------------------------------------


class Positive(Checks):
    """Valid Dev and release marks for each of the three targets, with the
    build number's bounds (1 and 4294967295) on both tracks."""


for _track, _name, _commit, _number, _target in fx.POSITIVES:

    def _positive(self, t=_track, n=_name, c=_commit, num=_number, tg=_target):
        exe = fx.positive_executable(t, c, num, tg)
        self.assertEqual(len(exe), len(fx.PAYLOAD) + 99)
        self.assertParsed(sm.inspect_executable(exe), n, c, num, tg, len(fx.PAYLOAD))
        # For these simple members, tarfile.PAX_FORMAT emits plain ustar bytes
        # (no extended headers); pax extended/global headers are refusal cases.
        for fmt in (tarfile.GNU_FORMAT, tarfile.USTAR_FORMAT, tarfile.PAX_FORMAT):
            with self.subTest(tar_format=fmt):
                self.assertParsed(sm.inspect_archive(fx.archive(exe, fmt)), n, c, num, tg, len(fx.PAYLOAD))

    setattr(Positive, f"test_{_name}_{_number}_{_target.replace('-', '_')}", _positive)


# --- malformed marks: each case breaks one thing of fx.VALID ------------------

C = fx.DEV_COMMIT.encode("ascii")
T = b"x86_64-unknown-linux-musl"

MARK_CASES = {
    # size, missing and truncated
    "shorter_than_a_mark": (fx.VALID[-98:], "mark.truncated"),
    "no_mark_at_all": (fx.PAYLOAD, "mark.start_magic_missing"),
    "mark_cut_by_one_byte": (fx.VALID[:-1], "mark.end_magic_missing"),
    "start_magic_missing": (fx.executable(start=b"XXXXXXXX"), "mark.start_magic_missing"),
    "end_magic_missing": (fx.executable(end=b"XXXXXXXX"), "mark.end_magic_missing"),
    "empty_payload": (fx.mark(), "mark.empty_payload"),
    # schema
    "start_schema_02": (fx.executable(start=b"ENCLMK02"), "mark.schema_unknown"),
    "end_schema_02": (fx.executable(end=b"ENDLMK02"), "mark.schema_unknown"),
    # duplicates and collisions
    "start_magic_in_payload": (fx.executable(payload=fx.PAYLOAD + b"ENCLMK01" + fx.PAYLOAD), "mark.start_magic_duplicate"),
    "end_magic_in_payload": (fx.executable(payload=fx.PAYLOAD + b"ENDLMK01" + fx.PAYLOAD), "mark.end_magic_duplicate"),
    "whole_mark_twice": (fx.VALID + fx.mark(), "mark.start_magic_duplicate"),
    "valid_mark_inside_payload_too": (fx.executable(payload=fx.PAYLOAD + fx.mark() + fx.PAYLOAD), "mark.start_magic_duplicate"),
    # suffix: the mark must end the file, and is never searched for
    "newline_after_mark": (fx.VALID + b"\n", "mark.bytes_after_end_magic"),
    "nul_after_mark": (fx.VALID + b"\0", "mark.bytes_after_end_magic"),
    "mark_followed_by_payload": (fx.VALID + fx.PAYLOAD, "mark.bytes_after_end_magic"),
    # track
    "track_lowercase_d": (fx.executable(track=b"d"), "mark.track_invalid"),
    "track_X": (fx.executable(track=b"X"), "mark.track_invalid"),
    "track_nul": (fx.executable(track=b"\0"), "mark.track_invalid"),
    # commit
    "commit_uppercase": (fx.executable(commit=C.upper()), "mark.commit_invalid"),
    "commit_non_hex": (fx.executable(commit=C[:39] + b"g"), "mark.commit_invalid"),
    "commit_abbreviated_nul_padded": (fx.executable(commit=C[:7].ljust(40, b"\0")), "mark.commit_invalid"),
    "commit_abbreviated_space_padded": (fx.executable(commit=C[:7].ljust(40, b" ")), "mark.commit_invalid"),
    "commit_39_bytes": (fx.executable(commit=C[:39]), "mark.wrong_length"),
    "commit_41_bytes": (fx.executable(commit=C + b"f"), "mark.wrong_length"),
    # build number
    "number_zero": (fx.executable(number=b"0000000000"), "mark.build_number_zero"),
    "number_u32_max_plus_one": (fx.executable(number=b"4294967296"), "mark.build_number_overflow"),
    "number_all_nines": (fx.executable(number=b"9999999999"), "mark.build_number_overflow"),
    "number_space_padded": (fx.executable(number=b"       452"), "mark.build_number_not_digits"),
    "number_plus_sign": (fx.executable(number=b"+000000452"), "mark.build_number_not_digits"),
    "number_minus_sign": (fx.executable(number=b"-000000001"), "mark.build_number_not_digits"),
    "number_hex_digit": (fx.executable(number=b"00000004a2"), "mark.build_number_not_digits"),
    "number_nul_padded": (fx.executable(number=b"452\0\0\0\0\0\0\0"), "mark.build_number_not_digits"),
    "number_9_bytes": (fx.executable(number=b"000000452"), "mark.wrong_length"),
    "number_11_bytes": (fx.executable(number=b"00000000452"), "mark.wrong_length"),
    # target
    "target_gnu_alias": (fx.executable(target=b"x86_64-unknown-linux-gnu"), "mark.target_unknown"),
    "target_short_alias": (fx.executable(target=b"x86_64-linux-musl"), "mark.target_unknown"),
    "target_uppercase": (fx.executable(target=T.upper()), "mark.target_unknown"),
    "target_empty": (fx.executable(target=b""), "mark.target_unknown"),
    "target_32_bytes_no_nul": (fx.executable(target=b"z" * 32), "mark.target_unknown"),
    "target_known_then_text_no_nul": (fx.executable(target=(T + b"-extra").ljust(32, b"x")), "mark.target_padding_invalid"),
    "target_interior_nul": (fx.executable(target=b"x86_64\0unknown-linux-musl"), "mark.target_padding_invalid"),
    "target_space_padded": (fx.executable(target=T.ljust(32, b" "), pad_target=False), "mark.target_padding_invalid"),
    "target_padding_nonzero_byte": (fx.executable(target=(T + b"\0" * 6 + b"\x01").ljust(32, b"\0")), "mark.target_padding_invalid"),
    "target_field_31_bytes": (fx.executable(target=T.ljust(31, b"\0"), pad_target=False), "mark.wrong_length"),
    "target_field_33_bytes": (fx.executable(target=T.ljust(33, b"\0"), pad_target=False), "mark.wrong_length"),
}


class MalformedMark(Checks):
    """Each case alone, read as an executable and inside an otherwise valid
    archive: the reason must be the same either way."""


for _case, (_exe, _reason) in MARK_CASES.items():

    def _mark_case(self, exe=_exe, reason=_reason):
        self.assertRefused(sm.inspect_executable(exe), reason)
        self.assertRefused(sm.inspect_archive(fx.archive(exe)), reason)

    setattr(MalformedMark, f"test_{_case}", _mark_case)


# --- malformed archives: each case has one defect; the member is fx.VALID ----

TAR = fx.tar([fx.member(data=fx.VALID)])
GZ = fx.gz(TAR)
V = fx.VALID
L = sm.Limits


def _gnu_long_name():
    # GNU format emits an L header + long-name data before its regular member.
    # Keep that following member otherwise valid so removing the extension
    # leaves a valid archive containing exactly `enclos`.
    raw = bytearray(fx.tar([fx.member(name="enclos-" + "x" * 120, data=V)], tarfile.GNU_FORMAT))
    regular_header = 2 * 512
    raw[regular_header : regular_header + 100] = b"enclos" + bytes(94)
    checksum = sum(raw[regular_header : regular_header + 512]) - sum(raw[regular_header + 148 : regular_header + 156]) + 8 * 32
    raw[regular_header + 148 : regular_header + 156] = f"{checksum:06o}\0 ".encode("ascii")
    return fx.gz(bytes(raw))


def _corrupt_crc():
    b = bytearray(GZ)
    b[-8] ^= 0xFF
    return bytes(b)


def _method_byte():
    b = bytearray(GZ)
    b[2] = 9
    return bytes(b)


ARCHIVE_CASES = {
    # gzip
    "not_gzip_plain_tar": (TAR, None, "archive.not_gzip"),
    "empty_file": (b"", None, "archive.not_gzip"),
    "gzip_unknown_method": (_method_byte(), None, "archive.gzip_malformed"),
    "gzip_crc_mismatch": (_corrupt_crc(), None, "archive.gzip_malformed"),
    "gzip_cut_in_trailer": (GZ[:-4], None, "archive.gzip_truncated"),
    "gzip_cut_in_half": (GZ[: len(GZ) // 2], None, "archive.gzip_truncated"),
    "gzip_second_member": (GZ + GZ, None, "archive.gzip_trailing_data"),
    "gzip_trailing_junk": (GZ + b"junk", None, "archive.gzip_trailing_data"),
    # tar structure
    "tar_no_end_blocks": (fx.gz(TAR[: 512 + 512 * -(-len(V) // 512)]), None, "archive.tar_truncated"),
    "tar_one_end_block": (fx.gz(TAR[: 512 + 512 * -(-len(V) // 512) + 512]), None, "archive.tar_truncated"),
    "tar_member_data_cut": (fx.gz(TAR[: 512 + 512]), None, "archive.tar_truncated"),
    "tar_not_whole_blocks": (fx.gz(TAR[:-1]), None, "archive.tar_truncated"),
    "tar_data_after_end": (fx.gz(TAR + b"A" * 512), None, "archive.data_after_end"),
    "tar_no_member": (fx.gz(fx.tar([])), None, "archive.no_member"),
    # members
    "duplicate_member": (fx.gz(fx.tar([fx.member(data=V), fx.member(data=V)])), None, "archive.duplicate_member"),
    "extra_member_after": (fx.gz(fx.tar([fx.member(data=V), fx.member("README", b"x")])), None, "archive.unexpected_member"),
    "extra_member_before": (fx.gz(fx.tar([fx.member("README", b"x"), fx.member(data=V)])), None, "archive.unexpected_member"),
    "member_wrong_name": (fx.gz(fx.tar([fx.member("enclos2", V)])), None, "archive.unexpected_member"),
    "member_in_subfolder": (fx.gz(fx.tar([fx.member("bin/enclos", V)])), None, "archive.unexpected_member"),
    "name_parent_reference": (fx.gz(fx.tar([fx.member("../enclos", V)])), None, "archive.unsafe_member_name"),
    "name_absolute": (fx.gz(fx.tar([fx.member("/enclos", V)])), None, "archive.unsafe_member_name"),
    "name_dot_alias": (fx.gz(fx.tar([fx.member("./enclos", V)])), None, "archive.unsafe_member_name"),
    "name_trailing_slash": (fx.gz(fx.tar([fx.member("enclos/", V)])), None, "archive.unsafe_member_name"),
    "name_nonzero_after_nul": (fx.gz(fx.edit_first_header(TAR, 20, b"x")), None, "archive.unsafe_member_name"),
    "name_inner_parent": (fx.gz(fx.tar([fx.member("a/../enclos", V)])), None, "archive.unsafe_member_name"),
    "name_backslash": (fx.gz(fx.tar([fx.member("..\\enclos", V)])), None, "archive.unsafe_member_name"),
    "ustar_prefix_alias": (fx.gz(fx.edit_first_header(fx.tar([fx.member(data=V)], tarfile.USTAR_FORMAT), 345, b".")), None, "archive.unsafe_member_name"),
    "gnu_metadata_not_interpreted_as_name_prefix": (fx.gz(fx.edit_first_header(TAR, 345, b".")), None, "archive.header_unsupported"),
    # member types
    # Isolated type-only controls from the valid archive (only type byte changed, checksum recomputed).
    "symlink_type_only": (fx.gz(fx.edit_first_header(TAR, 156, tarfile.SYMTYPE)), None, "archive.member_not_regular"),
    "hard_link_type_only": (fx.gz(fx.edit_first_header(TAR, 156, tarfile.LNKTYPE)), None, "archive.member_not_regular"),
    # Realistic link entries with link names retained separately.
    "symlink": (fx.gz(fx.tar([fx.member(kind=tarfile.SYMTYPE, linkname="target")])), None, "archive.member_not_regular"),
    "hard_link": (fx.gz(fx.tar([fx.member(kind=tarfile.LNKTYPE, linkname="target")])), None, "archive.member_not_regular"),
    # A directory named exactly `enclos` (tarfile itself would add a slash).
    "directory": (fx.gz(fx.edit_first_header(TAR, 156, b"5")), None, "archive.member_not_regular"),
    "fifo": (fx.gz(fx.tar([fx.member(kind=tarfile.FIFOTYPE)])), None, "archive.member_not_regular"),
    "char_device": (fx.gz(fx.tar([fx.member(kind=tarfile.CHRTYPE)])), None, "archive.member_not_regular"),
    "block_device": (fx.gz(fx.tar([fx.member(kind=tarfile.BLKTYPE)])), None, "archive.member_not_regular"),
    "contiguous_type": (fx.gz(fx.edit_first_header(TAR, 156, b"7")), None, "archive.member_not_regular"),
    "regular_with_link_name": (fx.gz(fx.tar([fx.member(data=V, linkname="target")])), None, "archive.member_not_regular"),
    # headers
    "pax_extended_header": (fx.gz(fx.tar([fx.member(data=V, pax={"comment": "synthetic"})], tarfile.PAX_FORMAT)), None, "archive.header_unsupported"),
    "pax_global_header": (fx.gz(fx.tar([fx.member(data=V)], tarfile.PAX_FORMAT, {"comment": "synthetic"})), None, "archive.header_unsupported"),
    "gnu_long_name_header": (_gnu_long_name(), None, "archive.header_unsupported"),
    "v7_header_no_magic": (fx.gz(fx.edit_first_header(TAR, 257, bytes(8))), None, "archive.header_unsupported"),
    "size_base_256": (fx.gz(fx.edit_first_header(TAR, 124, b"\x80" + bytes(7) + len(V).to_bytes(4, "big"))), None, "archive.header_unsupported"),
    "size_not_octal": (fx.gz(fx.edit_first_header(TAR, 124, b"0000000009\0\0")), None, "archive.header_unsupported"),
    "size_octal_without_terminator": (fx.gz(fx.edit_first_header(TAR, 124, b"000000006303")), None, "archive.header_unsupported"),
    "checksum_octal_without_terminator": (fx.gz(fx.edit_first_header(TAR, 148, b"00007115", fix_checksum=False)), None, "archive.header_unsupported"),
    "header_checksum_wrong": (fx.gz(fx.edit_first_header(TAR, 136, b"1", fix_checksum=False)), None, "archive.header_checksum"),
    # bounds: the defect is only the limit
    "compressed_over_limit": (GZ, L(max_compressed=len(GZ) - 1), "archive.compressed_too_large"),
    "uncompressed_over_limit": (GZ, L(max_uncompressed=len(TAR) - 1), "archive.uncompressed_too_large"),
    "highly_compressible_over_limit": (fx.archive(fx.executable(payload=bytes(4 * 1024 * 1024))), L(max_uncompressed=64 * 1024), "archive.uncompressed_too_large"),
    "executable_over_limit": (GZ, L(max_executable=len(V) - 1), "archive.executable_too_large"),
}


class MalformedArchive(Checks):
    pass


for _case, (_archive, _limits, _reason) in ARCHIVE_CASES.items():

    def _archive_case(self, data=_archive, limits=_limits, reason=_reason):
        self.assertRefused(sm.inspect_archive(data, limits or sm.DEFAULT_LIMITS), reason)

    setattr(MalformedArchive, f"test_{_case}", _archive_case)


class Bounds(Checks):
    def test_each_limit_at_its_exact_value_parses(self):
        exact = L(max_compressed=len(GZ), max_uncompressed=len(TAR), max_executable=len(V))
        self.assertParsed(sm.inspect_archive(GZ, exact), "dev", fx.DEV_COMMIT, 452, T.decode(), len(fx.PAYLOAD))

    def test_the_valid_controls_used_by_the_cases_parse(self):
        # The archive and member every negative case starts from are valid.
        self.assertParsed(sm.inspect_executable(V), "dev", fx.DEV_COMMIT, 452, T.decode(), len(fx.PAYLOAD))
        self.assertParsed(sm.inspect_archive(GZ), "dev", fx.DEV_COMMIT, 452, T.decode(), len(fx.PAYLOAD))
        ustar = fx.tar([fx.member(data=V)], tarfile.USTAR_FORMAT)
        self.assertParsed(sm.inspect_archive(fx.gz(ustar)), "dev", fx.DEV_COMMIT, 452, T.decode(), len(fx.PAYLOAD))

    def test_removing_suffix_from_suffix_controls_parses(self):
        for case, suffix in (
            ("newline_after_mark", b"\n"),
            ("nul_after_mark", b"\0"),
            ("mark_followed_by_payload", fx.PAYLOAD),
        ):
            with self.subTest(case=case):
                exe, reason = MARK_CASES[case]
                self.assertEqual(reason, "mark.bytes_after_end_magic")
                self.assertTrue(exe.endswith(suffix))
                stripped = exe[: -len(suffix)]
                self.assertParsed(sm.inspect_executable(stripped), "dev", fx.DEV_COMMIT, 452, T.decode(), len(fx.PAYLOAD))
                self.assertParsed(sm.inspect_archive(fx.archive(stripped)), "dev", fx.DEV_COMMIT, 452, T.decode(), len(fx.PAYLOAD))

    def test_restoring_type_on_type_only_link_controls_parses(self):
        for case, kind in (
            ("symlink_type_only", tarfile.SYMTYPE),
            ("hard_link_type_only", tarfile.LNKTYPE),
        ):
            with self.subTest(case=case):
                mutated = fx.edit_first_header(TAR, 156, kind)
                self.assertEqual(ARCHIVE_CASES[case][0], fx.gz(mutated))
                restored = fx.edit_first_header(mutated, 156, tarfile.REGTYPE)
                self.assertParsed(sm.inspect_archive(fx.gz(restored)), "dev", fx.DEV_COMMIT, 452, T.decode(), len(fx.PAYLOAD))


# --- coverage, determinism, and what the prototype touches -------------------


class Fixture(unittest.TestCase):
    def test_every_reason_the_parser_has_is_asserted(self):
        source = (HERE / "static_mark.py").read_text()
        reasons = set(re.findall(r'Refusal\(\s*"([a-z_.]+)"', source))
        reasons |= set(re.findall(r'"(archive\.[a-z_]+)" if', source))
        reasons |= set(re.findall(r'else "(archive\.[a-z_]+)"', source))
        asserted = {r for _, r in MARK_CASES.values()} | {r for *_, r in ARCHIVE_CASES.values()}
        self.assertEqual(reasons, asserted)

    def test_cases_are_distinct_bytes(self):
        marks = [exe for exe, _ in MARK_CASES.values()]
        self.assertEqual(len(set(marks)), len(marks))
        archives = [(a, l) for a, l, _ in ARCHIVE_CASES.values()]
        self.assertEqual(len(set(archives)), len(archives))

    def test_fixture_is_deterministic(self):
        self.assertEqual(fx.FIXTURE_VERSION, "enclos-static-mark-synthetic-fixture/1")
        self.assertEqual(fx.manifest(), fx.manifest())
        self.assertEqual(fx.archive(), fx.archive())

    def test_fixture_matches_recorded_hashes(self):
        # The gzip bytes are not pinned: deflate output is zlib's.
        if not PINNED["payload"]:
            self.skipTest("NOT RECORDED: fill PINNED from `python3 -I synthetic_fixture.py` (README)")
        self.assertEqual(hashlib.sha256(fx.PAYLOAD).hexdigest(), PINNED["payload"])
        self.assertEqual(hashlib.sha256(V).hexdigest(), PINNED["valid_executable"])
        self.assertEqual(hashlib.sha256(TAR).hexdigest(), PINNED["valid_tar"])
        got = [[p["track"], p["build_number"], p["target"], p["executable_sha256"]] for p in fx.manifest()["positives"]]
        self.assertEqual(got, [list(p) for p in PINNED["positives"]])

    def test_payload_is_not_a_program(self):
        for magic in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"#!", b"MZ"):
            self.assertFalse(fx.PAYLOAD.startswith(magic))
        self.assertTrue(fx.PAYLOAD.isascii())


class Reach(unittest.TestCase):
    """The parser imports nothing that touches files, processes or the
    network, and calls nothing that runs code."""

    def test_parser_imports_and_calls(self):
        tree = ast.parse((HERE / "static_mark.py").read_text())
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported |= {a.name for a in node.names}
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
        self.assertEqual(imported, {"__future__", "re", "zlib", "dataclasses"})
        called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)}
        self.assertFalse(called & {"open", "exec", "eval", "compile", "__import__", "getattr"})


# SHA-256 values emitted by fixture v1's manifest. "positives" holds, per
# fx.POSITIVES entry, (track, build_number, target, executable_sha256).
PINNED = {
    "payload": "966ffdec46bff13ca925a03fc7e0d6ed150664de6b8d259d03350a51411807b1",
    "valid_executable": "14995c984c1cb1957f781a1e07d2fba3b4ed4f3dfd69a1c153f72e1fc6fb8b7c",
    "valid_tar": "db6894ef1cdcc426e03958d328254cf6cb02ebef778e36f7f8d4405a157efcac",
    "positives": [
        ("dev", 1, "aarch64-apple-darwin", "94ccfff1adf954914b4e8bb8a606da16a5bdceaa06821983ff0702ef2829da82"),
        ("dev", 452, "x86_64-unknown-linux-musl", "14995c984c1cb1957f781a1e07d2fba3b4ed4f3dfd69a1c153f72e1fc6fb8b7c"),
        ("dev", 4294967295, "aarch64-unknown-linux-musl", "25abc669c9c6d8c3ff66f0f73d40d98b0bb7a839d9ac41b171244ff88d4087a2"),
        ("release", 4294967295, "aarch64-apple-darwin", "21b1cf6ebaa6d83c83e7d2c994ede6c0d199cb785ea2b931edd12fa4fb4c8829"),
        ("release", 1, "x86_64-unknown-linux-musl", "f7786e6e30c97eff16adc6d552a3c243676037d2cd26ceb8e9e642f559a10e85"),
        ("release", 452, "aarch64-unknown-linux-musl", "a2d27b634d6d0a27dbd1cba630d28c108cbc4093cd9f658e7d37a586f6bacb1e"),
    ],
}


if __name__ == "__main__":
    unittest.main()
