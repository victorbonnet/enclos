# Static build mark: a synthetic, parse-only prototype

**Status: proposed format, synthetic evidence only.** The v1 layout below comes from an architecture proposal that no ADR has accepted. [ADR 0092](../../docs/adr/0092-a-host-follows-one-update-track-and-never-goes-back.md) and [0093](../../docs/adr/0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md) are themselves `status: proposed`. No enclos build carries this mark. The mark builds have today is the compile-time one (`scripts/build-mark.sh`, `src/build.rs`), which this prototype doesn't read or change.

**NO-AUTH synthetic tests:** fixtures use harmless plain-text payloads and made-up commit identifiers. No signature, attestation, identity or trust root is checked or stubbed.

This folder holds a parser for the proposed static mark, a synthetic fixture and tests. It checks whether the format can be parsed exactly and refused for stated reasons. It doesn't check whether the format is a good idea or whether it survives a real build.

## What a "parsed" outcome means, and what it doesn't

`inspect_archive(bytes)` returns `Outcome(parsed=True, reason="parsed", mark=…)` only when the bytes meet all of these:

- they are one gzip stream;
- the stream holds a tar with exactly one regular member, named exactly `enclos`;
- that member ends with exactly one well-formed v1 mark.

Otherwise it returns `parsed=False` and one reason code. The parser works on bytes in memory only. It writes no file, extracts nothing to disk and runs nothing.

A parsed outcome is **not** evidence of any of the following, all still unproven:

- that an archive is authentic;
- that its provenance or attestation was verified (no signature, attestation or trust root is consulted);
- that it is a real enclos build, a genuine marked Dev build or a genuine marked release;
- that it is compatible with any platform, loader, code signature or notarization;
- immutable staging or byte identity between check and use;
- the update or restore lifecycle;
- that a candidate is safe to install or run.

## The proposed v1 mark

99 bytes at the exact end of the executable. All bytes are ASCII except the target's NUL padding. There are no separators.

| Offset | Size | Field | Rule |
|---:|---:|---|---|
| 0 | 8 | start magic | `ENCLMK01` (schema 01), exactly once in the whole file |
| 8 | 1 | track | `D` (Dev) or `R` (release) |
| 9 | 40 | commit | full commit, `[0-9a-f]{40}` |
| 49 | 10 | build number | zero-padded decimal, 1 to 4294967295 |
| 59 | 32 | target | `aarch64-apple-darwin`, `x86_64-unknown-linux-musl` or `aarch64-unknown-linux-musl`, then NUL padding |
| 91 | 8 | end magic | `ENDLMK01`, exactly once, ending the file |

The parser never searches for a mark anywhere other than the end of the file. A magic constant found elsewhere, even inside an otherwise harmless payload, is refused as a duplicate.

## Run

From the repository root, with Python 3 and nothing else:

```sh
python3 -I -m unittest discover -s prototype/static-mark-proof -v
```

To print the fixture's SHA-256 values (it writes nothing):

```sh
python3 -I prototype/static-mark-proof/synthetic_fixture.py
```

`PINNED` in `test_static_mark.py` contains the SHA-256 values emitted by the fixture manifest; `test_fixture_matches_recorded_hashes` asserts them on every run. The tar and executable bytes are pinned. The gzip bytes are not, because deflate output depends on the zlib version.

## Files

- `static_mark.py`: the parser. It imports only `re`, `zlib` and `dataclasses`, and a test checks that. Each refusal is a `Refusal` raised by a named check. The two entry points catch `Refusal` and nothing else, so an unexpected exception reaches the test as an error and is never counted as a refusal.
- `synthetic_fixture.py`: fixture `enclos-static-mark-synthetic-fixture/1`.
  - The payload is plain ASCII text, not a program.
  - The commits are SHA-1 digests of fixed labels, not commits of enclos.
  - The archives are written by the standard library's `tarfile`, which is independent of the parser, with fixed mtime, uid, gid and names.
- `test_static_mark.py`: one test per case. A refusal passes only if the test gets an `Outcome` with `parsed` false, no mark, and exactly the expected reason.

## Cases

**Positive.** Dev and release marks for all three targets, with build numbers 1, 452 and 4294967295 on both tracks. Each is checked as a bare executable and inside archives written with `tarfile.GNU_FORMAT`, `tarfile.USTAR_FORMAT` and `tarfile.PAX_FORMAT`. For these simple members, `tarfile.PAX_FORMAT` writes plain ustar bytes (identical to `USTAR_FORMAT`) rather than extended headers, so this is not positive coverage of pax extended headers; pax extended and global headers are refusal cases (`archive.header_unsupported`). The test asserts every parsed field and the payload length. Every limit set exactly to the size of a valid archive also parses.

**Malformed marks.** Each case breaks one thing. Each is read both as a bare executable and inside an otherwise valid archive, and must give the same reason both ways.

| Reason | Cases |
|---|---|
| `mark.truncated` | file shorter than 99 bytes |
| `mark.start_magic_missing` | no mark; start magic replaced |
| `mark.end_magic_missing` | end magic replaced; last byte cut |
| `mark.empty_payload` | a mark and nothing before it |
| `mark.schema_unknown` | `ENCLMK02`; `ENDLMK02` |
| `mark.start_magic_duplicate` | start magic in payload; whole mark twice; valid mark inside payload plus trailer |
| `mark.end_magic_duplicate` | end magic in payload |
| `mark.bytes_after_end_magic` | newline or NUL after the mark; a valid marked executable followed by payload |
| `mark.wrong_length` | commit 39 or 41 bytes; build number 9 or 11 bytes; target field 31 or 33 bytes |
| `mark.track_invalid` | `d`, `X`, NUL |
| `mark.commit_invalid` | uppercase; non-hex; abbreviated, NUL- or space-padded |
| `mark.build_number_zero` | `0000000000` |
| `mark.build_number_overflow` | `4294967296`; `9999999999` |
| `mark.build_number_not_digits` | space-padded; `+` or `-` sign; hex digit; NUL-padded |
| `mark.target_unknown` | `-gnu` alias; short alias; uppercase; empty; 32 unknown bytes |
| `mark.target_padding_invalid` | interior NUL; space padding; nonzero padding byte; known target then other bytes |

**Malformed archives.** Each case has one defect. Unless the case is about the member itself, the member is the valid synthetic executable.

| Reason | Cases |
|---|---|
| `archive.not_gzip` | a plain tar; empty file |
| `archive.gzip_malformed` | unknown method byte; CRC mismatch |
| `archive.gzip_truncated` | cut in trailer; cut in half |
| `archive.gzip_trailing_data` | second gzip member; trailing junk |
| `archive.tar_truncated` | no end-of-archive blocks; one end block; member data cut; not whole blocks |
| `archive.data_after_end` | non-zero bytes after the end blocks |
| `archive.no_member` | empty tar |
| `archive.duplicate_member` | `enclos` twice |
| `archive.unexpected_member` | extra member after or before; `enclos2`; `bin/enclos` |
| `archive.unsafe_member_name` | `../enclos`, `/enclos`, `./enclos`, `enclos/`, nonzero bytes after a NUL in a name, `a/../enclos`, `..\\enclos`, ustar prefix `.` |
| `archive.member_not_regular` | symlink and hard link (both type-only edits of the valid archive and realistic link-name entries), directory, FIFO, character or block device, contiguous type, regular member with a link name |
| `archive.header_unsupported` | pax extended or global header; GNU long-name header or nonzero GNU extension fields; header with no ustar magic; base-256 size; non-octal size; size/checksum octal field without required NUL/space terminator |
| `archive.header_checksum` | header byte changed, checksum not |
| `archive.compressed_too_large`, `archive.uncompressed_too_large`, `archive.executable_too_large` | each limit set one byte below the valid archive; a 4 MiB run of zeros against a 64 KiB inflate limit |

A test checks that every reason code in `static_mark.py` is asserted by at least one case, that malformed mark inputs are distinct, and that archive `(bytes, limits)` pairs are distinct. The three ordinary size-limit checks deliberately reuse the same valid archive bytes with different limit settings.

## Fixture limits

- The default limits are prototype values with no decision behind them: 64 MiB compressed, 256 MiB inflated, 192 MiB executable. The tests use their own small limits.
- The parser accepts plain ustar plus GNU headers only when the GNU extension area is zero. It refuses pax and GNU extended headers. `scripts/package-release.sh` runs the host's `tar`, which is GNU tar on Linux and bsdtar on macOS. Whether the archives that script makes on either system would be accepted has not been tested; GNU metadata fields and macOS pax headers may be refused.
- Header fields other than name, prefix, type, link name, size, magic and checksum are not interpreted.
- Inflating is bounded, but the whole archive is held in memory, and memory use is not measured.

## Not run

These cases are not implemented here. They need something this prototype doesn't have.

- **Authentication and attestation.** No verifier runs, and no stub stands in for one. Nothing here checks whether an attested digest matches the parsed bytes.
- **Policy comparisons:**
  - a track, commit or target different from the selected offer or the host;
  - a build number equal to or older than the installed one;
  - an installed mark that is missing or unknown.
- **Executable format and architecture**, for example an ELF or Mach-O header that doesn't match the target. The payload is not a program.
- **Genuine archives.** No published Dev build or release was read, and none carries this mark. No genuine marked positive exists.
- **Staged-byte replacement** between check and use. That needs a real staging implementation.
- **A real build:** appending the mark after linking, a producer-side check for magic collisions, and agreement between this mark and the compile-time mark.
- **Platform tolerance of appended bytes:** loaders, code signing and notarization. This prototype parses bytes only and makes no macOS or other platform check.
- **An entry-count limit** beyond "exactly one member": every second header is refused.
