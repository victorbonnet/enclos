"""Local Linux process-crash tests. No services or downloaded inputs."""

import hashlib
import json
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import patch

if __package__:
    from . import file_recovery_journal as journal
else:
    import file_recovery_journal as journal


OLD = b"old\x00file"
NEW = b"local replacement"
TARGET = "bin/tool"
STEPS = ("file", "rename", "directory")


def boundaries(*labels):
    return [f"{label}.{step}" for label in labels for step in STEPS]


@contextmanager
def operation_log(root):
    """Record completed syscalls alongside the crash hooks."""
    events = []
    sync, replace = os.fsync, os.replace
    directories = (root, root / "bin")
    synced = None

    def directory(fd):
        info = os.fstat(fd)
        return next(path for path in directories if os.path.samestat(path.stat(), info))

    def logged_sync(fd):
        nonlocal synced
        sync(fd)
        info = os.fstat(fd)
        if stat.S_ISDIR(info.st_mode):
            events.append(("fsync", directory(fd)))
        else:
            synced = info
            events.append("fsync-temp")

    def logged_replace(src, dst, *, src_dir_fd, dst_dir_fd):
        nonlocal synced
        temp = directory(src_dir_fd) / src
        dest = directory(dst_dir_fd) / dst
        info = temp.lstat()
        if temp.parent != dest.parent or not temp.name.startswith(".recovery-temp-"):
            raise AssertionError(temp)
        if synced is None or not os.path.samestat(synced, info):
            raise AssertionError(f"missing temp fsync for {dest}: {events}")
        if synced.st_size != info.st_size or synced.st_mode != info.st_mode:
            raise AssertionError(f"temp size or mode changed after fsync for {dest}: {events}")
        replace(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd)
        synced = None
        events.append(("replace", dest))

    with patch.object(os, "fsync", logged_sync), patch.object(os, "replace", logged_replace), \
            patch.object(journal, "_boundary", events.append):
        yield events


def publish(label, dest):
    return ["fsync-temp", label + ".file", ("replace", dest), label + ".rename",
            ("fsync", dest.parent), label + ".directory"]


class RecoveryTests(unittest.TestCase):
    def tree(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.target = self.root / TARGET
        self.target.parent.mkdir()
        self.target.write_bytes(OLD)
        self.target.chmod(0o700)
        self.source = self.root / "source"
        self.source.write_bytes(NEW)
        self.source.chmod(0o600)
        self.log = self.root / ".recovery-journal"
        self.backup = self.root / ".recovery-backup"

    def kill(self, operation, label):
        result = subprocess.run(
            [sys.executable, "-B", __file__, operation, str(self.root), label],
            timeout=10, check=False,
        )
        self.assertEqual(result.returncode, -signal.SIGKILL, label)

    def replay_twice(self, phase, mode=0o700):
        for _ in range(2):
            self.assertEqual(journal.recover(self.root, TARGET), phase)
            self.assertEqual(self.target.read_bytes(), NEW if phase == "done" else OLD)
            self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), mode)
            self.assertEqual(self.backup.read_bytes(), OLD)
            self.assertEqual(json.loads(self.log.read_bytes())["phase"], phase)

    def test_copy_and_terminal_sync_order(self):
        self.tree()
        with operation_log(self.root) as events:
            journal.copy_file(self.root, "source", TARGET)
        self.assertEqual(events, [
            *publish("intent", self.log), *publish("backup", self.backup),
            *publish("copying", self.log), *publish("copy", self.target),
            *publish("done", self.log),
        ])
        with operation_log(self.root) as events:
            self.assertEqual(journal.recover(self.root, TARGET), "done")
        self.assertEqual(events, [("fsync", self.root), "replay.directory"])

    def test_recovery_sync_order(self):
        for stop in ("intent.directory", "copy.directory"):
            with self.subTest(stop=stop):
                self.tree()
                self.kill("copy", stop)
                unchanged = stop == "intent.directory"
                with operation_log(self.root) as events:
                    self.assertEqual(journal.recover(self.root, TARGET), "restored")
                self.assertEqual(events, [
                    *(publish("backup", self.backup) if unchanged else []),
                    ("fsync", self.root), "replay.directory",
                    *publish("restoring", self.log),
                    *([("fsync", self.target.parent), "original.directory"] if unchanged
                      else publish("restore", self.target)),
                    *publish("restored", self.log),
                ])

    def test_kill_copy(self):
        for label in boundaries("intent", "backup", "copying", "copy", "done"):
            with self.subTest(label=label):
                self.tree()
                self.kill("copy", label)
                changed = label in ("copy.rename", "copy.directory") or label.startswith("done.")
                self.assertEqual(self.target.read_bytes(), NEW if changed else OLD)
                if label == "intent.file":
                    self.assertTrue(list(self.root.glob(".recovery-temp-*")))
                    self.refused(retry_copy=True)
                    continue
                if changed:
                    self.assertEqual(self.backup.read_bytes(), OLD)
                self.source.unlink()
                self.replay_twice("done" if label in ("done.rename", "done.directory")
                                  else "restored")

    def test_kill_recovery(self):
        for label in ["replay.directory", *boundaries("restoring", "restore", "restored")]:
            with self.subTest(label=label):
                self.tree()
                self.kill("copy", "copy.directory")
                self.kill("recover", label)
                self.replay_twice("restored")
        for label in [*boundaries("backup"), "original.directory"]:
            with self.subTest(label=label):
                self.tree()
                self.kill("copy", "intent.directory")
                self.kill("recover", label)
                self.replay_twice("restored")

    def refused(self, target=TARGET, *, retry_copy=False):
        def snapshot():
            entries = {}
            for path in self.root.rglob("*"):
                info = path.lstat()
                data = path.read_bytes() if stat.S_ISREG(info.st_mode) else None
                entries[path] = (info.st_ino, info.st_mode, data)
            return entries

        before = snapshot()
        with self.assertRaises(journal.InvalidRecovery) as error:
            journal.recover(self.root, target)
        self.assertEqual(snapshot(), before)
        if retry_copy:
            with self.assertRaises(journal.InvalidRecovery):
                journal.copy_file(self.root, "source", target)
            self.assertEqual(snapshot(), before)
        return error.exception

    def test_missing_journal_with_backup(self):
        self.tree()
        self.backup.write_bytes(OLD)
        self.refused()

    def test_clean_root_without_journal(self):
        self.tree()
        with self.assertRaises(FileNotFoundError) as error:
            journal.recover(self.root, TARGET)
        self.assertEqual(error.exception.filename, self.log.name)
        self.assertEqual(self.target.read_bytes(), OLD)
        self.assertFalse(self.backup.exists())
        self.assertFalse(self.log.exists())
        with self.assertRaises(FileNotFoundError):
            journal.recover(self.root, "absent/tool")
        journal.copy_file(self.root, "source", TARGET)
        self.replay_twice("done")

    def test_missing_journal_after_interrupted_or_completed_copy(self):
        for stop in ("backup.directory", "copy.directory", None):
            with self.subTest(stop=stop):
                self.tree()
                if stop:
                    self.kill("copy", stop)
                else:
                    journal.copy_file(self.root, "source", TARGET)
                self.log.unlink()
                self.assertEqual(self.backup.read_bytes(), OLD)
                self.assertEqual(self.target.read_bytes(), OLD if stop == "backup.directory" else NEW)
                self.refused()

    def test_missing_journal_with_only_target_temporary(self):
        self.tree()
        self.kill("copy", "copy.file")
        self.log.unlink()
        self.backup.unlink()
        self.assertTrue(list(self.target.parent.glob(".recovery-temp-*")))
        self.refused(retry_copy=True)

    def test_missing_journal_with_dangling_backup(self):
        self.tree()
        self.backup.symlink_to("missing")
        self.refused()

    def test_missing_evidence_with_journal(self):
        self.tree()
        self.kill("copy", "copy.directory")
        for path in (self.backup, self.target, self.target.parent):
            with self.subTest(path=path):
                saved = path.rename(self.root / "saved")
                self.assertIsInstance(self.refused().__cause__, FileNotFoundError)
                saved.rename(path)

    def test_malformed_and_oversized_journal(self):
        self.tree()
        self.kill("copy", "copy.directory")
        for data, cause in ((b"{", json.JSONDecodeError), (b"\xff", UnicodeDecodeError)):
            with self.subTest(cause=cause):
                self.log.write_bytes(data)
                self.assertIsInstance(self.refused().__cause__, cause)
        nested = b"[" * 4000 + b"]" * 4000
        self.log.write_bytes(b'{"phase":' + nested + b"}")
        self.refused()
        self.log.write_bytes(b"[" * 8192)
        self.refused()
        # JSON decoders differ in when they hit the recursion limit.
        with patch.object(json, "loads", side_effect=RecursionError):
            self.assertIsInstance(self.refused().__cause__, RecursionError)
        self.log.write_bytes(b" " * 8193)
        with patch.object(json, "loads", side_effect=AssertionError("oversized input")):
            self.refused()

    def test_rejects_non_private_root(self):
        self.tree()
        self.addCleanup(self.root.chmod, 0o700)
        self.root.chmod(0o755)
        with self.assertRaises(journal.InvalidRecovery):
            journal.copy_file(self.root, "source", TARGET)
        self.assertFalse(self.log.exists())
        self.assertEqual(self.target.read_bytes(), OLD)

    def test_copy_rejects_public_target(self):
        self.tree()
        self.target.chmod(0o644)
        with self.assertRaises(journal.InvalidRecovery):
            journal.copy_file(self.root, "source", TARGET)
        self.assertFalse(self.log.exists())
        self.assertEqual(self.target.read_bytes(), OLD)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o644)

    def test_copy_and_restore_private_non_executable_target(self):
        self.tree()
        self.target.chmod(0o600)
        self.kill("copy", "copy.directory")
        self.assertEqual(self.target.read_bytes(), NEW)
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o600)
        self.replay_twice("restored", mode=0o600)

    def test_copy_accepts_public_source_modes(self):
        for mode in (0o644, 0o755):
            with self.subTest(mode=mode):
                self.tree()
                self.source.chmod(mode)
                journal.copy_file(self.root, "source", TARGET)
                self.replay_twice("done")

    def test_replay_rejects_mode_changes(self):
        self.tree()
        self.kill("copy", "copy.directory")
        for path, mode in ((self.target, 0o600), (self.backup, 0o644), (self.log, 0o644)):
            with self.subTest(path=path):
                prior = stat.S_IMODE(path.stat().st_mode)
                path.chmod(mode)
                self.refused()
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), mode)
                path.chmod(prior)

    def test_symlink_root(self):
        self.tree()
        alias = self.root / "alias"
        alias.symlink_to(self.root)
        with self.assertRaises(OSError):
            journal.copy_file(alias, "source", TARGET)
        self.assertFalse(self.log.exists())
        self.assertEqual(self.target.read_bytes(), OLD)

    def test_invalid_records_preserve_evidence(self):
        self.tree()
        self.kill("copy", "copy.directory")
        raw = self.log.read_bytes()
        for data in (raw[:-1], raw.replace(b"copying", b"restoring"),
                     b'{"version":1,' + raw[1:], b"[]", b"\xff"):
            self.log.write_bytes(data)
            self.refused()
        for changes in (dict(version=True), dict(mode=448.0), dict(phase="unknown"),
                        dict(phase="restored"), dict(phase="intent"), dict(extra=False),
                        dict(target="../tool"), dict(old="0" * 64), dict(new="invalid"),
                        dict(new=json.loads(raw)["old"]), dict(new="1" * 64), {}):
            with self.subTest(changes=changes):
                record = json.loads(raw)
                del record["checksum"]
                record.update(changes)
                if not changes:
                    del record["phase"]
                record["checksum"] = hashlib.sha256(journal._encode(record)).hexdigest()
                self.log.write_bytes(journal._encode(record))
                self.refused()
        self.log.write_bytes(raw)
        self.refused("source")
        self.replay_twice("restored")

    def test_bad_backup_and_unexpected_target(self):
        self.tree()
        self.kill("copy", "copy.directory")
        self.backup.write_bytes(b"bad")
        self.refused()
        self.backup.unlink()
        self.refused()
        self.backup.write_bytes(OLD)
        self.backup.chmod(0o600)
        self.target.write_bytes(b"unrelated")
        self.refused()
        self.target.unlink()
        self.refused()

    def test_terminal_records_checked_and_retained(self):
        self.tree()
        journal.copy_file(self.root, "source", TARGET)
        self.replay_twice("done")
        with self.assertRaises(ValueError):
            journal.copy_file(self.root, "source", TARGET)
        self.target.write_bytes(OLD)
        self.refused()
        self.target.write_bytes(NEW)
        self.backup.write_bytes(b"damaged")
        self.refused()

    def test_unsafe_paths(self):
        self.tree()
        for path in ("", ".", "../tool", "bin/../source", "bin//tool", "./source",
                     str(self.target), ".recovery-backup", "bin/tool/", "bin/\x00"):
            with self.subTest(path=path), self.assertRaises(ValueError):
                journal.copy_file(self.root, "source", path)
        (self.root / "link").symlink_to(self.source)
        (self.root / "alias").symlink_to(self.target.parent)
        os.mkfifo(self.root / "fifo")
        os.link(self.source, self.root / "hard")
        for source, target in (("link", TARGET), ("hard", TARGET), ("fifo", TARGET),
                               (TARGET, "alias/tool"), (TARGET, "link"), (TARGET, "bin"),
                               (TARGET, "fifo"), (TARGET, TARGET)):
            with self.subTest(source=source, target=target), self.assertRaises((ValueError, OSError)):
                journal.copy_file(self.root, source, target)
        self.assertFalse(self.log.exists())
        self.assertEqual(self.target.read_bytes(), OLD)

    def test_replay_rejects_symlinks(self):
        for name in (TARGET, "bin", ".recovery-backup", ".recovery-journal"):
            with self.subTest(name=name):
                self.tree()
                self.kill("copy", "copy.directory")
                path = self.root / name
                saved = path.rename(self.root / "saved")
                path.symlink_to(saved)
                self.refused()
                self.assertTrue(path.is_symlink())
                self.assertEqual(self.target.read_bytes(), NEW)

    def test_sync_failure_keeps_prior_state(self):
        self.tree()
        sync = os.fsync

        def fail_after_replace(fd):
            if self.target.read_bytes() == NEW:
                raise OSError("directory sync failed")
            sync(fd)

        with patch.object(os, "fsync", fail_after_replace), self.assertRaises(OSError):
            journal.copy_file(self.root, "source", TARGET)
        self.assertEqual(self.backup.read_bytes(), OLD)
        self.assertEqual(json.loads(self.log.read_bytes())["phase"], "copying")
        self.replay_twice("restored")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] in ("copy", "recover"):
        _, operation, root, stop = sys.argv

        def interrupt(label):
            if label == stop:
                os.kill(os.getpid(), signal.SIGKILL)

        journal._boundary = interrupt
        if operation == "copy":
            journal.copy_file(root, "source", TARGET)
        else:
            journal.recover(root, TARGET)
    else:
        unittest.main()
