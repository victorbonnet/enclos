"""Finite unittest cases for the stage-3 recovery prototype.

Every test builds its own fixture in a temporary directory and uses
FakeServiceManager. Nothing here touches a real host, an installed enclos or a
real service manager; real service manager behavior is untested.

Run: python3 -m unittest discover -s prototype/stage3 -v
"""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import stage3_recovery as s3  # noqa: E402

SCRIPT = Path(__file__).resolve().parent / "stage3_recovery.py"


def tree_snapshot(top: Path) -> dict:
    """Every entry below `top`: type, mode, inode, content or link target."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
        for name in dirnames + filenames:
            p = Path(dirpath) / name
            st = os.lstat(p)
            rel = str(p.relative_to(top))
            if stat.S_ISLNK(st.st_mode):
                out[rel] = ("link", os.readlink(p), st.st_ino)
            elif stat.S_ISDIR(st.st_mode):
                out[rel] = ("dir", stat.S_IMODE(st.st_mode), st.st_ino)
            else:
                out[rel] = ("file", stat.S_IMODE(st.st_mode), st.st_ino,
                            st.st_nlink, p.read_bytes())
    return out


def contents(home: Path) -> dict:
    """Relative path -> bytes for regular files; ignores inodes."""
    return {k: v[4] for k, v in tree_snapshot(home).items() if v[0] == "file"}


def hooked(updater: s3.Updater, hook) -> s3.Updater:
    """Install a hook on an existing Updater (and its DurableFS)."""
    updater.hook = hook
    updater.fs.hook = hook
    return updater


class Base(unittest.TestCase):
    variant = "clean"

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="stage3-proto-")
        self.root = Path(self._tmp.name)
        s3.make_fixture(self.root, self.variant)
        self.home_a = self.root / "homes" / "a"
        self.home_b = self.root / "homes" / "b"
        self.plan = s3.demo_plan()
        self.manager = s3.FakeServiceManager(running=self.plan.services)
        self.a_before = contents(self.home_a)
        self.a_after_update = dict(self.a_before)
        self.a_after_update.update(self.plan.files)
        self.b_before = tree_snapshot(self.home_b)

    def tearDown(self):
        self._tmp.cleanup()

    def updater(self, hook=s3.no_hook, verify=None) -> s3.Updater:
        """A new Updater models a restarted process; the fake manager persists."""
        return s3.Updater(self.root, self.manager, hook=hook, verify=verify)

    def assert_home_b_unchanged(self, *updaters):
        self.assertEqual(tree_snapshot(self.home_b), self.b_before)
        prefix = str(self.home_b) + os.sep
        for u in updaters:
            touched = [op for op in u.fs.log if op[1].startswith(prefix)]
            self.assertEqual(touched, [], "an operation touched the second home")

    def assert_rolled_back(self):
        self.assertEqual(contents(self.home_a), self.a_before)
        self.assertEqual(stat.S_IMODE(os.lstat(self.home_a / "bin/runtime").st_mode), 0o755)

    def assert_no_state_left(self):
        state = self.root / s3.STATE_DIR
        self.assertFalse((state / s3.JOURNAL).exists())
        self.assertFalse((state / s3.FILES_RESTORED).exists())
        leftovers = [p for p in state.rglob("*") if p.is_file()]
        self.assertEqual(leftovers, [])
        tmp = [p for p in self.root.rglob("*" + s3.TMP_SUFFIX)]
        self.assertEqual(tmp, [])

    def assert_services_running(self):
        self.assertEqual(self.manager.running, set(self.plan.services))

    def interrupt(self, fn, boundary):
        hook = s3.InterruptAt(boundary)
        with self.assertRaises(s3.SimulatedInterruption):
            fn(hook)
        self.assertTrue(hook.fired)
        return hook


class DurableWriteTest(Base):
    def test_sequence_is_tmp_fsync_replace_fsync_dir(self):
        fs = s3.DurableFS()
        target = self.root / "state" / "probe.json"
        fs.write(target, b"{}", 0o600)
        tmp = str(s3.tmp_path_for(target))
        self.assertEqual(fs.log, [
            ("write_tmp", tmp),
            ("fsync_file", tmp),
            ("replace", str(target)),
            ("fsync_dir", str(target.parent)),
        ])
        self.assertEqual(target.read_bytes(), b"{}")
        self.assertEqual(stat.S_IMODE(os.lstat(target).st_mode), 0o600)
        self.assertFalse(Path(tmp).exists())

    def test_interrupt_before_replace_leaves_target_intact(self):
        target = self.home_a / "config" / "runtime.json"
        fs = s3.DurableFS(s3.InterruptAt("w.tmp_synced"))
        with self.assertRaises(s3.SimulatedInterruption):
            fs.write(target, b"new", boundary="w")
        self.assertEqual(target.read_bytes(), self.a_before["config/runtime.json"])
        self.assertTrue(s3.tmp_path_for(target).exists())


class PreflightRefusalTest(unittest.TestCase):
    """Refusal happens before any write and before any service callback."""

    def check(self, variant, code):
        with tempfile.TemporaryDirectory(prefix="stage3-proto-") as tmp:
            root = Path(tmp)
            s3.make_fixture(root, variant)
            before = tree_snapshot(root / "homes")
            manager = s3.FakeServiceManager(running=["proxy", "runtime"])
            updater = s3.Updater(root, manager, hook=s3.InterruptAt(None))
            with self.assertRaises(s3.PreflightRefused) as ctx:
                updater.apply(s3.demo_plan())
            self.assertEqual(ctx.exception.code, code, ctx.exception.detail)
            self.assertEqual(manager.calls, [], "a service callback ran before refusal")
            self.assertEqual(updater.hook.seen, [])
            self.assertEqual(updater.fs.log, [])
            self.assertFalse((root / s3.STATE_DIR).exists())
            self.assertEqual(tree_snapshot(root / "homes"), before)

    def test_binary_symlinked_from_second_home(self):
        self.check("shared-symlink", "shared_binary")

    def test_binary_hard_linked_into_second_home(self):
        self.check("shared-hardlink", "shared_binary")

    def test_binary_directory_symlinked_from_second_home(self):
        self.check("shared-dir-symlink", "shared_binary")

    def test_binary_ownership_missing(self):
        self.check("ownership-missing", "ownership_unknown")

    def test_binary_recorded_as_shared(self):
        self.check("ownership-shared", "shared_binary")

    def test_binary_owned_by_another_uid_is_unknown(self):
        # Simulated: pretend the current uid differs from the fixture files' owner.
        with tempfile.TemporaryDirectory(prefix="stage3-proto-") as tmp:
            root = Path(tmp)
            s3.make_fixture(root)
            manager = s3.FakeServiceManager(running=["proxy", "runtime"])
            real_getuid = os.getuid
            s3.os.getuid = lambda: real_getuid() + 1
            try:
                with self.assertRaises(s3.PreflightRefused) as ctx:
                    s3.Updater(root, manager).apply(s3.demo_plan())
            finally:
                s3.os.getuid = real_getuid
            self.assertEqual(ctx.exception.code, "ownership_unknown")
            self.assertEqual(manager.calls, [])

    def test_unreadable_second_home_is_unknown(self):
        if os.geteuid() == 0:
            self.skipTest("root ignores directory permissions")
        with tempfile.TemporaryDirectory(prefix="stage3-proto-") as tmp:
            root = Path(tmp)
            s3.make_fixture(root)
            locked = root / "homes" / "b" / "data"
            os.chmod(locked, 0)
            try:
                manager = s3.FakeServiceManager(running=["proxy", "runtime"])
                with self.assertRaises(s3.PreflightRefused) as ctx:
                    s3.Updater(root, manager).apply(s3.demo_plan())
            finally:
                os.chmod(locked, 0o755)
            self.assertEqual(ctx.exception.code, "ownership_unknown")
            self.assertEqual(manager.calls, [])


class ApplyTest(Base):
    def test_success_commits_and_leaves_second_home(self):
        u = self.updater()
        result = u.apply(self.plan)
        self.assertEqual(result.outcome, "committed")
        self.assertIn("untested", result.service_manager)
        self.assertEqual(contents(self.home_a), self.a_after_update)
        self.assertEqual(self.manager.calls, [("stop", "proxy"), ("stop", "runtime"),
                                              ("start", "proxy"), ("start", "runtime")])
        self.assert_services_running()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(u)

    def test_verify_failure_rolls_back(self):
        u = self.updater(verify=lambda _home: False)
        result = u.apply(self.plan)
        self.assertEqual(result.outcome, "rolled_back")
        self.assertIn("VerifyFailed", result.reason)
        self.assert_rolled_back()
        self.assert_services_running()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(u)

    def test_fake_stop_failure_rolls_back_and_restarts(self):
        self.manager.fail_on = {("stop", "runtime")}
        u = self.updater()
        result = u.apply(self.plan)
        self.assertEqual(result.outcome, "rolled_back")
        self.assertIn("FakeServiceError", result.reason)
        self.assertEqual(self.manager.calls[:2], [("stop", "proxy"), ("stop", "runtime")])
        self.assert_services_running()
        self.assert_rolled_back()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(u)

    def test_unfinished_journal_refuses_new_update(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan), "apply.mutating")
        calls = list(self.manager.calls)
        with self.assertRaises(s3.PreflightRefused) as ctx:
            self.updater().apply(self.plan)
        self.assertEqual(ctx.exception.code, "unfinished_update")
        self.assertEqual(self.manager.calls, calls)


class InterruptedMutationTest(Base):
    def test_interrupt_after_binary_replaced_then_restart(self):
        first = self.updater()
        self.interrupt(lambda h: hooked(first, h).apply(self.plan),
                       "apply.replaced:bin/runtime")
        # Mid-mutation: binary is new, config is old, journal says mutating.
        self.assertEqual((self.home_a / "bin/runtime").read_bytes(),
                         self.plan.files["bin/runtime"])
        self.assertEqual((self.home_a / "config/runtime.json").read_bytes(),
                         self.a_before["config/runtime.json"])
        self.assertEqual(first.load_journal()["phase"], "mutating")
        self.assertEqual(self.manager.running, set())

        restarted = self.updater()
        self.assertEqual(restarted.recover().outcome, "rolled_back")
        self.assertEqual(restarted.restore_writes, 1)
        self.assert_rolled_back()
        self.assert_services_running()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(first, restarted)

        # Repeated recovery is a no-op with no service calls.
        calls = list(self.manager.calls)
        for _ in range(3):
            again = self.updater()
            self.assertEqual(again.recover().outcome, "nothing_to_recover")
            self.assertEqual(again.fs.log, [])
        self.assertEqual(self.manager.calls, calls)

    def test_interrupt_inside_durable_write_leaves_tmp_that_recovery_removes(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan),
                       "apply.replace:config/runtime.json.tmp_synced")
        tmp = s3.tmp_path_for(self.home_a / "config" / "runtime.json")
        self.assertTrue(tmp.exists())
        self.assertEqual((self.home_a / "config/runtime.json").read_bytes(),
                         self.a_before["config/runtime.json"])
        u = self.updater()
        self.assertEqual(u.recover().outcome, "rolled_back")
        self.assertFalse(tmp.exists())
        self.assert_rolled_back()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(u)

    def test_interrupt_inside_stop_callbacks_still_restores_services(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan), "apply.stopped:proxy")
        self.assertEqual(self.manager.running, {"runtime"})
        self.assertEqual(self.updater().recover().outcome, "rolled_back")
        self.assert_services_running()
        self.assert_rolled_back()


class InterruptedRecoveryTest(Base):
    def test_recovery_interrupted_mid_restore_then_completes(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan),
                       "apply.replaced:lib/plugin.so")
        second = self.updater()
        self.interrupt(lambda h: hooked(second, h).recover(),
                       "recovery.restored:bin/runtime")
        # Binary restored, config still new, no files-restored record yet.
        self.assertEqual((self.home_a / "bin/runtime").read_bytes(),
                         self.a_before["bin/runtime"])
        self.assertEqual((self.home_a / "config/runtime.json").read_bytes(),
                         self.plan.files["config/runtime.json"])
        self.assertIsNone(second.load_files_restored())
        self.assertEqual(self.manager.running, set(), "services restored before files")

        third = self.updater()
        self.assertEqual(third.recover().outcome, "rolled_back")
        self.assertEqual(third.restore_writes, 2)  # config write + plugin unlink
        self.assert_rolled_back()
        self.assert_services_running()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(second, third)

    def test_interrupt_after_service_start_then_mid_restore_quiesces_services(self):
        first = self.updater()
        self.interrupt(lambda h: hooked(first, h).apply(self.plan),
                       "apply.started:runtime")
        self.assertEqual(self.manager.running, set(self.plan.services))
        self.assertEqual(first.load_journal()["phase"], "mutating")

        second = self.updater()
        self.interrupt(lambda h: hooked(second, h).recover(),
                       "recovery.restored:bin/runtime")
        # Binary restored, config still new: services must not be running.
        self.assertEqual((self.home_a / "bin/runtime").read_bytes(),
                         self.a_before["bin/runtime"])
        self.assertEqual((self.home_a / "config/runtime.json").read_bytes(),
                         self.plan.files["config/runtime.json"])
        self.assertIsNone(second.load_files_restored())
        self.assertEqual(self.manager.running, set(),
                         "services remained running while file restore was underway")

        third = self.updater()
        self.assertEqual(third.recover().outcome, "rolled_back")
        self.assert_rolled_back()
        self.assert_services_running()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(first, second, third)

    def test_recovery_interrupted_during_service_restore(self):
        self.interrupt(lambda h: self.updater(h, verify=lambda _h: False).apply(self.plan),
                       "recovery.service_restored:proxy")
        self.assertEqual(self.manager.running, {"proxy"})
        u = self.updater()
        self.assertEqual(u.recover().outcome, "rolled_back")
        self.assertTrue(u.file_restore_skipped)
        self.assert_services_running()
        self.assert_rolled_back()
        self.assert_no_state_left()

    def test_failed_fake_start_keeps_journal_and_retries_services_only(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan), "apply.mutating")
        self.manager.fail_on = {("start", "runtime")}
        u = self.updater()
        with self.assertRaises(s3.FakeServiceError):
            u.recover()
        self.assertIsNotNone(u.load_journal())
        self.assertIsNotNone(u.load_files_restored())
        self.assertEqual(self.manager.fail_on, set())  # one-shot failure consumed
        retry = self.updater()
        self.assertEqual(retry.recover().outcome, "rolled_back")
        self.assertTrue(retry.file_restore_skipped)
        self.assertEqual(retry.restore_writes, 0)
        self.assert_services_running()
        self.assert_rolled_back()
        self.assert_no_state_left()


class FilesRestoredRecordTest(Base):
    def interrupt_after_record(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan),
                       "apply.replaced:config/runtime.json")
        second = self.updater()
        self.interrupt(lambda h: hooked(second, h).recover(),
                       "recovery.files_restored_record_written")
        return second

    def test_record_is_written_durably_and_names_the_journal(self):
        second = self.interrupt_after_record()
        record_path = self.root / s3.STATE_DIR / s3.FILES_RESTORED
        tmp = str(s3.tmp_path_for(record_path))
        ops = second.fs.log
        i = ops.index(("write_tmp", tmp))
        self.assertEqual(ops[i:i + 4], [
            ("write_tmp", tmp), ("fsync_file", tmp),
            ("replace", str(record_path)), ("fsync_dir", str(record_path.parent)),
        ])
        record = json.loads(record_path.read_text())
        self.assertEqual(record["journal_id"], second.load_journal()["id"])
        self.assert_rolled_back()
        self.assertEqual(self.manager.running, set())

    def test_record_prevents_repeat_file_restore(self):
        self.interrupt_after_record()
        # Something writes the restored config before recovery resumes
        # (standing in for a service run on the restored files).
        later = b'{"build": 1, "written after restore": true}\n'
        (self.home_a / "config/runtime.json").write_bytes(later)

        third = self.updater()
        self.assertEqual(third.recover().outcome, "rolled_back")
        self.assertTrue(third.file_restore_skipped)
        self.assertEqual(third.restore_writes, 0)
        home_prefix = str(self.home_a) + os.sep
        self.assertEqual([op for op in third.fs.log if op[1].startswith(home_prefix)
                          and op[0] != "unlink"], [])
        self.assertEqual((self.home_a / "config/runtime.json").read_bytes(), later)
        self.assert_services_running()
        self.assert_no_state_left()
        self.assert_home_b_unchanged(third)

    def test_without_record_recovery_refuses_instead_of_overwriting(self):
        self.interrupt_after_record()
        later = b'{"build": 1, "written after restore": true}\n'
        (self.home_a / "config/runtime.json").write_bytes(later)
        (self.root / s3.STATE_DIR / s3.FILES_RESTORED).unlink()
        with self.assertRaises(s3.RecoveryRefused) as ctx:
            self.updater().recover()
        self.assertEqual(ctx.exception.code, "unexpected_content")
        self.assertEqual((self.home_a / "config/runtime.json").read_bytes(), later)

    def test_unexpected_content_in_later_target_leaves_snapshot_unchanged(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan),
                       "apply.replaced:config/runtime.json")
        unexpected = b'{"build": 99, "unexpected": true}\n'
        (self.home_a / "config/runtime.json").write_bytes(unexpected)
        before_a = tree_snapshot(self.home_a)

        u = self.updater()
        with self.assertRaises(s3.RecoveryRefused) as ctx:
            u.recover()
        self.assertEqual(ctx.exception.code, "unexpected_content")
        self.assertEqual(u.restore_writes, 0)
        self.assertEqual(tree_snapshot(self.home_a), before_a)
        self.assertIsNone(u.load_files_restored())
        self.assertIsNotNone(u.load_journal())
        self.assert_home_b_unchanged(u)

    def test_record_for_another_journal_is_ignored(self):
        self.interrupt(lambda h: self.updater(h).apply(self.plan),
                       "apply.replaced:config/runtime.json")
        stale = self.root / s3.STATE_DIR / s3.FILES_RESTORED
        stale.write_text(json.dumps({"journal_id": "someone-else", "files": {}}))
        u = self.updater()
        self.assertEqual(u.recover().outcome, "rolled_back")
        self.assertFalse(u.file_restore_skipped)
        self.assertEqual(u.restore_writes, 2)
        self.assert_rolled_back()
        self.assert_no_state_left()


class BoundarySweepTest(Base):
    """Interrupt at every named boundary, restart, recover, check end state."""

    def fresh(self):
        self.tearDown()
        self.setUp()

    def test_boundary_list_matches_execution(self):
        rec = s3.InterruptAt(None)
        b = self.updater().boundaries(self.plan)
        self.updater(rec).apply(self.plan)
        self.assertEqual(rec.seen, b["apply"] + b["apply_success"])
        self.fresh()
        rec = s3.InterruptAt(None)
        b = self.updater().boundaries(self.plan)
        self.updater(rec, verify=lambda _h: False).apply(self.plan)
        self.assertEqual(rec.seen, b["apply"] + b["recovery"])

    def test_every_apply_boundary(self):
        b = self.updater().boundaries(self.plan)
        names = b["apply"] + b["apply_success"]
        self.assertGreater(len(names), 15)
        for name in names:
            with self.subTest(boundary=name):
                self.fresh()
                first = self.updater()
                self.interrupt(lambda h: hooked(first, h).apply(self.plan), name)
                u = self.updater()
                outcome = u.recover().outcome
                if name in ("apply.committed", "apply.cleaned"):
                    self.assertEqual(outcome, "committed")
                    self.assertEqual(contents(self.home_a), self.a_after_update)
                else:
                    self.assertEqual(outcome, "rolled_back")
                    self.assert_rolled_back()
                self.assert_services_running()
                self.assert_no_state_left()
                self.assert_home_b_unchanged(first, u)
                self.assertEqual(self.updater().recover().outcome, "nothing_to_recover")

    def test_every_recovery_boundary_then_restart(self):
        names = self.updater().boundaries(self.plan)["recovery"]
        for name in names:
            with self.subTest(boundary=name):
                self.fresh()
                first = self.updater(verify=lambda _h: False)
                self.interrupt(lambda h: hooked(first, h).apply(self.plan), name)
                u = self.updater()
                self.assertEqual(u.recover().outcome, "rolled_back")
                files_done = names.index(name) >= names.index(
                    "recovery.files_restored_record_written")
                self.assertEqual(u.file_restore_skipped, files_done and name not in
                                 ("recovery.rolled_back", "recovery.cleaned"))
                if files_done:
                    self.assertEqual(u.restore_writes, 0)
                self.assert_rolled_back()
                self.assert_services_running()
                self.assert_no_state_left()
                self.assert_home_b_unchanged(first, u)


class FakeManagerTest(unittest.TestCase):
    def test_fake_is_labelled_and_says_real_manager_untested(self):
        m = s3.FakeServiceManager()
        self.assertTrue(m.is_fake)
        self.assertIn("fake", m.describe())
        self.assertIn("untested", m.describe())


class CliTest(unittest.TestCase):
    """Separate processes: os._exit at a boundary, then recovery in a new process."""

    def run_cli(self, *args):
        return subprocess.run([sys.executable, "-I", str(SCRIPT), *args],
                              capture_output=True, text=True, timeout=60)

    def test_process_exit_at_boundary_then_recover(self):
        with tempfile.TemporaryDirectory(prefix="stage3-proto-") as tmp:
            root = os.path.join(tmp, "fx")
            self.assertEqual(self.run_cli("fixture", "--root", root).returncode, 0)
            b_before = tree_snapshot(Path(root) / "homes" / "b")
            p = self.run_cli("apply", "--root", root, "--interrupt-at",
                             "apply.replaced:bin/runtime")
            self.assertEqual(p.returncode, s3.INTERRUPTED_EXIT, p.stderr)
            self.assertIn("SIMULATED INTERRUPTION", p.stderr)
            status = json.loads(self.run_cli("status", "--root", root).stdout)
            self.assertEqual(status["journal_phase"], "mutating")
            self.assertEqual(status["fake_service_manager"]["running"], [])
            p = self.run_cli("recover", "--root", root)
            self.assertEqual(p.returncode, 0, p.stderr)
            out = json.loads(p.stdout)
            self.assertEqual(out["outcome"], "rolled_back")
            self.assertIn("untested", out["service_manager"])
            status = json.loads(self.run_cli("status", "--root", root).stdout)
            self.assertIsNone(status["journal_phase"])
            self.assertEqual(status["fake_service_manager"]["running"], ["proxy", "runtime"])
            self.assertEqual(tree_snapshot(Path(root) / "homes" / "b"), b_before)

    def test_shared_binary_refused_before_stop(self):
        with tempfile.TemporaryDirectory(prefix="stage3-proto-") as tmp:
            root = os.path.join(tmp, "fx")
            self.run_cli("fixture", "--root", root, "--variant", "shared-symlink")
            p = self.run_cli("apply", "--root", root)
            self.assertEqual(p.returncode, 2)
            self.assertEqual(json.loads(p.stdout)["refused"], "shared_binary")
            status = json.loads(self.run_cli("status", "--root", root).stdout)
            self.assertEqual(status["fake_service_manager"]["calls"], [])


if __name__ == "__main__":
    unittest.main()
