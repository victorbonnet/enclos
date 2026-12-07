"""Exercise the installed-Hermes worker with a local synthetic package."""
import asyncio
import importlib
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

import test_model
import test_runtime_approvals


MODEL_SWITCH = """\
import importlib
import os
from pathlib import Path
import threading
import time
from types import SimpleNamespace
import unittest

ModelSwitchResult = SimpleNamespace
root = Path(__file__).resolve().parents[1]


def delayed_read(started):
    (root / "daemon-pid").write_text(str(os.getpid()))
    started.set()
    deadline = time.monotonic() + 10
    while not (root / "release").exists():
        if time.monotonic() >= deadline:
            return
        time.sleep(0.01)
    (root / "attempted").touch()
    importlib.import_module("hermes_cli.config").load_config()


def persist_model_selection(result, config):
    home_marker = root / "worker-home"
    pending_marker = home_marker.with_suffix(".tmp")
    pending_marker.write_text(os.environ["HERMES_HOME"])
    pending_marker.replace(home_marker)
    mode = (root / "mode").read_text()
    if mode == "assert":
        raise AssertionError("synthetic model assertion")
    if mode == "skip":
        raise unittest.SkipTest("synthetic model skip")
    if mode == "timeout":
        threading.Event().wait()
    started = threading.Event()
    worker = threading.Thread(target=delayed_read, args=(started,), name="synthetic catalog refresh", daemon=True)
    worker.start()
    if not started.wait(timeout=2):
        raise AssertionError("synthetic catalog thread did not start")
    config.write_text(config.read_text().replace("old-model", result.new_model))
"""


class ModelWorker(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / "hermes_constants.py").write_text(
            "def set_hermes_home_override(home):\n"
            "    return None\n"
            "def reset_hermes_home_override(token):\n"
            "    pass\n"
        )
        package = self.root / "hermes_cli"
        package.mkdir()
        (package / "__init__.py").touch()
        (package / "model_switch.py").write_text(MODEL_SWITCH)
        self.enterContext(patch.object(test_model, "HERMES", True))
        self.enterContext(patch.object(sys, "path", [str(self.root), *sys.path]))

    def run_installed_case(self, mode):
        (self.root / "mode").write_text(mode)
        case = test_model.WithTheInstalledHermes("test_hermes_save_changes_the_model_block_alone")
        # Call the decorated method directly. The parent class can have a
        # discovery-time skip, but the worker loads it with synthetic Hermes.
        case.test_hermes_save_changes_the_model_block_alone()

    def test_delayed_daemon_cannot_read_the_parents_later_authority_stub(self):
        self.run_installed_case("daemon")
        root = self.root

        class LaterAuthority(test_runtime_approvals.AuthorityFixture):
            async def runTest(self):
                (root / "release").touch()
                # If execution ever returns to the parent with the daemon
                # alive, let it make its read while this fixture owns the stub.
                for thread in threading.enumerate():
                    if thread.name == "synthetic catalog refresh":
                        thread.join(timeout=2)
                        self.assertFalse(thread.is_alive())

        result = LaterAuthority().run()
        self.assertTrue(result.wasSuccessful(), result.failures + result.errors)
        self.assertNotEqual(int((root / "daemon-pid").read_text()), os.getpid())
        self.assertFalse((root / "attempted").exists())

    def test_authority_guard_still_reports_a_channel_thread_read(self):
        class ChannelThreadRead(test_runtime_approvals.AuthorityFixture):
            async def runTest(self):
                def read():
                    # A caller catching the error must still fail the fixture.
                    with self.assertRaisesRegex(AssertionError, "the channel read Hermes's settings"):
                        importlib.import_module("hermes_cli.config").load_config()

                await asyncio.to_thread(read)

        result = ChannelThreadRead().run()
        self.assertEqual(result.errors, [])
        self.assertEqual(len(result.failures), 1, result.failures)
        failure = result.failures[0][1]
        self.assertIn("Hermes's settings were read 1 time(s)", failure)
        self.assertIn("main False", failure)

    def test_child_assertion_reaches_the_parent(self):
        with self.assertRaisesRegex(AssertionError, "synthetic model assertion"):
            self.run_installed_case("assert")

    def test_child_skip_reaches_the_parent(self):
        with self.assertRaisesRegex(unittest.SkipTest, "^synthetic model skip$"):
            self.run_installed_case("skip")

    def test_worker_times_out_and_its_temporary_home_is_removed(self):
        home_marker = self.root / "worker-home"
        communicate = subprocess.Popen.communicate

        def communicate_after_startup(process, *args, **kwargs):
            # Bound startup separately from the timeout exercised below.
            deadline = time.monotonic() + 60
            while not home_marker.exists():
                self.assertIsNone(process.poll(), "worker exited before writing its home")
                if time.monotonic() >= deadline:
                    self.fail("worker did not write its home before the startup deadline")
                time.sleep(0.01)
            self.assertTrue(Path(home_marker.read_text()).is_dir())
            return communicate(process, *args, **kwargs)

        with (
            patch.object(test_model, "HERMES_WORKER_TIMEOUT", 0.1),
            patch.object(subprocess.Popen, "communicate", autospec=True,
                         side_effect=communicate_after_startup) as worker_communicate,
        ):
            with self.assertRaises(subprocess.TimeoutExpired):
                self.run_installed_case("timeout")
        process = worker_communicate.call_args.args[0]
        self.assertEqual(process.returncode, -signal.SIGKILL)
        self.assertFalse(Path(home_marker.read_text()).exists())
