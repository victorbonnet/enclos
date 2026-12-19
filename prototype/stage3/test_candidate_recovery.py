"""Tests for the candidate recovery coordinator (fixture only).

Every test class whose name starts with `SyntheticControl` runs against the
synthetic fixture adapter (`SyntheticManager`) and temporary fixture roots. It
is evidence about this candidate's own logic only, never about a real service
manager. `NativeEvidence` is a separate class and is skipped: no native
service manager evidence is collected in this run.

Run from the repository root:
    PYTHONDONTWRITEBYTECODE=1 python3 -m unittest prototype/stage3/test_candidate_recovery.py -v
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import candidate_recovery as cr  # noqa: E402

R, S, U = "running", "stopped", "unloaded"
ORIGINAL = {
    "cfg/settings.txt": b"original settings\n",
    "bin/tool": b"original tool\n",
    "lib/keep.txt": b"unchanged\n",
}
# Sorted change order (journal index): 0 bin/tool, 1 cfg/settings.txt, 2 lib/added.txt
CHANGE = {
    "cfg/settings.txt": b"new settings\n",
    "bin/tool": None,              # delete
    "lib/added.txt": b"added\n",   # create
}


def tree(path: Path) -> dict:
    """Type, mode, inode and content hash of every entry below `path`."""
    out = {}
    for dirpath, dirnames, filenames in os.walk(path):
        for name in sorted(dirnames + filenames):
            p = Path(dirpath) / name
            st = os.lstat(p)
            entry = [stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode), st.st_ino]
            if stat.S_ISREG(st.st_mode):
                entry.append(hashlib.sha256(p.read_bytes()).hexdigest())
            out[str(p.relative_to(path))] = tuple(entry)
    return out


def data_files(root: cr.FixtureRoot) -> dict:
    data = root.path / cr.DATA_DIR
    out = {}
    for dirpath, _dirs, files in os.walk(data):
        for name in files:
            p = Path(dirpath) / name
            out[str(p.relative_to(data))] = p.read_bytes()
    return out


def expected_after_change() -> dict:
    out = dict(ORIGINAL)
    for rel, new in CHANGE.items():
        if new is None:
            out.pop(rel, None)
        else:
            out[rel] = new
    return out


MUTATING_OPS = {"start", "stop", "load", "unload"}


class Base(unittest.TestCase):
    initial = (R, S, U)

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = cr.FixtureRoot.create(Path(self._tmp.name), len(self.initial))
        self.manager = cr.SyntheticManager.create(self.root, self.initial)
        for rel, data in ORIGINAL.items():
            cr.write_fixture_data(self.root, rel, data)
        self.prior = dict(zip(self.root.labels, self.initial))

    def coordinator(self, hook=cr.no_hook, manager=None):
        return cr.Coordinator(self.root, manager or self.manager, hook=hook)

    def restart(self, hook=cr.no_hook):
        """A new manager and coordinator reading persisted fixture state
        (in-process restart, not a separate OS process)."""
        self.manager = cr.SyntheticManager(self.root)
        return self.coordinator(hook=hook)

    def journal_path(self) -> Path:
        return self.root.path / cr.JOURNAL_DIR / cr.JOURNAL_FILE

    def load_journal(self) -> dict:
        return json.loads(self.journal_path().read_text())

    def assert_clean(self):
        self.assertEqual(os.listdir(self.root.path / cr.JOURNAL_DIR), [])
        self.assertEqual(os.listdir(self.root.path / cr.RUNS_DIR), [])
        for dirpath, _dirs, files in os.walk(self.root.path / cr.DATA_DIR):
            for name in files:
                self.assertFalse(name.endswith(cr.TMP_SUFFIX), f"stale tmp {dirpath}/{name}")

    def assert_inventory(self, expected=None):
        self.assertEqual(cr.SyntheticManager(self.root).states(), expected or self.prior)

    def mutating_calls(self, manager=None):
        return [c for c in (manager or self.manager).calls if c[0] in MUTATING_OPS]


# --------------------------------------------------------------------------
# Synthetic controls: fixture root, run identity, labels
# --------------------------------------------------------------------------


class SyntheticControlFixtureRoot(unittest.TestCase):
    """[synthetic control] fixture-root ownership and label constraints."""

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.parent = Path(self._tmp.name)

    def test_root_is_exclusive_private_and_random(self):
        a = cr.FixtureRoot.create(self.parent, 2)
        b = cr.FixtureRoot.create(self.parent, 2)
        self.assertNotEqual(a.fixture_id, b.fixture_id)
        self.assertNotEqual(a.path, b.path)
        for root in (a, b):
            st = os.lstat(root.path)
            self.assertTrue(stat.S_ISDIR(st.st_mode))
            self.assertEqual(stat.S_IMODE(st.st_mode), 0o700)
            self.assertEqual(st.st_uid, os.getuid())
            self.assertEqual(root.path.name, f"{cr.FIXTURE_PREFIX}{root.fixture_id}")
        self.assertTrue(set(a.labels).isdisjoint(b.labels))

    def test_labels_are_random_and_bound_to_fixture(self):
        root = cr.FixtureRoot.create(self.parent, cr.MAX_SERVICES)
        self.assertEqual(len(set(root.labels)), cr.MAX_SERVICES)
        for label in root.labels:
            m = re.fullmatch(r"cand-([0-9a-f]{16})-([0-9a-f]{8})", label)
            self.assertIsNotNone(m, label)
            self.assertEqual(m.group(1), root.fixture_id)

    def test_service_count_bounded(self):
        for n in (0, cr.MAX_SERVICES + 1):
            with self.assertRaises(ValueError):
                cr.FixtureRoot.create(self.parent, n)

    def test_parent_outside_tempdir_refused_before_any_write(self):
        with self.assertRaises(cr.Refused) as ctx:
            cr.FixtureRoot.create(Path("/"), 1)
        self.assertEqual(ctx.exception.code, "fixture_outside_tempdir")

    def test_open_refuses_symlinked_root(self):
        root = cr.FixtureRoot.create(self.parent, 1)
        link = self.parent / "link"
        os.symlink(root.path, link)
        with self.assertRaises(cr.Refused) as ctx:
            cr.FixtureRoot.open(link)
        self.assertEqual(ctx.exception.code, "fixture_unverified")

    def test_open_refuses_group_readable_root(self):
        root = cr.FixtureRoot.create(self.parent, 1)
        os.chmod(root.path, 0o750)
        with self.assertRaises(cr.Refused) as ctx:
            cr.FixtureRoot.open(root.path)
        self.assertEqual(ctx.exception.code, "fixture_unverified")

    def test_open_refuses_tampered_owner_record(self):
        root = cr.FixtureRoot.create(self.parent, 1)
        owner = root.path / cr.OWNER_FILE
        record = json.loads(owner.read_text())
        record["labels"] = ["some.other.service"]
        owner.write_text(json.dumps(record))
        with self.assertRaises(cr.Refused) as ctx:
            cr.FixtureRoot.open(root.path)
        self.assertEqual(ctx.exception.code, "fixture_unverified")

    def test_open_refuses_directory_not_created_by_fixture(self):
        plain = self.parent / f"{cr.FIXTURE_PREFIX}{'0' * 16}"
        os.mkdir(plain, 0o700)
        with self.assertRaises(cr.Refused):
            cr.FixtureRoot.open(plain)

    def test_synthetic_manager_refuses_unregistered_label(self):
        root = cr.FixtureRoot.create(self.parent, 1)
        manager = cr.SyntheticManager.create(root, [R])
        for op in ("query", "start", "stop", "load", "unload"):
            reply = getattr(manager, op)("some.other.service")
            self.assertEqual(reply.outcome, cr.Outcome.ERROR)

    def test_coordinator_refuses_non_synthetic_adapter(self):
        root = cr.FixtureRoot.create(self.parent, 1)
        cr.SyntheticManager.create(root, [R])

        class NotSynthetic:
            pass

        with self.assertRaises(cr.Refused) as ctx:
            cr.Coordinator(root, NotSynthetic())
        self.assertEqual(ctx.exception.code, "adapter_not_synthetic")

    def test_coordinator_refuses_adapter_for_another_fixture(self):
        a = cr.FixtureRoot.create(self.parent, 1)
        b = cr.FixtureRoot.create(self.parent, 1)
        manager_b = cr.SyntheticManager.create(b, [R])
        with self.assertRaises(cr.Refused) as ctx:
            cr.Coordinator(a, manager_b)
        self.assertEqual(ctx.exception.code, "adapter_not_synthetic")


# --------------------------------------------------------------------------
# Synthetic controls: admission
# --------------------------------------------------------------------------


class SyntheticControlAdmission(Base):
    """[synthetic control] admission refuses before any write or stop."""

    def assert_refused_untouched(self, code, change=None, coordinator=None):
        before = tree(self.root.path)
        coord = coordinator or self.coordinator()
        with self.assertRaises(cr.AdmissionRefused) as ctx:
            coord.run(change if change is not None else CHANGE)
        self.assertEqual(ctx.exception.code, code)
        self.assertEqual(tree(self.root.path), before)
        self.assertEqual(self.mutating_calls(), [])
        return ctx.exception

    def test_prior_state_unknown(self):
        self.manager.inject("query", self.root.labels[1], "unknown")
        self.assert_refused_untouched("prior_state_unknown")

    def test_prior_state_error(self):
        self.manager.inject("query", self.root.labels[0], "error")
        self.assert_refused_untouched("prior_state_error")

    def test_adapter_exception_is_error(self):
        self.manager.inject("query", self.root.labels[2], "raise")
        self.assert_refused_untouched("prior_state_error")

    def test_unsupported_prior_state(self):
        self.manager.set_raw_state(self.root.labels[0], "activating")
        self.assert_refused_untouched("unsupported_state")

    def test_unfinished_run(self):
        self.manager.inject("stop", self.root.labels[0], "error")
        with self.assertRaises(cr.RunAborted):
            self.coordinator().run(CHANGE)
        self.manager.calls.clear()
        self.assert_refused_untouched("unfinished_run")

    def test_stray_run_artifact(self):
        os.mkdir(self.root.path / cr.RUNS_DIR / ("a" * 32))
        self.assert_refused_untouched("stray_run_artifacts")

    def test_invalid_change_paths(self):
        cases = {
            "/etc/x": b"x",
            "../x": b"x",
            "cfg/../x": b"x",
            ".hidden": b"x",
            "cfg/.settings.txt.cand-tmp": b"x",
            "": b"x",
            "a/b/c/d/e/f": b"x",
            "cfg/settings.txt\x00": b"x",
        }
        for rel, data in cases.items():
            with self.subTest(rel=rel):
                self.assert_refused_untouched("invalid_change", {rel: data})

    def test_empty_oversized_and_too_many_changes(self):
        self.assert_refused_untouched("invalid_change", {})
        self.assert_refused_untouched(
            "invalid_change", {"cfg/big": b"x" * (cr.MAX_FILE_BYTES + 1)})
        many = {f"cfg/f{i}": b"x" for i in range(cr.MAX_FILES + 1)}
        self.assert_refused_untouched("invalid_change", many)

    def test_delete_of_absent_file_refused(self):
        self.assert_refused_untouched("invalid_change", {"cfg/absent": None})

    def test_preexisting_target_tmp_refused(self):
        target = self.root.path / cr.DATA_DIR / "cfg/settings.txt"
        cr._tmp_for(target).write_bytes(b"unrelated")
        self.assert_refused_untouched("unsafe_tmp")

    def test_missing_parent_refused(self):
        self.assert_refused_untouched("unsafe_target", {"nodir/x": b"x"})

    def test_symlinked_parent_refused(self):
        os.symlink(self.root.path / cr.DATA_DIR / "cfg", self.root.path / cr.DATA_DIR / "lnk")
        self.assert_refused_untouched("unsafe_target", {"lnk/settings.txt": b"x"})

    def test_symlink_target_refused(self):
        os.symlink("settings.txt", self.root.path / cr.DATA_DIR / "cfg" / "alias")
        self.assert_refused_untouched("unsafe_target", {"cfg/alias": b"x"})

    def test_hardlinked_target_refused(self):
        d = self.root.path / cr.DATA_DIR / "cfg"
        os.link(d / "settings.txt", d / "second")
        self.assert_refused_untouched("unsafe_target", {"cfg/settings.txt": b"x"})

    def test_concurrent_coordinator_refused(self):
        coord = self.coordinator()
        with coord._locked(cr.AdmissionRefused):
            self.assert_refused_untouched("locked", coordinator=self.coordinator())


# --------------------------------------------------------------------------
# Synthetic controls: forward run, quiesce, restore exact inventory
# --------------------------------------------------------------------------


class SyntheticControlForward(Base):
    """[synthetic control] quiesce-and-confirm, snapshot, change, restore."""

    def test_retained_manager_quiesces_persisted_running_service(self):
        for fresh in (True, False):
            with self.subTest(fresh=fresh):
                self.setUp()
                label = self.root.labels[0]
                self.manager.stop(label)
                retained = cr.SyntheticManager(self.root)
                self.manager.start(label)
                self.assert_inventory()
                manager = cr.SyntheticManager(self.root) if fresh else retained
                seen = []

                def hook(boundary):
                    if boundary == "snapshot.copied:0":
                        seen.append(cr.SyntheticManager(self.root).states()[label])

                self.coordinator(hook, manager).run({"cfg/settings.txt": b"changed"})
                self.assertEqual(seen, [S])
                self.assertEqual(self.mutating_calls(manager), [("stop", label), ("start", label)])
                self.assert_inventory()
                self.assert_clean()

    def test_success_restores_exact_prior_inventory(self):
        seen = {}

        def hook(boundary):
            if boundary in ("quiesce.confirmed", "snapshot.copied:0", "mutate.intent",
                            "mutate.done", "commit.recorded"):
                seen[boundary] = cr.SyntheticManager(self.root).states()

        self.assertEqual(self.coordinator(hook).run(CHANGE), "committed")
        for boundary, states in seen.items():
            self.assertNotIn(R, states.values(), boundary)
        self.assertEqual(len(seen), 5)
        self.assert_inventory()
        self.assertEqual(data_files(self.root), expected_after_change())
        self.assert_clean()

    def test_unloaded_and_stopped_services_are_not_loaded_or_started(self):
        self.coordinator().run(CHANGE)
        running, stopped, unloaded = self.root.labels
        self.assertEqual(self.mutating_calls(), [("stop", running), ("start", running)])

    def test_all_inventory_combinations(self):
        for initial in [(R, R), (S, S), (U, U), (U, R), (R, U), (S, U)]:
            with self.subTest(initial=initial):
                with tempfile.TemporaryDirectory() as tmp:
                    root = cr.FixtureRoot.create(Path(tmp), len(initial))
                    manager = cr.SyntheticManager.create(root, initial)
                    cr.write_fixture_data(root, "cfg/settings.txt", b"a")
                    cr.Coordinator(root, manager).run({"cfg/settings.txt": b"b"})
                    self.assertEqual(cr.SyntheticManager(root).states(),
                                     dict(zip(root.labels, initial)))

    def test_snapshot_is_taken_after_quiesce(self):
        order = []
        self.coordinator(order.append).run(CHANGE)
        self.assertLess(order.index("quiesce.confirmed"), order.index("snapshot.copied:0"))
        self.assertLess(order.index("snapshot.recorded"), order.index("mutate.intent"))

    def test_journal_records_intent_before_first_stop(self):
        journals = {}

        def hook(boundary):
            if boundary in ("quiesce.intent", "quiesce.stopped:0"):
                journals[boundary] = self.load_journal()

        self.coordinator(hook).run(CHANGE)
        j = journals["quiesce.intent"]
        self.assertEqual(j["phase"], "quiescing")
        self.assertEqual(j["prior"], self.prior)
        self.assertTrue(re.fullmatch(r"[0-9a-f]{32}", j["run_id"]))
        self.assertEqual(j["fixture_id"], self.root.fixture_id)
        # The change bytes are never journaled; only their hashes.
        self.assertNotIn("new settings", json.dumps(j))

    def test_run_ids_are_random(self):
        ids = []

        def hook(boundary):
            if boundary == "admit.journaled":
                ids.append(self.load_journal()["run_id"])

        self.coordinator(hook).run({"cfg/settings.txt": b"one"})
        self.coordinator(hook).run({"cfg/settings.txt": b"two"})
        self.assertEqual(len(set(ids)), 2)

    def test_only_fixture_labels_reach_the_manager(self):
        self.coordinator().run(CHANGE)
        self.assertTrue(self.manager.calls)
        self.assertTrue({c[1] for c in self.manager.calls} <= set(self.root.labels))


class SyntheticControlForwardFailures(Base):
    """[synthetic control] forward failures keep the journal for replay."""

    def test_stop_error_aborts_then_recovery_restores(self):
        self.manager.inject("stop", self.root.labels[0], "error")
        with self.assertRaises(cr.RunAborted) as ctx:
            self.coordinator().run(CHANGE)
        self.assertEqual(ctx.exception.code, "manager_error")
        self.assertEqual(self.load_journal()["phase"], "quiescing")
        self.assertEqual(data_files(self.root), ORIGINAL)
        self.assertEqual(self.restart().recover(), "rolled_back")
        self.assert_inventory()
        self.assertEqual(data_files(self.root), ORIGINAL)
        self.assert_clean()

    def test_stop_unknown_aborts(self):
        self.manager.inject("stop", self.root.labels[0], "unknown")
        with self.assertRaises(cr.RunAborted) as ctx:
            self.coordinator().run(CHANGE)
        self.assertEqual(ctx.exception.code, "manager_unknown")

    def test_stop_reported_ok_but_unconfirmed_aborts_before_snapshot(self):
        self.manager.inject("stop", self.root.labels[0], "lie")
        hooks = []
        with self.assertRaises(cr.RunAborted) as ctx:
            self.coordinator(hooks.append).run(CHANGE)
        self.assertEqual(ctx.exception.code, "stop_unconfirmed")
        self.assertNotIn("snapshot.copied:0", hooks)
        self.assertEqual(self.restart().recover(), "rolled_back")
        self.assert_inventory()
        self.assert_clean()

    def test_verify_failure_rolls_back_on_recovery(self):
        with self.assertRaises(cr.RunAborted) as ctx:
            self.coordinator().run(CHANGE, verify=lambda _root: False)
        self.assertEqual(ctx.exception.code, "verify_failed")
        self.assertEqual(data_files(self.root), expected_after_change())
        self.assertEqual(self.restart().recover(), "rolled_back")
        self.assertEqual(data_files(self.root), ORIGINAL)
        self.assert_inventory()
        self.assert_clean()

    def test_restore_start_failure_keeps_journal_then_replays(self):
        self.manager.inject("start", self.root.labels[0], "unknown")
        with self.assertRaises(cr.RunAborted) as ctx:
            self.coordinator().run(CHANGE)
        self.assertEqual(ctx.exception.code, "manager_unknown")
        self.assertEqual(self.load_journal()["phase"], "committed")
        self.assertEqual(self.restart().recover(), "committed")
        self.assertEqual(data_files(self.root), expected_after_change())
        self.assert_inventory()
        self.assert_clean()


# --------------------------------------------------------------------------
# Synthetic controls: recovery replay
# --------------------------------------------------------------------------


class SyntheticControlRecovery(Base):
    """[synthetic control] conservative replay of the journal."""

    def interrupt_forward(self, boundary, change=CHANGE):
        with self.assertRaises(cr.SimulatedInterruption):
            self.coordinator(cr.InterruptAt(boundary)).run(change)

    def test_retained_manager_restores_interrupted_service(self):
        for fresh in (True, False):
            with self.subTest(fresh=fresh):
                self.setUp()
                retained = cr.SyntheticManager(self.root)
                self.interrupt_forward("quiesce.stopped:0")
                label = self.root.labels[0]
                self.assert_inventory({**self.prior, label: S})
                manager = cr.SyntheticManager(self.root) if fresh else retained
                self.assertEqual(self.coordinator(manager=manager).recover(), "rolled_back")
                self.assert_inventory()
                self.assertEqual(self.mutating_calls(manager), [("start", label)])
                self.assertEqual(data_files(self.root), ORIGINAL)
                self.assert_clean()

    def test_omitted_service_inventory_refuses_and_preserves_evidence(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = cr.FixtureRoot.create(Path(tmp.name), 2)
        self.initial = (R, R)
        self.manager = cr.SyntheticManager.create(self.root, self.initial)
        for rel, data in ORIGINAL.items():
            cr.write_fixture_data(self.root, rel, data)
        self.prior = dict(zip(self.root.labels, self.initial))
        omitted, listed = self.root.labels
        self.interrupt_forward("quiesce.stopped:0")
        journal = self.load_journal()
        journal["labels"] = [listed]
        journal["prior"] = {listed: R}
        self.journal_path().write_text(json.dumps(journal))
        before = tree(self.root.path)
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "journal_invalid")
        self.assertEqual(self.manager.calls, [])
        self.assertEqual(cr.SyntheticManager(self.root).states()[omitted], S)
        self.assertEqual(tree(self.root.path), before)

    def test_intact_service_inventory_recovers_all_services(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = cr.FixtureRoot.create(Path(tmp.name), 2)
        self.initial = (R, R)
        self.manager = cr.SyntheticManager.create(self.root, self.initial)
        for rel, data in ORIGINAL.items():
            cr.write_fixture_data(self.root, rel, data)
        self.prior = dict(zip(self.root.labels, self.initial))
        self.interrupt_forward("quiesce.stopped:0")
        self.assertEqual(self.restart().recover(), "rolled_back")
        self.assertEqual(data_files(self.root), ORIGINAL)
        self.assert_inventory()
        self.assert_clean()

    def test_services_restored_before_rollback_refused(self):
        self.interrupt_forward("mutate.done")
        journal = self.load_journal()
        journal["services_restored"] = True
        self.journal_path().write_text(json.dumps(journal))
        before = tree(self.root.path)
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "journal_invalid")
        self.assertEqual(self.manager.calls, [])
        self.assertEqual(tree(self.root.path), before)

    def test_unknown_target_tmp_preserved_before_recovery_actions(self):
        self.interrupt_forward("mutate.done")
        self.manager.start(self.root.labels[0])
        target = self.root.path / cr.DATA_DIR / "cfg/settings.txt"
        cr._tmp_for(target).write_bytes(b"unrelated")
        before = tree(self.root.path)
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "unsafe_tmp")
        self.assertEqual(self.mutating_calls(), [])
        self.assertEqual(tree(self.root.path), before)

    def test_unknown_journal_tmp_preserved(self):
        for interrupted in (False, True):
            with self.subTest(interrupted=interrupted):
                self.setUp()
                if interrupted:
                    self.interrupt_forward("mutate.done")
                cr._tmp_for(self.journal_path()).write_bytes(b"unrelated")
                before = tree(self.root.path)
                with self.assertRaises(cr.RecoveryRefused) as ctx:
                    self.restart().recover()
                self.assertEqual(ctx.exception.code, "unsafe_tmp")
                self.assertEqual(self.mutating_calls(), [])
                self.assertEqual(tree(self.root.path), before)

    def test_nothing_to_do_without_journal(self):
        self.assertEqual(self.coordinator().recover(), "nothing_to_do")
        self.assertEqual(self.manager.calls, [])

    def test_stray_run_dir_without_journal_refused_and_kept(self):
        stray = self.root.path / cr.RUNS_DIR / ("b" * 32)
        os.mkdir(stray)
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.coordinator().recover()
        self.assertEqual(ctx.exception.code, "stray_run_artifacts")
        self.assertTrue(stray.is_dir())

    def test_replay_prior_state_unknown_refuses_before_any_action(self):
        self.interrupt_forward("mutate.done")
        coord = self.restart()
        self.manager.inject("query", self.root.labels[2], "unknown")
        before = tree(self.root.path)
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            coord.recover()
        self.assertEqual(ctx.exception.code, "state_unknown")
        self.assertEqual(self.mutating_calls(), [])
        self.assertEqual(tree(self.root.path), before)

    def test_replay_unsupported_state_refuses(self):
        self.interrupt_forward("mutate.done")
        coord = self.restart()
        self.manager.set_raw_state(self.root.labels[1], "failed")
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            coord.recover()
        self.assertEqual(ctx.exception.code, "unsupported_state")
        self.assertEqual(self.mutating_calls(), [])

    def test_recovery_quiesces_before_data_restore(self):
        self.interrupt_forward("mutate.done")
        coord = self.restart()
        # Something started the prior-running service during the outage.
        self.manager.start(self.root.labels[0])
        self.manager.calls.clear()
        seen = {}

        def hook(boundary):
            if boundary.startswith("recovery.restored:"):
                seen[boundary] = cr.SyntheticManager(self.root).states()

        coord.hook = hook
        self.assertEqual(coord.recover(), "rolled_back")
        self.assertTrue(seen)
        for states in seen.values():
            self.assertNotIn(R, states.values())
        self.assertEqual(self.mutating_calls()[0], ("stop", self.root.labels[0]))
        self.assert_inventory()

    def test_unexpected_content_refuses_without_any_restore_write(self):
        self.interrupt_forward("mutate.done")
        # Tamper with the last changed file only; the first stays restorable.
        (self.root.path / cr.DATA_DIR / "lib" / "added.txt").write_bytes(b"third party\n")
        before = tree(self.root.path / cr.DATA_DIR)
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "unexpected_content")
        self.assertEqual(tree(self.root.path / cr.DATA_DIR), before)
        self.assertTrue(self.journal_path().exists())

    def test_tampered_snapshot_refused(self):
        self.interrupt_forward("mutate.done")
        snap = self.root.path / cr.RUNS_DIR / self.load_journal()["run_id"] / cr.SNAPSHOT_DIR
        (snap / "0").write_bytes(b"forged\n")
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "snapshot_unverified")
        self.assertEqual(data_files(self.root), expected_after_change())

    def test_data_restored_record_prevents_second_revert(self):
        self.interrupt_forward("mutate.done")
        with self.assertRaises(cr.SimulatedInterruption):
            self.restart(cr.InterruptAt("restore.data_recorded")).recover()
        self.assertTrue(self.load_journal()["data_restored"])
        later = self.root.path / cr.DATA_DIR / "cfg" / "settings.txt"
        later.write_bytes(b"written after restore\n")
        self.assertEqual(self.restart().recover(), "rolled_back")
        self.assertEqual(later.read_bytes(), b"written after restore\n")
        self.assert_inventory()
        self.assert_clean()

    def test_cleanup_refuses_unverified_artifact_and_keeps_it(self):
        self.interrupt_forward("mutate.done")
        snap = self.root.path / cr.RUNS_DIR / self.load_journal()["run_id"] / cr.SNAPSHOT_DIR
        planted = snap / "not-from-this-run"
        planted.write_bytes(b"x")
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "cleanup_unverified")
        self.assertTrue(planted.exists())
        self.assertTrue((snap / "0").exists())
        self.assertTrue(self.journal_path().exists())
        # Data and services were restored before cleanup refused.
        self.assertEqual(data_files(self.root), ORIGINAL)
        self.assert_inventory()
        # A later replay refuses again rather than removing the unknown file.
        with self.assertRaises(cr.RecoveryRefused):
            self.restart().recover()
        self.assertEqual(self.mutating_calls(), [])

    def test_journal_corrupt_refused(self):
        self.interrupt_forward("mutate.done")
        self.journal_path().write_text("{not json")
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "journal_invalid")
        self.assertEqual(self.manager.calls, [])

    def test_journal_schema_violations_refused(self):
        self.interrupt_forward("mutate.done")
        good = self.load_journal()
        mutations = {
            "foreign_fixture": lambda j: j.__setitem__("fixture_id", "f" * 16),
            "foreign_label": lambda j: j["labels"].__setitem__(0, "some.other.service"),
            "extra_key": lambda j: j.__setitem__("command", "x"),
            "bad_phase": lambda j: j.__setitem__("phase", "done"),
            "bad_state": lambda j: j["prior"].__setitem__(j["labels"][0], "failed"),
            "bad_path": lambda j: j["change"][0].__setitem__("path", "../escape"),
            "bad_run_id": lambda j: j.__setitem__("run_id", "../x"),
            "inconsistent_flags": lambda j: (j.__setitem__("phase", "quiesced"),
                                             j.__setitem__("data_restored", True)),
        }
        for name, mutate in mutations.items():
            with self.subTest(name=name):
                j = json.loads(json.dumps(good))
                mutate(j)
                self.journal_path().write_text(json.dumps(j))
                coord = self.restart()
                with self.assertRaises(cr.RecoveryRefused) as ctx:
                    coord.recover()
                self.assertEqual(ctx.exception.code, "journal_invalid")
                self.assertEqual(self.manager.calls, [])

    def test_symlinked_journal_refused(self):
        self.interrupt_forward("mutate.done")
        real = self.root.path / "journal-copy.json"
        os.replace(self.journal_path(), real)
        os.symlink(real, self.journal_path())
        with self.assertRaises(cr.RecoveryRefused) as ctx:
            self.restart().recover()
        self.assertEqual(ctx.exception.code, "journal_invalid")

    def test_repeated_recovery_is_a_no_op(self):
        self.interrupt_forward("mutate.written:0")
        self.assertEqual(self.restart().recover(), "rolled_back")
        coord = self.restart()
        self.assertEqual(coord.recover(), "nothing_to_do")
        self.assertEqual(self.manager.calls, [])


class SyntheticControlSweep(Base):
    """[synthetic control] interrupt at every boundary, then replay."""

    def forward_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = cr.FixtureRoot.create(Path(tmp), len(self.initial))
            manager = cr.SyntheticManager.create(root, self.initial)
            for rel, data in ORIGINAL.items():
                cr.write_fixture_data(root, rel, data)
            seen = []
            cr.Coordinator(root, manager, hook=seen.append).run(CHANGE)
            return seen

    def recovery_boundaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = cr.FixtureRoot.create(Path(tmp), len(self.initial))
            manager = cr.SyntheticManager.create(root, self.initial)
            for rel, data in ORIGINAL.items():
                cr.write_fixture_data(root, rel, data)
            with self.assertRaises(cr.SimulatedInterruption):
                cr.Coordinator(root, manager, hook=cr.InterruptAt("mutate.done")).run(CHANGE)
            seen = []
            cr.Coordinator(root, cr.SyntheticManager(root), hook=seen.append).recover()
            return seen

    def test_boundary_lists_are_complete(self):
        forward = self.forward_boundaries()
        for b in ("admit.journaled", "quiesce.intent", "quiesce.stopped:0",
                  "quiesce.confirmed", "snapshot.copied:2", "snapshot.recorded",
                  "mutate.write:1.tmp_synced", "mutate.written:2", "mutate.done",
                  "commit.recorded", "restore.service:2",
                  "restore.services_recorded", "cleanup.removed:0",
                  "cleanup.run_dir_removed", "cleanup.journal_removed",
                  "journal:admitted.tmp_synced"):
            self.assertIn(b, forward)
        recovery = self.recovery_boundaries()
        # No recovery.stopped:* here: services were already quiesced at
        # mutate.done (test_recovery_quiesces_before_data_restore covers it).
        for b in ("recovery.restore:0.tmp_synced",
                  "recovery.restored:2", "restore.data_recorded",
                  "restore.service:0", "cleanup.journal_removed"):
            self.assertIn(b, recovery)

    def test_interrupt_at_every_forward_boundary(self):
        boundaries = self.forward_boundaries()
        commit_at = boundaries.index("commit.recorded")
        for i, boundary in enumerate(boundaries):
            with self.subTest(boundary=boundary):
                self.setUp()
                with self.assertRaises(cr.SimulatedInterruption):
                    self.coordinator(cr.InterruptAt(boundary)).run(CHANGE)
                outcome = self.restart().recover()
                if i >= commit_at:
                    self.assertIn(outcome, ("committed", "nothing_to_do"))
                    self.assertEqual(data_files(self.root), expected_after_change())
                else:
                    self.assertIn(outcome, ("rolled_back", "nothing_to_do"))
                    self.assertEqual(data_files(self.root), ORIGINAL)
                self.assert_inventory()
                self.assert_clean()
                self.assertEqual(self.restart().recover(), "nothing_to_do")
                self.assertEqual(self.manager.calls, [])

    def test_interrupt_at_every_recovery_boundary(self):
        for boundary in self.recovery_boundaries():
            with self.subTest(boundary=boundary):
                self.setUp()
                with self.assertRaises(cr.SimulatedInterruption):
                    self.coordinator(cr.InterruptAt("mutate.done")).run(CHANGE)
                with self.assertRaises(cr.SimulatedInterruption):
                    self.restart(cr.InterruptAt(boundary)).recover()
                self.assertIn(self.restart().recover(), ("rolled_back", "nothing_to_do"))
                self.assertEqual(data_files(self.root), ORIGINAL)
                self.assert_inventory()
                self.assert_clean()


# --------------------------------------------------------------------------
# Static guard (synthetic control on the source text)
# --------------------------------------------------------------------------


class SyntheticControlStaticGuard(unittest.TestCase):
    """[synthetic control] the candidate has no process or manager integration."""

    def test_no_process_spawn_or_recursive_delete(self):
        source = (Path(__file__).resolve().parent / "candidate_recovery.py").read_text()
        for forbidden in ("subprocess", "os.system", "os.exec", "os.spawn", "popen",
                          "rmtree", "systemctl", "launchctl", "dbus", "shutil"):
            self.assertNotIn(forbidden, source.lower(), forbidden)


# --------------------------------------------------------------------------
# Native evidence (none in this run)
# --------------------------------------------------------------------------


class NativeEvidence(unittest.TestCase):
    """[native evidence] kept distinct from the synthetic controls above."""

    @unittest.skip("no native service manager evidence in this run: the candidate "
                   "makes no launchd or systemd call and has no native adapter")
    def test_native_manager_behavior(self):
        raise AssertionError("unreachable")


if __name__ == "__main__":
    unittest.main()
