"""Focused tests for the synthetic service-state contract.

Standard library only. Every snapshot here is an in-memory literal; no
service, manager, file or native operation is involved.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import service_state_contract as contract  # noqa: E402


class PreservationTest(unittest.TestCase):
    def test_identical_snapshots_are_preserved(self) -> None:
        before = {"alpha": "active", "beta": "inactive"}
        after = {"alpha": "active", "beta": "inactive"}

        result = contract.compare(before, after)

        self.assertTrue(result.preserved)
        self.assertEqual(result.changed, ())
        self.assertEqual(result.missing, ())
        self.assertEqual(result.added, ())

    def test_empty_snapshots_are_preserved(self) -> None:
        self.assertTrue(contract.preserves({}, {}))

    def test_label_order_does_not_matter(self) -> None:
        before = {"alpha": "active", "beta": "inactive"}
        after = {"beta": "inactive", "alpha": "active"}

        self.assertTrue(contract.preserves(before, after))

    def test_changed_state_is_reported(self) -> None:
        before = {"alpha": "active", "beta": "inactive"}
        after = {"alpha": "inactive", "beta": "active"}

        result = contract.compare(before, after)

        self.assertFalse(result.preserved)
        self.assertEqual(
            result.changed,
            (
                contract.Change("alpha", "active", "inactive"),
                contract.Change("beta", "inactive", "active"),
            ),
        )
        self.assertEqual(result.missing, ())
        self.assertEqual(result.added, ())

    def test_missing_label_is_reported(self) -> None:
        before = {"alpha": "active", "beta": "inactive"}
        after = {"alpha": "active"}

        result = contract.compare(before, after)

        self.assertFalse(result.preserved)
        self.assertEqual(result.missing, ("beta",))
        self.assertEqual(result.changed, ())
        self.assertEqual(result.added, ())

    def test_added_label_is_reported(self) -> None:
        before = {"alpha": "active"}
        after = {"alpha": "active", "gamma": "inactive"}

        result = contract.compare(before, after)

        self.assertFalse(result.preserved)
        self.assertEqual(result.added, ("gamma",))
        self.assertEqual(result.changed, ())
        self.assertEqual(result.missing, ())

    def test_differences_are_sorted_by_label(self) -> None:
        before = {"zeta": "active", "beta": "active", "mu": "inactive", "eta": "active"}
        after = {"mu": "active", "zeta": "inactive", "omega": "active", "alpha": "inactive"}

        result = contract.compare(before, after)

        self.assertEqual([c.label for c in result.changed], ["mu", "zeta"])
        self.assertEqual(result.missing, ("beta", "eta"))
        self.assertEqual(result.added, ("alpha", "omega"))

    def test_inputs_are_not_modified(self) -> None:
        before = {"alpha": "active", "beta": "inactive"}
        after = {"alpha": "inactive"}
        before_copy = dict(before)
        after_copy = dict(after)

        contract.compare(before, after)

        self.assertEqual(before, before_copy)
        self.assertEqual(after, after_copy)

    def test_comparison_is_immutable(self) -> None:
        result = contract.compare({"alpha": "active"}, {"alpha": "active"})

        with self.assertRaises(AttributeError):
            result.changed = ()  # type: ignore[misc]


class ValidationTest(unittest.TestCase):
    def test_validate_returns_a_plain_copy(self) -> None:
        snapshot = {"alpha": "active"}

        copy = contract.validate(snapshot)

        self.assertEqual(copy, snapshot)
        self.assertIsNot(copy, snapshot)

    def test_non_mapping_is_rejected(self) -> None:
        for value in (None, [("alpha", "active")], "alpha"):
            with self.subTest(value=value):
                with self.assertRaises(contract.SnapshotError):
                    contract.compare(value, {})  # type: ignore[arg-type]

    def test_bad_label_is_rejected(self) -> None:
        for label in ("", 1, None):
            with self.subTest(label=label):
                with self.assertRaises(contract.SnapshotError):
                    contract.compare({}, {label: "active"})  # type: ignore[dict-item]

    def test_unknown_state_is_rejected(self) -> None:
        for state in ("running", "", None, True):
            with self.subTest(state=state):
                with self.assertRaises(contract.SnapshotError):
                    contract.compare({"alpha": state}, {})  # type: ignore[dict-item]

    # A value whose repr or str raises must still give SnapshotError. An
    # integer past the int-to-string digit limit is one such value. These
    # tests avoid subTest so a failure report never formats the value either.

    def test_ordinary_integer_label_is_rejected(self) -> None:
        with self.assertRaises(contract.SnapshotError):
            contract.validate({1: "active"})

    def test_huge_integer_label_is_rejected(self) -> None:
        with self.assertRaises(contract.SnapshotError):
            contract.validate({10**5000: "active"})

    def test_ordinary_integer_state_is_rejected(self) -> None:
        with self.assertRaises(contract.SnapshotError):
            contract.validate({"alpha": 1})

    def test_huge_integer_state_is_rejected(self) -> None:
        with self.assertRaises(contract.SnapshotError):
            contract.validate({"alpha": 10**5000})


if __name__ == "__main__":
    unittest.main()
