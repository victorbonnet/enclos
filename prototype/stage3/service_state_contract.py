"""Synthetic service-state contract.

A snapshot is an in-memory mapping of opaque labels to simple states. The
contract compares two snapshots by value: the later one preserves the earlier
one when both hold exactly the same labels with the same states.

This module is pure. It does not look up, start, stop or change any service,
and it reads and writes no files. It is not wired into anything.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

STATES: frozenset[str] = frozenset({"active", "inactive"})


class SnapshotError(ValueError):
    """A snapshot is not a mapping of non-empty string labels to known states."""


@dataclass(frozen=True)
class Change:
    label: str
    before: str
    after: str


@dataclass(frozen=True)
class Comparison:
    changed: tuple[Change, ...]
    missing: tuple[str, ...]
    added: tuple[str, ...]

    @property
    def preserved(self) -> bool:
        return not (self.changed or self.missing or self.added)


def validate(snapshot: object) -> dict[str, str]:
    """Return a plain copy of ``snapshot`` or raise ``SnapshotError``."""
    if not isinstance(snapshot, Mapping):
        raise SnapshotError("snapshot must be a mapping")
    # Error messages never format a rejected value: its repr or str may raise
    # (an integer past the int-to-string digit limit does) or be unbounded.
    copy: dict[str, str] = {}
    for label, state in snapshot.items():
        if not isinstance(label, str) or not label:
            raise SnapshotError("label must be a non-empty string")
        if not isinstance(state, str) or state not in STATES:
            raise SnapshotError("unknown state")
        copy[label] = state
    return copy


def compare(before: Mapping[str, str], after: Mapping[str, str]) -> Comparison:
    """Compare two snapshots by value. Neither input is modified."""
    old = validate(before)
    new = validate(after)
    changed = tuple(
        Change(label, old[label], new[label])
        for label in sorted(old.keys() & new.keys())
        if old[label] != new[label]
    )
    missing = tuple(sorted(old.keys() - new.keys()))
    added = tuple(sorted(new.keys() - old.keys()))
    return Comparison(changed=changed, missing=missing, added=added)


def preserves(before: Mapping[str, str], after: Mapping[str, str]) -> bool:
    """True when ``after`` holds exactly the labels and states of ``before``."""
    return compare(before, after).preserved
