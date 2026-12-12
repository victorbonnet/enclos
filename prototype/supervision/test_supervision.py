"""Executable examples for proposed ADR 0087. No bridge or runtime side effects."""
from dataclasses import dataclass
import unittest


@dataclass(frozen=True)
class Observation:
    due: int
    current: bool = True
    paused: bool = False
    needs_person: bool = False
    checked_at: int | None = None

    def next_action(self, now, grace):
        if self.paused:
            return "paused"
        if not self.current:
            return "source unavailable"
        if self.needs_person:
            return "needs you"
        if now < self.due:
            return "wait"
        if self.checked_at is None or self.checked_at < self.due:
            return "check progress"
        return "stalled" if now - self.checked_at >= grace else "wait"


@dataclass(frozen=True)
class Limits:
    remaining: int
    slots: int
    deadline: int
    attempts_left: int

    def admits(self, now, maximum, outcome):
        return (outcome in ("new", "retryable idempotent failure")
                and maximum is not None and 0 <= maximum <= self.remaining
                and self.slots > 0 and now < self.deadline and self.attempts_left > 0)


class Supervision(unittest.TestCase):
    def test_only_a_fresh_missed_check_escalates(self):
        for state, expected in [
            (Observation(20, paused=True), "paused"),
            (Observation(20, current=False), "source unavailable"),
            (Observation(20, needs_person=True), "needs you"),
            (Observation(20, checked_at=19), "check progress"),
            (Observation(20, checked_at=26), "wait"),
            (Observation(20, checked_at=25), "stalled"),
        ]:
            self.assertEqual(state.next_action(30, 5), expected)

    def test_no_retry_of_uncertain_work_or_spending_past_a_bound(self):
        room = Limits(50, 1, 100, 2)
        self.assertTrue(room.admits(99, 50, "retryable idempotent failure"))
        self.assertFalse(room.admits(99, 1, "unconfirmed"))
        self.assertFalse(room.admits(99, None, "new"))
        self.assertFalse(room.admits(99, 51, "new"))
        self.assertFalse(room.admits(100, 1, "new"))
        self.assertFalse(Limits(50, 0, 100, 1).admits(99, 1, "new"))
        self.assertFalse(Limits(50, 1, 100, 0).admits(99, 1, "new"))
