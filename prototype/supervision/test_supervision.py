"""Illustrations only for proposed ADRs 0087 and 0088. No bridge or runtime side effects."""
from dataclasses import dataclass
import unittest


@dataclass(frozen=True)
class Observation:
    due: int
    current: bool = True
    paused: bool = False
    needs_person: bool = False
    checked_at: int | None = None

    escalated: bool = False

    def notices(self, now, grace):
        result = set()
        if self.needs_person:
            result.add("needs you")
        if not self.current:
            result.add("source unavailable")
        if self.paused:
            result.add("paused")
        if not self.needs_person and not self.paused and self.current and now >= self.due:
            if self.checked_at is None or self.checked_at < self.due:
                result.add("check progress")
            elif now - self.checked_at >= grace and not self.escalated:
                result.add("stalled")
        return result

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
            self.assertEqual(state.notices(30, 5), set() if expected == "wait" else {expected})

    def test_existing_decisions_and_prior_escalation(self):
        stale = Observation(20, current=False, paused=True, needs_person=True)
        self.assertEqual(stale.notices(30, 5), {"paused", "source unavailable", "needs you"})
        self.assertEqual(Observation(20, checked_at=25, escalated=True).notices(31, 5), set())

    def test_no_retry_of_uncertain_work_or_spending_past_a_bound(self):
        room = Limits(50, 1, 100, 2)
        self.assertTrue(room.admits(99, 50, "retryable idempotent failure"))
        self.assertFalse(room.admits(99, 1, "unconfirmed"))
        self.assertFalse(room.admits(99, None, "new"))
        self.assertFalse(room.admits(99, 51, "new"))
        self.assertFalse(room.admits(100, 1, "new"))
        self.assertFalse(Limits(50, 0, 100, 1).admits(99, 1, "new"))
        self.assertFalse(Limits(50, 1, 100, 0).admits(99, 1, "new"))
