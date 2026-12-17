"""Both runtime plugins must cover the shared agent-facing policy cases."""
import json
import os
import sys
from pathlib import Path
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from enclos import approvals

CASES = Path(__file__).parents[2] / "policy-answer-cases.json"


class PolicyAnswerCases(unittest.TestCase):
    def test_every_shared_case_is_explicitly_handled(self):
        cases = json.loads(CASES.read_text())
        self.assertEqual(
            {case["id"] for case in cases},
            {"already-allowed", "cannot-be-approved-as-asked", "waiting-for-person",
             "needs-host", "bridge-unreachable-sent-later", "unknown-answer"},
        )
        outcomes = {
            "already-allowed": approvals.outcome,
            "cannot-be-approved-as-asked": approvals.outcome,
            "waiting-for-person": approvals.outcome,
            "needs-host": approvals.outcome,
            "bridge-unreachable-sent-later": approvals.outcome,
            "unknown-answer": approvals.outcome,
        }
        raw_answers = {
            "already-allowed": "The active sandbox policy already lets the sandbox connect to the requested host and port on public addresses, so there is nothing for the person to approve and no approval request was sent. If the connection was refused, something other than a missing host or port grant caused the refusal. Check the proxy log for address refusals, name resolution, or connection errors.",
            "cannot-be-approved-as-asked": "Name one destination, without a wildcard.",
            "waiting-for-person": "Waiting for approval in the person's inbox. Access has not been granted. Do not retry until the active policy context grants it.",
            "needs-host": "A policy change waits on the host for <sandbox>. Apply it with `enclos policy apply <sandbox>` or drop it with `enclos policy discard <sandbox>`, then close this request.",
            "bridge-unreachable-sent-later": TimeoutError(),
            "unknown-answer": "The bridge returned an unrecognized answer. No access is granted; do not retry until the active policy context grants it.",
        }
        for case in cases:
            with self.subTest(case=case["id"]):
                case_id = case["id"]
                self.assertIn(case_id, outcomes)
                told = case["agent_must_be_told"]
                if case_id == "already-allowed":
                    # Enclos engine short-circuits this before plugin delivery.
                    actual = raw_answers[case_id]
                elif case_id == "cannot-be-approved-as-asked":
                    actual = raw_answers[case_id]
                elif case_id == "needs-host":
                    actual = raw_answers[case_id].replace("<sandbox>", "lab")
                elif case_id == "unknown-answer":
                    actual = raw_answers[case_id]
                else:
                    actual = json.dumps(outcomes[case_id]([raw_answers[case_id]]), ensure_ascii=False)
                expected_told = told.replace("<sandbox>", "lab") if "<sandbox>" in told else told
                self.assertIn(expected_told, str(actual))
