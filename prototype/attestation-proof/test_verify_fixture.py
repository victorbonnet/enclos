"""Discovery runs synthetic tests only. Direct invocation selects genuine controls."""

import json
import subprocess
import sys
import tempfile
import unittest
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))

import verify_fixture as proof


DATA = b"synthetic archive"
BUNDLE = b"synthetic bundle"


def row(policy):
    return {"verificationResult": {
        "signature": {"certificate": {
            "issuer": "https://token.actions.githubusercontent.com",
            "subjectAlternativeName": f"https://github.com/{policy.workflow}@{policy.ref}",
            "sourceRepositoryURI": "https://github.com/victorbonnet/enclos",
            "sourceRepositoryRef": policy.ref,
            "sourceRepositoryDigest": policy.commit,
        }},
        "statement": {
            "predicateType": "https://slsa.dev/provenance/v1",
            "subject": [{"name": policy.asset, "digest": {"sha256": proof.digest(DATA)}}],
        },
    }}


def completed(stdout, code=0):
    return subprocess.CompletedProcess([], code, stdout, b"example stderr")


class Glue(unittest.TestCase):
    def setUp(self):
        self.policy = replace(proof.CASES["dev-454"], sha256=proof.digest(DATA))
        guard = patch.object(subprocess, "run", side_effect=AssertionError("unexpected child"))
        self.child = guard.start()
        self.addCleanup(guard.stop)

    def test_fixed_cases(self):
        self.assertEqual(set(proof.CASES), {"dev-454", "v0.6.0"})
        with self.assertRaises(TypeError):
            proof.CASES["other"] = self.policy
        with self.assertRaises(FrozenInstanceError):
            proof.CASES["dev-454"].commit = "other"

    def test_same_object_after_verification(self):
        events = []

        def fake(policy, data, bundle, log):
            events.append(("verify", data))
            result = row(policy)
            result["verificationResult"]["statement"]["subject"].insert(
                0, {"name": "other", "digest": {"sha256": "0" * 64}})
            return completed(json.dumps([result]).encode())

        result = proof.assess(self.policy, DATA, BUNDLE, verifier=fake,
                              observer=lambda data: events.append(("observe", data)))
        self.assertEqual(result["status"], "VERIFIED")
        self.assertEqual(result["mark"], "unassessed")
        self.assertEqual(events, [("verify", DATA), ("observe", DATA)])
        self.assertIs(events[0][1], events[1][1])
        self.child.assert_not_called()

    def blocked(self, response, status="INCONCLUSIVE"):
        observer = Mock()
        fake = Mock(return_value=response)
        if isinstance(response, Exception):
            fake.side_effect = response
        log = proof.assess(self.policy, DATA, BUNDLE, verifier=fake, observer=observer)
        fake.assert_called_once()
        observer.assert_not_called()
        self.assertEqual(log["mark"], "unassessed")
        self.assertEqual(log["status"], status)
        return log

    def test_nonzero_even_with_good_stdout_and_exceptions(self):
        self.blocked(completed(json.dumps([row(self.policy)]).encode(), 1))
        for error in (RuntimeError(), FileNotFoundError(), subprocess.TimeoutExpired("gh", 60)):
            self.blocked(error)

    def test_missing_ambiguous_malformed(self):
        good = row(self.policy)
        bad = row(self.policy)
        bad["verificationResult"]["statement"]["subject"][0]["digest"]["sha256"] = "0" * 64
        for value in ([], {}, [good, bad], [good, good], [{"attestation": good}], [None]):
            self.blocked(completed(json.dumps(value).encode()))
        encoded = json.dumps([good]).encode()
        for raw in (b"garbage", b"\xff", encoded.replace(b'"issuer":', b'"issuer":"", "issuer":')):
            self.blocked(completed(raw))
        subjects = good["verificationResult"]["statement"]["subject"]
        subjects.append(bad["verificationResult"]["statement"]["subject"][0])
        self.blocked(completed(json.dumps([good]).encode()))
        subjects.pop()
        subjects[0]["digest"].clear()
        self.blocked(completed(json.dumps([good]).encode()))

    def test_each_verified_claim_locks_the_gate(self):
        for key in ("issuer", "sourceRepositoryURI", "sourceRepositoryRef",
                    "sourceRepositoryDigest", "subjectAlternativeName", "predicateType", "sha256"):
            with self.subTest(key=key):
                record = row(self.policy)
                verified = record["verificationResult"]
                obj = verified["signature"]["certificate"]
                if key == "predicateType":
                    obj = verified["statement"]
                if key == "sha256":
                    obj = verified["statement"]["subject"][0]["digest"]
                obj[key] = "0" * 64 if key == "sha256" else "unexpected"
                log = self.blocked(completed(json.dumps([record]).encode()), "REFUSED")
                if key == "sha256":
                    self.assertEqual(log["fields"], ["subject"])
                del obj[key]
                self.blocked(completed(json.dumps([record]).encode()))

    def test_wrong_asset_cannot_supply_matching_digest(self):
        record = row(self.policy)
        subjects = record["verificationResult"]["statement"]["subject"]
        subjects[0]["name"] = "other"
        self.blocked(completed(json.dumps([record]).encode()))
        subjects.append({"name": self.policy.asset, "digest": {"sha256": "0" * 64}})
        self.blocked(completed(json.dumps([record]).encode()), "REFUSED")

    def test_input_limits_and_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            archive, bundle = Path(directory) / "a", Path(directory) / "b"
            with patch.object(proof, "ARCHIVE_LIMIT", len(DATA)), patch.object(
                    proof, "BUNDLE_LIMIT", len(BUNDLE)):
                for a, b in ((DATA, BUNDLE), (DATA + b"x", BUNDLE), (DATA, BUNDLE + b"x"),
                             (b"", BUNDLE), (DATA, b""), (DATA[::-1], BUNDLE)):
                    archive.write_bytes(a)
                    bundle.write_bytes(b)
                    if (a, b) == (DATA, BUNDLE):
                        self.assertEqual(proof.inputs(self.policy, archive, bundle), (a, b))
                    else:
                        with self.assertRaises(ValueError):
                            proof.inputs(self.policy, archive, bundle)
        observer = Mock()
        result = proof.assess(proof.CASES["dev-454"], DATA, BUNDLE, observer=observer)
        self.assertEqual(result["status"], "INCONCLUSIVE")
        self.child.assert_not_called()
        observer.assert_not_called()

    def test_argv_private_copies_and_cleanup(self):
        for case, workflow, ref, commit in (
            ("dev-454", "dev", "refs/heads/main", "7205f7ce42ca93f72cb8f3e75f2ce62c694df11a"),
            ("v0.6.0", "release", "refs/tags/v0.6.0", "6f28d29a88e8ecf37e8c8d54182be89c2ebefc77"),
        ):
            policy = replace(proof.CASES[case], sha256=proof.digest(DATA))
            with tempfile.TemporaryDirectory() as directory:
                original = Path(directory) / "--not an option; $archive"
                original.write_bytes(DATA)
                source = proof.snapshot(original, len(DATA))

                def child(argv, **kwargs):
                    if argv == ["gh", "--version"]:
                        return completed(b"gh version test")
                    archive, bundle = Path(argv[3]), Path(argv[7])
                    self.assertEqual(archive.parent.stat().st_mode & 0o077, 0)
                    self.assertEqual(bundle.parent, archive.parent)
                    self.assertEqual(archive.read_bytes(), DATA)
                    self.assertEqual(bundle.read_bytes(), BUNDLE)
                    original.write_bytes(b"replaced")
                    return completed(json.dumps([row(policy)]).encode())

                self.child.side_effect = child
                observer = Mock()
                log = proof.assess(policy, source, BUNDLE, observer=observer)
                self.assertEqual(log["status"], "VERIFIED", log)
                self.assertIs(observer.call_args.args[0], source)
                argv = log["argv"]
                self.assertEqual(argv, [
                    "gh", "attestation", "verify", argv[3], "--repo", "victorbonnet/enclos",
                    "--bundle", argv[7], "--signer-workflow",
                    f"victorbonnet/enclos/.github/workflows/{workflow}.yml",
                    "--source-ref", ref, "--source-digest", commit,
                    "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
                    "--predicate-type", "https://slsa.dev/provenance/v1", "--format", "json",
                ])
                self.assertIs(self.child.call_args.kwargs["shell"], False)
                self.assertEqual(log["stderr"], "example stderr")
                self.assertEqual(log["exit"], 0)
                self.assertFalse(Path(argv[3]).parent.exists())

    def test_cleanup_on_timeout_and_changed_private_copy(self):
        for mode in ("timeout", "archive", "bundle"):
            def child(argv, **kwargs):
                if argv == ["gh", "--version"]:
                    return completed(b"gh version test")
                if mode == "timeout":
                    raise subprocess.TimeoutExpired(argv, 60)
                Path(argv[3 if mode == "archive" else 7]).write_bytes(b"changed")
                return completed(json.dumps([row(self.policy)]).encode())

            self.child.side_effect = child
            observer = Mock()
            log = proof.assess(self.policy, DATA, BUNDLE, observer=observer)
            self.assertEqual(log["status"], "INCONCLUSIVE")
            self.assertFalse(Path(log["argv"][3]).parent.exists())
            observer.assert_not_called()


    @patch("builtins.print")
    def test_control_classification_requires_specific_reason(self, output):
        args = SimpleNamespace(case="dev-454", archive=None, bundle=None, control="repository")
        policy = self.policy
        specific_errors = {
            "repository": b"Error: expected SourceRepositoryURI to be https://github.com/victorbonnet/other, got https://github.com/victorbonnet/enclos",
            "ref": b"Error: expected SourceRepositoryRef to be refs/heads/other, got refs/heads/main",
            "commit": b"Error: expected SourceRepositoryDigest to be " + b"0" * 40 + b", got " + policy.commit.encode(),
            "issuer": b"Error: expected Issuer to be https://issuer.invalid, got https://token.actions.githubusercontent.com",
            "bundle": b"Error: error getting bundle version: validation error: unsupported media type: ",
        }
        with patch.object(proof, "CASES", {args.case: policy}), patch.object(
                proof, "inputs", return_value=(DATA, BUNDLE)), patch.object(
                proof, "assess", return_value={"status": "VERIFIED", "version": {"stdout": "gh version test"}}):
            for control, message in specific_errors.items():
                args.control = control
                result = completed(b"", 1)
                result.stderr = message
                def run_control(policy, data, bundle, log, response):
                    log["version"] = {"stdout": "gh version test"}
                    return response
                with self.subTest(control=control), patch.object(
                        proof, "run_gh", side_effect=lambda policy, data, bundle, log:
                        run_control(policy, data, bundle, log, result)):
                    self.assertEqual(genuine_control(args), 0)
            args.control = "repository"
            wrong_reason = completed(b"", 1)
            wrong_reason.stderr = b'Error: verifying with issuer "sigstore.dev"'
            with patch.object(proof, "run_gh", side_effect=lambda policy, data, bundle, log:
                              run_control(policy, data, bundle, log, wrong_reason)):
                self.assertEqual(genuine_control(args), 2)

    @patch("builtins.print")
    def test_diagnostic_exceptions_are_inconclusive(self, output):
        with patch.object(proof, "arguments", side_effect=ValueError("bad policy")):
            self.assertEqual(proof.main(), proof.EXIT["INCONCLUSIVE"])

    @patch("builtins.print")
    def test_controls_require_inputs_and_positive_first(self, output):
        args = SimpleNamespace(case="dev-454", archive=Path(""), bundle=Path(""),
                               control="subject")
        self.assertEqual(genuine_control(args), 2)
        self.child.assert_not_called()
        with patch.object(proof, "CASES", {args.case: self.policy}), patch.object(
                proof, "inputs", return_value=(DATA, BUNDLE)):
            self.child.side_effect = FileNotFoundError()
            self.assertEqual(genuine_control(args), 2)
            self.child.assert_called_once_with(["gh", "--version"], shell=False,
                                               stdin=subprocess.DEVNULL, capture_output=True,
                                               timeout=60, check=False)

    @patch("builtins.print")
    def test_controls_change_one_input_and_never_pass_generic_failure(self, output):
        args = SimpleNamespace(case="dev-454", archive=None, bundle=None)
        good = completed(json.dumps([row(self.policy)]).encode())
        version = completed(b"gh version test")
        with patch.object(proof, "CASES", {args.case: self.policy}), patch.object(
                proof, "inputs", return_value=(DATA, BUNDLE)):
            for label in CONTROLS:
                args.control = label
                calls = []

                def child(argv, **kwargs):
                    if argv == ["gh", "--version"]:
                        return version
                    calls.append((Path(argv[3]).read_bytes(), Path(argv[7]).read_bytes(),
                                  argv[5], argv[9], argv[11], argv[13], argv[15]))
                    return good if len(calls) == 1 else completed(b"", 1)

                self.child.side_effect = child
                self.assertEqual(genuine_control(args), 2)
                self.assertEqual(len(calls), 2)
                changed = [i for i, pair in enumerate(zip(*calls)) if pair[0] != pair[1]]
                self.assertEqual(changed, [CONTROLS.index(label)])
            self.child.side_effect = [version, good, version, good]
            self.assertEqual(genuine_control(args), 1)


CONTROLS = ("subject", "bundle", "repository", "workflow", "ref", "commit", "issuer")


def genuine_control(args):
    """Selected only by direct invocation with explicit local paths."""
    policy = proof.CASES[args.case]
    try:
        data, bundle = proof.inputs(policy, args.archive, args.bundle)
    except (OSError, ValueError) as error:
        print("INCONCLUSIVE", error)
        return 2

    first = proof.assess(policy, data, bundle)
    print(json.dumps(dict(first, case=args.case, control="baseline")))
    if first["status"] != "VERIFIED":
        return proof.EXIT[first["status"]]
    alternatives = {
        "repository": "victorbonnet/other",
        "workflow": policy.workflow + ".other",
        "ref": "refs/heads/other",
        "commit": "0" * 40,
        "issuer": "https://issuer.invalid",
    }
    if args.control == "subject":
        data = bytes([data[0] ^ 1]) + data[1:]
    elif args.control == "bundle":
        bundle = b"{}"
    else:
        policy = replace(policy, **{args.control: alternatives[args.control]})
    log = dict(proof.diagnostic(), control=args.control, case=args.case,
               archive_sha256=proof.digest(data), bundle_sha256=proof.digest(bundle))
    # Exercise gh itself, even on changed bytes that fail our local pin.
    try:
        result = proof.run_gh(policy, data, bundle, log)
    except (OSError, ValueError, subprocess.SubprocessError) as error:
        print(json.dumps(dict(log, reason=str(error))))
        return 2
    if log["version"]["stdout"] != first["version"]["stdout"]:
        print(json.dumps(dict(log, reason="verifier version changed")))
        return 2
    if result.returncode == 0:
        print(json.dumps(dict(log, reason="unexpected verifier success")))
        return 1
    message = result.stderr.decode("utf-8", "replace").strip()
    field_errors = {
        "repository": "SourceRepositoryURI",
        "ref": "SourceRepositoryRef",
        "commit": "SourceRepositoryDigest",
        "issuer": "Issuer",
    }
    if args.control in field_errors:
        field = field_errors[args.control]
        expected_value = alternatives[args.control]
        if args.control == "repository":
            expected_value = f"https://github.com/{expected_value}"
        if message.startswith(f"Error: expected {field} to be {expected_value}, got "):
            print(json.dumps(dict(log, status="REFUSED", reason="specific policy mismatch")))
            return 0
    if args.control == "bundle" and message.startswith(
            "Error: error getting bundle version: validation error: unsupported media type:"):
        print(json.dumps(dict(log, status="REFUSED", reason="specific invalid bundle")))
        return 0
    print(json.dumps(dict(log, reason="review stderr for the specific rejection")))
    # A nonzero exit alone never passes a reason-specific security control.
    return 2


if __name__ == "__main__":
    raise SystemExit(genuine_control(proof.arguments(CONTROLS)))
