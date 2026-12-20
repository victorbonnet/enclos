"""Diagnostic only. Treat the adjacent fixture policy and installed gh as trusted."""

import argparse
from dataclasses import dataclass
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from types import MappingProxyType


ARCHIVE_LIMIT = 30_000_000
BUNDLE_LIMIT = 4_000_000
EXIT = {"VERIFIED": 0, "REFUSED": 1, "INCONCLUSIVE": 2}


@dataclass(frozen=True)
class Policy:
    repository: str
    issuer: str
    predicate: str
    target: str
    track: str
    workflow: str
    ref: str
    commit: str
    sha256: str

    @property
    def asset(self):
        return f"enclos-{self.target}.tar.gz"


def unique_keys(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("ambiguous JSON")
    return obj


def load_cases():
    data = json.loads(Path(__file__).with_name("fixtures.json").read_text("utf-8"),
                      object_pairs_hook=unique_keys)
    cases = data.pop("cases")
    return MappingProxyType({key: Policy(**data, **case) for key, case in cases.items()})


CASES = load_cases()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def snapshot(path, limit):
    if not path.is_file():
        raise ValueError("expected regular file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("empty or oversized input")
    return data


def inputs(policy, archive, bundle):
    data = snapshot(archive, ARCHIVE_LIMIT)
    if digest(data) != policy.sha256:
        raise ValueError("pinned archive unavailable")
    return data, snapshot(bundle, BUNDLE_LIMIT)


def invoke(argv, log):
    log["argv"] = argv
    try:
        result = subprocess.run(argv, shell=False, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=60, check=False)
    except subprocess.TimeoutExpired as error:
        log.update(exit=None, stderr=(error.stderr or b"").decode("utf-8", "replace"))
        raise
    log.update(exit=result.returncode, stderr=result.stderr.decode("utf-8", "replace"))
    return result


def run_gh(policy, data, bundle, log):
    version = invoke(["gh", "--version"], log.setdefault("version", {}))
    if version.returncode or not version.stdout.startswith(b"gh version "):
        raise ValueError("gh version unavailable")
    log["version"]["stdout"] = version.stdout.decode("utf-8").strip()
    with tempfile.TemporaryDirectory(prefix="attestation-") as directory:
        archive_path = Path(directory).absolute() / policy.asset
        bundle_path = archive_path.with_name("bundle.jsonl")
        for path, content in ((archive_path, data), (bundle_path, bundle)):
            with path.open("xb") as stream:
                stream.write(content)
        argv = [
            "gh", "attestation", "verify", str(archive_path),
            "--repo", policy.repository, "--bundle", str(bundle_path),
            "--signer-workflow", policy.workflow, "--source-ref", policy.ref,
            "--source-digest", policy.commit, "--cert-oidc-issuer", policy.issuer,
            "--predicate-type", policy.predicate, "--format", "json",
        ]
        result = invoke(argv, log)
        if (snapshot(archive_path, ARCHIVE_LIMIT) != data
                or snapshot(bundle_path, BUNDLE_LIMIT) != bundle):
            raise ValueError("temporary inputs changed")
        return result


def invalid_constant(value):
    raise ValueError("non-JSON number")


def claims(stdout, asset):
    rows = json.loads(stdout.decode("utf-8"), object_pairs_hook=unique_keys,
                      parse_constant=invalid_constant)
    if not isinstance(rows, list) or len(rows) != 1:
        raise ValueError("expected one verified statement")
    verified = rows[0]["verificationResult"]
    cert = verified["signature"]["certificate"]
    statement = verified["statement"]
    subjects = statement["subject"]
    if not isinstance(subjects, list):
        raise ValueError("invalid subjects")
    # Publishers can attest several targets in one statement.
    matches = [s for s in subjects if s["name"] == asset]
    if len(matches) != 1:
        raise ValueError("missing or ambiguous asset")
    fields = {
        "repository": cert["sourceRepositoryURI"],
        "workflow": cert["subjectAlternativeName"],
        "issuer": cert["issuer"],
        "ref": cert["sourceRepositoryRef"],
        "commit": cert["sourceRepositoryDigest"],
        "predicate": statement["predicateType"],
        "subject": matches[0]["digest"]["sha256"],
    }
    if not all(isinstance(s, str) and s.strip() for s in fields.values()):
        raise ValueError("missing claim")
    if not re.fullmatch("[0-9a-f]{64}", fields["subject"]):
        raise ValueError("invalid subject digest")
    return fields


def observe_mark(data):
    """Deliberately leave the mark unassessed."""


def diagnostic():
    return {"status": "INCONCLUSIVE", "mark": "unassessed", "roots": "gh defaults"}


def assess(policy, data, bundle, *, verifier=run_gh, observer=observe_mark):
    log = diagnostic()
    log.update(archive_sha256=digest(data), bundle_sha256=digest(bundle))
    if log["archive_sha256"] != policy.sha256:
        return dict(log, reason="pinned archive unavailable")
    try:
        result = verifier(policy, data, bundle, log)
    except Exception as error:
        return dict(log, reason=f"verifier unavailable or failed ({type(error).__name__})")
    if result.returncode:
        # gh has no reason-specific exit codes. Preserve stderr for review.
        return dict(log, reason="unclassified verifier failure")
    try:
        actual = claims(result.stdout, policy.asset)
    except (ValueError, KeyError, TypeError, RecursionError, AttributeError):
        return dict(log, reason="missing, malformed or ambiguous claims")
    log["claims"] = actual
    expected = {
        "repository": f"https://github.com/{policy.repository}",
        "workflow": f"https://github.com/{policy.workflow}@{policy.ref}",
        "issuer": policy.issuer,
        "ref": policy.ref,
        "commit": policy.commit,
        "predicate": policy.predicate,
        "subject": digest(data),
    }
    wrong = [field for field in expected if actual[field] != expected[field]]
    if wrong:
        return dict(log, status="REFUSED", reason="mismatch", fields=wrong)
    observer(data)
    return dict(log, status="VERIFIED")


def arguments(controls=None):
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("--case", required=True, choices=CASES)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--bundle", required=True, type=Path)
    if controls:
        parser.add_argument("--control", required=True, choices=controls)
    return parser.parse_args()


def main():
    try:
        args = arguments()
        policy = CASES[args.case]
        try:
            data, bundle = inputs(policy, args.archive, args.bundle)
        except (OSError, ValueError) as error:
            log = dict(diagnostic(), reason=str(error))
        else:
            log = assess(policy, data, bundle)
        print(json.dumps(dict(log, case=args.case)))
        return EXIT[log["status"]]
    except Exception as error:
        print(json.dumps(dict(diagnostic(), reason=f"diagnostic error ({type(error).__name__})")))
        return EXIT["INCONCLUSIVE"]


if __name__ == "__main__":
    raise SystemExit(main())
