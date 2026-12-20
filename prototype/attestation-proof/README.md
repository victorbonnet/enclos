# Stage 3 archive provenance diagnostic

This standalone experiment asks whether GitHub CLI authenticates one of two
historical Linux archives under the policy in [fixtures.json](fixtures.json).
It never unpacks or runs the candidate. The mark stays **unassessed** in every
outcome. The observer is a no-op, with no dependency on the static mark proof.
No result permits installation, stops a service or establishes the proposed
[host update design](../../docs/adr/0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md).

## Local regression tests

From the repository root, with Python 3 and its standard library, run

```sh
python3 -I -B -m unittest discover -s prototype/attestation-proof -v
```

Discovery uses synthetic bytes and mocked subprocesses throughout. It checks
argument construction, bounds, temporary copies and cleanup, claim comparisons,
observer order and control selection. It provides no signature evidence.

## Genuine inputs (separate authorization required)

Use an isolated environment with a trusted Python, installed GitHub CLI,
PATH, configuration, working directory and temporary storage. Keep the reviewed
scripts and policy together. The two selectors pin the archive SHA-256, full
source commit, source ref and workflow independently of the supplied files.
The expected track and target describe the cases only. The policy file is
part of the trusted code and supplies no trust roots.

Use existing permitted originals when available. For separately authorized
acquisition, run each pair in its own empty disposable directory outside the
checkout. Keep the original JSON lines bundle alongside the archive. The
examples below use the local name `bundle.jsonl` for that file.

```sh
gh release download dev-454 --repo victorbonnet/enclos --pattern enclos-x86_64-unknown-linux-musl.tar.gz
gh attestation download enclos-x86_64-unknown-linux-musl.tar.gz --repo victorbonnet/enclos
```

```sh
gh release download v0.6.0 --repo victorbonnet/enclos --pattern enclos-x86_64-unknown-linux-musl.tar.gz
gh attestation download enclos-x86_64-unknown-linux-musl.tar.gz --repo victorbonnet/enclos
```

If retrieval is refused, the release has expired or the originals are missing,
stop and record an inconclusive case. Do not retry through another route,
substitute another build, generate a release or change trust configuration.

From the repository root, substitute the actual local paths and run each
authorized baseline separately.

```sh
python3 -I -B prototype/attestation-proof/verify_fixture.py --case dev-454 --archive /fixtures/dev-454/enclos-x86_64-unknown-linux-musl.tar.gz --bundle /fixtures/dev-454/bundle.jsonl
python3 -I -B prototype/attestation-proof/verify_fixture.py --case v0.6.0 --archive /fixtures/v0.6.0/enclos-x86_64-unknown-linux-musl.tar.gz --bundle /fixtures/v0.6.0/bundle.jsonl
```

Retain the JSON privately for review. It includes the attempted commands,
version, exit status, stderr, root mode, input hashes and available checked
claims. Review stderr for sensitive details before sharing. Check the installed
version's flags and output against the [GitHub CLI manual](https://cli.github.com/manual/gh_attestation_verify)
and [Sigstore certificate fields](https://pkg.go.dev/github.com/sigstore/sigstore-go/pkg/fulcio/certificate).
Compatibility with genuine inputs remains to be demonstrated.

| Baseline status | Exit | Evidence |
| --- | --- | --- |
| VERIFIED | 0 | Successful verifier, one verification result, exact certificate identity and predicate, one subject named for the asset with the SHA-256 of the pinned bytes |
| REFUSED | 1 | A returned claim disagrees with the fixed policy or snapshot digest |
| INCONCLUSIVE | 2 | Missing, oversized, empty or changed inputs, unavailable verifier, timeout, unclassified nonzero exit, or malformed, missing or ambiguous evidence |

Other named targets may share the statement. A matching digest under another
name cannot satisfy this check. The source commit comes from the certificate's
source repository digest. The signer workflow digest and the contents of the
predicate cannot supply it.

## Opt-in negative controls

Direct invocation of the test file selects one real control. For example,

```sh
python3 -I -B prototype/attestation-proof/test_verify_fixture.py --case dev-454 --archive /fixtures/dev-454/enclos-x86_64-unknown-linux-musl.tar.gz --bundle /fixtures/dev-454/bundle.jsonl --control subject
python3 -I -B prototype/attestation-proof/test_verify_fixture.py --case v0.6.0 --archive /fixtures/v0.6.0/enclos-x86_64-unknown-linux-musl.tar.gz --bundle /fixtures/v0.6.0/bundle.jsonl --control issuer
```

For each authorized case select one of `subject`, `repository`, `workflow`,
`ref`, `commit`, `issuer` or `bundle`. Each invocation first requires a genuine
VERIFIED baseline. It then changes just one input in memory and calls the
verifier directly, without the observer. The subject control flips one byte
and retains the original bundle. The bundle control replaces the bundle with
an empty JSON object. The others change one expected flag. The originals
and baseline policy remain unchanged across invocations.

Unexpected verifier success fails the control (exit 1). A nonzero verifier exit
is **REFUSED** (exit 0) only for the narrowly matched GH error that names the
changed repository, ref, commit, issuer or invalid bundle. Every other nonzero
exit is **INCONCLUSIVE** (exit 2), including generic failures, lookup errors,
missing roots and the observed subject/workflow errors. There is no pass based
on exit code alone. Compare both records, including versions, argv and digests.
Stop on access refusal. The run outcomes below distinguish specific refusals
from inconclusive results.

## Observed Linux run (2026-12-20)

Revision: `7205f7ce42ca93f72cb8f3e75f2ce62c694df11a` (before this diagnostic's local changes). Python `3.14.9`; GitHub CLI `2.104.0` (`gh --version`). `gh attestation verify --help` documented the `--bundle`, `--repo`, `--signer-workflow`, `--source-ref`, `--source-digest`, `--cert-oidc-issuer`, `--predicate-type` and JSON flags used here. Both official original archive/bundle pairs were downloaded into separate disposable scratch directories, matched the pinned archive digests, and were verified by the exact commands above. Both baselines returned `VERIFIED`/exit 0 with source, workflow, issuer, ref, predicate and exact archive subject digest matching fixed policy. Mark remained unassessed. No executable archive member was run.

Ran the direct control command for each case with each `--control` value: `subject`, `repository`, `workflow`, `ref`, `commit`, `issuer`, and `bundle` (14 control invocations, each first re-running its genuine baseline). `repository`, `ref`, `commit`, `issuer` and invalid-bundle controls returned `REFUSED`/exit 0 for each case, with `gh` stderr naming the changed repository/ref/digest/issuer or invalid bundle media type. For both cases the one-byte altered-subject control and wrong-workflow control returned `INCONCLUSIVE`/exit 2: `gh` stderr was only `Error: verifying with issuer "sigstore.dev"`, not a reason-specific digest/workflow rejection. These are not passes and establish no specific subject/workflow enforcement. All cases used the same `gh` version and default configured roots. Real runs do not establish independently bootstrapped roots, trust lifecycle, immutable production staging, macOS behavior or a marked positive.

The isolated unit suite was rerun on commit `fa6a7b6a1be` (13 tests passed). The clean committed code reproduced both baseline results and all 14 controls on that same head: five controls were specifically REFUSED per case; subject and workflow remained INCONCLUSIVE per case with only `Error: verifying with issuer "sigstore.dev"`. No verifier outcome was counted as a pass when inconclusive. The command paths in this evidence were local scratch paths; substitute equivalent original files as documented.

## Limits

The archive and bundle reads stop after 30,000,000 and 4,000,000 bytes
respectively, plus one byte to detect overflow. The verifier receives closed
copies in a fresh private directory. Both copies are compared again before
cleanup. The observer receives the original immutable archive bytes only
after verification and subject comparison. This assumes no untrusted writers.
Temporary paths and before/after checks cannot establish immutable staging,
concurrent replacement safety or continuity through installation.

The diagnostic trusts the installed verifier and its default Sigstore roots,
GitHub Actions and OIDC, repository and workflow control, the publisher and
the build artifact transfer. Root access may require network connectivity.
Bundle verification checks historical names. Current ownership, root bootstrap,
rotation, freshness, revocation, runner restrictions, build integrity, safe
execution, machine architecture, mark agreement, downgrade prevention and
recovery all need separate evidence.
