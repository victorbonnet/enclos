# Genuine Linux Dev 498 preflight fixture

This fixture is the original x86_64 Linux-musl asset from the Enclos Dev
prerelease `dev-498`, with its original GitHub provenance bundle. It was not
modified, re-signed, or locally marked. The archive's SHA-256 is
`6612aaa38c8211eea884c4b6f40296ce73600597b24a7fbbe81485b87809b721`; the
bundle SHA-256 is
`861f8b3746ad20768ef2e17d40a23f2cb53054c0a070211b329ecf9cd849321c`.

The independent source verification used:

```sh
gh attestation verify enclos-x86_64-unknown-linux-musl.tar.gz \
  --repo victorbonnet/enclos \
  --bundle attestation.jsonl \
  --signer-workflow victorbonnet/enclos/.github/workflows/dev.yml \
  --source-ref refs/heads/main \
  --source-digest ed08350c91d916e9ebc18cb789b76c59b6cff756 \
  --format json
```

This fixture is consumed only by test-only simulated-host checks that call
real archive/provenance preflight and fixed inert ports. It does not prove
that a workflow-marked executable containing the current entry was run, nor
production entry acceptance or end-to-end update readiness.
