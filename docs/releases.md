# Releases

See the [0.7.0 release notes](release-notes/0.7.0.md) for highlights, known gaps and upgrade guidance.

enclos 0.5.0 introduced CLI JSON schema 2, which 0.6.0 and 0.7.0 also use. In status output, read `dashboard_command` in place of the old `dashboard` URL field. It is null when the dashboard command is unavailable. Consumers that require schema 1 must handle version 2 before upgrading. 0.7.0 adds an `enclos` object, the version and build mark, to `status` and `doctor` output. See the [0.7.0 upgrade guidance](release-notes/0.7.0.md#upgrading) before upgrading an existing installation.

A release is a GitHub Release with three archives, each with its checksum beside it:

- `enclos-aarch64-apple-darwin.tar.gz`: for Apple silicon Macs running macOS 15 or later.
- `enclos-x86_64-unknown-linux-musl.tar.gz`: for Linux on x86_64.
- `enclos-aarch64-unknown-linux-musl.tar.gz`: for Linux on arm64 (aarch64), such as a Raspberry Pi with a 64-bit kernel.

Each archive holds one executable, `enclos`, at its root. Each `<archive>.sha256` holds the archive's SHA-256, in `shasum -a 256` format with the archive's name.

The Linux binaries are static, linked against musl rather than the host's glibc, so they load no library of the host's and run whatever glibc a distribution ships: Ubuntu 24.04 and 26.04, Debian 13 and 64-bit Raspberry Pi OS are the hosts enclos supports, and a 64-bit kernel with a 32-bit userland runs them too. What they do need of the host is outside the binary: systemd 254 or later, bubblewrap and user namespaces ([getting started](getting-started.md#linux-requirements)). musl reads no `/etc/nsswitch.conf`: the proxy resolves names through `/etc/hosts` and the servers in `/etc/resolv.conf` (on Ubuntu, systemd-resolved's local stub), not through NSS modules such as mDNS's for `.local` names, and a user missing from `/etc/passwd`, such as one from LDAP or systemd-homed, is recorded in the audit log as `unknown`.

[`install.sh`](../install.sh) always installs the latest release: the newest one published that is not a prerelease. It picks the archive for the host (on Linux, for the kernel's architecture), refuses to install when there is none, and never falls back to building from source. On Linux it warns, and still installs, when systemd is older than 254 or its version cannot be read, since enclos then refuses to start a session.

## Publishing one

1. In a release pull request, set the version in `Cargo.toml` (and `Cargo.lock`, with `cargo check`) and in the enclos plugin's two manifests, `plugins/enclos/.claude-plugin/plugin.json` and `plugins/enclos/.codex-plugin/plugin.json` (a test checks they match), and write its notes in `docs/release-notes/<version>.md`. That file becomes the release's notes as written. Since the pull request changes `Cargo.toml`, it runs `release.yml` as a dry run, which builds the candidate archives and fails when the notes are missing or empty.
2. Before merging, the owner runs the [manual end-to-end test](manual-e2e.md) on a Mac and on Linux with the candidate archives from that pull request's `release` workflow run (`gh run download <run id> -n release-<target>`).
3. Before merging, check the pull request, including the notes, the README, the guides and [`site/`](../site/), for text that is true only before the release is published, such as the installer still serving the previous version. The release is published from the merged commit, and such text would be false from then on.
4. Merge, and wait for CI to pass on `main`.
5. Push a tag named `v` and that version, such as `v0.1.0` for `0.1.0`, on the merged commit.

The tag runs [`release.yml`](../.github/workflows/release.yml). Three of its jobs are in two workflows it shares with [Dev builds](#dev-builds): **ci-passed** in [`ci-passed.yml`](../.github/workflows/ci-passed.yml), **build** and **try** in [`archives.yml`](../.github/workflows/archives.yml). **ci-passed** comes first: the `ci` workflow must have passed on the tagged commit on `main`. It waits for a run still going, and for ten minutes for a run not yet listed (a tag pushed together with its commit can be checked before that run exists). It refuses the tag when the run failed or was cancelled, or when there is still none; rerun `ci` on that commit, then rerun the release. A run on `main` is never cancelled by a later push.

**build**, once for each archive, with read access only, so dependency build scripts never see a token that can publish:

- refuses a tag that does not match the version in `Cargo.toml`;
- marks the build with its track, its [build number](#dev-builds) and its commit, with [`scripts/build-mark.sh`](../scripts/build-mark.sh), which refuses a shallow checkout, a commit that is not on `main`, and a number not higher than that of every other release; the packed binary's `enclos --json doctor` must give the same mark. A dry run's archives carry none, since their commit is not on `main`: that is the one difference between a candidate and its release;
- builds with the lockfile and the toolchain pinned in `rust-toolchain.toml`, natively on each architecture: on a macOS 26 runner with deployment target 15.0 (so the binary runs on macOS 15 and later), and checks that the binary is arm64; on GitHub's `ubuntu-24.04` and `ubuntu-24.04-arm` runners for the musl targets, with `musl-gcc` for the bundled SQLite, and checks that the binary is static (no program interpreter, no shared library) and for its architecture; and checks that each prints `enclos <version>`;
- packs it with [`scripts/package-release.sh`](../scripts/package-release.sh), the same script the installer tests use, then unpacks and runs the result; on Linux, the packed binary's `enclos doctor` must find bubblewrap running on the runner.

**try**, for the Linux archives, on hosts that did not build them: Ubuntu 26.04, and Debian 13 in a container on each architecture. Each runs `enclos --version` and `enclos doctor`, which must find bubblewrap running. A container shares the runner's kernel, so it shows Debian 13's userland only.

**notes**, once build and try have passed, with read access only: checks out the tagged commit without keeping its token, and picks `docs/release-notes/<version>.md` there with [`scripts/release-notes.sh`](../scripts/release-notes.sh), for the version build checked against the tag. A missing or empty file fails this job, so publish never runs and no release is created.

**publish**, which builds nothing and checks out nothing, once build, try and notes have passed, in the `release` environment, which it names; any required reviewers must be configured separately in GitHub ([who can change what ships](#who-can-change-what-ships)):

- checks that it received every archive and checksum, and each archive against its checksum;
- records a signed [build provenance attestation](https://docs.github.com/actions/security-for-github-actions/using-artifact-attestations) for each archive;
- runs for one release at a time, and refuses a version that would become the latest unless its commit comes after the latest release's, so that rerunning an older release's publish alone cannot put it back in front of `install.sh`;
- checks again that it received the notes, and stops before creating or publishing anything when they are missing or empty;
- uploads every asset to a draft release, downloads and compares them, then publishes it with the notes the notes job picked, set in the same edit that publishes it. It creates the release only when GitHub says there is none, titled with the tag and with those notes, and stops on any other error.

A version with a suffix, such as `0.2.0-rc.1`, is published as a prerelease and never becomes the latest; its notes are `docs/release-notes/0.2.0-rc.1.md`, never the stable version's. Build metadata, as in `0.2.0+build.1` or `0.2.0-rc.1+build.1`, is part of the version and of its notes file's name (`docs/release-notes/0.2.0+build.1.md`), and does not make a prerelease. A stable version becomes the latest, so publish stable versions in increasing order.

If a step fails, the release stays a draft. Rerunning the workflow replaces that draft's assets and publishes it with the notes from the tagged commit, replacing whatever notes the draft had, including any edited on GitHub; it refuses to touch a published release. GitHub allows a rerun only up to 30 days after the run first started ([re-running workflows](https://docs.github.com/en/actions/how-tos/manage-workflow-runs/re-run-workflows-and-jobs)); the run's artifacts follow the repository's retention setting, so they can expire before then or outlive it. When publish has no notes artifact, its step that downloads the notes fails before it checks, creates or edits anything, and the draft stays a draft with its notes unchecked. Within the 30 days, rerun all jobs, so the notes job picks the notes again; that rebuilds the archives too, and the draft gets the new ones. Past the 30 days, stop: change nothing (leave the draft, its assets and the tag as they are, and publish nothing by hand) and ask the owner how to proceed. A manual run of the workflow does not help, since it never publishes.

A pull request that changes `release.yml` or a workflow it shares, the packaging, mark or notes script, the toolchain or the dependencies runs build, try and notes as a dry run, for the version in `Cargo.toml`, and so can a manual run of the workflow: ci-passed checks nothing and nothing is published. Its archives are the candidates for the manual end-to-end test. CI's `musl` job runs the test suite against the musl build on both architectures on every change.

A dry run's archives stay unmarked, on purpose. The mark script accepts only commits already on `main`, and numbers builds there; a pull request's merge commit is not on `main` yet, so it cannot have a valid Dev build identity. The marked packaging path first runs on `main`, in a Dev build, and a failure there publishes nothing. The first Dev run on `main` to cover marked packaging was [run 51856258847](https://github.com/victorbonnet/enclos/actions/runs/51856258847), Dev build 483 on commit `46e41b5d`. Its macOS archive and attestation are kept in [`tests/fixtures/marked-macos-dev-483/`](../tests/fixtures/marked-macos-dev-483/), and a test in `src/build/archive/tests.rs` replays both, offline, through the update archive check. That shows the check accepts a real marked archive and its real attestation; enclos still does not offer updates.

## Dev builds

Every commit of `main` that passed CI is also published, with the two exceptions below, as a Dev build ([ADR 0092](adr/0092-a-host-follows-one-update-track-and-never-goes-back.md), proposed): a GitHub prerelease of its own, tagged `dev-<build number>`, with the same three archives as a release. No one has tested it by hand. It never becomes the latest release, so `install.sh` never installs it, and enclos does not offer it yet.

The **build number** is how many commits `main` has up to the one built. It orders releases and Dev builds together: a release contains every Dev build with its number or a lower one. `enclos --version` of a Dev build gives its number and commit, such as `enclos 0.6.0 (Dev build 412, 1a2b3c4d)`, where `0.6.0` is the version in `Cargo.toml`, the last release's until the next is prepared. A release gives its version alone. `enclos --json status` and `enclos --json doctor` give both as `enclos.build`, which is null for a build made elsewhere, such as with cargo.

[`dev.yml`](../.github/workflows/dev.yml) runs on each push to `main`:

- **ci-passed** waits for the `ci` run on that commit, as for a release. When it did not pass, the rest is skipped and no Dev build is made; rerun `ci`, then this workflow.
- **build** and **try** are a release's own, in `archives.yml`.
- **publish**, for one build at a time, checks the archives, and publishes nothing, with a warning, in two cases: a Dev build with the same or a higher number is out, which contains this commit; or the workflow files on `main` changed since this commit, as GitHub then [refuses a release](https://docs.github.com/en/rest/releases/releases) there to a workflow's own token, and the next commit's build contains this one. Otherwise it attests each archive, uploads to a draft, downloads and compares, then publishes. The notes list the titles of the changes since the Dev build before, the last 500 at most.
- **prune** removes Dev builds older than 30 days, with their tags, and drafts over a day old once a later build is out. The newest stays, and neither a release nor anything a person made is touched.

Three things follow for `main`:

- **A merged migration is a shipped one.** Never edit it, only add another: a host may run a Dev build that has it already.
- Squash merges only, and never rewrite its history: either would break the order of build numbers.
- A failed publish leaves a draft. Rerun the workflow to finish it, unless a later build is out.

## Checking one

The checksum sits in the same release as the archive, so it detects a corrupted download, not a replaced release. The attestation says which workflow run, commit and repository built the archive:

```bash
gh attestation verify enclos-aarch64-apple-darwin.tar.gz --repo victorbonnet/enclos
```

The same works for each Linux archive, and for a Dev build's.

`install.sh` makes this check when the GitHub CLI is there and signed in, and holds it to `release.yml` and the release's own tag: when it fails, nothing is installed. Without the CLI it installs after the checksum alone and says that it did not check who built the archive.

## Who can change what ships

Every commit of `main` that passes CI ships as a Dev build, so whoever can merge to `main` can ship. The attestation shows where a build came from, not that a person read the change. [`CODEOWNERS`](../.github/CODEOWNERS) names an owner for selected paths, including paths related to isolation, keys, builds and publishing. A CODEOWNERS entry by itself does not require review; the settings described below are intended configuration, not a statement that their current state was verified:

- the `main` ruleset requires a pull request approved by a code owner, dismisses an approval when new commits are pushed, and lets only the owner bypass it, for pull requests alone (GitHub does not let authors approve their own);
- a tag ruleset lets only the owner create, move or delete `v*` tags;
- the publish job runs in the `release` environment, whose required reviewers must be configured separately in GitHub Settings → Environments; naming the environment in the workflow does not itself configure reviewers;
- releases are immutable, so a published asset cannot be replaced.

The macOS binary is not signed with an Apple Developer ID or notarized. `curl` does not mark what it downloads for Gatekeeper, so the installed binary runs without a prompt; a browser download would be blocked.

## The website

[`pages.yml`](../.github/workflows/pages.yml) publishes [`site/`](../site/) and `install.sh` to <https://enclos.dev/> on every change to them on `main`, so the install command always serves the installer on `main`. It needs the repository's Pages source set to GitHub Actions and its custom domain (`enclos.dev`) set under Settings → Pages, once each. The `victorbonnet.github.io/enclos` address redirects there.
