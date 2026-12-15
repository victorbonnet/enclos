---
status: proposed
---

# A host follows one update track and never goes back

enclos has releases, and everything since the last one is on `main`, where only a person who builds from source gets it. Nothing tells a host that a newer enclos exists. A person should be able to choose how early they get changes, from the app or the host, and see when there is something to install. Installing it is [0093](0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md).

## Decision (proposed)

- **One track per host.** A host follows **Release**, the default, or **Dev**, which a person opts into after a warning that its builds have had no manual test. It is the host's and not a sandbox's, because one binary, one bridge and one state database serve every sandbox. The host's person changes it from a paired device, or the user with `enclos update --track release|dev`. Changing it installs nothing, and is an audit entry.
- **A track chooses enclos alone**: its binary and the channel plugins the binary carries. Runtimes keep following their own latest release ([0074](0074-a-sandboxs-runtime-is-updated-on-request-and-restarts-at-once.md)).
- **Dev is every commit of `main` that passed CI**, built, checked and attested as a release is, and published as a GitHub prerelease of its own, tagged `dev-<build number>`. A prerelease is never GitHub's latest, so `install.sh` still installs the latest release. Only the newest is offered; older ones are removed after 30 days. A commit whose build ends after a later one is out, or after `main` changed its workflows, which GitHub then lets no workflow publish, has none of its own: the next build contains it.
- **Builds are ordered by build number**: how many commits `main` has up to the one built. `main` takes squash merges only and a release is tagged only on a commit of `main`, so a release and a Dev build compare by that one number, and a release contains every Dev build with the same number or a lower one. The build carries its number, its commit and whether the release or Dev workflow made it. `enclos --version` shows the commit of a Dev build.
- **Only a higher build number is offered.** A host with the same number as its track's newest build is up to date. A host that goes from Dev back to Release keeps the build it has until a release contains it, and says it is waiting for the next release. An older enclos refuses a newer state database, so going back would mean losing what was written since.
- **A merged migration is a shipped migration.** Once Dev builds are published, a migration on `main` is never edited, only followed by another, as a released one is today. The same holds for what the bridge's database and the files in sandbox homes are made into.
- **A build made elsewhere is never replaced.** A binary without the mark of either workflow, such as one built with cargo, is told what its track offers and how to install it, and is offered no update.
- **Looking is the host's.** The host asks GitHub over HTTPS, keeps the answer six hours and a failure half an hour, as for runtimes, and says "cannot tell" when it does not know. `enclos_releases = false` in `config.toml` turns it off. Nothing about the host is sent beyond the request itself.
- **It is shown, not pushed.** `enclos status` and the app's host and sandbox pages say that an update is available. No notification is sent for it: Dev may have several a day.

Built so far: the mark each build carries, and the Dev builds (`docs/releases.md`). No host follows a track yet.

## Runtimes

Generic: a track names no runtime and is the same for Hermes and OpenClaw. What an update does to each one's channel plugin is in [0093](0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md).

## Considered options

- **A track for each sandbox.** It would need a binary, a state database and a bridge for each, and a sandbox is only a policy and a home on a shared install.
- **A nightly Dev build.** Fewer builds, but a fix waits up to a day, and the app offers only the newest anyway.
- **One `dev` release whose files are replaced.** A host could read the checksum of one build and the archive of the next.
- **Going back to the older release at once.** It needs a way to undo each migration, or loses data.
- **Calling it a channel.** In enclos a channel is a messaging service.

## Consequences

- Each change on `main` reaches the hosts on Dev without the manual end-to-end test. CI is what stands in front of them.
- A shallow checkout gives a wrong build number, so the workflows fetch the whole history of `main`, and do not publish a number not higher than the last of the same track. A release usually has the number of a Dev build already published.
- Rewriting the history of `main`, or allowing merge or rebase merges, would break the order.
