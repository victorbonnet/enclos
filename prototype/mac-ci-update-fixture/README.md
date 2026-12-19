# A launchd and Seatbelt fixture on CI's hosted macOS runners

A feasibility fixture for the prototype slice of the proposed [ADR 0093](../../docs/adr/0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md) (slice 3): before an update service is built, can the existing `test` job of `ci.yml` on its `macos-15` and `macos-26` runners load a real launchd service in the user's GUI domain, watch it start, restart and stop, and remove it again, and check a Seatbelt denial of an update folder against a host control? It changes no workflow, permission or production code, and installs nothing of enclos. The fixture is [`tests/mac_ci_update_fixture.rs`](../../tests/mac_ci_update_fixture.rs); `cargo test --workspace` in the `test` job runs it.

## Status

To verify. No macOS run of this fixture is recorded yet; its results go here once hosted CI has run it at an exact head. Only the platform-independent test has run, on Linux.

## The tests

| Test | Where it runs | What it does |
| --- | --- | --- |
| `a_test_owned_launchd_service_runs_restarts_stops_and_leaves_nothing_in_the_gui_domain` | macOS only, and only with `GITHUB_ACTIONS=true`, `RUNNER_ENVIRONMENT=github-hosted` and `ENCLOS_HOST_SERVICE_PROBES=1` (the `test` job sets it). Without the variable it skips with a line saying so, and fails in GitHub Actions, as the host-service probes do. | Reports `sw_vers`, `launchctl managername` and the head of `launchctl print gui/<uid>`; fails if the domain is absent. Checks the label is free (exit 113), lints the job file, `bootstrap`s it, waits for the helper to run and record its start, sends it SIGKILL (interruption 1) and waits for launchd to start a new helper, sends that one SIGTERM (interruption 2), which it answers with exit 0, and checks launchd keeps the service loaded and does not start it for 12 s. Then `bootout`, waits for exit 113, and checks both helpers' pids are gone, the domain no longer names the label, the other install's folder is still empty and the fixture's folder is removed. |
| `seatbelt_refuses_the_fixture_update_folder_that_the_host_reads_and_writes` | macOS, every run (it acts on nothing outside its temporary folder) | Host control: the test reads, lists and writes the install's `update/` folder. Then `sandbox-exec` with the fixture's own rules (`(allow default)` and a deny of `file-read*` and `file-write*` on that folder) runs a script that prints a marker, then tries the same read, listing and write, and a write elsewhere. Passes only on the marker, all three refused with `Operation not permitted`, the write elsewhere done, and the host seeing the folder unchanged. |
| `the_fixture_names_only_its_own_label_and_paths` | every system | Checks the label, the job file's paths, the two `ENCLOS_HOME` folders and the Seatbelt rules name only the fixture's own, and reads `launchctl print` fields from sample text. Starts no process. |

What each macOS test sees goes straight to stderr, tagged `[mac-ci-fixture]`, which `cargo test` does not capture, so the `test` job's log shows it for a passing test too.

## Safety boundaries

- **Test-owned only.** The label starts `test.enclos-fixture.mac-ci.` with the pid and a timestamp, never enclos's `enclos.` prefix, so no enclos command lists it and the fixture touches no service of enclos's. The job file stays in the test's temporary folder; nothing is written to `~/Library/LaunchAgents`, so nothing starts at a later login.
- **Two `ENCLOS_HOME` folders of its own.** The service runs with the first as `ENCLOS_HOME` and a `HOME` in the fixture; the second stands for another install and must stay empty.
- **An isolated helper.** `/bin/sh` running a script the test writes: it records starts, its pid, SIGTERM and a heartbeat in the first install's `update/` folder. No enclos binary, secret, credential or network.
- **At most two interruptions**, one SIGKILL and one SIGTERM, both to the fixture's own helper. Nothing here is a power cut, a reboot or a crash of launchd, and the fixture claims none.
- **Cleanup of its own only.** `bootout` names only the fixture's label, also when the test fails part way (a drop guard); then the temporary folder is removed. Cleanup is checked, not assumed.
- **Not on a developer's Mac.** The launchd test runs only on a GitHub-hosted runner; elsewhere it says it was not run.

## What this does not show

- Nothing of enclos's update, its journal, restore or service (ADR 0093 is proposed and none of it is built). The job file copies the restart contract of `src/service/launchd.rs`, not its code.
- Nothing of enclos's compiled policy: the Seatbelt rules are the fixture's own, on `(allow default)`. That enclos hides the update folder from every sandbox is ADR 0093's proposal and is not built; it would need its own probe against the compiled policy.
- That launchd honours a one-second `ThrottleInterval`: the restart is awaited for up to 30 s and the no-restart check waits 12 s, past the default ten.
- A runner that has no GUI domain fails the launchd test with the `launchctl print` output; if that happens, the answer to the feasibility question is no on that runner, and this README records it rather than the test being weakened.
