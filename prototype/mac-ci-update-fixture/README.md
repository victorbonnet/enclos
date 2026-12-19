# A launchd and Seatbelt fixture on CI's hosted macOS runners

A feasibility fixture for the prototype slice of the proposed [ADR 0093](../../docs/adr/0093-enclos-updates-the-whole-host-and-restores-it-on-failure.md) (slice 3): before an update service is built, can the existing `test` job of `ci.yml` on its `macos-15` and `macos-26` runners load a real launchd service in the user's GUI domain, watch it start, restart and stop, and remove it again, and check a Seatbelt denial of an update folder against a host control? It changes no workflow, permission or production code, and installs nothing of enclos. The fixture is [`tests/mac_ci_update_fixture.rs`](../../tests/mac_ci_update_fixture.rs); `cargo test --workspace` in the `test` job runs it.

## Status

In [CI run 50543161113](https://github.com/victorbonnet/enclos/actions/runs/50543161113) on 19 December 2026, all three tests at the earlier revision `a70304dd493e7c4cbdf79d2ddac77d8961bd1bb6` passed on both hosted runners, `macos-15` (macOS 15.8.3, build 24H241) and `macos-26` (macOS 26.7.3, build 25G342). That run predates the diagnostic changes below.

Both runners reported the `Aqua` manager and a GUI domain. The helper started at load, restarted after SIGKILL and stayed stopped for 12 seconds after SIGTERM and exit 0. Both runs verified successful cleanup of the service, helpers and temporary directory. The host could read, list and write the update folder. The fixture's Seatbelt rules denied all three operations and allowed a write elsewhere.

This establishes feasibility for the isolated fixture only. It does not demonstrate update recovery, power-loss behavior, enforcement by enclos's compiled policy or completion of slice 3.

## The tests

| Test | Where it runs | What it does |
| --- | --- | --- |
| `a_test_owned_launchd_service_runs_restarts_stops_and_leaves_nothing_in_the_gui_domain` | macOS only, and only with `GITHUB_ACTIONS=true`, `RUNNER_ENVIRONMENT=github-hosted` and `ENCLOS_HOST_SERVICE_PROBES=1` (the `test` job sets it). Without the variable it skips with a line saying so, and fails in GitHub Actions, as the host-service probes do. | Reports the launchd manager and GUI-domain presence. Fails if the domain cannot be queried. Checks the label is free (exit 113), lints the job file, `bootstrap`s it, waits for the helper to run and record its start, sends it SIGKILL (interruption 1) and waits for launchd to start a new helper, sends that one SIGTERM (interruption 2), which it answers with exit 0, and checks launchd keeps the service loaded and does not start it for 12 s. Then `bootout`, waits for exit 113, and checks both helpers' pids are gone, the domain no longer names the label, the other install's folder is still empty and the fixture's folder is removed. |
| `seatbelt_refuses_the_fixture_update_folder_that_the_host_reads_and_writes` | macOS, every run (it acts on nothing outside its temporary folder) | Host control: the test reads, lists and writes the install's `update/` folder. Then `sandbox-exec` with the fixture's own rules (`(allow default)` and a deny of `file-read*` and `file-write*` on that folder) runs a script that prints a marker, then tries the same read, listing and write, and a write elsewhere. Passes only on the marker, all three refused with `Operation not permitted`, the write elsewhere done, and the host seeing the folder unchanged. |
| `the_fixture_names_only_its_own_label_and_paths` | every system | Checks the label, the job file's paths, the two `ENCLOS_HOME` folders and the Seatbelt rules name only the fixture's own, and reads `launchctl print` fields from sample text. Starts no process. |
| `manager_diagnostics_only_use_known_names` | every system | Checks that an expected manager name is recognized and that numeric or multiline output becomes `unknown`. |

The macOS tests write short status messages directly to stderr with the tag `[mac-ci-fixture]`, even on passing runs. They report known manager names, GUI-domain availability and probe results. They omit user IDs, service targets, raw command output and journal contents.

## Safety boundaries

- **Test-owned only.** The label starts `test.enclos-fixture.mac-ci.` with the pid and a timestamp, never enclos's `enclos.` prefix, so no enclos command lists it and the fixture touches no service of enclos's. The job file stays in the test's temporary folder; nothing is written to `~/Library/LaunchAgents`, so nothing starts at a later login.
- **Two `ENCLOS_HOME` folders of its own.** The service runs with the first as `ENCLOS_HOME` and a `HOME` in the fixture; the second stands for another install and must stay empty.
- **An isolated helper.** `/bin/sh` running a script the test writes: it records starts, its pid, SIGTERM and a heartbeat in the first install's `update/` folder. No enclos binary, secret, credential or network.
- **At most two interruptions**, one SIGKILL and one SIGTERM, both to the fixture's own helper. Nothing here is a power cut, a reboot or a crash of launchd, and the fixture claims none.
- **Cleanup of its own only.** On success the launchd test checks that the service and both helpers are gone and explicitly closes the temporary directory and checks its removal. On failure, a guard attempts `bootout` for the fixture's label if removal is still pending. Both that attempt and `TempDir` cleanup on drop are best effort. The hosted run did not inject a cleanup failure or verify this path.
- **Not on a developer's Mac.** The launchd test runs only on a GitHub-hosted runner; elsewhere it says it was not run.

## What this does not show

- Nothing of enclos's update, its journal, restore or service (ADR 0093 is proposed and none of it is built). The job file copies the restart contract of `src/service/launchd.rs`, not its code.
- Nothing of enclos's compiled policy: the Seatbelt rules are the fixture's own, on `(allow default)`. That enclos hides the update folder from every sandbox is ADR 0093's proposal and is not built; it would need its own probe against the compiled policy.
- That launchd honours a one-second `ThrottleInterval`: the restart is awaited for up to 30 s and the no-restart check waits 12 s, past the default ten.
