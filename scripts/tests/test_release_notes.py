"""Tests for scripts/release-notes.sh and the release workflow steps that
pick a release's version, its notes and create the release (standard library
only).

The workflow tests run the `run:` blocks of .github/workflows/release.yml and
archives.yml themselves, read from the files, with `cargo` and `gh` replaced by stubs: what
runs here is what the workflow runs.
"""

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import tomllib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "release.yml"
# Builds the archives of a release and of a Dev build.
ARCHIVES = WORKFLOW.with_name("archives.yml")
SCRIPT = ROOT / "scripts" / "release-notes.sh"
NOTES_OUT = "notes/release-notes.md"

NOTES = {
    "0.5.0": "# enclos 0.5.0\n\nOlder notes.\n",
    "0.6.0": "# enclos 0.6.0\n\nThe notes for 0.6.0.\n",
    "0.7.0": "# enclos 0.7.0\n\nThe stable 0.7.0.\n",
    "0.7.0-rc.1": "# enclos 0.7.0-rc.1\n\nA candidate.\n",
    "0.7.0+build.1": "# enclos 0.7.0+build.1\n\nA stable build with metadata.\n",
    "0.7.0+build-2": "# enclos 0.7.0+build-2\n\nA dash in the build metadata.\n",
    "0.7.0-rc.2+build.5": "# enclos 0.7.0-rc.2+build.5\n\nA candidate with metadata.\n",
}

# What a draft left by an earlier attempt says, other than the notes file.
OTHER_NOTES = "## What's Changed\n\nGenerated, or edited by hand.\n"


# A reader for the few shapes of release.yml these tests need: a job, a step
# in it by name, a step's `env:` and `run:`. Indentation decides, as in YAML.
def _indent(line):
    return len(line) - len(line.lstrip(" "))


def _children(lines, start):
    """The lines under lines[start]: those indented deeper, and blank ones."""
    base = _indent(lines[start])
    out = []
    for line in lines[start + 1 :]:
        if line.strip() and _indent(line) <= base:
            break
        out.append(line)
    return out


def workflow_lines(workflow=WORKFLOW):
    return workflow.read_text(encoding="utf-8").splitlines()


def job(name, workflow=WORKFLOW):
    lines = workflow_lines(workflow)
    start = lines.index(f"  {name}:")
    return [lines[start]] + _children(lines, start)


def step(job_lines, name):
    for i, line in enumerate(job_lines):
        if line.strip() == f"- name: {name}":
            return [line] + _children(job_lines, i)
    raise AssertionError(f"no step named {name!r}")


def _key(step_lines, key):
    """The index of `key:` among the step's own keys."""
    key_indent = _indent(step_lines[0]) + 2
    for i, line in enumerate(step_lines):
        if i == 0:
            continue
        if _indent(line) == key_indent and line.strip().startswith(f"{key}:"):
            return i
    raise AssertionError(f"no {key}: in step {step_lines[0].strip()!r}")


def run_of(step_lines):
    i = _key(step_lines, "run")
    value = step_lines[i].strip()[len("run:") :].strip()
    if value != "|":
        return value
    return textwrap.dedent("\n".join(_children(step_lines, i))) + "\n"


def env_of(step_lines):
    i = _key(step_lines, "env")
    env = {}
    for line in _children(step_lines, i):
        if line.strip():
            key, value = line.strip().split(":", 1)
            env[key] = value.strip()
    return env


def workflow_assets(workflow=WORKFLOW):
    lines = workflow_lines(workflow)
    start = lines.index("  ASSETS: >-")
    return " ".join(line.strip() for line in _children(lines, start) if line.strip())


def checkout(root):
    """A stand-in for the tagged checkout: the notes script and notes."""
    (root / "scripts").mkdir()
    shutil.copy(SCRIPT, root / "scripts" / "release-notes.sh")
    notes = root / "docs" / "release-notes"
    notes.mkdir(parents=True)
    for version, text in NOTES.items():
        (notes / f"{version}.md").write_text(text, encoding="utf-8")


def bash(script, cwd, env):
    return subprocess.run(
        ["bash", "-c", script],
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class ScriptTests(unittest.TestCase):
    """scripts/release-notes.sh on its own."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        checkout(self.tmp)

    def pick(self, *args):
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=self.tmp,
            capture_output=True,
            text=True,
            check=False,
        )

    def out(self):
        return self.tmp / NOTES_OUT

    def test_picks_the_notes_named_by_the_version(self):
        result = self.pick("0.6.0", NOTES_OUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "docs/release-notes/0.6.0.md\n")
        self.assertEqual(self.out().read_text(encoding="utf-8"), NOTES["0.6.0"])

    def test_a_prerelease_has_notes_of_its_own(self):
        result = self.pick("0.7.0-rc.1", NOTES_OUT)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.out().read_text(encoding="utf-8"), NOTES["0.7.0-rc.1"])

    def test_build_metadata_names_its_own_notes(self):
        for version in ["0.7.0+build.1", "0.7.0+build-2", "0.7.0-rc.2+build.5"]:
            with self.subTest(version=version):
                result = self.pick(version, NOTES_OUT)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"docs/release-notes/{version}.md\n")
                self.assertEqual(self.out().read_text(encoding="utf-8"), NOTES[version])

    def test_build_metadata_does_not_take_the_plain_versions_notes(self):
        result = self.pick("0.6.0+build.1", NOTES_OUT)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/release-notes/0.6.0+build.1.md", result.stderr)
        self.assertFalse(self.out().exists())

    def test_refuses_a_tag(self):
        result = self.pick("v0.6.0", NOTES_OUT)
        self.assertEqual(result.returncode, 2)
        self.assertIn("tag", result.stderr)
        self.assertFalse(self.out().exists())

    def test_refuses_what_is_not_a_version(self):
        for version in [
            "",
            "0.6",
            "../0.6.0",
            "0.6.0/../0.5.0",
            "0.6.0 ",
            "0.6.0\n",
            "latest",
            "0.6.0+",
            "0.6.0+build/../0.5.0",
            "0.6.0+a+b",
        ]:
            with self.subTest(version=version):
                result = self.pick(version, NOTES_OUT)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertFalse(self.out().exists())

    def test_missing_notes_fail(self):
        result = self.pick("0.8.0", NOTES_OUT)
        self.assertEqual(result.returncode, 1)
        self.assertIn("docs/release-notes/0.8.0.md", result.stderr)
        self.assertFalse(self.out().exists())

    def test_a_prerelease_does_not_take_the_stable_notes(self):
        result = self.pick("0.6.0-rc.1", NOTES_OUT)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.out().exists())

    def test_empty_notes_fail(self):
        (self.tmp / "docs" / "release-notes" / "0.8.0.md").write_text("", encoding="utf-8")
        result = self.pick("0.8.0", NOTES_OUT)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.out().exists())

    def test_symlinked_notes_fail(self):
        (self.tmp / "elsewhere.md").write_text("not the notes\n", encoding="utf-8")
        (self.tmp / "docs" / "release-notes" / "0.8.0.md").symlink_to(self.tmp / "elsewhere.md")
        result = self.pick("0.8.0", NOTES_OUT)
        self.assertEqual(result.returncode, 1)
        self.assertFalse(self.out().exists())

    def test_wants_two_arguments(self):
        self.assertEqual(self.pick("0.6.0").returncode, 2)
        self.assertEqual(self.pick("0.6.0", NOTES_OUT, "extra").returncode, 2)

    def test_the_repository_has_notes_for_its_version(self):
        cargo = tomllib.loads((ROOT / "Cargo.toml").read_text(encoding="utf-8"))
        version = cargo["package"]["version"]
        tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, tmp)
        result = subprocess.run(
            ["bash", str(SCRIPT), version, str(tmp / "notes.md")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)


class WorkflowShapeTests(unittest.TestCase):
    """Who reads the tagged commit, with what access, and in which order."""

    def test_the_notes_job_reads_the_tagged_commit_read_only(self):
        notes = job("notes")
        text = "\n".join(notes)
        self.assertIn("    needs: archives", notes)
        self.assertIn("    permissions:", notes)
        self.assertIn("      contents: read", notes)
        self.assertNotIn("write", text)
        self.assertNotIn("secrets.", text)
        self.assertIn("actions/checkout@", text)
        self.assertIn("persist-credentials: false", text)

    def test_the_notes_come_from_the_version_build_checked(self):
        env = env_of(step(job("notes"), "Pick the release notes"))
        self.assertEqual(env, {"RELEASE_VERSION": "${{ needs.archives.outputs.version }}"})

    def test_publish_waits_for_the_notes_and_checks_out_nothing(self):
        publish = job("publish")
        self.assertIn("    needs: [archives, notes]", publish)
        self.assertNotIn("actions/checkout", "\n".join(publish))

    def test_the_notes_artifact_is_not_taken_for_a_release_asset(self):
        # publish downloads `release-*` into dist and refuses anything extra.
        notes = "\n".join(job("notes"))
        self.assertIn("name: notes\n", notes)
        self.assertIn(f"path: {NOTES_OUT}\n", notes)
        publish = "\n".join(job("publish"))
        self.assertIn("pattern: release-*\n", publish)
        self.assertIn("name: notes\n          path: notes\n", publish)

    def test_no_generated_notes(self):
        text = WORKFLOW.read_text(encoding="utf-8")
        self.assertFalse("--generate-notes" in text, "release.yml generates notes")


class WorkflowRunTests(unittest.TestCase):
    """The workflow's own steps, run with stand-ins for cargo and gh."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.bin = self.tmp / "bin"
        self.bin.mkdir()
        self.work = self.tmp / "work"
        self.work.mkdir()
        checkout(self.work)
        self.gh_log = self.tmp / "gh.log"
        self.gh_release = self.tmp / "release.json"
        self._stub_cargo()
        self._stub_gh()
        if shutil.which("shasum") is None:
            self._write_bin("shasum", '#!/usr/bin/env bash\n[ "$1" = -a ] && shift 2\nexec sha256sum "$@"\n')

    def _write_bin(self, name, text):
        path = self.bin / name
        path.write_text(text, encoding="utf-8")
        path.chmod(0o755)

    def _stub_cargo(self):
        # `cargo metadata`, with another workspace member at its own version.
        self._write_bin("cargo", '#!/usr/bin/env bash\ncat "$CARGO_METADATA"\n')

    def _stub_gh(self):
        # The release, if any, lives in GH_RELEASE as {"draft": ..., "body": ...}:
        # create and edit change it as GitHub would, view reads it.
        self._write_bin(
            "gh",
            f"#!{sys.executable} -I\n"
            + textwrap.dedent(
                """\
                import json, os, shutil, sys
                args = sys.argv[1:]
                with open(os.environ["GH_LOG"], "a", encoding="utf-8") as log:
                    log.write(json.dumps(args) + "\\n")
                state = os.environ["GH_RELEASE"]
                def load():
                    with open(state, encoding="utf-8") as f:
                        return json.load(f)
                def save(release):
                    with open(state, "w", encoding="utf-8") as f:
                        json.dump(release, f)
                def notes_file():
                    with open(args[args.index("--notes-file") + 1], encoding="utf-8") as f:
                        return f.read()
                if args[0] == "api" and args[1].endswith("/releases/latest"):
                    if os.environ.get("GH_LATEST_ERROR"):
                        print(os.environ["GH_LATEST_ERROR"], file=sys.stderr)
                        sys.exit(1)
                    print("v0.5.0")
                if args[0] == "api" and "/compare/v0.5.0..." in args[1]:
                    print(os.environ.get("GH_ORDER", "ahead"))
                if args[:2] == ["release", "view"]:
                    if os.environ.get("GH_VIEW_ERROR"):
                        print(os.environ["GH_VIEW_ERROR"], file=sys.stderr)
                        sys.exit(1)
                    if not os.path.exists(state):
                        print("release not found", file=sys.stderr)
                        sys.exit(1)
                    print("true" if load()["draft"] else "false")
                if args[:2] == ["release", "create"]:
                    shutil.copy(args[args.index("--notes-file") + 1], os.environ["GH_NOTES_COPY"])
                    save({"draft": "--draft" in args, "body": notes_file()})
                if args[:2] == ["release", "edit"]:
                    release = load()
                    if "--notes-file" in args:
                        release["body"] = notes_file()
                    if "--draft=false" in args:
                        release["draft"] = False
                    save(release)
                if args[:2] == ["release", "download"]:
                    target = args[args.index("--dir") + 1]
                    os.makedirs(target, exist_ok=True)
                    for i, arg in enumerate(args):
                        if arg == "--pattern":
                            shutil.copy(os.path.join("dist", args[i + 1]), target)
                """
            ),
        )

    def env(self, **extra):
        env = {
            "PATH": f"{self.bin}{os.pathsep}{os.environ['PATH']}",
            "HOME": str(self.tmp),
            "GH_LOG": str(self.gh_log),
            "GH_NOTES_COPY": str(self.tmp / "created-notes.md"),
            "GH_RELEASE": str(self.gh_release),
        }
        env.update(extra)
        return env

    def gh_calls(self):
        if not self.gh_log.exists():
            return []
        return [json.loads(line) for line in self.gh_log.read_text(encoding="utf-8").splitlines()]

    # The build job's tag check, which sets the version every later job uses.
    def check_tag(self, event, tag, cargo_version, track="release"):
        metadata = self.tmp / "metadata.json"
        metadata.write_text(
            json.dumps(
                {
                    "packages": [
                        {"name": "enclos-protocol", "version": "9.9.9"},
                        {"name": "enclos", "version": cargo_version},
                    ]
                }
            ),
            encoding="utf-8",
        )
        output = self.tmp / "github_output"
        output.write_text("", encoding="utf-8")
        tag_step = step(job("build", ARCHIVES), "Check the release tag")
        self.assertEqual(
            env_of(tag_step),
            {
                "RELEASE_TAG": "${{ github.ref_name }}",
                "PUBLISH": "${{ inputs.publish }}",
                "TRACK": "${{ inputs.track }}",
            },
        )
        result = bash(
            run_of(tag_step),
            self.work,
            self.env(
                RELEASE_TAG=tag,
                PUBLISH="true" if event == "push" else "false",
                TRACK=track,
                GITHUB_OUTPUT=str(output),
                CARGO_METADATA=str(metadata),
            ),
        )
        outputs = dict(
            line.split("=", 1) for line in output.read_text(encoding="utf-8").splitlines() if line
        )
        return result, outputs.get("version")

    def pick_notes(self, version):
        notes_step = step(job("notes"), "Pick the release notes")
        return bash(run_of(notes_step), self.work, self.env(RELEASE_VERSION=version))

    def publish(self, tag, version, **extra):
        dist = self.work / "dist"
        dist.mkdir(exist_ok=True)
        for asset in workflow_assets().split():
            data = f"archive {asset}\n".encode()
            (dist / asset).write_bytes(data)
            (dist / f"{asset}.sha256").write_text(
                f"{hashlib.sha256(data).hexdigest()}  {asset}\n", encoding="utf-8"
            )
        publish_step = step(job("publish"), "Upload, verify, then publish the release")
        env = env_of(publish_step)
        self.assertEqual(env["RELEASE_TAG"], "${{ github.ref_name }}")
        self.assertEqual(env["RELEASE_VERSION"], "${{ needs.archives.outputs.version }}")
        self.assertEqual(env["NOTES_FILE"], NOTES_OUT)
        return bash(
            run_of(publish_step),
            self.work,
            self.env(
                GH_TOKEN="stub",
                GH_REPO="example/enclos",
                RELEASE_TAG=tag,
                RELEASE_VERSION=version,
                NOTES_FILE=env["NOTES_FILE"],
                ASSETS=workflow_assets(),
                **extra,
            ),
        )

    def release(self, tag):
        """A tag pushed: the tag check, the notes, then publish."""
        checked, version = self.check_tag("push", tag, tag.removeprefix("v"))
        self.assertEqual(checked.returncode, 0, checked.stderr)
        picked = self.pick_notes(version)
        self.assertEqual(picked.returncode, 0, picked.stderr)
        published = self.publish(tag, version)
        self.assertEqual(published.returncode, 0, published.stderr)
        return version

    def created(self):
        creates = [call for call in self.gh_calls() if call[:2] == ["release", "create"]]
        self.assertEqual(len(creates), 1, self.gh_calls())
        return creates[0]

    def existing(self, draft, body):
        """A release an earlier attempt left."""
        self.gh_release.write_text(json.dumps({"draft": draft, "body": body}), encoding="utf-8")

    def github_release(self):
        return json.loads(self.gh_release.read_text(encoding="utf-8"))

    def changes(self):
        """The gh calls that change a release: anything but view and download."""
        return [
            call
            for call in self.gh_calls()
            if call[0] != "api" and call[:2] not in (["release", "view"], ["release", "download"])
        ]

    def published_as(self, tag, prerelease):
        flags = ["--prerelease", "--latest=false"] if prerelease else ["--prerelease=false", "--latest"]
        self.assertEqual(
            self.gh_calls()[-1],
            ["release", "edit", tag, "--notes-file", NOTES_OUT, "--draft=false", *flags],
        )

    def test_the_tag_must_match_the_enclos_version(self):
        result, version = self.check_tag("push", "v0.6.0", "0.6.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(version, "0.6.0")
        result, version = self.check_tag("push", "v0.6.1", "0.6.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("expected v0.6.0, got v0.6.1", result.stderr)
        self.assertIsNone(version)

    def test_a_dev_build_is_held_to_no_tag(self):
        result, version = self.check_tag("push", "main", "0.6.0", track="dev")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(version, "0.6.0")

    def test_a_dry_run_takes_the_cargo_version(self):
        result, version = self.check_tag("pull_request", "470/merge", "0.6.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(version, "0.6.0")
        picked = self.pick_notes(version)
        self.assertEqual(picked.returncode, 0, picked.stderr)
        self.assertEqual((self.work / NOTES_OUT).read_text(encoding="utf-8"), NOTES["0.6.0"])

    def test_a_dry_run_without_notes_fails(self):
        result, version = self.check_tag("pull_request", "470/merge", "0.8.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        picked = self.pick_notes(version)
        self.assertNotEqual(picked.returncode, 0)
        self.assertFalse((self.work / NOTES_OUT).exists())

    def test_a_stable_release_is_created_with_its_notes(self):
        self.release("v0.6.0")
        create = self.created()
        self.assertEqual(create[2], "v0.6.0")
        self.assertIn("--verify-tag", create)
        self.assertIn("--draft", create)
        self.assertIn("--prerelease=false", create)
        self.assertEqual(create[create.index("--notes-file") + 1], NOTES_OUT)
        self.assertEqual(
            (self.tmp / "created-notes.md").read_text(encoding="utf-8"), NOTES["0.6.0"]
        )
        self.published_as("v0.6.0", prerelease=False)
        self.assertEqual(self.github_release(), {"draft": False, "body": NOTES["0.6.0"]})

    def test_a_release_before_the_latest_is_refused(self):
        # As when an older release's publish job alone is rerun.
        self.assertEqual(self.pick_notes("0.6.0").returncode, 0)
        for order in ["behind", "identical", "diverged"]:
            with self.subTest(order=order):
                self.existing(draft=True, body="")
                result = self.publish("v0.6.0", "0.6.0", GH_ORDER=order)
                self.assertEqual(result.returncode, 1)
                self.assertIn("does not come after v0.5.0", result.stderr)
                self.assertEqual(self.changes(), [])

    def test_the_first_release_has_none_to_follow_and_a_failed_look_up_stops(self):
        self.assertEqual(self.pick_notes("0.6.0").returncode, 0)
        failed = self.publish("v0.6.0", "0.6.0", GH_LATEST_ERROR="gh: oops (HTTP 502)")
        self.assertEqual(failed.returncode, 1)
        self.assertIn("Could not look up the latest release", failed.stderr)
        self.assertEqual(self.changes(), [])
        first = self.publish("v0.6.0", "0.6.0", GH_LATEST_ERROR="gh: Not Found (HTTP 404)")
        self.assertEqual(first.returncode, 0, first.stderr)

    def test_releases_are_published_one_at_a_time(self):
        self.assertIn("      group: publish-release\n      queue: max\n", "\n".join(job("publish")))

    def test_a_prerelease_is_created_with_its_own_notes(self):
        self.release("v0.7.0-rc.1")
        create = self.created()
        self.assertIn("--prerelease=true", create)
        self.assertEqual(
            (self.tmp / "created-notes.md").read_text(encoding="utf-8"), NOTES["0.7.0-rc.1"]
        )
        self.published_as("v0.7.0-rc.1", prerelease=True)
        self.assertEqual(self.github_release(), {"draft": False, "body": NOTES["0.7.0-rc.1"]})

    def test_build_metadata_is_released_with_its_own_notes(self):
        # Stable: the build metadata, even with a dash, is no prerelease suffix.
        for tag, prerelease in [
            ("v0.7.0+build.1", False),
            ("v0.7.0+build-2", False),
            ("v0.7.0-rc.2+build.5", True),
        ]:
            with self.subTest(tag=tag):
                self.gh_log.unlink(missing_ok=True)
                self.gh_release.unlink(missing_ok=True)
                version = self.release(tag)
                self.assertEqual(version, tag.removeprefix("v"))
                create = self.created()
                self.assertIn(f"--prerelease={str(prerelease).lower()}", create)
                self.published_as(tag, prerelease=prerelease)
                self.assertEqual(self.github_release(), {"draft": False, "body": NOTES[version]})

    def test_a_draft_left_with_other_notes_is_published_with_the_versioned_notes(self):
        self.existing(draft=True, body=OTHER_NOTES)
        self.release("v0.6.0")
        self.assertEqual(
            [call for call in self.gh_calls() if call[:2] == ["release", "create"]], []
        )
        self.assertIn(["release", "view", "v0.6.0", "--json", "isDraft", "--jq", ".isDraft"], self.gh_calls())
        self.published_as("v0.6.0", prerelease=False)
        self.assertEqual(self.github_release(), {"draft": False, "body": NOTES["0.6.0"]})

    def test_a_prerelease_draft_left_with_other_notes_takes_its_own(self):
        self.existing(draft=True, body=OTHER_NOTES)
        self.release("v0.7.0-rc.1")
        self.published_as("v0.7.0-rc.1", prerelease=True)
        self.assertEqual(self.github_release(), {"draft": False, "body": NOTES["0.7.0-rc.1"]})

    def test_a_draft_without_the_notes_artifact_stays_a_draft(self):
        # No notes file reaches the publish script: nothing can check the
        # draft's notes, so nothing is uploaded, edited or published. (In a
        # hosted run, a missing notes artifact fails its download step before
        # this script; this covers the script's own guard.)
        self.existing(draft=True, body=OTHER_NOTES)
        result = self.publish("v0.6.0", "0.6.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("No release notes", result.stderr)
        self.assertIn("stays a draft", result.stderr)
        self.assertIn("Rerun all jobs", result.stderr)
        self.assertEqual(self.changes(), [])
        self.assertEqual(self.github_release(), {"draft": True, "body": OTHER_NOTES})

    def test_a_draft_without_the_notes_artifact_is_published_once_rerun(self):
        # Rerunning all jobs, within GitHub's 30-day rerun window: the notes
        # job picks the file again, and publish applies it to the draft.
        self.existing(draft=True, body=OTHER_NOTES)
        self.assertEqual(self.publish("v0.6.0", "0.6.0").returncode, 1)
        self.release("v0.6.0")
        self.published_as("v0.6.0", prerelease=False)
        self.assertEqual(self.github_release(), {"draft": False, "body": NOTES["0.6.0"]})

    def test_a_published_release_is_left_alone(self):
        self.existing(draft=False, body=OTHER_NOTES)
        self.assertEqual(self.pick_notes("0.6.0").returncode, 0)
        result = self.publish("v0.6.0", "0.6.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("already published", result.stderr)
        self.assertEqual(self.changes(), [])
        self.assertEqual(self.github_release(), {"draft": False, "body": OTHER_NOTES})

    def test_a_failed_lookup_changes_nothing(self):
        self.assertEqual(self.pick_notes("0.6.0").returncode, 0)
        result = self.publish("v0.6.0", "0.6.0", GH_VIEW_ERROR="HTTP 502: Bad Gateway")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not look up release v0.6.0", result.stderr)
        self.assertEqual(self.changes(), [])
        self.assertFalse(self.gh_release.exists())

    def test_a_tag_without_notes_never_reaches_publish(self):
        checked, version = self.check_tag("push", "v0.8.0", "0.8.0")
        self.assertEqual(checked.returncode, 0, checked.stderr)
        picked = self.pick_notes(version)
        self.assertEqual(picked.returncode, 1)
        self.assertIn("docs/release-notes/0.8.0.md", picked.stderr)
        self.assertEqual(self.gh_calls(), [])

    def test_publish_without_notes_creates_nothing(self):
        result = self.publish("v0.6.0", "0.6.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("No release notes", result.stderr)
        self.assertEqual(self.gh_calls(), [])

    def test_publish_with_empty_notes_creates_nothing(self):
        (self.work / "notes").mkdir()
        (self.work / NOTES_OUT).write_text("", encoding="utf-8")
        result = self.publish("v0.6.0", "0.6.0")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.gh_calls(), [])


if __name__ == "__main__":
    unittest.main()
