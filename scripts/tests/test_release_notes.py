"""Tests for scripts/release-notes.sh and the release workflow steps that
pick a release's version, its notes and create the release (standard library
only).

The workflow tests run the `run:` blocks of .github/workflows/release.yml
themselves, read from the file, with `cargo` and `gh` replaced by stubs: what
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
SCRIPT = ROOT / "scripts" / "release-notes.sh"
NOTES_OUT = "notes/release-notes.md"

NOTES = {
    "0.5.0": "# enclos 0.5.0\n\nOlder notes.\n",
    "0.6.0": "# enclos 0.6.0\n\nThe notes for 0.6.0.\n",
    "0.7.0": "# enclos 0.7.0\n\nThe stable 0.7.0.\n",
    "0.7.0-rc.1": "# enclos 0.7.0-rc.1\n\nA candidate.\n",
}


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


def workflow_lines():
    return WORKFLOW.read_text(encoding="utf-8").splitlines()


def job(name):
    lines = workflow_lines()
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


def workflow_assets():
    lines = workflow_lines()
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

    def test_refuses_a_tag(self):
        result = self.pick("v0.6.0", NOTES_OUT)
        self.assertEqual(result.returncode, 2)
        self.assertIn("tag", result.stderr)
        self.assertFalse(self.out().exists())

    def test_refuses_what_is_not_a_version(self):
        for version in ["", "0.6", "../0.6.0", "0.6.0/../0.5.0", "0.6.0 ", "0.6.0\n", "latest"]:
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
        self.assertIn("    needs: build", notes)
        self.assertIn("    permissions:", notes)
        self.assertIn("      contents: read", notes)
        self.assertNotIn("write", text)
        self.assertNotIn("secrets.", text)
        self.assertIn("actions/checkout@", text)
        self.assertIn("persist-credentials: false", text)

    def test_the_notes_come_from_the_version_build_checked(self):
        env = env_of(step(job("notes"), "Pick the release notes"))
        self.assertEqual(env, {"RELEASE_VERSION": "${{ needs.build.outputs.version }}"})

    def test_publish_waits_for_the_notes_and_checks_out_nothing(self):
        publish = job("publish")
        self.assertIn("    needs: [build, try, notes]", publish)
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
        self._write_bin(
            "gh",
            f"#!{sys.executable} -I\n"
            + textwrap.dedent(
                """\
                import json, os, shutil, sys
                args = sys.argv[1:]
                with open(os.environ["GH_LOG"], "a", encoding="utf-8") as log:
                    log.write(json.dumps(args) + "\\n")
                if args[:2] == ["release", "view"]:
                    print("release not found", file=sys.stderr)
                    sys.exit(1)
                if args[:2] == ["release", "create"]:
                    notes = args[args.index("--notes-file") + 1]
                    shutil.copy(notes, os.environ["GH_NOTES_COPY"])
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
        }
        env.update(extra)
        return env

    def gh_calls(self):
        if not self.gh_log.exists():
            return []
        return [json.loads(line) for line in self.gh_log.read_text(encoding="utf-8").splitlines()]

    # The build job's tag check, which sets the version every later job uses.
    def check_tag(self, event, tag, cargo_version):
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
        tag_step = step(job("build"), "Check the release tag")
        self.assertEqual(
            env_of(tag_step),
            {"RELEASE_TAG": "${{ github.ref_name }}", "EVENT": "${{ github.event_name }}"},
        )
        result = bash(
            run_of(tag_step),
            self.work,
            self.env(
                RELEASE_TAG=tag,
                EVENT=event,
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

    def publish(self, tag, version):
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
        self.assertEqual(env["RELEASE_VERSION"], "${{ needs.build.outputs.version }}")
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

    def test_the_tag_must_match_the_enclos_version(self):
        result, version = self.check_tag("push", "v0.6.0", "0.6.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(version, "0.6.0")
        result, version = self.check_tag("push", "v0.6.1", "0.6.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("expected v0.6.0, got v0.6.1", result.stderr)
        self.assertIsNone(version)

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
        self.assertEqual(
            self.gh_calls()[-1],
            ["release", "edit", "v0.6.0", "--draft=false", "--prerelease=false", "--latest"],
        )

    def test_a_prerelease_is_created_with_its_own_notes(self):
        self.release("v0.7.0-rc.1")
        create = self.created()
        self.assertIn("--prerelease=true", create)
        self.assertEqual(
            (self.tmp / "created-notes.md").read_text(encoding="utf-8"), NOTES["0.7.0-rc.1"]
        )
        self.assertEqual(
            self.gh_calls()[-1],
            ["release", "edit", "v0.7.0-rc.1", "--draft=false", "--prerelease", "--latest=false"],
        )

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
