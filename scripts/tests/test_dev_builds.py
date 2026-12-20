"""Tests for scripts/build-mark.sh and the steps of the workflows that mark a
build and publish and remove Dev builds (standard library only).

As in test_release_notes.py, the steps run are the workflows' own, with `gh`
replaced by a stub.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import textwrap
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_release_notes import (  # noqa: E402
    ARCHIVES,
    ROOT,
    WORKFLOW,
    bash,
    env_of,
    job,
    run_of,
    step,
    workflow_assets,
)

SCRIPT = ROOT / "scripts" / "build-mark.sh"
DEV = WORKFLOW.with_name("dev.yml")


class Checkout(unittest.TestCase):
    """A clone of a `main` with three commits, as a workflow checks out."""

    def setUp(self):
        self.git_env = {
            **os.environ,
            "GIT_CONFIG_GLOBAL": os.devnull,
            "GIT_CONFIG_SYSTEM": os.devnull,
        }
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.origin = self.tmp / "origin"
        self.git(self.tmp, "init", "-q", "-b", "main", str(self.origin))
        for n in range(1, 4):
            self.commit(f"change {n}")
        self.clone = self.tmp / "clone"
        self.fetch()

    def git(self, where, *args):
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.com"]
            + ["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false", *args],
            cwd=where,
            env=self.git_env,
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    def commit(self, title):
        self.git(self.origin, "commit", "-q", "--allow-empty", "-m", title)

    def fetch(self, *options):
        shutil.rmtree(self.clone, ignore_errors=True)
        self.git(self.tmp, "clone", "-q", *options, self.origin.as_uri(), str(self.clone))

    def mark(self, *args, ref=""):
        return subprocess.run(
            ["bash", str(SCRIPT), *args],
            cwd=self.clone,
            env={**self.git_env, "GITHUB_REF": ref},
            capture_output=True,
            text=True,
            check=False,
        )


class BuildMarkTests(Checkout):
    def test_the_number_is_how_many_commits_lead_to_the_build(self):
        self.assert_mark("dev", 3, self.git(self.clone, "rev-parse", "HEAD"))

    def test_a_shallow_checkout_is_refused(self):
        self.fetch("--depth=1")
        result = self.mark("dev")
        self.assertEqual(result.returncode, 1)
        self.assertIn("shallow", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_only_a_commit_of_main_is_published(self):
        self.git(self.clone, "switch", "-q", "-c", "other")
        self.git(self.clone, "commit", "-q", "--allow-empty", "-m", "aside")
        result = self.mark("dev")
        self.assertEqual(result.returncode, 1)
        self.assertIn("not on main", result.stderr)

    def make_side_branch(self):
        self.git(self.origin, "tag", "v0.1.0")
        self.git(self.origin, "switch", "-q", "-c", "side", "main~2")
        self.commit("side one")
        self.commit("side two")
        (self.origin / "feature").write_text("side change\n", encoding="utf-8")
        self.git(self.origin, "add", "feature")
        self.commit("side candidate")
        self.git(self.origin, "switch", "-q", "main")

    def assert_mark(self, track, number, commit, ref=""):
        result = self.mark(track, ref=ref)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, "")
        self.assertEqual(
            result.stdout,
            f"ENCLOS_BUILD_TRACK={track}\nENCLOS_BUILD_NUMBER={number}\n"
            f"ENCLOS_BUILD_COMMIT={commit}\n",
        )

    def assert_side_refused(self):
        side = self.git(self.clone, "rev-parse", "origin/side")
        self.git(self.clone, "switch", "-q", "--detach", side)
        result = self.mark("dev")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(
            result.stderr,
            f"{SCRIPT}: {side} is not on main, so its build number says nothing\n",
        )
        self.assertEqual(result.stdout, "")

    def test_currently_accepts_a_merged_side_build_missing_the_earlier_main_build(self):
        self.make_side_branch()
        earlier = self.git(self.origin, "rev-parse", "main")
        self.assert_mark("dev", 3, earlier)
        self.git(self.origin, "merge", "--no-ff", "-m", "merge side", "side")
        self.git(self.origin, "tag", "v0.2.0", "side")
        self.fetch()
        self.git(self.clone, "switch", "-q", "--detach", "v0.2.0")
        side = self.git(self.clone, "rev-parse", "HEAD")
        self.assertEqual(self.git(self.clone, "rev-parse", "origin/main^1"), earlier)
        self.assertEqual(self.git(self.clone, "rev-parse", "origin/main^2"), side)
        self.assertNotEqual(self.git(self.clone, "merge-base", earlier, side), earlier)

        # This records a gap in today's script, not a desired safeguard.
        # Build 4 lacks build 3 despite its higher number.
        self.assert_mark("release", 4, side, ref="refs/tags/v0.2.0")
        self.assert_mark("dev", 4, side)

    def test_squash_accepts_the_main_build_and_refuses_the_side_commit(self):
        self.make_side_branch()
        self.git(self.origin, "merge", "--squash", "side")
        self.commit("squash side")
        self.fetch()
        self.assert_mark("dev", 4, self.git(self.clone, "rev-parse", "origin/main"))
        self.assert_side_refused()

    def test_an_unmerged_side_commit_is_refused(self):
        self.make_side_branch()
        self.fetch()
        self.assert_side_refused()

    def test_a_releases_number_is_higher_than_every_other_releases(self):
        self.git(self.origin, "tag", "v0.1.0", "HEAD~1")
        self.git(self.origin, "tag", "v0.2.0")
        self.git(self.origin, "tag", "dev-9")
        self.fetch()
        # Its own tag, and a Dev build's, do not stand in its way.
        result = self.mark("release", ref="refs/tags/v0.2.0")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ENCLOS_BUILD_NUMBER=3\n", result.stdout)
        self.git(self.clone, "checkout", "-q", "v0.1.0")
        result = self.mark("release", ref="refs/tags/v0.1.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("2, is not higher than v0.2.0's, 3", result.stderr)

    def test_another_release_on_the_same_commit_is_refused(self):
        self.git(self.clone, "tag", "v0.1.0")
        self.git(self.clone, "tag", "v0.2.0")
        result = self.mark("release", ref="refs/tags/v0.2.0")
        self.assertEqual(result.returncode, 1)
        self.assertIn("3, is not higher than v0.1.0's, 3", result.stderr)
        self.assertEqual(result.stdout, "")
        self.assertEqual(self.mark("dev").returncode, 0)

    def test_wants_a_track(self):
        for args in [(), ("nightly",), ("dev", "more")]:
            with self.subTest(args=args):
                self.assertEqual(self.mark(*args).returncode, 2)


class MarkStepTests(Checkout):
    """The step that gives the mark to cargo, and what the binary must say."""

    def said(self, track, publish):
        (self.clone / "scripts").mkdir(exist_ok=True)
        shutil.copy(SCRIPT, self.clone / "scripts" / "build-mark.sh")
        env_file, output = self.tmp / "env", self.tmp / "output"
        env_file.write_text("", encoding="utf-8")
        output.write_text("", encoding="utf-8")
        result = bash(
            "set -eo pipefail\n" + run_of(step(job("build", ARCHIVES), "Mark the build")),
            self.clone,
            {
                **os.environ,
                "TRACK": track,
                "PUBLISH": publish,
                "VERSION": "0.6.0",
                "GITHUB_ENV": str(env_file),
                "GITHUB_OUTPUT": str(output),
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        marked = f"ENCLOS_BUILD_TRACK={track}\n" in env_file.read_text(encoding="utf-8")
        self.assertEqual(marked, publish == "true")
        return output.read_text(encoding="utf-8")

    def test_a_release_says_its_version_and_a_dev_build_its_number_too(self):
        commit = self.git(self.clone, "rev-parse", "HEAD")
        self.assertEqual(self.said("release", "true"), "number=3\nsaid=enclos 0.6.0\n")
        self.assertEqual(
            self.said("dev", "true"),
            f"number=3\nsaid=enclos 0.6.0 (Dev build 3, {commit[:8]})\n",
        )


    def test_a_trial_has_no_mark(self):
        # As a pull request's merge commit, which is never on main.
        self.git(self.clone, "commit", "-q", "--allow-empty", "-m", "merge")
        self.assertEqual(self.said("release", "false"), "said=enclos 0.6.0\n")


class DevWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.releases = []
        self.log = self.tmp / "gh.log"
        stub = self.tmp / "bin" / "gh"
        stub.parent.mkdir()
        stub.write_text(
            f"#!{sys.executable} -I\n"
            + textwrap.dedent(
                """\
                import json, os, shutil, subprocess, sys
                args = sys.argv[1:]
                with open(os.environ["GH_LOG"], "a", encoding="utf-8") as log:
                    log.write(json.dumps(args) + "\\n")
                if args[0] == "api" and "/compare/" in args[2]:
                    commits = open(os.environ["GH_COMMITS"], encoding="utf-8").read()
                    sys.exit(subprocess.run(["jq", "-r", args[args.index("--jq") + 1]],
                                            input=commits, text=True).returncode)
                if args[0] == "api" and "/contents/.github?ref=" in args[1]:
                    if args[1].endswith("ref=main"):
                        # One answer for each time it is asked, then the last
                        trees = os.environ["GH_MAIN_WORKFLOWS"].split()
                        asked = open(os.environ["GH_LOG"], encoding="utf-8").read().count("ref=main")
                        print(trees[min(asked, len(trees)) - 1])
                    else:
                        print("same")
                    sys.exit(0)
                if args[0] == "api":
                    sys.stdout.write(open(os.environ["GH_RELEASES"], encoding="utf-8").read())
                if args[:2] == ["release", "create"]:
                    with open("draft.json", "w", encoding="utf-8") as draft:
                        json.dump({"isDraft": True, "author": {"login": "github-actions[bot]"}}, draft)
                if args[:2] == ["release", "view"]:
                    if not os.path.exists("draft.json"):
                        print("release not found", file=sys.stderr)
                        sys.exit(1)
                    release = json.load(open("draft.json", encoding="utf-8"))
                    fields = args[args.index("--json") + 1].split(",")
                    data = {k: release[k] for k in fields if k in release}
                    sys.exit(subprocess.run(["jq", "-r", args[args.index("--jq") + 1]],
                                            input=json.dumps(data), text=True).returncode)
                if args[:2] == ["release", "upload"] and os.path.exists("replacement.json"):
                    os.replace("replacement.json", "draft.json")
                if args[:2] == ["release", "delete"] and args[2] == os.environ.get("GH_GONE"):
                    print("release not found", file=sys.stderr)
                    sys.exit(1)
                if args[:2] == ["release", "download"]:
                    target = args[args.index("--dir") + 1]
                    for i, arg in enumerate(args):
                        if arg == "--pattern":
                            shutil.copy(os.path.join("dist", args[i + 1]), target)
                """
            ),
            encoding="utf-8",
        )
        stub.chmod(0o755)

    def add(self, tag, days=0, draft=False, prerelease=True, author="github-actions[bot]"):
        at = datetime.now(timezone.utc) - timedelta(days=days)
        self.releases.append(
            {
                "tag_name": tag,
                "draft": draft,
                "prerelease": prerelease,
                "author": {"login": author},
                "created_at": at.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "published_at": None if draft else at.strftime("%Y-%m-%dT%H:%M:%SZ"),
            }
        )

    def run_step(self, job_name, name, main="same", gone="", **env):
        # `gh api --paginate` prints one array after another, one per page.
        pages = self.tmp / "releases.json"
        pages.write_text(
            json.dumps(self.releases[:2]) + json.dumps(self.releases[2:]), encoding="utf-8"
        )
        output = self.tmp / "output"
        output.write_text("", encoding="utf-8")
        found = step(job(job_name, DEV), name)
        self.assertLessEqual(set(env), set(env_of(found)))
        result = bash(
            "set -eo pipefail\n" + run_of(found),
            self.tmp,
            {
                **os.environ,
                "PATH": f"{self.tmp / 'bin'}{os.pathsep}{os.environ['PATH']}",
                "GH_REPO": "example/enclos",
                "GH_LOG": str(self.log),
                "GH_RELEASES": str(pages),
                "GH_COMMITS": str(self.tmp / "commits.json"),
                "GH_MAIN_WORKFLOWS": main,
                "GH_GONE": gone,
                "GITHUB_OUTPUT": str(output),
                "ASSETS": workflow_assets(DEV),
                **env,
            },
        )
        return result, output.read_text(encoding="utf-8")

    def calls(self, verb):
        if not self.log.exists():
            return []
        lines = self.log.read_text(encoding="utf-8").splitlines()
        return [c for c in map(json.loads, lines) if c[:2] == ["release", verb]]

    def newest(self, number):
        result, output = self.run_step("publish", "Whether a later Dev build is out", NUMBER=number)
        self.assertEqual(result.returncode, 0, result.stderr)
        return output

    def test_the_first_dev_build_is_published(self):
        self.add("v0.6.0", prerelease=False)
        self.assertEqual(self.newest("406"), "publish=true\n")

    def test_only_a_higher_number_than_the_newest_is_published(self):
        for tag in ["v9999.0.0", "dev-99", "dev-406", "dev-oops"]:
            self.add(tag)
        # A draft is an attempt that failed, not a build that is out.
        self.add("dev-500", draft=True)
        self.assertEqual(self.newest("407"), "publish=true\n")
        self.assertEqual(self.newest("406"), "")
        self.assertEqual(self.newest("405"), "")

    def publish(self, draft=None, main="same", author="github-actions[bot]"):
        if draft is not None:
            release = {"isDraft": draft, "author": {"login": author}}
            (self.tmp / "draft.json").write_text(json.dumps(release), encoding="utf-8")
        (self.tmp / "dist").mkdir()
        for asset in workflow_assets(DEV).split():
            (self.tmp / "dist" / asset).write_text(asset, encoding="utf-8")
            (self.tmp / "dist" / f"{asset}.sha256").write_text("sum", encoding="utf-8")
        result, _ = self.run_step(
            "publish",
            "Upload, verify, then publish the Dev build",
            main=main,
            COMMIT="c" * 40,
            NUMBER="407",
            VERSION="0.6.0",
        )
        return result

    def test_a_dev_build_is_a_prerelease_that_is_never_the_latest(self):
        titles = ["bridge: say `why` (#9)\n\nA body @someone", "[x](https://example.com)"]
        (self.tmp / "commits.json").write_text(
            json.dumps({"commits": [{"commit": {"message": m}} for m in titles]}), encoding="utf-8"
        )
        self.add("dev-405")
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        [create] = self.calls("create")
        self.assertEqual(create[2], "dev-407")
        self.assertEqual(create[create.index("--target") + 1], "c" * 40)
        [edit] = self.calls("edit")
        for call in [create, edit]:
            self.assertIn("--prerelease", call)
            self.assertIn("--latest=false", call)
        self.assertIn("--draft", create)
        self.assertIn("--draft=false", edit)
        notes = (self.tmp / "notes.md").read_text(encoding="utf-8")
        self.assertIn("nobody tested it by hand", notes)
        self.assertTrue(
            notes.endswith(
                "\nSince Dev build 405:\n\n- `bridge: say 'why' (#9)`\n- `[x](https://example.com)`\n"
            ),
            notes,
        )

    def test_a_bot_draft_is_finished(self):
        result = self.publish(draft=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls("create"), [])
        [upload] = self.calls("upload")
        self.assertIn("--clobber", upload)
        [edit] = self.calls("edit")
        self.assertIn("--draft=false", edit)

    def assert_draft_untouched(self, author):
        result = self.publish(draft=True, author=author)
        self.assertEqual(result.returncode, 1)
        self.assertIn("Cannot verify", result.stderr)
        for verb in ("create", "upload", "edit", "delete"):
            self.assertEqual(self.calls(verb), [])

    def test_a_persons_draft_is_left_alone(self):
        self.assert_draft_untouched("someone")

    def test_a_draft_without_a_login_is_left_alone(self):
        self.assert_draft_untouched("")

    def test_a_listed_draft_that_view_cannot_find_is_left_alone(self):
        self.add("dev-407", draft=True, author="someone")
        result = self.publish()
        self.assertEqual(result.returncode, 1)
        self.assertIn("Could not look up", result.stderr)
        for verb in ("create", "upload", "edit", "delete"):
            self.assertEqual(self.calls(verb), [])

    def test_an_overtaken_draft_is_checked_again_before_deletion(self):
        replacement = {"isDraft": True, "author": {"login": "someone"}}
        (self.tmp / "replacement.json").write_text(json.dumps(replacement), encoding="utf-8")
        result = self.publish(draft=True, main="same changed")
        self.assertEqual(result.returncode, 1)
        self.assertIn("Cannot verify", result.stderr)
        self.assertEqual(len(self.calls("upload")), 1)
        self.assertEqual(self.calls("delete"), [])
        self.assertEqual(self.calls("edit"), [])

    def test_a_published_one_is_left_alone(self):
        result = self.publish(draft=False)
        self.assertEqual(result.returncode, 1)
        self.assertIn("already published", result.stderr)
        self.assertEqual(self.calls("upload"), [])

    def test_a_commit_overtaken_is_not_published(self):
        # GitHub refuses a release where main's workflows have changed.
        result = self.publish(main="changed")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("changed its workflows", result.stdout)
        self.assertEqual(self.calls("create"), [])

    def test_one_overtaken_while_it_uploads_leaves_no_draft(self):
        result = self.publish(main="same changed")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.calls("create")), 1)
        self.assertEqual(self.calls("edit"), [])
        self.assertEqual(self.calls("delete"), [["release", "delete", "dev-407", "--yes"]])

    def test_a_later_build_out_meanwhile_stops_it(self):
        self.add("dev-408")
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.calls("create"), [])

    def pruned(self, gone=""):
        result, _ = self.run_step("prune", "Remove old Dev builds and drafts", gone=gone)
        self.assertEqual(result.returncode, 0, result.stderr)
        drafts = {r["tag_name"] for r in self.releases if r["draft"]}
        for call in self.calls("delete"):
            tag = [] if call[2] in drafts else ["--cleanup-tag"]
            self.assertEqual(call[3:], [*tag, "--yes"])
        return [call[2] for call in self.calls("delete")]

    def test_dev_builds_older_than_30_days_go_and_nothing_else(self):
        self.add("v0.5.0", days=90, prerelease=False)
        self.add("v0.6.0-rc.1", days=60)
        self.add("dev-99", days=31)
        self.add("dev-100", days=40)
        self.add("dev-101", days=29)
        self.add("dev-102", draft=True)
        self.assertEqual(self.pruned(), ["dev-99", "dev-100"])

    def test_a_draft_nothing_will_finish_goes(self):
        self.add("dev-100", days=3, draft=True)
        self.add("dev-101")
        self.add("dev-99", draft=True)
        self.add("dev-102", days=3, draft=True)
        self.add("v0.7.0", days=3, draft=True)
        self.assertEqual(self.pruned(), ["dev-100"])

    def test_what_a_person_made_stays_whatever_its_name(self):
        self.add("dev-5", days=40, draft=True, prerelease=False)
        self.add("dev-4", days=40, draft=True, author="someone")
        self.add("dev-3", days=40, author="someone")
        self.add("dev-6")
        self.assertEqual(self.pruned(), [])

    def test_many_changes_are_counted_past_the_last_500(self):
        commits = [{"commit": {"message": f"change {n}"}} for n in range(1, 513)]
        (self.tmp / "commits.json").write_text(json.dumps({"commits": commits}), encoding="utf-8")
        self.add("dev-405")
        result = self.publish()
        self.assertEqual(result.returncode, 0, result.stderr)
        notes = (self.tmp / "notes.md").read_text(encoding="utf-8")
        self.assertIn("\n\n- 12 earlier changes, not listed\n- `change 13`\n", notes)
        self.assertTrue(notes.endswith("- `change 512`\n"))
        [compare] = [c for c in map(json.loads, self.log.read_text(encoding="utf-8").splitlines())
                     if any("/compare/" in a for a in c)]
        self.assertIn("--paginate", compare)

    def test_publishing_and_pruning_wait_for_each_other(self):
        for name in ["publish", "prune"]:
            text = "\n".join(job(name, DEV))
            self.assertIn("      group: publish-dev\n      queue: max\n", text)

    def test_one_another_run_removed_does_not_stop_the_rest(self):
        for n in range(97, 101):
            self.add(f"dev-{n}", days=40)
        self.assertEqual(self.pruned(gone="dev-97"), ["dev-97", "dev-98", "dev-99"])

    def test_the_newest_dev_build_stays_however_old(self):
        self.add("dev-100", days=400)
        self.add("dev-99", days=401)
        self.assertEqual(self.pruned(), ["dev-99"])

    def test_who_can_do_what(self):
        for name in ["ci-passed", "archives"]:
            self.assertNotIn("write", "\n".join(job(name, DEV)))
        for name in ["publish", "prune"]:
            self.assertNotIn("actions/checkout", "\n".join(job(name, DEV)))
        self.assertNotIn("write", ARCHIVES.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
