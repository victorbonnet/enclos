"""Exercise install.sh without network access or changes to the host.

Run with: python3 tests/test_install.py
"""

import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
INSTALLER = ROOT / "install.sh"
PACKAGER = ROOT / "scripts" / "package-release.sh"
ASSET = "enclos-aarch64-apple-darwin.tar.gz"
LINUX_ASSETS = {
    "x86_64": "enclos-x86_64-unknown-linux-musl.tar.gz",
    "aarch64": "enclos-aarch64-unknown-linux-musl.tar.gz",
}
RELEASES = "https://github.com/victorbonnet/enclos/releases"
UPGRADE_GUIDE = "https://github.com/victorbonnet/enclos/blob/main/docs/release-notes/0.7.0.md#upgrading"
ISSUES_NEW = "https://github.com/victorbonnet/enclos/issues/new"
# A Linux host the installer supports: Ubuntu 24.04's systemd.
SYSTEMD_255 = "systemd 255 (255.4-1ubuntu8)\n+PAM +AUDIT +SELINUX\n"
LINUX = {"OS": "Linux", "ARCH": "x86_64", "SYSTEMD": SYSTEMD_255}

STUB = r'''
import hashlib
import json
import os
from pathlib import Path
import sys

name = Path(sys.argv[0]).name
args = sys.argv[1:]
with open(os.environ["INSTALL_TEST_LOG"], "a", encoding="utf-8") as log:
    log.write(json.dumps({"command": name, "args": args}) + "\n")

def value(key, default):
    return os.environ.get("INSTALL_TEST_" + key, default)

if name == "uname":
    print(value("ARCH", "arm64") if "-m" in args else value("OS", "Darwin"))
elif name == "sysctl":
    capable = value("ARM64_CAPABLE", "1")
    if not capable:
        sys.exit(1)
    print(capable)
elif name == "id":
    print(value("UID", "501"))
elif name == "sw_vers":
    print(value("MACOS_VERSION", "15.7"))
elif name == "systemd-run":
    said = value("SYSTEMD", "missing")
    if said == "missing":
        sys.exit(127)
    print(said, end="")
elif name == "sha256sum":
    # The real tool where the host has one, as a Linux host does.
    if os.path.exists("/usr/bin/sha256sum"):
        os.execv("/usr/bin/sha256sum", ["/usr/bin/sha256sum", *args])
    path = args[-1]
    print(hashlib.sha256(Path(path).read_bytes()).hexdigest() + "  " + path)
elif name == "curl":
    urls = [arg for arg in args if arg.startswith("https://")]
    if len(urls) != 1:
        sys.exit(96)
    url = urls[0]
    output = None
    for index, arg in enumerate(args):
        if arg in ("-o", "--output"):
            output = args[index + 1]
    if url.endswith("/releases/latest"):
        if value("LATEST_FAIL", "0") == "1":
            sys.exit(22)
        print(value("LATEST_URL", "https://github.com/victorbonnet/enclos/releases/tag/v0.2.0"), end="")
        sys.exit(0)
    if "/releases/download/" not in url:
        sys.exit(95)
    if url.endswith(".tar.gz.sha256"):
        if value("CHECKSUM_DOWNLOAD_FAIL", "0") == "1":
            sys.exit(22)
        data = Path(os.environ["INSTALL_TEST_CHECKSUM"]).read_bytes()
    elif url.endswith(".tar.gz"):
        if value("ASSET_DOWNLOAD_FAIL", "0") == "1":
            sys.exit(22)
        data = Path(os.environ["INSTALL_TEST_RELEASE_ARCHIVE"]).read_bytes()
    else:
        sys.exit(95)
    Path(output).write_bytes(data)
elif name == "gh":
    state = value("GH", "signed-out")
    if args[:2] == ["auth", "token"]:
        sys.exit(1 if state == "signed-out" else 0)
    if args[:2] != ["attestation", "verify"]:
        sys.exit(94)
    if "--help" in args:
        sys.exit(1 if state == "old" else 0)
    if state != "verified":
        print("Error: no matching attestation", file=sys.stderr)
        sys.exit(1)
elif name == "tar":
    mode = args[0] if args else ""
    if "t" in mode and value("LIST_FAIL", "0") == "1":
        sys.exit(2)
    if "x" in mode and value("EXTRACT_FAIL", "0") == "1":
        sys.exit(2)
    os.execv("/usr/bin/tar", ["/usr/bin/tar", *args])
else:
    sys.exit(99)
'''


def fake_enclos(version="0.2.0", *, fails=False):
    """A stand-in release binary that logs its calls and prints its version."""
    return (
        "#!" + sys.executable + "\n"
        "import json, os, sys\n"
        "with open(os.environ['INSTALL_TEST_LOG'], 'a') as log:\n"
        "    log.write(json.dumps({'command': 'enclos', 'args': sys.argv[1:]}) + '\\n')\n"
        "print('enclos " + version + "')\n"
        + ("sys.exit(42)\n" if fails else "")
    ).encode()


def asset_for(settings):
    """The archive the installer downloads on the host `settings` describe,
    or the macOS one where it downloads none."""
    settings = settings or {}
    if settings.get("OS") == "Linux":
        arch = {"amd64": "x86_64", "arm64": "aarch64"}.get(settings["ARCH"], settings["ARCH"])
        return LINUX_ASSETS.get(arch, ASSET)
    return ASSET


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="enclos installer test ")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / "home with spaces"
        self.home.mkdir()
        self.temp = self.root / "temporary files"
        self.temp.mkdir()
        self.bin = self.root / "command stubs"
        self.bin.mkdir()
        self.log = self.root / "commands.jsonl"
        for command in ("uname", "sysctl", "id", "sw_vers", "systemd-run", "sha256sum", "curl", "gh", "tar"):
            stub = self.bin / command
            stub.write_text("#!" + sys.executable + "\n" + textwrap.dedent(STUB), encoding="utf-8")
            stub.chmod(0o755)
        self.installer = self.root / "install.sh"
        shutil.copyfile(INSTALLER, self.installer)
        self.release_archive = self.root / "release.tar.gz"
        self.make_archive(self.release_archive, {"enclos": fake_enclos()})
        self.startup_files = {}
        for name in (".zshrc", ".zprofile", ".bashrc", ".bash_profile", ".profile"):
            path = self.home / name
            contents = "# Existing user settings: " + name + "\n"
            path.write_text(contents, encoding="utf-8")
            self.startup_files[path] = contents

    def make_archive(self, path, files, *, links=None):
        with tarfile.open(path, "w:gz") as archive:
            for name, data in files.items():
                entry = tarfile.TarInfo(name)
                entry.size = len(data)
                entry.mode = 0o755
                archive.addfile(entry, io.BytesIO(data))
            for name, target in (links or {}).items():
                entry = tarfile.TarInfo(name)
                entry.type = tarfile.SYMTYPE
                entry.linkname = target
                archive.addfile(entry)

    def installed_binary(self, prefix=None):
        return (prefix or self.home / ".local") / "bin" / "enclos"

    def seed_existing_binary(self, prefix=None):
        binary = self.installed_binary(prefix)
        binary.parent.mkdir(parents=True, exist_ok=True)
        binary.write_bytes(b"existing installation\n")
        binary.chmod(0o755)
        return binary

    def run_installer(self, *args, settings=None, layout_env=None, archive=None, checksum=None, path_first=(), script=None, runner=()):
        """Runs the installer as a file, or piped when `script` gives its text,
        behind the `runner` command prefix if one is given.

        The checksum names the archive of the host `settings` describe."""
        archive = archive or self.release_archive
        if checksum is None:
            checksum = hashlib.sha256(archive.read_bytes()).hexdigest() + "  " + asset_for(settings) + "\n"
        checksum_file = self.root / "release.tar.gz.sha256"
        checksum_file.write_text(checksum)
        env = {
            "HOME": str(self.home),
            "TMPDIR": str(self.temp),
            "PATH": ":".join([*map(str, path_first), str(self.bin), "/usr/bin", "/bin"]),
            "LC_ALL": "C",
            "INSTALL_TEST_LOG": str(self.log),
            "INSTALL_TEST_RELEASE_ARCHIVE": str(archive),
            "INSTALL_TEST_CHECKSUM": str(checksum_file),
            **(layout_env or {}),
        }
        for key, value in (settings or {}).items():
            env["INSTALL_TEST_" + key] = value
        command = ["/bin/bash", "-s", "--"] if script is not None else ["/bin/bash", str(self.installer)]
        mac_root = self.home / ".enclos"
        had_mac_root = mac_root.exists()
        result = subprocess.run(
            [*runner, *command, *map(str, args)],
            cwd=self.root,
            env=env,
            input=script,
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        for path, contents in self.startup_files.items():
            self.assertEqual(path.read_text(encoding="utf-8"), contents)
        self.assertEqual(mac_root.exists(), had_mac_root, "installer changed the macOS state root")
        self.assertEqual(list(self.temp.iterdir()), [], "temporary installer files were not cleaned up")
        return result

    def commands(self, name=None):
        events = [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []
        return [event for event in events if name is None or event["command"] == name]

    def urls(self):
        return [arg for event in self.commands("curl") for arg in event["args"] if arg.startswith("https://")]

    def assert_failed(self, result, message):
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn(message, result.stderr)
        self.assertNotIn("Installed enclos", result.stdout)

    def assert_upgrade_guidance(self, result, prefix=None):
        prefix = prefix or self.home / ".local"
        self.assertIn("\nExisting enclos installation detected.\n", result.stdout)
        # The installer has already put the new binary in place; it says so,
        # says running services may still use the old one, and ends on the
        # current release's upgrade steps instead of first-install steps.
        self.assertTrue(result.stdout.endswith(
            f"\nWarning: the installer installed or replaced the enclos binary in {prefix}/bin"
            " while enclos services may still be running.\n"
            "A running service, such as the app bridge or a sandbox's proxy, may keep using the"
            " previous binary until it restarts. The installer stopped nothing and changed nothing else.\n"
            "Follow the enclos 0.7.0 upgrade steps before starting sandboxes or the app bridge:\n"
            f"  {UPGRADE_GUIDE}\n"
        ), result.stdout)
        self.assertEqual(result.stdout.count(UPGRADE_GUIDE), 1, result.stdout)
        self.assertNotIn("\nNext", result.stdout)
        self.assertNotIn("enclos init", result.stdout + result.stderr)

    def assert_no_upgrade_guidance(self, result):
        self.assertNotIn("Existing enclos", result.stdout)
        self.assertNotIn("installed or replaced", result.stdout + result.stderr)
        self.assertNotIn("services may still be running", result.stdout + result.stderr)
        self.assertNotIn("Warning: the installer", result.stdout + result.stderr)
        self.assertNotIn(UPGRADE_GUIDE, result.stdout + result.stderr)

    def test_installs_the_latest_release_from_a_file_or_a_pipe(self):
        for piped in (False, True):
            with self.subTest(piped=piped):
                self.log.unlink(missing_ok=True)
                self.installed_binary().unlink(missing_ok=True)
                result = self.run_installer(script=INSTALLER.read_text() if piped else None)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.urls(), [
                    RELEASES + "/latest",
                    RELEASES + "/download/v0.2.0/" + ASSET,
                    RELEASES + "/download/v0.2.0/" + ASSET + ".sha256",
                ])
                binary = self.installed_binary()
                with tarfile.open(self.release_archive, "r:gz") as archive:
                    self.assertEqual(binary.read_bytes(), archive.extractfile("enclos").read())
                self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
                self.assertEqual(self.commands("enclos"), [{"command": "enclos", "args": ["--version"]}])
                self.assertIn("enclos 0.2.0", result.stdout)
                self.assertIn("Installed enclos in " + str(self.home / ".local") + "/bin.", result.stdout)
                self.assertIn("export PATH=", result.stdout)
                self.assertNotIn("Another enclos", result.stdout)
                # A fresh install ends on the first-install steps, exactly.
                self.assertTrue(result.stdout.endswith(
                    "\nNext:\n  enclos init\n  enclos sandbox create lab --template assistant\n"
                    "  enclos runtime install hermes --sandbox lab\n"
                ), result.stdout)
                self.assert_no_upgrade_guidance(result)

    def test_every_download_is_https_only_and_bounded(self):
        self.run_installer()
        calls = self.commands("curl")
        self.assertEqual(len(calls), 3)
        for call in calls:
            args = call["args"]
            for flag, value in (("--proto", "=https"), ("--proto-redir", "=https")):
                self.assertEqual(args[args.index(flag) + 1], value, args)
            for flag in ("--tlsv1.2", "--fail", "--connect-timeout", "--max-time"):
                self.assertIn(flag, args)

    def test_the_old_binary_is_replaced_in_one_step(self):
        prefix = self.root / "custom prefix"
        binary = self.seed_existing_binary(prefix)
        # A hard link keeps the old file's content only if the installer
        # renames a new file into place instead of writing over the old one.
        old = binary.parent / "old"
        os.link(binary, old)
        result = self.run_installer("--prefix", str(prefix) + "//")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(old.read_bytes(), b"existing installation\n")
        self.assertEqual(binary.read_bytes(), fake_enclos())
        self.assertEqual(len(self.commands("curl")), 3)
        self.assertEqual(sorted(p.name for p in binary.parent.iterdir()), ["enclos", "old"])
        self.assert_upgrade_guidance(result, prefix)
        self.assertNotIn("Leftover artifacts", result.stdout)
        self.assertNotIn(ISSUES_NEW, result.stdout)

    def test_existing_state_or_config_without_a_binary_gets_upgrade_guidance(self):
        custom = self.root / "custom state"
        xdg_config = self.root / "xdg config"
        xdg_data = self.root / "xdg data"
        xdg_env = {"XDG_CONFIG_HOME": str(xdg_config), "XDG_DATA_HOME": str(xdg_data)}
        for settings, env, root, filename in (
            (LINUX, {"ENCLOS_HOME": str(custom)}, custom, "state.db"),
            ({}, {"ENCLOS_HOME": str(custom)}, custom, "config.toml"),
            (LINUX, {}, self.home / ".config/enclos", "config.toml"),
            (LINUX, xdg_env, self.home / ".local/share/enclos", "state.db"),
            (LINUX, xdg_env, xdg_config / "enclos", "config.toml"),
            (LINUX, xdg_env, xdg_data / "enclos", "state.db"),
            ({}, xdg_env, self.home / ".enclos", "state.db"),
        ):
            with self.subTest(settings=settings, root=root, filename=filename):
                root.mkdir(parents=True)
                marker = root / filename
                marker.write_bytes(b"existing state\n")
                self.log.unlink(missing_ok=True)
                result = self.run_installer(settings=settings, layout_env=env)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assert_upgrade_guidance(result)
                self.assertEqual(self.installed_binary().read_bytes(), fake_enclos())
                self.assertEqual(self.commands("enclos"), [{"command": "enclos", "args": ["--version"]}])
                self.assertEqual(list(root.iterdir()), [marker])
                self.assertEqual(marker.read_bytes(), b"existing state\n")
                self.installed_binary().unlink()
                marker.unlink()
                root.rmdir()

    def test_relative_layout_overrides_do_not_count_as_existing_roots(self):
        (self.root / "relative/enclos").mkdir(parents=True)
        result = self.run_installer(settings=LINUX, layout_env={
            "ENCLOS_HOME": "relative",
            "XDG_CONFIG_HOME": "relative",
            "XDG_DATA_HOME": "relative",
        })
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("\n  enclos init\n", result.stdout)
        self.assert_no_upgrade_guidance(result)

    def test_recovery_markers_refuse_install_without_changes(self):
        for with_existing_binary in (False, True):
            for name in ("enclos.previous", ".enclos-install.Abc123"):
                for dangling in (False, True):
                    with self.subTest(marker=name, dangling=dangling, existing=with_existing_binary):
                        prefix = self.root / f"custom prefix {name} {dangling} {with_existing_binary}"
                        binary = self.installed_binary(prefix)
                        marker = binary.parent / name
                        marker.parent.mkdir(parents=True)
                        if with_existing_binary:
                            self.seed_existing_binary(prefix)

                        if dangling:
                            marker.symlink_to("missing target")
                        else:
                            payload = marker
                            if name.startswith(".enclos-install."):
                                marker.mkdir()
                                payload = marker / "enclos"
                            payload.write_bytes(b"old executable\n")
                        entries = sorted(binary.parent.rglob("*"))

                        # The refusal takes precedence even if release lookup would fail.
                        for settings in ({}, {"LATEST_FAIL": "1"}):
                            result = self.run_installer("--prefix", prefix, settings=settings)
                            self.assert_failed(result, f"were found in {prefix}/bin.")
                            self.assertIn(
                                "Leave all Enclos files and running processes untouched and open an issue for help:\n"
                                f"  {ISSUES_NEW}\n",
                                result.stderr,
                            )
                            self.assertEqual(result.stdout, "")
                            self.assertEqual(self.commands("curl"), [])
                            self.assertEqual(self.commands("enclos"), [])
                            self.assertEqual(sorted(binary.parent.rglob("*")), entries)
                            if with_existing_binary:
                                self.assertEqual(binary.read_bytes(), b"existing installation\n")
                            else:
                                self.assertFalse(os.path.lexists(binary))
                            if dangling:
                                self.assertEqual(marker.readlink(), Path("missing target"))
                                self.assertFalse(marker.exists())
                            else:
                                self.assertFalse(marker.is_symlink())
                                self.assertEqual(payload.read_bytes(), b"old executable\n")

    def test_recovery_marker_check_ignores_inherited_shell_options(self):
        # bash enables what SHELLOPTS and BASHOPTS name in its environment.
        for options in ({"SHELLOPTS": "noglob"}, {"BASHOPTS": "failglob"}):
            variable = next(iter(options))
            with self.subTest(options=options, marker=False):
                prefix = self.root / f"no marker {variable}"
                self.log.unlink(missing_ok=True)
                result = self.run_installer("--prefix", prefix, layout_env=options)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn(f"Installed enclos in {prefix}/bin.", result.stdout)
                self.assertNotIn("Leftover artifacts", result.stderr)
                self.assertEqual(self.installed_binary(prefix).read_bytes(), fake_enclos())
                self.assertEqual(sorted(p.name for p in (prefix / "bin").iterdir()), ["enclos"])

            with self.subTest(options=options, marker=True):
                prefix = self.root / f"dangling marker {variable}"
                marker = prefix / "bin" / ".enclos-install.Xyz789"
                marker.parent.mkdir(parents=True)
                marker.symlink_to("missing target")
                self.log.unlink(missing_ok=True)
                result = self.run_installer("--prefix", prefix, layout_env=options)
                self.assert_failed(result, f"were found in {prefix}/bin.")
                self.assertEqual(result.stdout, "")
                # Refused before the host is identified or anything is fetched.
                self.assertEqual(self.commands(), [])
                self.assertEqual(sorted(p.name for p in marker.parent.iterdir()), [marker.name])
                self.assertEqual(marker.readlink(), Path("missing target"))

    def unprivileged_runner(self):
        """A command prefix that runs a process as a user whom folder modes
        bind: none when this test already runs as one, setpriv to another
        user under root. Call it once the test's files exist."""
        if os.geteuid() != 0:
            return []
        setpriv = shutil.which("setpriv")
        if setpriv is None:
            self.skipTest("running as root without setpriv to become an unprivileged user")
        nobody = 65534
        for path in [self.root, *self.root.rglob("*")]:
            os.chown(path, nobody, nobody, follow_symlinks=False)
        return [setpriv, f"--reuid={nobody}", f"--regid={nobody}", "--clear-groups", "--"]

    def test_a_bin_folder_it_cannot_list_is_refused_without_changes(self):
        # The folder can be written and searched but not listed, so matching
        # the staging folder's name finds nothing even though one is there.
        prefix = self.root / "unlistable prefix"
        binary = self.seed_existing_binary(prefix)
        bin_dir = binary.parent
        marker = bin_dir / ".enclos-install.Abc123"
        marker.symlink_to("missing target")
        runner = self.unprivileged_runner()
        bin_dir.chmod(0o300)
        self.addCleanup(bin_dir.chmod, 0o755)

        def as_installer_user(script):
            return subprocess.run(
                [*runner, "/bin/sh", "-c", script, "sh", str(bin_dir), marker.name],
                capture_output=True,
                timeout=15,
                check=False,
            ).returncode

        # Skip unless the installer's user is really kept from listing the
        # folder while it can still write into it, as the installer would.
        if as_installer_user('ls -A -- "$1"') == 0 or as_installer_user(
            'test -w "$1" && test -x "$1" && test -L "$1/$2"'
        ) != 0:
            self.skipTest("cannot run the installer as a user the folder's mode keeps from listing it")

        result = self.run_installer("--prefix", prefix, runner=runner)
        self.assert_failed(
            result,
            "Could not complete the check for leftover artifacts from a previous or interrupted install: "
            f"{prefix}/bin cannot be listed or searched. Nothing was installed.\n",
        )
        self.assertIn(
            "Leave all Enclos files and running processes untouched and open an issue for help:\n"
            f"  {ISSUES_NEW}\n",
            result.stderr,
        )
        self.assertNotIn("were found", result.stderr)
        self.assertEqual(result.stdout, "")
        # Refused before the host is identified or anything is fetched.
        self.assertEqual(self.commands(), [])
        self.assertEqual(bin_dir.stat().st_mode & 0o7777, 0o300)
        bin_dir.chmod(0o755)
        self.assertEqual(sorted(p.name for p in bin_dir.iterdir()), sorted(["enclos", marker.name]))
        self.assertEqual(binary.read_bytes(), b"existing installation\n")
        self.assertEqual(marker.readlink(), Path("missing target"))

    def test_no_release_yet_is_said_and_nothing_is_downloaded(self):
        for url in (RELEASES, RELEASES + "/"):
            with self.subTest(url=url):
                self.log.unlink(missing_ok=True)
                self.assert_failed(self.run_installer(settings={"LATEST_URL": url}), "no published release yet")
                self.assertEqual(self.urls(), [RELEASES + "/latest"])
                self.assertFalse(self.installed_binary().exists())

    def test_an_unexpected_latest_answer_downloads_nothing(self):
        for url, message in (
            (RELEASES + "/latest", "GitHub did not name a release"),
            ("https://github.com/other/repository/releases/tag/v0.2.0", "GitHub did not name a release"),
            (RELEASES + "/tag/v0.2.0-rc.1", "Unexpected release tag"),
            (RELEASES + "/tag/v0.2.0/../../x", "Unexpected release tag"),
        ):
            with self.subTest(url=url):
                self.log.unlink(missing_ok=True)
                self.assert_failed(self.run_installer(settings={"LATEST_URL": url}), message)
                self.assertEqual(self.urls(), [RELEASES + "/latest"])

    def test_each_failure_says_why_and_keeps_the_existing_binary(self):
        digest = hashlib.sha256(self.release_archive.read_bytes()).hexdigest()
        archives = {}
        def archive(name, files, links=None):
            path = self.root / (name + ".tar.gz")
            self.make_archive(path, files, links=links)
            archives[name] = path
            return path
        not_gzip = self.root / "not gzip.tar.gz"
        not_gzip.write_bytes(b"not a gzip archive")
        cases = [
            ({"settings": {"LATEST_FAIL": "1"}}, "Could not get the latest release"),
            ({"settings": {"ASSET_DOWNLOAD_FAIL": "1"}}, "Could not download " + ASSET),
            ({"settings": {"CHECKSUM_DOWNLOAD_FAIL": "1"}}, "Could not download the checksum"),
            ({"checksum": "0" * 64 + "  " + ASSET + "\n"}, "checksum does not match"),
            ({"checksum": digest + "  other.tar.gz\n"}, "checksum names another file"),
            ({"checksum": digest + "  " + ASSET + " extra\n"}, "checksum file is invalid"),
            ({"checksum": digest.upper() + "  " + ASSET + "\n"}, "checksum file is invalid"),
            ({"checksum": digest[:63] + "  " + ASSET + "\n"}, "checksum file is invalid"),
            ({"checksum": ""}, "checksum file is invalid"),
            ({"settings": {"LIST_FAIL": "1"}}, "cannot be read"),
            ({"archive": not_gzip, "checksum": None}, "cannot be read"),
            ({"settings": {"EXTRACT_FAIL": "1"}}, "Could not unpack"),
            ({"archive": archive("readme", {"README.txt": b"hi"})}, "must hold only enclos"),
            ({"archive": archive("escape", {"enclos": fake_enclos(), "../evil": b"x"})}, "must hold only enclos"),
            ({"archive": archive("link", {}, links={"enclos": "/bin/sh"})}, "executable is empty"),
            ({"archive": archive("fails", {"enclos": fake_enclos(fails=True)})}, "did not run"),
            ({"archive": archive("wrong", {"enclos": fake_enclos("99.0.0")})}, "says 'enclos 99.0.0', not v0.2.0"),
        ]
        for options, message in cases:
            with self.subTest(message=message, options=options):
                self.log.unlink(missing_ok=True)
                binary = self.seed_existing_binary()
                self.assert_failed(self.run_installer(**options), message)
                self.assertEqual(binary.read_bytes(), b"existing installation\n")
                self.assertEqual(binary.stat().st_mode & 0o777, 0o755)
                self.assertEqual(list(binary.parent.iterdir()), [binary])
                self.assertFalse((self.root / "evil").exists())

    def test_a_bad_checksum_stops_before_unpacking_or_running(self):
        self.assert_failed(self.run_installer(checksum="0" * 64 + "  " + ASSET + "\n"), "does not match")
        self.assertEqual(self.commands("tar"), [])
        self.assertEqual(self.commands("enclos"), [])

    def test_a_signed_in_gh_must_verify_who_built_the_archive(self):
        result = self.run_installer(settings={"GH": "verified"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("release workflow built this archive from v0.2.0", result.stdout)
        args = self.commands("gh")[-1]["args"]
        self.assertEqual(args[:2], ["attestation", "verify"])
        for option, expected in (
            ("--repo", "victorbonnet/enclos"),
            ("--signer-workflow", "victorbonnet/enclos/.github/workflows/release.yml"),
            ("--source-ref", "refs/tags/v0.2.0"),
        ):
            self.assertEqual(args[args.index(option) + 1], expected)

    def test_an_archive_gh_cannot_verify_is_never_unpacked(self):
        self.assert_failed(self.run_installer(settings={"GH": "refused"}), "Could not verify")
        self.assertEqual(self.commands("tar"), [])
        self.assertFalse(self.installed_binary().exists())

    def test_without_a_usable_gh_it_says_what_was_not_checked(self):
        for state in ("signed-out", "old"):
            with self.subTest(gh=state):
                result = self.run_installer(settings={"GH": state})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Not checked: who built this archive", result.stdout)
                self.assertNotIn("Verified:", result.stdout)

    def test_shasum_binary_marks_and_a_missing_final_newline_are_accepted(self):
        digest = hashlib.sha256(self.release_archive.read_bytes()).hexdigest()
        for checksum in (digest + " *" + ASSET + "\n", digest + "  " + ASSET):
            with self.subTest(checksum=checksum):
                self.installed_binary().unlink(missing_ok=True)
                result = self.run_installer(checksum=checksum)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(self.installed_binary().is_file())

    def test_a_folder_at_the_destination_is_refused(self):
        folder = self.installed_binary()
        folder.mkdir(parents=True)
        self.assert_failed(self.run_installer(), "is a folder")
        self.assertEqual(list(folder.iterdir()), [])

    def test_a_prefix_it_cannot_create_says_so(self):
        if os.geteuid() == 0:
            self.skipTest("root can write anywhere")
        locked = self.root / "locked"
        locked.mkdir()
        locked.chmod(0o500)
        self.addCleanup(locked.chmod, 0o700)
        self.assert_failed(self.run_installer("--prefix", locked / "tools"), "Cannot create")
        self.assertFalse((locked / "tools").exists())

    def test_another_enclos_first_on_path_is_named(self):
        shadow = self.root / "cargo bin"
        shadow.mkdir()
        (shadow / "enclos").write_text("#!/bin/sh\necho old\n")
        (shadow / "enclos").chmod(0o755)
        result = self.run_installer(path_first=[shadow])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Another enclos comes first on your PATH: " + str(shadow / "enclos"), result.stdout)
        self.assertIn("cargo uninstall enclos", result.stdout)
        self.assert_upgrade_guidance(result)

        self.installed_binary().unlink()
        result = self.run_installer(settings=LINUX, path_first=[shadow])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Another enclos comes first on your PATH: " + str(shadow / "enclos"), result.stdout)
        self.assert_upgrade_guidance(result)

        prefix_bin = self.home / ".local" / "bin"
        result = self.run_installer(path_first=[prefix_bin, shadow])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("Another enclos", result.stdout)
        self.assertNotIn("export PATH=", result.stdout)
        self.assert_upgrade_guidance(result)

    def test_a_rosetta_shell_on_apple_silicon_installs_and_an_intel_mac_does_not(self):
        result = self.run_installer(settings={"ARCH": "x86_64", "ARM64_CAPABLE": "1"})
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.log.unlink()
        self.assert_failed(self.run_installer(settings={"ARCH": "x86_64", "ARM64_CAPABLE": ""}), "Apple silicon")
        self.assertEqual(self.commands("curl"), [])

    def test_unsupported_hosts_and_root_stop_before_any_download(self):
        for settings, message in (
            ({"OS": "FreeBSD"}, "supports only macOS and Linux (found FreeBSD)"),
            ({"MACOS_VERSION": "14.7"}, "macOS 15 or later"),
            ({"MACOS_VERSION": "beta"}, "Cannot tell the macOS version"),
            ({"UID": "0"}, "without sudo"),
            ({**LINUX, "ARCH": "armv7l"}, "64-bit x86_64 or arm64 (aarch64) kernel (found armv7l)"),
            ({**LINUX, "ARCH": "i686"}, "64-bit x86_64 or arm64 (aarch64) kernel (found i686)"),
            ({**LINUX, "ARCH": "riscv64"}, "(found riscv64)"),
            ({**LINUX, "UID": "0"}, "without sudo"),
        ):
            with self.subTest(settings=settings):
                self.log.unlink(missing_ok=True)
                self.assert_failed(self.run_installer(settings=settings), message)
                self.assertEqual(self.commands("curl"), [])

    def test_linux_installs_the_archive_for_its_architecture(self):
        for arch, asset in (
            ("x86_64", LINUX_ASSETS["x86_64"]),
            ("amd64", LINUX_ASSETS["x86_64"]),
            ("aarch64", LINUX_ASSETS["aarch64"]),
            ("arm64", LINUX_ASSETS["aarch64"]),
        ):
            with self.subTest(arch=arch):
                self.log.unlink(missing_ok=True)
                self.installed_binary().unlink(missing_ok=True)
                result = self.run_installer(settings={**LINUX, "ARCH": arch})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.urls(), [
                    RELEASES + "/latest",
                    RELEASES + "/download/v0.2.0/" + asset,
                    RELEASES + "/download/v0.2.0/" + asset + ".sha256",
                ])
                with tarfile.open(self.release_archive, "r:gz") as archive:
                    self.assertEqual(self.installed_binary().read_bytes(), archive.extractfile("enclos").read())
                self.assertEqual(self.installed_binary().stat().st_mode & 0o777, 0o755)
                name = "x86_64" if asset == LINUX_ASSETS["x86_64"] else "arm64"
                self.assertIn("Downloading enclos v0.2.0 for Linux on " + name, result.stdout)
                self.assertIn("Installed enclos in " + str(self.home / ".local") + "/bin.", result.stdout)
                # A fresh Linux install ends on the first-install steps, exactly.
                self.assertTrue(result.stdout.endswith(
                    "\nNext, with the bubblewrap package installed:\n  enclos init\n  enclos doctor\n"
                    "  enclos sandbox create lab --backend bubblewrap --template assistant\n"
                    "What Linux needs: https://github.com/victorbonnet/enclos/blob/main/docs/getting-started.md"
                    "#linux-requirements\n"
                ), result.stdout)
                self.assert_no_upgrade_guidance(result)
                self.assertNotIn("Warning", result.stderr)
                # Linux's own tools: no macOS command is asked anything.
                self.assertEqual([c["args"] for c in self.commands("systemd-run")], [["--version"]])
                self.assertEqual(len(self.commands("sha256sum")), 1)
                self.assertEqual(self.commands("sysctl") + self.commands("sw_vers"), [])

    def test_a_mac_never_asks_for_systemd(self):
        result = self.run_installer()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.commands("systemd-run") + self.commands("sha256sum"), [])
        self.assertNotIn("bubblewrap", result.stdout)

    def test_linux_below_systemd_254_or_unreadable_warns_and_still_installs(self):
        for said, warning in (
            ("systemd 252 (252.36-1~deb12u1)\n+PAM\n", "this host has 252, so enclos installs but refuses to start a session"),
            ("systemd 253\n", "this host has 253"),
            ("missing", "Cannot tell the systemd version here"),
            ("", "Cannot tell the systemd version here"),
            ("not systemd at all\n", "Cannot tell the systemd version here"),
            ("systemd unknown\n", "Cannot tell the systemd version here"),
        ):
            with self.subTest(said=said):
                self.installed_binary().unlink(missing_ok=True)
                result = self.run_installer(settings={**LINUX, "SYSTEMD": said})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertTrue(self.installed_binary().is_file())
                self.assertIn("Warning: ", result.stderr)
                self.assertIn(warning, result.stderr)
                self.assertIn("systemd 254 or later", result.stderr)
        for said in ("systemd 254 (254.5-1)\n", "systemd 257 (257.9-1~deb13u1)\n", "systemd 260~rc1 (260~rc1-1)\n"):
            with self.subTest(said=said):
                result = self.run_installer(settings={**LINUX, "SYSTEMD": said})
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn("Warning", result.stderr)

    def test_linux_checks_the_checksum_with_sha256sum(self):
        settings = {**LINUX, "ARCH": "aarch64"}
        asset = LINUX_ASSETS["aarch64"]
        self.assert_failed(
            self.run_installer(settings=settings, checksum="0" * 64 + "  " + asset + "\n"), "does not match")
        self.assertEqual(len(self.commands("sha256sum")), 1)
        self.assertEqual(self.commands("tar") + self.commands("enclos"), [])
        # The macOS archive's checksum is not the arm64 Linux one's.
        digest = hashlib.sha256(self.release_archive.read_bytes()).hexdigest()
        self.assert_failed(
            self.run_installer(settings=settings, checksum=digest + "  " + ASSET + "\n"), "names another file")

    def run_packager(self, *args):
        pack_temp = self.root / "packaging temp"
        pack_temp.mkdir(exist_ok=True)
        packed = subprocess.run(
            ["/bin/bash", str(PACKAGER), *map(str, args)],
            env={"PATH": "/usr/bin:/bin", "TMPDIR": str(pack_temp), "LC_ALL": "C"},
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(list(pack_temp.iterdir()), [])
        return packed

    def test_a_truncated_download_installs_nothing(self):
        text = INSTALLER.read_text()
        last = text.rindex('main "$@"')
        for cut in (len(text) // 4, len(text) // 2, last, last + 3):
            with self.subTest(cut=cut):
                self.log.unlink(missing_ok=True)
                self.run_installer(script=text[:cut])
                self.assertEqual(self.commands("curl"), [])
                self.assertFalse(self.installed_binary().exists())

    def test_the_release_packaging_is_what_the_installer_reads(self):
        binary = self.root / "built enclos"
        binary.write_bytes(fake_enclos())
        for target, settings in (
            ("aarch64-apple-darwin", {}),
            ("x86_64-unknown-linux-musl", {**LINUX, "ARCH": "x86_64"}),
            ("aarch64-unknown-linux-musl", {**LINUX, "ARCH": "aarch64"}),
        ):
            with self.subTest(target=target):
                out = self.root / ("dist " + target)
                packed = self.run_packager(binary, target, out)
                self.assertEqual(packed.returncode, 0, packed.stdout + packed.stderr)
                asset = "enclos-" + target + ".tar.gz"
                self.assertEqual(asset, asset_for(settings))
                self.assertEqual(sorted(p.name for p in out.iterdir()), [asset, asset + ".sha256"])
                self.installed_binary().unlink(missing_ok=True)
                result = self.run_installer(
                    settings=settings, archive=out / asset, checksum=(out / (asset + ".sha256")).read_text())
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.installed_binary().read_bytes(), fake_enclos())

    def test_the_packaging_refuses_a_target_the_installer_does_not_know(self):
        binary = self.root / "built enclos"
        binary.write_bytes(fake_enclos())
        for args in (
            (binary, "x86_64-unknown-linux-gnu", self.root / "dist"),
            (binary, "x86_64-apple-darwin", self.root / "dist"),
            (binary, self.root / "dist"),
        ):
            with self.subTest(args=args):
                packed = self.run_packager(*args)
                self.assertEqual(packed.returncode, 2, packed.stdout + packed.stderr)
                self.assertFalse((self.root / "dist").exists())

    def test_help_installs_nothing(self):
        result = self.run_installer("--help")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("--prefix", result.stdout)
        self.assertEqual(self.commands("curl"), [])

    def test_invalid_arguments_stop_before_any_download(self):
        for args, message in (
            (("--unknown",), "Unknown option"),
            (("--version", "v0.1.0"), "Unknown option"),
            (("--source", "."), "Unknown option"),
            (("--prefix",), "needs a value"),
            (("--prefix", ""), "needs a value"),
            (("--prefix", "relative/path"), "absolute path"),
            (("--prefix", "/"), "filesystem root"),
            (("--prefix", "////"), "filesystem root"),
        ):
            with self.subTest(args=args):
                self.log.unlink(missing_ok=True)
                self.assert_failed(self.run_installer(*args), message)
                self.assertEqual(self.commands("curl"), [])


if __name__ == "__main__":
    unittest.main()
