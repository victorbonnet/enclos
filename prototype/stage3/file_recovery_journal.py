"""Linux prototype for one local file in a private, pre-existing scratch tree.

One transaction per root. The caller supplies stable paths and exclusive access
through recovery. There is NO fencing, writer exclusion, service inventory,
service stop/start or restoration, download verification, installation
integration or system recovery.
Only bytes and private 0600/0700 target mode are supported, without extended
metadata. Use ordinary local filesystems and small files. Checksums detect
corruption, not an attacker controlling the tree. Evidence (including abandoned
temporary files) is retained. Before the first journal rename a crash leaves
the target untouched and recovery refuses a missing journal.
"""

import errno
import hashlib
import json
import os
import re
import secrets
import stat
from contextlib import ExitStack, contextmanager


_JOURNAL = ".recovery-journal"
_BACKUP = ".recovery-backup"
_TEMP_PREFIX = ".recovery-temp-"
_LIMIT = 16 * 1024 * 1024
_DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


class InvalidRecovery(ValueError):
    """Keep the tree for inspection."""


def _require(condition):
    if not condition:
        raise InvalidRecovery("unsafe or inconsistent file recovery state")


def _parts(path):
    _require(type(path) is str and 0 < len(path) <= 4096)
    parts = path.split("/")
    for part in parts:
        _require(re.fullmatch(r"[a-zA-Z0-9_-][a-zA-Z0-9_.-]{0,254}", part))
    return parts


@contextmanager
def _directory(parts, parent=None):
    fd = os.open("/", _DIR) if parent is None else os.dup(parent)
    try:
        for part in parts:
            child = os.open(part, _DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


@contextmanager
def _root(path):
    path = os.fspath(path)
    _require(isinstance(path, str) and path.startswith("/"))
    parts = path[1:].split("/")
    _require(all(p not in ("", ".", "..") for p in parts))
    with _directory(parts) as fd:
        info = os.fstat(fd)
        _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700)
        yield fd


def _absent(parent, name):
    try:
        os.stat(name, dir_fd=parent, follow_symlinks=False)
    except FileNotFoundError:
        return True
    return False


def _read(parent, name, modes=(0o600,), limit=_LIMIT):
    info = os.stat(name, dir_fd=parent, follow_symlinks=False)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    _require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) in modes)
    _require(info.st_size <= limit)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
    with os.fdopen(fd, "rb") as stream:
        _require(os.path.samestat(info, os.fstat(fd)))
        data = stream.read(limit + 1)
        _require(len(data) == info.st_size)
        return data, stat.S_IMODE(info.st_mode)


def _boundary(label):
    """Tests terminate the process here."""


def _publish(parent, name, data, mode, label):
    temp = _TEMP_PREFIX + secrets.token_hex(16)
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=parent)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fchmod(fd, mode)
        os.fsync(fd)
    _boundary(label + ".file")
    os.replace(temp, name, src_dir_fd=parent, dst_dir_fd=parent)
    _boundary(label + ".rename")
    os.fsync(parent)
    _boundary(label + ".directory")


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _encode(record):
    return json.dumps(record, sort_keys=True, separators=(",", ":")).encode()


def _save(root, record, phase):
    record["phase"] = phase
    data = _encode(dict(record, checksum=_digest(_encode(record))))
    _publish(root, _JOURNAL, data, 0o600, phase)


def _load(root, target):
    raw, _ = _read(root, _JOURNAL, limit=8192)
    try:
        record = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise InvalidRecovery("malformed recovery journal") from exc
    # Never recursively encode nested input. All journal fields are scalars.
    _require(type(record) is dict and all(type(v) in (str, int) for v in record.values()))
    # Exact canonical bytes also reject duplicate keys and alternate encodings.
    _require(raw == _encode(record))
    _require(set(record) == {"version", "target", "mode", "old", "new", "phase", "checksum"})
    checksum = record.pop("checksum")
    _require(checksum == _digest(_encode(record)))
    _require(type(record["version"]) is int and record["version"] == 1)
    _require(record["target"] == target)
    _require(type(record["mode"]) is int and record["mode"] in (0o600, 0o700))
    for key in ("old", "new"):
        _require(type(record[key]) is str and re.fullmatch("[0-9a-f]{64}", record[key]))
    _require(record["old"] != record["new"])
    _require(record["phase"] in ("intent", "copying", "restoring", "restored", "done"))
    return record


def _backup(root, record, original):
    if record["phase"] == "intent" and _absent(root, _BACKUP):
        _publish(root, _BACKUP, original, 0o600, "backup")
    data, _ = _read(root, _BACKUP)
    _require(_digest(data) == record["old"])
    return data


def copy_file(root, source, target):
    """Copy distinct local bytes over an existing target. Keep the prior copy.

    If copying fails after publishing intent, call recover before using the target.
    """
    *src, source_name = _parts(source)
    *dst, target_name = _parts(target)
    with _root(root) as base, _directory(src, base) as incoming, _directory(dst, base) as out:
        _require(_absent(base, _JOURNAL))
        _check_clean(base, dst)
        new, _ = _read(incoming, source_name, (0o600, 0o700, 0o644, 0o755))
        old, mode = _read(out, target_name, (0o600, 0o700))
        record = dict(version=1, target=target, mode=mode, old=_digest(old), new=_digest(new))
        _require(record["old"] != record["new"])
        _save(base, record, "intent")
        _backup(base, record, old)
        _save(base, record, "copying")
        _publish(out, target_name, new, mode, "copy")
        _require(_read(out, target_name, (mode,))[0] == new)
        _save(base, record, "done")


def _check_clean(base, dst):
    def check_temps(parent):
        with os.scandir(parent) as entries:
            _require(not any(entry.name.startswith(_TEMP_PREFIX) for entry in entries))

    # Journal and backup temporaries live in the root. Copy and restore
    # temporaries live alongside the target.
    _require(_absent(base, _BACKUP))
    check_temps(base)
    if not dst:
        return
    with ExitStack() as stack:
        try:
            out = stack.enter_context(_directory(dst, base))
        except FileNotFoundError:
            # A clean root need not contain the target directory yet.
            return
        check_temps(out)


def recover(root, target):
    """Roll back an unfinished copy. Verify terminal states on every call.

    In an accessible root, FileNotFoundError means no journal, backup or
    temporary file was found in the expected locations for this target.
    InvalidRecovery means to keep the tree for inspection.
    """
    *dst, name = _parts(target)
    with _root(root) as base:
        try:
            if not _absent(base, _JOURNAL):
                return _recover(base, target, dst, name)
            _check_clean(base, dst)
        except OSError as exc:
            raise InvalidRecovery("cannot read or persist recovery state") from exc
        raise FileNotFoundError(errno.ENOENT, os.strerror(errno.ENOENT), _JOURNAL)


def _recover(base, target, dst, name):
    record = _load(base, target)
    with _directory(dst, base) as out:
        phase = record["phase"]
        current, mode = _read(out, name, (record["mode"],))
        digest = _digest(current)
        allowed = {
            "intent": ("old",),
            "copying": ("old", "new"),
            "restoring": ("old", "new"),
            "restored": ("old",),
            "done": ("new",),
        }
        _require(any(digest == record[key] for key in allowed[phase]))
        original = _backup(base, record, current)
        # A previous process may have died just after a rename, before fsync.
        os.fsync(base)
        _boundary("replay.directory")
        if phase in ("done", "restored"):
            return phase
        if phase != "restoring":
            _save(base, record, "restoring")
        if digest == record["new"]:
            _publish(out, name, original, mode, "restore")
            _require(_read(out, name, (mode,))[0] == original)
        else:
            os.fsync(out)
            _boundary("original.directory")
        _save(base, record, "restored")
        return "restored"
