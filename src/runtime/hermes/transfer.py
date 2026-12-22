"""Hermes's complete portable data, run only inside the sandbox.

The outer Enclos format treats this payload as opaque. Native installations,
rebuildable caches and live process state do not belong to an agent export.
"""
import io
from contextlib import closing
import json
import os
import re
from pathlib import Path, PurePosixPath
import shutil
import sqlite3
import stat
import sys
import tarfile
import tempfile

FORMAT = 'hermes-data-v1'
REBUILDABLE = {'.venv', 'venv', '__pycache__', 'node_modules'}
RUNTIME = {'hermes-agent', 'tools', 'installs', 'cache', 'profiles', 'backups', 'state-snapshots'}
TRANSIENT = {'gateway.pid', 'gateway.lock', 'gateway_state.json', 'processes.json', 'spawn-ledger.json', 'gateway-starts.log'}
HOME_SKIP = {'.profile', '.bashrc', '.bash_profile', '.zshrc', '.hermes', '.cache', '.rustup', '.npm', '.bun', 'tmp'}
# Files a shell, git or a login runs or takes commands from as it starts, and
# their folders. They are not agent data: export leaves them out, and import
# drops them from an older export. In lower case, compared without case.
STARTUP = {'.profile', '.bashrc', '.bash_profile', '.bash_login', '.bash_logout', '.bash_aliases',
           '.zshrc', '.zshenv', '.zprofile', '.zlogin', '.zlogout', '.kshrc', '.cshrc', '.tcshrc', '.login', '.logout',
           '.config/fish', '.config/zsh', '.config/nushell', '.gitconfig', '.config/git', '.inputrc',
           '.pam_environment', '.xprofile', '.xsession', '.xsessionrc', '.xinitrc',
           '.config/environment.d', '.config/systemd', '.config/autostart', '.local/share/systemd'}
# Bounds of what an export unpacks to, held by export and import alike: a small
# archive can hold a great deal of zeros, or of empty files.
MAX_BYTES = 32 * 1024**3
MAX_ENTRIES = 1_000_000
SHARED = ('auth.json', '.env', 'shared', 'pairing', 'platforms/pairing', 'plugins', 'skills')


def valid_name(name):
    return 2 <= len(name) <= 41 and name[0].islower() and name.isascii() and all(c.islower() or c.isdigit() or c == '-' for c in name)


def startup(rel):
    """Whether a path in the home is a startup file, or inside a folder of them."""
    parts = tuple(part.lower() for part in rel.parts)
    return any('/'.join(parts[:length]) in STARTUP for length in (1, 2, 3))


def files_at(path, home, seen=None, skip=None, prefix=Path()):
    """Materialize internal links; refuse escapes and loops rather than omit data.

    skip(prefix / name) leaves an entry out before anything beneath it is read."""
    seen = set() if seen is None else seen
    if path.is_symlink():
        real = path.resolve(strict=True)
        if home not in real.parents or real in seen:
            raise ValueError('a data link leaves the sandbox home or forms a loop')
        seen = seen | {real}
    mode = path.stat().st_mode
    if stat.S_ISDIR(mode):
        for item in sorted(path.iterdir()):
            if item.name in REBUILDABLE or item.name.endswith(('-wal', '-shm', '.pyc', '.sock', '.pid', '.lock')) or item.name in TRANSIENT:
                continue
            if skip and skip(prefix / item.name): continue
            for rel, file in files_at(item, home, seen, skip, prefix / item.name):
                yield Path(item.name) / rel, file
    elif stat.S_ISREG(mode):
        yield Path(), path
    elif not stat.S_ISSOCK(mode):
        raise ValueError('unsupported special file in agent data')


def add_file(archive, source, name):
    with source.open('rb') as probe: sqlite = probe.read(16) == b'SQLite format 3\0'
    if sqlite:
        # SQLite's backup includes committed WAL content; copying the main file
        # alone loses messages even after a gateway exits.
        with tempfile.TemporaryDirectory() as tmp:
            dst = Path(tmp) / 'state.db'
            with closing(sqlite3.connect(source.as_uri() + '?mode=ro', uri=True)) as src:
                with closing(sqlite3.connect(dst)) as out:
                    src.backup(out)
            archive.add(dst, arcname=name, recursive=False)
            return dst.stat().st_size
    else:
        info = archive.gettarinfo(str(source), arcname=name)
        info.type = tarfile.REGTYPE
        info.linkname = ''
        info.mode = 0o700 if source.stat().st_mode & 0o111 else 0o600
        before = source.stat()
        with source.open('rb') as stream:
            archive.addfile(info, stream)
        after = source.stat()
        if (before.st_ino, before.st_size, before.st_mtime_ns) != (after.st_ino, after.st_size, after.st_mtime_ns):
            raise ValueError('agent data changed while being exported; stop interactive writers and retry')
        return before.st_size


class LimitedOutput:
    def __init__(self, output, limit): self.output = output; self.limit = limit; self.size = 0
    def write(self, data):
        if self.size + len(data) > self.limit: raise ValueError('runtime data exceeds the export size limit')
        n = self.output.write(data); self.size += n; return n
    def flush(self): self.output.flush()
    def tell(self): return self.size


# tools.tool_result_storage._with_pointer emits an inline suffix or a
# standalone text part; archive_list_for_summary appends a headed bullet list.
# Bare cache paths in conversation prose are not durable pointers. Capture the
# whole token before validating, so malformed real pointers cannot be truncated
# to a safe-looking filename.
PRUNED_POINTER = re.compile(r'(?: — full result: |^full result: )([^\s"<>]+)')
ARCHIVE_LIST_HEADING = 'Archived tool output (exact originals; read_file a path to recover one):'


def native_archive_paths(text):
    yield from (match.group(1) for match in PRUNED_POINTER.finditer(text))
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line != ARCHIVE_LIST_HEADING: continue
        for bullet in lines[index + 1:]:
            if not bullet.startswith('- '): break
            yield bullet[2:]


PRUNED_NAME = re.compile(r'[A-Za-z0-9_.-]+')
RECALL_ENTRY = ('messages', 'bookend_start', 'bookend_end', 'match_message_id')


# tools.session_search_tool stores display crops beside the full recovered
# messages: _shape_message cuts content (content_truncated/original_content_chars)
# and _derived_snippet windows a discovery entry's snippet. A crop may cut a
# pointer, so it is display data: neither required nor rewritten.
def recall_crops(item):
    crops = set()
    if item.get('content_truncated') is True and type(item.get('original_content_chars')) is int:
        crops.add('content')
    if 'session_id' in item and any(key in item for key in RECALL_ENTRY):
        crops.add('snippet')
    return {key for key in crops if isinstance(item.get(key), str)}


# tools.session_search_tool _ok(mode=...) results: read/scroll messages and each
# discover entry's messages and bookends, every one shaped by _shape_message.
def recalled_messages(item):
    if not isinstance(item, dict) or item.get('success') is not True:
        return []
    if item.get('mode') in {'read', 'scroll'} and isinstance(item.get('session_id'), str):
        lists = [item.get('messages')]
    elif item.get('mode') == 'discover' and isinstance(item.get('results'), list):
        lists = [entry.get(key) for entry in item['results'] if isinstance(entry, dict) and isinstance(entry.get('session_id'), str)
                 for key in ('messages', 'bookend_start', 'bookend_end')]
    else:
        return []
    return [m for found in lists if isinstance(found, list) for m in found
            if isinstance(m, dict) and isinstance(m.get('role'), str) and 'content' in m]


def map_json(item, visit, recall=False, recalled=frozenset()):
    """Apply visit(text, recall) to decoded JSON strings, leaving native crops unchanged."""
    if isinstance(item, str): return visit(item, recall)
    if isinstance(item, list): return [map_json(child, visit, recall, recalled) for child in item]
    if isinstance(item, dict):
        crops = recall_crops(item)
        recalled = recalled | {id(m) for m in recalled_messages(item)}
        return {key: child if key in crops else map_json(child, visit, recall or (key == 'content' and id(item) in recalled), recalled)
                for key, child in item.items()}
    return item


# Native session_search reads another profile of this Hermes root (profile=,
# @session:<profile>/<id>, root <-> named) and quotes that profile's genuine
# pointers. Owner rule: inside recalled message content they are display text,
# never required, read or rewritten, and that profile's files stay out.
OTHER_HOME = re.compile(r'(?:profiles/[a-z0-9][a-z0-9_-]{0,63}/)?')  # hermes_constants.PROFILE_ID_RE


def archive_pointers(text, origin, recall=False):
    if not isinstance(text, str):
        return []
    # api_content is JSON text; decode it before examining display paths.
    try:
        value = json.loads(text.removeprefix('\x00json:'))
    except (ValueError, TypeError):
        value = None
    if isinstance(value, (list, dict)):
        result = []
        map_json(value, lambda child, inner: result.extend(archive_pointers(child, origin, inner)), recall)
        return result
    result = []
    for pointer in native_archive_paths(text):
        if 'cache/pruned/' not in pointer:
            continue
        prefix, filename = pointer.rsplit('cache/pruned/', 1)
        if PRUNED_NAME.fullmatch(filename) and filename not in {'.', '..'}:
            hermes = origin.parts.index('.hermes')
            own = {str(origin) + '/', '~/' + '/'.join(origin.parts[hermes:]) + '/'}
            if prefix in own:
                result.append((pointer, 'cache/pruned/' + filename))
                continue
            roots = (str(Path(*origin.parts[:hermes + 1])) + '/', '~/.hermes/')
            if recall and any(prefix.startswith(root) and OTHER_HOME.fullmatch(prefix[len(root):]) for root in roots):
                continue
        raise ValueError('unsafe durable archive reference')
    return result


def message_archive_rows(dbfile):
    with closing(sqlite3.connect(dbfile)) as db:
        columns = {r[1] for r in db.execute('PRAGMA table_info(messages)')}
        fields = [c for c in ('content', 'api_content') if c in columns]
        if not fields: return []
        return db.execute('SELECT ' + ','.join(fields) + ' FROM messages').fetchall()


def checked_archive(profile, relative):
    if any(parent.is_symlink() for parent in (profile, *profile.parents)):
        raise ValueError('linked durable archive parent')
    path = profile
    for part in Path(relative).parts:
        path = path / part
        if path.is_symlink(): raise ValueError('linked durable archive')
    if not path.is_file(): raise ValueError('missing durable archive')
    return path


def rewrite_archive_text(text, origin, destination, profile, referenced, recall=False):
    if not isinstance(text, str): return text
    prefix = '\x00json:' if text.startswith('\x00json:') else ''
    try:
        value = json.loads(text[len(prefix):])
    except ValueError:
        value = None
    if isinstance(value, (dict, list)):
        updated = map_json(value, lambda child, inner: rewrite_archive_text(child, origin, destination, profile, referenced, inner), recall)
        return prefix + json.dumps(updated) if updated != value else text
    for pointer, relative in archive_pointers(text, origin, recall):
        checked_archive(profile, relative)
        referenced.add(relative)
        text = text.replace(pointer, str(destination / relative))
    return text


def relocate_archives(profile, origin, destination):
    referenced = set()
    dbfile = profile / 'state.db'
    if dbfile.exists():
        with closing(sqlite3.connect(dbfile)) as db:
            columns = {r[1] for r in db.execute('PRAGMA table_info(messages)')}
            for field in ('content', 'api_content'):
                if field not in columns: continue
                for rowid, text in db.execute('SELECT rowid,' + field + ' FROM messages').fetchall():
                    updated = rewrite_archive_text(text, origin, destination, profile, referenced)
                    if updated != text:
                        db.execute('UPDATE messages SET ' + field + '=? WHERE rowid=?', (updated, rowid))
            db.commit()
    cache = profile / 'cache'
    if cache.exists():
        for file in cache.rglob('*'):
            if file.is_file() and str(file.relative_to(profile)) not in referenced:
                raise ValueError('unreferenced cache in agent data')


def export(home, name, output, max_bytes=MAX_BYTES):
    with tempfile.TemporaryDirectory() as temporary:
        _export(home, name, output, max_bytes, Path(temporary))


def _export(home, name, output, max_bytes, snapshots):
    root = home / '.hermes'
    profile = root if name == 'default' else root / 'profiles' / name
    if profile.is_symlink() or not profile.is_dir():
        raise ValueError('agent data is missing or linked')
    selected = {}
    if name != 'default':
        for rel in SHARED:
            src = root / rel
            if src.exists():
                for child, file in files_at(src, home):
                    selected['shared/' + str(Path(rel) / child)] = file
    for item in sorted(profile.iterdir()):
        if item.name in RUNTIME or item.name in TRANSIENT or item.name in REBUILDABLE or item.name.endswith(('-wal', '-shm', '.pid', '.lock')):
            continue
        for rel, file in files_at(item, home):
            selected['profile/' + str(Path(item.name) / rel)] = file
    runtime_commands = {'hermes', 'hermes-agent', 'hermes-acp', 'uv', 'uvx'}
    if (root / 'profiles').exists():
        runtime_commands.update(p.name for p in (root / 'profiles').iterdir() if p.is_dir())
    for item in sorted(home.iterdir()):
        if item.name in HOME_SKIP or startup(Path(item.name)) or item == output or item.name.startswith('.enclos-') or item.name.startswith('.enclos-export-'):
            continue
        for rel, file in files_at(item, home, skip=startup, prefix=Path(item.name)):
            key = Path(item.name) / rel
            if key.parts[:2] in {('.cargo', 'registry'), ('.cargo', 'git'), ('.cargo', 'bin')} or key.parts[:2] == ('.local', 'lib') or key.parts[:3] == ('.local', 'share', 'uv') or key.parts[:2] == ('bin', 'mktemp'):
                continue
            if key.parts[:2] == ('.local', 'bin') and len(key.parts) == 3 and key.name in runtime_commands:
                continue
            selected['home/' + str(key)] = file
    # Resolve references from the very same WAL-consistent snapshots we ship.
    for key, file in list(selected.items()):
        if key != 'profile/state.db': continue
        with file.open('rb') as stream:
            if stream.read(16) != b'SQLite format 3\0': continue
        snapshot = snapshots / str(len(list(snapshots.iterdir())))
        with closing(sqlite3.connect(file.as_uri() + '?mode=ro', uri=True)) as src:
            with closing(sqlite3.connect(snapshot)) as dst: src.backup(dst)
        selected[key] = snapshot
        for row in message_archive_rows(snapshot):
            for text in row:
                for _, relative in archive_pointers(text, profile):
                    selected['profile/' + relative] = checked_archive(profile, relative)
    meta = json.dumps({'format': FORMAT, 'home': str(home), 'profile': str(profile), 'agent': name}).encode()
    # Count as restore does: the manifest, each file and each folder it unpacks to.
    folders = {str(parent) for key in selected for parent in PurePosixPath(key).parents[:-1]}
    if len(selected) + 1 + len(folders) > MAX_ENTRIES: raise ValueError('runtime data holds too many files and folders to export')
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    unpacked = len(meta)
    try:
        with os.fdopen(fd, 'wb') as raw, tarfile.open(fileobj=LimitedOutput(raw, max_bytes), mode='w:gz') as archive:
            info = tarfile.TarInfo('manifest.json'); info.size = len(meta); info.mode = 0o600
            archive.addfile(info, io.BytesIO(meta))
            for key, file in sorted(selected.items()):
                unpacked += add_file(archive, file, key)
                if unpacked > max_bytes: raise ValueError('unpacked runtime data exceeds the export size limit')
    except BaseException:
        output.unlink(missing_ok=True)
        raise


def restore(home, name, source, context=None, max_bytes=MAX_BYTES):
    # Built-in data can be exported and restored as a fresh named agent. Never
    # overwrite the destination's existing built-in agent or shared credentials.
    if name == 'default':
        raise ValueError('restore the built-in agent under a fresh agent name')
    root = home / '.hermes'
    profiles = root / 'profiles'
    profiles.mkdir(parents=True, exist_ok=True)
    if profiles.is_symlink() or (profiles / name).exists() or (profiles / name).is_symlink():
        raise ValueError('destination agent already exists or is linked')
    with tempfile.TemporaryDirectory(prefix='.enclos-restore-', dir=home) as tmp:
        stage = Path(tmp)
        # entries: every file and every folder the archive unpacks to
        seen = set(); entries = set(); metadata = None; unpacked = 0
        with tarfile.open(source) as archive:
            for item in archive:
                path = PurePosixPath(item.name)
                if (not item.isfile() or path.is_absolute() or str(path) != item.name or '\\' in item.name
                        or any(x in {'.', '..'} for x in path.parts) or item.name in seen):
                    raise ValueError('unsafe or duplicate runtime export entry')
                seen.add(item.name); unpacked += item.size
                entries.add(item.name); entries.update(str(parent) for parent in path.parents[:-1])
                if item.size < 0 or unpacked > max_bytes: raise ValueError('unpacked agent data exceeds its limit')
                if len(entries) > MAX_ENTRIES: raise ValueError('agent data holds too many files and folders')
                stream = archive.extractfile(item)
                if item.name == 'manifest.json':
                    if item.size > 65536: raise ValueError('runtime manifest too large')
                    metadata = json.load(stream)
                    continue
                if not path.parts or path.parts[0] not in {'profile', 'home', 'shared'} or len(path.parts) < 2:
                    raise ValueError('unknown runtime export entry')
                if path.parts[0] in {'profile', 'shared'} and (path.parts[1] in RUNTIME or path.parts[1] in TRANSIENT) and not (path.parts[0] == 'profile' and len(path.parts) == 4 and path.parts[1:3] == ('cache', 'pruned') and PRUNED_NAME.fullmatch(path.name)):
                    raise ValueError('runtime installation or live state in agent data')
                # Startup files are dropped, even those HOME_SKIP also names.
                if path.parts[0] == 'home' and startup(PurePosixPath(*path.parts[1:])): continue
                if path.parts[0] == 'home' and (path.parts[1] in HOME_SKIP or path.parts[1].startswith('.enclos-') or path.parts[1:3] == ('.local', 'lib') or path.parts[1:4] == ('.local', 'share', 'uv') or (path.parts[1:3] == ('.local', 'bin') and path.name in {'hermes', 'hermes-agent', 'hermes-acp', 'uv', 'uvx'}) or path.parts[1:3] == ('bin', 'mktemp')):
                    raise ValueError('runtime installation in shared data')
                dest = stage.joinpath(*path.parts); dest.parent.mkdir(parents=True, exist_ok=True)
                with dest.open('xb') as out: shutil.copyfileobj(stream, out)
                dest.chmod(0o700 if item.mode & 0o111 else 0o600)
        if not isinstance(metadata, dict) or metadata.get('format') != FORMAT:
            raise ValueError('unsupported Hermes data export')
        if any(not isinstance(metadata.get(key), str) or not metadata[key] or len(metadata[key]) > 4096 for key in ('home', 'profile', 'agent')):
            raise ValueError('invalid Hermes data manifest')
        if not valid_name(metadata['agent']) or not Path(metadata['home']).is_absolute():
            raise ValueError('invalid Hermes data manifest')
        expected_profile = Path(metadata['home']) / '.hermes'
        if metadata['agent'] != 'default': expected_profile = expected_profile / 'profiles' / metadata['agent']
        if str(expected_profile) != metadata['profile']: raise ValueError('invalid Hermes profile origin')
        profile = stage / 'profile'
        if not profile.is_dir(): raise ValueError('empty agent data')
        destination = profiles / name
        shared = stage / 'shared'
        if shared.exists():
            for file in shared.rglob('*'):
                if not file.is_file(): continue
                rel = file.relative_to(shared); dest = profile / rel
                dest.parent.mkdir(parents=True, exist_ok=True)
                if not dest.exists(): shutil.copy2(file, dest)
                elif str(rel) in {'auth.json', '.env'}:
                    # Keep both original credential files as well as the effective
                    # profile-local credentials, avoiding changes to other agents.
                    original = profile / '.enclos-shared-originals' / rel
                    original.parent.mkdir(parents=True, exist_ok=True); shutil.copy2(file, original)
                    if str(rel) == '.env':
                        dest.write_bytes(file.read_bytes() + b'\n' + dest.read_bytes())
                    else:
                        def merge(base, own):
                            if isinstance(base, dict) and isinstance(own, dict):
                                return {key: merge(base.get(key), own[key]) if key in own else value for key, value in {**base, **own}.items()}
                            return own if own not in (None, [], {}) else base
                        dest.write_text(json.dumps(merge(json.loads(file.read_text()), json.loads(dest.read_text()))))
        # Rebase runtime settings, leaving chat logs, memories, auth and plugin
        # source unchanged. Never interpret any imported value as a command here.
        for p in list(profile.rglob('*')):
            if '.enclos-shared-originals' in p.parts: continue
            if p.is_file() and p.name != 'auth.json' and (p.suffix in {'.yaml', '.yml', '.toml', '.ini', '.cfg'} or p.name == '.env') and p.stat().st_size <= 1024 * 1024:
                text = p.read_text()
                text = text.replace(metadata['profile'], str(destination)).replace(metadata['home'], str(home))
                p.write_text(text)
        extras = stage / 'home'
        context = context or {}
        # Runtime-local session routing is owned here, never by the engine.
        mappings = context.get('conversations', {})
        for dbfile in profile.rglob('*.db'):
            with closing(sqlite3.connect(dbfile)) as db:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if 'sessions' not in tables: continue
                columns = {r[1] for r in db.execute('PRAGMA table_info(sessions)')}
                for col in ('chat_id', 'session_key'):
                    if col in columns:
                        for old, new in mappings.items():
                            db.execute('UPDATE sessions SET ' + col + ' = replace(' + col + ',?,?) WHERE instr(' + col + ',?)>0', (old, new, old))
                if 'profile_name' in columns:
                    db.execute('UPDATE sessions SET profile_name=?', (name,))
                db.commit()
        relocate_archives(profile, Path(metadata['profile']), destination)
        alias = home / '.local/bin' / name
        alias.parent.mkdir(parents=True, exist_ok=True)
        if alias.exists() or alias.is_symlink(): raise ValueError('destination command already exists')
        # Preserve foreign executable bytes, but keep them off this host's PATH.
        import platform
        expected = {'x86_64': 62, 'aarch64': 183, 'arm64': 183}.get(platform.machine())
        for executable in list(profile.rglob('*')) + (list(extras.rglob('*')) if extras.exists() else []):
            if not executable.is_file(): continue
            in_profile = executable.is_relative_to(profile)
            relative = executable.relative_to(profile if in_profile else extras)
            if in_profile and relative.parts[0] == '.enclos-foreign-tools': continue
            with executable.open('rb') as stream: header = stream.read(20)
            foreign = header[:4] == b'\x7fELF' and (sys.platform != 'linux' or int.from_bytes(header[18:20], 'little' if header[5] == 1 else 'big') != expected)
            if foreign:
                saved = profile / '.enclos-foreign-tools' / (relative if in_profile else Path('shared-home') / relative)
                saved.parent.mkdir(parents=True, exist_ok=True); executable.rename(saved)
        if extras.exists():
            # Preflight every shared file before publishing anything. A second
            # import may share identical resources, never overwrite other agents.
            for p in extras.rglob('*'):
                if not p.is_file(): continue
                dest = home / p.relative_to(extras)
                cursor = home
                for part in dest.relative_to(home).parts:
                    cursor = cursor / part
                    if cursor.is_symlink(): raise ValueError('linked destination shared data')
                if dest.exists() and (not dest.is_file() or dest.read_bytes() != p.read_bytes()):
                    raise ValueError('conflicting shared data; restore into a fresh sandbox')
        # Publish only after all preflight and session remapping succeeded.
        # Roll back our new shared files if publication fails; never overwrite
        # a file another import or running agent created in the meantime.
        created = []; published = False
        try:
            if extras.exists():
                for p in extras.rglob('*'):
                    if not p.is_file(): continue
                    dest = home / p.relative_to(extras)
                    if dest.exists(): continue  # identical file, checked above
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    fd = os.open(dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700 if p.stat().st_mode & 0o111 else 0o600)
                    created.append(dest)
                    with os.fdopen(fd, 'wb') as out, p.open('rb') as src: shutil.copyfileobj(src, out)
            profile.rename(destination); published = True
            fd = os.open(alias, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o700)
            created.append(alias)
            with os.fdopen(fd, 'w') as out: out.write('#!/bin/sh\nexec hermes -p ' + name + ' "$@"\n')
        except BaseException:
            for p in reversed(created): p.unlink(missing_ok=True)
            if published: destination.rename(profile)
            raise



if __name__ == '__main__':
    try:
        operation, name, path, context = sys.argv[1:]
        os.umask(0o077)
        if not valid_name(name): raise ValueError('invalid agent name')
        home = Path.home().resolve()
        if operation == 'export': export(home, name, Path(path), json.loads(context).get('max_bytes', MAX_BYTES))
        elif operation == 'import': restore(home, name, Path(path), json.loads(context))
        else: raise ValueError('unknown transfer operation')
    except Exception as error:
        # File contents (including credentials) never enter the diagnostic.
        print('Hermes transfer failed: ' + (str(error) if type(error) is ValueError else type(error).__name__), file=sys.stderr)
        sys.exit(1)
