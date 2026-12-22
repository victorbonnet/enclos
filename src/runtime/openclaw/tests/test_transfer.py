import importlib.util
import io
import json
from pathlib import Path
import sqlite3
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('transfer', Path(__file__).parents[1] / 'transfer.py')
transfer = importlib.util.module_from_spec(spec); spec.loader.exec_module(transfer)


class TransferTests(unittest.TestCase):
    def test_native_install_provenance_prompt_is_answered_without_overwrite_flags(self):
        command = [sys.executable, '-c', "import sys; assert sys.stdin.isatty() and sys.stdout.isatty(); print('Install this non-ClawHub plugin source? [y/N] ',end='',flush=True); answer=input(); assert answer=='y'; print('native-install-consented')"]
        result = transfer.terminal_command(command, os.environ, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'native-install-consented', result.stdout)
        other = [sys.executable, '-c', "import select,sys; print('Different authorization? [y/N] ',end='',flush=True); assert not select.select([sys.stdin],[],[],0.1)[0]"]
        self.assertEqual(transfer.terminal_command(other, os.environ, timeout=5).returncode, 0)

    def test_bridge_routes_rebase_ownership_without_rekeying_native_history_or_replaying(self):
        peer = transfer.digest(['old', 'alice'])
        result = transfer.imported_routes({'old': {'person': 'alice', 'peer': peer}}, {'old': 'new'}, 'bob', 'kilian')
        self.assertEqual(result['routes']['new'], {'person': 'bob', 'peer': peer, 'origin': {'v': 1, 'conversation': 'old', 'person': 'alice'}})
        self.assertEqual(result['outbox'], []); self.assertEqual(result['receipts'], {})
        again = transfer.imported_routes(result['routes'], {'new': 'third'}, 'carol', 'kilian')
        self.assertEqual(again['routes']['third']['peer'], peer)
        self.assertEqual(again['routes']['third']['origin']['conversation'], 'old')
        with self.assertRaises(ValueError): transfer.imported_routes({'old': {'person': 'alice', 'peer': 'forged'}}, {'old': 'new'}, 'bob', 'kilian')

    def test_home_route_preserves_native_peer_and_requires_destination_owner(self):
        peer = transfer.digest(['enclos-home', 'kilian', 'kilian', 'old-home'])
        route = {'kind': 'home', 'person': 'alice', 'peer': peer}
        result = transfer.imported_routes({'old-home': route}, {'old-home': 'new-home'}, 'bob', 'kilian')
        self.assertEqual(result['routes']['new-home']['peer'], peer)
        with self.assertRaises(ValueError): transfer.imported_routes({'old-home': route}, {'old-home': 'new-home'}, None, 'kilian')

    def test_native_snapshot_refuses_recovery_and_unconsumed_input_but_preserves_terminal_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'agent.sqlite'
            with sqlite3.connect(p) as db:
                db.execute('create table session_nodes(entry_json text)')
                db.execute('create table session_pending_inputs(state text,consumed_event_id text)')
                db.execute('insert into session_nodes values (?)', (json.dumps({'status': 'done', 'activeWriterRunId': 'historic', 'restartRecoveryTerminalRunIds': ['historic']}),))
            transfer.assert_idle_database(p)
            with sqlite3.connect(p) as db: db.execute("insert into session_pending_inputs values ('cancelled',null)")
            transfer.assert_idle_database(p)
            with sqlite3.connect(p) as db: db.execute("insert into session_pending_inputs values ('queued',null)")
            with self.assertRaises(ValueError): transfer.assert_idle_database(p)
            with sqlite3.connect(p) as db:
                db.execute('delete from session_pending_inputs'); db.execute('update session_nodes set entry_json=?', (json.dumps({'mainRestartRecovery': {'cycleId': 'pending'}}),))
            with self.assertRaises(ValueError): transfer.assert_idle_database(p)
            for entry in [{'status': 'interrupted', 'abortedLastRun': True, 'restartRecoveryRuns': [{'runId': 'unresolved'}]},
                          {'status': 'done', 'restartRecoveryDeliveryRunId': 'delivery'}]:
                with sqlite3.connect(p) as db: db.execute('update session_nodes set entry_json=?', (json.dumps(entry),))
                with self.assertRaises(ValueError): transfer.assert_idle_database(p)
            with sqlite3.connect(p) as db: db.execute('update session_nodes set entry_json=?', (json.dumps({'restartRecoveryRuns': [{'runId': 'historic'}], 'restartRecoveryTerminalRunIds': ['historic']}),))
            transfer.assert_idle_database(p)

    def test_archive_rejects_links_traversal_duplicates_and_runtime_control_files(self):
        cases = [('home/.openclaw/state/openclaw.sqlite', tarfile.REGTYPE), ('../escape', tarfile.REGTYPE),
                 ('home/bin/openclaw', tarfile.REGTYPE), ('agent/openclaw-agent.sqlite', tarfile.REGTYPE),
                 ('workspace/link', tarfile.SYMTYPE), ('home/.local/share/openclaw/bin/openclaw', tarfile.REGTYPE)]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for i, (name, kind) in enumerate(cases):
                with self.subTest(name=name):
                    p = root / f'{i}.tgz'; dest = root / f'dest-{i}'; dest.mkdir()
                    with tarfile.open(p, 'w:gz') as out:
                        entry = tarfile.TarInfo(name); entry.type = kind; entry.size = 1 if kind == tarfile.REGTYPE else 0; entry.linkname = '../../escape'
                        out.addfile(entry, io.BytesIO(b'x') if entry.size else None)
                    with self.assertRaises(ValueError): transfer.extract(p, dest)

    def test_archive_bounds_and_startup_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); archive = root / 'agent.tgz'
            startup = ['.zshenv', '.zprofile', '.bash_login', '.gitconfig', '.config/fish/config.fish', '.config/git/config', '.ZLOGIN']
            with tarfile.open(archive, 'w:gz') as out:
                for name, data in [('manifest.json', b'{}'), ('home/.config/my-app/settings', b'kept')] + [('home/' + rel, b'x') for rel in startup]:
                    entry = tarfile.TarInfo(name); entry.size = len(data); out.addfile(entry, io.BytesIO(data))
            dest = root / 'dest'; dest.mkdir()
            self.assertEqual(transfer.extract(archive, dest), {})
            self.assertEqual((dest / 'home/.config/my-app/settings').read_text(), 'kept')
            for rel in startup: self.assertFalse((dest / 'home' / rel).exists(), rel)
            with mock.patch.object(transfer, 'MAX_ENTRIES', 3):
                again = root / 'again'; again.mkdir()
                with self.assertRaisesRegex(ValueError, 'too many files'): transfer.extract(archive, again)
                data = root / 'data'; data.mkdir()
                for i in range(4): (data / str(i)).touch()
                with self.assertRaisesRegex(ValueError, 'too many files'): transfer.write_archive(data, root / 'out.tgz', 1024)
                self.assertFalse((root / 'out.tgz').exists())

    def test_startup_files_once_refused_on_import_are_dropped(self):
        # A constructed archive in the openclaw-data-v1 layout with home-level
        # startup files that import used to refuse. Exporters ordinarily left
        # them out; this fixture is built for the test, not taken from one.
        def archive_with(path, names):
            with tarfile.open(path, 'w:gz') as out:
                for name, data in [('manifest.json', b'{}')] + [('home/' + rel, b'x') for rel in names]:
                    entry = tarfile.TarInfo(name); entry.size = len(data); out.addfile(entry, io.BytesIO(data))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); startup = ['.bashrc', '.bash_profile', '.profile', '.zshrc']
            archive_with(root / 'legacy.tgz', startup + ['project/notes'])
            dest = root / 'dest'; dest.mkdir()
            self.assertEqual(transfer.extract(root / 'legacy.tgz', dest), {})
            for rel in startup: self.assertFalse((dest / 'home' / rel).exists(), rel)
            self.assertEqual((dest / 'home/project/notes').read_text(), 'x')
            # Runtime and control data in the home are still refused
            for i, rel in enumerate(['.openclaw/openclaw.json', '.cache/x', 'bin/openclaw', '.enclos-app/x']):
                with self.subTest(rel=rel):
                    archive_with(root / f'{i}.tgz', [rel]); again = root / f'dest-{i}'; again.mkdir()
                    with self.assertRaisesRegex(ValueError, 'runtime or control data'): transfer.extract(root / f'{i}.tgz', again)

    def test_import_counts_the_folders_it_makes(self):
        # Regular-file members alone: 2 files, unpacking to 4 folders as well
        # (home, home/a, home/a/b, home/a/b/c).
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); archive = root / 'agent.tgz'
            with tarfile.open(archive, 'w:gz') as out:
                for name, data in [('manifest.json', b'{}'), ('home/a/b/c/file', b'x')]:
                    entry = tarfile.TarInfo(name); entry.size = len(data); out.addfile(entry, io.BytesIO(data))
            home = root / 'home'; home.mkdir()
            with mock.patch.object(transfer, 'MAX_ENTRIES', 5), self.assertRaisesRegex(ValueError, 'too many files and folders'):
                transfer.restore(home, 'new-agent', archive, {})
            self.assertEqual(list(home.iterdir()), [])
            dest = root / 'dest'; dest.mkdir()
            with mock.patch.object(transfer, 'MAX_ENTRIES', 6): transfer.extract(archive, dest)
            self.assertEqual((dest / 'home/a/b/c/file').read_text(), 'x')

    def test_export_counts_folders_as_import_does(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); data = root / 'data'; (data / 'home/a/b').mkdir(parents=True)
            (data / 'manifest.json').write_text('{}'); (data / 'home/a/b/file').write_text('x')
            # 2 files and 3 folders (home, home/a, home/a/b)
            with mock.patch.object(transfer, 'MAX_ENTRIES', 4), self.assertRaisesRegex(ValueError, 'too many files and folders'):
                transfer.write_archive(data, root / 'out.tgz', 1024)
            self.assertFalse((root / 'out.tgz').exists())
            with mock.patch.object(transfer, 'MAX_ENTRIES', 5):
                transfer.write_archive(data, root / 'out.tgz', 1024)
                dest = root / 'dest'; dest.mkdir(); transfer.extract(root / 'out.tgz', dest)
            self.assertEqual((dest / 'home/a/b/file').read_text(), 'x')

    def test_archive_export_and_import_run_on_python_3_9(self):
        # Runs this file's archive, export and import tests, unchanged, on a
        # Python 3.9 interpreter: ENCLOS_PYTHON39, else python3.9 on the PATH.
        python = os.environ.get('ENCLOS_PYTHON39') or shutil.which('python3.9')
        if not python: self.skipTest('no Python 3.9 interpreter (set ENCLOS_PYTHON39 or put python3.9 on the PATH)')
        version = subprocess.run([python, '-I', '-c', 'import sys; print(*sys.version_info[:2], sep=".")'], capture_output=True, text=True, timeout=60)
        self.assertEqual(version.stdout.strip(), '3.9', version.stderr)
        names = ['test_archive_rejects_links_traversal_duplicates_and_runtime_control_files', 'test_archive_bounds_and_startup_files',
                 'test_startup_files_once_refused_on_import_are_dropped', 'test_import_counts_the_folders_it_makes',
                 'test_export_counts_folders_as_import_does', 'test_empty_workspace_and_dependency_lockfiles_survive_the_archive',
                 'test_agent_settings_secret_survives_export_and_rebinds_as_a_reference']
        command = [python, '-I', '-m', 'unittest', 'discover', '-s', str(Path(__file__).parent), '-p', Path(__file__).name]
        for name in names: command += ['-k', name]
        result = subprocess.run(command, capture_output=True, text=True, timeout=300)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f'Ran {len(names)} tests', result.stderr)

    def test_snapshot_identity_and_shared_config_never_replace_another_agent(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp); (p / 'manifest.json').write_text(json.dumps({'database': {'role': 'agent', 'agentId': 'main'}}))
            transfer.assert_snapshot_identity(p, 'main')
            with self.assertRaises(ValueError): transfer.assert_snapshot_identity(p, 'kilian')
        target = {'plugins': {'entries': {'existing': {'enabled': True}}}}
        transfer.merge_shared(target, {'plugins': {'entries': {'codex': {'enabled': True}}}})
        self.assertTrue(target['plugins']['entries']['existing']['enabled'])
        with self.assertRaises(ValueError): transfer.merge_shared(target, {'plugins': {'entries': {'existing': {'enabled': False}}}})

    def test_runtime_installs_are_pruned_before_following_their_links(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp); root = home / '.local/share'; root.mkdir(parents=True)
            (root / 'openclaw').symlink_to('/outside-runtime'); (root / 'user-data').mkdir(); (root / 'user-data/state').write_text('persistent')
            files = list(transfer.regular_tree(home / '.local', home, Path('.local'), lambda rel: transfer.home_skip(rel, transfer.HELPERS)))
            self.assertEqual([str(rel) for rel, _ in files], ['.local/share/user-data/state'])
        self.assertTrue(transfer.valid_plugin_spec('@openclaw/codex@2026.11.3'))
        for value in ['codex@latest', '--option@1.2.3', 'https://untrusted/package.tgz']:
            self.assertFalse(transfer.valid_plugin_spec(value))

    def test_native_host_update_captures_are_never_shared_agent_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp); capture = home / '.openclaw.update-captures'; capture.mkdir()
            (capture / 'host-recovery').symlink_to('/outside-host-state')
            notes = home / '.openclaw-project-notes'; notes.mkdir(); (notes / 'memory').write_text('kept')
            files = []
            for item in home.iterdir():
                files.extend(transfer.regular_tree(item, home, Path(item.name), lambda rel: transfer.home_skip(rel, transfer.HELPERS)))
            self.assertEqual([str(rel) for rel, _ in files], ['.openclaw-project-notes/memory'])
            archive = home / 'untrusted.tar.gz'; destination = home / 'restored'; destination.mkdir()
            with tarfile.open(archive, 'w:gz') as out:
                entry = tarfile.TarInfo('home/.openclaw.update-captures/host-state'); entry.size = 1
                out.addfile(entry, io.BytesIO(b'x'))
            with self.assertRaises(ValueError): transfer.extract(archive, destination)

    def test_user_links_are_materialized_only_within_the_home_and_without_cycles(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve(); data = home / 'data'; data.mkdir(); (data / 'memory').write_text('kept')
            link = home / 'linked'; link.symlink_to(data)
            self.assertEqual([str(p) for p, _ in transfer.regular_tree(link, home)], ['memory'])
            (data / 'loop').symlink_to(data)
            with self.assertRaises(ValueError): list(transfer.regular_tree(link, home))
            (data / 'loop').unlink(); (data / 'external').symlink_to('/etc/passwd')
            with self.assertRaises(ValueError): list(transfer.regular_tree(link, home))

    def test_manifest_rejects_rekeying_relocation_and_foreign_authority_before_native_writes(self):
        meta = {'format': transfer.FORMAT, 'version': transfer.MINIMUM_OPENCLAW, 'home': '/sandbox', 'agent': 'main',
                'snapshot': 'native-id', 'workspace': '.openclaw/workspace', 'agent_config': {}, 'shared_config': {},
                'plugins': [], 'routes': {}, 'sharedAuth': {'profiles': {}}, 'localAuth': {'profiles': {}},
                'bindings': [], 'legacy_bindings': [], 'host_reference': {}}
        transfer.validate_manifest(meta, Path('/sandbox'), 'main', transfer.MINIMUM_OPENCLAW)
        for patch in [{'agent': 'kilian'}, {'home': '/other'}, {'snapshot': '../escape'}, {'unexpected': True},
                      {'bindings': [['session:kilian:id', {}]]}, {'shared_config': {'gateway': {}}},
                      {'shared_config': {'agents': {'entries': {'foreign': {}}}}}]:
            with self.subTest(patch=patch), self.assertRaises(ValueError):
                transfer.validate_manifest({**meta, **patch}, Path('/sandbox'), 'main', transfer.MINIMUM_OPENCLAW)

    def test_agent_settings_secret_survives_export_and_rebinds_as_a_reference(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve()
            home = root / 'home'; home.mkdir()
            agent = 'main'
            cfg = home / '.openclaw/openclaw.json'
            workspace = home / '.openclaw/workspace'
            workspace.mkdir(parents=True)
            (home / ".openclaw/agents/main/agent").mkdir(parents=True)
            provider = 'enclos-' + transfer.hashlib.sha256(agent.encode()).hexdigest()[:16]
            ref = {'source': 'file', 'provider': provider, 'id': '/MODEL_TOKEN'}
            config = {'agents': {'entries': {agent: {'workspace': str(workspace)}}, 'ownership': 'explicit'},
                      'models': {'providers': {'example': {'apiKey': ref}}}}
            cfg.write_text(json.dumps(config))
            archive = root / 'runtime.tar.gz'
            secret_file = root / 'protected/main.env'
            secret_file.parent.mkdir()
            secret_file.write_text('{"MODEL_TOKEN":"fixture-value-stays-in-enclos"}')
            native_calls = []

            def native_data(_home, operation, _agent, output, _directory, _credential_files=None):
                if operation == 'export':
                    output.write_text(json.dumps({'version': transfer.MINIMUM_OPENCLAW, 'config': config,
                        'agentNames': [agent], 'sharedAuth': {'profiles': {}}, 'localAuth': {'profiles': {}},
                        'bindings': [], 'legacyBindings': []}))
                if operation == 'check':
                    output.write_text(json.dumps('2026.11.10'))

            def native(_home, *args, **kwargs):
                native_calls.append(args)
                if args[:3] == ('backup', 'sqlite', 'create'):
                    snapshot = Path(args[args.index('--repository')+1]) / 'snapshot-one'
                    snapshot.mkdir(parents=True)
                    with sqlite3.connect(snapshot / 'database.sqlite') as db:
                        db.execute('create table session_nodes(entry_json text)')
                elif args[:2] == ('config', 'patch'):
                    output = json.loads(Path(args[args.index('--file')+1]).read_text())
                    cfg.write_text(json.dumps(output))
                return b'[]'

            with mock.patch.object(transfer, 'native_data', native_data), mock.patch.object(transfer, 'native', native), mock.patch.object(transfer, 'assert_snapshot_identity'):
                transfer.export(home, agent, archive, settings_grants={'agent': ['MODEL_TOKEN']}, write_package_plan=True)
                self.assertEqual(json.loads(archive.with_suffix('.plugins.json').read_text()), [])
                with tarfile.open(archive) as data:
                    manifest = json.load(data.extractfile('manifest.json'))
                self.assertEqual(manifest['shared_config']['models']['providers']['example']['apiKey'], ref)
                self.assertNotIn('fixture-value-stays-in-enclos', json.dumps(manifest))
                # Destination already names the same secret reference.
                home.rename(root / 'saved-home')
                cfg.parent.mkdir(parents=True)
                cfg.write_text(json.dumps({'models': config['models']}))
                transfer.restore(home, agent, archive, {'secret_variables': ['MODEL_TOKEN'], 'agent_secrets_file': str(secret_file)})
            restored = json.loads(cfg.read_text())
            self.assertEqual(restored['models']['providers']['example']['apiKey'], ref)
            self.assertEqual(restored['secrets']['providers'][provider]['path'], str(secret_file))
            self.assertNotIn('fixture-value-stays-in-enclos', cfg.read_text())
            self.assertEqual(secret_file.read_text(), '{"MODEL_TOKEN":"fixture-value-stays-in-enclos"}')

    def test_package_confirmation_precedes_native_import_mutations(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve()
            meta = {'format': transfer.FORMAT, 'version': transfer.MINIMUM_OPENCLAW, 'home': str(home), 'agent': 'main',
                    'snapshot': 'native-id', 'workspace': '.openclaw/workspace', 'agent_config': {}, 'shared_config': {},
                    'plugins': [{'id': 'plugin', 'spec': 'fixture-plugin@1.0.0'}], 'routes': {},
                    'sharedAuth': {'profiles': {}}, 'localAuth': {'profiles': {}}, 'bindings': [],
                    'legacy_bindings': [], 'host_reference': {}}
            def check(_home, operation, _agent, version_file, _directory):
                self.assertEqual(operation, 'check')
                version_file.write_text(json.dumps(transfer.MINIMUM_OPENCLAW))
            with mock.patch.object(transfer, 'extract', return_value=meta), mock.patch.object(transfer, 'native_data', check), mock.patch.object(transfer, 'native') as native:
                for approval in ([], ['fixture-plugin@2.0.0']):
                    with self.assertRaisesRegex(ValueError, 'consent does not match'):
                        transfer.restore(home, 'main', home / 'export.tgz', {'approved_plugins': approval})
                native.assert_not_called()
                self.assertFalse((home / '.openclaw').exists())
            with self.assertRaisesRegex(ValueError, 'update destination OpenClaw'):
                transfer.validate_manifest({**meta, 'version': '2026.11.10'}, home, 'main', transfer.MINIMUM_OPENCLAW)
            transfer.validate_manifest(meta, home, 'main', '2026.11.10')

    def test_empty_workspace_and_dependency_lockfiles_survive_the_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); data = root / 'data'; data.mkdir()
            (data / 'manifest.json').write_text('{}')
            (data / 'workspace/empty').mkdir(parents=True)
            for name in ['uv.lock', 'Cargo.lock', 'yarn.lock']:
                (data / 'workspace' / name).write_text(name)
            files = list(transfer.regular_tree(data / 'workspace', root))
            self.assertEqual({str(p) for p, _ in files}, {'uv.lock', 'Cargo.lock', 'yarn.lock'})
            archive = root / 'export.tgz'; transfer.write_archive(data, archive, 4096)
            restored = root / 'restored'; restored.mkdir(); transfer.extract(archive, restored, 4096)
            self.assertTrue((restored / 'workspace/empty').is_dir())
            self.assertEqual((restored / 'workspace/uv.lock').read_text(), 'uv.lock')
            (data / 'workspace/compressible').write_bytes(b'0' * 8192)
            too_large = root / 'too-large.tgz'
            with self.assertRaises(ValueError): transfer.write_archive(data, too_large, 4096)
            self.assertFalse(too_large.exists())

    def test_plugins_are_reused_or_refused_without_replacing_shared_installations(self):
        installed = {'plugin': {'id': 'example', 'packageName': '@scope/example', 'packageVersion': '1.2.3'},
                     'install': {'source': 'npm', 'resolvedName': '@scope/example', 'resolvedVersion': '1.2.3'}}
        wanted = [{'id': 'example', 'spec': '@scope/example@1.2.3'}]
        self.assertEqual(transfer.missing_plugins([installed], wanted), [])
        self.assertEqual(transfer.missing_plugins([], wanted), ['@scope/example@1.2.3'])
        with self.assertRaises(ValueError): transfer.missing_plugins([installed], [{'id': 'example', 'spec': '@scope/example@1.2.4'}])

    def test_external_codex_owners_refuse_instead_of_publishing_incomplete_data(self):
        for config in [{'homeScope': 'user'}, {'transport': 'websocket'}, {'transport': 'unix'},
                       {'command': '/external/codex'}, {'remoteWorkspaceRoot': '/remote'}, {'nativeHookRelay': {'url': 'https://example.invalid'}}]:
            with self.subTest(config=config), self.assertRaises(ValueError):
                transfer.assert_local_codex({'plugins': {'entries': {'codex': {'config': {'appServer': config}}}}}, {})
        with self.assertRaises(ValueError): transfer.assert_local_codex({}, {'runtime': {'type': 'acp'}})
        own, shared = transfer.projected_config({'agents': {'entries': {'main': {}}}, 'cron': {'enabled': True}, 'hooks': {'enabled': True}}, 'main')
        self.assertNotIn('cron', shared); self.assertNotIn('hooks', shared)
        projected = {'plugins': {'entries': {'codex': {'config': {'appServer': {'homeScope': 'user'}}}}}}
        transfer.merge_shared(projected, shared)
        with self.assertRaises(ValueError): transfer.assert_local_codex(projected, own)
        cfg = {'agents': {'defaults': {'runtime': {'type': 'acp'}}}}
        projected = {key: cfg.get(key, {}) for key in shared}
        transfer.merge_shared(projected, shared)
        with self.assertRaises(ValueError): transfer.assert_local_codex({**cfg, **projected}, own)

    def test_plugin_provenance_consent_uses_a_terminal_without_overwrite_mode(self):
        result = transfer.terminal_command([sys.executable, '-I', '-c', 'import sys; print(sys.stdin.isatty(), sys.stdout.isatty()); print("no overwrite mode")'], os.environ)
        self.assertEqual(result.returncode, 0)
        self.assertIn(b'True True', result.stdout)

    def test_repeat_exports_keep_previous_and_new_inactive_session_references(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp).resolve(); agent = home / 'native/main/agent'; agent.mkdir(parents=True)
            session = agent.parent / 'sessions/history.json'; session.parent.mkdir(); session.write_text('new-one')
            target = home / 'data/agent'; previous = target / 'enclos-source-agent-files/sessions/history.json'
            previous.parent.mkdir(parents=True); previous.write_text('previous-import')
            transfer.preserve_adjacent_files(agent, home, target)
            session.write_text('new-two'); transfer.preserve_adjacent_files(agent, home, target)
            self.assertEqual(sorted(p.read_text() for p in target.rglob('history.json')), ['new-one', 'new-two', 'previous-import'])

    def test_codex_background_queues_refuse_and_temporary_launch_binaries_are_omitted(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp).resolve(); agent = root / 'agent'; home = agent / 'codex-home'; home.mkdir(parents=True)
            with sqlite3.connect(home / 'queue_1.sqlite') as db: db.execute('create table queued_items(id text)')
            transfer.assert_idle_codex(agent)
            with sqlite3.connect(home / 'queue_1.sqlite') as db: db.execute("insert into queued_items values ('pending')")
            with self.assertRaises(ValueError): transfer.assert_idle_codex(agent)
            (home / 'tmp/arg0-linux').mkdir(parents=True); (home / 'tmp/arg0-linux/codex-linux-sandbox').write_text('rebuildable')
            (home / 'sessions').mkdir(); (home / 'sessions/history.jsonl').write_text('retained')
            paths = [str(p) for p, _ in transfer.regular_tree(agent, root)]
            self.assertIn('codex-home/sessions/history.jsonl', paths)
            self.assertFalse(any('/tmp/' in p for p in paths))


if __name__ == '__main__': unittest.main()
