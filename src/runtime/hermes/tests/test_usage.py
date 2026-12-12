import importlib.util
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest import mock

spec = importlib.util.spec_from_file_location('usage', Path(__file__).parents[1] / 'usage.py')
usage = importlib.util.module_from_spec(spec); spec.loader.exec_module(usage)

# The columns of Hermes's `sessions` table the reader uses, as Hermes writes them.
FULL = ('id text primary key, source text, model text, title text, started_at real not null, '
        'ended_at real, last_activity_at real, api_call_count integer default 0, '
        'input_tokens integer default 0, output_tokens integer default 0, '
        'cache_read_tokens integer default 0, cache_write_tokens integer default 0, '
        'reasoning_tokens integer default 0, estimated_cost_usd real, actual_cost_usd real, '
        'cost_status text')


class UsageTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.home = Path(self.temp.name)
        (self.home / '.hermes/profiles/scout').mkdir(parents=True)
        self.out = self.home / 'report.json'

    def db(self, agent, schema=FULL):
        path = usage.agent_db(str(self.home), agent)
        db = sqlite3.connect(path); self.addCleanup(db.close)
        db.execute('pragma journal_mode=wal'); db.execute('create table sessions(' + schema + ')')
        return db

    def run_reader(self, since, *agents):
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}):
            usage.main(['-c', str(self.out), str(since), *agents])
        return {a['agent']: a for a in json.loads(self.out.read_text())['agents']}

    def test_chats_active_in_the_window_add_up_per_model_and_the_top_ones_are_listed(self):
        db = self.db('default')
        rows = [
            # id, source, model, title, started, ended, last, calls, in, out, cr, cw, reasoning, est, actual, status
            ('s1', 'enclos', 'gpt', 'Weather', 100, None, 1000, 26, 83087, 6084, 762752, 0, 0, 0.0, None, 'included'),
            ('s2', 'cli', 'gpt', None, 900, 950, None, 2, 10, 5, 0, 0, 1, 0.0, None, 'included'),
            ('s3', 'cron', 'flash', 'Old', 10, 20, 20, 1, 13154, 25, 0, 0, 0, 0.01, None, 'estimated'),
            ('s4', 'cli', 'flash', 'Paid', 800, None, 900, 1, 100, 10, 0, 0, 0, 0.5, 0.25, 'actual'),
        ]
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', rows); db.commit()
        report = self.run_reader(500, 'default', 'scout')
        default = report['default']
        self.assertTrue(default['found'])
        gpt, flash = default['models']
        self.assertEqual(gpt['model'], 'gpt')
        self.assertEqual(gpt['chats'], 2)
        self.assertEqual(gpt['calls'], 28)
        self.assertEqual(gpt['tokens'], {'input': 83097, 'output': 6089, 'cache_read': 762752,
                                         'cache_write': 0, 'reasoning': 1})
        self.assertEqual(gpt['cost'], {'usd': 0.0, 'kind': 'included'})
        # s3's last activity is before the window: left out whole.
        self.assertEqual(flash['chats'], 1)
        self.assertEqual(flash['cost'], {'usd': 0.25, 'kind': 'actual'})
        self.assertEqual([c['chat'] for c in default['top']], ['s1', 's4', 's2'])
        self.assertEqual(report['scout'], {'agent': 'scout', 'found': False, 'models': [], 'top': []})
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o600)

    def test_a_count_an_older_hermes_does_not_keep_is_null_not_zero(self):
        db = self.db('scout', 'id text, model text, started_at real, input_tokens integer, '
                              'output_tokens integer, cost_status text')
        db.execute("insert into sessions values ('a', 'm', 100, 5, 7, 'mystery')"); db.commit()
        model = self.run_reader(0, 'scout')['scout']['models'][0]
        self.assertEqual(model['tokens'], {'input': 5, 'output': 7, 'cache_read': None,
                                           'cache_write': None, 'reasoning': None})
        self.assertIsNone(model['calls'])
        self.assertEqual(model['cost'], {'usd': None, 'kind': 'unknown'})

    def test_chats_of_several_cost_kinds_are_mixed(self):
        self.assertEqual(usage.cost_kind({'included', 'estimated'}), 'mixed')
        self.assertEqual(usage.cost_kind(set()), 'unknown')

    def test_a_report_already_there_is_never_replaced(self):
        self.out.write_text('{}')
        with self.assertRaises(FileExistsError):
            self.run_reader(0, 'default')
        self.out.unlink(); os.symlink(self.home / 'elsewhere', self.out)
        with self.assertRaises(FileExistsError):
            self.run_reader(0, 'default')
        self.assertFalse((self.home / 'elsewhere').exists())

    def per_model(self, db):
        db.execute('create table session_model_usage(session_id text, model text, task text, '
                   'api_call_count integer, input_tokens integer, output_tokens integer, '
                   'cache_read_tokens integer, cache_write_tokens integer, reasoning_tokens integer, '
                   'estimated_cost_usd real, actual_cost_usd real, cost_status text)')

    def test_every_call_counts_by_the_model_it_went_to_and_counters_beyond_the_rows_go_to_the_chats_model(self):
        db = self.db('default'); self.per_model(db)
        rows = [
            # A chat that switched model halfway; its counters (main loop only) say 3 calls, 300 in.
            ('s1', 'enclos', 'gpt', 'T', 100, None, 1000, 3, 300, 30, 0, 0, 0, 0.0, None, 'included'),
            # A chat from before the table: its counters alone.
            ('s2', 'cli', 'flash', None, 100, None, 1000, 1, 50, 5, 0, 0, 0, 0.01, None, 'estimated'),
        ]
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', rows)
        calls = [
            ('s1', 'gpt', '', 2, 200, 20, 0, 0, 2, 0.0, 0.0, 'included'),
            ('s1', 'big', '', 1, 90, 9, 0, 0, 0, 0.0, 0.0, 'included'),
            # A title the counters never see.
            ('s1', 'gpt', 'title_generation', 1, 40, 4, 0, 0, 0, 0.0, 0.0, 'included'),
        ]
        db.executemany('insert into session_model_usage values (' + ','.join('?' * 12) + ')', calls); db.commit()
        models = {m['model']: m for m in self.run_reader(0, 'default')['default']['models']}
        # gpt: its rows (240 in) and what the counters hold beyond all of s1's rows (300 - 330 -> 0).
        self.assertEqual(models['gpt']['tokens']['input'], 240)
        self.assertEqual(models['gpt']['calls'], 3)
        self.assertEqual(models['gpt']['tokens']['reasoning'], 2)
        self.assertEqual(models['big']['tokens']['input'], 90)
        self.assertEqual(models['flash']['tokens']['input'], 50)
        self.assertEqual(models['flash']['cost'], {'usd': 0.01, 'kind': 'estimated'})
        self.assertEqual(models['gpt']['chats'], 1)
        top = {c['chat']: c for c in self.run_reader_again(0)['default']['top']}
        self.assertEqual(top['s1']['tokens']['input'], 330)
        self.assertEqual(top['s1']['calls'], 4)

    def test_one_model_through_two_providers_is_two_rows_each_naming_its_provider(self):
        db = self.db('default', FULL + ', billing_provider text')
        db.execute('create table session_model_usage(session_id text, model text, task text, '
                   'billing_provider text, api_call_count integer, input_tokens integer, '
                   'output_tokens integer, cache_read_tokens integer, cache_write_tokens integer, '
                   'reasoning_tokens integer, estimated_cost_usd real, actual_cost_usd real, cost_status text)')
        rows = [
            ('s1', 'enclos', 'gpt-5.5', 'T', 100, None, 1000, 1, 100, 10, 0, 0, 0, 0.0, None, 'included', 'openai-codex'),
            ('s2', 'cli', 'gpt-5.5', None, 100, None, 1000, 1, 50, 5, 0, 0, 0, 0.1, None, 'estimated', 'openai'),
            # Hermes's empty default: not said.
            ('s3', 'cli', 'm', None, 100, None, 1000, 1, 7, 0, 0, 0, 0, 0.0, None, 'unknown', ''),
        ]
        db.executemany('insert into sessions values (' + ','.join('?' * 17) + ')', rows)
        calls = [
            ('s1', 'gpt-5.5', '', 'openai-codex', 1, 100, 10, 0, 0, 0, 0.0, 0.0, 'included'),
            # A background call whose row names no provider takes its chat's.
            ('s2', 'gpt-5.5', 'title_generation', '', 1, 4, 1, 0, 0, 0, 0.0, 0.0, None),
        ]
        db.executemany('insert into session_model_usage values (' + ','.join('?' * 13) + ')', calls); db.commit()
        models = {(m['model'], m['model_provider']): m for m in self.run_reader(0, 'default')['default']['models']}
        self.assertEqual(set(models), {('gpt-5.5', 'openai-codex'), ('gpt-5.5', 'openai'), ('m', None)})
        self.assertEqual(models[('gpt-5.5', 'openai-codex')]['tokens']['input'], 100)
        # s2: its title's row (4) and its counters beyond it (50 - 4).
        self.assertEqual(models[('gpt-5.5', 'openai')]['tokens']['input'], 50)

    def test_each_chat_counts_whole_in_the_hour_of_its_last_activity_by_model(self):
        db = self.db('default'); self.per_model(db)
        rows = [
            # Last active at 7300 (hour 7200), started hours before: counted at 7200.
            ('s1', 'kanban', 'gpt', 'Card', 100, None, 7300, 3, 300, 30, 0, 0, 0, 0.0, None, 'included'),
            # Ended, no last activity: its end, 3700, is in hour 3600.
            ('s2', 'cli', 'flash', None, 3601, 3700, None, 1, 50, 5, 0, 0, 0, 0.01, None, 'estimated'),
            # Out of the window: in no hour.
            ('s3', 'cli', 'gpt', None, 10, 20, 20, 1, 1, 1, 0, 0, 0, 0.0, None, 'included'),
        ]
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', rows)
        calls = [
            ('s1', 'gpt', '', 2, 200, 20, 0, 0, 2, 0.0, 0.0, 'included'),
            ('s1', 'big', '', 1, 90, 9, 0, 0, 0, 0.0, 0.0, 'included'),
        ]
        db.executemany('insert into session_model_usage values (' + ','.join('?' * 12) + ')', calls); db.commit()
        default = self.run_reader(100, 'default')['default']
        hours = [(h['at'], h['model'], h['calls'], h['tokens']['input']) for h in default['hours']]
        # s1's gpt: its row and what its counters hold beyond its rows (300 - 290).
        self.assertEqual(hours, [(3600, 'flash', 1, 50), (7200, 'big', 1, 90), (7200, 'gpt', 2, 210)])
        # The hours add up to the models' totals.
        self.assertEqual(sum(h['calls'] for h in default['hours']),
                         sum(m['calls'] for m in default['models']))

    def test_past_the_most_hours_the_oldest_are_each_summed_in_one_row_naming_no_model(self):
        db = self.db('default')
        rows = []
        for i in range(6):
            for model in ('a', 'b'):
                rows.append(('s%d%s' % (i, model), 'cli', model, None, 0, None, i * 3600 + 1,
                             1, 10, 1, 0, 0, 0, 0.0, None, 'included'))
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', rows); db.commit()
        with mock.patch.object(usage, 'MAX_HOURS', 8):
            hours = self.run_reader(0, 'default')['default']['hours']
        # Twelve rows down to eight: the four oldest hours each summed in one.
        self.assertEqual([(h['at'], h['model'], h['calls']) for h in hours], [
            (0, None, 2), (3600, None, 2), (7200, None, 2), (10800, None, 2),
            (14400, 'a', 1), (14400, 'b', 1), (18000, 'a', 1), (18000, 'b', 1),
        ])
        self.assertEqual([h.get('folded', False) for h in hours], [True] * 4 + [False] * 4)

    def test_more_hours_than_the_most_rows_sum_the_oldest_in_one_and_keep_the_totals(self):
        db = self.db('default')
        rows = [('s%d' % i, 'cli', 'a', None, 0, None, i * 3600 + 1, 1, 10, 1, 0, 0, 0, 0.0, None, 'included')
                for i in range(6)]
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', rows); db.commit()
        with mock.patch.object(usage, 'MAX_HOURS', 4):
            hours = self.run_reader(0, 'default')['default']['hours']
        # Six hours of one model in four rows: the three oldest summed in one.
        self.assertEqual([(h['at'], h['model'], h['calls']) for h in hours],
                         [(7200, None, 3), (10800, 'a', 1), (14400, 'a', 1), (18000, 'a', 1)])
        self.assertEqual(sum(h['calls'] for h in hours), 6)
        self.assertTrue(hours[0]['folded'])
        self.assertEqual(hours[0]['folded_from'], 0)
        self.assertEqual(hours[0]['tokens']['input'], 30)

    def run_reader_again(self, since, *agents):
        self.out.unlink()
        return self.run_reader(since, *(agents or ('default',)))

    def test_busy_month_fits_by_combining_models_without_combining_hours(self):
        agents = ['agent-%d' % index for index in range(8)]
        for agent in agents:
            (self.home / '.hermes/profiles' / agent).mkdir()
            with self.db(agent) as db:
                db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', [
                    ('s%d%s' % (hour, model), 'cli', model, None, 0, None, hour * 3600,
                     1, 10 if model == 'a' else 20, 0, 0, 0, None, None, 1.0, 'actual')
                    for hour in range(720) for model in ('a', 'b')
                ])
                db.commit()
        report = self.run_reader(0, *agents)
        self.assertLessEqual(self.out.stat().st_size, 1 << 20)
        self.assertEqual(list(report), agents)
        folded = 0
        for agent in report.values():
            hours, models = agent['hours'], agent['models']
            self.assertEqual({row['at'] for row in hours}, set(range(0, 720 * 3600, 3600)))
            for row in hours:
                if row.get('folded'):
                    folded += 1
                    self.assertEqual(row['folded_from'], row['at'])
                    self.assertIsNone(row['model'])
                    self.assertIsNone(row['model_provider'])
                    self.assertEqual(row['calls'], 2)
                    self.assertEqual(row['tokens']['input'], 30)
                else:
                    self.assertIn(row['model'], ('a', 'b'))
                    self.assertNotIn('folded_from', row)
            for rows in (hours, models):
                self.assertEqual(sum(row['calls'] for row in rows), 1440)
                self.assertEqual(sum(row['tokens']['input'] for row in rows), 21600)
            self.assertEqual(sum(row['cost']['usd'] for row in models), 1440)
        self.assertGreater(folded, 0)

    def test_whole_report_folds_old_hours_and_preserves_every_agents_totals(self):
        agents = ['scout'] + ['agent-%d' % index for index in range(11)]
        models = ['m%d' % index + ('🦉"\\' * 100) for index in range(12)]
        for index, agent in enumerate(agents, 1):
            (self.home / '.hermes/profiles' / agent).mkdir(exist_ok=True)
            db = self.db(agent, FULL + ', billing_provider text')
            db.executemany('insert into sessions values (' + ','.join('?' * 17) + ')', [
                ('s%d' % hour, 'cli', models[hour % len(models)], '🦉' * 300,
                 0, None, hour * 3600 + 1, index, (hour + 1) * index,
                 1, 0, 0, None, None, None, None, '🦉' * 300)
                for hour in range(840)
            ])
            db.commit()
        report = self.run_reader(0, *agents)
        self.assertLessEqual(self.out.stat().st_size, 1 << 20)
        self.assertEqual(list(report), agents)
        for index, agent in enumerate(agents, 1):
            hours, models = report[agent]['hours'], report[agent]['models']
            self.assertTrue(hours[0]['folded'])
            self.assertEqual(hours[0]['folded_from'], 0)
            self.assertIsNone(hours[0]['model'])
            self.assertIsNone(hours[0]['model_provider'])
            self.assertIsNone(hours[0]['tokens']['reasoning'])
            self.assertEqual(hours[0]['calls'], (hours[0]['at'] // 3600 + 1) * index)
            self.assertEqual(hours[-1]['at'], 839 * 3600)
            self.assertFalse(hours[-1].get('folded', False))
            self.assertEqual(len(models), 12)
            for rows in (hours, models):
                self.assertEqual(sum(row['calls'] for row in rows), 840 * index)
                self.assertEqual(sum(row['tokens']['input'] for row in rows), sum(range(1, 841)) * index)

    def test_exact_byte_limit_includes_utf8_and_json_escaping(self):
        agent = '🦉"\\' * 100
        with mock.patch.object(usage, 'read_agent', return_value={'found': False, 'models': [], 'top': []}):
            report = self.run_reader(0, agent)
            data = self.out.read_bytes()
            self.assertIn('🦉'.encode(), data)
            with mock.patch.object(usage, 'MAX_REPORT_BYTES', len(data)):
                self.assertEqual(self.run_reader_again(0, agent), report)
                self.assertEqual(self.out.read_bytes(), data)
            with mock.patch.object(usage, 'MAX_REPORT_BYTES', len(data) - 1):
                self.assertEqual(self.run_reader_again(0, agent), {})
                self.assertLess(self.out.stat().st_size, len(data))
                self.assertIn('exceeds 1 MiB', json.loads(self.out.read_bytes())['error'])

    def test_insufficient_space_even_for_folded_hours_is_an_explicit_error(self):
        db = self.db('default')
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', [
            ('s%d%s' % (hour, model), 'cli', model, None, 0, None, hour * 3600,
             1, 10, 0, None, None, None, None, None, None)
            for hour in range(6) for model in ('a', 'b')
        ])
        db.commit()
        agent = self.run_reader(0, 'default')['default']
        wrapped = {'format': 1, 'agents': [dict(agent, hours=[usage.fold_hours(agent['hours'])])]}
        limit = len(usage.encode(wrapped))
        with mock.patch.object(usage, 'MAX_REPORT_BYTES', limit):
            self.assertEqual(self.run_reader_again(0)['default']['hours'], wrapped['agents'][0]['hours'])
            self.assertEqual(self.out.stat().st_size, limit)
        with mock.patch.object(usage, 'MAX_REPORT_BYTES', limit + 450):
            hours = self.run_reader_again(0)['default']['hours']
            self.assertLessEqual(self.out.stat().st_size, limit + 450)
            self.assertGreater(hours[0]['at'], hours[0]['folded_from'])
            self.assertGreater(len(hours), 1)
            self.assertTrue(all(row.get('folded') for row in hours))
            self.assertTrue(all(row['folded_from'] == row['at'] for row in hours[1:]))
            self.assertEqual(sum(row['calls'] for row in hours), 12)
            self.assertEqual(sum(row['tokens']['input'] for row in hours), 120)
        with mock.patch.object(usage, 'MAX_REPORT_BYTES', limit - 1):
            self.assertEqual(self.run_reader_again(0), {})
            self.assertIn('exceeds 1 MiB', json.loads(self.out.read_bytes())['error'])
            self.assertLess(self.out.stat().st_size, limit)

    def test_row_limit_fold_overflow_is_an_error_for_only_that_agent(self):
        db = self.db('default')
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', [
            ('s%d' % index, 'cli', 'model-%d' % index, None, 0, None, 3600,
             1, 2**63 - 1, 0, None, None, None, None, None, None)
            for index in range(3)
        ])
        db.commit()
        scout = self.db('scout')
        scout.execute("insert into sessions (id, model, started_at, input_tokens) values ('s', 'm', 3600, 17)")
        scout.commit()
        with mock.patch.object(usage, 'MAX_HOURS', 2):
            report = self.run_reader(0, 'default', 'scout')
        self.assertIn('folded hour count exceeds unsigned 64-bit range', report.get('default', {}).get('error', ''))
        self.assertEqual(report['scout']['hours'][0]['tokens']['input'], 17)

    def test_byte_limit_fold_overflow_only_replaces_the_affected_agent(self):
        for spacing in (0, 3600):
            with self.subTest(spacing=spacing):
                def record(at, model, count):
                    return {'at': at, 'model': model, 'model_provider': 'provider',
                            'calls': 1, 'tokens': dict.fromkeys(usage.TOKENS, count)}

                scout = {'agent': 'scout', 'hours': [record(0, 'm', 17)]}
                agent = {'agent': 'default', 'hours': [
                    record(0, 'one', usage.MAX_COUNT), record(spacing, 'two', 1),
                ]}
                report = {'format': 1, 'agents': [agent, scout]}
                data = usage.encode(report)
                with mock.patch.object(usage, 'MAX_REPORT_BYTES', len(data)):
                    self.assertEqual(usage.bounded_report(report), data)
                with mock.patch.object(usage, 'MAX_REPORT_BYTES', len(data) - 1):
                    compact = usage.bounded_report(report)
                    self.assertLess(len(compact), len(data))
                    self.assertEqual(json.loads(compact)['agents'], [
                        {'agent': 'default', 'error': usage.FOLD_OVERFLOW}, scout,
                    ])

                # A different agent can save enough space without losing any records.
                scout['hours'].append(record(0, 'another-model', 1))
                data = usage.encode(report)
                with mock.patch.object(usage, 'MAX_REPORT_BYTES', len(data) - 1):
                    compact = json.loads(usage.bounded_report(report))['agents']
                    self.assertEqual(compact[0], agent)
                    self.assertEqual(compact[1]['hours'], [usage.fold_hours(scout['hours'])])

    def test_unrepresentable_agent_counts_or_time_do_not_report_partial_totals(self):
        db = self.db('default')
        db.executemany('insert into sessions (id, model, started_at, input_tokens) values (?, ?, ?, ?)', [
            ('s%d' % index, 'm', index * 3600, 2**63 - 1) for index in range(3)
        ])
        db.commit()
        scout = self.db('scout')
        scout.execute("insert into sessions (id, model, started_at) values ('s', 'm', ?)", (usage.MAX_TIME,))
        scout.commit()
        report = self.run_reader(0, 'default', 'scout')
        self.assertIn('count exceeds unsigned 64-bit range', report['default']['error'])
        self.assertIn('no reportable activity hour', report['scout']['error'])
        for agent in report.values():
            self.assertNotIn('models', agent)
            self.assertNotIn('hours', agent)

    def test_fold_hours_keeps_known_zero_and_rejects_overflow(self):
        rows = [
            {'at': 0, 'calls': None, 'tokens': dict.fromkeys(usage.TOKENS)},
            {'at': 0, 'calls': 0, 'tokens': dict(dict.fromkeys(usage.TOKENS), input=usage.MAX_COUNT)},
        ]
        folded = usage.fold_hours(rows)
        self.assertEqual(folded['calls'], 0)
        self.assertEqual(folded['tokens']['input'], usage.MAX_COUNT)
        self.assertIsNone(folded['tokens']['output'])
        with self.assertRaises(OverflowError):
            usage.fold_hours([folded, folded])

    def test_counters_beyond_the_rows_are_counted_under_the_chats_model(self):
        db = self.db('default'); self.per_model(db)
        db.execute("insert into sessions values ('s1','cli','gpt',null,100,null,1000,5,500,50,0,0,0,0.0,null,'included')")
        db.execute("insert into session_model_usage values ('s1','gpt','',2,200,20,0,0,0,0.0,0.0,'included')"); db.commit()
        gpt = self.run_reader(0, 'default')['default']['models'][0]
        self.assertEqual((gpt['calls'], gpt['tokens']['input'], gpt['tokens']['output']), (5, 500, 50))

    def test_a_count_some_rows_lack_is_marked_at_least_and_one_no_row_has_is_null(self):
        db = self.db('default')
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', [
            ('s1', 'cli', 'm', None, 100, None, 1000, 1, 10, None, None, None, None, None, None, None),
            ('s2', 'cli', 'm', None, 100, None, 1000, 1, None, None, None, None, None, None, None, None),
        ]); db.commit()
        m = self.run_reader(0, 'default')['default']['models'][0]
        self.assertEqual(m['tokens']['input'], 10)
        self.assertIn('input', m['incomplete'])
        # Every row lacks output: unknown, not 0, and not "at least" either.
        self.assertIsNone(m['tokens']['output'])
        self.assertNotIn('output', m['incomplete'])
        self.assertEqual(m['cost'], {'usd': None, 'kind': 'unknown'})

    def test_a_state_db_without_sessions_or_that_is_not_one_says_why_for_that_agent_alone(self):
        (self.home / '.hermes/state.db').write_bytes(b'not a database' * 100)
        scout = usage.agent_db(str(self.home), 'scout')
        db = sqlite3.connect(scout)
        self.addCleanup(db.close)
        db.execute('create table other(x)')
        db.commit()
        report = self.run_reader(0, 'default', 'scout')
        self.assertTrue(report['default']['error'].startswith('state.db: '))
        self.assertIn('no sessions table', report['scout']['error'])

    def test_an_infinite_cost_and_a_long_title_are_kept_out_of_the_report(self):
        db = self.db('default')
        db.execute("insert into sessions values ('s1','cli','m',?,100,null,1000,1,1,1,0,0,0,?,null,'estimated')",
                   ('t' * 1000, float('inf'))); db.commit()
        report = self.run_reader(0, 'default')['default']
        self.assertEqual(report['models'][0]['cost']['usd'], None)
        self.assertEqual(len(report['top'][0]['title']), usage.MAX_TEXT)

    def test_more_models_than_a_report_lists_are_summed_in_one_row(self):
        db = self.db('default')
        db.executemany('insert into sessions values (' + ','.join('?' * 16) + ')', [
            ('s%d' % i, 'cli', 'm%d' % i, None, 100, None, 1000, 1, 100 + i, 1, 0, 0, 0, 0.0, None, 'included')
            for i in range(usage.MAX_MODELS + 3)
        ]); db.commit()
        models = self.run_reader(0, 'default')['default']['models']
        self.assertEqual(len(models), usage.MAX_MODELS)
        self.assertEqual(models[-1]['model'], '4 other models')
        self.assertEqual(models[-1]['chats'], 4)
        self.assertEqual(sum(m['calls'] for m in models), usage.MAX_MODELS + 3)

    def test_a_reader_that_cannot_run_says_why_in_the_report(self):
        with mock.patch.dict(os.environ, {'HOME': str(self.home)}):
            usage.main(['-c', str(self.out), 'not a time', 'default'])
        report = json.loads(self.out.read_text())
        self.assertEqual(report['agents'], [])
        self.assertIn('ValueError', report['error'])


if __name__ == '__main__':
    unittest.main()
