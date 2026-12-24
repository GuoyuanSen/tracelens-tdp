from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import tempfile
import time
from unittest import TestCase
from unittest.mock import MagicMock, patch

from tracelens.demo import DemoClient
from tracelens.investigation import analyze, markdown_report
from tracelens.notify import checked_url, deliver
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient
from tracelens.team import Team
from tracelens.watch import DAY, LEASE, day_key, delta, next_run, options

HOST = '192.0.2.10'
DAY_START = 1704038400  # 2024-01-01 00:00 UTC+8


class ScheduleTests(TestCase):
    def test_intervals_and_daily_rollover(self):
        self.assertEqual(next_run(options({}), 0), 3600)
        self.assertEqual(next_run(options({'kind': 'interval', 'minutes': 5}), 0), 300)
        rule = options({'kind': 'daily', 'at': '09:05'})
        morning = DAY_START + 9 * 3600 + 300
        self.assertEqual(next_run(rule, DAY_START), morning)
        self.assertEqual(next_run(rule, morning), morning + DAY)
        self.assertNotEqual(day_key(DAY_START - 1), day_key(DAY_START))

    def test_bad_schedules(self):
        for value in [0, -1, 4, 10081, True, 5.5, None]:
            with self.assertRaises(AppError):
                options({'kind': 'interval', 'minutes': value})
        for value in ['25:00', '9:1', '23:60', None]:
            with self.assertRaises(AppError):
                options({'kind': 'daily', 'at': value})
        for value in [{'kind': 'other'}, {'follow': 'false'}, {'notify': 1}]:
            with self.assertRaises(AppError):
                options(value)

    def test_only_prior_windows_establish_recurrence(self):
        client = DemoClient(DAY_START)
        rows = client.dataset()
        old = analyze(HOST, 0, DAY_START, {'data': [rows[2]], 'total': 1})
        event = client.dataset()[2]
        event['net']['dest_ip'] = '203.0.113.99'
        new = analyze(HOST, 0, DAY_START, {'data': [event, rows[5], rows[3]], 'total': 3})
        self.assertEqual(delta(new, old['evidence']), {'changed': ['E001'], 'new': ['E002'], 'repeat': ['E003']})
        self.assertEqual(len(delta(new, [])['new']), 3)


class WatchTests(TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.now = int(time.time()) - 80 * DAY
        self.store = Storage(self.root)
        self.app = Application(self.store)
        self.app.demo_anchor = self.now
        self.app.post('/api/mode', {'mode': 'demo'})
        self.watch = self.app.watch
        self.watch.clock = lambda: self.now
        self.addCleanup(self.watch.stop)

    def create(self, target=HOST, **kwargs):
        self.case = self.app.post('/api/investigate',
                                  {'ip': target, 'time_from': self.now - DAY, 'time_to': self.now - 5601})
        self.snap = self.case['snapshots'][0]
        payload = {'case_id': self.case['id'], 'snapshot_id': self.snap['id'], **kwargs}
        return self.app.post('/api/watch', payload)['id']

    def test_no_external_calls_in_exercise(self):
        with patch('tracelens.notify.deliver') as send, patch('tracelens.tdp.request_json') as query:
            task = self.app.post('/api/watch/demo', {})
            history = self.app.get('/api/watch/history/' + task['id'])
            self.assertTrue(history[0]['after_action'])
            self.assertEqual((history[0]['new'], history[0]['repeat']), (1, 1))
            self.assertIn('持续值守', markdown_report(self.store.get(history[0]['case_id'])))
            day = self.app.get('/api/watch/brief/' + day_key(self.now))
            self.assertIn('合成演练', day['markdown'])
            self.assertEqual(day['brief']['after_action'], 1)
            send.assert_not_called()
            query.assert_not_called()

    def test_scope_coalescing_pause_restore_and_end(self):
        task = self.create(kind='interval', minutes=5)
        with self.assertRaises(AppError):
            self.create()
        self.watch.control(task, 'pause', {})
        self.now += 300
        self.watch.tick()
        self.assertEqual(self.watch.history(task), [])
        self.watch.control(task, 'resume', {})
        new = Application(Storage(self.root))
        new.watch.clock = self.watch.clock
        new.watch.tick()
        self.assertEqual(len(new.watch.history(task)), 1)
        new.watch.control(task, 'edit', {'kind': 'daily', 'at': '12:00'})
        new.watch.control(task, 'end', {})
        self.assertEqual(new.watch.dashboard()['tasks'][0]['state'], 'ended')
        with self.assertRaises(AppError):
            new.watch.run(task, True)
        self.assertNotEqual(task, self.create())

    def test_cross_platform_and_mixed_modes_never_query(self):
        task = self.create()
        self.app.post('/api/mode', {'mode': 'live'})
        self.now += 7200
        with patch.object(DemoClient, 'logs') as demo, patch.object(TDPClient, 'logs') as live:
            self.watch.tick()
            with self.assertRaises(AppError):
                self.watch.run(task, True)
            demo.assert_not_called()
            live.assert_not_called()
        self.assertEqual(self.watch.dashboard()['trend'][-1]['runs'], 0)

    def test_inclusive_windows_have_no_boundary_duplicates(self):
        task = self.create()
        first = self.watch.run(task, True)
        self.now += 300
        second = self.watch.run(task, True)
        self.assertEqual(first['end'] + 1, second['start'])
        self.assertEqual(second['new'] + second['repeat'] + second['changed'], 0)
        self.assertNotIn('case_id', second)
        self.assertEqual(len(self.store.list()), 2)
        brief = self.watch.dashboard()['trend'][-1]
        self.assertEqual((brief['runs'], brief['targets'][0]['runs']), (2, 2))
        self.assertEqual(brief['targets'][0]['case_id'], first['case_id'])

    def test_failure_redaction_and_retry_without_cursor_loss(self):
        task = self.create()
        with patch.object(DemoClient, 'logs', side_effect=RuntimeError('example-private-key')):
            failed = self.watch.run(task, True)
        self.assertTrue(failed['failed'])
        self.assertNotIn('example-private-key', json.dumps(self.watch.dashboard()))
        self.now += 301
        self.watch.tick()
        success, failure = self.watch.history(task)
        self.assertEqual(success['start'], failure['start'])
        self.assertFalse(success['failed'])

    def test_worker_contention_and_recovered_lease(self):
        task = self.create()
        self.now += 3600
        apps = [Application(Storage(self.root)) for _ in range(2)]
        for app in apps:
            app.watch.clock = self.watch.clock
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda app: app.watch.tick(), apps))
        self.assertEqual(len(self.watch.history(task)), 1)
        self.now += 3600
        self.watch._claim(task, False)
        self.watch.tick()
        self.assertEqual(len(self.watch.history(task)), 1)
        self.now += LEASE + 1
        self.watch.tick()
        self.assertEqual(len(self.watch.history(task)), 2)

    def test_long_outage_is_split_instead_of_truncating(self):
        task = self.create()
        self.now += 40 * DAY
        self.watch.tick()
        first = self.watch.history(task)[0]
        self.assertEqual(first['end'] - first['start'], 31 * DAY)
        self.now += 60
        self.watch.tick()
        latest = self.watch.history(task)[0]
        self.assertEqual((latest['start'], latest['end']), (first['end'] + 1, self.now))

    def test_partial_result_never_claims_safety(self):
        task = self.create('192.0.2.40')
        run = self.watch.run(task, True)
        self.assertTrue(run['attention'] and run['partial'])
        self.assertEqual(self.watch.brief(day_key(self.now))['partial'], 1)

    def test_disabled_or_failed_notifications_do_not_replay_queries(self):
        task = self.create()
        with self.assertRaises(AppError):
            self.watch.control(task, 'edit', {'notify': True})
        self.app.post('/api/config', {'tdp_url': 'https://tdp.example.com', 'tdp_key': 'a', 'tdp_secret': 'b'})
        self.app.post('/api/mode', {'mode': 'live'})
        channel = self.app.post('/api/watch/channel', {'channel': 'webhook', 'url': 'https://receiver.example.com/key',
                                                        'consent': True})
        self.assertNotIn('/key', json.dumps(channel))
        with patch.object(TDPClient, 'logs', side_effect=DemoClient(self.now).logs), \
                patch('tracelens.notify.deliver', return_value=False) as send:
            real_task = self.create(notify=True)
            run = self.watch.run(real_task, True)
            self.assertEqual(run['notice'], 'failed')
            self.assertEqual(len(self.watch.history(real_task)), 1)
            self.assertEqual(send.call_count, 1)
            self.assertNotIn(HOST, str(send.call_args))
            self.assertEqual(self.watch.dashboard()['tasks'][0]['cursor'], self.now)
        self.app.post('/api/watch/channel', {'disable': True})
        self.assertFalse(self.watch.channels.public()['configured'])

    def test_auto_follow_uses_a_fixed_small_budget(self):
        task = self.create(follow=True)
        with patch.object(self.app.agent, 'start', return_value={'status': 'running'}) as follow:
            record = self.watch.run(task, True)
            self.assertEqual(record['follow'], 'started')
            opts = follow.call_args.args[1]
            self.assertEqual((opts['budget'], opts['max_depth']), (2, 1))

    def test_restore_authorized_accounts_only(self):
        roster = self.root / 'roster'
        roster.write_text('alice\n../invalid\n')
        for name in ['alice', 'bob']:
            Storage(self.root / name)
        team = Team(self.root, 'https://example.com', roster=roster)
        self.addCleanup(team.stop)
        team.restore()
        self.assertEqual(set(team.apps), {'alice'})
        self.assertTrue(team.apps['alice'].watch.worker.is_alive())
        roster.write_text('bob\n')
        self.assertFalse(team.apps['alice'].watch.allowed())


class NotificationTests(TestCase):
    def test_no_cleartext_or_invalid_destinations(self):
        for url in ['http://host/', 'https://user@host/', 'https://host/path#secret']:
            with self.assertRaises(AppError):
                checked_url('webhook', url)
        with self.assertRaises(AppError):
            checked_url('wecom', 'https://receiver.example.com/')
        with self.assertRaises(AppError):
            checked_url('feishu', 'https://receiver.example.com/')

    @patch('tracelens.notify.urllib.request.build_opener')
    def test_vendor_acknowledgement_and_minimal_payload(self, opener):
        stats = {'task': 'abc123', 'failed': False, 'new': 2, 'repeat': 1, 'changed': 0, 'partial': False,
                 'after_action': True}
        response = MagicMock(status=200)
        opener.return_value.open.return_value.__enter__.return_value = response
        for channel,url,code in [('wecom','https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=example','errcode'),
                                 ('feishu','https://open.feishu.cn/open-apis/bot/v2/hook/example','code')]:
            response.read.return_value = json.dumps({code:0}).encode()
            self.assertTrue(deliver(channel, url, stats))
            data = json.loads(opener.return_value.open.call_args.args[0].data)
            message = data['text']['content'] if channel == 'wecom' else data['content']['text']
            self.assertIn('TraceLens', message)
            response.read.return_value = json.dumps({code:1}).encode()
            self.assertFalse(deliver(channel, url, stats))
        response.status = 204
        self.assertTrue(deliver('webhook', 'https://example.com/', stats))
