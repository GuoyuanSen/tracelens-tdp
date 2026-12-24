import json
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from tracelens.agent import Plan
from tracelens.demo import DemoClient
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


class AgentTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.store = Storage(temp.name)
        self.app = Application(self.store)
        self.app.post('/api/mode', {'mode': 'demo'})
        self.root = self.investigate('192.0.2.10')
        self.url = '/api/cases/' + self.root['id']
        self.snap = self.root['snapshots'][0]
        self.options = {'snapshot_id': self.snap['id'], 'budget': 4, 'max_depth': 2}

    def investigate(self, target):
        return self.app.post('/api/investigate', {'ip': target, 'time_from': self.app.demo_anchor - 86400,
                                                 'time_to': self.app.demo_anchor})

    def wait_for_run(self):
        deadline = time.monotonic() + 5
        while self.app.agent.active_id and time.monotonic() < deadline:
            time.sleep(.01)
        self.assertIsNone(self.app.agent.active_id)
        return self.app.get(self.url + '/agent/' + self.snap['id'])['runs'][-1]

    @patch('tracelens.tdp.request_json', side_effect=AssertionError('unexpected network access'))
    def test_adaptive_investigation_preserves_scoped_citations_and_anchor(self, network):
        self.app.post(self.url + '/agent', self.options)
        run = self.wait_for_run()
        self.assertEqual((run['status'], run['used']), ('finished', 4))
        targets = [s['target'] for s in run['steps']]
        self.assertEqual(targets[:2], ['c2-demo.example.com', '192.0.2.20'])
        self.assertEqual(run['steps'][1]['parent_id'], run['steps'][0]['case_id'])
        self.assertFalse(run['steps'][0]['attention'])
        self.assertEqual(len(set(targets + [self.root['ip']])), 5)
        self.assertGreater(run['remaining'], 0)
        for step in run['steps']:
            parent = self.store.get(step['parent_id'])
            origin = next(s for s in parent['snapshots'] if s['id'] == step['parent_snapshot'])
            relation = next(t for t in origin['analysis']['related_targets'] if t['target'] == step['target'])
            self.assertTrue(step['refs'] and set(step['refs']) <= set(relation['evidence']))
            child = self.store.get(step['case_id'])
            self.assertEqual(child['links'][0]['case_id'], parent['id'])
            self.assertIn(child['id'], [link['case_id'] for link in parent['links']])
            self.assertEqual(step['snapshot_id'], child['snapshots'][0]['id'])
            for field in ('source', 'time_from', 'time_to', 'demo_anchor'):
                self.assertEqual(child['snapshots'][0]['analysis'][field], self.snap['analysis'][field])
        entry = next(c for c in self.store.list() if c['id'] == self.root['id'])
        self.assertEqual(entry['agent_snapshot'], self.snap['id'])
        report = self.app.get(self.url + '/export')['markdown']
        self.assertIn('自主调查', report)
        self.assertIn(run['steps'][1]['parent_snapshot'], report)
        self.assertIn('合成数据演练', report)
        network.assert_not_called()

    def test_ignores_failed_scans_and_preserves_partial(self):
        for target, expected in [('192.0.2.30', False), ('192.0.2.40', True)]:
            case = self.investigate(target)
            plan = Plan(case, case['snapshots'][0], {})
            self.assertEqual(plan.run['root']['partial'], expected)
            if not expected:
                self.assertEqual(plan.run['status'], 'finished')
                self.assertEqual(plan.run['used'], 0)

    def test_bounds_and_target_injection_rejected_before_queries(self):
        for invalid in [{'target': 'other.example.com'}, {'max_depth': 0}, {'budget': True}, {'budget': -1},
                        {'budget': 9}, {'max_depth': 4}, {'use_ai': True}, {'snapshot_id': 'unknown'}]:
            with self.assertRaises(AppError):
                self.app.post(self.url + '/agent', {**self.options, **invalid})
        with self.assertRaises(AppError):
            self.app.post('/api/investigate', {'time_from': 1, 'time_to': 2, 'ip': self.root['ip'],
                                               'expected_source': 'https://different.example.com'})
        self.assertEqual(len(self.store.list()), 1)

    def test_depth_limit_and_distinct_repeated_runs(self):
        self.app.post(self.url + '/agent', {**self.options, 'max_depth': 1, 'budget': 8})
        first = self.wait_for_run()
        self.assertTrue(all(s['depth'] == 1 for s in first['steps']))
        self.app.post(self.url + '/agent', {**self.options, 'budget': 1})
        second = self.wait_for_run()
        self.assertNotEqual(first['id'], second['id'])
        self.assertEqual(second['used'], 1)
        saved = self.store.get(self.root['id'])['snapshots'][0]
        self.assertEqual(saved['agent_runs'], [first, second])
        self.assertEqual(saved['analysis'], self.snap['analysis'])

    def test_second_hop_and_maximum_depth(self):
        self.root = self.investigate('invoice-demo.example.com')
        self.snap = self.root['snapshots'][0]
        self.url = '/api/cases/' + self.root['id']
        self.app.post(self.url + '/agent', {'snapshot_id': self.snap['id'], 'budget': 8, 'max_depth': 1})
        run = self.wait_for_run()
        self.assertGreater(run['beyond_depth'], 0)
        self.assertIn('深度', run['reason'])
        self.assertNotIn('192.0.2.20', [step['target'] for step in run['steps']])

    def test_reuses_only_supported_ai_refs_as_priority(self):
        self.root['source'] = 'https://tdp.example.com'
        self.snap['ai'] = {'structure_valid': True, 'claims': [{'status': 'supported', 'support': ['E002']}]}
        plan = Plan(self.root, self.snap, {'use_ai': True})
        self.assertTrue(plan.run['pending'][0]['ai_priority'])
        self.assertIn('E002', plan.take()['refs'])

    def test_stop_waits_for_inflight_and_rejects_parallel_start(self):
        entered, resume = threading.Event(), threading.Event()
        original = DemoClient.logs

        def slow(client, *args):
            entered.set()
            resume.wait(3)
            return original(client, *args)

        with patch.object(DemoClient, 'logs', slow):
            run = self.app.post(self.url + '/agent', self.options)
            self.assertTrue(entered.wait(2))
            try:
                with self.assertRaises(AppError):
                    self.app.post(self.url + '/agent', self.options)
                self.app.post(self.url + '/note', {'text': 'during run'})
                self.app.post(self.url + '/agent-stop', {'snapshot_id': self.snap['id'], 'run_id': run['id']})
            finally:
                resume.set()
            result = self.wait_for_run()
        self.assertEqual(result['status'], 'stopped')
        self.assertEqual(result['used'], 1)
        self.assertEqual(len(result['steps']), 1)
        self.assertEqual(self.store.get(self.root['id'])['notes'][0]['text'], 'during run')

    def test_failure_redacts_error_and_counts_once(self):
        with patch.object(DemoClient, 'logs', side_effect=RuntimeError('private-detail')):
            self.app.post(self.url + '/agent', self.options)
            result = self.wait_for_run()
        self.assertEqual(result['status'], 'failed')
        self.assertEqual(result['used'], 1)
        self.assertTrue(result['steps'][0]['error'])
        self.assertNotIn('private-detail', json.dumps(result))

    def test_interrupted_run_is_not_replayed(self):
        plan = Plan(self.root, self.snap, {})
        plan.take()
        self.store.mutate(self.root['id'], lambda c: c['snapshots'][0].update(agent_runs=[plan.run]))
        restarted = Application(self.store)
        run = restarted.get(self.url)['snapshots'][0]['agent_runs'][0]
        self.assertEqual(run['status'], 'interrupted')
        self.assertEqual(run['used'], 1)
        self.assertEqual(len(self.store.list()), 1)
