"""Offline, multi-workspace collaboration and permission regression tests."""
import json
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from tracelens.analysts import ANALYSTS, MODES, ROLES, review
from tracelens.collaboration import TERMINAL
from tracelens.demo import DEMO_SOURCE, DemoClient
from tracelens.mcp_tools import TOOLS, WRITES, COLLAB_TOOLS, ToolCall
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient

SOURCE='https://tdp.example.com'
MODEL='https://model.example.com/v1'
DOMAIN='c2-demo.example.com'


def response(ref='E001'):
    doc={'claims':[dict(conclusion='Check the reference',status='supported',support=[ref],
                        against=[],gaps=['unknown'],next_steps=['review'])]}
    return {'choices':[{'finish_reason':'stop','message':{'content':json.dumps(doc)}}]}


class CollaborationTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=tmp.name
        self.app=Application(Storage(self.root))
        self.app.post('/api/mode',{'mode':'demo'})
        self.app.telemetry.exercise()
        self.t=self.app.demo_anchor
        self.case=self.create()
        self.params=self.ids(self.case)

    def create(self,target='192.0.2.10'):
        return self.app.post('/api/investigate',dict(ip=target,time_from=self.t-86400,time_to=self.t))

    @staticmethod
    def ids(case):
        return {'case_id':case['id'],'snapshot_id':case['snapshots'][0]['id']}

    def start(self,**extra):
        return self.app.post('/api/collab/start',dict(self.params,**extra))

    def wait(self,run,states=TERMINAL,scope=DEMO_SOURCE):
        end=time.monotonic()+8
        while time.monotonic()<end:
            current=self.app.collab.get(scope,run['id'])
            if current['status'] in states:
                return current
            time.sleep(.015)
        self.fail('Timed out '+str(current['status']))

    def enable(self,**opts):
        gateway=self.app.mcp
        gateway.configure({**gateway.policy(),'enabled':True,'tools':list(TOOLS),'rpm':110,**opts})

    def issue(self,**opts):
        return self.app.mcp.issue(dict({'name':'QA','days':1,'writes':True,'mode':'demo'},**opts))

    def invoke(self,key,name,args):
        p,principal=self.app.mcp.authenticate(key['token'])
        return self.app.mcp.invoke(p,principal,'stdio',name,args)

    def test_profiles_budget_depth_reuse_citations_and_report(self):
        for mode,(budget,depth,rounds) in MODES.items():
            with self.subTest(mode=mode),patch.object(self.app.intel,'lookup',wraps=self.app.intel.lookup) as lookup:
                seed=self.start(mode=mode)
                self.assertIn('conflicts',seed)
                r=self.wait(seed)
                self.assertEqual(r['status'],'finished')
                self.assertEqual(set(r['tasks']),set(ROLES))
                self.assertEqual(len(r['reviews']),rounds)
                self.assertEqual(r['budget'],budget)
                self.assertLessEqual(r['used'],budget)
                self.assertTrue(all(s['depth']<=depth for s in r['steps']))
                self.assertEqual(r['used'],len({s['target'] for s in r['steps']}))
                self.assertEqual(lookup.call_count,len({c.args[1] for c in lookup.call_args_list}))
                for finding in r['findings']:
                    self.assertTrue(set(finding['support']+finding['against'])<=set(r['evidence']))
                    if finding['status']=='conflicted':
                        self.assertTrue(finding['support'] and finding['against'])
                        self.assertFalse(set(finding['support'])&set(finding['against']))
                self.assertIn('intel_conflict',r['conflicts'])
                self.assertTrue(any('36 秒' in f['text'] for f in r['findings']))
                self.assertTrue(any(f['code']=='identity_gap' for f in r['findings']))
                text=self.app.post('/api/collab/report',{'run_id':r['id']})['markdown']
                self.assertIn('36 秒',text)
                self.assertNotIn('demo-user',text)
                self.assertIn('协同调查报告',self.app.get('/api/cases/'+self.case['id']+'/export')['markdown'])

    def test_no_telemetry_does_not_invent_a_process_or_clear_a_host(self):
        r=self.wait(self.start(**self.ids(self.create('192.0.2.40'))))
        self.assertTrue(r['coverage']['partial'])
        self.assertGreaterEqual(len(r['gaps']),2)
        self.assertFalse(any(f['code']=='before_block' for f in r['findings']))
        self.assertNotEqual(r['verdict'],'supported')

    def test_historical_knowledge_is_scoped(self):
        self.app.memory.example(DEMO_SOURCE)
        run=self.wait(self.start())
        self.assertEqual(run['status'],'finished')
        self.assertTrue(any(r['provider']=='knowledge' for r in run['evidence'].values()))

    def test_timing_requires_exact_values_and_unambiguous_device(self):
        r=self.wait(self.start(mode='quick'))
        refs=next(f['support'] for f in r['findings'] if f['code']=='before_block')
        data={k:r['evidence'][k] for k in refs}
        for change in [dict(shared=True),dict(link='candidate'),dict(time=self.t),
                       dict(dest_ip='203.0.113.99'),dict(domain='other.example.com')]:
            changed={**data,refs[1]:dict(data[refs[1]],**change)}
            self.assertFalse(any(f['code']=='before_block' for f in review(changed,[],r['coverage'])))

    def test_out_of_scope_and_invalid_requests(self):
        for extra in (dict(mode='custom'),dict(mode=[]),dict(target='192.0.2.40'),dict(budget=12),
                      dict(approval={'consent':True}),dict(snapshot_id='bad')):
            with self.assertRaises(AppError):
                self.start(**extra)
        r=self.wait(self.start())
        self.app.post('/api/mode',{'mode':'live'})
        with self.assertRaises(AppError):
            self.app.get('/api/collab/'+r['id'])
        self.assertFalse(self.app.get('/api/collab')['runs'])
        with self.assertRaises(AppError):
            self.start()

    def test_cross_process_pause_resume_and_solo_mutex(self):
        entered,release=threading.Event(),threading.Event()
        pivot=self.app.pivot
        def gate(*args):
            entered.set()
            release.wait(4)
            return pivot(*args)
        peer=Application(Storage(self.root))
        with patch.object(self.app,'pivot',side_effect=gate) as query:
            run=self.start()
            try:
                self.assertTrue(entered.wait(3))
                with self.assertRaises(AppError):
                    peer.post('/api/collab/start',self.params)
                with self.assertRaises(AppError):
                    peer.post('/api/cases/'+self.case['id']+'/agent',{'snapshot_id':self.params['snapshot_id']})
                peer.post('/api/collab/pause',{'run_id':run['id']})
            finally:
                release.set()
            paused=self.wait(run,['paused'])
            self.assertEqual(query.call_count,1)
            self.assertEqual(len(paused['steps']),1)
            peer.post('/api/collab/resume',{'run_id':run['id']})
            self.assertEqual(self.wait(run)['status'],'finished')
            self.assertEqual(query.call_count,4)

    def test_stop_keeps_inflight_result_without_more_queries(self):
        def stop(parent,sid,target,refs):
            r=self.app.get('/api/collab')['runs'][0]
            self.app.post('/api/collab/stop',{'run_id':r['id']})
            return real(parent,sid,target,refs)
        real=self.app.pivot
        with patch.object(self.app,'pivot',side_effect=stop):
            result=self.wait(self.start())
        self.assertEqual(result['status'],'stopped')
        self.assertEqual(result['used'],1)
        self.assertTrue(result['steps'][0]['case_id'])

    def test_role_failure_and_retry_isolated(self):
        with patch.dict(ANALYSTS,{'dns':lambda *a:1/0}):
            failed=self.wait(self.start())
        self.assertEqual(failed['status'],'partial')
        self.assertEqual(failed['tasks']['dns']['status'],'failed')
        with patch.object(self.app,'pivot') as pivot:
            retried=self.wait(self.app.post('/api/collab/retry',{'run_id':failed['id'],'role':'dns'}))
            pivot.assert_not_called()
        self.assertEqual(retried['status'],'finished')
        self.assertEqual(retried['used'],failed['used'])
        self.assertEqual(retried['tasks']['network'],failed['tasks']['network'])
        self.assertEqual(retried['tasks']['dns']['status'],'finished')

    def test_failed_pivot_consumes_budget_and_sanitizes_error(self):
        with patch.object(self.app,'pivot',side_effect=AppError('do-not-save')):
            a=self.wait(self.start(mode='quick'))
        self.assertEqual(a['status'],'partial')
        self.assertEqual(a['used'],1)
        self.assertNotIn('do-not-save',json.dumps(a))
        retry=self.wait(self.app.post('/api/collab/retry',dict(role='pivot',run_id=a['id'])))
        self.assertEqual(retry['used'],2)
        self.assertEqual(retry['steps'][-1]['target'],a['steps'][0]['target'])
        with self.assertRaises(AppError):
            self.app.post('/api/collab/retry',dict(role='pivot',run_id=a['id']))

    def test_completion_is_consistent_during_cross_process_polling(self):
        peer=Application(Storage(self.root))
        for _ in range(4):
            run=self.start(mode='quick')
            seen=[]
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                state=peer.get('/api/collab/'+run['id'])['status']
                seen.append(state)
                if state in TERMINAL:
                    break
                time.sleep(.002)
            self.assertEqual(seen[-1],'finished')
            self.assertNotIn('interrupted',seen)

    def test_expired_lease_interrupted_no_auto_resume(self):
        finished=self.wait(self.start(mode='quick'))
        finished.update(status='running')
        with self.app.storage.connect() as db:
            db.execute('UPDATE collaborations SET doc=? WHERE id=?',(json.dumps(finished),finished['id']))
        with patch.object(DemoClient,'logs') as query:
            peer=Application(Storage(self.root))
            self.assertEqual(peer.get('/api/collab/'+finished['id'])['status'],'interrupted')
            query.assert_not_called()

    def test_mcp_grants_readonly_owner_and_output_projection(self):
        self.enable()
        self.assertEqual(len(TOOLS),64)
        self.assertEqual(len(WRITES),5)
        self.assertEqual(len(COLLAB_TOOLS),8)
        old=self.issue()
        start='start_collaborative_investigation'
        stop='stop_collaborative_investigation'
        with self.assertRaises(AppError):
            self.invoke(old,start,self.params)
        grant=self.issue(collab_start=True,collab_stop=True)
        result=self.invoke(grant,start,self.params)
        key=result['run_id']
        self.assertEqual(result['budget'],2)
        with self.assertRaises(AppError):
            self.invoke(self.issue(collab_stop=True),stop,{'run_id':key})
        self.wait({'id':key})
        for name in set(COLLAB_TOOLS)-{start,stop,'list_agents'}:
            data=self.invoke(old,name,{'run_id':key})
            for text in ('192.0.2.10','FIN-042','preview.exe',DOMAIN,'demo-user','endpoint_id'):
                self.assertNotIn(text,json.dumps(data))
        self.assertEqual(self.invoke(grant,stop,{'run_id':key})['status'],'finished')
        self.enable(hours=1)
        with self.assertRaises(AppError):
            self.invoke(grant,start,self.params)

    def test_revocation_prevents_next_pivot(self):
        self.enable()
        key=self.issue(collab_start=True)
        real=self.app.pivot
        def revoke(*args):
            self.app.mcp.revoke(key['id'])
            return real(*args)
        with patch.object(self.app,'pivot',side_effect=revoke) as query:
            record=self.invoke(key,'start_collaborative_investigation',self.params)
            self.assertEqual(self.wait({'id':record['run_id']})['status'],'stopped')
            self.assertEqual(query.call_count,1)

    def live(self):
        self.app.storage.save_config({'mode':'live','tdp_url':SOURCE,'tdp_key':'secret-test',
                                      'tdp_secret':'second-secret','ai_url':MODEL,'ai_model':'local-test','ai_key':'fake-model-token'})
        with patch.object(TDPClient,'logs',side_effect=DemoClient(self.t).logs):
            self.case=self.create()
        self.params=self.ids(self.case)

    def test_ai_single_consent_and_reference_checks(self):
        self.live()
        preview=self.app.post('/api/collab/preview',dict(self.params,role='commander'))
        self.assertNotIn('secret-test',json.dumps(preview))
        approval={'consent':True,'digest':preview['digest'],'ticket':preview['ticket']}
        with patch('tracelens.adviser.request_json',return_value=response()) as request, patch.object(
                TDPClient,'logs',side_effect=DemoClient(self.t).logs):
            with self.assertRaises(AppError):
                self.start(approval=dict(approval,digest='bad'))
            r=self.wait(self.start(approval=approval),scope=SOURCE)
            self.assertTrue(r['assisted'])
            self.assertIn('commander',r['advice'])
            self.assertEqual(request.call_count,1)
            with self.assertRaises(AppError):
                self.app.adviser.invoke(self.case,self.case['snapshots'][0],'commander',approval)
            self.assertEqual(request.call_count,1)
            params=dict(self.params,role='reviewer',run_id=r['id'])
            for ref in ('N9999','N003'):
                info=self.app.post('/api/collab/preview',params)
                self.assertNotIn('fake-model-token',json.dumps(info))
                approval=dict(consent=True,digest=info['digest'],ticket=info['ticket'])
                request.return_value=response(ref)
                if ref=='N9999':
                    with self.assertRaises(AppError):
                        self.app.post('/api/collab/advise',dict(params,approval=approval))
                else:
                    self.assertFalse(self.app.post('/api/collab/advise',dict(params,approval=approval))['verified'])

    def test_ai_demo_and_offline_no_requests(self):
        with patch('tracelens.adviser.request_json') as request:
            with self.assertRaises(AppError):
                self.app.post('/api/collab/preview',dict(self.params,role='commander'))
            self.live()
            self.app.sources.mode(True)
            with self.assertRaises(AppError):
                self.app.post('/api/collab/preview',dict(self.params,role='commander'))
            request.assert_not_called()
