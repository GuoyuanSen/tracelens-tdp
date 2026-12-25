"""All external services in this suite use fixtures or are explicitly denied."""
import copy
import json
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from tracelens.benchmarks import BUILTINS
from tracelens.demo import DemoClient
from tracelens.mcp_tools import TOOLS
from tracelens.playbooks import TEMPLATES
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient
from tracelens.workflow import FINAL
from tracelens.workflow_steps import dispatch, sequence


class PlaybookTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.app=Application(Storage(tmp.name))
        self.app.post('/api/mode',{'mode':'demo'})
        self.app.telemetry.exercise()
        self.scope=self.app.intel.scope()
        self.params=self.create()
        self.doc=copy.deepcopy(TEMPLATES['outbound'])
        self.hub=self.app.workflows

    def create(self):
        t=self.app.demo_anchor
        case=self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=t-86400,time_to=t))
        return {'case_id':case['id'],'snapshot_id':case['snapshots'][0]['id']}

    def api(self,action,**args):
        return self.app.post('/api/playbooks/'+action,dict(scope=self.scope,**args))

    def wait(self,run,states=FINAL):
        end=time.monotonic()+8
        while time.monotonic()<end:
            current=self.hub.get(self.scope,run['id'])
            if current['status'] in states or current.get('awaiting') in states:
                return current
            time.sleep(.015)
        self.fail('Timeout '+current['status'])

    def publish(self,**args):
        return self.api('publish',book=self.doc,**args)

    def test_templates_execute_offline_without_touching_archives(self):
        before=self.app.storage.list(self.scope)
        self.assertEqual(len(TEMPLATES),20)
        with patch.object(TDPClient,'logs') as query,patch('tracelens.adviser.request_json') as ai:
            for key,book in TEMPLATES.items():
                with self.subTest(key=key):
                    r=self.wait(self.api('start',id=key,sample=book['sample']))
                    self.assertEqual(r['status'],'finished')
                    self.assertTrue(r['dry'])
                    self.assertEqual(r['used'],0)
                    self.assertEqual(r['remaining'],0)
                    self.assertIn('score',r['quality'])
            ai.assert_not_called()
            query.assert_not_called()
        self.assertEqual(before,self.app.storage.list(self.scope))
        self.assertEqual(len(self.app.evaluation.dashboard(self.scope)['runs']),20)
        self.assertFalse(self.app.evaluation.trends(self.scope)['daily'])

    def test_three_valued_chronology(self):
        rows=copy.deepcopy(BUILTINS['timing']['evidence'])
        self.assertEqual(sequence(rows)[:2],('yes',['D001','H001','D002']))
        rows['H001']['time']+=55
        self.assertEqual(sequence(rows)[0],'no')
        rows['H002']=dict(rows['H001'],time=rows['H001']['time']-55)
        self.assertEqual(sequence(rows)[0],'unknown')
        rows['H002']['shared']=True
        self.assertEqual(sequence(rows)[0],'no')
        rows.pop('D001')
        self.assertEqual(sequence(rows)[0],'unknown')

    def test_debug_path_and_partial(self):
        r=self.wait(self.api('debug',book=self.doc,sample='timing',until='n7'))
        self.assertEqual(r['outputs']['n7']['branch'],'yes')
        self.assertNotIn('n8',r['outputs'])
        self.assertEqual(r['tasks']['n15']['status'],'skipped')
        r=self.wait(self.api('debug',book=self.doc,sample='shared'))
        self.assertEqual(r['outputs']['n7']['branch'],'unknown')
        self.assertIn('n10',r['outputs'])
        self.assertNotIn('n8',r['outputs'])
        self.assertIn('n11',r['outputs'])
        self.assertIn('路径',self.api('report',run_id=r['id'])['markdown'])

    def test_cycle_missing_paths_and_unsupported_fields(self):
        self.doc['edges']=[e for e in self.doc['edges'] if e['port']!='unknown']
        self.assertFalse(self.api('validate',book=self.doc)['valid'])
        self.api('save',book=self.doc)
        with self.assertRaises(AppError):
            self.publish()
        self.doc['edges'].append(dict(source='n7',target='n2',port='unknown'))
        self.assertFalse(self.api('validate',book=self.doc)['valid'])
        self.doc['edges'].append(self.doc['edges'][0])
        with self.assertRaises(AppError):
            self.api('save',book=self.doc)
        for invalid in [dict(type='script'),dict(config={'url':'https://example.org'}),dict(id='constructor'),
                        dict(x=True),dict(label='x'*49)]:
            book=copy.deepcopy(TEMPLATES['dns'])
            book['nodes'][0].update(invalid)
            with self.assertRaises(AppError):
                self.api('save',book=book)

    def test_immutable_publications_and_draft_conflict(self):
        with self.assertRaises(AppError):
            self.publish(id='outbound')
        one=self.publish()
        self.doc['name']='draft 2'
        saved=self.api('save',book=self.doc,**one)
        with self.assertRaises(AppError):
            self.publish(**one)
        self.assertNotEqual(self.api('read',id=one['id'],version=1)['book']['name'],'draft 2')
        self.assertEqual(self.api('read',id=one['id'])['book']['name'],'draft 2')
        two=self.publish(**saved)
        self.assertEqual(two['version'],2)
        self.api('enable',id=one['id'],enabled=False)
        with self.assertRaises(AppError):
            self.api('start',id=one['id'],sample='timing')
        with self.assertRaises(AppError):
            self.hub.library.read('another',one['id'])

    def test_offline_comparison_repeats_with_identical_inputs(self):
        one=self.publish()
        self.doc['name']='v2'
        self.publish(**one)
        with patch.object(TDPClient,'logs') as query,patch('tracelens.adviser.request_json') as ai:
            a,b=self.api('compare',id=one['id'],versions=[1,2])['arms']
            self.assertEqual(a['items'],b['items'])
            self.assertEqual(len(a['items']),12)
            ai.assert_not_called()
            query.assert_not_called()
        self.assertEqual(self.hub.recent(self.scope),[])

    def test_snapshot_requires_matching_platform_and_source(self):
        with self.assertRaises(AppError):
            self.api('start',id='outbound',case_id=self.create()['case_id'],snapshot_id=self.params['snapshot_id'])
        with self.assertRaises(AppError):
            self.hub.prepare('another',dict(id='outbound',**self.params))
        r=self.wait(self.api('start',id='outbound',**self.params))
        self.assertEqual(r['status'],'finished')
        self.assertEqual(r['used'],0)
        self.assertEqual(self.hub.recent(self.scope,self.params['case_id'])[0]['id'],r['id'])

    def test_refresh_is_opt_in_and_reused(self):
        self.doc['nodes'][2]['config']['refresh']=True
        key=self.publish()['id']
        with self.assertRaises(AppError):
            self.api('start',id=key,**self.params)
        r=self.wait(self.api('start',id=key,consent=True,**self.params))
        self.assertEqual(r['status'],'finished')
        self.assertEqual(r['used'],1)
        self.assertEqual(len(r['steps']),1)
        self.assertTrue(any(k.startswith('R') for k in r['outputs']['n3']['refs']))
        self.assertEqual(self.wait(self.api('start',id=key,sample='timing'))['used'],0)

    def test_retry_preserves_completed_siblings(self):
        def fail(app,scope,node,*args):
            if node['id']=='n4':
                raise RuntimeError('private error')
            return dispatch(app,scope,node,*args)
        with patch('tracelens.workflow.dispatch',side_effect=fail):
            failed=self.wait(self.api('start',id='outbound',**self.params))
        self.assertEqual(failed['failed_node'],'n4')
        self.assertNotIn('private error',json.dumps(failed))
        r=self.wait(self.api('retry',run_id=failed['id']))
        self.assertEqual(r['status'],'finished')
        self.assertEqual(r['tasks']['n3']['attempts'],1)
        self.assertEqual(r['tasks']['n4']['attempts'],2)
        self.assertEqual(r['outputs']['n3'],failed['outputs']['n3'])
        with self.assertRaises(AppError):
            self.api('retry',run_id=failed['id'])

    def test_pause_resume_stop_and_exclusive_lease(self):
        for action in ('resume','stop'):
            ready=threading.Event()
            go=threading.Event()
            def gate(app,scope,node,*args):
                if node['id']=='n1':
                    ready.set()
                    go.wait(3)
                return dispatch(app,scope,node,*args)
            with patch('tracelens.workflow.dispatch',side_effect=gate):
                seed=self.api('start',id='outbound',**self.params)
                try:
                    self.assertTrue(ready.wait(3))
                    self.api('pause',run_id=seed['id'])
                    with self.assertRaises(AppError):
                        self.api('start',id='dns',**self.params)
                finally:
                    go.set()
                self.wait(seed,('paused',))
                self.api(action,run_id=seed['id'])
                self.assertEqual(self.wait(seed)['status'],'finished' if action=='resume' else 'stopped')

    def test_timer_pins_version_and_claims_once(self):
        one=self.publish()
        args=dict(id=one['id'],period=5,kind='timer',**self.params)
        with self.assertRaises(AppError):
            self.api('bind',**args)
        trigger=self.api('bind',consent=True,**args)
        self.publish(**one)
        with self.app.storage.connect() as db:
            db.execute('UPDATE playbook_triggers SET due=0')
        self.hub.tick()
        self.hub.tick()
        runs=self.hub.recent(self.scope)
        self.assertEqual(len(runs),1)
        r=self.wait(runs[0])
        self.assertEqual((r['book_version'],r['trigger']),(1,'timer'))
        self.api('unbind',trigger_id=trigger['id'])
        self.assertFalse(self.hub.dashboard(self.scope)['triggers'])

    def test_watch_enqueue_deduplicates_and_ignores_unchanged(self):
        t=self.app.watch.exercise()
        self.api('bind',kind='watch',id='outbound',task=t['id'],consent=True)
        last=self.app.watch.history(t['id'],self.scope)[0]
        with self.app.storage.connect() as db:
            self.hub.enqueue(db,self.scope,dict(last,new=0,changed=0))
            self.assertEqual(db.execute('SELECT count(*) FROM playbook_queue').fetchone()[0],0)
            for _ in range(2):
                self.hub.enqueue(db,self.scope,dict(last,new=1,changed=0))
            self.assertEqual(db.execute('SELECT count(*) FROM playbook_queue').fetchone()[0],1)
        self.hub.tick()
        r=self.wait(self.hub.recent(self.scope)[0])
        self.assertEqual((r['snapshot_id'],r['trigger']),(last['snapshot_id'],'watch'))
        self.hub.tick()
        self.assertEqual(len(self.hub.recent(self.scope)),1)

    def issue(self,**grants):
        return self.app.mcp.issue(dict(name='playbook',days=1,writes=True,mode='demo',**grants))

    def invoke(self,key,name,**args):
        p,principal=self.app.mcp.authenticate(key['token'])
        return self.app.mcp.invoke(p,principal,'stdio',name,args)

    def test_mcp_grants_are_independent_owner_and_version_bound(self):
        gateway=self.app.mcp
        gateway.configure(dict(gateway.policy(),enabled=True,tools=list(TOOLS),rpm=100))
        one=self.publish()
        args=dict(playbook_id=one['id'],**self.params)
        with self.assertRaises(AppError):
            self.invoke(self.issue(collab_start=True),'run_playbook',**args)
        key=self.issue(playbook_start=True,playbook_stop=True)
        self.publish(**one)
        with self.assertRaises(AppError):
            self.invoke(key,'run_playbook',**args)
        r=self.invoke(key,'run_playbook',version=1,**args)
        rid=r['run_id']
        self.assertEqual(self.wait({'id':rid})['status'],'finished')
        with self.assertRaises(AppError):
            self.invoke(self.issue(playbook_stop=True),'stop_playbook',run_id=rid)
        self.assertEqual(self.invoke(key,'stop_playbook',run_id=rid)['status'],'finished')
        self.assertFalse(self.app.evaluation.trends(self.scope)['agents'])
        seq=self.invoke(key,'get_replay_timeline',run_id=rid)['items'][-1]['seq']
        frame=self.invoke(key,'get_replay_step',run_id=rid,seq=seq)
        self.assertTrue(all(f['role'] not in {n['id'] for n in self.doc['nodes']} for f in frame['items']))
        for suffix in ('steps','report','status'):
            doc=json.dumps(self.invoke(key,'get_playbook_'+suffix,run_id=rid))
            for private in ('192.0.2.10','FIN-042','preview.exe','demo-user','endpoint_id'):
                self.assertNotIn(private,doc)

    def test_mcp_refuses_execution_with_platform_refresh(self):
        self.doc['nodes'][2]['config']['refresh']=True
        key=self.publish()['id']
        gateway=self.app.mcp
        gateway.configure(dict(gateway.policy(),enabled=True,tools=list(TOOLS)))
        with self.assertRaises(AppError):
            self.invoke(self.issue(playbook_start=True),'run_playbook',playbook_id=key,**self.params)

    def model_book(self):
        self.app.storage.save_config(dict(mode='live',tdp_url='https://tdp.example.org',tdp_key='fixture',
            tdp_secret='secret-test',ai_url='https://model.example.org/v1',ai_model='unit',ai_key='model-secret'))
        self.scope=self.app.intel.scope()
        with patch.object(TDPClient,'logs',side_effect=DemoClient(self.app.demo_anchor).logs):
            self.params=self.create()
        self.doc['nodes']=[dict(id=k,type=k,label=k,x=0,y=i*150,config={'profile':'network'} if k=='ai' else {})
                           for i,k in enumerate(('start','network','ai','report','stop'))]
        self.doc['edges']=[dict(source=a['id'],target=b['id'],port='next')
                           for a,b in zip(self.doc['nodes'],self.doc['nodes'][1:])]
        return self.publish()['id']

    def test_model_preview_bound_to_one_manual_step(self):
        key=self.model_book()
        with patch('tracelens.adviser.request_json') as send:
            r=self.wait(self.api('start',id=key,**self.params),('ai',))
            args=dict(run_id=r['id'],node='ai')
            try:
                data=self.api('ai-preview',**args)
                self.assertNotIn('model-secret',json.dumps(data))
                send.assert_not_called()
                ref=data['packet']['evidence'][0]['ref']
                claims=[dict(conclusion='Review',support=[ref],status='supported',against=[],gaps=['unknown'],next_steps=['Check'])]
                send.return_value={'choices':[dict(finish_reason='stop',message={'content':json.dumps({'claims':claims})})]}
                consent=dict(consent=True,digest=data['digest'],ticket=data['ticket'])
                self.api('ai-confirm',approval=consent,**args)
                self.assertEqual(send.call_count,1)
                result=self.wait(r)
                self.assertEqual(result['status'],'finished')
                self.assertIn('ai',result['advice'])
                with self.assertRaises(AppError):
                    self.api('ai-confirm',approval=consent,**args)
                self.assertEqual(send.call_count,1)
            finally:
                if self.hub.get(self.scope,r['id']).get('awaiting'):
                    self.api('stop',run_id=r['id'])
                    self.wait(r)

    def test_model_skip_and_automatic_runs_are_local(self):
        key=self.model_book()
        with patch('tracelens.adviser.request_json') as send:
            r=self.wait(self.api('start',id=key,**self.params),('ai',))
            self.api('ai-skip',run_id=r['id'],node='ai')
            self.assertEqual(self.wait(r)['advice'],{})
            for trigger in ('timer','watch','mcp'):
                r=self.hub.start(self.scope,dict(id=key,**self.params),trigger=trigger,owner='auto')
                self.assertEqual(self.wait(r)['status'],'finished')
            self.assertEqual(self.wait(self.api('start',id=key,sample='timing'))['status'],'finished')
            send.assert_not_called()


    def test_watch_keeps_event_on_a_lease_race(self):
        task=self.app.watch.exercise()
        self.api('bind',kind='watch',id='outbound',task=task['id'],consent=True)
        event=self.app.watch.history(task['id'],self.scope)[0]
        with self.app.storage.connect() as db:
            self.hub.enqueue(db,self.scope,dict(event,new=1))
        with patch.object(self.app.agent,'_claim',side_effect=AppError('busy',409)):
            self.hub.tick()
        self.assertFalse(self.hub.recent(self.scope))
        self.hub.tick()
        self.assertEqual(self.wait(self.hub.recent(self.scope)[0])['status'],'finished')

    def test_profile_change_requires_republication(self):
        pub=self.publish()
        profile=self.app.profiles.catalog()['roles']['endpoint']
        self.app.profiles.save('roles',dict(profile,name='Edited endpoint'))
        with self.assertRaises(AppError):
            self.api('start',id=pub['id'],**self.params)
        self.publish(**pub)
        r=self.wait(self.api('start',id=pub['id'],**self.params))
        self.assertEqual((r['book_version'],r['status']),(2,'finished'))

    def test_local_outputs_on_retained_snapshot(self):
        self.doc['nodes'][11].update(type='extract')
        for typ in ('stix','knowledge','archive','foreach','graph'):
            with self.subTest(typ=typ):
                cfg=dict(profile='network',limit=2) if typ=='foreach' else {}
                self.doc['nodes'][12].update(type=typ,config=cfg)
                r=self.wait(self.api('start',id=self.publish()['id'],**self.params))
                self.assertEqual(r['status'],'finished')
                data=r['outputs']['n13']['detail']
                if typ=='foreach':
                    self.assertEqual(len(data['items']),2)
                    self.assertTrue(data['truncated'])
                if typ=='graph':
                    self.assertGreater(data['graph']['nodes'],0)
                if typ=='stix':
                    self.assertTrue(data['values'])
