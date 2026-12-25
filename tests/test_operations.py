"""Release regressions for offline templates, source boundaries and elapsed-time accounting."""
import copy
from datetime import datetime
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DEMO_SOURCE
from tracelens.desk import scope_key
from tracelens.market import portable
from tracelens.mcp_tools import OPS_TOOLS, TOOLS, WRITES
from tracelens.operations import distribution, heat, period, summary, tips, window
from tracelens.opsclock import breakdown, human
from tracelens.playbooks import example, TEMPLATES
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient
from tracelens.team import Team
from tracelens.watch import ZONE
from tracelens.workflow_steps import dispatch


class TimingTests(unittest.TestCase):
    def test_concurrent_stages_do_not_double_count(self):
        clock=dict(start=10,end=110,spans=[[10,45,'human'],[20,50,'approval'],[70,80,'model'],
                                          [80,90,'confirmation'],[85,88,'idle']])
        times=breakdown(clock)
        self.assertEqual(sum(times.values()),100)
        self.assertEqual((times['approval'],times['human'],times['idle'],times['system']),(30,10,3,40))
        self.assertEqual(times['confirmation'],7)

    def test_queue_and_human_work_are_distinct(self):
        r={'clock':dict(start=0,end=32000,spans=[]),'tasks':{'a':{},'b':{}}}
        human(r,'a',dict(kind='assign',unit='ops',created=4,opened_ms=4000,picked_ms=20000,closed_ms=25000))
        human(r,'b',dict(kind='approve',created=25,opened_ms=25000,closed_ms=31000))
        info=breakdown(r['clock'])
        self.assertEqual((info['queue'],info['human'],info['approval'],info['system']),(16000,5000,6000,5000))
        self.assertEqual(r['tasks']['a']['elapsed_ms'],21000)

    def test_nearest_rank_and_missing_values(self):
        self.assertEqual(distribution([None]*4)['mean'],None)
        result=distribution([None]+list(range(1,21)))
        self.assertEqual((result['samples'],result['mean'],result['p50'],result['p95']),(20,10.5,10,19))
        self.assertIsNone(summary([])['success'])

    def test_heat_has_explicit_low_sample_cutoff(self):
        row=dict(visits=5,failed=0,expired=0,samples=5,retries=0,p50=200,p95=310)
        self.assertEqual(heat(row),'green')
        self.assertEqual(heat(dict(row,samples=2)),'gray')
        self.assertEqual(heat(dict(row,p95=1400)),'amber')
        self.assertEqual(heat(dict(row,expired=1)),'red')
        self.assertEqual(heat(dict(row,samples=1,failed=1)),'red')

    def test_calendar_day_week_month_and_invalid_range(self):
        at=datetime(2024,3,1,0,0,tzinfo=ZONE).timestamp()
        self.assertEqual(period(at,'day'),'2024-03-01')
        self.assertEqual(period(at,'week'),'2024-02-26')
        self.assertEqual(period(at,'month'),'2024-03')
        left,right=window({'from':'2024-02-29','to':'2024-03-01'},at)
        self.assertEqual(right-left,2*86400)
        for bad in ({'days':True},{'days':366},{'from':'bad'},{'from':'2024-03-01','to':'2024-02-29'}):
            with self.assertRaises(AppError):
                window(bad,at)

    def test_suggestions_link_to_the_actual_tasks_and_runs(self):
        rows=[dict(id='a',parts={'queue':8,'system':1}),dict(id='b',parts={'queue':0,'system':2})]
        jobs=[dict(id='job',expired=False,returned=True)]
        out=tips(dict(parts=dict(queue=8,system=3),measured=2),[],rows,jobs)
        self.assertEqual(out[0]['runs'],['a'])
        self.assertEqual(out[1]['tasks'],['job'])


class Base(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.app=Application(Storage(self.base/'local'))
        self.scope=self.app.intel.scope()

    def market(self,action,app=None,**b):
        return (app or self.app).post('/api/market/'+action,dict(scope=self.scope,**b))

    def wait(self,r):
        end=time.monotonic()+6
        while time.monotonic()<end:
            r=self.app.workflows.get(self.scope,r['id'])
            if r['status']!='running':
                return r
            time.sleep(.012)
        self.fail('Timeout waiting for playbook')

    def run_sample(self,key='outbound',sample='timing'):
        return self.wait(self.app.workflows.start(self.scope,dict(id=key,sample=sample)))

    def publish(self,app=None,book=None):
        return (app or self.app).workflows.library.write(self.scope,dict(book=book or TEMPLATES['outbound']),True)

    def args(self,pub,source='personal'):
        return dict(book_id=pub['id'],book_version=pub['version'],source=source,title='Public title',
                    description='Sanitized scenario',category='incident',note='revision',consent=True)

    def demo(self):
        self.app.post('/api/mode',{'mode':'demo'})
        self.scope=self.app.intel.scope()


class TemplateTests(Base):
    def test_benchmark_all_twenty_without_history_or_remote_requests(self):
        self.assertEqual(len(self.app.get('/api/market')['items']),20)
        with patch.object(TDPClient,'logs') as tdp,patch('tracelens.adviser.request_json') as ai:
            for k in TEMPLATES:
                with self.subTest(k=k):
                    results=self.market('benchmark',id=k,version=1)['scores']
                    self.assertEqual(len(results),12)
            tdp.assert_not_called()
            ai.assert_not_called()
        self.assertEqual(self.app.workflows.recent(self.scope),[])
        self.assertEqual(self.app.get('/api/desk')['jobs'],[])

    def test_update_preserves_installed_draft(self):
        a=self.args(self.publish())
        first=self.market('submit',**a)
        card=self.market('inspect',id=first['id'])
        one=self.market('install',id=card['id'],version=1,digest=card['digest'])
        self.market('favorite',id=card['id'],value=True)
        self.market('submit',id=first['id'],base=1,**dict(a,title='Edited title'))
        with self.assertRaises(AppError):
            self.market('submit',id=first['id'],base=1,**a)
        data=self.app.get('/api/market')
        item=next(t for t in data['items'] if t['id']==first['id'])
        self.assertTrue(item['favorite'])
        self.assertEqual(item['version'],2)
        self.assertEqual(data['installed'][0]['version'],1)
        old=self.app.workflows.library.read(self.scope,one['id'])
        self.assertIn('Public title',old['book']['name'])
        self.assertEqual((old['version'],old['revision'],old['enabled']),(0,1,False))
        self.assertEqual(self.app.get('/api/playbooks')['triggers'],[])

    def test_no_implicit_human_recipients_and_no_live_refresh(self):
        b=example()
        b['nodes'][2]['config']['refresh']=True
        key=self.market('submit',**self.args(self.publish(book=b)))['id']
        card=self.market('inspect',id=key)
        args=dict(id=key,version=1,digest=card['digest'])
        self.assertFalse(any(n['config'].get('refresh') for n in card['book']['nodes']))
        with self.assertRaises(AppError):
            self.market('install',**args)
        self.market('install',links={s['node']:'self' for s in card['slots'] if s['field']=='recipient'},**args)
        self.assertFalse(self.app.get('/api/desk')['jobs'])

    def test_private_profile_and_personal_sample_are_unbound(self):
        book=copy.deepcopy(TEMPLATES['outbound'])
        book['nodes'][7]['config']['profile']='private_role'
        book['sample']='private_test'
        doc=portable(book,'name','summary',True)
        self.assertNotIn('private_',json.dumps(doc))
        self.assertEqual(doc['nodes'][7]['config']['profile'],'unbound')

    def test_bad_digest_unknown_revision_and_source_change(self):
        with self.assertRaises(AppError):
            self.market('install',id='outbound',version=1,digest='stale')
        with self.assertRaises(AppError):
            self.market('inspect',id='outbound',version=2)
        with self.assertRaises(AppError):
            self.market('submit',**self.args(self.publish(),'team'))
        item=self.market('submit',**self.args(self.publish()))
        self.demo()
        with self.assertRaises(AppError):
            self.market('inspect',id=item['id'])

    def test_historical_versions_are_immutable(self):
        pub=self.publish()
        args=self.args(pub)
        v1=self.market('submit',**args)
        v2=self.market('submit',**dict(args,base=1,id=v1['id'],title='r2'))
        old=self.market('inspect',id=v1['id'],version=1)
        new=self.market('inspect',id=v2['id'])
        self.assertNotEqual(old['digest'],new['digest'])
        self.assertEqual(len(new['history']),2)

    def test_mcp_only_returns_safe_metadata(self):
        self.demo()
        pub=self.publish()
        self.market('submit',**self.args(pub))
        self.run_sample(pub['id'])
        self.assertEqual((len(TOOLS),len(OPS_TOOLS),len(WRITES)),(90,10,7))
        self.assertFalse(set(OPS_TOOLS)&WRITES)
        g=self.app.mcp
        g.configure(dict(g.policy(),enabled=True,tools=list(TOOLS),rows=50))
        token=g.issue(dict(name='qa',mode='demo',days=1))
        for name in OPS_TOOLS:
            p,user=g.authenticate(token['token'])
            args={'template_id':'outbound'} if name=='get_playbook_template' else {'playbook_id':pub['id']} if name=='get_node_metrics' else {}
            data=json.dumps(g.invoke(p,user,'stdio',name,args),ensure_ascii=False)
            for hidden in ('Public title','Sanitized scenario','D001','FIN-042','private-opinion','异常外连调查','preview.exe'):
                self.assertNotIn(hidden,data)


class AnalyticsTests(Base):
    def query(self,**b):
        return self.app.post('/api/ops/query',dict(scope=self.scope,**b))

    def test_scope_trials_and_legacy_sample_counts(self):
        self.demo()
        run=self.run_sample()
        self.assertEqual(self.query(trial=False)['summary']['total'],0)
        self.assertEqual(self.query()['summary']['measured'],1)
        run.pop('clock')
        for t in run['tasks'].values():
            t.pop('elapsed_ms',None)
        with self.app.storage.connect() as db:
            db.execute('UPDATE collaborations SET doc=? WHERE id=?',(json.dumps(run),run['id']))
        self.assertEqual(self.query()['summary']['measured'],0)
        self.assertIsNone(self.query()['nodes'][0]['p95'])
        with self.assertRaises(AppError):
            self.app.post('/api/ops/query',dict(scope='elsewhere'))

    def test_branches_contributions_and_versions(self):
        one=self.publish()
        self.run_sample(one['id'])
        self.app.workflows.library.write(self.scope,dict(book=TEMPLATES['outbound'],**one),True)
        self.run_sample(one['id'])
        self.run_sample(one['id'],'shared')
        data=self.query()
        self.assertEqual(len(data['books']),2)
        test=next(n for n in data['nodes'] if n['kind']=='if')
        self.assertEqual(test['branches'],{'yes':1,'unknown':1})
        self.assertEqual(test['branch_rates']['unknown'],50)
        self.assertTrue(data['agents'])
        self.assertEqual(self.query(book=one['id'],version=1)['summary']['total'],1)

    def test_retry_is_one_run_and_retains_failure_evidence(self):
        def fail(app,scope,node,*args):
            if node['id']=='n3':
                raise RuntimeError('not for users')
            return dispatch(app,scope,node,*args)
        with patch('tracelens.workflow.dispatch',side_effect=fail):
            r=self.run_sample()
        self.assertEqual(r['status'],'failed')
        self.wait(self.app.workflows.retry(self.scope,r['id']))
        self.run_sample('file')
        data=self.query()
        self.assertEqual(data['summary']['total'],2)
        self.assertEqual(data['summary']['retries'],1)
        self.assertTrue(any(r['id'] in t['runs'] for t in data['suggestions']))
        row=next(n for n in self.query(book='outbound')['nodes'] if n['key']=='n3')
        self.assertEqual((row['heat'],row['failed']),('red',1))
        self.assertNotIn('not for users',json.dumps(data))

    def test_pending_approval_is_backlog_not_failed(self):
        run=self.wait(self.app.workflows.start(self.scope,dict(book=example(),sample='timing',interactive=True),draft=True))
        metrics=self.query()['summary']
        self.assertEqual((metrics['pending'],metrics['waiting'],metrics['failed']),(1,1,0))
        self.assertIsNone(metrics['success'])
        self.app.post('/api/playbooks/stop',dict(scope=self.scope,run_id=run['id']))
        self.assertEqual(self.query()['summary']['stopped'],1)

    def test_weekly_report_uses_seven_days(self):
        self.demo()
        t=self.app.demo_anchor
        case=self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=t-86400,time_to=t))
        args=dict(id='weekly',case_id=case['id'],snapshot_id=case['snapshots'][0]['id'])
        with patch.object(self.app.watch,'brief',wraps=self.app.watch.brief) as calls:
            r=self.wait(self.app.workflows.start(self.scope,args))
            self.assertEqual(calls.call_count,7)
        self.assertEqual(r['status'],'finished')
        self.assertIn('七日运营摘要',self.app.post('/api/playbooks/report',dict(scope=self.scope,run_id=r['id']))['markdown'])


class TeamMarketTests(Base):
    def setUp(self):
        super().setUp()
        roster=self.base/'people'
        roster.write_text('alice\nbob\neve\n')
        self.team=Team(self.base/'org','https://example.org',roster=roster,review_admins=['alice','bob'])
        self.addCleanup(self.team.stop)
        with patch('tracelens.watch.Watch.start'):
            self.app,self.writer,self.reader=[self.team.workspace(k) for k in ('alice','bob','eve')]

    def submit(self):
        book=example()
        book['nodes'][0]['label']='secret-note'
        book['nodes'][2]['config']['refresh']=True
        return self.market('submit',self.writer,**self.args(self.publish(self.writer,book),'team'))

    def test_two_person_publication_and_private_drafts(self):
        t=self.submit()
        with self.assertRaises(AppError):
            self.market('inspect',self.reader,id=t['id'])
        card=self.market('inspect',id=t['id'],version=1)
        self.assertNotIn('secret-note',json.dumps(card))
        args=dict(id=t['id'],version=1,digest=card['digest'],reason='verified',vote='published')
        with self.assertRaises(AppError):
            self.market('review',self.writer,**args)
        self.market('review',**args)
        with self.assertRaises(AppError):
            self.market('review',**args)
        self.assertNotIn('author',self.market('inspect',self.reader,id=t['id']))
        new=self.market('install',self.reader,**args,links={x['node']:'self' for x in card['slots'] if x['field']=='recipient'})
        with self.assertRaises(AppError):
            self.app.workflows.library.read(self.scope,new['id'])

    def test_rejected_revision_cannot_be_installed(self):
        t=self.submit()
        pending=self.market('inspect',id=t['id'],version=1)
        args=dict(id=t['id'],version=1,digest=pending['digest'])
        self.market('review',vote='rejected',reason='needs changes',**args)
        with self.assertRaises(AppError):
            self.market('install',self.reader,**args)
        self.assertFalse(self.reader.get('/api/market')['queue'])

    def test_submission_needs_explicit_consent(self):
        with self.assertRaises(AppError):
            self.market('submit',self.writer,**dict(self.args(self.publish(self.writer),'team'),consent=False))

    def test_anonymous_team_workload_includes_only_shared_tasks(self):
        self.app.post('/api/desk/configure',dict(scope=self.scope,member='eve',unit='team',roles=['analyst'],revision=0))
        book=example()
        next(n for n in book['nodes'] if n['type']=='assign')['config']['user']='eve'
        self.wait(self.app.workflows.start(self.scope,dict(book=book,sample='timing',interactive=True),draft=True))
        workload=self.app.ops.query(self.scope,{})['workload']
        self.assertTrue(workload)
        self.assertNotIn('eve',json.dumps(workload))
        self.assertFalse(self.reader.ops.query(self.scope,{})['workload'])
        self.assertFalse(self.reader.ops.query(self.scope,dict(trial=False))['jobs']['total'])
