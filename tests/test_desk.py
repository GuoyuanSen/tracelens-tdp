"""Offline approval regression suite, including real SQLite handoff and roster changes."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import json
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.desk import LIVE
from tracelens.mcp_tools import DESK_TOOLS, TOOLS, WRITES
from tracelens.playbooks import example
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.team import Team


class DeskBase(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.app=Application(Storage(self.root/'private'))
        self.scope=self.app.intel.scope()
        self.book=example()

    def run_flow(self,**kw):
        return self.app.workflows.start(self.scope,dict(book=self.book,sample='timing',interactive=True,**kw),draft=True)

    def wait(self,seed,state='waiting_human',node=None):
        deadline=time.monotonic()+6
        while time.monotonic()<deadline:
            run=self.app.workflows.get(self.scope,seed['id'])
            if run['status']==state and (not node or node in run.get('human_tasks',{})):
                return run
            if run['status'] in ('finished','stopped','failed'):
                break
            time.sleep(.012)
        self.fail('Unexpected state: '+str((run['status'],run['reason'],run.get('failed_node'))))

    def active(self,app=None):
        return next(j for j in (app or self.app).get('/api/desk')['jobs'] if j['status'] in LIVE)

    def act(self,j,action,app=None,**extra):
        body=dict(id=j['id'],scope=self.scope,revision=j['rev'],action=action,note='private-opinion',
                  refs=[e['ref'] for e in j['evidence'][:1]] if action in ('submit','revise') else [])
        return (app or self.app).post('/api/desk/act',{**body,**extra})

    def node(self,k):
        return next(n for n in self.book['nodes'] if n['id']==k)


class PersonalTests(DeskBase):
    def test_restart_pending_and_busy_resume_once(self):
        run=self.wait(self.run_flow())
        other=self.app.workflows.start(self.scope,dict(id='outbound',sample='timing'))
        self.wait(other,'finished')
        self.app=Application(Storage(self.root/'private'))
        with self.assertRaises(AppError):
            self.app.post('/api/playbooks/resume',dict(scope=self.scope,run_id=run['id']))
        self.app.agent._claim('another')
        try:
            j=self.active()
            self.act(j,'submit')
            with self.assertRaises(AppError):
                self.act(j,'submit')
            self.wait(run,node='assign')
        finally:
            self.app.agent._release('another')
        self.app=Application(Storage(self.root/'private'))
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(self.app.workflows.pump,[self.scope]*2))
        self.wait(run,node='approve')
        self.act(self.active(),'approve')
        done=self.wait(run,'finished')
        self.assertEqual(done['tasks']['n3']['attempts'],1)
        self.assertEqual(done['tasks']['n13']['attempts'],1)
        self.assertEqual(len(self.app.get('/api/desk')['jobs']),2)
        doc=self.app.post('/api/playbooks/report',dict(scope=self.scope,run_id=run['id']))
        self.assertIn('private-opinion',doc['markdown'])
        result=self.app.evaluation.dispatch('review',dict(scope=self.scope,run_id=run['id']))
        self.assertEqual(sum(e['phase']=='human_result' for e in result['timeline']['items']),2)

    def test_reject_stops_before_report_and_cannot_retry(self):
        run=self.wait(self.run_flow())
        self.act(self.active(),'submit')
        self.wait(run,node='approve')
        j=self.active()
        with self.assertRaises(AppError):
            self.act(j,'reject',note='')
        self.act(j,'reject')
        final=self.wait(run,'stopped')
        self.assertNotIn('n13',final['outputs'])
        with self.assertRaises(AppError):
            self.act(j,'approve')
        with self.assertRaises(AppError):
            self.app.workflows.retry(self.scope,run['id'])

    def test_stop_cancels_open_tasks(self):
        run=self.wait(self.run_flow())
        self.app.post('/api/playbooks/stop',dict(scope=self.scope,run_id=run['id']))
        self.assertEqual(self.app.get('/api/desk')['jobs'][0]['status'],'cancelled')
        self.wait(run,'stopped')

    def test_invalid_reference_or_scope_cannot_submit(self):
        self.wait(self.run_flow())
        j=self.active()
        for bad in (dict(refs=[]),dict(refs=['outside']),dict(scope='other'),dict(revision=9)):
            with self.assertRaises(AppError):
                self.act(j,'submit',**bad)
        self.assertEqual(self.app.desk.dashboard('other')['jobs'],[])

    def test_reminder_expiry_reissue_and_no_auto_approval(self):
        run=self.wait(self.run_flow())
        j=self.active()
        with patch('tracelens.desk.now',return_value=j['due']-10):
            self.app.workflows.tick()
            self.app.workflows.tick()
        self.assertEqual(sum(n['action']=='remind' for n in self.app.get('/api/desk')['notices']),1)
        with patch('tracelens.desk.now',return_value=j['due']+2):
            self.app.workflows.tick()
        old=self.active()
        self.assertEqual(old['status'],'overdue')
        with self.assertRaises(AppError):
            self.act(old,'submit')
        self.wait(run,node='assign')
        self.act(old,'move',member='local')
        self.assertEqual(self.active()['round'],2)

    def test_trial_simulation_and_no_mcp_side_effects(self):
        book=self.app.workflows.library.write(self.scope,dict(book=self.book),True)
        sim=self.app.workflows.start(self.scope,dict(id=book['id'],sample='timing'))
        result=self.wait(sim,'finished')
        self.assertTrue(result['outputs']['approve']['detail']['simulated'])
        self.assertEqual(self.app.get('/api/desk')['jobs'],[])
        with self.assertRaises(AppError):
            self.app.workflows.start(self.scope,dict(id=book['id'],sample='timing'),trigger='mcp')
        self.assertTrue(DESK_TOOLS.keys().isdisjoint(WRITES))
        self.assertEqual(len(DESK_TOOLS),8)

    def test_multiple_human_branches_merge_once(self):
        self.node('escalate').update(type='parallel')
        self.node('assign').update(type='supply')
        self.node('approve').update(type='merge',config={})
        self.book['nodes'].append(dict(self.node('assign'),id='second'))
        self.book['edges']+=[dict(source='escalate',target='second',port='next'),
                             dict(source='second',target='approve',port='next')]
        r=self.wait(self.run_flow())
        jobs=self.app.get('/api/desk')['jobs']
        self.assertEqual(len(jobs),2)
        self.act(jobs[0],'submit')
        self.wait(r)
        self.act(jobs[1],'submit')
        self.assertEqual(self.wait(r,'finished')['outputs']['approve']['inputs'],2)

    def test_old_approval_invalid_after_resubmission(self):
        r=self.wait(self.run_flow())
        self.act(self.active(),'submit')
        self.wait(r,node='approve')
        old=self.active()
        self.act(old,'return')
        self.act(self.active(),'revise',note='new facts')
        with self.assertRaises(AppError):
            self.act(old,'approve')
        self.assertEqual(self.active()['round'],2)
        self.act(self.active(),'approve')
        self.assertIn('new facts',json.dumps(self.wait(r,'finished')))

    def test_noninteractive_mcp_projections_omit_sensitive_values(self):
        self.app.post('/api/mode',dict(mode='demo'))
        self.scope=self.app.intel.scope()
        r=self.wait(self.run_flow())
        self.act(self.active(),'submit')
        self.wait(r,node='approve')
        g=self.app.mcp
        g.configure(dict(g.policy(),enabled=True,tools=list(TOOLS)))
        token=g.issue(dict(name='desk',mode='demo',days=1))
        for name in DESK_TOOLS:
            policy,actor=g.authenticate(token['token'])
            res=g.invoke(policy,actor,'stdio',name,{})
            for term in ('D001','private-opinion','preview.exe','local','192.0.2.','终端归属'):
                self.assertNotIn(term,json.dumps(res,ensure_ascii=False))
        self.assertFalse(any(n['seen'] for n in self.app.get('/api/desk')['notices']))

    def test_external_delivery_opt_in_and_simulation(self):
        self.app.watch.channels.configure(dict(channel='webhook',url='https://example.org/chat',consent=True))
        self.app.desk.dispatch('subscribe',dict(scope=self.scope,enabled=True,consent=True))
        self.wait(self.run_flow())
        with patch('tracelens.notify.deliver',return_value=True) as send:
            self.app.desk.deliver_one(self.scope)
            send.assert_not_called()
            with self.app.desk.connect(True) as db:
                self.app.desk.event(db,self.scope,None,'notify',note='do not send',recipients=['local'])
            self.app.desk.deliver_one(self.scope)
            self.app.desk.deliver_one(self.scope)
            self.assertEqual(send.call_count,1)
            self.assertEqual(send.call_args.args[2],{'desk':True,'event':'notify'})

    def start_retained(self):
        self.app.post('/api/mode',dict(mode='demo'))
        self.scope=self.app.intel.scope()
        t=self.app.demo_anchor
        c=self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=t-86400,time_to=t))
        book=self.app.workflows.library.write(self.scope,dict(book=self.book),True)
        seed=self.app.workflows.start(self.scope,dict(id=book['id'],case_id=c['id'],snapshot_id=c['snapshots'][0]['id']))
        return self.wait(seed),c

    def test_changed_evidence_invalidates_pending_approval(self):
        r,case=self.start_retained()
        self.act(self.active(),'submit')
        self.wait(r,node='approve')
        with self.app.storage.connect() as db:
            row=db.execute('SELECT document FROM cases WHERE id=?',(case['id'],)).fetchone()
            changed=json.loads(row[0])
            changed['snapshots'][0]['analysis']['evidence']=[]
            db.execute('UPDATE cases SET document=? WHERE id=?',(json.dumps(changed),case['id']))
        self.app.workflows.tick()
        self.assertNotIn('n13',self.wait(r,'stopped')['outputs'])

    def test_retained_snapshot_continues_and_sends_inbox_notice(self):
        r,case=self.start_retained()
        self.act(self.active(),'submit')
        self.wait(r,node='approve')
        self.act(self.active(),'approve')
        self.assertEqual(self.wait(r,'finished')['case_id'],case['id'])
        self.assertIn('notify',[e['action'] for e in self.app.get('/api/desk')['notices']])

    def test_published_disabled_while_waiting(self):
        r,_=self.start_retained()
        self.app.workflows.library.enable(self.scope,r['book_id'],False)
        self.app.workflows.tick()
        self.assertNotIn('n13',self.wait(r,'stopped')['outputs'])


class TeamReviewTests(DeskBase):
    def setUp(self):
        super().setUp()
        self.roster=self.root/'users'
        self.roster.write_text('alice\nbob\ncarol\ndave\neve\nfrank\n')
        self.team=Team(self.root/'team','https://example.org',roster=self.roster,review_admins=['alice'])
        self.addCleanup(self.team.stop)
        with patch('tracelens.watch.Watch.start'):
            self.app,self.bob,self.carol,self.dave,self.eve,self.frank=[self.team.workspace(k)
                for k in self.roster.read_text().splitlines()]
        self.configure('bob',['analyst'],'endpoint')
        self.configure('carol',['reviewer'])
        self.configure('dave',['reviewer'])
        self.configure('frank',['analyst'],'endpoint')
        self.node('assign')['config'].update(unit='endpoint')
        self.node('approve').update(type='cosign',config=dict(reviewers=['carol','dave'],quorum=2,independent=True))

    def configure(self,who,roles,unit=''):
        member=self.app.desk.info()['members'][who]
        self.app.desk.dispatch('configure',dict(scope=self.scope,member=who,roles=roles,unit=unit,revision=member['rev']))

    def review(self):
        r=self.wait(self.run_flow())
        self.act(self.active(self.bob),'take',self.bob)
        self.act(self.active(self.bob),'submit',self.bob)
        return self.wait(r,node='approve')

    def test_multi_vote_return_and_replay_rejection(self):
        r=self.review()
        j=self.active(self.carol)
        with self.assertRaises(AppError):
            self.act(j,'approve')
        self.act(j,'approve',self.carol)
        with self.assertRaises(AppError):
            self.act(self.active(self.carol),'approve',self.carol)
        self.act(self.active(self.dave),'return',self.dave)
        self.assertEqual(self.active(self.bob)['votes'],[])
        self.act(self.active(self.bob),'revise',self.bob)
        self.act(self.active(self.carol),'approve',self.carol)
        self.wait(r)
        self.act(self.active(self.dave),'approve',self.dave)
        done=self.wait(r,'finished')
        self.assertEqual(done['outputs']['approve']['detail']['decision']['votes'],['carol','dave'])

    def test_quorum_and_signed_member_disabled(self):
        self.node('approve')['config']['quorum']=1
        r=self.review()
        self.app.agent._claim('busy')
        self.act(self.active(self.carol),'approve',self.carol)
        self.roster.write_text('alice\nbob\ndave\neve\nfrank\n')
        self.app.agent._release('busy')
        self.app.workflows.tick()
        self.wait(r,'stopped')

    def test_concurrent_claim_and_reassignment(self):
        self.wait(self.run_flow())
        j=self.active(self.bob)
        self.assertEqual(j['evidence'],[])
        def claim(app):
            try:
                self.act(j,'take',app)
                return True
            except AppError:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(claim,(self.bob,self.frank))),1)
        owner=self.active()['assignee']
        old=self.team.apps[owner]
        new=self.frank if old==self.bob else self.bob
        self.act(self.active(),'move',member=new.desk.actor)
        self.assertEqual(old.get('/api/desk')['jobs'],[])
        self.assertIn('submit',self.active(new)['actions'])

    def test_no_cross_workspace_or_self_approval(self):
        self.review()
        self.assertEqual(self.eve.get('/api/desk')['jobs'],[])
        j=self.active(self.carol)
        for private in ('preview.exe','192.0.2.10','FIN-042','run_id','case_id'):
            self.assertNotIn(private,json.dumps(j))
        self.assertNotIn('run',j)
        with self.assertRaises(AppError):
            self.act(j,'approve',self.eve)
        with self.assertRaises(AppError):
            self.bob.desk.dispatch('configure',dict(scope=self.scope,member='bob',roles=['lead'],revision=1))
        with self.assertRaises(AppError):
            self.act(j,'replace',reviewers=['alice','dave'])
        self.configure('eve',['auditor'])
        self.assertEqual(self.active(self.eve)['actions'],[])
        with self.assertRaises(AppError):
            self.act(j,'approve',self.eve)

    def test_threshold_one_of_two(self):
        self.node('approve')['config']['quorum']=1
        r=self.review()
        self.act(self.active(self.dave),'approve',self.dave)
        self.wait(r,'finished')

    def test_only_active_admin_can_create_delegations(self):
        with self.assertRaises(AppError):
            self.bob.workflows.start(self.scope,dict(book=self.book,sample='timing',interactive=True),draft=True)
        with self.assertRaises(AppError):
            self.app.desk.validate(dict(self.book,nodes=[dict(self.node('approve'),config={'reviewers':['alice','dave'],'independent':True})]))
