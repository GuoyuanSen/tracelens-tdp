import copy
from contextlib import contextmanager
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.agent import Plan
from tracelens.demo import DemoClient, DEMO_SOURCE
from tracelens.investigation import analyze
from tracelens.memory_index import features, relation
from tracelens.mcp_tools import ToolCall, TOOLS
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError

NOW = int(time.time())
HOST = '192.0.2.10'
REAL = 'https://tdp.example.com'


def make_event(name, when=NOW-100, identity=None):
    e=DemoClient(NOW).dataset()[2]
    e.update(id=name,time=when)
    if identity:
        e['assets']['asset_id']=identity
    return e


def check(events):
    return analyze(HOST,NOW-86400,NOW,{'data':events,'total':len(events)})


def key(case):
    return {'case_id':case['id'],'snapshot_id':case['snapshots'][0]['id']}


class MemoryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir=Path(tmp.name)
        self.store=Storage(self.dir)
        self.app=Application(self.store,account='alice')
        self.app.post('/api/mode',{'mode':'demo'})
        self.mem=self.app.memory

    def sample(self):
        return self.app.post('/api/memory/example',{})

    def decide(self,case,**changes):
        return self.mem.decide(case['source'],{**key(case),'verdict':'incident','reason':'已核实依据',
            'scope':'财务终端','refs':['E001'],'days':10,'confirm':True,**changes})

    def test_pre_upgrade_index_all_cases_preserves_original_json(self):
        store=Storage(self.dir/'old')
        with store.connect() as db:
            for n in range(211):
                c=store.new_case(HOST,DEMO_SOURCE,check([make_event(str(n))]))
                c['snapshots'][0]['analysis'].pop('analysis_version')
                c['status']='closed'
                db.execute('INSERT INTO cases VALUES (?,?,?)',(c['id'],json.dumps(c),NOW))
            original=db.execute('SELECT document FROM cases ORDER BY rowid').fetchall()
        for _ in range(2):
            stats=Application(store).memory.overview(DEMO_SOURCE)
            self.assertEqual((stats['cases'],stats['snapshots']),(211,211))
            self.assertEqual(stats['counts'],{})
        with store.connect() as db:
            self.assertEqual(original,db.execute('SELECT document FROM cases ORDER BY rowid').fetchall())

    def test_index_updates_after_recheck_and_watch(self):
        a=self.app
        c=a.post('/api/investigate',{'ip':HOST,'time_from':NOW-86400,'time_to':NOW-5601})
        self.assertEqual(self.mem.overview(DEMO_SOURCE)['snapshots'],1)
        a.post('/api/cases/'+c['id']+'/recheck',{'time_from':NOW-5600,'time_to':NOW})
        self.assertEqual(self.mem.overview(DEMO_SOURCE)['snapshots'],2)
        task=a.watch.exercise()
        self.assertEqual(len(a.watch.history(task['id'])),1)
        self.assertEqual(self.mem.search(DEMO_SOURCE,{'kind':'watch'})['total'],1)

    def test_search_filters_and_optional_full_text_fallback(self):
        self.sample()
        for flag in [self.mem.fts,False]:
            self.mem.fts=flag
            self.assertEqual(self.mem.search(DEMO_SOURCE,{'q':'远控','verdict':'incident'})['total'],1)
            self.assertEqual(self.mem.search(DEMO_SOURCE,{'q':'授权','verdict':'authorized'})['total'],1)
            self.assertEqual(self.mem.search(DEMO_SOURCE,{'q':'c2-demo.example.com'})['total'],3)
            self.mem.search(DEMO_SOURCE,{'q':'" OR * NOT -'})
        self.assertEqual(self.mem.overview(DEMO_SOURCE)['counts']['incident'],1)

    def test_similar_compare_and_asset_identity(self):
        def feat(identity):
            return {'target':HOST,'features':features(check([make_event('id',identity=identity)]))}
        self.assertEqual(relation(feat('host-a'),feat('host-a'))['score'],100)
        self.assertEqual(relation(feat(None),feat(None))['score'],80)
        self.assertEqual(relation(feat('host-a'),feat('host-b'))['identity'],'conflict')
        c=self.store.create(HOST,DEMO_SOURCE,check([make_event('old',identity='host-a')]))
        self.decide(c)
        new=self.store.create(HOST,DEMO_SOURCE,check([make_event('new',NOW-10,'host-b')]))
        ctx=self.mem.context(DEMO_SOURCE,key(new))
        self.assertFalse(ctx['signals'])
        self.assertIn('标识不同',ctx['warnings'][0])
        self.assertEqual(len(self.mem.entity(DEMO_SOURCE,HOST)['identities']),2)

    def test_history_ranking_and_repeated_evidence(self):
        ids=self.sample()
        ctx=self.mem.context(DEMO_SOURCE,ids['right'])
        self.assertEqual(ctx['knowledge'][0]['id'],ids['knowledge_id'])
        self.assertTrue(ctx['signals'][0]['possible_repeat'])
        self.assertNotIn('存在不同的人工结论',''.join(ctx['warnings']))
        case=self.store.get(ids['right']['case_id'])
        plan=Plan(case,case['snapshots'][0],{},self.mem)
        self.assertIn(ids['left']['snapshot_id'],plan.run['pending'][0]['memory_matches'])
        prior=self.store.get(ids['left']['case_id'])['snapshots'][0]
        duplicate=self.store.create(HOST,DEMO_SOURCE,copy.deepcopy(prior['analysis']))
        self.assertFalse(any(s['possible_repeat'] for s in self.mem.context(DEMO_SOURCE,key(duplicate))['signals']))
        self.assertIn('知识 '+ids['knowledge_id'],self.app.get('/api/cases/'+case['id']+'/export')['markdown'])

    def test_equal_scoring_unreviewed_copies_cannot_bury_a_current_judgment(self):
        original=self.store.create(HOST,DEMO_SOURCE,check([make_event('original')]))
        self.decide(original)
        for n in range(25):
            self.store.create(HOST,DEMO_SOURCE,check([make_event(str(n),NOW-50)]))
        latest=self.store.create(HOST,DEMO_SOURCE,check([make_event('latest',NOW-1)]))
        matches=self.mem.context(DEMO_SOURCE,key(latest))['similar']
        self.assertEqual(len(matches),10)
        self.assertEqual(matches[0]['snapshot_id'],key(original)['snapshot_id'])
        self.assertEqual(matches[0]['score'],matches[1]['score'])

    def test_recall_reads_cited_evidence_in_the_same_transaction(self):
        ids=self.sample()
        connect=self.store.connect
        reading=False

        @contextmanager
        def one_reader():
            nonlocal reading
            # A second reader can block behind a pending MCP token commit while the first
            # reader prevents that same commit from finishing in rollback-journal mode.
            self.assertFalse(reading, 'Nested connection inside the memory read transaction')
            reading=True
            try:
                with connect() as db:
                    yield db
            finally:
                reading=False

        with patch.object(self.store,'connect',one_reader):
            result=self.mem.context(DEMO_SOURCE,ids['right'])
            self.assertTrue(result['signals'][0]['possible_repeat'])

    def test_watch_detects_later_confirmed_behavior(self):
        self.app.demo_anchor=NOW
        baseline=self.store.create(HOST,DEMO_SOURCE,check([make_event('past',NOW-6400)]))
        self.decide(baseline)
        task=self.app.watch.exercise()
        run=self.app.watch.history(task['id'])[0]
        self.assertTrue(run['history_hits'])
        self.assertTrue(run['attention'])
        self.assertEqual(run['history_hits'][0]['snapshot_id'],key(baseline)['snapshot_id'])

    def test_references_and_explicit_actor(self):
        c=self.store.create(HOST,DEMO_SOURCE,check([make_event('a')]))
        for invalid in [{'refs':['E999']},{'refs':[]},{'confirm':False},{'days':0},{'scope':''}]:
            with self.assertRaises(AppError):
                self.decide(c,**invalid)
        d=self.decide(c,actor='other')
        self.assertEqual(d['actor'],'alice')
        with self.assertRaises(AppError):
            self.decide(c)
        with self.assertRaises(AppError):
            self.mem.context(REAL,key(c))

    def test_superseded_expired_and_inactive_knowledge(self):
        ids=self.sample()
        c=self.store.get(ids['left']['case_id'])
        d=self.mem.context(DEMO_SOURCE,key(c))['decision']
        updated=self.decide(c,previous_id=d['id'],verdict='false_positive')
        self.assertEqual(self.mem.entries(DEMO_SOURCE,status='superseded')[0]['id'],ids['knowledge_id'])
        self.assertFalse(self.mem.context(DEMO_SOURCE,ids['right'])['knowledge'])
        self.assertFalse(self.mem.context(DEMO_SOURCE,ids['right'])['signals'])
        with patch('time.time',return_value=updated['expires']+1):
            self.assertFalse(self.mem.context(DEMO_SOURCE,key(c))['decision']['active'])
            self.assertFalse(self.mem.entries(DEMO_SOURCE,approved_only=True))

    def test_revision_conflicts_approval_edit_rejection_and_retire(self):
        ids=self.sample()
        entry=self.mem.entries(DEMO_SOURCE,status='pending')[0]
        body={'id':entry['id'],'revision':entry['revision'],'action':'approved','confirm':True}
        approved=self.mem.review(DEMO_SOURCE,body)
        with self.assertRaises(AppError):
            self.mem.review(DEMO_SOURCE,body)
        edited=self.mem.save(DEMO_SOURCE,{**approved,'content':'编辑','days':1})
        self.assertEqual(edited['state'],'pending')
        rejected=self.mem.review(DEMO_SOURCE,{**body,'revision':edited['revision'],'action':'rejected'})
        self.assertEqual(rejected['state'],'rejected')
        self.mem.review(DEMO_SOURCE,{'id':ids['knowledge_id'],'action':'retired','revision':2,'confirm':True})
        self.assertFalse(self.mem.entries(DEMO_SOURCE,approved_only=True))

    def test_extract_validated_claims_local_only(self):
        ids=self.sample()
        cid=ids['left']['case_id']
        with self.assertRaises(AppError):
            self.mem.draft(DEMO_SOURCE,{**ids['left'],'ai':True})
        def ai(case):
            case['snapshots'][0]['ai']={'structure_valid':True,'claims':[
                {'conclusion':'测试建议','gaps':['进程'],'next_steps':['核实'],'support':['E003'],'against':[]}]}
        self.store.mutate(cid,ai)
        with patch('tracelens.ai.request_json') as remote:
            draft=self.mem.draft(DEMO_SOURCE,{**ids['left'],'ai':True})
            saved=self.mem.save(DEMO_SOURCE,{**draft,'days':7})
            self.assertIn('测试建议',saved['content'])
            self.assertEqual((saved['origin'],saved['state']),('ai','pending'))
            remote.assert_not_called()

    def test_ai_preview_change_requires_new_consent(self):
        case=self.store.create(HOST,REAL,check([make_event('a')]))
        self.app.post('/api/config',{'mode':'live','tdp_url':REAL,'ai_url':'https://model.example.com'})
        path='/api/cases/'+case['id']
        self.assertNotIn('history',self.app.get(path+'/ai-preview')['packet'])
        preview=self.app.get(path+'/ai-memory-preview')
        self.assertIn('history',preview['packet'])
        with patch('tracelens.server.generate') as send:
            with self.assertRaises(AppError):
                self.app.post(path+'/ai',{'snapshot_id':preview['snapshot_id'],'endpoint':preview['endpoint'],
                                           'consent':True,'history':{'fake':True}})
            send.assert_not_called()

    def test_mcp_projection_source_and_review_boundaries(self):
        self.assertEqual(len(TOOLS),90)
        c=self.store.create(HOST,REAL,check([make_event('a')]))
        self.decide(c)
        entry=self.mem.save(REAL,{**self.mem.draft(REAL,key(c)),'days':2,
                                  'content':'内部备注','shared_summary':'公开核查建议'})
        policy=self.app.mcp.policy()
        token={'id':'tester','digest':'isolated','expires':NOW+600,'source':REAL}
        call=ToolCall(self.app,policy,token)
        lookup={'knowledge_id':entry['id']}
        with self.assertRaises(AppError):
            call.run('get_knowledge',lookup)
        review={'id':entry['id'],'revision':1,'action':'approved','confirm':True}
        with self.assertRaises(AppError):
            self.mem.review(REAL,review)
        self.mem.review(REAL,{**review,'share_confirm':True})
        data=call.run('get_knowledge',lookup)
        self.assertNotIn('reviewed_summary',data)
        self.assertNotIn(HOST,json.dumps(data))
        self.assertNotIn('内部备注',json.dumps(data,ensure_ascii=False))
        self.assertEqual(ToolCall(self.app,{**policy,'mask':False},token).run('get_knowledge',lookup)['reviewed_summary'],
                         '公开核查建议')
        self.assertEqual(call.run('get_incident_history',{'target':HOST})['cases'],1)
        self.assertFalse(self.mem.entries(DEMO_SOURCE))
        self.assertEqual(self.mem.overview(DEMO_SOURCE)['cases'],0)
        alt=Application(Storage(self.dir/'other'),account='bob')
        self.assertEqual(alt.memory.overview(REAL)['cases'],0)
