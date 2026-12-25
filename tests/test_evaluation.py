"""Deterministic quality checks, append-only replay and blind comparison boundaries."""
import json
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.analysts import finding, gap
from tracelens.benchmarks import BUILTINS, validate
from tracelens.comparison import parse_answers
from tracelens.demo import DEMO_SOURCE
from tracelens.mcp_tools import EVALUATION_TOOLS, TOOLS, WRITES, ToolCall
from tracelens.quality import measure, WEIGHTS
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError


def ticket(p):
    return dict(consent=True,ticket=p['ticket'],digest=p['digest'])


def answer(usage=True):
    content={'claims':[dict(code='connection',status='supported',conclusion='local example',
                            support=['E001'],against=[])]}
    result={'choices':[dict(message={'content':json.dumps(content)},finish_reason='stop')]}
    if usage:
        result['usage']=dict(prompt_tokens=100,completion_tokens=20)
    return result


class QualityTests(unittest.TestCase):
    def test_all_cases_have_explicit_valid_expectations(self):
        self.assertEqual(len(BUILTINS),12)
        for item in BUILTINS.values():
            self.assertTrue(validate(item['evidence'],item['expected'],item['forbidden']))
            self.assertTrue(item['forbidden'])
            report=measure(dict(evidence=item['evidence'],findings=item['expected']),item)
            self.assertEqual(report['score'],100)

    def test_unlabelled_is_never_claimed_as_accurate(self):
        q=measure({'findings':[finding('connection','supported','observed',['N1'])],'evidence':{'N1':{}}})
        self.assertIsNone(q['fact_rate'])
        self.assertEqual(q['weight'],25)
        self.assertEqual(sum(WEIGHTS.values()),100)
        self.assertIsNone(measure({'findings':[],'evidence':{}})['score'])

    def test_existing_citation_does_not_excuse_wrong_claim(self):
        case=BUILTINS['timing']
        q=measure({'evidence':case['evidence'],'findings':[finding('safe','supported','always safe',['D002'])]},case)
        self.assertEqual(q['citation_rate'],100)
        self.assertEqual(q['forbidden'],1)
        self.assertEqual(q['unsupported'],1)
        self.assertEqual(q['fact_rate'],0)
        self.assertLess(q['score'],30)
        self.assertTrue(q['reasons'])

    def test_conflict_requires_both_sides(self):
        case=BUILTINS['dispute']
        f=finding('intel_conflict','conflicted','conflict',['I002'],['I001'])
        q=measure({'evidence':case['evidence'],'findings':[f]},case)
        self.assertEqual(next(x for x in q['checks'] if x['id']=='conflict')['score'],0)

    def test_retries_missing_coverage_and_failures_are_visible(self):
        q=measure({'findings':[gap('coverage','missing','verify')],'evidence':{},
                   'coverage':{'partial':True},'budget':2,'used':2,
                   'steps':[dict(target='a',case_id='id'),dict(target='a',error=True)]})
        self.assertEqual({c['id']:c['score'] for c in q['checks'] if c['total']},
                         {'efficiency':50,'uncertainty':100})

    def test_malformed_model_results_rejected(self):
        base=json.loads(answer()['choices'][0]['message']['content'])['claims'][0]
        for extra in [dict(code='invalid'),dict(support=['N2']),dict(against=['E001']),
                      dict(status='conflicted'),dict(support=[]),dict(secret=True)]:
            with self.assertRaises(ValueError):
                parse_answers(json.dumps({'claims':[dict(base,**extra)]}),{'E001'})


class EvaluationTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=temp.name
        self.app=Application(Storage(self.root))
        self.app.post('/api/mode',{'mode':'demo'})
        self.app.telemetry.exercise()
        now=self.app.demo_anchor
        case=self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=now-86400,time_to=now))
        self.args=dict(case_id=case['id'],snapshot_id=case['snapshots'][0]['id'],mode='deep')

    def api(self,action,**opts):
        return self.app.post('/api/evaluation/'+action,dict({'scope':self.app.intel.scope()},**opts))

    def run_case(self):
        r=self.app.post('/api/collab/start',self.args)
        for _ in range(500):
            time.sleep(.015)
            r=self.app.get('/api/collab/'+r['id'])
            if r['status']!='running':
                self.assertEqual(r['status'],'finished')
                return r
        self.fail('investigation did not complete')

    def test_timeline_reproduces_exact_frame_without_io(self):
        r=self.run_case()
        with patch('tracelens.adviser.request_json') as model,patch.object(self.app,'pivot') as query:
            info=self.api('review',run_id=r['id'])
            events=info['timeline']['items']
            self.assertFalse(info['timeline']['legacy'])
            self.assertEqual(events[0]['phase'],'start')
            self.assertEqual(events[-1]['phase'],'final')
            self.assertEqual(sum(e['phase']=='reviewed' for e in events),2)
            self.assertGreater(len(events),12)
            for i,e in enumerate(events,1):
                frame=self.api('step',run_id=r['id'],seq=i)
                self.assertEqual(len(frame['evidence']),e['count'])
                if i==1:
                    self.assertFalse(frame['findings'] or frame['evidence'])
                for f in frame['findings']:
                    self.assertTrue(set(f['support']+f['against'])<=frame['evidence'].keys())
            self.assertEqual(frame['evidence'],r['evidence'])
            self.assertEqual(frame['quality'],r['quality'])
            self.assertTrue(any(f['code']=='before_block' for f in frame['findings']))
            model.assert_not_called()
            query.assert_not_called()
        reopened=Application(Storage(self.root))
        self.assertEqual(reopened.evaluation.evaluate(DEMO_SOURCE,r)['score'],r['quality']['score'])

    def test_out_of_scope_cannot_read_replay_or_comparison(self):
        run=self.run_case()
        self.app.post('/api/mode',{'mode':'live'})
        for action in ('review','step'):
            self.assertRaises(AppError,self.api,action,run_id=run['id'],seq=1)
        self.assertFalse(self.app.get('/api/evaluation')['runs'])
        self.assertFalse(self.api('trends')['daily'])

    def test_retry_preserves_failure_and_old_evidence(self):
        with patch.object(self.app,'pivot',side_effect=AppError('private-error')):
            r=self.app.post('/api/collab/start',self.args)
            for _ in range(500):
                r=self.app.collab.get(DEMO_SOURCE,r['id'])
                if r['status']!='running':
                    break
                time.sleep(.015)
        self.assertEqual(r['status'],'partial')
        t=self.api('review',run_id=r['id'])['timeline']['items']
        self.assertIn('failed_query',[e['phase'] for e in t])
        self.app.post('/api/collab/retry',dict(run_id=r['id'],role='pivot'))
        for _ in range(500):
            r=self.app.collab.get(DEMO_SOURCE,r['id'])
            if r['status']!='running':
                break
            time.sleep(.015)
        self.assertEqual(r['status'],'finished')
        before=self.api('step',run_id=r['id'],seq=t[-1]['seq'])
        self.assertEqual(before['status'],'partial')
        self.assertNotIn('private-error',json.dumps(before))
        self.assertTrue(before['steps'][0]['error'])
        after=self.api('review',run_id=r['id'])['timeline']['items']
        self.assertIn('retry',[e['phase'] for e in after])
        self.assertGreater(len(after),len(t))

    def test_legacy_shows_only_logs_then_snapshot(self):
        r=self.run_case()
        with self.app.storage.connect() as db:
            db.execute('DELETE FROM replay_events')
            db.execute('DELETE FROM evaluation_scores')
        plan=self.api('review',run_id=r['id'])['timeline']
        self.assertTrue(plan['legacy'])
        self.assertEqual(self.api('step',run_id=r['id'],seq=1)['evidence'],{})
        self.assertEqual(self.api('step',run_id=r['id'],seq=len(plan['items']))['evidence'],r['evidence'])
        for n in (0,-1,True,len(plan['items'])+1):
            self.assertRaises(AppError,self.api,'step',run_id=r['id'],seq=n)

    def test_case_approval_requires_citations_and_snapshot(self):
        r=self.run_case()
        q=self.api('review',run_id=r['id'])['quality']
        f=next(f for f in r['findings'] if f['code']=='before_block')
        data=dict(confirm=True,signature=q['signature_id'],run_id=r['id'],title='Training review',scenario='Checked',
                  expected=[{k:f[k] for k in ('status','code','support','against')}],refs=f['support'],forbidden=['safe'])
        for changes in [dict(confirm=False),dict(signature='stale'),dict(forbidden=['before_block']),dict(refs=['missing'])]:
            self.assertRaises(AppError,self.api,'curate',**dict(data,**changes))
        item=self.api('curate',**data)
        self.assertEqual(len(item['evidence']),3)
        self.assertEqual(self.api('review',run_id=r['id'])['quality']['basis'],'labelled')
        self.assertEqual(len(self.app.get('/api/evaluation')['cases']),13)
        self.app.post('/api/mode',{'mode':'live'})
        self.assertRaises(AppError,self.api,'case',case_id=item['id'])
        self.assertRaises(AppError,self.api,'review',run_id=r['id'])

    def test_team_and_role_comparisons_are_paired_and_blind(self):
        for kind,ids in [('team',['standard','triage']),('role',['network','dns'])]:
            c=self.api('compare',kind=kind,variants=ids,cases=['timing','shared'],repeat=2)
            self.assertEqual(len(c['trials']),8)
            self.assertNotIn('parameters',c)
            self.assertNotIn('id',c['results'][0])
            self.assertNotIn('quality',c['trials'][0])
            args=dict(comparison_id=c['id'],trial=c['trials'][0]['id'],decision='adopt',note='checked')
            self.api('vote',**args)
            result=self.api('reveal',comparison_id=c['id'])
            self.assertTrue(result['complete'])
            self.assertEqual({v['id'] for v in result['results']},set(ids))
            self.assertEqual(sum(x['reviewed'] for x in result['results']),1)
            self.assertRaises(AppError,self.api,'vote',**args)
            self.assertIsNone(result['results'][0]['tokens'])

    def test_bad_variants_and_cross_scope(self):
        for args in [dict(variants=['dns','dns']),dict(variants=['reviewer','dns']),dict(repeat=4),
                     dict(cases=['timing','timing']),dict(scope='wrong')]:
            data=dict(kind='role',variants=['network','dns'],cases=['timing'])
            self.assertRaises(AppError,self.api,'compare',**dict(data,**args))
        c=self.api('compare',kind='team',variants=['standard','triage'],cases=['timing'])
        self.app.post('/api/mode',{'mode':'live'})
        self.assertRaises(AppError,self.api,'comparison',comparison_id=c['id'])

    def models(self):
        self.app.post('/api/mode',{'mode':'live'})
        return [self.app.models.save(dict(url='https://model.example.com/'+k,name=k,model='test-'+k,
                                          secret='fixture-only-'+k))['id'] for k in ('one','two')]

    def test_model_same_input_each_request_requires_approval(self):
        keys=self.models()
        with patch('tracelens.adviser.request_json',return_value=answer()) as req:
            c=self.api('compare',kind='model',role='network',variants=keys,cases=['outbound'],
                       rates={k:[1,2] for k in keys})
            req.assert_not_called()
            for t in c['trials']:
                data=dict(comparison_id=c['id'],trial=t['id'])
                self.assertRaises(AppError,self.api,'execute',**data)
                p=self.api('preview',**data)
                self.assertNotIn('fixture-only',json.dumps(p))
                self.assertNotIn('192.0.2.10',json.dumps(p))
                self.assertNotIn('expected',json.dumps(p['packet']))
                self.api('execute',**data,approval=ticket(p))
                self.assertRaises(AppError,self.api,'execute',**data,approval=ticket(p))
            self.assertEqual(req.call_count,2)
            self.assertEqual(req.call_args_list[0].args[1]['messages'],req.call_args_list[1].args[1]['messages'])
            result=self.api('reveal',comparison_id=c['id'])
            self.assertEqual(result['results'][0]['cost'],.00014)
            self.assertEqual(result['results'][1]['tokens'],120)

    def test_prompt_comparison_same_model_and_different_instructions(self):
        key=self.models()[0]
        self.app.profiles.save('roles',dict(id='network',rev=1,model=key,prompt='Inspect evidence direction'))
        c=self.api('compare',kind='prompt',role='network',variants=['1','2'],cases=['outbound'])
        previews=[self.api('preview',comparison_id=c['id'],trial=t['id']) for t in c['trials']]
        self.assertEqual(previews[0]['model'],previews[1]['model'])
        self.assertEqual(previews[0]['packet'],previews[1]['packet'])
        self.assertNotEqual(previews[0]['instructions'],previews[1]['instructions'])

    def test_demo_offline_rebinding_and_budget(self):
        args=dict(kind='model',role='network',cases=['outbound'])
        self.assertRaises(AppError,self.api,'compare',**args,variants=['a','b'])
        keys=self.models()
        self.app.sources.mode(True)
        self.assertRaises(AppError,self.api,'compare',**args,variants=keys)
        self.app.sources.mode(False)
        c=self.api('compare',**args,variants=keys)
        task=dict(comparison_id=c['id'],trial=c['trials'][0]['id'])
        preview=self.api('preview',**task)
        self.app.models.save(dict(id=preview['model_id'],rev=1,name='changed',url=preview['endpoint'],model='new'))
        with patch('tracelens.adviser.request_json') as req:
            self.assertRaises(AppError,self.api,'execute',**task,approval=ticket(preview))
            req.assert_not_called()
        self.assertRaises(AppError,self.api,'reveal',comparison_id=c['id'])
        for t in c['trials']:
            self.api('skip',comparison_id=c['id'],trial=t['id'])
        self.assertFalse(self.api('reveal',comparison_id=c['id'])['comparable'])

    def test_restricted_source_does_not_bypass_case_approval(self):
        keys=self.models()
        case=dict(BUILTINS['outbound'],policy='local')
        with patch.object(self.app.evaluation,'case',return_value=case),patch('tracelens.adviser.request_json') as send:
            with self.assertRaises(AppError):
                self.api('compare',kind='model',role='network',variants=keys,cases=['outbound'])
            case['policy']='internal'
            with self.assertRaises(AppError):
                self.api('compare',kind='model',role='network',variants=keys,cases=['outbound'])
            send.assert_not_called()

    def test_failed_response_recorded_no_raw_payload_or_ranking(self):
        keys=self.models()
        c=self.api('compare',kind='model',role='network',variants=keys,cases=['outbound'])
        with patch('tracelens.adviser.request_json',side_effect=AppError('sensitive message',502)):
            for t in c['trials']:
                d=dict(comparison_id=c['id'],trial=t['id'])
                p=self.api('preview',**d)
                last=self.api('execute',**d,approval=ticket(p))
        self.assertNotIn('sensitive message',json.dumps(last))
        r=self.api('reveal',comparison_id=c['id'])
        self.assertFalse(r['comparable'])
        self.assertEqual(r['results'][0]['failure_rate'],100)

    def test_masked_mcp_and_trends(self):
        self.assertEqual(len(TOOLS),72)
        self.assertEqual(len(EVALUATION_TOOLS),8)
        self.assertFalse(set(EVALUATION_TOOLS)&WRITES)
        r=self.run_case()
        client=ToolCall(self.app,self.app.mcp.policy(),{'id':'example','source':DEMO_SOURCE})
        results=[]
        for name in EVALUATION_TOOLS:
            args={'run_id':r['id']} if 'run_id' in TOOLS[name][1] else {}
            if name=='get_replay_step':
                args['seq']=len(self.api('review',run_id=r['id'])['timeline']['items'])
            results.append(client.run(name,args))
        for private in ('192.0.2.10','FIN-042','preview.exe','c2-demo.example.com','prompt'):
            self.assertNotIn(private,json.dumps(results))
        self.assertTrue(self.api('trends',days=7,team='standard')['daily'])
        self.assertFalse(self.api('trends',days=7,team='triage')['daily'])
        self.assertRaises(AppError,client.run,'get_investigation_score',{'run_id':r['id'],'model':'any'})
