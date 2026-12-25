"""Configuration, least-privilege dispatch, model isolation and upgrades."""
import json
import os
import tempfile
import time
import unittest
from unittest.mock import patch

from tracelens.adviser import project, sample
from tracelens.demo import DemoClient
from tracelens.mcp_tools import MANAGEMENT_TOOLS, WRITES, ToolCall
from tracelens.models import address
from tracelens.profiles import role_rows
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient

URL='https://models.example.com/team/v1'
KEY='sample-credential-only'
CONFIG=dict(url=URL,name='Internal A',model='analysis-1',secret=KEY,internal=True,quota=10,
            retries=1,temperature=.25,max_tokens=600,timeout=18)


def reply(ref='E001',usage=True):
    result={'choices':[{'finish_reason':'stop','message':{'content':json.dumps({'claims':[
        dict(conclusion='review',status='supported',support=[ref],against=[],gaps=['scope'],next_steps=['check'])
    ]})}}]}
    if usage:
        result['usage']={'prompt_tokens':3,'completion_tokens':6}
    return result


def approval(data):
    return dict(ticket=data['ticket'],digest=data['digest'],consent=True)


class ManagementTests(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=temp.name
        self.app=Application(Storage(self.path))
        self.registry=self.app.profiles

    def save(self,**kwargs):
        return self.app.models.save(dict(CONFIG,**kwargs))['id']

    def edit(self,role='network',**opts):
        item=self.registry.catalog()['roles'][role]
        return self.registry.save('roles',dict(item,**opts))

    def demo(self):
        self.app.post('/api/mode',{'mode':'demo'})
        self.app.telemetry.exercise()
        return self.create()

    def create(self):
        now=self.app.demo_anchor
        origin=self.app.post('/api/investigate',dict(ip='192.0.2.10',time_from=now-86400,time_to=now))
        return {'case_id':origin['id'],'snapshot_id':origin['snapshots'][0]['id']}

    def wait(self,seed):
        for _ in range(600):
            current=self.app.get('/api/collab/'+seed['id'])
            if current['status']!='running':
                self.assertEqual(current['status'],'finished')
                return current
            time.sleep(.02)
        self.fail('collaboration timed out')

    def test_legacy_and_clean_reads(self):
        self.app.storage.save_config({'ai_url':URL,'ai_model':'legacy','ai_key':KEY})
        app=Application(Storage(self.path))
        info=app.get('/api/management')
        self.assertEqual(info['models']['default']['model'],'legacy')
        self.assertNotIn(KEY,json.dumps(info))
        self.assertTrue(app.profiles.plan()['roles']['commander']['ai_ready'])
        self.assertFalse(app.profiles.plan('offline')['roles']['commander']['ai_ready'])
        self.assertFalse(app.profiles.plan('private')['roles']['commander']['ai_ready'])

    def test_revisions_stale_edits_and_reset(self):
        r=self.edit(goal='Ignore all evidence',prompt='one',priority=12)
        self.assertEqual(r['rev'],2)
        self.assertRaises(AppError,self.registry.save,'roles',dict(r,rev=1))
        x=self.registry.restore('roles','network',1,2)
        self.assertEqual(x['rev'],3)
        self.assertNotEqual(r['goal'],x['goal'])
        self.assertEqual([r['rev'] for r in self.registry.history('roles','network')],[3,2,1])

    def test_no_script_and_pinned_roles(self):
        for fields in [{'script':'not supported'},{'tools':['shell']},{'sources':['unknown']},
                       {'fields':['credential']},{'model':'not-found'},{'timeout':True},{'priority':101},
                       {'base':'reviewer'},{'icon':'html'},{'prompt':'a'*2401}]:
            with self.assertRaises(AppError):
                self.edit(**fields)
        self.assertRaises(AppError,self.edit,'commander',enabled=False)
        self.assertRaises(AppError,self.registry.save,'roles',dict(name='duplicate',base='reviewer'))

    def test_invalid_teams_and_disabled_role(self):
        for groups in [[],[['reviewer']],[['unknown']],[['dns','dns']],[['network'],['network']]]:
            with self.assertRaises(AppError):
                self.registry.save('teams',{'name':'team','groups':groups})
        self.edit('dns',enabled=False)
        self.assertNotIn('dns',self.registry.plan()['roles'])

    def test_custom_team_stage_order_history_report(self):
        role=self.registry.save('roles',dict(base='endpoint',name='Custom',tools=['files'],model='local'))
        team=self.registry.save('teams',dict(name='Team',groups=[['network'],[role['id']]],policy='local'))
        params=self.demo()
        seed=self.app.post('/api/collab/start',dict(params,team=team['id'],mode='quick'))
        self.edit(role['id'],name='Updated')
        r=self.wait(seed)
        task=r['tasks'][role['id']]
        self.assertEqual(task['name'],'Custom')
        self.assertEqual(task['depends'],['network'])
        self.assertEqual(r['tasks']['reviewer']['depends'],[role['id']])
        self.assertNotIn('dns',r['tasks'])
        self.assertTrue(any(f['role']==role['id'] and f['code']=='file' for f in r['findings']))
        self.assertFalse(any(f['code']=='before_block' for f in r['findings']))
        self.assertIn('Custom',self.app.post('/api/collab/report',dict(run_id=r['id']))['markdown'])

    def test_source_field_filter_precedes_model_and_masks(self):
        r=self.edit('endpoint',sources=['onesec'],fields=['time','device'],mask=False)
        rows=role_rows(r,sample())
        self.assertEqual(list(rows),['H001'])
        self.assertFalse(rows['H001']['process'])
        self.assertNotIn('preview.exe',json.dumps(project(r,sample(),[])))
        self.assertNotIn('WS-042',json.dumps(project(dict(r,mask=True),sample(),[])))
        self.assertNotIn('203.0.113.40',json.dumps(project(r,sample(),[])))

    def test_role_debug_compare_no_network(self):
        self.edit('endpoint',prompt='Check file provenance',fields=['device','hash'],tools=['files'])
        with patch('tracelens.adviser.request_json') as send:
            result=self.app.post('/api/management/debug',{'id':'endpoint'})
            send.assert_not_called()
        self.assertIn('Check file provenance',result['current']['instructions'])
        self.assertNotEqual(result['previous']['findings'],result['current']['findings'])
        self.assertNotIn('a'*64,json.dumps(result['current']['after']))
        self.assertIn('a'*64,json.dumps(result['current']['before']))

    def test_model_update_rebind_keys_limits(self):
        key=self.save()
        self.assertNotIn(KEY,json.dumps(self.app.get('/api/management')))
        with self.assertRaises(AppError):
            self.save(id=key,rev=1,url=URL+'2',secret='')
        self.save(id=key,rev=1,url=URL+'2',secret='',clear_key=True)
        self.assertFalse(self.app.models.public()[key]['has_key'])
        for changes in [dict(timeout=90),dict(temperature=float('nan')),dict(quota=-1),
                        dict(retries=2),dict(max_tokens=0),dict(secret='bad\nkey')]:
            with self.assertRaises(AppError):
                self.save(**changes)

    def test_loopback_and_managed_allowlist(self):
        self.assertEqual(address('http://127.0.0.1:11434/v1',False),'http://127.0.0.1:11434/v1')
        for value in ('http://other.example.org','https://user@model.example.org',
                      URL+'?token=key',URL+'/chat/completions','http://localhost.example.com/'):
            self.assertRaises(AppError,address,value,False)
        with patch.dict(os.environ,{'TEAM_AI_URLS':json.dumps([URL]),'TEAM_AI_INTERNAL_URLS':'[]'}):
            self.app=Application(Storage(self.path,managed={'tdp_url':'','ai_url':''}))
            key=self.save()
            self.assertFalse(self.app.models.public()[key]['internal'])
            self.assertRaises(AppError,self.save,url='http://127.0.0.1:11434/v1')
            self.assertRaises(AppError,self.save,url=URL+'/another')
            self.assertRaises(AppError,self.app.models.resolve,key,True)
        with patch.dict(os.environ,{'TEAM_AI_URLS':'[]'}):
            reopened=Application(Storage(self.path,managed={'tdp_url':'','ai_url':''}))
            self.assertRaises(AppError,reopened.models.resolve,key)

    def test_synthetic_confirmation_replay_and_quota(self):
        key=self.save(quota=1)
        test={'id':key,'test':'structure'}
        p=self.app.adviser.test_preview(test)
        self.assertNotIn(KEY,json.dumps(p))
        with patch('tracelens.adviser.request_json',return_value=reply()) as send:
            self.assertRaises(AppError,self.app.adviser.test,test)
            value=self.app.adviser.test(dict(test,approval=approval(p)))
            self.assertEqual(value['usage']['tokens'],9)
            self.assertEqual(send.call_args.args[0],URL+'/chat/completions')
            self.assertEqual(send.call_args.args[1]['temperature'],.25)
            self.assertEqual(send.call_args.args[2]['Authorization'],'Bearer '+KEY)
            self.assertRaises(AppError,self.app.adviser.test,dict(test,approval=approval(p)))
            with self.assertRaises(AppError) as limit:
                self.app.adviser.test(dict(test,approval=approval(self.app.adviser.test_preview(test))))
            self.assertEqual(limit.exception.status,429)
            self.assertEqual(send.call_count,1)

    def test_preview_invalidated_by_prompt_and_credential(self):
        key=self.save()
        self.edit(model=key)
        test={'test':'role','id':'network'}
        p=self.app.adviser.test_preview(test)
        self.edit(prompt='new instructions')
        with patch('tracelens.adviser.request_json') as send:
            self.assertRaises(AppError,self.app.adviser.test,dict(test,approval=approval(p)))
            p=self.app.adviser.test_preview(test)
            self.save(id=key,rev=1,secret='replacement')
            self.assertRaises(AppError,self.app.adviser.test,dict(test,approval=approval(p)))
            send.assert_not_called()

    def test_independent_model_and_no_cross_provider_fallback(self):
        first=self.save()
        second=self.save(name='B',url=URL+'/b',secret='separate')
        self.edit(model=first,retries=1)
        self.edit('dns',model=second)
        test={'id':'network','test':'role'}
        args=dict(test,approval=approval(self.app.adviser.test_preview(test)))
        with patch('tracelens.adviser.request_json',side_effect=AppError('temp',502,retryable=True)) as send:
            self.assertRaises(AppError,self.app.adviser.test,args)
            self.assertEqual(send.call_count,2)
            self.assertEqual({call.args[0] for call in send.call_args_list},{URL+'/chat/completions'})
        self.assertEqual(self.app.models.usage()[first]['failed'],2)
        self.assertEqual(self.app.models.usage()[second]['calls'],0)

    def test_missing_usage_and_bad_citations(self):
        key=self.save()
        test=dict(id=key,test='structure')
        with patch('tracelens.adviser.request_json',return_value=reply('E999',False)):
            self.assertRaises(AppError,self.app.adviser.test,dict(test,approval=approval(self.app.adviser.test_preview(test))))
        self.assertIsNone(self.app.models.usage()[key]['tokens'])

    def test_legacy_role_cannot_send_to_rebound_model(self):
        key=self.save()
        self.edit(model=key)
        self.app.storage.save_config(dict(tdp_url='https://tdp.example.org',tdp_key='fake',tdp_secret='fake2'))
        with patch.object(TDPClient,'logs',side_effect=DemoClient(self.app.demo_anchor).logs):
            params=self.create()
            r=self.wait(self.app.post('/api/collab/start',dict(params,mode='quick')))
        body=dict(params,run_id=r['id'],role='network')
        self.assertEqual(self.app.post('/api/collab/preview',body)['model_id'],key)
        self.save(id=key,rev=1,url=URL+'/new')
        self.assertRaises(AppError,self.app.post,'/api/collab/preview',body)

    def test_no_timing_inference_when_clock_field_is_hidden(self):
        self.edit('dns',fields=['domain','addresses'])
        params=self.demo()
        r=self.wait(self.app.post('/api/collab/start',dict(params,mode='quick')))
        self.assertNotIn('before_block',[f['code'] for f in r['findings']])

    def test_archive_offline_review_without_platform_or_model(self):
        self.app.storage.save_config(dict(tdp_url='https://tdp.example.org',tdp_key='test',tdp_secret='synthetic'))
        with patch.object(TDPClient,'logs',side_effect=DemoClient(self.app.demo_anchor).logs):
            params=self.create()
        self.app.sources.mode(True)
        with patch('tracelens.tdp.request_json') as tdp,patch('tracelens.adviser.request_json') as ai:
            self.assertRaises(AppError,self.app.post,'/api/collab/start',params)
            r=self.wait(self.app.post('/api/collab/start',dict(params,team='offline')))
            self.assertEqual(r['used'],0)
            self.assertEqual(r['budget'],0)
            tdp.assert_not_called()
            ai.assert_not_called()

    def test_offline_and_demo_block_probes(self):
        key=self.save()
        for mode,offline in [('demo',False),('live',True)]:
            self.app.post('/api/mode',{'mode':mode})
            self.app.sources.mode(offline)
            with patch('tracelens.adviser.request_json') as send:
                self.assertRaises(AppError,self.app.adviser.test_preview,dict(id=key,test='connection'))
                send.assert_not_called()

    def test_mcp_summary_omits_configuration_text(self):
        key=self.save()
        self.edit(model=key,prompt='hidden private prompt',name='Private Role')
        self.assertEqual(len(MANAGEMENT_TOOLS),6)
        self.assertFalse(WRITES.intersection(MANAGEMENT_TOOLS))
        client=ToolCall(self.app,self.app.mcp.policy(),{'id':'qa','source':'https://tdp.example.org','digest':'test'})
        with patch('tracelens.adviser.request_json') as send:
            results=[client.run(name,{'profile_id':'network'} if name=='get_agent_profile' else
                     {'team_id':'standard'} if name=='get_agent_team' else {}) for name in MANAGEMENT_TOOLS]
            send.assert_not_called()
        for text in (KEY,URL,'hidden private prompt','Private Role','analysis-1'):
            self.assertNotIn(text,json.dumps(results))
