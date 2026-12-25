import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens.agent import Plan
from tracelens.demo import DemoClient, DEMO_SOURCE
from tracelens.indicators import DAY, normalize, public_indicator, parse_import, threatbook
from tracelens.intelligence import EXAMPLE, OFFLINE
from tracelens.mcp_tools import TOOLS, ToolCall
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient
from tracelens.team import Team

NOW=int(time.time())
FIRST='https://primary.example.com'
SECOND='https://branch.example.com'
KEY='test-only-key-value'


class RecordTests(unittest.TestCase):
    def test_normalize_and_keep_private_targets_local(self):
        self.assertEqual(normalize('::ffff:192.0.2.1'),('192.0.2.1','ip'))
        self.assertEqual(normalize('Example.COM.'),('example.com','domain'))
        self.assertEqual(normalize('B'*40),('b'*40,'sha1'))
        self.assertEqual(normalize('a'*32)[1],'md5')
        for invalid in ('foo','http://a.example','fe80::1%en0','not a domain','*','abc/def.org'):
            with self.assertRaises(AppError):
                normalize(invalid)
        for target in ['10.0.0.1','::1','fd00::9','169.254.1.3','100.64.0.8','224.0.0.1','192.0.2.1',
                       'example.org','sample.internal','test.local','host.lan','::ffff:10.1.1.1']:
            self.assertFalse(public_indicator(*normalize(target)),target)

    def test_csv_and_timestamp_bounds(self):
        record=parse_import('\ufeffindicator,source,verdict,tags,confidence\nA.EXAMPLE.,lab,clean,blue|green,0','csv',NOW)[0]
        self.assertEqual((record['tags'],record['confidence'],record['indicator']),(['blue','green'],0,'a.example'))
        for doc in [{'confidence':False},{'confidence':101},{'last_seen':NOW+300},{'first_seen':NOW,'last_seen':NOW-1},
                    {'expires_at':1},{'indicator_type':'sha256'},{'verdict':'false'},{'token':'unexpected'}]:
            with self.assertRaises(AppError):
                parse_import(json.dumps([{'indicator':'10.0.0.1','verdict':'clean',**doc}]),'json',NOW)
        with self.assertRaises(AppError):
            parse_import('indicator,indicator,verdict\na.org,b.org,clean','csv',NOW)
        with self.assertRaises(AppError):
            parse_import('a'*524289,'csv',NOW)

    @patch('tracelens.indicators.request_json')
    def test_cloud_only_uses_passive_contracts(self,request):
        for target,kind,path in [('8.8.8.8','ip','ip/query'),('public.example.cn','domain','domain/query')]:
            request.return_value={'response_code':0,'data':{target:{'judgments':['C2'],'intelligences':{'a':[
                {'expired':True,'confidence':99,'intel_types':['C2']},
                {'expired':False,'confidence':81,'intel_types':['C2']}]}}}}
            event=threatbook(target,kind,KEY,10,NOW,600)
            self.assertEqual((event['verdict'],event['confidence']),('malicious',81))
            self.assertEqual(request.call_args.args,('https://api.threatbook.cn/v3/'+path,{'resource':target,'apikey':KEY}))
            self.assertTrue(request.call_args.kwargs['form'])
        request.return_value={'response_code':0,'data':{'summary':{'threat_level':'suspicious','malware_family':'demo'}}}
        event=threatbook('d'*64,'sha256',KEY,10,NOW,600)
        self.assertEqual(event['verdict'],'suspicious')
        self.assertEqual(request.call_args.args[0],'https://api.threatbook.cn/v3/file/report')
        self.assertNotIn(KEY,json.dumps(event))
        request.return_value={'response_code':0,'data':{'8.8.8.8':{'judgments':['Gateway','CDN']}}}
        self.assertEqual(threatbook('8.8.8.8','ip',KEY,10,NOW,600)['verdict'],'unknown')
        request.return_value={'response_code':401,'verbose_msg':KEY}
        with self.assertRaises(AppError) as error:
            threatbook('8.8.8.8','ip',KEY,10,NOW,600)
        self.assertNotIn(KEY,str(error.exception))


class HubTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.app=Application(Storage(self.root))
        self.store=self.app.storage
        self.intel=self.app.intel
        self.sources=self.app.sources

    def source(self):
        self.store.save_config({'tdp_url':FIRST,'tdp_key':KEY,'tdp_secret':'first-private'})
        return self.sources.save({'url':SECOND,'name':'Branch','tdp_key':'test-second','tdp_secret':'second-private'})['id']

    def cloud(self,**changes):
        self.sources.save({'id':'threatbook','name':'ThreatBook','apikey':KEY,**changes})

    def import_rows(self,rows,confirm=True):
        return self.app.post('/api/intel/import',{'scope':self.intel.scope(),'text':json.dumps(rows),
                                                  'format':'json','confirm':confirm})

    def remote(self,target='8.8.8.8',**other):
        return self.app.post('/api/intel/query',{'indicator':target,'scope':self.intel.scope(),
            'confirmed_indicator':target,'consent':True,'connectors':['threatbook'],**other})

    def test_atomic_import_history_and_expiry(self):
        row={'indicator':EXAMPLE,'source':'Feed','verdict':'malicious','confidence':80,'last_seen':NOW-10}
        self.assertEqual(self.import_rows([row],False)['count'],1)
        with self.assertRaises(AppError):
            self.import_rows([row,{'indicator':'bad'}])
        self.assertEqual(self.intel.dashboard()['records'],0)
        self.assertEqual(self.import_rows([row,row])['duplicates'],1)
        self.assertEqual(self.import_rows([row])['added'],0)
        self.import_rows([{**row,'last_seen':NOW-5,'source':'mirror','origin':'feed','verdict':'clean'},
                          {**row,'source':'old','expires_at':NOW-3}])
        report=self.intel.lookup(OFFLINE,EXAMPLE)
        self.assertEqual((report['duplicates'],report['expired'],report['verdict']),(1,1,'clean'))
        self.assertEqual(report['history_count'],3)
        self.import_rows([{**row,'source':'other'}])
        report=self.intel.lookup(OFFLINE,EXAMPLE)
        self.assertEqual(report['verdict'],'conflict')
        self.sources.save({'id':'local','name':'local','enabled':False})
        hidden=self.intel.lookup(OFFLINE,EXAMPLE)
        self.assertFalse(hidden['active'])
        self.assertEqual(hidden['history_count'],4)

    def test_credentials_isolation_switch_reload_and_no_cross_source_lookup(self):
        second=self.source()
        self.import_rows([{'indicator':EXAMPLE,'verdict':'malicious'}])
        self.sources.select(second)
        self.assertEqual(self.store.config()['tdp_key'],'test-second')
        self.assertEqual(self.store.base_config()['tdp_secret'],'first-private')
        self.assertEqual(self.intel.scope(),SECOND)
        self.assertFalse(self.intel.lookup(SECOND,EXAMPLE)['active'])
        other=Application(Storage(self.root))
        self.assertEqual(other.watch.source(),SECOND)
        with self.assertRaises(AppError):
            self.store.save_config({'tdp_key':'overwrite'})
        with self.assertRaises(AppError):
            self.sources.save({'id':second,'url':FIRST,'name':'changed'})
        with self.assertRaises(AppError):
            self.sources.save({'name':'duplicate','url':SECOND,'tdp_key':'x','tdp_secret':'y'})
        self.sources.select('primary')
        self.cloud()
        public=json.dumps([self.sources.public(),self.store.public_config()])
        for string in [KEY,'first-private','second-private','test-second']:
            self.assertNotIn(string,public)
        self.assertEqual(self.store.config()['tdp_secret'],'first-private')

    @patch('tracelens.indicators.request_json')
    def test_consent_demo_offline_and_internal_boundaries(self,request):
        self.cloud()
        for target in ['192.168.1.1','192.0.2.1','10.0.0.1','example.com','::1','server.internal']:
            with self.assertRaises(AppError):
                self.remote(target)
        for invalid in [{'consent':False},{'scope':'wrong'},{'confirmed_indicator':'wrong'}]:
            with self.assertRaises(AppError):
                self.remote(**invalid)
        self.sources.mode(True)
        with self.assertRaises(AppError):
            self.remote()
        self.sources.mode(False)
        self.app.post('/api/mode',{'mode':'demo'})
        with self.assertRaises(AppError):
            self.remote()
        self.app.post('/api/intel/example',{})
        request.assert_not_called()
        result=self.intel.lookup(DEMO_SOURCE,EXAMPLE)
        self.assertEqual((result['verdict'],result['expired'],result['duplicates']),('conflict',1,1))
        self.assertTrue(result['relations']['cases'])
        self.assertTrue(result['high_evidence'])

    @patch('tracelens.indicators.request_json')
    def test_cache_quota_refresh_and_no_secret_echo(self,request):
        self.cloud(quota=2,ttl=60)
        request.return_value={'response_code':0,'data':{'8.8.8.8':{'judgments':['C2']}}}
        self.assertEqual(self.remote()['calls'][0]['status'],'ok')
        self.assertEqual(self.remote()['calls'][0]['status'],'cached')
        request.return_value={'response_code':0,'data':{'8.8.8.8':{'judgments':['Whitelist']}}}
        self.assertEqual(self.remote(refresh=True)['verdict'],'clean')
        limit=self.remote(refresh=True)
        self.assertEqual(limit['calls'][0]['status'],'error')
        self.assertEqual(request.call_count,2)
        self.assertNotIn(KEY,json.dumps(limit))
        self.assertEqual(len(self.sources.public()['logs']),2)

    @patch('tracelens.tdp.request_json')
    def test_scoped_explicit_cross_tdp_query(self,request):
        second=self.source()
        request.return_value={'response_code':0,'data':{'data':[],'total':0}}
        args={'connectors':['primary',second],'destinations':{'primary':FIRST,second:SECOND}}
        with self.assertRaises(AppError):
            self.remote(**args)
        request.assert_not_called()
        with self.assertRaises(AppError):
            self.remote(connectors=[second],destinations={second:FIRST},cross=True)
        result=self.remote(**args,cross=True)
        self.assertEqual(request.call_count,2)
        self.assertNotIn('second-private',json.dumps(result))
        self.assertEqual(len(self.app.get('/api/cases')),1)
        self.assertEqual(len(self.store.list()),2)
        target=next(c['case_id'] for c in result['calls'] if not c['current'])
        with self.assertRaises(AppError):
            self.app.get('/api/cases/'+target)
        self.sources.select(second)
        self.assertEqual(self.app.get('/api/cases/'+target)['source'],SECOND)

    @patch('tracelens.tdp.request_json')
    def test_metered_retry_and_offline(self,request):
        second=self.source()
        self.sources.save({'name':'B','id':second,'url':SECOND,'retries':1,'timeout':4,'quota':2})
        self.sources.select(second)
        request.side_effect=[AppError('temporary',502,retryable=True),{'response_code':0,'data':{'level':'HIGH'}}]
        self.assertEqual(self.sources.test(second),{'ok':True})
        self.assertEqual(request.call_args.kwargs['timeout'],4)
        with self.assertRaises(AppError) as caught:
            self.app.client().security(NOW-20,NOW)
        self.assertEqual(caught.exception.status,429)
        self.sources.mode(True)
        with self.assertRaises(AppError):
            self.app.client().security(NOW-20,NOW)
        self.assertEqual(request.call_count,2)
        self.assertFalse(self.store.public_config()['ready'])

    def test_managed_allowlist_and_removed_origins(self):
        team=Team(self.root/'team','https://tl.example.com',FIRST,allowed_tdps=[SECOND])
        alice=team.workspace('alice')
        with self.assertRaises(AppError):
            alice.sources.save({'name':'unknown','url':'https://invalid.example.com','tdp_key':'a','tdp_secret':'b'})
        with self.assertRaises(AppError):
            alice.sources.save({'id':'threatbook','name':'X','apikey':'test'})
        key=alice.sources.save({'name':'B','url':SECOND,'tdp_key':'a','tdp_secret':'b'})['id']
        alice.sources.select(key)
        self.assertNotIn(key,team.workspace('bob').sources.profiles())
        changed=Team(self.root/'team','https://tl.example.com',FIRST).workspace('alice')
        self.assertFalse(changed.storage.public_config()['ready'])
        self.assertFalse(changed.sources.get(key,False)['enabled'])

    def test_integration_with_agent_watch_and_report(self):
        self.app.post('/api/mode',{'mode':'demo'})
        case=self.app.post('/api/investigate',{'ip':'192.0.2.10','time_from':NOW-DAY,'time_to':NOW-5601})
        snap=case['snapshots'][0]
        task=self.app.watch.create({'case_id':case['id'],'snapshot_id':snap['id']})
        self.import_rows([{'indicator':EXAMPLE,'verdict':'malicious','confidence':91}])
        result=self.app.watch.run(task['id'],True)
        self.assertEqual(result['intel_changes'][0]['after'],'malicious')
        self.assertTrue(result['attention'])
        plan=Plan(case,snap,{},self.app.memory,self.intel)
        self.assertEqual(plan.run['pending'][0]['intelligence']['verdict'],'malicious')
        self.assertIn('情报来源与冲突复核',self.app.get('/api/cases/'+case['id']+'/export')['markdown'])
        self.assertNotIn('intelligence',self.app.get('/api/cases/'+case['id']+'/ai-preview')['packet'])
        self.assertIn('intelligence',self.app.get('/api/cases/'+case['id']+'/ai-memory-preview')['packet']['history'])

    def test_other_platform_watch_history_is_not_returned(self):
        self.app.post('/api/mode',{'mode':'demo'})
        task=self.app.watch.exercise()
        self.app.post('/api/mode',{'mode':'live'})
        data=self.app.get('/api/watch')
        self.assertFalse(data['tasks'])
        self.assertEqual(data['waiting'],1)
        with self.assertRaises(AppError):
            self.app.get('/api/watch/history/'+task['id'])
        with self.assertRaises(AppError):
            self.app.post('/api/watch/'+task['id']+'/pause',{})

    def test_authorized_history_is_a_review_hint_not_an_allowlist(self):
        self.app.post('/api/mode',{'mode':'demo'})
        self.app.memory.example(DEMO_SOURCE)
        self.import_rows([{'indicator':'192.0.2.30','verdict':'malicious','confidence':88}])
        data=self.intel.lookup(DEMO_SOURCE,'192.0.2.30')
        self.assertEqual(data['verdict'],'conflict')
        self.assertEqual(data['confirmations'][0]['verdict'],'authorized')
        self.assertEqual(data['priority'],'high')

    def test_mcp_uses_no_network_or_untrusted_strings(self):
        self.source()
        self.cloud()
        self.import_rows([{'indicator':EXAMPLE,'verdict':'malicious','source':'secret-feed','tags':['private-label']}])
        client=ToolCall(self.app,self.app.mcp.policy(),{'id':'test','source':FIRST,'digest':'fake','expires':NOW+600})
        with patch('tracelens.tdp.request_json') as remote, patch('tracelens.indicators.request_json') as external:
            results=[client.run(name,{'target':EXAMPLE}) for name in ['lookup_indicator','get_intelligence_history',
                        'get_intelligence_conflicts','get_indicator_relations']]
            results.append(client.run('list_data_sources',{}))
            self.assertEqual(results[0]['verdict'],'malicious')
            self.assertRaises(AppError,client.run,'lookup_indicator',{'target':EXAMPLE,'connectors':['threatbook']})
            for string in (EXAMPLE,KEY,'secret-feed','private-label',FIRST,SECOND):
                self.assertNotIn(string,json.dumps(results))
            remote.assert_not_called()
            external.assert_not_called()
        self.assertEqual(len(TOOLS),56)
