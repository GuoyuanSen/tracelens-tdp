"""Everything here runs against synthetic records. No provider credentials or network calls."""
import json
import os
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from tracelens.agent import Plan
from tracelens.demo import DEMO_SOURCE
from tracelens.intelligence import EXAMPLE, OFFLINE
from tracelens.mcp_tools import ToolCall, FUSION_TOOLS, TOOLS, WRITES
from tracelens.providers import lookup
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError
from tracelens.telemetry import parse, decode

NOW = int(time.time())
IP = '192.0.2.10'
LIVE = 'https://tdp.example.com'
RELAY = 'https://gateway.example.com/dns'
TOKEN = 'unit-test-only-credential'
DNS = dict(time=NOW-100,domain=EXAMPLE,client_ip=IP)
EVENT = dict(time=NOW-90,type='process',pid=12,process='viewer.exe',device_id='test-device',client_ip=IP)
WINDOW = dict(time_from=NOW-3600,time_to=NOW,target=EXAMPLE)
CONFIG = {'onedns':{'url':RELAY,'tdp':LIVE},'enterprise':{'url':RELAY+'/intel','tdp':LIVE}}


def vt_response(obj='ip_address',value='8.8.8.8',detections=2,**attrs):
    stats = dict(malicious=detections,suspicious=0,undetected=80,harmless=3)
    return {'data':{'type':obj,'id':value,'attributes':dict(last_analysis_stats=stats,**attrs)}}


class FusionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = temp.name
        self.app = Application(Storage(self.directory))
        self.feed = self.app.telemetry

    def load(self,rows,source='onedns',**kwargs):
        return self.app.post('/api/telemetry/import',dict({'source':source,'scope':self.app.intel.scope(),
            'format':'json','data':json.dumps(rows),'confirm':True},**kwargs))

    def sample(self):
        self.app.post('/api/mode',{'mode':'demo'})
        self.app.post('/api/telemetry/example',{})

    def test_mapping_ms_correction_dedup_and_no_unmapped_payload(self):
        row = dict(DNS,domain=EXAMPLE.upper()+'.',time=(NOW-100)*1000,answers=['203.0.113.40'],
                   block='是',unrelated='not-retained')
        reply = self.load([row,row],mapping={'blocked':'block'},offset=11,confirm=False)
        self.assertEqual(reply['created'],1)
        self.assertEqual(reply['duplicates'],1)
        self.assertEqual(self.feed.dashboard()['counts'],{})
        reply = self.load([row],mapping={'blocked':'block'},offset=11)
        self.assertEqual(self.load([row],mapping={'blocked':'block'})['duplicates'],1)
        t = self.feed.timeline(OFFLINE,'203.0.113.40',NOW-95,NOW)
        e = t['events'][0]
        self.assertEqual((e['domain'],e['time'],e['original_time'],e['blocked']),(EXAMPLE,NOW-89,NOW-100,True))
        self.assertNotIn('not-retained',json.dumps(t))
        self.assertEqual(len(e['sha256']),64)
        self.assertEqual(e['batch'],reply['batch'])

    def test_csv_bom_unknown_and_bad_batches(self):
        data = '\ufeff时间,终端IP,域名,解析结果\n2025-06-01T07:00:00Z,192.0.2.10,a.example.com,1.1.1.1|8.8.8.8'
        e = decode({'source':'onedns','format':'csv','data':data})[0]
        self.assertIsNone(e['blocked'])
        self.assertEqual(e['answers'],['1.1.1.1','8.8.8.8'])
        for row in [dict(DNS,domain='https://bad'),dict(DNS,answers=[EXAMPLE]),dict(DNS,blocked='?'),
                    dict(DNS,time='2026-01-02'),dict(DNS,client_ip=EXAMPLE),{}]:
            with self.assertRaises(AppError):
                self.load([DNS,row])
        for opts in [dict(source='wrong'),dict(offset=True),dict(offset=86401),dict(mapping={'mystery':'domain'}),
                     dict(data='x'*524289),dict(format='csv',data='a,a\nx,x')]:
            with self.assertRaises(AppError):
                self.load([DNS],**opts)
        with self.assertRaises(AppError):
            self.load([DNS]*1001)
        self.assertFalse(self.feed.dashboard()['counts'])

    def test_incomplete_endpoint_and_bad_indicator_types(self):
        for row in [dict(EVENT,type='command'),dict(EVENT,hash=IP),dict(EVENT,type='file'),
                    dict(EVENT,type='network'),dict(EVENT,pid='',process=''),dict(EVENT,client_ip='',device_id='')]:
            with self.assertRaises(AppError):
                parse('edr',[row],{},0)

    def test_scope_and_batch_retraction(self):
        item = self.load([DNS])
        undo = dict(scope=OFFLINE,batch=item['batch'],confirm=True)
        self.app.post('/api/mode',{'mode':'demo'})
        self.assertFalse(self.feed.dashboard()['counts'])
        with self.assertRaises(AppError):
            self.feed.dispatch('remove',undo)
        with self.assertRaises(AppError):
            self.load([DNS],scope=OFFLINE)
        self.assertEqual(self.feed.dispatch('remove',dict(undo,scope=DEMO_SOURCE))['removed'],0)
        self.app.post('/api/mode',{'mode':'live'})
        self.assertEqual(self.feed.dispatch('remove',undo)['removed'],1)
        self.assertEqual(self.feed.timeline(OFFLINE,EXAMPLE,NOW-200,NOW)['events'],[])

    def test_ip_reuse_is_never_identity_and_does_not_propagate(self):
        self.load([DNS])
        self.load([EVENT,dict(EVENT,device_id='second'),dict(EVENT,time=NOW-500),
                   dict(EVENT,client_ip='',time=NOW-20,pid=15)],'edr')
        timeline = self.feed.timeline(OFFLINE,EXAMPLE,NOW-700,NOW)
        self.assertEqual(timeline['counts'],{'edr':2,'onedns':1})
        self.assertTrue(all(e['shared'] for e in timeline['events']))
        self.assertEqual(sum(e['link']=='candidate' for e in timeline['events']),2)

    def test_process_ambiguity_and_identity_scoping(self):
        self.load([EVENT,dict(EVENT,time=NOW-80),dict(EVENT,time=NOW-70,pid=22,ppid=12),
                   dict(EVENT,time=NOW-65,device_id='other',pid=23,ppid=12)],'onesec')
        self.load([dict(EVENT,time=NOW-62,pid=26,ppid=12)],'edr')
        rows = self.feed.timeline(OFFLINE,IP,NOW-100,NOW)['events']
        self.assertFalse(any(r['parent'] for r in rows))
        self.assertEqual([r['pid'] for r in rows if r['parent_ambiguous']],['22'])

    def test_demo_correlates_and_retains_citations_without_new_targets(self):
        with self.assertRaises(AppError):
            self.feed.exercise()
        self.sample()
        self.feed.exercise()
        t = self.feed.dispatch('query',dict(WINDOW,scope=DEMO_SOURCE,time_from=NOW-86400,time_to=int(time.time())))
        self.assertEqual(len(t['hosts']),2)
        self.assertEqual(t['counts']['onedns'],3)
        self.assertTrue({'onesec','edr','tdp','intel'}.issubset(t['counts']))
        self.assertEqual(sum(bool(r.get('parent')) for r in t['events']),1)
        td = next(r for r in t['events'] if r['source']=='tdp')
        case = self.app.storage.get(td['case_id'])
        snap = case['snapshots'][0]
        before = Plan(case,snap,{})
        after = Plan(case,snap,{},telemetry=self.feed)
        self.assertEqual(set(before.queue),set(after.queue))
        self.assertTrue(after.run['root']['observations'])
        self.assertTrue(any(r['observations'] for r in after.run['pending']))
        report = self.app.get('/api/cases/'+case['id']+'/export')['markdown']
        self.assertIn('DNS 与终端证据',report)
        self.assertNotIn('preview.exe',report)

    def test_mcp_projection_no_external_calls_or_private_text(self):
        self.load([dict(DNS,blocked=True)])
        self.load([dict(EVENT,user='private-user',hash='a'*64,hostname='private-host',path='private-path')],'edr')
        principal = {'id':'qa','source':OFFLINE,'digest':'synthetic','expires':NOW+86400}
        caller = ToolCall(self.app,self.app.mcp.policy(),principal)
        with patch('tracelens.telemetry.request_json') as gateway, patch('tracelens.providers.request_json') as external:
            results = {name:caller.run(name,{'target':EXAMPLE}) for name in FUSION_TOOLS}
            gateway.assert_not_called()
            external.assert_not_called()
        self.assertEqual(len(TOOLS)-len(WRITES),59)
        self.assertFalse(set(FUSION_TOOLS)&WRITES)
        for value in ('test-device','viewer.exe','private-user','private-path','private-host','a'*64,EXAMPLE,IP):
            self.assertNotIn(value,json.dumps(results))
        client = results['get_domain_hosts']['items'][0]['client_ip']
        self.assertTrue(caller.run('get_dns_blocks',{'target':client})['items'])
        with self.assertRaises(AppError):
            caller.run('get_unified_timeline',{'target':IP,'hours':25})
        with self.assertRaises(AppError):
            caller.run('get_endpoint_actions',{'target':IP,'action':'write'})

    def enable(self,key):
        self.app.sources.save({'id':key,'name':key,'apikey':TOKEN})

    def test_gateway_bound_scope_consent_and_range(self):
        with patch.dict(os.environ,{'TRACELENS_FEEDS':json.dumps(CONFIG)}):
            self.app = Application(Storage(self.directory))
        self.app.storage.save_config(dict(tdp_url=LIVE,tdp_key='qa',tdp_secret='qa'))
        self.enable('onedns')
        self.assertNotIn(TOKEN,json.dumps(self.app.sources.public()))
        body = dict(WINDOW,source='onedns',destination=RELAY,consent=True,scope=LIVE)
        with patch('tracelens.telemetry.request_json') as request:
            for changes in [dict(scope=OFFLINE),dict(destination=LIVE),dict(consent=False)]:
                with self.assertRaises(AppError):
                    self.app.post('/api/telemetry/fetch',dict(body,**changes))
            request.assert_not_called()
            for row in [dict(DNS,time=NOW-4000),dict(DNS,domain='other.example.com'),dict(DNS,name=TOKEN)]:
                request.return_value={'events':[row]}
                with self.assertRaises(AppError):
                    self.app.post('/api/telemetry/fetch',body)
            request.return_value={'events':[DNS]}
            result=self.app.post('/api/telemetry/fetch',body)
            self.assertEqual(result['created'],1)
            self.assertEqual(request.call_args.args,(RELAY,WINDOW))
            self.assertEqual(request.call_args.kwargs['headers'],{'Authorization':'Bearer '+TOKEN})
        revised = {'onedns':{'url':RELAY+'/new','tdp':LIVE}}
        with patch.dict(os.environ,{'TRACELENS_FEEDS':json.dumps(revised)}):
            changed = Application(Storage(self.directory))
        self.assertFalse(changed.sources.get('onedns',False)['ready'])

    def test_team_sources_default_closed(self):
        with patch.dict(os.environ,{'TRACELENS_FEEDS':'{}','TEAM_VIRUSTOTAL_ENABLED':'0','TEAM_ABUSEIPDB_ENABLED':'0'}):
            self.app = Application(Storage(self.directory,managed={'tdp_url':LIVE,'ai_url':''}))
        for key in ('virustotal','abuseipdb','enterprise','onedns','edr','onesec'):
            with self.assertRaises(AppError):
                self.enable(key)

    def test_public_report_consent_cache_and_provider_isolation(self):
        self.enable('virustotal')
        self.enable('abuseipdb')
        body = dict(indicator='8.8.8.8',confirmed_indicator='8.8.8.8',scope=OFFLINE,consent=True,
                    connectors=['virustotal','abuseipdb'])
        with patch('tracelens.providers.request_json') as request:
            for updates in [dict(consent=False),dict(confirmed_indicator=IP),
                            dict(confirmed_indicator=IP,indicator=IP),dict(confirmed_indicator='cloud.test',indicator='cloud.test')]:
                with self.assertRaises(AppError):
                    self.app.intel.query(dict(body,**updates))
            request.assert_not_called()
            request.side_effect=[vt_response(),{'data':{'ipAddress':'8.8.8.8','totalReports':3,'abuseConfidenceScore':67}}]
            result=self.app.intel.query(body)
            self.assertEqual(result['counts']['malicious'],1)
            self.assertEqual(result['counts']['suspicious'],1)
            self.assertNotIn(TOKEN,json.dumps(result))
            self.assertTrue(all(c['status']=='cached' for c in self.app.intel.query(body)['calls']))
            self.assertEqual(request.call_count,2)
            for call in request.call_args_list:
                self.assertNotIn(TOKEN,call.args[0])
                self.assertIsNone(call.args[1])
            self.app.sources.mode(True)
            with self.assertRaises(AppError):
                self.app.intel.query(dict(body,refresh=True))

    def test_existing_reports_only_hash_and_missing_identity(self):
        item = dict(id='virustotal',prefs={'ttl':3600},auth={'apikey':TOKEN})
        with patch('tracelens.providers.request_json') as request:
            request.return_value=vt_response('file','a'*64,0,md5='b'*32)
            row=lookup(item,'b'*32,'md5',5,NOW)
            self.assertEqual(row['verdict'],'unknown')
            self.assertTrue(request.call_args.args[0].endswith('/files/'+'b'*32))
            self.assertEqual(row['native']['undetected'],80)
            with self.assertRaises(AppError):
                lookup(item,'c'*32,'md5',5,NOW)
            request.return_value=vt_response('domain','www.python.org',1)
            self.assertEqual(lookup(item,'www.python.org','domain',5,NOW)['verdict'],'suspicious')
            request.return_value={'data':{'ipAddress':'8.8.8.8','totalReports':0,'abuseConfidenceScore':0}}
            item['id']='abuseipdb'
            self.assertEqual(lookup(item,'8.8.8.8','ip',5,NOW)['verdict'],'unknown')
            with self.assertRaises(AppError):
                lookup(item,'1.1.1.1','ip',5,NOW)

    def test_enterprise_normalized_report_bound_to_indicator(self):
        item = dict(id='enterprise',destination=RELAY,prefs={'ttl':3600},auth={'apikey':TOKEN})
        with patch('tracelens.providers.request_json') as request:
            request.return_value={'indicator':'8.8.8.8','verdict':'clean','origin':'internal','tags':['ignored']}
            report=lookup(item,'8.8.8.8','ip',5,NOW)
            self.assertEqual(report['tags'],[])
            self.assertLessEqual(report['expires_at'],NOW+3600)
            with self.assertRaises(AppError):
                lookup(item,'1.1.1.1','ip',5,NOW)
