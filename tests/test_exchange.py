"""Offline regression cases for graph provenance, STIX lifecycle and TAXII scheduling."""
import json
import os
import time
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from tracelens.agent import Plan
from tracelens.demo import DEMO_SOURCE
from tracelens.exchange import EXAMPLE
from tracelens.intelligence import OFFLINE
from tracelens.mcp_tools import ToolCall, GRAPH_TOOLS, WRITES
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.stixio import TLP, export_bundle, parse_object, read_bundle, utc
from tracelens.taxii import pages
from tracelens.tdp import AppError

IP='203.0.113.40'
DOMAIN='c2-demo.example.com'
ROOT='https://taxii.example.org/root'
TOKEN='model-test-token-only'
VALUES=['8.8.8.8','2001:4860:4860::8888','www.python.org','a'*32,'b'*40,'c'*64]
BUNDLE=export_bundle(VALUES,{v:'malicious' for v in VALUES},[('www.python.org','resolves-to','8.8.8.8')],'AMBER',1704067200)
TEST_INDICATOR=next(i for i in BUNDLE['objects'] if i['type']=='indicator' and '8.8.8.8' in i['pattern'])
COLLECTIONS={'collections':[{'id':'one','can_read':True},{'id':'two','can_read':False}]}
STAMP='2025-01-01T00:00:00.123Z'


class ExchangeTests(unittest.TestCase):
    def setUp(self):
        root=TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.path=root.name
        self.app=Application(Storage(self.path))
        self.exchange=self.app.exchange

    def load(self,objects,confirm=True):
        return self.app.post('/api/exchange/import',{'scope':OFFLINE,'confirm':confirm,
                             'text':json.dumps(dict(BUNDLE,objects=objects))})

    def demo(self):
        self.app.post('/api/mode',{'mode':'demo'})
        self.app.telemetry.exercise()
        now=int(time.time())
        return dict(scope=DEMO_SOURCE,time_from=now-86400,time_to=now,target=DOMAIN)

    def test_profile_types_and_bundle(self):
        rows=[parse_object(o) for o in read_bundle(json.dumps(BUNDLE))]
        self.assertEqual({v for r in rows for v in r['values']},set(VALUES))
        self.assertEqual(len(rows),13)
        self.assertTrue(all(r['tlp']=='AMBER' for r in rows))
        with self.assertRaises(AppError):
            read_bundle('{"type":"bundle","type":"bundle"}')
        with self.assertRaises(AppError):
            read_bundle('x'*524289)
        for bad in [dict(TEST_INDICATOR,confidence=True),dict(TEST_INDICATOR,id='fake'),
                    dict(TEST_INDICATOR,valid_from='2026-01-01'),dict(TEST_INDICATOR,valid_until=TEST_INDICATOR['valid_from'])]:
            with self.assertRaises(AppError):
                parse_object(bad)

    def test_atomic_preview_and_conflict(self):
        self.assertEqual(self.load(BUNDLE['objects'],False)['added'],13)
        self.assertEqual(self.exchange.dashboard(OFFLINE)['count'],0)
        with self.assertRaises(AppError):
            self.load(BUNDLE['objects']+[dict(TEST_INDICATOR,confidence=88)])
        self.assertEqual(self.exchange.dashboard(OFFLINE)['count'],0)
        self.assertEqual(self.load(BUNDLE['objects'])['added'],13)
        self.assertEqual(self.load(BUNDLE['objects'])['duplicates'],13)
        self.assertEqual(len(self.exchange.relations(OFFLINE,'8.8.8.8')),1)
        self.assertFalse(self.exchange.relations(DEMO_SOURCE,'8.8.8.8'))

    def test_newer_revoked_never_revives(self):
        r=TEST_INDICATOR
        get=lambda:self.app.intel.lookup(OFFLINE,'8.8.8.8')['verdict']
        self.load([r])
        self.assertEqual(get(),'malicious')
        rev=dict(r,modified='2025-01-01T00:00:00.001Z',revoked=True)
        self.assertEqual(self.load([rev])['revoked'],1)
        self.assertEqual(get(),'unknown')
        self.assertEqual(self.load([r,dict(r,modified='2025-02-01T00:00:00Z')])['duplicates'],2)
        self.assertEqual(get(),'unknown')
        self.assertFalse(self.exchange.export(OFFLINE,{'values':['8.8.8.8']})['values'])

    def test_expiry_future_and_unsupported_pattern(self):
        for i,change in enumerate([{'valid_until':'2024-06-01T00:00:00Z'},{'valid_from':'2099-01-01T00:00:00Z'},
                                    {'pattern':"[ipv4-addr:value = '8.8.8.8' OR ipv4-addr:value = '1.1.1.1']"}]):
            result=self.load([dict(TEST_INDICATOR,modified=utc(1735689600+i),**change)])
            self.assertEqual(self.app.intel.lookup(OFFLINE,'8.8.8.8')['verdict'],'unknown')
            if i==2:
                self.assertEqual(result['skipped'],1)
        self.assertEqual(self.load([{'type':'malware'}])['skipped'],1)

    def test_unknown_and_restricted_markings(self):
        self.load([dict(TEST_INDICATOR,object_marking_refs=[TLP['RED']])])
        self.assertFalse(self.exchange.export(OFFLINE,{'values':['8.8.8.8'],'level':'RED'})['values'])
        self.assertFalse(self.app.intel.lookup(OFFLINE,'8.8.8.8')['active'])
        redacted=parse_object(dict(TEST_INDICATOR,granular_markings=[{}]))
        self.assertEqual(redacted['tlp'],'RESTRICTED')
        self.assertEqual(parse_object(dict(TEST_INDICATOR,object_marking_refs=['unknown']))['tlp'],'RESTRICTED')

    def test_export_preview_is_bound_to_selection(self):
        self.load(BUNDLE['objects'])
        args={'values':['8.8.8.8','www.python.org','10.0.0.5'],'level':'AMBER','relations':True}
        preview=self.exchange.export(OFFLINE,args)
        self.assertEqual(len(preview['blocked']),1)
        self.assertEqual(len(preview['pairs']),1)
        self.assertFalse(self.exchange.export(OFFLINE,dict(args,level='GREEN'))['values'])
        confirm=dict(args,confirm=True,preview=preview['preview'])
        with self.assertRaises(AppError):
            self.exchange.export(OFFLINE,dict(confirm,values=['8.8.8.8']))
        bundle=self.exchange.export(OFFLINE,confirm)
        self.assertNotIn('10.0.0.5',json.dumps(bundle))
        self.assertEqual(len(bundle['objects']),5)

    def test_graph_provenance_and_agent_impact(self):
        args=self.demo()
        graph=self.app.post('/api/graph',args)
        self.assertEqual({a['label']:a['confirmed'] for a in graph['assets']},{'FIN-042':True,'LT-030':False})
        by_edge={e['id']:e for e in graph['edges']}
        self.assertTrue(all(e['refs'] for e in graph['edges']))
        self.assertFalse(any(by_edge[k]['candidate'] for path in graph['paths'].values() for k in path))
        case=self.app.storage.get(next(n['case_id'] for n in graph['nodes'] if n['kind']=='case'))
        plan=Plan(case,case['snapshots'][0],{},telemetry=self.app.telemetry)
        self.assertTrue(plan.run['impact']['objects'])
        self.assertIn('关系图谱与影响范围',self.app.get('/api/cases/'+case['id']+'/export')['markdown'])
        ref=next(e['refs'][0]['ref'] for e in graph['edges'] if e['provider']=='onesec')
        self.assertEqual(self.app.post('/api/graph/record',dict(args,ref=ref))['source'],'onesec')
        self.app.post('/api/mode',{'mode':'live'})
        for path in ('/api/graph','/api/graph/record'):
            with self.assertRaises(AppError):
                self.app.post(path,dict(args,ref=ref))
        self.assertEqual(len(self.app.post('/api/graph',dict(args,scope=OFFLINE))['nodes']),1)

    def test_graph_boundaries_and_filter(self):
        args=self.demo()
        for opts in [{'hops':3},{'hops':True},{'time_from':1}]:
            with self.assertRaises(AppError):
                self.app.post('/api/graph',dict(args,**opts))
        result=self.app.post('/api/graph',dict(args,hops=2))
        self.assertFalse(any(a['label']=='LT-030' and a['confirmed'] for a in result['assets']))
        empty=self.app.post('/api/graph',dict(args,time_from=args['time_to']-30))
        self.assertFalse(empty['assets'])

    def test_graph_mcp_read_only_and_token_isolation(self):
        self.demo()
        self.addCleanup(lambda: self.app.mcp._temp.cleanup() if self.app.mcp._temp else None)
        self.assertFalse(set(GRAPH_TOOLS)&WRITES)
        with patch('tracelens.taxii.get_page') as request:
            for name in GRAPH_TOOLS:
                self.assertIn('items',self.app.mcp.preview({'name':name})['result'])
            request.assert_not_called()
        t=self.app.mcp.policy()
        def caller(key):
            return ToolCall(self.app,t,{'source':DEMO_SOURCE,'id':key})
        initial=caller('alice').run('get_entity_graph',{'target':DOMAIN})
        self.assertNotIn('preview.exe',json.dumps(initial))
        self.assertNotIn('FIN-042',json.dumps(initial))
        arg={'target':DOMAIN,'edge_id':initial['items'][0]['id']}
        self.assertTrue(caller('alice').run('get_graph_evidence',arg)['items'])
        with self.assertRaises(AppError):
            caller('bob').run('get_graph_evidence',arg)

    def sub(self,**extra):
        params=dict(scope=OFFLINE,root=ROOT,token=TOKEN,consent=True,cid='one',minutes=15)
        return self.exchange.dispatch('subscribe',dict(params,**extra))

    def test_managed_roots_and_offline_guard(self):
        with patch.dict(os.environ,{'TRACELENS_TAXII_ROOTS':'[]'}):
            self.exchange=Application(Storage(self.path,managed={'tdp_url':'','ai_url':''})).exchange
        with patch('tracelens.taxii.get_page') as request:
            with self.assertRaises(AppError):
                self.sub()
            self.exchange=self.app.exchange
            for opts in ({'consent':False},{'root':'http://example.org'},{'root':ROOT+'?token=1'}):
                with self.assertRaises(AppError):
                    self.sub(**opts)
            self.app.sources.mode(True)
            with self.assertRaises(AppError):
                self.sub()
            request.assert_not_called()

    def test_taxii_pages_and_cursor_atomicity(self):
        with patch('tracelens.taxii.get_page',return_value=(COLLECTIONS,None)) as get:
            with self.assertRaises(AppError):
                self.sub(cid='two')
            key=self.sub()['id']
            first=({'objects':[TEST_INDICATOR],'more':True,'next':'a+b'},STAMP)
            get.side_effect=[first,AppError('timeout',502)]
            with self.assertRaises(AppError):
                self.exchange.taxii.sync(OFFLINE,key)
            data=self.exchange.dashboard(OFFLINE)
            self.assertNotIn(TOKEN,json.dumps(data))
            self.assertFalse(data['subscriptions'][0]['cursor'])
            self.assertEqual(data['count'],0)
            get.side_effect=[first,({'objects':[TEST_INDICATOR]},STAMP)]
            result=self.exchange.taxii.sync(OFFLINE,key)
            self.assertEqual(result['added'],1)
            self.assertEqual(result['duplicates'],1)
            self.assertIn('next=a%2Bb',get.call_args.args[0])
            get.side_effect=[({},None)]
            self.exchange.taxii.sync(OFFLINE,key)
            self.assertIn('added_after=2025-',get.call_args.args[0])
            self.assertEqual(self.exchange.dashboard(OFFLINE)['subscriptions'][0]['cursor'],STAMP)
            self.exchange.dispatch('pause',dict(id=key,scope=OFFLINE,confirm=True))
            self.assertEqual(self.exchange.dashboard(OFFLINE)['subscriptions'][0]['minutes'],0)
            self.exchange.dispatch('remove',dict(id=key,scope=OFFLINE,confirm=True))
            self.assertFalse(self.exchange.dashboard(OFFLINE)['subscriptions'])

    def test_bad_or_looping_pagination(self):
        with patch('tracelens.taxii.get_page') as get:
            for response in [({'objects':[TEST_INDICATOR]},None),({'objects':[],'more':True,'next':'repeated'},STAMP),
                             ({'objects':[TEST_INDICATOR]},'2020-01-01T00:00:00Z')]:
                get.return_value=response
                with self.assertRaises(AppError):
                    pages(ROOT,TOKEN,STAMP,lambda:None)
