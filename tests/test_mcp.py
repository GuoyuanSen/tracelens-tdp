import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from tracelens.demo import DemoClient
from tracelens.mcp_protocol import LEGACY, MODERN, Protocol, VERSION_KEY, stdio
from tracelens.mcp_tools import TOOLS, WRITES
from tracelens.server import Application
from tracelens.storage import Storage
from tracelens.tdp import AppError, TDPClient
from tracelens.team import Team


def rpc(method, params=None, rid=1):
    return {'jsonrpc':'2.0', 'id':rid, 'method':method, 'params':params or {}}


def enable(app, **extra):
    return app.mcp.configure({**app.mcp.policy(), 'enabled':True, **extra})


def issue(app, **extra):
    return app.mcp.issue({'mode':'demo', 'name':'Test', 'days':1, **extra})


class McpTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.storage = Storage(tmp.name)
        self.app = Application(self.storage)
        self.gateway = self.app.mcp

    def client(self, key):
        p = Protocol(self.gateway,'stdio',key['token'])
        self.assertIn('result', p.handle(rpc('initialize',{'protocolVersion':LEGACY[0]})))
        return p

    def call(self, p, name, **args):
        return p.handle(rpc('tools/call', {'name':name,'arguments':args}))

    def live(self):
        self.storage.save_config({'tdp_url':'https://tdp.example.com','tdp_key':'test-tdp-key',
                                  'tdp_secret':'test-tdp-secret','mode':'live'})
        enable(self.app, live=True, consent=True, tools=list(TOOLS))

    def test_default_disabled_and_read_only(self):
        self.assertFalse(self.gateway.status()['policy']['enabled'])
        with self.assertRaises(AppError):
            issue(self.app)
        enable(self.app)
        key = issue(self.app)
        client = self.client(key)
        names = {t['name'] for t in client.handle(rpc('tools/list'))['result']['tools']}
        self.assertEqual(names, set(TOOLS) - WRITES)
        enable(self.app, tools=list(TOOLS))
        self.assertIn('error', self.call(client,'investigate_host',target='192.0.2.10'))
        self.assertFalse(self.storage.list())
        self.assertEqual(self.gateway.status()['audit'][0]['status'],'denied')

    def test_revoke_expiry_and_toggle_on_existing_connection(self):
        enable(self.app)
        key = issue(self.app)
        client = self.client(key)
        self.assertNotIn(key['token'], json.dumps(self.gateway.status()))
        self.assertNotIn(key['token'].encode(),self.storage.db_path.read_bytes())
        with patch('tracelens.mcp_gateway.time.time',return_value=key['expires']):
            self.assertIn('error', client.handle(rpc('tools/list')))
        self.gateway.configure({**self.gateway.policy(), 'enabled':False})
        self.assertIn('error',client.handle(rpc('tools/list')))
        enable(self.app)
        self.gateway.revoke(key['id'])
        self.assertIn('error',client.handle(rpc('tools/list')))

    def test_demo_does_not_read_live_cases_or_contact_tdp(self):
        self.live()
        client = self.client(issue(self.app,writes=True))
        self.app.post('/api/mode',{'mode':'demo'})
        sample = self.app.post('/api/investigate',{'ip':'192.0.2.10','time_from':1,'time_to':2})
        self.storage.mutate(sample['id'],lambda item:item.update(source='https://tdp.example.com'))
        self.app.post('/api/mode',{'mode':'live'})
        with patch.object(TDPClient,'call') as remote:
            self.assertTrue(self.call(client,'get_case',case_id=sample['id'])['result']['isError'])
            self.assertFalse(self.call(client,'search_cases')['result']['structuredContent']['items'])
            self.assertEqual(self.call(client,'list_alert_hosts')['result']['structuredContent']['mode'],'demo')
            self.assertFalse(self.call(client,'investigate_domain',target='c2-demo.example.com')['result']['isError'])
            remote.assert_not_called()

    def test_live_explicit_authorization_mask_alias_and_rotation(self):
        enable(self.app)
        with self.assertRaises(AppError):
            enable(self.app,live=True)
        self.live()
        with self.assertRaises(AppError):
            issue(self.app,mode='live')
        key = issue(self.app,mode='live',writes=True,consent=True)
        client = self.client(key)
        other = self.client(issue(self.app,mode='live',writes=True,consent=True))
        demo = DemoClient(int(time.time()))
        with patch.object(TDPClient,'hosts',side_effect=demo.hosts),patch.object(TDPClient,'logs',side_effect=demo.logs):
            page = self.call(client,'list_alert_hosts')['result']['structuredContent']
            alias = page['items'][0]['target']
            self.assertRegex(alias,r'^ip_')
            case = self.call(client,'investigate_host',target=alias)['result']['structuredContent']
            self.assertEqual(case['target'],alias)
            self.assertTrue(self.call(other,'investigate_host',target=alias)['result']['isError'])
            evidence = self.call(client,'get_evidence',case_id=case['case_id'],
                                 snapshot_id=case['snapshot_id'],ref=case['refs'][0])
            self.assertNotIn('raw',evidence['result']['structuredContent'])
            view = json.dumps([page,case,evidence,self.gateway.status()['audit']])
            for text in ['192.0.2.', 'example.com', 'test-tdp-key', 'test-tdp-secret', 'synthetic-', 'training_context']:
                self.assertNotIn(text,view)
            enable(self.app,consent=True,mask=False)
            with self.assertRaises(AppError):
                issue(self.app,mode='live',consent=True)
            self.assertTrue(self.call(client,'get_case',case_id=case['case_id'])['result']['structuredContent']['masked'])
            clear = self.client(issue(self.app,mode='live',consent=True,show_targets=True))
            self.assertEqual(self.call(clear,'get_case',case_id=case['case_id'])['result']['structuredContent']['target'],'192.0.2.10')
        self.storage.save_config({'tdp_url':'https://different.example.com','tdp_key':'changed','tdp_secret':'changed'})
        self.assertIn('error', client.handle(rpc('tools/list')))

    def test_strict_limits_reject_unknown_parameters_and_bound_audit(self):
        enable(self.app,tools=list(TOOLS),hours=2,rows=1,rpm=5)
        client = self.client(issue(self.app,writes=True))
        for args in [{'sql':'test-untrusted'}, {'url':'https://unused.example.com'}, {'hours':3}, {'limit':True}]:
            self.assertTrue(self.call(client,'list_alert_hosts',**args)['result']['isError'])
        hosts = self.call(client,'list_alert_hosts')['result']['structuredContent']
        self.assertEqual(len(hosts['items']),1)
        self.assertTrue(hosts['truncated'])
        self.assertTrue(self.call(client,'list_alert_hosts')['result']['isError'])
        logs = self.gateway.status()['audit']
        self.assertEqual(logs[0]['status'],'limited')
        self.assertNotIn('test-untrusted',json.dumps(logs))

    def test_debug_isolated_even_when_disabled(self):
        with patch('tracelens.tdp.request_json') as network:
            for name in TOOLS:
                result = self.gateway.preview({'name':name})
                self.assertEqual(result['result']['mode'],'demo')
            self.assertFalse(self.storage.list())
            self.assertFalse(self.app.watch.dashboard()['tasks'])
            self.assertEqual(len(self.gateway.status()['audit']),len(TOOLS))
            self.assertFalse(self.gateway.status()['calls'])
            network.assert_not_called()
        end = time.monotonic()+5
        while self.gateway._preview.agent.active_id and time.monotonic()<end:
            time.sleep(.01)
        self.gateway._temp.cleanup()

    def test_stdio_framing_and_protocol_negotiation(self):
        enable(self.app)
        key = issue(self.app)
        stream = io.BytesIO()
        lines = [b'bad json', b'{}', b'x'*70000, json.dumps(rpc('initialize',{'protocolVersion':'2025-06-18'})).encode(),
                 b'{"jsonrpc":"2.0","method":"notifications/initialized"}',json.dumps(rpc('ping')).encode()]
        with patch.dict(os.environ,{'TRACELENS_MCP_TOKEN':key['token']}):
            stdio(self.app,io.BytesIO(b'\n'.join(lines)+b'\n'),stream)
        answers = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual(len(answers),5)
        self.assertEqual(answers[0]['error']['code'],-32700)
        self.assertEqual(answers[3]['result']['protocolVersion'],'2025-06-18')
        self.assertEqual(answers[4]['result'],{})

    def test_independent_process_can_see_and_stop_investigation(self):
        enable(self.app,tools=list(TOOLS))
        key = issue(self.app,writes=True)
        client = self.client(key)
        origin = self.call(client,'investigate_host',target='192.0.2.10')['result']['structuredContent']
        args = {k:origin[k] for k in ('case_id','snapshot_id')}
        entered,release = threading.Event(),threading.Event()
        real = DemoClient.logs
        def wait(client,*a):
            entered.set()
            release.wait(5)
            return real(client,*a)
        peer = Application(Storage(self.storage.directory))
        with patch.object(DemoClient,'logs',wait):
            run = self.call(client,'start_investigation',**args)['result']['structuredContent']
            try:
                self.assertTrue(entered.wait(3))
                path = '/api/cases/'+args['case_id']
                status = peer.get(path)['snapshots'][0]['agent_runs'][0]
                self.assertEqual(status['status'],'running')
                with self.assertRaises(AppError):
                    peer.post(path+'/agent',{'snapshot_id':args['snapshot_id']})
                peer.post(path+'/agent-stop',{'snapshot_id':args['snapshot_id'],'run_id':run['run_id']})
            finally:
                release.set()
            end = time.monotonic()+5
            while self.app.agent.active_id and time.monotonic()<end:
                time.sleep(.01)
        self.assertEqual(peer.get(path)['snapshots'][0]['agent_runs'][0]['status'],'stopped')


class TeamMcpTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.roster=Path(tmp.name)/'active'
        self.roster.write_text('alice\nbob\n')
        self.team=Team(tmp.name,'https://demo.example.com',roster=self.roster)
        self.addCleanup(self.team.stop)
        alice=self.team.workspace('alice')
        enable(alice,tools=list(TOOLS))
        self.key=issue(alice,writes=True)['token']

    def send(self,message,status=200,**extra):
        body=json.dumps(message).encode()
        env={'PATH_INFO':'/mcp','HTTP_HOST':'demo.example.com','REQUEST_METHOD':'POST',
             'CONTENT_TYPE':'application/json','CONTENT_LENGTH':str(len(body)), 'wsgi.input':io.BytesIO(body),
             'HTTP_AUTHORIZATION':'Bearer '+self.key, **extra}
        def response(code,headers):
            self.assertEqual(int(code.split()[0]),status)
        data=b''.join(self.team(env,response))
        return json.loads(data) if data else None

    def test_transport_auth_origin_account_and_removed_user(self):
        self.send(rpc('tools/list'),401,HTTP_AUTHORIZATION='')
        self.send(rpc('tools/list'),401,HTTP_AUTHORIZATION='Bearer '+self.key.replace('.alice.', '.bob.'))
        self.send(rpc('tools/list'),403,HTTP_ORIGIN='https://other.example.com')
        self.send(rpc('tools/list'),405,REQUEST_METHOD='GET')
        self.send({'jsonrpc':'2.0','method':'notifications/initialized'},202)
        reply=self.send(rpc('tools/call',{'name':'investigate_host','arguments':{'target':'192.0.2.10'}}),
                        HTTP_TRACELENSUSER='bob')
        self.assertIn('case_id',reply['result']['structuredContent'])
        self.assertFalse(self.team.workspace('bob').storage.list())
        self.roster.write_text('bob\n')
        self.send(rpc('tools/list'),401)

    def test_discovery_and_metadata_agreement(self):
        meta={'_meta':{VERSION_KEY:MODERN}}
        headers={'HTTP_MCP_PROTOCOL_VERSION':MODERN,'HTTP_MCP_METHOD':'server/discover'}
        reply=self.send(rpc('server/discover',meta),**headers)
        self.assertIn(MODERN,reply['result']['supportedVersions'])
        self.assertEqual(self.send(rpc('tools/list',meta),400,**headers)['error']['code'],-32020)
        self.assertEqual(self.send(rpc('tools/list'),400,HTTP_MCP_PROTOCOL_VERSION='other')['error']['code'],-32022)
