"""Exercise a packaged stdio executable using a temporary, demo-only workspace."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
from tracelens.mcp_tools import TOOLS
from tracelens.demo import DEMO_SOURCE
from tracelens.server import Application
from tracelens.storage import Storage


def check(command):
    with tempfile.TemporaryDirectory() as directory:
        app = Application(Storage(directory))
        app.mcp.configure({**app.mcp.policy(), 'enabled':True, 'tools':list(TOOLS)})
        key = app.mcp.issue({'name':'Desktop check', 'mode':'demo', 'writes':True, 'days':1, 'collab_start':True, 'collab_stop':True,'playbook_start':True,'playbook_stop':True})
        env = {k:v for k,v in os.environ.items() if not k.startswith('TRACELENS_')}
        env['TRACELENS_MCP_TOKEN'] = key['token']
        example=app.memory.example(DEMO_SOURCE)
        items = [
            {'id':1, 'method':'initialize', 'params':{'protocolVersion':'2025-11-25', 'capabilities':{},
                                                     'clientInfo':{'name':'test','version':'1'}}},
            {'method':'notifications/initialized'},
            {'id':2, 'method':'tools/list'},
            {'id':3, 'method':'tools/call','params':{'name':'investigate_host','arguments':{'target':'192.0.2.10'}}},
        ]
        items.append({'id':4,'method':'tools/call','params':{'name':'get_knowledge',
                     'arguments':{'knowledge_id':example['knowledge_id']}}})
        items.append({'id':5,'method':'tools/call','params':{'name':'lookup_indicator',
                     'arguments':{'target':'c2-demo.example.com'}}})
        app.post("/api/mode", {"mode":"demo"})
        app.telemetry.exercise()
        items.append({"id":6,"method":"tools/call","params":{"name":"get_process_tree",
                     "arguments":{"target":"c2-demo.example.com"}}})
        items.append({'id':7,'method':'tools/call','params':{'name':'find_evidence_path',
                     'arguments':{'target':'c2-demo.example.com','destination':'203.0.113.40'}}})
        items.append({'id':8,'method':'tools/call','params':{'name':'list_agents','arguments':{}}})
        items.append({'id':9,'method':'tools/call','params':{'name':'get_agent_team','arguments':{'team_id':'standard'}}})
        items.append({'id':10,'method':'tools/call','params':{'name':'list_evaluation_cases','arguments':{}}})
        items.append({'id':11,'method':'tools/call','params':{'name':'validate_playbook',
                      'arguments':{'playbook_id':'outbound'}}})
        items.append({'id':12,'method':'tools/call','params':{'name':'get_task_stats','arguments':{}}})
        items.append({'id':13,'method':'tools/call','params':{'name':'get_playbook_template',
                      'arguments':{'template_id':'weekly'}}})
        items.append({'id':14,'method':'tools/call','params':{'name':'get_operations_overview','arguments':{}}})
        data = ''.join(json.dumps({'jsonrpc':'2.0', **item}) + '\n' for item in items)
        result = subprocess.run([*command, '--mcp', '--data-dir', directory], input=data.encode(),
                                stdout=subprocess.PIPE, env=env, timeout=45, check=True)
        replies = [json.loads(line) for line in result.stdout.splitlines()]
        if [r['id'] for r in replies] != [1,2,3,4,5,6,7,8,9,10,11,12,13,14]:
            raise RuntimeError('Unexpected JSON-RPC framing')
        if {t['name'] for t in replies[1]['result']['tools']} != set(TOOLS):
            raise RuntimeError('Incomplete MCP catalog')
        if replies[3]['result']['structuredContent']['id'] != example['knowledge_id']:
            raise RuntimeError('Knowledge lookup failed')
        if replies[4]['result']['structuredContent']['indicator_type']!='domain':
            raise RuntimeError('Indicator lookup failed')
        if not any(r.get('parent') for r in replies[5]['result']['structuredContent']['items']):
            raise RuntimeError('Missing process lineage')
        if not replies[6]['result']['structuredContent']['found']:
            raise RuntimeError('Missing graph evidence')
        if len(replies[7]['result']['structuredContent']['items'])!=6:
            raise RuntimeError('Missing collaborative roles')
        if not replies[8]['result']['structuredContent']['groups']:
            raise RuntimeError('Missing team template')
        if len(replies[9]['result']['structuredContent']['items'])!=12:
            raise RuntimeError('Missing synthetic benchmarks')
        if not replies[10]['result']['structuredContent']['valid']:
            raise RuntimeError('Invalid playbook')
        if replies[11]['result']['structuredContent']['total']!=0:
            raise RuntimeError('Unexpected human tasks')
        if replies[12]['result']['structuredContent']['id']!='weekly' or replies[13]['result']['structuredContent']['total']:
            raise RuntimeError('Template or analytics lookup failed')
        host = replies[2]['result']['structuredContent']
        if host['mode'] != 'demo' or not host['refs']:
            raise RuntimeError('Demo query failed')
        print(f'MCP stdio handshake, {len(TOOLS)} tools and demo investigation OK')


if __name__ == '__main__':
    check(sys.argv[1:] or [sys.executable, str(ROOT/'run.py')])
