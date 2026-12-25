"""Per-workspace MCP controls, credentials, policy enforcement and redacted audit."""
import hashlib
import hmac
import json
from pathlib import Path
import re
import secrets
import sys
import tempfile
import threading
import time
import uuid

from .demo import DEMO_SOURCE
from .mcp_tools import COLLAB_TOOLS, FUSION_TOOLS, GRAPH_TOOLS, TOOLS, WRITES, ToolCall, definitions
from .tdp import AppError

START_TEAM='start_collaborative_investigation'
STOP_TEAM='stop_collaborative_investigation'
DEFAULTS = {'enabled': False, 'live': False, 'mask': True, 'hours': 24, 'rows': 20,
            'budget': 2, 'rpm': 30, 'tools': [name for name in TOOLS if name not in WRITES]}
LIMITS = {'hours': (1, 168), 'rows': (1, 50), 'budget': (1, 8), 'rpm': (1, 120)}
TOKEN = re.compile(r'tlm5\.([a-z][a-z0-9_-]{0,31})\.([a-f0-9]{32})\.([A-Za-z0-9_-]{43})')


class Gateway:
    def __init__(self, app, account=None, origin=None):
        self.app = app
        self.storage = app.storage
        self.account = account or 'local'
        self.origin = origin
        self._preview = None
        self._lock = threading.Lock()
        with self.storage.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS mcp_policy (id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS mcp_tokens (id TEXT PRIMARY KEY, digest TEXT NOT NULL,
                    name TEXT NOT NULL, source TEXT NOT NULL, writes INTEGER NOT NULL, expires INTEGER NOT NULL,
                    created INTEGER NOT NULL, revoked INTEGER, seen INTEGER, unmasked INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS mcp_collab_access (
                    id TEXT PRIMARY KEY, can_start INTEGER NOT NULL, can_stop INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS mcp_playbook_access (
                    id TEXT PRIMARY KEY, can_start INTEGER NOT NULL, can_stop INTEGER NOT NULL, books TEXT);
                CREATE TABLE IF NOT EXISTS mcp_audit (id INTEGER PRIMARY KEY, at INTEGER NOT NULL,
                    actor TEXT NOT NULL, transport TEXT NOT NULL, tool TEXT NOT NULL, status TEXT NOT NULL, ms INTEGER);
                CREATE INDEX IF NOT EXISTS mcp_time ON mcp_audit(at);
                CREATE TABLE IF NOT EXISTS mcp_aliases (owner TEXT NOT NULL, alias TEXT NOT NULL,
                    target TEXT NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY(owner,alias));
            """)

    def policy(self):
        with self.storage.connect() as db:
            row = db.execute('SELECT data FROM mcp_policy WHERE id=1').fetchone()
        return json.loads(row[0]) if row else {**DEFAULTS, 'tools': DEFAULTS['tools'][:]}

    def live_source(self):
        c = self.storage.config()
        if c.get('mode') == 'demo' or not all(c.get(k) for k in ('tdp_url', 'tdp_key', 'tdp_secret')):
            return None
        return c['tdp_url'].rstrip('/')

    def configure(self, data):
        if set(data) - set(DEFAULTS) - {'consent'} or not set(DEFAULTS) <= set(data):
            raise AppError('请提交完整的 MCP 策略。')
        policy = {k: data[k] for k in DEFAULTS}
        if any(type(policy[k]) is not bool for k in ('enabled', 'live', 'mask')):
            raise AppError('开关值无效。')
        for key, (low, high) in LIMITS.items():
            if type(policy[key]) is not int or not low <= policy[key] <= high:
                raise AppError('限制值超出允许范围。')
        tools = policy['tools']
        if not isinstance(tools, list) or not all(isinstance(t, str) and t in TOOLS for t in tools):
            raise AppError('工具名称无效。')
        policy['tools'] = [t for t in TOOLS if t in tools]
        if policy['live'] and policy['enabled'] and (not self.live_source() or data.get('consent') is not True):
            raise AppError('请先切换到真实平台，并明确允许客户端处理数据。')
        with self.storage.connect() as db:
            db.execute('INSERT OR REPLACE INTO mcp_policy VALUES (1,?)', (json.dumps(policy),))
        return policy

    def issue(self, body):
        policy = self.policy()
        name, days, mode = body.get('name'), body.get('days'), body.get('mode')
        writes = body.get('writes', False)
        if not policy['enabled']:
            raise AppError('请先启用 MCP 服务。')
        if not isinstance(name, str) or not 1 <= len(name.strip()) <= 48 or not name.isprintable() or 'tlm5.' in name:
            raise AppError('请填写 1–48 字的客户端名称。')
        if type(days) is not int or not 1 <= days <= 90 or mode not in ('demo','live') or type(writes) is not bool:
            raise AppError('请选择有效的数据范围和有效期。')
        can_start,can_stop=body.get('collab_start',False),body.get('collab_stop',False)
        if any(type(v) is not bool for v in (can_start,can_stop)):
            raise AppError('协同调查授权格式无效。')
        for permitted,tool in ((can_start,START_TEAM),(can_stop,STOP_TEAM)):
            if permitted and (not writes or tool not in policy['tools']):
                raise AppError('请先启用写入授权和对应的协同工具。')
        if writes and not WRITES.intersection(policy['tools']):
            raise AppError('需要先在工具管理中启用调查工具。')
        source = DEMO_SOURCE
        if mode == 'live':
            source = self.live_source()
            if not source or not policy['live'] or body.get('consent') is not True:
                raise AppError('真实数据需要单独授权。')
        unmasked = mode == 'live' and not policy['mask']
        if unmasked and body.get('show_targets') is not True:
            raise AppError('请明确确认允许客户端读取完整 IP 和域名。')
        pb_start=body.get('playbook_start',False)
        pb_stop=body.get('playbook_stop',False)
        for permitted,name_tool in ((pb_start,'run_playbook'),(pb_stop,'stop_playbook')):
            if type(permitted) is not bool or (permitted and (not writes or name_tool not in policy['tools'])):
                raise AppError('请检查剧本工具及令牌写入授权。',403)
        books={x['id']:x['version'] for x in self.app.workflows.library.list(source)
               if x['enabled'] and x['version']} if pb_start else {}
        key = uuid.uuid4().hex
        token = 'tlm5.%s.%s.%s' % (self.account, key, secrets.token_urlsafe(32))
        digest = hashlib.sha256(token.encode()).hexdigest()
        now = int(time.time())
        with self.storage.connect() as db:
            db.execute('INSERT INTO mcp_tokens VALUES (?,?,?,?,?,?,?,NULL,NULL,?)',
                       (key, digest, name.strip(), source, writes, now + days * 86400, now, unmasked))
            db.execute('INSERT INTO mcp_collab_access VALUES (?,?,?)',(key,can_start,can_stop))
            db.execute('INSERT INTO mcp_playbook_access VALUES (?,?,?,?)',(key,pb_start,pb_stop,json.dumps(books)))
        return {'token': token, 'id': key, 'expires': now + days * 86400}

    def revoke(self, key):
        if not isinstance(key, str):
            raise AppError('令牌不存在。', 404)
        with self.storage.connect() as db:
            result = db.execute('UPDATE mcp_tokens SET revoked=? WHERE id=? AND revoked IS NULL',
                                (int(time.time()), key))
            if not result.rowcount:
                raise AppError('令牌不存在或已撤销。', 404)
            db.execute('DELETE FROM mcp_aliases WHERE owner=?', (key,))
        return {'revoked': True}

    def authenticate(self, token):
        match = TOKEN.fullmatch(token) if isinstance(token, str) else None
        if not match or match[1] != self.account:
            raise AppError('MCP 令牌无效。', 401)
        now = int(time.time())
        with self.storage.connect() as db:
            row = db.execute('SELECT digest,source,writes,unmasked,expires FROM mcp_tokens WHERE id=? AND expires>? AND revoked IS NULL',
                             (match[2], now)).fetchone()
            if not row or not hmac.compare_digest(row[0], hashlib.sha256(token.encode()).hexdigest()):
                raise AppError('MCP 令牌无效或已过期。', 401)
            policy = self.policy()
            if not policy['enabled'] or (row[1] != DEMO_SOURCE and (
                    not policy['live'] or row[1] != self.live_source())):
                raise AppError('MCP 已停用或授权的数据源不可用。', 403)
            cursor = db.execute('UPDATE mcp_tokens SET seen=? WHERE id=? AND revoked IS NULL AND expires>?',
                                (now, match[2], now))
            if not cursor.rowcount:
                raise AppError('MCP 令牌已撤销。', 401)
            expiry = row[4]
            rights=db.execute('SELECT can_start,can_stop,books FROM mcp_playbook_access WHERE id=?',
                              (match[2],)).fetchone() or (0,0,'{}')
            for enabled,name in zip(rights,('run_playbook','stop_playbook')):
                if not enabled and name in policy['tools']:
                    policy['tools'].remove(name)
            grants=db.execute('SELECT can_start,can_stop FROM mcp_collab_access WHERE id=?',(match[2],)).fetchone()
            for allowed,tool in zip(grants or (False,False),(START_TEAM,STOP_TEAM)):
                if not allowed and tool in policy['tools']:
                    policy['tools'].remove(tool)
        if not row[2]:
            policy['tools'] = [name for name in policy['tools'] if name not in WRITES]
        policy['mask'] = policy['mask'] or not row[3]
        return policy, {'id': match[2], 'digest': row[0], 'source': row[1], 'expires': expiry,'books':json.loads(rights[2])}

    def may_continue(self, principal, hours, budget, tool='start_investigation'):
        if principal['id'] == 'preview':
            return True
        policy = self.policy()
        if (not policy['enabled'] or tool not in policy['tools']
                or policy['hours'] < hours or policy['budget'] < budget or not self.app.watch.allowed()):
            return False
        if principal['source'] != DEMO_SOURCE and (
                not policy['live'] or self.live_source() != principal['source']):
            return False
        with self.storage.connect() as db:
            if tool=='run_playbook' and not db.execute('SELECT 1 FROM mcp_playbook_access WHERE id=? AND can_start=1',
                                                    (principal['id'],)).fetchone():
                return False
            if tool==START_TEAM and not db.execute('SELECT 1 FROM mcp_collab_access WHERE id=? AND can_start=1',
                                                   (principal['id'],)).fetchone():
                return False
            return bool(db.execute('SELECT 1 FROM mcp_tokens WHERE id=? AND revoked IS NULL AND expires>? AND writes=1',
                                   (principal['id'], int(time.time()))).fetchone())

    def _reserve(self, actor, transport, name, policy):
        now = int(time.time())
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            count = db.execute("SELECT COUNT(*) FROM mcp_audit WHERE at>? AND transport!='preview' AND status!='limited'",
                               (now-60,)).fetchone()[0]
            status = 'pending' if transport == 'preview' or count < policy['rpm'] else 'limited'
            slot = db.execute('INSERT INTO mcp_audit(at,actor,transport,tool,status) VALUES (?,?,?,?,?)',
                              (now, actor, transport, name if name in TOOLS else 'unknown', status)).lastrowid
            db.execute('DELETE FROM mcp_audit WHERE id<=? AND (at<=? OR status=?)',
                       (slot-2000, now-60, 'limited'))
        if status == 'limited':
            raise AppError('请求过于频繁。', 429)
        return slot

    def invoke(self, policy, principal, transport, name, arguments):
        started = time.monotonic()
        slot = self._reserve(principal['id'], transport, name, policy)
        status = 'denied'
        try:
            if name not in policy['tools']:
                raise AppError('未授权的工具。', 403)
            status = 'failed'
            app = self._sandbox() if transport == 'preview' else self.app
            result = ToolCall(app, policy, principal).run(name, arguments)
            status = 'ok'
            return result
        finally:
            with self.storage.connect() as db:
                db.execute('UPDATE mcp_audit SET status=?,ms=? WHERE id=?',
                           (status, int((time.monotonic()-started)*1000), slot))

    def _sandbox(self):
        # A separate dataset, never the regular archive, client, scheduler or notification channels.
        from .server import Application
        from .storage import Storage
        with self._lock:
            if self._preview is None:
                self._temp = tempfile.TemporaryDirectory(prefix='tracelens-preview-')
                sample = Application(Storage(self._temp.name, managed={'tdp_url':'', 'ai_url':''}))
                sample.post('/api/mode', {'mode':'demo'})
                sample.watch.exercise()
                self._example = sample.memory.example(DEMO_SOURCE)
                sample.telemetry.exercise()
                from .exchange import EXAMPLE
                sample.exchange.ingest(DEMO_SOURCE,EXAMPLE['objects'],True)
                self._preview = sample
            return self._preview

    def preview(self, body):
        name = body.get('name')
        if not isinstance(name, str) or name not in TOOLS:
            raise AppError('未知工具。')
        sample = self._sandbox()
        task = sample.watch.dashboard()['tasks'][0]
        case = sample.storage.get(task['last']['case_id'])
        snap = case['snapshots'][0]
        args = body.get('arguments')
        if args is None:
            args = {}
            if name=='get_playbook_template':
                args={'template_id':'outbound'}
            if name=='get_node_metrics':
                args={'playbook_id':'outbound'}
            if name in ('get_playbook','validate_playbook','run_playbook'):
                args={'playbook_id':'outbound'}
                if name=='run_playbook':
                    args.update(case_id=case['id'],snapshot_id=snap['id'])
            if name in ('get_playbook_status','get_playbook_steps','get_playbook_report','stop_playbook'):
                runs=sample.workflows.recent(DEMO_SOURCE)
                if not runs:
                    raise AppError('请先调试 run_playbook。')
                args={'run_id':runs[0]['id']}
            if name in ('get_investigation_score','get_evaluation_details','get_replay_timeline','get_replay_step'):
                runs=sample.collab.recent(DEMO_SOURCE)
                if not runs:
                    raise AppError('请先运行协同调查演练。')
                args={'run_id':runs[0]['id']}
                if name=='get_replay_step':
                    args['seq']=1
            if name=='get_agent_profile':
                args={'profile_id':'network'}
            if name=='get_agent_team':
                args={'team_id':'standard'}
            if name in COLLAB_TOOLS and name!='list_agents':
                # Keep interactive tool previews isolated from real work and the single-agent exercise.
                deadline=time.monotonic()+5
                while sample.agent.active_id and time.monotonic()<deadline:
                    time.sleep(.01)
                if name=='start_collaborative_investigation':
                    args={'case_id':case['id'],'snapshot_id':snap['id'],'mode':'quick'}
                else:
                    runs=sample.collab.recent(DEMO_SOURCE)
                    if not runs:
                        raise AppError('请先运行 start_collaborative_investigation 演练。')
                    args={'run_id':runs[0]['id']}
            if name in GRAPH_TOOLS and 'target' in GRAPH_TOOLS[name][1]:
                args={'target':'c2-demo.example.com'}
                if name=='find_evidence_path':
                    args['destination']='203.0.113.40'
                if name=='get_graph_evidence':
                    graph=ToolCall(sample,DEFAULTS,{'id':'preview','source':DEMO_SOURCE}).run('get_entity_graph',args)
                    args['edge_id']=graph['items'][0]['id']
            if name in FUSION_TOOLS:
                args={'target':'c2-demo.example.com'}
            if name=='get_source_health':
                args={'source_id':'local'}
            if name in ('lookup_indicator','get_intelligence_history','get_intelligence_conflicts','get_indicator_relations'):
                args={'target':'c2-demo.example.com'}
            if name=='search_similar_cases':
                args=self._example['right']
            if name=='compare_cases':
                args={k:self._example[k]['snapshot_id'] for k in ('left','right')}
            if name=='get_knowledge':
                args={'knowledge_id':self._example['knowledge_id']}
            if name in ('get_entity_memory','get_incident_history'):
                args={'target':'192.0.2.10'}
            if name in ('get_case','get_evidence','start_investigation','get_investigation_status'):
                args.update(case_id=case['id'], snapshot_id=snap['id'])
            if name == 'get_evidence':
                args['ref'] = 'E001'
            if name == 'get_investigation_status':
                if not snap.get('agent_runs'):
                    raise AppError('请先在演练中执行 start_investigation。')
                args['run_id'] = snap['agent_runs'][-1]['id']
            if name == 'get_watch_history':
                args['task_id'] = task['id']
            if name in ('investigate_host','investigate_domain'):
                args['target'] = '192.0.2.10' if name == 'investigate_host' else 'c2-demo.example.com'
        policy = {**DEFAULTS, 'tools': list(TOOLS)}
        result = self.invoke(policy, {'id':'preview','source':DEMO_SOURCE}, 'preview', name, args)
        if name in ('start_collaborative_investigation','stop_collaborative_investigation','run_playbook','stop_playbook'):
            deadline=time.monotonic()+5
            while time.monotonic()<deadline:
                with sample.storage.connect() as db:
                    if not db.execute('SELECT 1 FROM investigation_lease WHERE run_id=?',(result['run_id'],)).fetchone():
                        break
                time.sleep(.02)
            result['status']=sample.collab.get(DEMO_SOURCE,result['run_id'])['status']
        return {'arguments': args, 'result': result}

    def status(self):
        now = int(time.time())
        policy = self.policy()
        with self.storage.connect() as db:
            tokens = [{'id': key, 'name': name, 'mode': 'demo' if source == DEMO_SOURCE else 'live',
                       'writes': bool(writes), 'expires': expires, 'seen': seen, 'created': created,
                       'active': not revoked and expires > now, 'revoked': bool(revoked), 'unmasked': bool(unmasked)}
                      for key,name,source,writes,expires,created,seen,revoked,unmasked in db.execute(
                      'SELECT id,name,source,writes,expires,created,seen,revoked,unmasked FROM mcp_tokens ORDER BY rowid DESC')]
            grants={key:(bool(start),bool(stop)) for key,start,stop in db.execute('SELECT * FROM mcp_collab_access')}
            permissions={key:(bool(a),bool(b)) for key,a,b in db.execute('SELECT id,can_start,can_stop FROM mcp_playbook_access')}
            for t in tokens:
                t['playbook_start'],t['playbook_stop']=permissions.get(t['id'],(False,False))
                t['collab_start'],t['collab_stop']=grants.get(t['id'],(False,False))
            audit = [{'at': at, 'actor': actor, 'transport': transport, 'tool': tool, 'status': status, 'ms': ms}
                     for at,actor,transport,tool,status,ms in db.execute(
                     'SELECT at,actor,transport,tool,status,ms FROM mcp_audit ORDER BY id DESC LIMIT 100')]
            count = db.execute("SELECT count(*) FROM mcp_audit WHERE at>=? AND transport!='preview'",(now-86400,)).fetchone()[0]
        return {'policy': policy, 'definitions': definitions(policy), 'tokens': tokens, 'audit': audit, 'now': now,
                'calls': count, 'live_ready': bool(self.live_source()), 'connection': self.connection(),
                'live_source': self.live_source(), 'write_tools': sorted(WRITES)}

    def connection(self):
        if self.origin:
            return {'transport':'http', 'url':self.origin + '/mcp'}
        if getattr(sys, 'frozen', False):
            exe = Path(sys.executable)
            if sys.platform == 'win32':
                exe = exe.with_name('TraceLens-MCP.exe')
            args = ['--mcp']
        else:
            exe = Path(sys.executable)
            script = Path(__file__).resolve().parents[1]/'run.py'
            args = [str(script), '--mcp'] if script.is_file() else ['-m', 'tracelens.server', '--mcp']
        return {'transport':'stdio', 'command':str(exe), 'args':args + ['--data-dir', str(self.storage.directory)]}
