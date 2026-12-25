"""Local-only web workbench. No third-party packages or telemetry."""
import argparse
import hmac
import json
import os
from pathlib import Path
import secrets
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from . import __version__
from .collaboration import Collaboration, report as collaboration_report
from .adviser import Adviser
from .profiles import Profiles
from .models import Models
from .evaluation import Evaluation
from .desk import Desk
from .workflow import Workflows
from .workspace import Workspace
from .market import Market
from .operations import Operations
from .exchange import Exchange
from .graph import Graph
from .telemetry import Telemetry
from .agent import Investigator, snapshot_for
from .ai import evidence_packet, generate
from .demo import DemoClient
from .evidence import canonical_target, enrich, remediation_comparison
from .investigation import analyze, compare, markdown_report
from .storage import Storage
from .connectors import Sources
from .intelligence import Intelligence, report as intelligence_report
from .mcp_gateway import Gateway
from .memory import Memory, memory_report
from .watch import Watch, brief_text
from .tdp import AppError, TDPClient, time_range

STATIC = Path(__file__).parent / 'static'


FILES = {'/': ('index.html', 'text/html; charset=utf-8'),
         '/app.js': ('app.js', 'text/javascript; charset=utf-8'),
         '/ui.js': ('ui.js', 'text/javascript; charset=utf-8'),
         '/memory.js': ('memory.js', 'text/javascript; charset=utf-8'),
         '/memory.css': ('memory.css', 'text/css; charset=utf-8'),
         '/cytoscape.min.js': ('cytoscape.min.js', 'text/javascript; charset=utf-8'),
         '/graph.js': ('graph.js', 'text/javascript; charset=utf-8'),
         '/exchange.js': ('exchange.js', 'text/javascript; charset=utf-8'),
         '/exchange.css': ('exchange.css', 'text/css; charset=utf-8'),
         '/fusion.js': ('fusion.js', 'text/javascript; charset=utf-8'),
         '/fusion.css': ('fusion.css', 'text/css; charset=utf-8'),
         '/intel.js': ('intel.js', 'text/javascript; charset=utf-8'),
         '/intel.css': ('intel.css', 'text/css; charset=utf-8'),
         '/mcp.js': ('mcp.js', 'text/javascript; charset=utf-8'),
         '/mcp.css': ('mcp.css', 'text/css; charset=utf-8'),
         '/watch.js': ('watch.js', 'text/javascript; charset=utf-8'),
         '/watch.css': ('watch.css', 'text/css; charset=utf-8'),
         '/market.js': ('market.js','text/javascript; charset=utf-8'),
         '/operations.js': ('operations.js','text/javascript; charset=utf-8'),
         '/operations.css': ('operations.css','text/css; charset=utf-8'),
         '/shell.js': ('shell.js','text/javascript; charset=utf-8'),
         '/workspace.js': ('workspace.js','text/javascript; charset=utf-8'),
         '/library.js': ('library.js','text/javascript; charset=utf-8'),
         '/product.css': ('product.css','text/css; charset=utf-8'),
         '/scene.svg': ('scene.svg','image/svg+xml'),
         '/desk.js': ('desk.js','text/javascript; charset=utf-8'),
         '/desk.css': ('desk.css','text/css; charset=utf-8'),
         '/playbooks.js': ('playbooks.js', 'text/javascript; charset=utf-8'),
         '/canvas.js': ('canvas.js', 'text/javascript; charset=utf-8'),
         '/playbooks.css': ('playbooks.css', 'text/css; charset=utf-8'),
         '/evaluation.js': ('evaluation.js', 'text/javascript; charset=utf-8'),
         '/evaluation.css': ('evaluation.css', 'text/css; charset=utf-8'),
         '/management.js': ('management.js', 'text/javascript; charset=utf-8'),
         '/management.css': ('management.css', 'text/css; charset=utf-8'),
         '/collab.js': ('collab.js', 'text/javascript; charset=utf-8'),
         '/collab.css': ('collab.css', 'text/css; charset=utf-8'),
         '/agent.js': ('agent.js', 'text/javascript; charset=utf-8'),
         '/style.css': ('style.css', 'text/css; charset=utf-8'),
         '/favicon.svg': ('favicon.svg', 'image/svg+xml')}
RESPONSE_HEADERS = [
    ('Cache-Control', 'no-store'),
    ('X-Content-Type-Options', 'nosniff'),
    ('Referrer-Policy', 'no-referrer'),
    ('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"),
]


class Application:
    def __init__(self, storage, hooks=None, account=None, origin=None, allowed_tdps=(), cloud_allowed=False, team=None):
        self.storage = storage
        self.token = secrets.token_urlsafe(32)
        self.demo_anchor = int(time.time())
        self.sources = Sources(storage, allowed_tdps, cloud_allowed)
        storage.sources = self.sources
        self.memory = Memory(storage, account)
        self.intel = Intelligence(self)
        self.telemetry = Telemetry(self)
        self.exchange = Exchange(self)
        self.graph = Graph(self)
        self.agent = Investigator(storage, self.pivot, self.memory, self.intel, self.telemetry)
        self.watch = Watch(self, hooks)
        self.mcp = Gateway(self, account, origin)
        self.models = Models(self)
        self.profiles = Profiles(self)
        self.adviser = Adviser(self)
        self.collab = Collaboration(self)
        self.desk = Desk(self,account,team)
        self.workflows = Workflows(self)
        self.evaluation = Evaluation(self)
        self.market = Market(self)
        self.ops = Operations(self)
        self.workspace = Workspace(self)

    def client(self):
        config = self.storage.config()
        return DemoClient(self.demo_anchor) if config.get('mode') == 'demo' else TDPClient(self.sources.bind(config))

    def case_client(self, case, analysis):
        if case['source'].startswith('demo:'):
            if not analysis.get('demo_anchor'):
                raise AppError('这份历史演练未保存案例时间锚点，可继续查看和导出；请新建演练后再复查或关联查询。')
            return DemoClient(analysis['demo_anchor'])
        if self.storage.config().get('mode') == 'demo':
            raise AppError('此档案来自真实 TDP，请切换真实模式后继续调查。')
        client = self.client()
        if client.base != case['source']:
            raise AppError('当前平台与该调查来源不同，请切回原平台。')
        return client

    def check_case_source(self, case):
        if not case['source'].startswith('demo:') and case['source']!=self.watch.source():
            raise AppError('档案不属于当前实例，请切回原数据源。',409)

    def pivot(self, case, snapshot_id, value, refs=None):
        target, _ = canonical_target(value)
        origin = snapshot_for(case, snapshot_id)
        analysis = origin['analysis']
        relation = next((item for item in analysis['related_targets'] if item['target'] == target), None)
        if not relation or (refs is not None and (not refs or not set(refs) <= set(relation['evidence']))):
            raise AppError('此目标不是该快照中的关联对象。')
        client = self.case_client(case, analysis)
        start, end = analysis['time_from'], analysis['time_to']
        result = analyze(target, start, end, client.logs(target, start, end))
        result['mode'] = client.mode
        if client.mode == 'demo':
            result['demo_anchor'] = client.anchor
        return self.storage.create_linked(case['id'], snapshot_id, target, case['source'], result,
                                          refs if refs is not None else relation['evidence'])

    def get(self, path):
        if path=='/api/workspace':
            return self.workspace.home()
        if path=='/api/workspace/library':
            return self.workspace.library()
        if path=='/api/workspace/health':
            return self.workspace.health()
        if path=='/api/market':
            return self.market.list(self.intel.scope())
        if path=='/api/ops':
            return self.ops.settings()
        if path=='/api/desk':
            return self.desk.dashboard(self.intel.scope())
        if path=='/api/playbooks':
            return self.workflows.dashboard(self.intel.scope())
        if path=='/api/evaluation':
            return self.evaluation.dashboard(self.intel.scope())
        if path=='/api/management':
            return self.profiles.dashboard()
        if path=='/api/collab':
            return {'runs':self.collab.recent(self.watch.source())}
        if path.startswith('/api/collab/'):
            run=self.collab.get(self.watch.source(),path.split('/')[-1])
            if run.get('playbook'):
                raise AppError('请从剧本执行中心查看该轮次。',409)
            return run
        if path == '/api/sources':
            return {**self.sources.public(),'scope':self.intel.scope()}
        if path == '/api/exchange':
            return self.exchange.dashboard(self.intel.scope())
        if path == '/api/telemetry':
            return self.telemetry.dashboard()
        if path == '/api/intel':
            return self.intel.dashboard()
        if path == '/api/mcp':
            return self.mcp.status()
        if path == '/api/bootstrap':
            return {'token': self.token, 'version': __version__, 'config': self.storage.public_config(), 'identity': self.workspace.identity()}
        if path == '/api/watch':
            return self.watch.dashboard()
        if path.startswith('/api/watch/history/'):
            return self.watch.history(path.split('/')[-1],self.watch.source())
        if path.startswith('/api/watch/brief/'):
            brief = self.watch.brief(path.split('/')[-1])
            return {'brief': brief, 'markdown': brief_text(brief, self.watch.source())}
        if path == '/api/cases':
            scope=self.watch.source()
            entries=self.storage.list(scope)
            with self.storage.connect() as db:
                latest=dict(db.execute('''SELECT cid,id FROM collaborations WHERE rowid IN
                    (SELECT MAX(rowid) FROM collaborations WHERE scope=? AND id NOT IN (SELECT id FROM playbook_runs) GROUP BY cid)''',(scope,)))
            for entry in entries:
                if entry['id'] in latest:
                    entry['collab_run']=latest[entry['id']]
            return entries
        if path.startswith('/api/cases/'):
            bits = path.strip('/').split('/')
            case = self.agent.read(bits[2])
            self.check_case_source(case)
            if len(bits) == 5 and bits[3] == 'agent':
                snap = snapshot_for(case, bits[4])
                return {'runs': snap.get('agent_runs', [])}
            if len(bits) == 3:
                case['playbook_runs']=self.workflows.recent(case['source'],case['id'])
                case['collab_runs']=self.collab.recent(case['source'],case['id'])
                return case
            if len(bits) in (4,5) and bits[3] == 'export':
                snap = snapshot_for(case,bits[4]) if len(bits)==5 else case['snapshots'][-1]
                if len(bits)==5:
                    case=dict(case,snapshots=[snap])
                context = self.memory.recall(case['source'],snap['analysis'],snap['id'])
                intel = self.intel.context(case['source'],snap['analysis'])
                rounds = self.collab.recent(case['source'],case['id'],snap['id'])
                team = collaboration_report(self.collab.get(case['source'],rounds[0]['id'])) if rounds else ''
                return {'markdown': markdown_report(case) + memory_report(context) + intelligence_report(intel) + self.telemetry.report(case['source'],snap['analysis'])
                        + self.graph.report(case['source'],snap['analysis']) + '\n' + team}
            if len(bits) == 4 and bits[3] in ('ai-preview','ai-memory-preview'):
                current=case['snapshots'][-1]
                packet=evidence_packet(current['analysis'])
                if bits[3]=='ai-memory-preview':
                    packet['history']=self.memory.ai_context(case['source'],current['analysis'],current['id'])
                    packet['history']['intelligence']=self.intel.context(case['source'],current['analysis'])
                return {'endpoint': self.storage.config().get('ai_url', ''),
                        'packet': packet,
                        'snapshot_id': case['snapshots'][-1]['id']}
        raise AppError('资源不存在。', 404)

    def post(self, path, body):
        if path.startswith('/api/workspace/'):
            return self.workspace.change(path.split('/')[-1],body)
        if path.startswith('/api/market/'):
            return self.market.dispatch(path.split('/')[-1],body)
        if path=='/api/ops/query':
            return self.ops.query(self.intel.check_scope(body),body)
        if path.startswith('/api/desk/'):
            return self.desk.dispatch(path.split('/')[-1],body)
        if path.startswith('/api/playbooks/'):
            return self.workflows.dispatch(path.split('/')[-1],body)
        if path.startswith('/api/evaluation/'):
            return self.evaluation.dispatch(path.split('/')[-1],body)
        if path.startswith('/api/management/'):
            return self.profiles.dispatch(path.split('/')[-1],body)
        if path.startswith('/api/collab/'):
            action=path.split('/')[-1]
            scope=self.watch.source()
            key=body.get('run_id')
            if key and self.collab.get(scope,key).get('playbook'):
                raise AppError('请使用剧本执行中心控制此任务。',409)
            if action in ('pause','resume','stop'):
                return self.collab.control(scope,key,action)
            if action=='retry':
                return self.collab.retry(scope,key,body.get('role'))
            if action=='report':
                return {'markdown':collaboration_report(self.collab.get(scope,key))}
            if action not in ('start','preview','advise') or not isinstance(body.get('case_id'),str):
                raise AppError('协同操作无效。')
            case=self.storage.get(body['case_id'])
            if scope!=case['source']:
                raise AppError('当前平台不可使用该档案。',409)
            snap=snapshot_for(case,body.get('snapshot_id'))
            if action=='start':
                if set(body)-{'case_id','snapshot_id','mode','approval','team'}:
                    raise AppError('协同调查不接受自定义目标或工具。')
                return self.collab.start(case,snap,body.get('mode','standard'),approval=body.get('approval'),team=body.get('team','standard'))
            run=self.collab.get(scope,key) if key else None
            if action=='preview':
                return self.adviser.issue(case,snap,body.get('role'),run,body.get('team','standard'))
            if not run:
                raise AppError('请指定要辅助核对的调查。')
            return self.adviser.attach(case,snap,body.get('role'),body.get('approval'),run)
        if path=='/api/sources/offline':
            return self.sources.mode(body.get('offline'))
        if path=='/api/sources/save':
            return self.sources.save(body)
        if path=='/api/sources/select':
            return self.sources.select(body.get('id'))
        if path=='/api/sources/test':
            return self.sources.test(body.get('id'))
        if path == '/api/graph/record':
            return self.graph.record(body)
        if path == '/api/graph':
            return self.graph.query(body)
        if path.startswith('/api/exchange/'):
            return self.exchange.dispatch(path.split('/')[-1],body)
        if path.startswith('/api/telemetry/'):
            return self.telemetry.dispatch(path.split('/')[-1],body)
        if path.startswith('/api/intel/'):
            return self.intel.dispatch(path.split('/')[-1],body)
        if path.startswith('/api/memory/'):
            return self.memory.dispatch(self.watch.source(),path.split('/')[-1],body)
        if path == '/api/mcp/policy':
            return self.mcp.configure(body)
        if path == '/api/mcp/tokens':
            return self.mcp.issue(body)
        if path == '/api/mcp/revoke':
            return self.mcp.revoke(body.get('id'))
        if path == '/api/mcp/preview':
            return self.mcp.preview(body)
        if path == '/api/watch':
            return self.watch.create(body)
        if path == '/api/watch/channel':
            return self.watch.channels.configure(body)
        if path == '/api/watch/demo':
            if self.storage.config().get('mode') != 'demo':
                raise AppError('请先进入合成演练。')
            return self.watch.exercise()
        if path.startswith('/api/watch/'):
            parts = path.strip('/').split('/')
            if len(parts) != 4:
                raise AppError('操作不存在。', 404)
            if parts[3] == 'run':
                return self.watch.run(parts[2], manual=True)
            return self.watch.control(parts[2], parts[3], body)
        if path == '/api/mode':
            return self.storage.save_config({'mode': body.get('mode')})
        if path == '/api/config':
            return self.storage.save_config(body)
        if path == '/api/connection/test':
            now = int(time.time())
            start = now - 86400
            return {'data': self.client().security(start, now), 'checked_at': now}
        if path in ('/api/security', '/api/hosts', '/api/investigate'):
            start, end = time_range(body.get('time_from'), body.get('time_to'))
            client = self.client()
            if path == '/api/security':
                return client.security(start, end)
            if path == '/api/hosts':
                return client.hosts(start, end, body.get('keyword', ''), body.get('page', 1), body.get('severity'))
            if 'expected_source' in body and body['expected_source'] != ('demo:' if client.mode == 'demo' else client.base):
                raise AppError('调查来源已变化，请刷新后确认。', 409)
            ip, kind = canonical_target(body.get('ip', ''))
            analysis = analyze(ip, start, end, client.logs(ip, start, end))
            analysis['mode'] = getattr(client, 'mode', 'live')
            if analysis['mode'] == 'demo':
                analysis['demo_anchor'] = self.demo_anchor
            return self.storage.create(ip, client.base, analysis)
        parts = path.strip('/').split('/')
        if len(parts) != 4 or parts[:2] != ['api', 'cases']:
            raise AppError('操作不存在。', 404)
        case_id, action = parts[2:]
        case = self.storage.get(case_id)
        self.check_case_source(case)
        if action == 'pivot':
            return self.pivot(case, body.get('snapshot_id'), body.get('target', ''))
        if action == 'agent':
            snap = snapshot_for(case, body.get('snapshot_id'))
            self.case_client(case, snap['analysis'])
            return self.agent.start(case, body)
        if action == 'agent-stop':
            return self.agent.stop(case, body)
        if action == 'remediation':
            performed = body.get('performed_at')
            if type(performed) is not int or not 0 < performed <= int(time.time()):
                raise AppError('处置时间必须是已经发生的时间。')
            record = {'id': uuid.uuid4().hex, 'performed_at': performed, 'recorded_at': int(time.time()), 'executed_by_tool': False}
            for key in ('action', 'scope', 'verification'):
                value = body.get(key)
                if not isinstance(value, str) or not value.strip() or len(value) > 3000:
                    raise AppError('请填写处置动作、对象范围及执行依据，每项不超过 3000 字。')
                record[key] = value.strip()
            return self.storage.mutate(case_id, lambda item: item['remediations'].append(record))
        if action == 'note':
            text = body.get('text', '')
            if not isinstance(text, str) or not text.strip() or len(text) > 5000:
                raise AppError('记录内容不能为空，且不能超过 5000 字。')
            return self.storage.mutate(case_id, lambda item: item['notes'].append(
                {'created_at': int(time.time()), 'text': text.strip()}))
        if action == 'status':
            if 'auditor' in self.desk.info()['roles']:
                raise AppError('当前账号无权修改档案状态。',403)
            status = body.get('status')
            if status not in ('investigating', 'monitoring', 'closed'):
                raise AppError('调查状态不合法。')
            def update(item):
                item['status'] = status
                item['notes'].append({'created_at': int(time.time()), 'text': '人工更新调查状态为：' + status})
            return self.storage.mutate(case_id, update)
        if action == 'recheck':
            start, end = time_range(body.get('time_from'), body.get('time_to'))
            previous = case['snapshots'][-1]['analysis']
            remediation = None
            baseline = previous
            if body.get('remediation_id'):
                remediation = next((r for r in case['remediations'] if r['id'] == body['remediation_id']), None)
                origin = next((s for s in case['snapshots'] if s['id'] == body.get('baseline_snapshot_id')), None)
                if remediation is None or origin is None:
                    raise AppError('处置记录或基准快照不存在。')
                baseline = origin['analysis']
                if start < remediation['performed_at']:
                    raise AppError('复查窗口不能早于选定的处置时间。')
            elif start < previous['time_to']:
                raise AppError('复查应选择不早于上次查询结束时间的后续窗口。')
            client = self.case_client(case, baseline)
            analysis = analyze(case['ip'], start, end, client.logs(case['ip'], start, end))
            analysis['mode'] = getattr(client, 'mode', 'live')
            if analysis['mode'] == 'demo':
                analysis['demo_anchor'] = client.anchor
            enrich(analysis, case['source'], int(time.time()))
            comparison = remediation_comparison(baseline, analysis, remediation) if remediation else None
            expected = case['snapshots'][-1]['id']
            def append(item):
                if item['snapshots'][-1]['id'] != expected:
                    raise AppError('调查已被其他请求更新，请刷新后再复查。', 409)
                item['snapshots'].append({'id': uuid.uuid4().hex, 'created_at': int(time.time()), 'kind': 'recheck',
                                          'analysis': analysis, 'comparison': compare(baseline, analysis),
                                          'remediation_comparison': comparison,
                                          'baseline_snapshot_id': body.get('baseline_snapshot_id') if remediation else expected})
            return self.storage.mutate(case_id, append)
        if action == 'ai':
            if self.sources.offline():
                raise AppError('离线模式下无法连接模型。',403)
            if case['source'].startswith('demo:'):
                raise AppError('案例演练使用本地规则，不发送合成数据到模型服务。')
            snapshot = case['snapshots'][-1]
            config = self.storage.config()
            if body.get('consent') is not True or body.get('endpoint') != config.get('ai_url'):
                raise AppError('请确认将证据摘要发送到当前配置的模型服务。')
            if body.get('snapshot_id') != snapshot['id']:
                raise AppError('证据已变化，请重新预览后再分析。', 409)
            history=None
            if 'history' in body:
                history=self.memory.ai_context(case['source'],snapshot['analysis'],snapshot['id'])
                history['intelligence']=self.intel.context(case['source'],snapshot['analysis'])
                if body['history'] != history:
                    raise AppError('历史研判或知识已更新，请重新预览。',409)
            result = self.models.classic(generate,config,snapshot['analysis'],history)
            if history is not None:
                result['history_ids']=[k['id'] for k in history['knowledge']]
            result['created_at'] = int(time.time())
            def attach(item):
                target = next((s for s in item['snapshots'] if s['id'] == snapshot['id']), None)
                if target is None:
                    raise AppError('调查快照不存在。', 409)
                target['ai'] = result
            return self.storage.mutate(case_id, attach)
        raise AppError('操作不存在。', 404)


class Handler(BaseHTTPRequestHandler):
    server_version = 'TraceLens/' + __version__
    def log_message(self, format, *args):
        # Do not log URLs, payloads, keys, IP evidence, or credentials.
        return

    def send(self, status, content, content_type='application/json; charset=utf-8'):
        payload = content if isinstance(content, bytes) else json.dumps(content, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(payload)))
        for key, value in RESPONSE_HEADERS:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(payload)

    def check_origin(self):
        port = self.server.server_port
        allowed = {'127.0.0.1:%s' % port, 'localhost:%s' % port}
        host = self.headers.get('Host', '')
        if host not in allowed:
            raise AppError('仅允许本机访问。', 403)
        origin = self.headers.get('Origin')
        if origin and origin != 'http://' + host:
            raise AppError('不接受跨站请求。', 403)
        if self.headers.get('Sec-Fetch-Site') in ('cross-site', 'same-site'):
            raise AppError('不接受其他站点的请求。', 403)

    def check_token(self):
        if not hmac.compare_digest(self.headers.get('X-TraceLens-Token', ''), self.server.app.token):
            raise AppError('会话已过期，请刷新页面。', 403)

    def do_GET(self):
        try:
            self.check_origin()
            path = urlsplit(self.path).path
            if path.startswith('/api/'):
                if path != '/api/bootstrap':
                    self.check_token()
                self.send(200, self.server.app.get(path))
                return
            if path not in FILES:
                raise AppError('资源不存在。', 404)
            name, mime = FILES[path]
            self.send(200, (STATIC / name).read_bytes(), mime)
        except AppError as exc:
            self.send(exc.status, {'error': str(exc)})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            self.send(500, {'error': '本地服务异常，请检查数据目录与文件权限。'})

    def do_POST(self):
        try:
            self.check_origin()
            self.check_token()
            if self.headers.get('Content-Type', '').split(';')[0] != 'application/json':
                raise AppError('请求必须是 JSON。', 415)
            length = int(self.headers.get('Content-Length', '0'))
            limit=1048576 if urlsplit(self.path).path in ('/api/intel/import','/api/telemetry/import','/api/exchange/import') else 65536
            if not 0 < length <= limit:
                raise AppError('请求大小不合法。', 413)
            self.connection.settimeout(65)
            body = json.loads(self.rfile.read(length))
            if not isinstance(body, dict):
                raise AppError('请求必须是 JSON 对象。')
            self.send(200, self.server.app.post(urlsplit(self.path).path, body))
        except AppError as exc:
            self.send(exc.status, {'error': str(exc)})
        except (ValueError, UnicodeError):
            self.send(400, {'error': '请求格式不正确。'})
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception:
            self.send(500, {'error': '本地服务异常，操作未完成；请重试或检查数据目录。'})


def main():
    parser = argparse.ArgumentParser(description='TraceLens · 威胁透镜 | Security investigation workspace')
    parser.add_argument('--mcp', action='store_true', help='Run only the stdio MCP endpoint')
    parser.add_argument('--port', type=int, default=8765)
    parser.add_argument('--data-dir', default=os.environ.get('TRACELENS_DATA_DIR', str(Path.home() / '.local/share/tracelens-tdp')))
    args = parser.parse_args()
    os.umask(0o077)
    if args.mcp:
        from .mcp_protocol import stdio
        return stdio(Application(Storage(args.data_dir)))
    server = ThreadingHTTPServer(('127.0.0.1', args.port), Handler)
    server.app = Application(Storage(args.data_dir))
    server.app.watch.start()
    print('TraceLens http://127.0.0.1:%s' % server.server_port, flush=True)
    print('Local-only service. Press Ctrl+C to stop.', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.app.watch.stop()
        server.server_close()


if __name__ == '__main__':
    main()
