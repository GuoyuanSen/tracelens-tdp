"""Allowlisted MCP tools and projections. Never serialize an unfiltered TDP or case document."""
from datetime import date
import hashlib
import hmac
import json
import re
import time

from .agent import snapshot_for
from .demo import DEMO_SOURCE, DemoClient
from .evidence import canonical_target
from .investigation import analyze
from .indicators import normalize
from .tdp import AppError, TDPClient
from .watch import day_key

WRITES = {'investigate_host', 'investigate_domain', 'start_investigation'}
IDENT = {'type': 'string', 'pattern': '^[0-9a-f]{32}$'}
LIMIT = {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 50, 'description': '最多返回的记录数'}}
WINDOW = {'hours': {'type': 'integer', 'minimum': 1, 'maximum': 168, 'description': '最近几小时，默认不超过 24 小时'}}
CASE = {'case_id': IDENT, 'snapshot_id': IDENT}
TARGET = {'target': {'type': 'string', 'minLength': 1, 'maxLength': 253,
                     'description': '精确 IP、完整域名，或同一令牌先前返回的对象代号'}}
INTEL_TOOLS = {
    'list_data_sources': ('列出当前来源可用的数据源类型，不返回地址或凭据', LIMIT, []),
    'get_source_health': ('读取最近的连接状态，不发出测试请求',
        {'source_id':{'type':'string','enum':['tdp','local','threatbook']}},['source_id']),
    'lookup_indicator': ('在当前平台的本地库和缓存中精确查询 IP、域名或哈希', {**TARGET,**LIMIT},['target']),
    'get_intelligence_history': ('查看指标历史判定与有效期', {**TARGET,**LIMIT},['target']),
    'get_intelligence_conflicts': ('查看来源冲突、独立来源计数及历史研判提示', TARGET,['target']),
    'get_indicator_relations': ('查看当前工作区内的关联档案和对象代号', {**TARGET,**LIMIT},['target']),
}
TOOLS = {
    **INTEL_TOOLS,
    'search_similar_cases': ('查找可解释的相似历史快照，分数仅用于排序', {**CASE, **LIMIT}, ['case_id','snapshot_id']),
    'get_entity_memory': ('按 IP、域名或哈希查看历史活动和关联对象', {**TARGET, **LIMIT}, ['target']),
    'get_incident_history': ('查询对象涉及的有效人工确认事件', {**TARGET, **LIMIT}, ['target']),
    'search_knowledge': ('按分类、精确对象或已授权发布摘要查找已审核知识', {**TARGET, **LIMIT,
        'query': {'type':'string','maxLength':100},
        'category': {'type':'string','enum':['investigation','business','response','detection']}}, []),
    'get_knowledge': ('按编号查看已生效知识的结构化依据与使用建议', {'knowledge_id':IDENT}, ['knowledge_id']),
    'compare_cases': ('比较同一平台的两个证据快照', {'left':IDENT,'right':IDENT}, ['left','right']),
    'get_security_overview': ('查询指定时间内的安全态势与主机计数', WINDOW, []),
    'list_alert_hosts': ('按严重程度和页码查询告警主机', {**WINDOW, **LIMIT,
        'page': {'type': 'integer', 'minimum': 1, 'maximum': 10000},
        'severity': {'type': 'integer', 'minimum': 0, 'maximum': 4}}, []),
    'investigate_host': ('查询一个 IP 并在当前工作区新建调查档案', {**TARGET, **WINDOW}, ['target']),
    'investigate_domain': ('精确查询一个完整域名并新建调查档案', {**TARGET, **WINDOW}, ['target']),
    'start_investigation': ('从已有快照启动有限的只读关联查询，保存本地关联档案',
        {**CASE, 'budget': {'type': 'integer', 'minimum': 1, 'maximum': 8},
         'max_depth': {'type': 'integer', 'minimum': 1, 'maximum': 3}}, ['case_id', 'snapshot_id']),
    'get_investigation_status': ('读取一轮调查的进度、停止原因及关联档案',
        {**CASE, 'run_id': IDENT}, ['case_id', 'snapshot_id', 'run_id']),
    'get_evidence': ('按档案、快照和编号读取证据摘要，排除原始载荷与备注',
        {**CASE, 'ref': {'type': 'string', 'pattern': '^E[0-9]{3}$'}}, ['case_id', 'snapshot_id', 'ref']),
    'search_cases': ('列出当前来源最近 200 份档案，可按精确对象筛选', {**TARGET, **LIMIT}, []),
    'get_case': ('查看档案摘要与证据编号，默认最新快照', {**CASE, **LIMIT}, ['case_id']),
    'list_watch_tasks': ('列出当前来源的值守任务、下次执行时间和最近结果', LIMIT, []),
    'get_watch_history': ('查看指定任务最近的复查结果与证据档案', {'task_id': IDENT, **LIMIT}, ['task_id']),
    'get_daily_brief': ('查看 UTC+8 的每日值守简报，默认今天',
        {'day': {'type': 'string', 'format': 'date', 'maxLength': 10}, **LIMIT}, []),
}


def definitions(policy):
    result = []
    for name, (description, fields, required) in TOOLS.items():
        props = {k: dict(v) for k, v in fields.items()}
        for key, limit in [('limit', 'rows'), ('hours', 'hours'), ('budget', 'budget')]:
            if key in props:
                props[key]['maximum'] = policy[limit]
        result.append({'name': name, 'description': description,
                       'inputSchema': {'type': 'object', 'properties': props, 'required': required,
                                       'additionalProperties': False},
                       'annotations': {'readOnlyHint': name not in WRITES, 'destructiveHint': False,
                                       'idempotentHint': name not in WRITES, 'openWorldHint': name in WRITES or
                                       name in ('get_security_overview', 'list_alert_hosts')}})
    return result


def validate(name, args, policy):
    if name not in TOOLS or not isinstance(args, dict):
        raise AppError('工具或参数无效。')
    schema = next(t['inputSchema'] for t in definitions(policy) if t['name'] == name)
    if set(args) - set(schema['properties']) or set(schema['required']) - set(args):
        raise AppError('存在未知参数或缺少必填字段。')
    for key, value in args.items():
        rule = schema['properties'][key]
        if rule['type'] == 'integer':
            if type(value) is not int or not rule['minimum'] <= value <= rule['maximum']:
                raise AppError('整数参数超出允许范围。')
        elif (not isinstance(value, str) or not 1 <= len(value) <= rule.get('maxLength', 64)
              or ('pattern' in rule and not re.fullmatch(rule['pattern'], value))
              or ('enum' in rule and value not in rule['enum'])):
            raise AppError('参数格式错误。')


def pick(item, *keys):
    return {key: item[key] for key in keys if key in item}


def integer(value):
    return value if type(value) is int else None


def known(value, choices):
    return value if isinstance(value, str) and value in choices else 'unknown'


class ToolCall:
    def __init__(self, app, policy, principal, now=None):
        self.app = app
        self.policy = policy
        self.principal = principal
        self.demo = principal['source'] == DEMO_SOURCE
        self.now = int(time.time()) if now is None else now

    def client(self):
        if self.demo:
            return DemoClient(self.app.demo_anchor)
        config = self.app.storage.config()
        if config.get('mode') == 'demo' or not self.principal['source']:
            raise AppError('真实数据授权不可用。')
        client = TDPClient(self.app.sources.bind(config))
        if client.base != self.principal['source']:
            raise AppError('来源已变化，请重新授权。')
        return client

    def label(self, value):
        if not isinstance(value, str) or not value or '%' in value:
            return None
        try:
            normalized, kind = canonical_target(value)
        except AppError:
            return None
        if self.demo or not self.policy['mask']:
            return normalized
        digest = hmac.new(self.principal['digest'].encode(), normalized.encode(), hashlib.sha256).hexdigest()
        alias = kind + '_' + digest[:16]
        self.aliases[alias] = normalized
        return alias

    def resolve(self, value):
        if re.fullmatch(r'(ip|domain)_[a-f0-9]{16}', value):
            with self.app.storage.connect() as db:
                row = db.execute('SELECT target FROM mcp_aliases WHERE owner=? AND alias=? AND expires>?',
                                 (self.principal['id'], value, self.now)).fetchone()
            if not row:
                raise AppError('对象代号无效或已过期。')
            value = row[0]
        if '%' in value:
            raise AppError('不支持带接口范围的地址。')
        return canonical_target(value)

    def case(self, case_id):
        case = self.app.agent.read(case_id)
        if case['source'] != self.principal['source']:
            raise AppError('档案不可用。')
        return case

    def summary(self, case, snap):
        a = snap['analysis']
        refs = [e['ref'] for e in a['evidence']]
        return {'case_id': case['id'], 'snapshot_id': snap['id'], 'target': self.label(case['ip']),
                'kind': a['target_kind'], 'status': case['status'], 'time_from': a['time_from'], 'time_to': a['time_to'],
                'counts': pick(a['summary'], 'events', 'groups', 'remote', 'success', 'lateral'),
                'coverage': pick(a['coverage'], 'partial', 'returned', 'retained', 'reported_total'),
                'refs': refs[:self.limit], 'truncated': len(refs) > self.limit,
                'runs': [pick(r, 'id', 'status', 'used', 'budget') for r in snap.get('agent_runs', [])[-self.limit:]]}

    def paged(self, items):
        return {'items': items[:self.limit], 'truncated': len(items) > self.limit}

    def run(self, name, args):
        validate(name, args, self.policy)
        self.limit = args.get('limit', self.policy['rows'])
        self.aliases = {}
        result = self._invoke(name, args)
        if self.aliases:
            with self.app.storage.connect() as db:
                db.execute('DELETE FROM mcp_aliases WHERE expires<=?', (self.now,))
                db.executemany('INSERT OR REPLACE INTO mcp_aliases VALUES (?,?,?,?)',
                               [(self.principal['id'], alias, target, min(self.now+86400, self.principal['expires']))
                                for alias, target in self.aliases.items()])
        return {'mode': 'demo' if self.demo else 'live', 'masked': not self.demo and self.policy['mask'],
                'observed_at': self.now, **result}

    def _memory_case(self, item):
        decision = item.get('decision')
        result = pick(item,'case_id','snapshot_id','events','time','partial','score','identity','same_target','reasons')
        result['target'] = self.label(item['target'])
        if decision and decision['active']:
            result.update(verdict=decision['verdict'],expires=decision['expires'])
        return result

    def _memory(self, name, args, source):
        memory = self.app.memory
        if name == 'search_similar_cases':
            with memory.db() as db:
                base = memory.get(db,source,args['snapshot_id'],args['case_id'])
                items = memory.similar(db,source,base,self.limit+1)
            return self.paged([self._memory_case(m) for m in items])
        if name == 'compare_cases':
            diff = memory.compare(source,args['left'],args['right'])
            return {**pick(diff,'score','identity','same_target','reasons'),
                    'left':self._memory_case(diff['left']),'right':self._memory_case(diff['right']),
                    'counts':{kind:{k:len(v) for k,v in groups.items()} for kind,groups in diff['diff'].items()}}
        target = args.get('target')
        if target:
            if re.fullmatch(r'[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64}',target):
                target=target.lower()
            else:
                target=self.resolve(target)[0]
        if name in ('get_entity_memory','get_incident_history'):
            profile=memory.entity(source,target,name=='get_incident_history',self.limit)
            return {**pick(profile,'cases','first','last','total','related_count','truncated'),
                    'identity_count':len(profile['identities']),
                    'timeline':[self._memory_case(t) for t in profile['timeline']],
                    'related':[v for v in map(self.label,profile['related']) if v]}
        def project(entry):
            fields=pick(entry,'id','revision','category','case_id','snapshot_id','origin','verdict','expires')
            fields['refs']=entry['refs'][:self.limit]
            fields['target']=self.label(entry['target'])
            if entry.get('shared_summary') and (self.demo or not self.policy['mask']):
                fields['reviewed_summary']=entry['shared_summary']
            fields['guidance']={'business':'核实变更审批、资产与授权窗口。','detection':'对照检测规则与当前行为。',
                                'response':'检查处置时间与后续同类活动。','investigation':'结合终端记录核对引用证据。'}[entry['category']]
            return fields
        if name=='get_knowledge':
            with memory.db() as db:
                entry=memory._load(db,source,args['knowledge_id'])
                if entry['state']!='approved':
                    raise AppError('知识不可用。')
                return project(entry)
        entries=memory.entries(source,category=args.get('category',''),approved_only=True)
        projected = [project(e) for e in entries if not target or target==e['target']]
        query = args.get('query','').casefold()
        return self.paged([e for e in projected if query in e.get('reviewed_summary','').casefold()])

    def _intel(self,name,args,source):
        if name in ('list_data_sources','get_source_health'):
            if self.demo:
                entries=[{'source_id':'local','enabled':True,'status':'demo'},
                         {'source_id':'tdp','enabled':True,'status':'demo'}]
            else:
                entries=[]
                for item in self.app.sources.public()['items']:
                    if item['kind']=='tdp' and item['url']!=source:
                        continue
                    entries.append({'source_id':item['kind'],'enabled':item['enabled'],'ready':item['ready'],
                                    'used':item['used'],'quota':item['prefs']['quota'],'last':item['last']})
            if name=='list_data_sources':
                return self.paged(entries)
            item=next((x for x in entries if x['source_id']==args['source_id']),None)
            if not item:
                raise AppError('当前来源无此数据源。')
            return item
        target=args['target']
        if re.fullmatch(r'(ip|domain)_[a-f0-9]{16}',target):
            target=self.resolve(target)[0]
        value,kind=normalize(target)
        info=self.app.intel.lookup(source,value)
        # Never pass through provider tags, file references, operator labels or endpoint URLs.
        common={**pick(info,'verdict','priority','counts','expired','duplicates'),
                'indicator_type':kind,'conflict':bool(info['conflicts'])}
        if name=='get_indicator_relations':
            rel=info['relations']
            objects=[v for v in map(self.label,rel['related'][:self.limit]) if v]
            return {'related':objects,'cases':rel['cases'],
                    'timeline':[pick(t,'case_id','snapshot_id','time') for t in rel['timeline'][:self.limit]],
                    'truncated':rel['truncated'] or len(rel['related'])>self.limit or rel['cases']>self.limit}
        if name=='get_intelligence_conflicts':
            return {**common,'reasons':info['conflicts'],'review_count':len(info['confirmations'])}
        history=name=='get_intelligence_history'
        rows=info['history'] if history else info['active']
        result=self.paged([pick(row,'connector','verdict','confidence','first_seen','last_seen','expires_at',
                                'captured','enabled') for row in rows])
        if history and info['history_count']>self.limit:
            result['truncated']=True
        return {**common,**result}

    def _invoke(self, name, args):
        start = self.now - args.get('hours', min(self.policy['hours'], 24))*3600
        source = self.principal['source']
        if name in INTEL_TOOLS:
            return self._intel(name,args,source)
        if name in ('search_similar_cases','get_entity_memory','get_incident_history',
                    'compare_cases','search_knowledge','get_knowledge'):
            return self._memory(name,args,source)
        if name == 'get_security_overview':
            result = self.client().security(start, self.now)
            return {'level': known(result.get('level'), ('INFO','LOW','MEDIUM','HIGH','CRITICAL')),
                    'time_from': start, 'time_to': self.now,
                    **{key: integer(result.get(key)) for key in
                       ('compromised_host_count','unhandled_host_count','block_host_count')}}
        if name == 'list_alert_hosts':
            page = args.get('page', 1)
            data = self.client().hosts(start, self.now, page=page, severity=args.get('severity'))
            items = data['items']
            rows = [{'target': self.label(row.get('machine')), 'severity': integer(row.get('max_severity')),
                     'last_seen': integer(row.get('last_occ_time'))} for row in items[:self.limit]]
            return {'items': rows, 'page': page, 'truncated': len(items) > self.limit,
                    'total': integer((data.get('page') or {}).get('total_num'))}
        if name in ('investigate_host', 'investigate_domain'):
            target, kind = self.resolve(args['target'])
            if kind != ('ip' if name == 'investigate_host' else 'domain'):
                raise AppError('目标类型与工具不匹配。')
            client = self.client()
            data = analyze(target, start, self.now, client.logs(target, start, self.now))
            data['mode'] = client.mode
            if self.demo:
                data['demo_anchor'] = client.anchor
            case = self.app.storage.create(target, client.base, data)
            return self.summary(case, case['snapshots'][0])
        if name == 'search_cases':
            target = self.resolve(args['target'])[0] if 'target' in args else None
            items = [c for c in self.app.storage.list(source) if c['source'] == source and (not target or c['ip'] == target)]
            result = self.paged(items)
            result['items'] = [{'case_id': c['id'], 'target': self.label(c['ip']),
                                **pick(c,'status','updated_at','agent_snapshot')} for c in result['items']]
            return result
        if name == 'get_daily_brief':
            day = args.get('day', day_key(self.now))
            if date.fromisoformat(day).isoformat() != day:
                raise AppError('请使用 YYYY-MM-DD 日期。')
            brief = self.app.watch.brief(day, source=source)
            targets = brief['targets']
            brief['truncated'] = len(targets) > self.limit
            brief['targets'] = [{**t, 'target': self.label(t['target'])} for t in targets[:self.limit]]
            return brief
        if name in ('list_watch_tasks', 'get_watch_history'):
            with self.app.storage.connect() as db:
                tasks = [t for t in self.app.watch.tasks(db) if t['source'] == source]
            if name == 'get_watch_history':
                if not any(t['id']==args['task_id'] for t in tasks):
                    raise AppError('任务不可用。')
                return self.paged([pick(r, 'finished','new','repeat','changed','high','partial','failed',
                                        'after_action','attention','case_id','snapshot_id')
                                   for r in self.app.watch.history(args['task_id'])])
            result = self.paged(tasks)
            summaries = []
            with self.app.storage.connect() as db:
                for task in result['items']:
                    item = {'task_id': task['id'], 'target': self.label(task['target']),
                            **pick(task, 'case_id','snapshot_id','state','due','running','failures')}
                    if task['last']:
                        row = db.execute('SELECT doc FROM watch_runs WHERE id=? AND task=?',
                                         (task['last'],task['id'])).fetchone()
                        if row:
                            item['last'] = pick(json.loads(row[0]), 'finished','failed','partial','attention',
                                                'after_action','case_id','snapshot_id')
                    summaries.append(item)
            result['items'] = summaries
            return result

        case = self.case(args['case_id'])
        snap = snapshot_for(case, args['snapshot_id']) if 'snapshot_id' in args else case['snapshots'][-1]
        if name == 'get_case':
            return self.summary(case, snap)
        if name == 'get_evidence':
            e = next((e for e in snap['analysis']['evidence'] if e['ref'] == args['ref']), None)
            if not e:
                raise AppError('证据不可用。')
            return {'case_id': case['id'], 'snapshot_id': snap['id'], 'ref': e['ref'],
                    'time': integer(e['time']), 'severity': integer(e['severity']),
                    'source': self.label(e['src_ip']), 'destination': self.label(e['dest_ip']),
                    'indicator': self.label(e['indicator']), 'role': pick(e.get('role',{}),'network','security'),
                    'result': known(e['result'], ('success','failed','unknown')),
                    'direction': known(e['direction'], ('in','out','lateral')),
                    'category': known(e['type'], ('c2','rat','trojan','botnet','recon','file','phishing','exploit')),
                    'partial': bool(snap['analysis']['coverage']['partial'])}
        if name == 'start_investigation':
            a = snap['analysis']
            if a['time_to']-a['time_from'] > self.policy['hours']*3600:
                raise AppError('快照窗口超过 MCP 查询限制。')
            self.client()
            opts = {'snapshot_id': snap['id'], 'budget': args.get('budget', self.policy['budget']),
                    'max_depth': args.get('max_depth', 1)}
            hours = (a['time_to'] - a['time_from']) / 3600
            run = self.app.agent.start(case, opts, authorize=lambda: self.app.mcp.may_continue(
                self.principal, hours, opts['budget']))
        else:
            run = next((r for r in snap.get('agent_runs', []) if r['id'] == args['run_id']), None)
            if not run:
                raise AppError('调查轮次不可用。')
        return {'case_id': case['id'], 'snapshot_id': snap['id'], 'run_id': run['id'],
                **pick(run,'status','used','budget','max_depth','remaining','beyond_depth'),
                'steps': [{'target': self.label(t['target']), **pick(t,'case_id','snapshot_id','depth','error',
                                                                    'attention','partial','events')}
                          for t in run['steps'][:self.limit]], 'truncated':len(run['steps'])>self.limit}
