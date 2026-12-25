"""Allowlisted MCP tools and projections. Never serialize an unfiltered TDP or case document."""
from datetime import date
import hashlib
import hmac
import json
import re
import time

from .agent import snapshot_for
from .analysts import MODES, ROLES
from .demo import DEMO_SOURCE, DemoClient
from .evidence import canonical_target
from .investigation import analyze
from .indicators import normalize
from .providers import FEEDS, PROVIDERS
from .tdp import AppError, TDPClient
from .watch import day_key

WRITES = {'investigate_host', 'investigate_domain', 'start_investigation',
          'start_collaborative_investigation','stop_collaborative_investigation','run_playbook','stop_playbook'}
IDENT = {'type': 'string', 'pattern': '^[0-9a-f]{32}$'}
LIMIT = {'limit': {'type': 'integer', 'minimum': 1, 'maximum': 50, 'description': '最多返回的记录数'}}
WINDOW = {'hours': {'type': 'integer', 'minimum': 1, 'maximum': 168, 'description': '最近几小时，默认不超过 24 小时'}}
CASE = {'case_id': IDENT, 'snapshot_id': IDENT}
TARGET = {'target': {'type': 'string', 'minLength': 1, 'maxLength': 253,
                     'description': '精确 IP、完整域名、受支持的文件哈希，或同一令牌先前返回的对象代号'}}
GRAPH_ARGS = {**TARGET,**WINDOW,**LIMIT,'hops':{'type':'integer','minimum':1,'maximum':2}}
GRAPH_TOOLS = {
    'get_entity_graph':('读取本地关系图谱，节点和关联均使用当前令牌的代号',GRAPH_ARGS,['target']),
    'get_graph_neighbors':('查看一跳相邻对象',GRAPH_ARGS,['target']),
    'find_evidence_path':('查找证据支持的联系，不经过待核实边',
                          {**GRAPH_ARGS,'destination':TARGET['target']},['target','destination']),
    'get_affected_assets':('区分有依据和待核实的关联终端，不能据此判定失陷',GRAPH_ARGS,['target']),
    'get_graph_evidence':('按图谱边代号核对证据引用',
                          {**GRAPH_ARGS,'edge_id':{'type':'string','pattern':'^edge_[a-f0-9]{16}$'}},['target','edge_id']),
    'get_stix_object':('精确匹配当前平台可见的 STIX 对象摘要',{**TARGET,**LIMIT},['target']),
    'list_intel_collections':('列出本地订阅的集合代号，不连接远端',LIMIT,[]),
    'get_intel_sync_status':('查看本地留存的同步状态和周期',LIMIT,[]),
}
FUSION_NAMES = {
    'search_dns_logs':'精确查询本地 DNS 记录和解析结果',
    'get_dns_blocks':'仅返回明确拦截的 DNS 请求',
    'get_domain_hosts':'按域名汇总直接查询的客户端与拦截数',
    'get_endpoint_info':'终端资产与登录记录摘要',
    'get_endpoint_alerts':'读取终端告警摘要',
    'get_process_tree':'按相同设备上唯一的先前 PID 关联父子进程',
    'get_file_evidence':'查询终端文件和指纹证据',
    'get_endpoint_actions':'只读查询已记录的处置历史',
    'get_unified_timeline':'关联本地 TDP、DNS、终端、情报与值守证据',
}
FUSION_TOOLS = {name:(desc,{**TARGET,**LIMIT,**WINDOW},['target']) for name,desc in FUSION_NAMES.items()}
FUSION_TOOLS['compare_intelligence'] = ('对比已缓存的各来源判定和原生统计',{**TARGET,**LIMIT},['target'])
INTEL_TOOLS = {
    'list_data_sources': ('列出当前来源可用的数据源类型，不返回地址或凭据', LIMIT, []),
    'get_source_health': ('读取最近的连接状态，不发出测试请求',
        {'source_id':{'type':'string','enum':['tdp','local',*PROVIDERS,*FEEDS]}},['source_id']),
    'lookup_indicator': ('在当前平台的本地库和缓存中精确查询 IP、域名或哈希', {**TARGET,**LIMIT},['target']),
    'get_intelligence_history': ('查看指标历史判定与有效期', {**TARGET,**LIMIT},['target']),
    'get_intelligence_conflicts': ('查看来源冲突、独立来源计数及历史研判提示', TARGET,['target']),
    'get_indicator_relations': ('查看当前工作区内的关联档案和对象代号', {**TARGET,**LIMIT},['target']),
}
PROFILE_ID={'type':'string','pattern':'^[a-z0-9_-]{1,40}$'}
MANAGEMENT_TOOLS={
    'list_agent_profiles':('列出角色代号、基础类型和版本，不返回自定义文本',LIMIT,[]),
    'get_agent_profile':('查看角色的内置只读能力、来源和策略',{'profile_id':PROFILE_ID},['profile_id']),
    'list_agent_teams':('列出调查团队代号、启用状态和版本',LIMIT,[]),
    'get_agent_team':('查看团队阶段和成员代号',{'team_id':PROFILE_ID},['team_id']),
    'get_model_status':('查看工作区模型配置可用状态，不向模型发起连接',LIMIT,[]),
    'get_model_usage':('查看 UTC+8 当日模型用量摘要',LIMIT,[]),
}
RUN = {'run_id':IDENT}
PLAY = {'playbook_id':PROFILE_ID,'version':{'type':'integer','minimum':1,'maximum':1000000}}
OPS_ARGS={'days':{'type':'integer','minimum':1,'maximum':365},**LIMIT}
OPS_TOOLS={
    'list_playbook_templates':('列出当前可用的剧本模板代号和来源',LIMIT,[]),
    'get_playbook_template':('读取模板节点类型、依赖及权限摘要',{'template_id':PROFILE_ID},['template_id']),
    'list_installed_templates':('查看已安装模板版本，不返回工作区草稿',LIMIT,[]),
    'get_operations_overview':('汇总当前平台剧本完成情况和耗时',OPS_ARGS,[]),
    'get_playbook_metrics':('按剧本版本统计执行、失败和重试',OPS_ARGS,[]),
    'get_node_metrics':('查询指定剧本的节点耗时分位数与失败率',{**OPS_ARGS,**PLAY},['playbook_id']),
    'get_role_contributions':('汇总流程中分析角色的证据贡献与模型用量',OPS_ARGS,[]),
    'get_workflow_efficiency':('查看流程关联任务的响应和逾期统计',OPS_ARGS,[]),
    'get_operations_trends':('读取按日、周或月聚合的趋势',
        {**OPS_ARGS,'grain':{'type':'string','enum':['day','week','month']}},[]),
    'get_workflow_bottlenecks':('查看流程改进建议类别及关联数量',OPS_ARGS,[]),
}
DESK_TOOLS={
    'list_my_tasks':('当前账号可以办理的协作待办',LIMIT,[]),
    'list_review_queue':('当前账号可以审批的任务',LIMIT,[]),
    'list_issued_tasks':('当前账号发起的协作任务',LIMIT,[]),
    'list_overdue_tasks':('可见的已超时任务',LIMIT,[]),
    'get_approval_status':('查询可见任务的票数与状态，可按任务编号筛选',{**LIMIT,'task_id':IDENT},[]),
    'get_task_activity':('查看协作事件类型与时间，可按任务编号筛选',{**LIMIT,'task_id':IDENT},[]),
    'get_task_stats':('当前授权范围内的协作统计',{},[]),
    'list_task_notices':('读取通知类型、时间和已读状态，不改变已读状态',LIMIT,[]),
}
PLAYBOOK_TOOLS={
    'list_playbooks':('列出已发布的剧本代号、版本和启用状态',LIMIT,[]),
    'get_playbook':('查看已发布流程的节点类型和结构摘要',{**PLAY,**LIMIT},['playbook_id']),
    'validate_playbook':('只读检查已保存剧本，不接受外部流程定义',PLAY,['playbook_id']),
    'run_playbook':('用授权快照启动令牌签发时已开放的剧本，不调用模型',
                    {**PLAY,**CASE},['playbook_id','case_id','snapshot_id']),
    'get_playbook_status':('读取剧本执行状态和进度',RUN,['run_id']),
    'get_playbook_steps':('读取脱敏的步骤、路径和状态',{**RUN,**LIMIT},['run_id']),
    'get_playbook_report':('读取剧本结论分类、质量和证据引用代号',{**RUN,**LIMIT},['run_id']),
    'stop_playbook':('停止本令牌启动的剧本，保留已存证据',RUN,['run_id']),
}
EVAL_PERIOD = {'days':{'type':'integer','minimum':1,'maximum':365}}
EVALUATION_TOOLS={
    'get_investigation_score':('查看已完成协同调查的过程或标注得分及可评权重',RUN,['run_id']),
    'get_evaluation_details':('查看各维度的检查数量、达标数与分值',{**RUN,**LIMIT},['run_id']),
    'get_replay_timeline':('查看本地回放索引，不重跑调查',{**RUN,**LIMIT,
        'after':{'type':'integer','minimum':0,'maximum':1000000}},['run_id']),
    'get_replay_step':('查看步骤的角色状态、发现类型和证据代号',
        {**RUN,**LIMIT,'seq':{'type':'integer','minimum':1,'maximum':1000000}},['run_id','seq']),
    'list_evaluation_cases':('列出可见的评测案例编号及类型',LIMIT,[]),
    'get_model_comparison':('查看已揭晓的对比摘要，省略模型标识及输出',
        {**LIMIT,'comparison_id':IDENT},[]),
    'get_agent_performance':('查看角色版本的运行、失败和缺口计数',{**EVAL_PERIOD,**LIMIT},[]),
    'get_quality_trends':('读取按日期和检查范围分组的质量趋势',{**EVAL_PERIOD,**LIMIT},[]),
}
COLLAB_TOOLS = {
    'list_agents':('列出六个协同角色与分工',LIMIT,[]),
    'start_collaborative_investigation':('从既有快照启动协同调查，遵守共享预算，不调用模型',
        {**CASE,'mode':{'type':'string','enum':list(MODES)},'team_id':PROFILE_ID},['case_id','snapshot_id']),
    'get_investigation_plan':('查看任务依赖、追加查询、深度和复核计划',{**RUN,**LIMIT},['run_id']),
    'get_agent_tasks':('查看各角色状态和执行次数',{**RUN,**LIMIT},['run_id']),
    'get_agent_findings':('查看脱敏的结构化发现和本轮证据编号',{**RUN,**LIMIT},['run_id']),
    'get_evidence_conflicts':('查看交叉复核中的冲突与相反证据编号',{**RUN,**LIMIT},['run_id']),
    'get_collaborative_report':('获取本轮调查状态、判定和引用摘要',{**RUN,**LIMIT},['run_id']),
    'stop_collaborative_investigation':('仅停止本令牌启动的协同调查，保留已有结果',RUN,['run_id']),
}
TOOLS = {
    **INTEL_TOOLS,
    **FUSION_TOOLS,
    **GRAPH_TOOLS,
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
    **COLLAB_TOOLS,
    **MANAGEMENT_TOOLS,
    **EVALUATION_TOOLS,
    **PLAYBOOK_TOOLS,
    **DESK_TOOLS,
    **OPS_TOOLS,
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

    def _fusion(self,name,args,source,start):
        target = args['target']
        if re.fullmatch(r'(ip|domain)_[a-f0-9]{16}',target):
            target = self.resolve(target)[0]
        value,kind = normalize(target)
        if name=='compare_intelligence':
            info = self.app.intel.lookup(source,value)
            items = []
            for row in info['active']:
                item = pick(row,'seq','connector','verdict','confidence','last_seen','expires_at')
                item['native'] = pick(row.get('native',{}),'malicious','suspicious','undetected','harmless',
                                      'abuse_score','reports','days')
                items.append(item)
            return {**self.paged(items),**pick(info,'verdict','priority','conflicts','expired','duplicates')}
        if name=='get_domain_hosts' and kind!='domain':
            raise AppError('需要完整域名。')
        timeline = self.app.telemetry.timeline(source,value,start,self.now,full=name=='get_unified_timeline')
        by_type = {'get_endpoint_info':('asset','login'),'get_endpoint_alerts':('alert',),
                   'get_process_tree':('process',),'get_endpoint_actions':('action',)}
        def include(row):
            if name in by_type:
                return row['type'] in by_type[name]
            if name in ('search_dns_logs','get_dns_blocks'):
                return row['type']=='dns' and row['link']=='exact' and (
                    name=='search_dns_logs' or row['blocked'] is True)
            if name=='get_file_evidence':
                return row['type']=='file' or bool(row.get('hash'))
            return True

        def alias(prefix,raw):
            key = self.principal.get('digest',self.principal['id']).encode()
            return prefix+'_'+hmac.new(key,(prefix+':'+raw).encode(),hashlib.sha256).hexdigest()[:16]

        def project(row):
            result = pick(row,'source','ref','type','time','offset','link','via','shared','blocked','parent',
                          'parent_ambiguous','first','last','count','blocks','case_id','snapshot_id','evidence')
            for key in ('client_ip','dest_ip','domain'):
                if row.get(key):
                    result[key] = self.label(row[key])
            if 'answers' in row:
                result['answers'] = [self.label(v) for v in row['answers'][:8]]
                result['answer_count'] = len(row['answers'])
            if row.get('status') in ('success','failed','pending','blocked','allowed','成功','失败','已登记'):
                result['status'] = row['status']
            if row.get('os'):
                result['os_family'] = next((v for v in ('windows','linux','macos','android','ios')
                                            if row['os'].lower().startswith(v)),'other')
            if row.get('device_id'):
                result['device'] = alias('device',row.get('source','onedns')+':'+row['device_id'])
            if row.get('hash'):
                result['file'] = alias('file',row['hash'])
            if row.get('process'):
                result['process'] = alias('process',row['process'])
            if row.get('severity') in ('critical','high','medium','low',0,1,2,3,4):
                result['severity'] = row['severity']
            return result

        rows = timeline['hosts'] if name=='get_domain_hosts' else [r for r in timeline['events'] if include(r)]
        return {'items':[project(r) for r in rows[-self.limit:]],'time_from':start,'time_to':self.now,
                'truncated':timeline['truncated'] or len(rows)>self.limit}

    def _graph(self,name,args,scope,start):
        from .stixio import active

        def alias(kind,value):
            secret=self.principal.get('digest',self.principal['id']).encode()
            return kind+'_'+hmac.new(secret,value.encode(),hashlib.sha256).hexdigest()[:16]

        def target(raw):
            if re.fullmatch(r'(ip|domain)_[a-f0-9]{16}',raw):
                return self.resolve(raw)[0]
            return normalize(raw)[0]

        if name in ('list_intel_collections','get_intel_sync_status'):
            subs=self.app.exchange.taxii.public(scope)['subscriptions']
            return self.paged([{'collection':alias('collection',r['id']),
                                **(pick(r,'minutes') if name=='list_intel_collections' else
                                   pick(r,'minutes','status','at','due'))} for r in subs])
        value=target(args['target'])
        if name=='get_stix_object':
            self.app.sources.get('local')
            with self.app.storage.connect() as db:
                objs=self.app.exchange.objects(db,scope,value)
            return self.paged([{'object':alias('stix',r['id']),'active':active(r,self.now),
                               **pick(r,'type','verdict','confidence','tlp','revoked')}
                               for _,r in objs if r['tlp'] not in ('RESTRICTED','RED')])
        graph=self.app.graph.build(scope,value,start,self.now,args.get('hops',1))
        edges=graph['edges']
        nodes={n['id']:n for n in graph['nodes']}
        def project(n):
            item={'id':alias('node',n['id']),**pick(n,'kind','risk')}
            if n['kind'] in ('ip','domain'):
                item['target']=self.label(n['value'])
            return item
        def link(e):
            return {**pick(e,'kind','provider','candidate','count','first','last'),
                    'id':alias('edge',e['id']),'source':alias('node',e['source']),'target':alias('node',e['target'])}
        def result(rows):
            return {'items':rows[:self.limit],'truncated':graph['truncated'] or len(rows)>self.limit,
                    'time_from':start,'time_to':self.now}
        if name=='get_affected_assets':
            return result([{'asset':alias('node',a['id']),'supported':a['confirmed'],
                            'path':[alias('edge',v) for v in a['path']]} for a in graph['assets']])
        if name=='get_graph_evidence':
            e=next((e for e in edges if alias('edge',e['id'])==args['edge_id']),None)
            if not e:
                raise AppError('当前范围内无此关联。')
            page=result([{'ref':alias('ref',r['ref']),**pick(r,'time','case_id','snapshot_id','evidence','blocked')}
                         for r in e['refs']])
            page['truncated'] |= len(page['items'])<e['count']
            return {**page,'edge':link(e)}
        if name=='find_evidence_path':
            dest=target(args['destination'])
            end=next((n['id'] for n in nodes.values() if n.get('value')==dest),None)
            route=graph['paths'].get(end)
            indexed={e['id']:e for e in edges}
            return {**result([link(indexed[k]) for k in route or []]),'found':route is not None}
        if name=='get_graph_neighbors':
            neighbors={i for e in edges if graph['root'] in (e['source'],e['target'])
                       for i in (e['source'],e['target']) if i!=graph['root']}
            return result([project(n) for k,n in nodes.items() if k in neighbors])
        chosen=[graph['root']]
        selected=[]
        for e in sorted(edges,key=lambda e:graph['root'] not in (e['source'],e['target'])):
            more=[i for i in (e['source'],e['target']) if i not in chosen]
            if len(chosen)+len(more)<=self.limit:
                chosen.extend(more)
                selected.append(link(e))
        page=result(selected)
        page['truncated'] |= len(chosen)<len(nodes)
        return {**page,'root':alias('node',graph['root']),'nodes':[project(nodes[i]) for i in chosen]}

    def _management(self,name,args):
        if name in ('get_model_status','get_model_usage'):
            if self.demo:
                return self.paged([])
            models=self.app.models.public()
            usage=self.app.models.usage()
            if name=='get_model_usage':
                return self.paged([dict(model_id=k,**u) for k,u in usage.items()])
            return self.paged([dict(model_id=k,**pick(v,'enabled','permitted','internal','rev'),
                              **pick(usage[k],'last_at','last_status')) for k,v in models.items()])
        profiles=self.app.profiles.catalog()
        roles=profiles['roles']
        teams=profiles['teams']
        if name=='list_agent_profiles':
            return self.paged([pick(r,'id','base','rev','enabled') for r in roles.values()])
        if name=='list_agent_teams':
            return self.paged([pick(t,'id','rev','enabled','policy') for t in teams.values()])
        if name=='get_agent_profile' and args['profile_id'] in roles:
            r=roles[args['profile_id']]
            return {**pick(r,'id','rev','enabled','base','tools','sources','fields','priority','condition','output','mask'),
                    'strategy':r['model'] if r['model'] in ('local','default') else 'dedicated'}
        if name=='get_agent_team' and args['team_id'] in teams:
            return pick(teams[args['team_id']],'id','rev','enabled','groups','policy')
        raise AppError('没有对应的配置。',404)

    def _collab(self,name,args,source):
        if name=='list_agents':
            return self.paged([{'role':role,'name':r[0],'goal':r[1]} for role,r in ROLES.items()])
        hub=self.app.collab
        if name=='start_collaborative_investigation':
            case=self.case(args['case_id'])
            snap=snapshot_for(case,args['snapshot_id'])
            a=snap['analysis']
            hours=(a['time_to']-a['time_from'])/3600
            if hours>self.policy['hours']:
                raise AppError('快照窗口超过 MCP 查询限制。')
            self.client()
            mode=args.get('mode','standard')
            budget=min(self.policy['budget'],MODES[mode][0])
            r=hub.start(case,snap,mode,self.principal['id'],budget,
                lambda:self.app.mcp.may_continue(self.principal,hours,budget,name),team=args.get('team_id','standard'))
            return {'run_id':r['id'],**pick(r,'status','budget','max_depth','max_reviews')}
        key=args['run_id']
        if hub.get(source,key).get('playbook'):
            raise AppError('请使用剧本工具。',403)
        if name=='stop_collaborative_investigation':
            stopped=hub.control(source,key,'stop',self.principal['id'])
            return {'run_id':key,'status':stopped['status']}
        r=hub.get(source,key)
        if r['time_to']-r['time_from']>self.policy['hours']*3600:
            raise AppError('本轮调查超出令牌可用的时间窗口。',403)
        common={'run_id':key,**pick(r,'status','used','budget','max_depth','max_reviews','remaining'),
                'strategy':r['mode'],'reviews':len(r['reviews'])}
        if name=='get_investigation_plan':
            tasks=[pick(t,'role','depends') for t in r['tasks'].values()]
            return {**common,**self.paged(tasks)}
        if name=='get_agent_tasks':
            return {**common,**self.paged([pick(t,'role','status','at','attempts') for t in r['tasks'].values()])}
        findings=r['findings']
        if name=='get_evidence_conflicts':
            findings=[f for f in findings if f['status']=='conflicted' and f['role']!='reviewer']
        # The three reputation templates contain the literal IOC. Supply a fixed label even in demo.
        labels={'intel_conflict':'有效来源的风险与正常标记相互冲突。',
                'review_intel':'有效来源的风险与正常标记相互冲突。','reputation':'有指标命中有效风险情报。'}
        page=self.paged([{**pick(f,'role','code','status','support','against','next'),
                          'summary':labels.get(f['code'],f['text'])} for f in findings])
        if name=='get_collaborative_report':
            common.update(**pick(r,'verdict','counts','coverage'),gap_count=len(r.get('gaps',[])),
                          conflict_count=len(r.get('conflicts',[])))
        return {**common,**page}

    def _evaluation(self,name,args,scope):
        from . import replay
        from .comparison import summarize
        center=self.app.evaluation
        if name=='list_evaluation_cases':
            return self.paged([pick(c,'id','source','category','version') for c in center.cases(scope)])
        if name=='get_model_comparison':
            if args.get('comparison_id'):
                items=[summarize(center.compare.get(scope,args['comparison_id']))]
            else:
                items=center.compare.recent(scope)
            return self.paged([{**pick(c,'id','at','kind','repeat','version','complete','comparable','cohort'),
                'results':[pick(v,'arm','total','ok','failure_rate','score','citations','facts','ms','tokens',
                                'unsupported','forbidden','reviewed') for v in c['results']]} for c in items if c['revealed']])
        if name in ('get_agent_performance','get_quality_trends'):
            data=center.trends(scope,args.get('days',30))
            page=self.paged(data['agents' if name=='get_agent_performance' else 'daily'])
            page['truncated'] |= data['limited']
            return page
        run=self.app.collab.get(scope,args['run_id'])
        if run['time_to']-run['time_from']>self.policy['hours']*3600:
            raise AppError('调查超过当前查询时间限制。',403)
        if name in ('get_investigation_score','get_evaluation_details'):
            q=center.evaluate(scope,run)
            info=pick(q,'version','basis','score','weight','citation_rate','fact_rate','unsupported','forbidden')
            if name=='get_evaluation_details':
                info.update(self.paged([pick(c,'id','weight','score','passed','total') for c in q['checks']]))
            return info
        with self.app.storage.connect() as db:
            if name=='get_replay_timeline':
                data=replay.timeline(db,scope,run)
                return {'legacy':data['legacy'],**self.paged([pick(e,'seq','at','phase','used','count','added','removed')
                        for e in data['items'] if e['seq']>args.get('after',0)])}
            view=replay.step(db,scope,run,args['seq'])
        if run.get('playbook'):
            for finding in view['findings']:
                finding['role']=run['tasks'][finding['role']]['type']
        return {**pick(view,'phase','seq','legacy','used','budget','status'),
                'tasks':[pick(t,'status','attempts','at') for t in list(view['tasks'].values())[:self.limit]],
                **self.paged([pick(f,'role','code','status','support','against') for f in view['findings']])}

    def _playbook(self,name,args,scope):
        from .playbooks import validate
        hub=self.app.workflows
        library=hub.library
        if name=='list_playbooks':
            return self.paged([pick(b,'id','version','enabled','builtin') for b in library.list(scope) if b['version']])
        if 'playbook_id' in args:
            key=args['playbook_id']
            latest=library.read(scope,key)
            version=args.get('version',latest['version'])
            if not version:
                raise AppError('该剧本尚未发布。',403)
            item=library.read(scope,key,version)
            book=item['book']
            if name=='validate_playbook':
                result=validate(book,self.app.profiles.catalog())
                try:
                    library.published(scope,key,version)
                    from .desk import NODES
                    runnable=not any(n['type'] in NODES or n['config'].get('refresh') for n in book['nodes'])
                except AppError:
                    runnable=False
                return dict(valid=result['valid'],errors=len(result['errors']),runnable=runnable,version=version)
            if name=='get_playbook':
                return {'version':version,'edges':len(book['edges']),'budget':book['budget'],
                        **self.paged([{'type':n['type'],'inputs':sum(e['target']==n['id'] for e in book['edges'])}
                                      for n in book['nodes']])}
            if self.principal['id']!='preview' and self.principal.get('books',{}).get(key)!=version:
                raise AppError('当前令牌未授权这个发布版本。',403)
            a=snapshot_for(self.case(args['case_id']),args['snapshot_id'])['analysis']
            hours=(a['time_to']-a['time_from'])/3600
            if hours>self.policy['hours'] or any(n['config'].get('refresh') for n in book['nodes']):
                raise AppError('仅允许预算内的留存快照，不允许 MCP 刷新平台。',403)
            budget=min(book['budget'],self.policy['budget'])
            r=hub.start(scope,dict(id=key,version=version,**pick(args,'case_id','snapshot_id')),
                        owner=self.principal['id'],trigger='mcp',limit=budget,
                        authorize=lambda:self.app.mcp.may_continue(self.principal,hours,budget,name))
            return {'run_id':r['id'],'status':r['status'],'version':version}
        run=hub.get(scope,args['run_id'])
        if name=='stop_playbook':
            status=self.app.collab.control(scope,run['id'],'stop',self.principal['id'])
            return {'run_id':run['id'],'status':status['status']}
        if run['time_to']-run['time_from']>self.policy['hours']*3600:
            raise AppError('任务超过授权窗口。',403)
        common={'run_id':run['id'],**pick(run,'book_id','book_version','status','used','budget','remaining','dry')}
        if name=='get_playbook_steps':
            return {**common,**self.paged([dict(pick(t,'type','status','attempts'),
                     **pick(run['outputs'].get(k,{}),'branch','count')) for k,t in run['tasks'].items()])}
        if name=='get_playbook_report':
            return {**common,**pick(run,'counts','verdict'), 'quality':pick(run.get('quality',{}),'score','basis','weight'),
                    **self.paged([pick(f,'code','status','support','against') for f in run['findings']])}
        return common

    def _desk(self,name,args,scope):
        from .desk import stats
        desk=self.app.desk
        data=desk.dashboard(scope)
        tasks=data['jobs']
        if 'task_id' in args:
            tasks=[j for j in tasks if j['id']==args['task_id']]
            if not tasks:
                raise AppError('任务不可用。',404)
        if name=='get_task_stats':
            return stats(tasks)
        if name=='get_task_activity':
            keys={j['id'] for j in tasks}
            return self.paged([pick(e,'job','action','at','round') for e in data['events'] if e['job'] in keys])
        if name=='list_task_notices':
            return self.paged([pick(n,'job','at','action','seen') for n in data['notices']])
        filters={'list_my_tasks':lambda j: any(x in j['actions'] for x in ('take','submit','revise','approve')),
                 'list_review_queue':lambda j:'approve' in j['actions'],
                 'list_issued_tasks':lambda j:j['owner']==desk.actor,
                 'list_overdue_tasks':lambda j:j['status']=='overdue',
                 'get_approval_status':lambda j:True}
        return self.paged([dict(pick(j,'id','kind','status','priority','due','round','quorum','trial'),
                           votes=len(j['votes'])) for j in tasks if filters[name](j)])

    def _operations(self,name,args,scope):
        if name in ('list_playbook_templates','get_playbook_template','list_installed_templates'):
            data=self.app.market.list(scope)
            if name=='list_installed_templates':
                return self.paged([pick(i,'id','version','at') for i in data['installed']])
            cards=[pick(x,'id','source','version','nodes','edges','category','permissions','dependencies','kinds')
                   for x in data['items']]
            if name=='get_playbook_template':
                for card in cards:
                    if card['id']==args['template_id']:
                        return card
                raise AppError('模板不可用。',404)
            return self.paged(cards)
        query=dict(days=args.get('days',30),grain=args.get('grain','day'),trial=scope==DEMO_SOURCE)
        if name=='get_node_metrics':
            query.update(book=args['playbook_id'],version=args.get('version'))
        data=self.app.ops.query(scope,query,hours=self.policy['hours'])
        common=pick(data,'limited','trial','start','end','grain')
        if name=='get_operations_overview':
            return dict(common,**data['summary'])
        if name=='get_workflow_efficiency':
            return dict(common,**data['jobs'])
        if name=='get_operations_trends':
            rows=data['trends']
        elif name=='get_playbook_metrics':
            rows=[{k:v for k,v in item.items() if k!='name'} for item in data['books']]
        elif name=='get_node_metrics':
            rows=[pick(n,'kind','visits','failed','retries','samples','mean','p50','p95','heat','failure_rate')
                  for n in data['nodes']]
            if data['books']:
                common['version']=data['books'][0]['version']
        elif name=='get_role_contributions':
            rows=[pick(a,'base','revision','calls','facts','refs','gaps','requests','ms','tokens') for a in data['agents']]
        else:
            rows=[dict(code=x['code'],runs=len(x['runs']),tasks=len(x['tasks'])) for x in data['suggestions']]
        return dict(common,**self.paged(rows))

    def _invoke(self, name, args):
        start = self.now - args.get('hours', min(self.policy['hours'], 24))*3600
        source = self.principal['source']
        if name in OPS_TOOLS:
            return self._operations(name,args,source)
        if name in DESK_TOOLS:
            return self._desk(name,args,source)
        if name in PLAYBOOK_TOOLS:
            return self._playbook(name,args,source)
        if name in EVALUATION_TOOLS:
            return self._evaluation(name,args,source)
        if name in MANAGEMENT_TOOLS:
            return self._management(name,args)
        if name in COLLAB_TOOLS:
            return self._collab(name,args,source)
        if name in GRAPH_TOOLS:
            return self._graph(name,args,source,start)
        if name in FUSION_TOOLS:
            return self._fusion(name,args,source,start)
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
