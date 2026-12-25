"""Declarative, allowlisted playbook definitions. Drafts never change a published revision."""
import copy
import json
import re
import time
import uuid
from collections import defaultdict
from .models import string, number
from .tdp import AppError
from .desk import HUMAN, NODES, WORK, SIGN
from .stixio import fingerprint

SCHEMA='tracelens.playbook/1'
GROUPS={
    '触发':{'start':'调查起点'},
    '证据查询':{'network':'TDP 通信','dns':'OneDNS 查询','endpoint':'终端证据','intel':'情报匹配',
              'history':'历史案例','graph':'关系图谱','brief':'值守简报'},
    '人工协作':NODES,
    'Agent':{'agent':'专业角色','team':'调查团队'},
    '逻辑控制':{'if':'条件判断','switch':'按判定分流','parallel':'并行分支','merge':'汇合',
              'filter':'筛选记录','foreach':'逐项分析','stop':'结束'},
    '分析处理':{'extract':'提取指标','fusion':'情报融合','review':'交叉复核','impact':'影响范围',
              'ai':'AI 辅助研判','remediation':'处置后对照'},
    '输出':{'report':'调查报告','archive':'关联档案','gaps':'补证清单','knowledge':'知识候选',
           'stix':'STIX 预览','score':'质量评估'}}
LABELS={k:v for group in GROUPS.values() for k,v in group.items()}
CHECKS={'before_block':'外连早于拦截','connected':'出站已连接','blocked':'DNS 明确拦截',
        'conflict':'情报存在冲突','high':'出现高危记录','identity':'设备身份明确',
        'has_file':'存在文件指纹','complete':'证据覆盖完整','after_action':'处置后再次出现'}
FILTERS={'high':'高危记录','out':'出站活动','dns':'DNS 记录','process':'进程活动',
         'file':'文件指纹','blocked':'明确拦截','exact':'直接命中'}
PORTS={'if':{'yes':'是','no':'否','unknown':'证据不足'},
       'switch':{'supported':'有支持','suspicious':'可疑','conflicted':'冲突','insufficient':'不足'},
       'stop':{}}
CONFIG={'brief':{'days'},'if':{'test'},'filter':{'rule'},'agent':{'profile'},'ai':{'profile'},'team':{'team'},
        'foreach':{'limit','profile'},'network':{'refresh'}}
CONFIG.update({kind:{'minutes','priority','user','unit'} for kind in WORK})
CONFIG.update(approve={'minutes','priority','user','independent'},
              cosign={'minutes','priority','reviewers','quorum','independent'},
              escalate={'user'},notify={'user'})
BOOK_TITLES=[
 ('outbound','异常外连调查','timing','核对解析、进程外连与拦截时序。'),
 ('endpoint','终端失陷研判','outbound','合并网络、终端和情报发现，区分可疑与已证实。'),
 ('phishing','钓鱼邮件事件调查','business','从已提取的域名和文件指纹核查相关访问。'),
 ('file','可疑文件调查','artifact','从指纹关联终端、告警和信誉。'),
 ('dns','DNS 异常调查','timing','对照查询、解析地址及实际拦截。'),
 ('internal','内网异常通信调查','internal','核对通信方向、两端身份与业务背景。'),
 ('exception','告警误报复核','maintenance','核对历史授权的时间与适用范围。'),
 ('conflict','威胁情报冲突复核','dispute','保留来源分歧和相反引用。'),
 ('remediation','处置后复查','partial','核对既有处置声明与后续复查结果。'),
 ('brief','安全运营每日简报','shared','汇总值守结果、影响范围与待核查项。'),
 ('ransom','勒索软件事件调查','artifact','核实可疑文件、终端告警和外连线索，梳理受影响设备。'),
 ('mail_impact','钓鱼邮件影响分析','business','对照已留存的邮件指标、解析和终端行为，核查影响范围。'),
 ('mining','挖矿行为调查','outbound','从出站连接、进程、信誉和历史研判核实挖矿告警。'),
 ('lateral','横向移动调查','internal','核对内网两端身份、进程和通信图谱。'),
 ('dns_tunnel','DNS 隧道告警复核','timing','按已知 DNS 告警复核解析、终端和阻断证据。'),
 ('egress','数据外传告警调查','partial','核查出站活动、关联设备和证据缺口。'),
 ('ioc_batch','IOC 批量回溯','dispute','从当前快照提取指标，逐项匹配本地情报和历史记录。'),
 ('host_followup','失陷主机复查','partial','对照处置记录、后续通信及终端状态，留存人工核查结论。'),
 ('escalated_review','高危告警人工会审','artifact','团队分析后指派核查和审批，可在 Team 中配置独立审批人。'),
 ('weekly','安全运营周报','shared','汇总截至快照日期的七天值守、剧本执行和协作情况。')]


def ports(kind):
    return PORTS.get(kind,{'next':'继续'})


def template(key,title,sample,desc):
    nodes=[]
    edges=[]
    def node(kind,layer,lane=0,label=None,**cfg):
        ident='n'+str(len(nodes)+1)
        nodes.append(dict(id=ident,type=kind,label=label or LABELS[kind],x=layer*222+95,y=220+lane*116,config=cfg))
        return ident
    def edge(a,b,port='next'):
        edges.append(dict(source=a,target=b,port=port))
        return b
    root=node('start',0)
    if key=='outbound':
        split=edge(root,node('parallel',1))
        sources=[edge(split,node(k,2,i-1)) for i,k in enumerate(('network','dns','endpoint'))]
        merge=node('merge',3)
        for a in sources:
            edge(a,merge)
        branch=edge(merge,node('if',4,test='before_block',label='外连早于拦截？'))
        yes=edge(branch,node('agent',5,-1,'追溯进程来源',profile='endpoint'),'yes')
        no=edge(branch,node('network',5,0,'核查拦截后活动'),'no')
        unknown=edge(branch,node('gaps',5,1),'unknown')
        tail=node('merge',6)
        for a in (yes,no,unknown):
            edge(a,tail)
        layer=7
    elif key=='endpoint':
        tail=edge(root,node('team',1,team='incident'))
        split=edge(tail,node('switch',2))
        tail=node('merge',4)
        for i,(port,kind) in enumerate(zip(ports('switch'),('graph','impact','fusion','gaps'))):
            edge(edge(split,node(kind,3,i-1),port),tail)
        layer=5
    else:
        recipes={
            'phishing':('extract','dns','endpoint','intel','foreach'),
            'file':('endpoint','extract','files','intel','impact'),
            'dns':('dns','blocked','endpoint','graph'),
            'internal':('network','history','impact','graph'),
            'exception':('history','network','intel','knowledge'),
            'conflict':('intel','fusion','history','stix'),
            'remediation':('network','remediation','endpoint','gaps'),
            'brief':('brief','team','impact','gaps'),
            'ransom':('files','endpoint','network','intel','impact','gaps'),
            'mail_impact':('dns','endpoint','network','extract','foreach','impact'),
            'mining':('network','endpoint','intel','history','extract','foreach','outgoing','impact','gaps'),
            'lateral':('network','endpoint','graph','impact','history','gaps'),
            'dns_tunnel':('dns','extract','foreach','endpoint','network','graph','gaps'),
            'egress':('network','endpoint','intel','extract','foreach','outgoing','impact','gaps'),
            'ioc_batch':('extract','batch','fusion','graph','gaps'),
            'host_followup':('remediation','network','endpoint','history','gaps','supply','archive'),
            'escalated_review':('incident','fusion','impact','escalate','assign','approve'),
            'weekly':('week','gaps','archive')}
        tail=root
        for layer,kind in enumerate(recipes[key],1):
            item={'team':('team',{'team':'triage'}),'blocked':('filter',{'rule':'blocked'}),
                  'incident':('team',{'team':'incident'}),'week':('brief',{'days':7}),
                  'outgoing':('filter',{'rule':'out'}),'batch':('foreach',{'profile':'intel','limit':20}),
                  'assign':('assign',{'priority':'high','minutes':30}),'approve':('approve',{'priority':'high','minutes':60}),
                  'files':('agent',{'profile':'files'}),'foreach':('foreach',{'profile':'intel','limit':5})}
            k,cfg=item.get(kind,(kind,{}))
            tail=edge(tail,node(k,layer,label={'week':'七日运营汇总','assign':'核查高危告警证据',
                'approve':'复核分析结论','supply':'补充主机复查意见'}.get(kind),**cfg))
        layer+=1
    for k in ('review','report','score','stop'):
        tail=edge(tail,node(k,layer))
        layer+=1
    return dict(schema=SCHEMA,name=title,description=desc,sample=sample,budget=2,nodes=nodes,edges=edges)


TEMPLATES={args[0]:template(*args) for args in BOOK_TITLES}


def example():
    book=copy.deepcopy(TEMPLATES['outbound'])
    book.update(name='外连核查与人工复核',description='核实设备归属，人工确认调查结论后生成报告。')
    chain=[('escalate','逾期提醒负责人',{}),('assign','核实三条记录的设备归属',{'minutes':30,'priority':'high'}),
           ('approve','复核外连时序与证据缺口',{'minutes':60}),('notify','报告生成提醒',{})]
    book['edges']=[e for e in book['edges'] if e['source'] not in ('n12','n13')]
    for i,(kind,title,cfg) in enumerate(chain):
        book['nodes'].append(dict(id=kind,type=kind,label=title,x=120,y=150*i,config=cfg))
    path=['n12','escalate','assign','approve','n13','notify','n14']
    book['edges']+=[dict(source=a,target=b,port='next') for a,b in zip(path,path[1:])]
    return book


def shape(book):
    if (not isinstance(book,dict) or set(book)!={'schema','name','description','sample','budget','nodes','edges'}
            or book['schema']!=SCHEMA):
        raise AppError('请使用 TraceLens 剧本 JSON v1，仅允许定义节点、参数与连线。')
    string(book['name'],64)
    string(book['description'],220,True)
    number(book['budget'],0,8)
    if not isinstance(book['sample'],str) or not re.fullmatch('[a-z0-9_-]{1,40}',book['sample']):
        raise AppError('默认案例编号不合法。')
    if not isinstance(book['nodes'],list) or len(book['nodes'])>60 or not isinstance(book['edges'],list) or len(book['edges'])>140:
        raise AppError('单个剧本最多 60 个节点和 140 条连线。')
    keys=set()
    def valid(key):
        return (isinstance(key,str) and re.fullmatch(r'[a-zA-Z][a-zA-Z0-9_-]{0,39}',key)
                and key not in ('constructor','prototype','toString','valueOf','hasOwnProperty'))
    for n in book['nodes']:
        if (not isinstance(n,dict) or set(n)!={'id','type','label','x','y','config'}
                or not valid(n['id']) or n['id'] in keys or not isinstance(n['type'],str) or n['type'] not in LABELS):
            raise AppError('节点类型、字段或唯一编号无效。')
        keys.add(n['id'])
        string(n['label'],48)
        for axis in ('x','y'):
            number(n[axis],-50000,50000)
        cfg=n['config']
        if not isinstance(cfg,dict) or set(cfg)-CONFIG.get(n['type'],set()):
            raise AppError('节点含有未授权参数。')
        for k,v in cfg.items():
            if k=='days':
                if type(v) is not int or v not in (1,7):
                    raise AppError('仅支持当日或七日汇总。')
            elif k=='minutes':
                number(v,1,43200)
            elif k=='quorum':
                number(v,1,16)
            elif k=='priority':
                if v not in ('high','normal','low'):
                    raise AppError('请选择有效的优先级。')
            elif k=='reviewers':
                if not isinstance(v,list) or len(v)>16 or any(not isinstance(u,str) or
                        not re.fullmatch('[a-z][a-z0-9_-]{0,31}',u) for u in v) or len(set(v))!=len(v):
                    raise AppError('请选择不同的审批人。')
            elif k=='independent':
                if type(v) is not bool:
                    raise AppError('独立复核设置无效。')
            elif k in ('user','unit'):
                string(v,32,True)
            elif k=='limit':
                number(v,1,20)
            elif k=='refresh':
                if type(v) is not bool:
                    raise AppError('刷新开关无效。')
            elif not isinstance(v,str) or not re.fullmatch('[a-zA-Z0-9_-]{1,40}',v):
                raise AppError('节点引用或参数不合法。')
    seen=set()
    for e in book['edges']:
        if (not isinstance(e,dict) or set(e)!={'source','target','port'} or
                not all(valid(x) for x in e.values()) or e['source'] not in keys or e['target'] not in keys):
            raise AppError('连线格式错误或引用了不存在的节点。')
        marker=(e['source'],e['target'],e['port'])
        if marker in seen:
            raise AppError('存在重复连线。')
        seen.add(marker)


def validate(book,catalog):
    shape(book)
    nodes={n['id']:n for n in book['nodes']}
    parents=defaultdict(list)
    children=defaultdict(list)
    errors=[]
    roots=[k for k,n in nodes.items() if n['type']=='start']
    if len(roots)!=1:
        errors.append('必须有且只有一个调查起点。')
    for e in book['edges']:
        parents[e['target']].append(e)
        children[e['source']].append(e)
    for k,n in nodes.items():
        kind=n['type']
        cfg=n['config']
        def issue(text):
            errors.append(n['label']+' ['+k+'] · '+text)
        if kind=='start' and parents[k]:
            issue('起点不应有输入。')
        if kind!='start' and not parents[k]:
            issue('节点不可达。')
        if len(parents[k])>1 and kind!='merge':
            issue('多路输入必须通过汇合节点。')
        if kind=='merge' and len(parents[k])<2:
            issue('汇合至少需要两条输入。')
        plugs=[e['port'] for e in children[k]]
        if set(plugs)!=set(ports(kind)):
            issue('请连接全部出口，包含证据不足分支。' if kind in ('if','switch') else '请检查输出端口。')
        if kind!='parallel' and len(plugs)!=len(set(plugs)):
            issue('一个出口只能连一次，多路同时执行请使用并行节点。')
        if kind in WORK and cfg.get('user') and cfg.get('unit'):
            issue('请选择成员或分组其中一种。')
        if kind=='cosign' and (len(cfg.get('reviewers',[]))<2 or cfg.get('quorum',1)>len(cfg.get('reviewers',[]))):
            issue('请选择至少两名会签人，票数不得超过人数。')
        if kind=='escalate' and any(nodes[e['target']]['type'] not in HUMAN for e in children[k]):
            issue('请将超时升级直接连到一项人工任务。')
        if kind=='parallel' and len(children[k])<2:
            issue('并行节点至少需要两条分支。')
        if kind=='if' and cfg.get('test') not in CHECKS:
            issue('请选择布尔条件。')
        if kind=='filter' and cfg.get('rule') not in FILTERS:
            issue('请选择记录筛选条件。')
        if kind=='foreach' and 'limit' not in cfg:
            issue('请设置逐项分析上限。')
        if cfg.get('refresh') and not book['budget']:
            issue('实时查询需要可用预算。')
        if kind in ('agent','ai','foreach'):
            role=catalog['roles'].get(cfg.get('profile'))
            if not role or not role['enabled'] or (kind!='ai' and role['base'] in ('commander','reviewer')):
                issue('请选择已启用的专业角色。')
            elif kind=='ai' and (role['model']=='local' or role['base']=='commander'):
                issue('请选择允许模型辅助的分析角色。')
        if kind=='team':
            t=catalog['teams'].get(cfg.get('team'))
            if not t or not t['enabled'] or not any(catalog['roles'][p]['enabled'] for g in t['groups'] for p in g):
                issue('请选择有可用成员的团队。')
    indegree={k:len(parents[k]) for k in nodes}
    levels=[]
    current=roots[:1] if roots and indegree[roots[0]]==0 else []
    seen=set()
    while current:
        levels.append(current)
        nxt=[]
        for k in current:
            seen.add(k)
            for e in children[k]:
                to=e['target']
                indegree[to]-=1
                if indegree[to]==0:
                    nxt.append(to)
        current=nxt
    if len(seen)!=len(nodes):
        errors.append('存在循环依赖或不可达节点，请检查连线方向。')
    if not any(n['type']=='stop' for n in nodes.values()):
        errors.append('缺少结束节点。')
    context={}
    for layer in levels:
        for k in layer:
            n=nodes[k]
            incoming=[context[e['source']] for e in parents[k]]
            available=set().union(*incoming)
            if n['type']=='switch' and 'findings' not in available:
                errors.append(n['label']+' · 判定分流需上游分析结果。')
            if n['type']=='foreach' and 'indicators' not in available:
                errors.append(n['label']+' · 逐项分析需要先提取指标。')
            if n['type'] in ('network','dns','endpoint','intel','history','agent','team','review','fusion','remediation','impact','foreach'):
                available.add('findings')
            if n['type']=='extract':
                available.add('indicators')
            context[k]=available
    return {'valid':not errors,'errors':errors,'levels':levels}


def bindings(book,app):
    data=app.profiles.catalog()
    result={}
    for n in book['nodes']:
        cfg=n['config']
        if 'profile' in cfg:
            role=data['roles'][cfg['profile']]
            if n['type']=='ai':
                m=app.models.public().get(role['model'])
                role=dict(role,model_rev=m['rev'] if m else None,
                          available=bool(m and m['enabled'] and m['permitted']))
            result[n['id']]=role
        if 'team' in cfg:
            result[n['id']]=app.profiles.plan(cfg['team'])
    return result


def select(row):
    return {'id':row[0],'name':row[1],'version':row[2],'enabled':bool(row[3]),'updated':row[4],
            'revision':row[5],'builtin':False}


class Library:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        with self.store.connect() as db:
            db.executescript("""
              CREATE TABLE IF NOT EXISTS playbooks(scope TEXT,id TEXT,name TEXT,version INTEGER,enabled INTEGER,
                 updated INTEGER,rev INTEGER,doc TEXT,PRIMARY KEY(scope,id));
              CREATE TABLE IF NOT EXISTS playbook_versions(scope TEXT,id TEXT,version INTEGER,at INTEGER,
                 doc TEXT,bindings TEXT,PRIMARY KEY(scope,id,version));
              CREATE TABLE IF NOT EXISTS playbook_triggers(scope TEXT,id TEXT PRIMARY KEY,book TEXT,version INTEGER,
                 kind TEXT,period INTEGER,due INTEGER,task TEXT,cid TEXT,sid TEXT,enabled INTEGER,last TEXT);
              CREATE TABLE IF NOT EXISTS playbook_queue(scope TEXT,tid TEXT,rid TEXT,cid TEXT,sid TEXT,
                 PRIMARY KEY(scope,tid,rid));
            """)

    def list(self,scope):
        with self.store.connect() as db:
            entries=[select(row) for row in db.execute("""SELECT id,name,version,enabled,updated,rev
                FROM playbooks WHERE scope=? ORDER BY updated DESC,rowid DESC""",(scope,))]
            for item in entries:
                row=db.execute('SELECT doc FROM playbook_versions WHERE scope=? AND id=? AND version=?',
                    (scope,item['id'],item['version'])).fetchone()
                if row:
                    published=json.loads(row[0])
                    item.update(sample=published['sample'],published_name=published['name'],
                                refresh=any(n['config'].get('refresh') for n in published['nodes']))
        return entries+[dict(id=k,name=b['name'],version=1,enabled=True,revision=1,builtin=True,
                             description=b['description'],sample=b['sample']) for k,b in TEMPLATES.items()]

    def read(self,scope,key,version=None):
        if not isinstance(key,str) or (version is not None and (type(version) is not int or version<1)):
            raise AppError('请选择剧本和版本。')
        if key in TEMPLATES and version in (None,1):
            return dict(id=key,version=1,revision=1,builtin=True,enabled=True,book=copy.deepcopy(TEMPLATES[key]),
                        history=[dict(version=1,at=None)])
        with self.store.connect() as db:
            row=db.execute('SELECT id,name,version,enabled,updated,rev,doc FROM playbooks WHERE scope=? AND id=?',
                           (scope,key)).fetchone()
            if not row:
                raise AppError('剧本不存在。',404)
            item=select(row)
            doc=row[6]
            if version is not None:
                saved=db.execute('SELECT doc,bindings FROM playbook_versions WHERE scope=? AND id=? AND version=?',
                                 (scope,key,version)).fetchone()
                if not saved:
                    raise AppError('发布版本不存在。',404)
                doc=saved[0]
                item['binding']=saved[1]
                item['version']=version
            item['history']=[dict(version=v,at=t) for v,t in db.execute(
                'SELECT version,at FROM playbook_versions WHERE scope=? AND id=? ORDER BY version DESC',(scope,key))]
            if hasattr(self.app,'market'):
                item['installed']=bool(db.execute('SELECT 1 FROM template_copies WHERE scope=? AND book=?',(scope,key)).fetchone())
            return dict(item,book=json.loads(doc))

    def write(self,scope,body,publish=False):
        book=body.get('book')
        shape(book)
        key=body.get('id')
        now=int(time.time())
        if key is not None and (not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}',key)):
            raise AppError('内置模板只读，请复制后保存。')
        if publish:
            result=validate(book,self.app.profiles.catalog())
            if not result['valid']:
                raise AppError(result['errors'][0])
            self.app.desk.validate(book)
            bound=fingerprint(bindings(book,self.app))
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            prior=db.execute('SELECT rev,version,enabled FROM playbooks WHERE scope=? AND id=?',(scope,key)).fetchone()
            if key is not None and (not prior or type(body.get('revision')) is not int or body['revision']!=prior[0]):
                raise AppError('草稿已变化，请刷新后编辑。',409)
            key=key or uuid.uuid4().hex
            rev,ver,on=prior or (0,0,0)
            raw=json.dumps(book,ensure_ascii=False)
            if publish:
                ver+=1
                db.execute('INSERT INTO playbook_versions VALUES (?,?,?,?,?,?)',(scope,key,ver,now,raw,bound))
                if ver==1:
                    on=1
            db.execute('INSERT OR REPLACE INTO playbooks VALUES (?,?,?,?,?,?,?,?)',
                       (scope,key,book['name'],ver,on,now,rev+1,raw))
        return {'id':key,'version':ver,'revision':rev+1}

    def enable(self,scope,key,value):
        if type(value) is not bool or not isinstance(key,str):
            raise AppError('开关值不合法。')
        with self.store.connect() as db:
            if not db.execute('UPDATE playbooks SET enabled=? WHERE scope=? AND id=? AND version>0',
                              (value,scope,key)).rowcount:
                raise AppError('只能启停自行发布的剧本。',409)
            if not value:
                db.execute('''DELETE FROM playbook_queue WHERE scope=? AND tid IN
                               (SELECT id FROM playbook_triggers WHERE scope=? AND book=?)''',(scope,scope,key))
        return {'enabled':value}

    def published(self,scope,key,version=None):
        item=self.read(scope,key)
        if not item['enabled'] or not item['version']:
            raise AppError('未发布或已停用。',409)
        item=self.read(scope,key,version if version is not None else item['version'])
        result=validate(item['book'],self.app.profiles.catalog())
        if not result['valid']:
            raise AppError(result['errors'][0],409)
        self.app.desk.validate(item['book'])
        deps=bindings(item['book'],self.app)
        if item.get('binding',fingerprint(deps))!=fingerprint(deps):
            raise AppError('关联角色或团队版本已变化，请复核并重新发布。',409)
        return item,result,deps
