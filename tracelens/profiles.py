"""Versioned analyst templates and team plans. No executable user code or arbitrary tools."""
import json
import time
import uuid

from .analysts import ROLES, SPECIALISTS, ANALYSTS, gap, finding, review
from .indicators import normalize
from .models import number, string
from .tdp import AppError

TOOLS={'network':'网络通信','dns':'解析与拦截','endpoint':'终端行为','files':'文件指纹',
       'intel':'风险情报','history':'历史研判与知识'}
SOURCES={'tdp':'TDP','onedns':'OneDNS','onesec':'OneSEC','edr':'通用 EDR','intel':'情报库',
         'memory':'调查记忆','knowledge':'已审核知识'}
BY_TOOL={'network':['tdp'],'dns':['onedns'],'endpoint':['onesec','edr'],'files':['onesec','edr'],
         'intel':['intel'],'history':['memory','knowledge']}
FIELDS={'addresses':('src_ip','dest_ip','client_ip','answers','ip'),
        'domain':('domain','indicator','target'),'device':('device_id','hostname'),
        'process':('process','pid','parent'),'hash':('hash',),'time':('time','offset','expires_at')}
TITLES={'addresses':'IP 地址','domain':'域名及指标值','device':'设备标识','process':'进程','hash':'文件指纹','time':'时间'}
ICONS=('agent','globe','sources','monitor','intel','shield','memory','cases','watch','search','clock')
COLORS=('mint','blue','violet','amber','rose','cyan')
SPECIAL=('commander','reviewer')


def defaults():
    roles={}
    for i,(k,(name,goal)) in enumerate(ROLES.items()):
        tools=[] if k in SPECIAL else [k,'history'] if k=='intel' else [k]
        sources=list(SOURCES) if k in SPECIAL else [s for t in tools for s in BY_TOOL[t]]
        roles[k]=dict(id=k,rev=1,name=name,goal=goal,base=k,icon=ICONS[i],
                      color=('mint','blue','cyan','violet','amber','mint')[i],enabled=True,prompt='',
                      tools=tools,sources=sources,fields=list(FIELDS),model='default',priority=50,
                      condition='auto',timeout=60,retries=0,output='balanced',mask=True)
    roles['files']=dict(roles['endpoint'],id='files',name='文件指纹分析',goal='按稳定设备标识核查文件指纹',
                        icon='cases',tools=['files'],fields=['hash','device','time'],condition='matched')
    teams={}
    for key,title,groups,policy in [
        ('standard','标准协同',[list(SPECIALISTS)],'normal'),
        ('triage','日常告警',[['network','intel']],'normal'),
        ('incident','终端失陷核查',[['network','dns'],['endpoint','files'],['intel']],'normal'),
        ('private','企业内网',[list(SPECIALISTS)],'internal'),
        ('offline','纯本地分析',[list(SPECIALISTS)],'local')]:
        teams[key]=dict(id=key,rev=1,name=title,groups=groups,policy=policy,enabled=True)
    return {'roles':roles,'teams':teams}


def options(seq,allowed,minimum=0):
    if (not isinstance(seq,list) or len(seq)<minimum or len(seq)>len(allowed) or
        any(not isinstance(x,str) or x not in allowed for x in seq) or len(seq)!=len(set(seq))):
        raise AppError('能力、来源、字段或成员列表无效，请检查重复项和可用范围。')
    return list(seq)


def validate_role(p,models):
    base=p['base']
    if base not in tuple(ROLES) or p['icon'] not in ICONS or p['color'] not in COLORS:
        raise AppError('角色模板、图标或配色不正确。')
    if base in SPECIAL and (p['id']!=base or not p['enabled'] or p['tools'] or p['condition']!='auto'):
        raise AppError('指挥和复核必须保留，不能替换其内置能力。')
    if type(p['mask']) is not bool or p['condition'] not in ('auto','always','matched','risk'):
        raise AppError('请检查脱敏开关和参与条件。')
    if p['output'] not in ('balanced','risk','gaps'):
        raise AppError('请选择输出重点。')
    if not isinstance(p['model'],str) or p['model'] not in ('local',*models):
        raise AppError('请选择已有模型，或仅使用规则。')
    p['goal']=string(p['goal'],160)
    if (not isinstance(p['prompt'],str) or len(p['prompt'])>2400
            or any(not c.isprintable() and c not in '\r\n\t' for c in p['prompt'])):
        raise AppError('角色提示词最多 2400 个字符。')
    number(p['priority'],1,100)
    number(p['timeout'],2,60)
    number(p['retries'],0,1)
    options(p['fields'],FIELDS)
    options(p['tools'],TOOLS,0 if base in SPECIAL else 1)
    options(p['sources'],SOURCES,1)
    if base not in SPECIAL and any(not set(p['sources']).intersection(BY_TOOL[t]) for t in p['tools']):
        raise AppError('每项能力至少需要一个对应的数据来源。')


def validate_team(p,roles):
    if p['policy'] not in ('normal','internal','local'):
        raise AppError('请选择团队模型策略。')
    groups=p['groups']
    if not isinstance(groups,list) or not 1<=len(groups)<=4 or not all(isinstance(g,list) and g for g in groups):
        raise AppError('团队需要 1–4 个非空阶段。')
    keys=options([k for g in groups for k in g],roles,1)
    if len(keys)>8 or any(k in SPECIAL for k in keys):
        raise AppError('每个团队最多 8 名专业角色，指挥官与复核角色自动加入。')
    if p['enabled'] and not any(roles[k]['enabled'] for k in keys):
        raise AppError('请至少保留一名启用的专业角色。')


def role_rows(p,records):
    """Structural flags and references are always available. Hide unselected data before dispatch."""
    visible={}
    for ref,r in records.items():
        if r['provider'] not in p['sources']:
            continue
        if p['base'] not in SPECIAL and not any(r['provider'] in BY_TOOL[t] for t in p['tools']):
            continue
        row=dict(r)
        for name,keys in FIELDS.items():
            if name not in p['fields']:
                for key in keys:
                    if key in row:
                        row[key]=[] if key=='answers' else ''
        for field in ('indicator','target'):
            if r.get(field):
                try:
                    _,kind=normalize(r[field])
                    group={'ip':'addresses','domain':'domain'}.get(kind,'hash')
                    row[field]=r[field] if group in p['fields'] else ''
                except AppError:
                    row[field]=''
        if r['provider']=='intel' and not row.get('indicator'):
            continue
        if r['provider']=='onedns' and not {'domain','addresses'}<=set(p['fields']):
            continue
        if p['base']=='reviewer' and r['provider'] in ('onedns','onesec','edr','tdp') and type(row.get('time')) is not int:
            continue
        visible[ref]=row
    return visible


def team_rows(profiles,records):
    # Reviewers and downstream stages may use only the union of selected specialist inputs.
    result={}
    for k,p in profiles.items():
        if k in SPECIAL:
            continue
        for ref,row in role_rows(p,records).items():
            entry=result.setdefault(ref,row.copy())
            entry.update({field:value for field,value in row.items() if value not in ('',None,[])})
    return result


def run_role(p,records,flags):
    rows=role_rows(p,records)
    items=[]
    for tool in p['tools']:
        part={k:v for k,v in rows.items() if v['provider'] in BY_TOOL[tool]}
        if tool=='files':
            refs=[k for k,e in part.items() if e.get('hash') and e['link']!='candidate'
                  and e.get('device_id') and not e.get('shared')]
            result=[finding('file','supported','识别出 %d 个可关联的文件指纹。'%
                            len({part[r]['hash'] for r in refs}),refs)] if refs else [
                gap('file_gap','没有身份明确的文件指纹记录。','补充设备标识和文件指纹。')]
        elif tool=='history':
            result=[f for f in ANALYSTS['intel'](part,flags) if f['code'] in ('knowledge','history')]
            if not result and 'intel' not in p['tools']:
                result=[gap('history_gap','没有匹配的有效历史研判。','核对案例适用范围。')]
        else:
            result=ANALYSTS[tool](part,flags)
        for item in result:
            if item not in items:
                items.append(item)
    if p['output']!='balanced':
        first=('conflicted','suspicious') if p['output']=='risk' else ('insufficient',)
        items.sort(key=lambda x:x['status'] not in first)
    return items


def review_role(p,records,findings,flags):
    visible=role_rows(p,records)
    scoped=[f for f in findings if set(f['support']+f['against'])<=visible.keys()]
    result=review(visible,scoped,flags)
    if p['output']!='balanced':
        first=('conflicted','suspicious') if p['output']=='risk' else ('insufficient',)
        result.sort(key=lambda f:f['status'] not in first)
    return result


def participants(run):
    return [k for k in run['tasks'] if k not in SPECIAL]


def state_for(run):
    if 'configuration' in run:
        return run['configuration']
    catalog=defaults()
    return {'team':catalog['teams']['standard'],'roles':{k:catalog['roles'][k] for k in ROLES}}


class Profiles:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS agent_revisions(
                    kind TEXT,id TEXT,rev INTEGER,updated INTEGER,doc TEXT,PRIMARY KEY(kind,id,rev));
            """)

    def catalog(self,db=None):
        if db is None:
            with self.store.connect() as conn:
                return self.catalog(conn)
        data=defaults()
        for kind,key,doc in db.execute('''SELECT kind,id,doc FROM agent_revisions
                  JOIN (SELECT kind,id,max(rev) rev FROM agent_revisions GROUP BY kind,id)
                  USING(kind,id,rev) ORDER BY agent_revisions.rowid'''):
            data[kind][key]=json.loads(doc)
        return data

    def history(self,kind,key):
        if kind not in ('roles','teams') or not isinstance(key,str):
            raise AppError('请选择角色或团队。')
        with self.store.connect() as db:
            items=[dict(json.loads(doc),updated=at) for doc,at in db.execute(
                'SELECT doc,updated FROM agent_revisions WHERE kind=? AND id=? ORDER BY rev DESC LIMIT 50',(kind,key))]
        original=defaults()[kind].get(key)
        if original:
            items.append(dict(original,updated=None))
        if not items:
            raise AppError('版本不存在。',404)
        return items

    def save(self,kind,body):
        if kind not in ('roles','teams') or not isinstance(body,dict):
            raise AppError('请选择角色或团队。')
        models=self.app.models.public()
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            catalog=self.catalog(db)
            key=body.get('id')
            items=catalog[kind]
            if key is not None:
                if not isinstance(key,str) or key not in items or body.get('rev')!=items[key]['rev']:
                    raise AppError('当前版本发生变化，请刷新后重新编辑。',409)
                seed=items[key]
            else:
                template=body.get('base','network') if kind=='roles' else 'standard'
                if not isinstance(template,str) or template not in defaults()[kind] or template in SPECIAL:
                    raise AppError('请选择专业角色模板。')
                seed=defaults()[kind][template]
            if set(body)-set(seed) or ('base' in body and body['base']!=seed.get('base')):
                raise AppError('不支持替换角色基础类型或自定义脚本。')
            p=dict(seed,**body)
            p.update(id=key or uuid.uuid4().hex,rev=seed['rev']+1 if key else 1)
            p['name']=string(p['name'],36)
            if key and type(body.get('rev')) is not int:
                raise AppError('版本号无效。')
            if type(p['enabled']) is not bool:
                raise AppError('启用状态错误。')
            if any(t['name']==p['name'] and t['id']!=key for t in items.values()):
                raise AppError('已有同名配置。',409)
            if kind=='roles':
                validate_role(p,models)
            else:
                validate_team(p,catalog['roles'])
            if not key and len(items)>=60:
                raise AppError('本工作区最多保存 60 项同类配置。')
            db.execute('INSERT INTO agent_revisions VALUES(?,?,?,?,?)',
                       (kind,p['id'],p['rev'],int(time.time()),json.dumps(p)))
            return p

    def restore(self,kind,key,revision,expect):
        saved=next((p for p in self.history(kind,key) if p['rev']==revision),None)
        if not saved:
            raise AppError('未找到历史版本。',404)
        saved.pop('updated')
        return self.save(kind,dict(saved,rev=expect))

    def plan(self,key='standard'):
        catalog=self.catalog()
        if not isinstance(key,str) or key not in catalog['teams']:
            raise AppError('请选择调查团队。')
        team=catalog['teams'][key]
        if not team['enabled']:
            raise AppError('团队已停用。',409)
        roles=catalog['roles']
        groups=[[k for k in g if roles[k]['enabled']] for g in team['groups']]
        groups=[g for g in groups if g]
        if not groups:
            raise AppError('该团队没有可用的专业角色。',409)
        models=self.app.models.public()
        selected={}
        for k in ['commander',*[k for g in groups for k in g],'reviewer']:
            p=dict(roles[k])
            m=models.get(p['model'])
            valid=bool(m and m['enabled'] and m['permitted'] and team['policy']!='local'
                       and (team['policy']!='internal' or m['internal']))
            p.update(model_rev=m['rev'] if m else None,model_label=m['name'] if m else '仅本地规则',ai_ready=valid)
            selected[k]=p
        return {'team':dict(team,groups=groups),'roles':selected}

    def dashboard(self):
        return {**self.catalog(),'models':self.app.models.public(),'usage':self.app.models.usage(),
                'managed':self.app.models.managed,'allowed':sorted(self.app.models.allowed),
                'internal':sorted(self.app.models.internal),'sources':SOURCES,'tools':TOOLS,'fields':TITLES,
                'icons':ICONS,'colors':COLORS,'defaults':{k:list(v) for k,v in defaults().items()},
                'demo':self.app.storage.config().get('mode')=='demo','offline':self.app.sources.offline()}

    def dispatch(self,action,body):
        if action in ('roles','teams'):
            return self.save(action,body)
        if action=='models':
            return self.app.models.save(body)
        if action=='history':
            return {'items':self.history(body.get('kind'),body.get('id'))}
        if action=='restore':
            return self.restore(body.get('kind'),body.get('id'),body.get('revision'),body.get('rev'))
        if action=='debug':
            return self.app.adviser.debug(body)
        if action=='test-preview':
            return self.app.adviser.test_preview(body)
        if action=='test':
            return self.app.adviser.test(body)
        raise AppError('未知管理操作。',404)
