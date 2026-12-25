"""Versioned template snapshots. Only reviewed portable definitions cross accounts."""
import copy
import json
import time
import uuid
from .benchmarks import BUILTINS
from .desk import NODES, scope_key, denied
from .models import string, number
from .playbooks import LABELS, TEMPLATES, validate, bindings, shape
from .profiles import defaults
from .stixio import fingerprint
from .tdp import AppError

CATEGORIES={'network':'网络与外连','endpoint':'终端与文件','intel':'情报与复核','incident':'事件调查','ops':'安全运营'}
GROUPS={'network':('outbound','dns','internal','dns_tunnel','egress'),
        'endpoint':('endpoint','file','host_followup','mining'),
        'intel':('exception','conflict','ioc_batch'),
        'incident':('phishing','ransom','mail_impact','lateral','remediation'),
        'ops':('brief','weekly','escalated_review')}
SOURCES={'network':'TDP','dns':'OneDNS','endpoint':'终端','history':'历史案例','intel':'情报库',
         'fusion':'情报库','brief':'值守','remediation':'复查档案','graph':'关系图谱'}
BINDINGS={'assign','approve','supply','cosign','notify','escalate'}
PUBLIC=('id','version','source','category','at','status','note')


def portable(book,title,description,team):
    # A team revision never inherits the submitter's identifiers, personal sample or node text.
    doc=copy.deepcopy(book)
    doc.update(name=title,description=description)
    if doc['sample'] not in BUILTINS:
        doc['sample']='timing'
    ids={n['id']:'step'+str(i) for i,n in enumerate(doc['nodes'],1)}
    roles=defaults()
    for n in doc['nodes']:
        cfg=n['config']
        if team:
            n.update(id=ids[n['id']],label=LABELS[n['type']])
        for k in ('unit','user'):
            cfg.pop(k,None)
        if 'reviewers' in cfg:
            cfg['reviewers']=[]
        if cfg.get('refresh'):
            cfg['refresh']=False
        for field,group in [('profile','roles'),('team','teams')]:
            if field in cfg and cfg[field] not in roles[group]:
                cfg[field]='unbound'
    if team:
        for edge in doc['edges']:
            for k in ('source','target'):
                edge[k]=ids[edge[k]]
    shape(doc)
    return doc


def describe(book):
    types=[n['type'] for n in book['nodes']]
    deps=set()
    slots=[]
    access={'本地证据'}
    for n in book['nodes']:
        t,c=n['type'],n['config']
        if t in SOURCES:
            deps.add(SOURCES[t])
        if t in BINDINGS:
            slots.append(dict(node=n['id'],field='reviewers' if t=='cosign' else 'recipient',kind=t))
            access.add('人工协作')
        if t=='notify':
            access.add('按订阅提醒')
        if t=='ai':
            access.add('模型逐次授权')
        for key in ('profile','team'):
            if key not in c:
                continue
            value=c[key]
            slots.append(dict(node=n['id'],field=key,kind=t,default=value))
            if key=='team':
                deps.update(('TDP','终端','情报库','OneDNS'))
            else:
                deps.add(SOURCES.get(value,'终端' if value=='files' else '按角色配置'))
    return dict(nodes=len(types),edges=len(book['edges']),kinds=list(dict.fromkeys(types)),
                dependencies=sorted(deps),permissions=sorted(access),slots=slots)


def remap(book,links,app,preview=False):
    if not isinstance(links,dict):
        raise AppError('请核对模板依赖。')
    target=copy.deepcopy(book)
    by_id={n['id']:n for n in target['nodes']}
    for slot in describe(book)['slots']:
        key=slot['node']
        cfg=by_id[key]['config']
        name=slot['field']
        v=links.get(key,slot.get('default'))
        if name in ('team','profile'):
            cfg[name]=v
        elif not preview:
            if name=='reviewers':
                if not isinstance(v,list) or len(v)<2:
                    raise AppError('请重新指定会签成员。')
                cfg['reviewers']=v
            elif not isinstance(v,str) or not v:
                raise AppError('请明确选择办理或通知对象。')
            elif v!='self':
                if v.startswith('unit:') and slot['kind'] in ('assign','supply'):
                    cfg['unit']=string(v[5:],32)
                elif v.startswith('user:'):
                    cfg['user']=string(v[5:],32)
                else:
                    raise AppError('成员映射无效。')
    if preview:
        for n in target['nodes']:
            if n['type']=='cosign':
                n.update(type='approve',config={})
    check=validate(target,app.profiles.catalog())
    if not check['valid']:
        raise AppError(check['errors'][0])
    if not preview:
        app.desk.validate(target)
    return target,check


def delta(old,new):
    if not old:
        return []
    before={n['id']:n for n in old['nodes']}
    after={n['id']:n for n in new['nodes']}
    items=[]
    for key,n in before.items():
        if key not in after:
            items.append('移除 '+n['label'])
        elif any(n[k]!=after[key][k] for k in ('label','type','config')):
            items.append('调整 '+n['label']+' → '+after[key]['label'])
    items+=['新增 '+n['label'] for key,n in after.items() if key not in before]
    if old['edges']!=new['edges']:
        items.append('连线变动')
    if old['budget']!=new['budget']:
        items.append('查询预算变化')
    return items or ['节点与参数未变化']


class Market:
    def __init__(self,app):
        self.app=app
        self.desk=app.desk
        with self.desk.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS templates(scope TEXT,id TEXT,version INTEGER,source TEXT,category TEXT,
                at INTEGER,status TEXT,note TEXT,doc TEXT,PRIMARY KEY(scope,id,version));
            CREATE TABLE IF NOT EXISTS desk.market(scope TEXT,id TEXT,version INTEGER,source TEXT,category TEXT,
                at INTEGER,status TEXT,note TEXT,doc TEXT,author TEXT,reviewer TEXT,decision TEXT,PRIMARY KEY(scope,id,version));
            CREATE TABLE IF NOT EXISTS favorite_templates(scope TEXT,id TEXT,PRIMARY KEY(scope,id));
            CREATE TABLE IF NOT EXISTS template_copies(scope TEXT,id TEXT,version INTEGER,book TEXT,at INTEGER,
                PRIMARY KEY(scope,book));
            """)

    def records(self,db,scope,info):
        for key,book in TEMPLATES.items():
            yield dict(id=key,source='builtin',category=next(g for g,keys in GROUPS.items() if key in keys),
                       version=1,at=None,status='published',note='内置维护版本',book=book)
        for row in db.execute('SELECT * FROM templates WHERE scope=?',(scope_key(scope),)):
            yield dict(zip(PUBLIC,row[1:8]),book=json.loads(row[8]))
        if info['team']:
            for row in db.execute('SELECT * FROM desk.market WHERE scope=?',(scope_key(scope),)):
                mine=row[9]==info['actor']
                if row[6]!='published' and not (mine or info['admin']):
                    continue
                entry=dict(zip(PUBLIC,row[1:8]),book=json.loads(row[8]),mine=mine)
                if info['admin'] or mine:
                    entry.update(author=row[9],reviewer=row[10],decision=row[11])
                yield entry

    def item(self,db,scope,info,key,version=None):
        if version is not None:
            number(version,1,1000000)
        choices=[x for x in self.records(db,scope,info) if x['id']==key and
                 (x['version']==version if version is not None else x['status']=='published')]
        if not choices:
            raise AppError('未找到可用模板。',404)
        return max(choices,key=lambda x:x['version'])

    @staticmethod
    def card(item):
        b=item['book']
        details=describe(b)
        details.pop('slots')
        return dict({k:v for k,v in item.items() if k!='book'},name=b['name'],description=b['description'],
                    digest=fingerprint(b)[:16],**details)

    def list(self,scope):
        with self.desk.connect() as db:
            info=self.desk.info(db)
            fav={k for k, in db.execute('SELECT id FROM favorite_templates WHERE scope=?',(scope,))}
            installs=[dict(id=k,version=v,book=b,at=t) for k,v,b,t in db.execute(
                'SELECT id,version,book,at FROM template_copies WHERE scope=? ORDER BY rowid DESC',(scope,))]
            items={}
            queue=[]
            for entry in self.records(db,scope,info):
                k=entry['id']
                if entry['status']!='published':
                    queue.append(self.card(entry))
                elif k not in items or entry['version']>items[k]['version']:
                    items[k]=entry
            cards=[dict(self.card(v),favorite=k in fav) for k,v in items.items()]
        return dict(scope=scope,items=cards,queue=queue,installed=installs,categories=CATEGORIES,desk=info,
                    books=[b for b in self.app.workflows.library.list(scope) if not b['builtin'] and b['version']])

    def inspect(self,scope,body):
        with self.desk.connect() as db:
            info=self.desk.info(db)
            entry=self.item(db,scope,info,body.get('id'),body.get('version'))
            history=sorted([x for x in self.records(db,scope,info) if x['id']==entry['id']],
                           key=lambda x:-x['version'])
            prior=next((x['book'] for x in history if x['status']=='published' and x['version']<entry['version']),None)
            card=self.card(entry)
            return dict(card,book=entry['book'],slots=describe(entry['book'])['slots'],
                        changes=delta(prior,entry['book']),history=[{k:e[k] for k in PUBLIC} for e in history])

    def submit(self,db,scope,b,info):
        shared=b.get('source')=='team'
        if b.get('source') not in ('team','personal') or (shared and (not info['team'] or
                'auditor' in info['roles'] or b.get('consent') is not True)):
            denied()
        key=b.get('id')
        version=1
        table='desk.market' if shared else 'templates'
        if key is not None:
            if not isinstance(key,str):
                raise AppError('模板编号无效。')
            prior=db.execute('SELECT * FROM '+table+' WHERE scope=? AND id=? ORDER BY version DESC LIMIT 1',
                             (scope_key(scope),key)).fetchone()
            if not prior or (shared and prior[9]!=self.desk.actor):
                denied()
            if prior[6]=='pending' or b.get('base')!=prior[2]:
                raise AppError('版本已变化或仍在审核中。',409)
            version=prior[2]+1
        else:
            key=uuid.uuid4().hex
        title=string(b.get('title'),64)
        desc=string(b.get('description',''),220,True)
        note=string(b.get('note',''),180,True)
        source=self.app.workflows.library.read(scope,b.get('book_id'),number(b.get('book_version'),1,1000000))
        if source['builtin']:
            raise AppError('请选择个人已发布的剧本。')
        doc=portable(source['book'],title,desc,shared)
        if b.get('category') not in tuple(CATEGORIES):
            raise AppError('请选择适用场景。')
        row=(scope_key(scope),key,version,b['source'],b['category'],int(time.time()),
             'pending' if shared else 'published',note,json.dumps(doc,ensure_ascii=False))
        if shared:
            db.execute('INSERT INTO desk.market VALUES(?,?,?,?,?,?,?,?,?,?,?,?)',row+(info['actor'],None,None))
        else:
            db.execute('INSERT INTO templates VALUES(?,?,?,?,?,?,?,?,?)',row)
        return dict(id=key,version=version,status=row[6])

    def dispatch(self,action,b):
        scope=self.app.intel.check_scope(b)
        if action=='inspect':
            return self.inspect(scope,b)
        if action=='benchmark':
            item=self.inspect(scope,b)
            book,plan=remap(item['book'],b.get('links',{}),self.app,True)
            return dict(scores=self.app.workflows.benchmark(scope,book,plan,bindings(book,self.app)))
        with self.desk.connect(True) as db:
            info=self.desk.info(db)
            if action=='submit':
                return self.submit(db,scope,b,info)
            k=b.get('id')
            item=self.item(db,scope,info,k,b.get('version'))
            ver=item['version']
            if action=='review':
                vote=b.get('vote')
                if not info['admin'] or item['source']!='team' or item['mine']:
                    denied()
                if item['status']!='pending' or vote not in ('published','rejected') or b.get('digest')!=fingerprint(item['book'])[:16]:
                    raise AppError('请刷新后重新核对待审版本。',409)
                db.execute('UPDATE desk.market SET status=?,reviewer=?,decision=? WHERE scope=? AND id=? AND version=?',
                           (vote,info['actor'],string(b.get('reason'),160),scope_key(scope),k,ver))
                return {'status':vote}
            if item['status']!='published':
                raise AppError('只能安装或收藏已发布版本。',409)
            if action=='favorite':
                if b.get('value') is True:
                    db.execute('INSERT OR IGNORE INTO favorite_templates VALUES (?,?)',(scope,k))
                else:
                    db.execute('DELETE FROM favorite_templates WHERE scope=? AND id=?',(scope,k))
                return {'ok':True}
            if action=='install':
                if b.get('digest')!=fingerprint(item['book'])[:16] or b.get('version')!=ver:
                    raise AppError('模板版本变化，请重新预览。',409)
                doc,_=remap(item['book'],b.get('links',{}),self.app)
                doc['name']=(doc['name']+' · r'+str(ver))[:64]
                new=uuid.uuid4().hex
                at=int(time.time())
                db.execute('INSERT INTO playbooks VALUES(?,?,?,0,0,?,1,?)',
                           (scope,new,doc['name'],at,json.dumps(doc,ensure_ascii=False)))
                db.execute('INSERT INTO template_copies VALUES(?,?,?,?,?)',(scope,k,ver,new,at))
                return {'id':new,'version':0,'enabled':False}
        raise AppError('未知模板操作。',404)
