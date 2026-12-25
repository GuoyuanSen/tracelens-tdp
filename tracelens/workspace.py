"""Workspace projections and personal case views. No remote queries or credential fields."""
import json
import time

from .desk import LIVE, denied
from .models import string
from .tdp import AppError

STATES = ('investigating', 'monitoring', 'closed')
COLUMNS = ('source', 'status', 'created', 'updated', 'events', 'coverage', 'method')
SORTS = ('updated', 'created', 'object', 'events')
FILTERS = ('keyword','status','method','coverage','days','sort','desc','columns','size')


def case_filter(raw):
    if not isinstance(raw,dict) or set(raw)-set(FILTERS):
        raise AppError('筛选条件不完整。')
    columns=raw.get('columns',[])
    if (not isinstance(columns,list) or not columns or any(k not in COLUMNS for k in columns)
            or raw.get('status','') not in ('',*STATES) or raw.get('method','') not in ('','solo','agent','collab','book')
            or raw.get('coverage','') not in ('','partial','complete') or type(raw.get('desc')) is not bool
            or raw.get('days') not in (0,1,7,30,90) or raw.get('size') not in (10,20,50)
            or raw.get('sort') not in SORTS):
        raise AppError('请检查列配置、分页和筛选范围。')
    return dict(raw,columns=list(dict.fromkeys(columns)),keyword=string(raw.get('keyword',''),160,True))


class Workspace:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        with self.store.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS workspace_views(scope TEXT,name TEXT,doc TEXT,at INTEGER,PRIMARY KEY(scope,name));
            CREATE TABLE IF NOT EXISTS workspace_log(seq INTEGER PRIMARY KEY,scope TEXT,at INTEGER,action TEXT,amount INTEGER);
            CREATE INDEX IF NOT EXISTS workspace_activity ON workspace_log(scope,seq);
            """)

    def identity(self):
        info=self.app.desk.info()
        return dict(actor=info['actor'],admin=info['admin'],team=info['team'],roles=info['roles'],
                    lead=info['lead'],scope=self.app.intel.scope(),role_names=info['role_names'])

    @staticmethod
    def record(db,scope,action,n=1):
        db.execute('INSERT INTO workspace_log(scope,at,action,amount) VALUES(?,?,?,?)',
                   (scope,int(time.time()),action,n))

    def views(self,db,scope):
        return [dict(name=k,settings=json.loads(v)) for k,v in db.execute(
            'SELECT name,doc FROM workspace_views WHERE scope=? ORDER BY at DESC,rowid DESC',(scope,))]

    def library(self):
        scope=self.app.intel.scope()
        with self.store.connect() as db:
            db.execute('BEGIN')
            rows=db.execute('SELECT document FROM cases ORDER BY updated_at DESC,rowid DESC')
            runs={}
            for cid,key,book in db.execute("""SELECT c.cid,c.id,p.id FROM collaborations c
                LEFT JOIN playbook_runs p ON c.id=p.id WHERE c.scope=? AND c.cid!='' ORDER BY c.rowid DESC""",(scope,)):
                runs.setdefault(cid,{}).setdefault('book' if book else 'collab',key)
            cases=[]
            for doc, in rows:
                case=json.loads(doc)
                if case['source']!=scope:
                    continue
                snap=case['snapshots'][-1]
                a=snap['analysis']
                key=case['id']
                latest=runs.get(key,{})
                item={k:case[k] for k in ('id','ip','title','created_at','updated_at','source','status')}
                methods=list(latest)
                agent=next((s for s in reversed(case['snapshots']) if s.get('agent_runs')),None)
                if agent:
                    methods.append('agent')
                item.update(methods=methods or ['solo'],snapshot=snap['id'],events=len(a.get('evidence',[])),
                            partial=bool(a.get('coverage',{}).get('partial',True)),collab_run=latest.get('collab'),
                            book_run=latest.get('book'),agent_snapshot=agent['id'] if agent else None)
                cases.append(item)
            return dict(cases=cases,scope=scope,views=self.views(db,scope))

    def change(self,action,b):
        scope=self.app.intel.check_scope(b)
        with self.store.lock,self.app.desk.connect(True) as db:
            info=self.app.desk.info(db)
            if action in ('save-view','delete-view'):
                name=string(b.get('name'),36)
                if action=='save-view':
                    existing=self.views(db,scope)
                    if len(existing)>=24 and not any(v['name']==name for v in existing):
                        raise AppError('最多保留 24 个个人视图。')
                    values=case_filter(b.get('settings'))
                    db.execute('INSERT OR REPLACE INTO workspace_views VALUES(?,?,?,?)',
                               (scope,name,json.dumps(values),int(time.time())))
                else:
                    db.execute('DELETE FROM workspace_views WHERE scope=? AND name=?',(scope,name))
                return {'views':self.views(db,scope)}
            if action!='status':
                raise AppError('未知工作台操作。',404)
            if 'auditor' in info['roles']:
                denied()
            items=b.get('items')
            state=b.get('status')
            if (b.get('confirm') is not True or state not in STATES or not isinstance(items,list)
                    or not 1<=len(items)<=100):
                raise AppError('请核对目标状态并确认 1–100 份档案。')
            seen=set()
            at=int(time.time())
            for item in items:
                key=item.get('id') if isinstance(item,dict) else None
                if not isinstance(key,str) or key in seen:
                    raise AppError('档案编号无效或重复。')
                seen.add(key)
                case=self.store.read_case(db,key)
                if case['source']!=scope:
                    raise AppError('档案不属于当前平台。',403)
                if (case['status']!=item.get('status') or case['updated_at']!=item.get('updated_at')
                        or case['snapshots'][-1]['id']!=item.get('snapshot')):
                    raise AppError('档案已变化，本批未修改。请刷新后重选。',409)
                case.update(status=state,updated_at=at)
                case['notes'].append(dict(created_at=at,text='批量调整档案状态 · '+info['actor']+' · '+state))
                db.execute('UPDATE cases SET document=?,updated_at=? WHERE id=?',(json.dumps(case,ensure_ascii=False),at,key))
            self.record(db,scope,'status-'+state,len(seen))
            return {'count':len(seen)}

    def health(self):
        scope=self.app.intel.scope()
        with self.app.desk.connect() as db:
            db.execute('SELECT 1 FROM desk.jobs LIMIT 1')
            stats={key:db.execute(sql,(scope,)).fetchone()[0] for key,sql in (
                ('waiting','SELECT COUNT(*) FROM human_waits WHERE scope=?'),
                ('triggers','SELECT COUNT(*) FROM playbook_triggers WHERE scope=? AND enabled=1'),
                ('watch',"SELECT COUNT(*) FROM watch_tasks WHERE source=? AND state='active'"))}
            occupied=bool(db.execute('SELECT 1 FROM investigation_lease WHERE expires>?',(int(time.time()),)).fetchone())
            logs=[dict(at=t,action=a,count=n) for t,a,n in db.execute(
                'SELECT at,action,amount FROM workspace_log WHERE scope=? ORDER BY seq DESC LIMIT 40',(scope,))]
        sources=self.app.sources.public()
        selected=next((s for s in sources['items'] if s['selected']),{})
        cfg=self.store.public_config()
        return dict(scope=scope,stats=stats,occupied=occupied,logs=logs,at=int(time.time()),
                    scheduler=bool(self.app.watch.worker and self.app.watch.worker.is_alive()),
                    platform=cfg['instance'],configured=bool(cfg['tdp_url'] and cfg['tdp_key_set'] and cfg['tdp_secret_set']),
                    last=selected.get('last'),mcp=self.app.mcp.policy()['enabled'],
                    model=bool(cfg['ai_model'] and cfg['ai_url']),offline=cfg['offline'],demo=cfg['mode']=='demo')

    def home(self):
        start=self.app.intel.scope()
        dashboard=self.app.desk.dashboard(start)
        rows=self.app.get('/api/cases')
        runs=self.app.workflows.recent(start)
        if start!=self.app.intel.scope():
            raise AppError('数据来源已切换，请刷新。',409)
        return dict(scope=start,desk=dashboard,cases=rows[:40],runs=runs[:20],
                    active=sum(j['status'] in LIVE for j in dashboard['jobs']))
