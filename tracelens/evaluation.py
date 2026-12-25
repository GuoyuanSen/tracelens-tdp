"""Workspace-bound quality reports, case curation, replay and matched comparisons."""
import json
import time
import uuid

from . import replay
from .benchmarks import BUILTINS, TAKE, CATEGORIES, freeze, validate
from .comparison import Comparisons, avg
from .models import string
from .quality import FACTS, identity, measure
from .replay import pack, unpack, select
from .tdp import AppError


class Evaluation:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        self.compare=Comparisons(self)
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS eval_cases (
                  scope TEXT,id TEXT,run TEXT,at INTEGER,signature TEXT,doc BLOB,PRIMARY KEY(scope,id));
                CREATE INDEX IF NOT EXISTS eval_case_source ON eval_cases(scope,run,at);
            """)

    def cases(self,scope):
        items=[select(q,'id','title','source','category','version') for q in BUILTINS.values()]
        with self.store.connect() as db:
            for doc, in db.execute('SELECT doc FROM eval_cases WHERE scope=? ORDER BY at DESC,rowid DESC LIMIT 100',(scope,)):
                items.append(select(unpack(doc),'id','title','source','category','version','at','run'))
        return items

    def case(self,scope,key):
        if not isinstance(key,str):
            raise AppError('请选择案例。')
        if key in BUILTINS:
            return BUILTINS[key]
        with self.store.connect() as db:
            row=db.execute('SELECT doc FROM eval_cases WHERE scope=? AND id=?',(scope,key)).fetchone()
        if not row:
            raise AppError('评测案例不存在。',404)
        return unpack(row[0])

    def curate(self,scope,run,body):
        if (run.get('dry') or run['status'] not in ('finished','partial') or body.get('confirm') is not True or
                identity(run)!=body.get('signature')):
            raise AppError('请审核当前已结束的调查及证据，核对后再次确认。',409)
        keys=body.get('refs')
        if (not isinstance(keys,list) or not 1<=len(keys)<=100 or
                not all(isinstance(k,str) and k in run['evidence'] for k in keys) or len(set(keys))!=len(keys)):
            raise AppError('请从本轮选择 1–100 条证据。')
        records={k:select(run['evidence'][k],*TAKE) for k in keys}
        blocked=body.get('forbidden',[])
        facts=validate(records,body.get('expected'),blocked)
        now=int(time.time())
        item=freeze({'title':string(body.get('title'),70),'scenario':string(body.get('scenario'),360),
                    'source':'reviewed','category':'reviewed','run':run['id'],'evidence':records,
                    'expected':facts,'forbidden':blocked,'flags':run.get('coverage',{}),
                    'reviewer':self.app.memory.actor,
                    'policy':run.get('configuration',{}).get('team',{}).get('policy','local')})
        item.update(id=uuid.uuid4().hex,at=now)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            current=self.app.collab.get(scope,run['id'],db)
            if current['status']!=run['status'] or identity(current)!=body['signature']:
                raise AppError('调查已经变化，请重新审核。',409)
            db.execute('INSERT INTO eval_cases VALUES (?,?,?,?,?,?)',
                       (scope,item['id'],run['id'],now,body['signature'],pack(item)))
        return item

    def evaluate(self,scope,run):
        if run['status'] in ('running','paused','pausing','stopping','waiting_human'):
            raise AppError('本轮尚未结束。',409)
        sig=identity(run)
        with self.store.connect() as db:
            entry=db.execute("""SELECT doc FROM eval_cases WHERE scope=? AND run=? AND signature=?
                              ORDER BY at DESC,rowid DESC LIMIT 1""",(scope,run['id'],sig)).fetchone()
        labelled=unpack(entry[0]) if entry else None
        result=measure(run,labelled) if labelled else run.get('quality') or measure(run)
        return dict(result,signature_id=sig,case_id=labelled['id'] if labelled else None)

    def trends(self,scope,days=30,team=None,role=None,model=None):
        if type(days) is not int or not 1<=days<=365:
            raise AppError('日期区间为 1–365 天。')
        since=int(time.time())-days*86400
        with self.store.connect() as db:
            rows=db.execute("""SELECT s.at,s.team,s.doc,c.doc FROM evaluation_scores s
                JOIN collaborations c ON c.id=s.run AND c.scope=s.scope
                WHERE s.scope=? AND s.at>=? ORDER BY s.at DESC,s.rowid DESC LIMIT 500""",(scope,since)).fetchall()
        agents={}
        daily={}
        for at,tid,doc,detail in rows:
            if team and tid!=team:
                continue
            run=json.loads(detail)
            # Trials use frozen cases. Node IDs are user-defined and are not agent IDs.
            if run.get('dry') or (run.get('playbook') and role):
                continue
            if role and role not in run['tasks']:
                continue
            if model and not any(a.get('model_id')==model for a in run['advice'].values()):
                continue
            q=json.loads(doc)
            key=(time.strftime('%Y-%m-%d',time.gmtime(at+28800)),q['version'],tuple(q['signature']),tid,run['mode'])
            daily.setdefault(key,[]).append(q['score'])
            if run.get('playbook'):
                continue
            for k,t in run['tasks'].items():
                if (role and k!=role) or (model and run['advice'].get(k,{}).get('model_id')!=model):
                    continue
                p=run.get('configuration',{}).get('roles',{}).get(k,{})
                stats=agents.setdefault((k,p.get('rev')),dict(role=k,rev=p.get('rev'),runs=0,failed=0,
                        gaps=0,skipped=0,findings=0,ms=[],tokens=[]))
                stats['runs']+=1
                stats['failed']+=int(t['status']=='failed')
                stats['skipped']+=int(t['status']=='skipped')
                found=[f for f in run['findings'] if f['role']==k]
                stats['findings']+=len(found)
                stats['gaps']+=sum(f['status']=='insufficient' for f in found)
                usage=run['advice'].get(k,{}).get('usage',{})
                for field in ('tokens','ms'):
                    stats[field].append(usage.get(field))
        for r in agents.values():
            for field in ('tokens','ms'):
                r[field]=avg(r[field])
        buckets=[dict(day=k[0],version=k[1],signature=list(k[2]),team=k[3],mode=k[4],n=len(v),score=avg(v))
                 for k,v in daily.items()]
        return {'daily':buckets,'agents':list(agents.values()),'limited':len(rows)==500}

    def dashboard(self,scope):
        runs=self.app.collab.recent(scope,flows=True)
        with self.store.connect() as db:
            for r in runs:
                current=self.app.collab.get(scope,r['id'],db)
                r['legacy']=not db.execute('SELECT 1 FROM replay_events WHERE scope=? AND run=? LIMIT 1',
                                           (scope,r['id'])).fetchone()
                if current['status'] not in ('running','paused','pausing','stopping','waiting_human'):
                    q=self.evaluate(scope,current)
                    r.update(select(q,'basis','score','weight'))
        comparisons=self.compare.recent(scope)
        for c in comparisons:
            if not c['revealed']:
                c.pop('results')
        return {'scope':scope,'runs':runs,'cases':self.cases(scope),'facts':FACTS,'categories':CATEGORIES,
                'comparisons':comparisons}

    def dispatch(self,action,body):
        scope=self.app.intel.check_scope(body)
        if action=='history':
            return {'items':self.app.profiles.history('roles',body.get('id'))}
        if action=='case':
            return self.case(scope,body.get('case_id'))
        if action=='trends':
            return self.trends(scope,body.get('days',30),body.get('team'),body.get('role'),body.get('model'))
        if action in ('review','step','curate'):
            run=self.app.collab.get(scope,body.get('run_id'))
            if action=='curate':
                return self.curate(scope,run,body)
            with self.store.connect() as db:
                if action=='step':
                    return replay.step(db,scope,run,body.get('seq'))
                plan=replay.timeline(db,scope,run)
            return {'run':select(run,'id','target','mode','playbook','book_name','dry','case_id','snapshot_id','status','time_from','time_to',
                                 'findings','evidence','used','budget','reason'),
                    'quality':self.evaluate(scope,run),'timeline':plan}
        if action in ('compare','comparison','execute','preview','vote','reveal','skip'):
            return self.compare.operate(scope,action,body)
        raise AppError('未知评估操作。',404)
