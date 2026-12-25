"""Scoped human work queue. Shared rows never contain source URLs, credentials or raw logs."""
from contextlib import contextmanager
import hashlib
import json
import os
import time
import uuid

from .demo import DEMO_SOURCE
from .models import number, string
from .quality import FACTS
from .tdp import AppError

WORK=('assign','supply')
SIGN=('approve','cosign')
HUMAN=WORK+SIGN
NODES={**dict(zip(HUMAN,('任务分派','人工补证','人工审批','多人会签'))),'escalate':'超时升级','notify':'消息通知'}
ROLES={'lead':'值班负责人','analyst':'安全分析员','reviewer':'审批人','auditor':'审计员'}
LIVE=('queued','working','review','returned','overdue')
RESULTS=('submitted','approved','rejected','cancelled')
ACTIONS={'queued':'进入组队列','assigned':'已分派','review':'提交审批','take':'领取','submit':'提交核查',
         'approve':'同意','reject':'驳回','return':'退回补证','revise':'重新提交','move':'重新分派',
         'expire':'超时升级','remind':'即将超时','cancel':'撤销','invalidate':'授权变化','notify':'剧本通知',
         'delivered':'外部提醒已发送','failed':'外部提醒失败','policy':'更新成员权限'}


def scope_key(scope):
    return hashlib.sha256(scope.encode()).hexdigest()


def unique(items):
    return list(dict.fromkeys(items))


def now():
    return int(time.time())


def denied():
    raise AppError('当前账号无权执行此操作。',403)


def stats(tasks):
    def average(items):
        return round(sum(items)/len(items)) if items else None
    total=len(tasks)
    finished=[j for j in tasks if j['status'] in ('submitted','approved','rejected')]
    return dict(total=total,pending=sum(j['status'] in LIVE for j in tasks),finished=len(finished),
                response=average([j['responded']-j['created'] for j in tasks if j.get('responded')]),
                duration=average([j['ended']-j['created'] for j in finished]),
                expired=sum(j['expired'] for j in tasks),returned=sum(j['returned'] for j in tasks))


class Desk:
    def __init__(self,app,account=None,team=None):
        self.app=app
        self.store=app.storage
        self.actor=account or 'local'
        self.team=team
        self.path=(team.root if team else self.store.directory)/'.review.sqlite3'
        with self.connect() as db:
            db.executescript("""
              CREATE TABLE IF NOT EXISTS desk.members(name TEXT PRIMARY KEY,roles TEXT,unit TEXT,rev INTEGER);
              CREATE TABLE IF NOT EXISTS desk.jobs(id TEXT PRIMARY KEY,scope TEXT,owner TEXT,run TEXT,node TEXT,
                 status TEXT,due INTEGER,doc TEXT,UNIQUE(scope,owner,run,node));
              CREATE INDEX IF NOT EXISTS desk.by_run ON jobs(scope,owner,run);
              CREATE INDEX IF NOT EXISTS desk.by_due ON jobs(owner,due,status);
              CREATE TABLE IF NOT EXISTS desk.events(seq INTEGER PRIMARY KEY,scope TEXT,job TEXT,doc TEXT);
              CREATE INDEX IF NOT EXISTS desk.job_events ON events(job,seq);
              CREATE TABLE IF NOT EXISTS desk.inbox(seq INTEGER,scope TEXT,recipient TEXT,seen INTEGER DEFAULT 0,
                 delivery TEXT,PRIMARY KEY(seq,recipient));
              CREATE INDEX IF NOT EXISTS desk.recipient ON inbox(recipient,scope);
              CREATE TABLE IF NOT EXISTS desk.optin(recipient TEXT,scope TEXT,destination TEXT,PRIMARY KEY(recipient,scope));
              CREATE TABLE IF NOT EXISTS human_waits(run TEXT PRIMARY KEY,scope TEXT);
            """)
        os.chmod(self.path,0o600)

    @contextmanager
    def connect(self,write=False):
        # Both files use SQLite rollback journals. A checkpoint and its tasks commit together.
        with self.store.connect() as db:
            db.execute('ATTACH DATABASE ? AS desk',(str(self.path),))
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

    def directory(self,db):
        names=self.team.accounts() if self.team and self.team.roster else {self.actor}
        if self.actor not in names:
            denied()
        result={}
        for name in sorted(names):
            admin=bool(self.team and name in self.team.review_admins)
            result[name]=dict(roles=[],unit='',rev=0,admin=admin)
        for name,roles,unit,rev in db.execute('SELECT * FROM desk.members'):
            if name in result:
                result[name].update(roles=json.loads(roles),unit=unit,rev=rev)
        return result

    def info(self,db=None):
        if db is None:
            with self.connect() as conn:
                return self.info(conn)
        people=self.directory(db)
        me=people[self.actor]
        lead=me['admin'] or 'lead' in me['roles']
        return dict(actor=self.actor,team=bool(self.team),admin=me['admin'],lead=lead,roles=me['roles'],
                    members=people if lead else {self.actor:me},groups=sorted({m['unit'] for m in people.values()
                    if lead and m['unit'] and 'analyst' in m['roles']}),role_names=ROLES)

    def configure(self,db,scope,b):
        p=self.directory(db)
        if not p[self.actor]['admin']:
            denied()
        name=b.get('member')
        roles=b.get('roles')
        unit=string(b.get('unit',''),32,True)
        if (not isinstance(name,str) or name not in p or not isinstance(roles,list)
                or any(not isinstance(k,str) or k not in ROLES for k in roles)
                or ('auditor' in roles and (len(roles)>1 or p[name]['admin']))):
            raise AppError('请选择已启用成员和有效角色，审计员只读。')
        if p[name]['rev']!=b.get('revision'):
            raise AppError('成员权限已变动，请刷新。',409)
        rev=p[name]['rev']+1
        db.execute('INSERT OR REPLACE INTO desk.members VALUES (?,?,?,?)',(name,json.dumps(unique(roles)),unit,rev))
        self.event(db,scope,None,'policy',note=name+' · '+unit+' · '+','.join(ROLES[k] for k in roles))
        return {'revision':rev}

    def event(self,db,scope,j,action,note='',refs=(),recipients=(),actor=None):
        entry=dict(at=now(),actor=actor or self.actor,action=action,note=note,refs=list(refs),
                   round=j['round'] if j else 0,job=j['id'] if j else '')
        seq=db.execute('INSERT INTO desk.events(scope,job,doc) VALUES (?,?,?)',
                       (scope_key(scope),entry['job'],json.dumps(entry,ensure_ascii=False))).lastrowid
        for name in set(recipients)-{'',None}:
            if j and j.get('trial'):
                db.execute('INSERT INTO desk.inbox(seq,scope,recipient,delivery) VALUES (?,?,?,?)',
                           (seq,scope_key(scope),name,'internal'))
                continue
            db.execute("""INSERT INTO desk.inbox(seq,scope,recipient,delivery) VALUES (?,?,?,
                    CASE WHEN EXISTS(SELECT 1 FROM desk.optin WHERE scope=? AND recipient=?)
                    THEN 'pending' ELSE 'internal' END)""",(seq,scope_key(scope),name,scope_key(scope),name))
        return seq

    @staticmethod
    def write(db,scope,j):
        if j['status'] in RESULTS:
            j['closed_ms']=time.time_ns()//1000000
        j['rev']+=1
        j['updated']=now()
        db.execute("""INSERT INTO desk.jobs VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(id)
            DO UPDATE SET status=excluded.status,due=excluded.due,doc=excluded.doc""",
            (j['id'],scope_key(scope),j['owner'],j['run'],j['node'],j['status'],j['due'],json.dumps(j,ensure_ascii=False)))

    def group(self,p,unit):
        return [name for name,v in p.items() if unit and v['unit']==unit and 'analyst' in v['roles']]

    @staticmethod
    def lead(p,user):
        return user in p and (p[user]['admin'] or 'lead' in p[user]['roles'])

    def eligible(self,p,j,user,role):
        if user not in p or 'auditor' in p[user]['roles']:
            return False
        if role=='reviewer' and j['independent'] and user in [j['owner'],*j['authors']]:
            return False
        if user==j['owner'] and (not j.get('shared') or self.lead(p,user)):
            return True
        return role in p[user]['roles']

    def validate(self,book):
        if not any(n['type'] in NODES for n in book['nodes']):
            return
        with self.connect() as db:
            p=self.directory(db)
            if 'auditor' in p[self.actor]['roles']:
                denied()
            for n in book['nodes']:
                kind=n['type']
                cfg=n['config']
                if kind not in NODES:
                    continue
                if kind=='cosign' and not self.team:
                    raise AppError('多人会签需要 Team 版。')
                if kind in SIGN:
                    users=self.signers(cfg)
                    if len(users)!=len(set(users)):
                        raise AppError('审批人员不可重复。')
                    if cfg.get('independent') and self.actor in users:
                        raise AppError('独立审批不能指定发起人。')
                else:
                    users=[self.resolve(cfg.get('user'))]
                if cfg.get('unit'):
                    if not self.group(p,cfg['unit']):
                        raise AppError('所选分组没有可领取的分析员。')
                    users=[]
                if (cfg.get('unit') or any(x!=self.actor for x in users)) and not self.lead(p,self.actor):
                    denied()
                for user in users:
                    if user not in p:
                        raise AppError('成员已停用，请重新选择。')
                    if user==self.actor and kind!='cosign':
                        continue
                    if kind=='escalate' and not self.lead(p,user):
                        raise AppError('升级目标必须是负责人。')
                    if kind in HUMAN and ('reviewer' if kind in SIGN else 'analyst') not in p[user]['roles']:
                        raise AppError('成员缺少办理或审批权限。')

    def resolve(self,user):
        return self.actor if user in ('',None) else user

    def signers(self,cfg):
        return cfg['reviewers'] if 'reviewers' in cfg else [self.resolve(cfg.get('user'))]

    def visible(self,p,j):
        me=self.actor
        return (me==j['owner'] or 'auditor' in p[me]['roles'] or
                (j['shared'] and self.lead(p,me)) or
                (me==j['assignee'] and self.eligible(p,j,me,'analyst')) or
                (me in j['reviewers'] and self.eligible(p,j,me,'reviewer')) or
                (j['status']=='queued' and me in self.group(p,j['unit'])))

    def allowed(self,p,j):
        me=self.actor
        state=j['status']
        if 'auditor' in p[me]['roles'] or state not in LIVE:
            return []
        actions=[]
        if me==j['owner'] or (j['shared'] and self.lead(p,me)):
            actions.append('cancel')
            if j['kind'] in WORK or j['rework']:
                actions.append('move')
            elif state in ('overdue','review'):
                actions.append('replace')
        if state=='queued' and me in self.group(p,j['unit']):
            actions.append('take')
        if state in ('working','returned') and me==j['assignee'] and self.eligible(p,j,me,'analyst'):
            actions.append('revise' if state=='returned' else 'submit')
        if (state=='review' and me in j['reviewers'] and me not in j['votes']
                and self.eligible(p,j,me,'reviewer')):
            actions+=['approve','return','reject']
        return actions

    @staticmethod
    def records(db,scope,job):
        return [json.loads(d) for d, in db.execute('SELECT doc FROM desk.events WHERE scope=? AND job=? ORDER BY seq',
                                                 (scope_key(scope),job))]

    def recipients(self,p,j):
        if j['status']=='queued':
            return self.group(p,j['unit'])
        if j['status']=='review':
            return [x for x in j['reviewers'] if x not in j['votes']]
        return [j['assignee']] if j['status'] in ('working','returned') else [j['owner']]

    def create(self,db,scope,run,node,packet,cache):
        p=self.directory(db)
        cfg=node['config']
        kind=node['type']
        prior=packet.get('human',[])
        authors=unique([x['writer'] for x in prior if x.get('writer')])
        writer=authors[-1] if authors else self.actor
        signers=self.signers(cfg) if kind in SIGN else []
        unit=cfg.get('unit','')
        who='' if unit else writer if signers else self.resolve(cfg.get('user'))
        backup=packet.get('backup') or self.actor
        shared=bool(unit or (who and who!=self.actor) or backup!=self.actor or any(s!=self.actor for s in signers))
        refs=packet['refs'][:40]
        evidence=[]
        for ref in refs:
            row=cache['records'][ref]
            # Only fixed fields, no payload, endpoint identifier, arbitrary raw text or URL.
            ev={'ref':ref,'source':row.get('provider') if row.get('provider') in
                ('tdp','onedns','onesec','edr','intel','knowledge','memory') else 'other'}
            for name in ('blocked','connected','shared'):
                if type(row.get(name)) is bool:
                    ev[name]=row[name]
            if row.get('type') in ('network','dns','process','alert','file'):
                ev['type']=row['type']
            if type(row.get('time')) is int:
                ev['time']=row['time']
            evidence.append(ev)
        stamp=now()
        j=dict(id=uuid.uuid4().hex,run=run['id'],version=run['book_version'],node=node['id'],
               label=node['label'],kind=kind,owner=self.actor,backup=backup,unit=unit,assignee=who,
               reviewers=signers,quorum=cfg.get('quorum',len(signers)),votes=[],shared=shared,
               independent=bool(cfg.get('independent')),authors=authors,priority=cfg.get('priority','normal'),
               status='review' if signers else 'queued' if unit else 'working',opened_ms=time.time_ns()//1000000,created=stamp,round=1,
               rev=0,minutes=cfg.get('minutes',60),due=stamp+cfg.get('minutes',60)*60,reminded=False,
               evidence=evidence,expired=False,returned=False,rework=False,trial=run['dry'],
               basis=[dict(code=f['code'],title=FACTS.get(f['code'],'关联判断'),status=f['status'],support=f['support'][:10],against=f['against'][:10])
                      for f in packet['facts'][:16]],prior=prior[-10:])
        if (shared and not self.lead(p,self.actor)) or (backup!=self.actor and not self.lead(p,backup)):
            denied()
        if unit and not self.group(p,unit):
            raise AppError('该分组暂无可用成员。')
        if who and who!=self.actor and not self.eligible(p,j,who,'analyst'):
            denied()
        if any(not self.eligible(p,j,u,'reviewer') for u in signers):
            raise AppError('审批资格已变化或与提交人冲突，请重新分派。')
        self.write(db,scope,j)
        self.event(db,scope,j,'review' if signers else 'queued' if unit else 'assigned',
                   recipients=self.recipients(p,j))
        return j

    def due(self,db,scope,p,j):
        if j['status'] not in LIVE or j['status']=='overdue':
            return
        invalid=(j['owner'] not in p or (j['shared'] and not self.lead(p,j['owner'])) or
                 (j['status']=='review' and any(not self.eligible(p,j,x,'reviewer') for x in j['reviewers'])) or
                 (j['status'] in ('working','returned') and not self.eligible(p,j,j['assignee'],'analyst')) or
                 (j['status']=='queued' and not self.group(p,j['unit'])))
        if j['due']<=now() or invalid:
            j.update(status='overdue',expired=True,votes=[])
            self.event(db,scope,j,'invalidate' if invalid else 'expire',recipients=[j['owner'],j['backup']],actor='system')
        elif not j['reminded'] and j['due']-now()<=min(j['minutes']*12,900):
            j['reminded']=True
            self.event(db,scope,j,'remind',recipients=self.recipients(p,j),actor='system')
        else:
            return
        self.write(db,scope,j)

    def act(self,db,scope,b):
        task=b.get('id')
        if not isinstance(task,str):
            raise AppError('请选择任务。')
        p=self.directory(db)
        row=db.execute('SELECT doc FROM desk.jobs WHERE scope=? AND id=?',(scope_key(scope),task)).fetchone()
        if not row or not self.visible(p,json.loads(row[0])):
            raise AppError('任务不存在。',404)
        j=json.loads(row[0])
        if j['rev']!=b.get('revision') or j['status'] not in LIVE:
            raise AppError('任务已更新，请刷新后操作。',409)
        if j['status']!='overdue' and j['due']<=now():
            raise AppError('任务已过期，请刷新后重新分派。',409)
        action=b.get('action')
        if action not in self.allowed(p,j):
            denied()
        note=string(b.get('note',''),500,action in ('take','cancel','move','replace'))
        refs=b.get('refs',[])
        if not isinstance(refs,list) or any(not isinstance(k,str) or k not in {x['ref'] for x in j['evidence']} for k in refs):
            raise AppError('只能引用本次任务包含的证据。')
        if action in ('submit','revise') and j['evidence'] and not refs:
            raise AppError('请至少勾选一条用于判断的证据。')
        actor=self.actor
        if action in ('take','submit','revise','approve','reject','return'):
            j.setdefault('responded',now())
        if action not in ('move','replace','cancel') and (j['owner'] not in p or
                (j['shared'] and not self.lead(p,j['owner'])) or
                any(not self.eligible(p,j,x,'reviewer') for x in j['reviewers'])):
            raise AppError('成员权限已变化，请刷新任务。',409)
        if action=='take':
            j.update(status='working',assignee=actor,picked_ms=time.time_ns()//1000000)
        elif action in ('move','replace'):
            if not self.lead(p,actor) and j['shared']:
                denied()
            if action=='move':
                who=b.get('member')
                if not isinstance(who,str) or (who!=actor and not self.lead(p,actor)):
                    denied()
                j['shared']=j['shared'] or who!=j['owner']
                if not self.eligible(p,j,who,'analyst') or (j['independent'] and who in j['reviewers']):
                    denied()
                j.setdefault('picked_ms',time.time_ns()//1000000)
                j.update(status='returned' if j['rework'] else 'working',assignee=who)
                note=who+' · '+note
            else:
                users=b.get('reviewers')
                if (not isinstance(users,list) or len(users)!=len(j['reviewers']) or
                        any(not isinstance(u,str) for u in users) or len(set(users))!=len(users)):
                    raise AppError('请保持原审批人数。')
                if not self.lead(p,actor) and users!=[actor]:
                    denied()
                j['shared']=j['shared'] or any(x!=j['owner'] for x in users)
                if any(not self.eligible(p,j,u,'reviewer') for u in users):
                    denied()
                j.update(reviewers=users,status='review')
                note='、'.join(users)+' · '+note
                action='move'
            j.update(votes=[],round=j['round']+1,due=now()+60*j['minutes'],reminded=False)
        elif action in ('submit','revise'):
            j.update(opinion=note,refs=unique(refs),writer=actor,authors=unique(j['authors']+[actor]))
            if action=='revise':
                j.update(status='review',rework=False,reminded=False,due=now()+60*j['minutes'],votes=[])
            else:
                j['status']='submitted'
        elif action=='return':
            j.update(status='returned',rework=True,returned=True,votes=[],round=j['round']+1,
                     reminded=False,due=now()+60*j['minutes'])
        elif action=='approve':
            j['votes'].append(actor)
            if len(j['votes'])>=j['quorum']:
                j['status']='approved'
        elif action=='reject':
            j['status']='rejected'
        elif action=='cancel':
            j['status']='cancelled'
        if j['status'] in RESULTS:
            j['ended']=now()
        self.write(db,scope,j)
        self.event(db,scope,j,action,note,unique(refs),self.recipients(p,j))
        return {'status':j['status'],'id':task,'revision':j['rev'],'owner':j['owner'],
                'run_id':j['run'] if j['owner']==actor else None}

    def channel(self):
        channels=self.app.watch.channels
        item=channels._load()
        url=channels._url(item)
        return item.get('channel'),url,scope_key(url) if url else None

    def deliver_one(self,scope):
        from .notify import deliver
        if scope==DEMO_SOURCE or self.app.sources.offline():
            return
        with self.connect(True) as db:
            data=db.execute("""SELECT i.seq,o.destination,e.doc FROM desk.inbox i
                JOIN desk.optin o USING(scope,recipient) JOIN desk.events e USING(seq,scope)
                WHERE i.scope=? AND recipient=? AND delivery='pending' ORDER BY i.seq LIMIT 1""",
                (scope_key(scope),self.actor)).fetchone()
            if not data:
                return
            seq,destination,doc=data
            db.execute("UPDATE desk.inbox SET delivery='attempted' WHERE seq=? AND recipient=?",(seq,self.actor))
        channel,url,signature=self.channel()
        ok=(url and signature==destination and self.app.watch.allowed() and scope==self.app.intel.scope()
            and deliver(channel,url,{'desk':True,'event':json.loads(doc)['action']}))
        with self.connect(True) as db:
            db.execute('UPDATE desk.inbox SET delivery=? WHERE seq=? AND recipient=?',
                       ('delivered' if ok else 'failed',seq,self.actor))

    def housekeeping(self,scope):
        with self.connect(True) as db:
            people=self.directory(db)
            for d, in db.execute("""SELECT doc FROM desk.jobs WHERE scope=? AND owner=?
                        AND status IN ('working','review','queued','returned')""",(scope_key(scope),self.actor)).fetchall():
                self.due(db,scope,people,json.loads(d))

    def dashboard(self,scope):
        with self.connect() as db:
            p=self.directory(db)
            info=self.info(db)
            jobs=[]
            ids=set()
            for d, in db.execute("""SELECT doc FROM desk.jobs WHERE scope=? ORDER BY
                (status IN ('queued','working','review','returned','overdue')) DESC,rowid DESC""",(scope_key(scope),)):
                j=json.loads(d)
                if not self.visible(p,j):
                    continue
                if j['status'] not in LIVE and len(jobs)>=500:
                    break
                j['actions']=self.allowed(p,j)
                ids.add(j['id'])
                if j['owner']!=self.actor:
                    j.pop('run')
                if j['status']=='queued' and self.actor!=j['owner'] and not info['lead']:
                    j.update(prior=[],basis=[],evidence=[])
                jobs.append(j)
            events=[]
            notices=[]
            for seq,doc,seen,delivery in db.execute("""SELECT e.seq,e.doc,i.seen,i.delivery FROM desk.events e
                    LEFT JOIN desk.inbox i ON i.seq=e.seq AND i.recipient=?
                    WHERE e.scope=? ORDER BY e.seq DESC""",(self.actor,scope_key(scope))):
                v=json.loads(doc)
                if seen is not None and len(notices)<100:
                    notices.append(dict(seq=seq,at=v['at'],action=v['action'],seen=bool(seen),delivery=delivery,
                                        job=v['job'] if v['job'] in ids else ''))
                if (v['job'] in ids or (not v['job'] and (info['admin'] or 'auditor' in info['roles'] or v['actor']==self.actor))):
                    if len(events)<500:
                        events.append(v)
                if len(events)>=500 and len(notices)>=100:
                    break
            opt=db.execute('SELECT destination FROM desk.optin WHERE scope=? AND recipient=?',
                           (scope_key(scope),self.actor)).fetchone()
        return dict(info,scope=scope,jobs=jobs,events=events,notices=notices,stats=stats(jobs),
                    channel=self.app.watch.channels.public(),subscribed=bool(opt and opt[0]==self.channel()[2]),
                    labels=NODES,actions=ACTIONS)

    def dispatch(self,kind,b):
        scope=self.app.intel.check_scope(b)
        if kind=='example':
            from .playbooks import example
            return example()
        if kind=='act':
            self.housekeeping(scope)
        with self.connect(True) as db:
            if kind=='configure':
                return self.configure(db,scope,b)
            if kind=='seen':
                db.execute('UPDATE desk.inbox SET seen=1 WHERE scope=? AND recipient=?',(scope_key(scope),self.actor))
                return {'ok':True}
            if kind=='subscribe':
                sig=self.channel()[2]
                if b.get('enabled') is True:
                    if not sig or scope==DEMO_SOURCE or b.get('consent') is not True:
                        raise AppError('请先配置渠道并确认仅发送状态提醒。')
                    db.execute('INSERT OR REPLACE INTO desk.optin VALUES(?,?,?)',(self.actor,scope_key(scope),sig))
                else:
                    db.execute('DELETE FROM desk.optin WHERE recipient=? AND scope=?',(self.actor,scope_key(scope)))
                    db.execute("UPDATE desk.inbox SET delivery='internal' WHERE scope=? AND recipient=? AND delivery='pending'",
                               (scope_key(scope),self.actor))
                return {'ok':True}
            if kind!='act':
                raise AppError('未知协作操作。',404)
            result=self.act(db,scope,b)
        owner=result.pop('owner')
        app=self.app if owner==self.actor else self.team.apps.get(owner) if self.team else None
        if app and result['status'] in RESULTS:
            app.workflows.pump(scope)
        return result
