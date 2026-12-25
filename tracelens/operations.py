"""Platform-scoped playbook and collaboration analytics, with no upstream queries."""
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta
import json
import math
import time

from .demo import DEMO_SOURCE
from .desk import LIVE, SIGN, scope_key, stats
from .models import number
from .opsclock import PARTS, breakdown
from .tdp import AppError
from .watch import ZONE, day_key

DONE=('finished','failed','stopped','interrupted','partial')
WINDOW_LIMIT=2000


def window(body,at=None):
    today=datetime.fromtimestamp(at if at is not None else time.time(),ZONE).date()
    try:
        if 'from' in body or 'to' in body:
            left=date.fromisoformat(body.get('from',''))
            right=date.fromisoformat(body.get('to',''))
        else:
            days=number(body.get('days',30),1,365)
            left=today-timedelta(days=days-1)
            right=today
        length=(right-left).days+1
        if not 1<=length<=365 or right>today or left.year<1971:
            raise ValueError()
        begin=int(datetime.combine(left,datetime.min.time(),ZONE).timestamp())
    except (TypeError,ValueError,OverflowError):
        raise AppError('请选择有效日期，最多连续 365 天，不含未来。') from None
    return begin,begin+length*86400


def avg(rows):
    values=[x for x in rows if isinstance(x,(int,float))]
    return round(sum(values)/len(values),3) if values else None


def pct(a,b):
    return round(100*a/b,1) if b else None


def distribution(values):
    seq=sorted(x for x in values if x is not None)
    def nearest(p):
        return seq[math.ceil(len(seq)*p)-1] if seq else None
    return dict(samples=len(seq),mean=avg(seq),p50=nearest(.5),p95=nearest(.95))


def period(at,grain):
    d=datetime.fromtimestamp(at,ZONE).date()
    if grain=='month':
        return d.isoformat()[:7]
    if grain=='week':
        d-=timedelta(days=d.weekday())
    return d.isoformat()


def describe(r):
    complete=r['status'] in DONE
    clock=r.get('clock')
    parts=breakdown(clock) if complete and clock and 'end' in clock else None
    elapsed=sum(parts.values()) if parts else None
    if elapsed is None and r.get('ended_at') is not None:
        elapsed=max(0,r['ended_at']-r['started_at'])*1000
    quality=r.get('quality') or {}
    return dict(id=r['id'],name=r['book_name'],book=r['book_id'],version=r['book_version'],
                at=r['started_at'],trigger=r['trigger'],status=r['status'],dry=r['dry'],elapsed=elapsed,
                parts=parts,score=quality.get('score'),basis=quality.get('basis'),
                failed_node=r.get('failed_node'),partial=bool(r.get('partial_to')),
                retries=sum(max(0,t['attempts']-1) for t in r['tasks'].values()))


def summary(rows):
    states=Counter(r['status'] for r in rows)
    total=len(rows)
    ended=sum(states[k] for k in DONE)
    finished=states['finished']
    timed=[r for r in rows if r['parts']]
    parts={k:sum(r['parts'][k] for r in timed) for k in PARTS}
    return dict(total=total,finished=finished,ended=ended,failed=states['failed'],stopped=states['stopped'],
                interrupted=states['interrupted'],pending=total-ended,waiting=states['waiting_human'],
                success=pct(finished,ended),retries=sum(r['retries'] for r in rows),
                parts=parts,measured=len(timed),score=avg(r['score'] for r in rows if r['status']=='finished'),
                **distribution(r['elapsed'] for r in rows))


def heat(row):
    if not row['visits']:
        return 'gray'
    if row['failed'] or row['expired']:
        return 'red'
    if row['samples']<3:
        return 'gray'
    if row['retries'] or row['p95']>max(1000,2*row['p50']):
        return 'amber'
    return 'green'


def node_summary(k,entries):
    seen=[(r,t) for r,t in entries if t['attempts'] and t['status'] in ('finished','failed')]
    hits=Counter(r['outputs'][k]['branch'] for r,t in seen if k in r['outputs'])
    counts=Counter()
    for r,t in seen:
        events=r['outputs'].get(k,{}).get('detail',{}).get('history',[])
        counts.update(e['action'] for e in events)
    issues=[r['id'] for r,t in seen if t.get('failures') or t['status']=='failed']
    retries=sum(t['attempts']-1 for r,t in seen)
    reasons=Counter(t['summary'] for r,t in seen if t['status']=='failed')
    if issues and not reasons:
        reasons['失败后重试成功']=len(issues)
    task=entries[0][1]
    row=dict(key=k,label=task['name'],kind=task['type'],visits=len(seen),skipped=sum(t['status']=='skipped' for r,t in entries),
             retries=retries,failed=len(issues),failure_rate=pct(len(issues),len(seen)),
             reasons=dict(reasons),branches=dict(hits),returned=counts['return'],expired=counts['expire'],
             runs=[r['id'] for r,t in seen],errors=issues,
             **distribution(t.get('elapsed_ms') for r,t in seen))
    row['branch_rates']={port:pct(n,sum(hits.values())) for port,n in hits.items()}
    row['heat']=heat(row)
    return row


def count_agents(slots,r):
    for k,out in r['outputs'].items():
        sources=list(out.get('contributors',[]))
        advice=r['advice'].get(k)
        if advice:
            n=next(n for n in r['book']['nodes'] if n['id']==k)
            role=n['config']['profile']
            sources.append(dict(id=role,base='ai',name=role,revision=advice.get('role_rev'),
                                calls=1,refs=len(out['refs']),facts=0,gaps=0))
        for p in sources:
            key=(p['id'],p['revision'],p['base'])
            entry=slots.setdefault(key,dict(name=p['name'],base=p['base'],revision=p['revision'],
                    calls=0,refs=0,facts=0,gaps=0,requests=0,tokens=None,ms=0,runs=set()))
            for metric in ('calls','refs','facts','gaps'):
                entry[metric]+=p[metric]
            entry['runs'].add(r['id'])
            if p['base']=='ai' and advice:
                use=advice.get('usage',{})
                entry['requests']+=advice.get('attempts',1)
                entry['ms']+=use.get('ms') or 0
                if use.get('tokens') is not None:
                    entry['tokens']=(entry['tokens'] or 0)+use['tokens']


def job_summary(jobs):
    out=stats(jobs)
    def duration(j):
        return j['ended']-j['created'] if j.get('ended') else None
    out.update(backlog=sum(j['status'] in LIVE for j in jobs),
               approvals=distribution(duration(j) for j in jobs if j['kind'] in SIGN),
               queued=distribution(j['responded']-j['created'] for j in jobs if j['unit'] and j.get('responded')),
               expired_rate=pct(out['expired'],len(jobs)),returned_rate=pct(out['returned'],len(jobs)))
    return out


def tips(summary_data,nodes,rows,jobs):
    tips=[]
    def add(code,text,evidence,links=(),tasks=()):
        tips.append(dict(code=code,text=text,evidence=evidence,runs=list(links),tasks=list(tasks)))
    parts=summary_data['parts']
    if sum(parts.values()):
        largest=max(parts,key=parts.get)
        words={'queue':'核对组内排班和领取提醒。','approval':'核对审批覆盖时段与待签队列。',
               'human':'检查核查任务是否给出了清晰的证据要求。','idle':'复查暂停、失败重试和工作区排队时段。',
               'confirmation':'检查模型确认等待时间，复核是否需要该辅助节点。',
               'model':'核查模型服务的响应时间和使用范围。'}
        if largest in words:
            value=pct(parts[largest],sum(parts.values()))
            add(largest,words[largest],'%d 次可计时执行 · 占累计时长 %s%%'%(summary_data['measured'],value),
                [r['id'] for r in rows if r['parts'] and r['parts'][largest]])
    for n in sorted(nodes,key=lambda a:-a['failed']):
        if n['failed']:
            add('failure','核对「'+n['label']+'」的输入和数据覆盖，再查看失败记录。',
                '%d / %d 次到达发生失败'%(n['failed'],n['visits']),n['errors'])
        if len(tips)>=4:
            break
    for flag,message in [('returned','将反复要求的设备归属或业务授权证据放到审批前核实。'),
                         ('expired','核对领取队列、时限及超时升级对象。')]:
        ids=[j['id'] for j in jobs if j[flag]]
        if ids:
            add(flag,message,'%d / %d 项任务%s'%(len(ids),len(jobs),'曾退回' if flag=='returned' else '曾超时'),tasks=ids)
    return tips


class Operations:
    def __init__(self,app):
        self.app=app
        with app.storage.connect() as db:
            db.execute('CREATE INDEX IF NOT EXISTS pb_scope_date ON playbook_runs(scope,at)')

    def settings(self):
        scope=self.app.intel.scope()
        return dict(scope=scope,today=day_key(time.time()),live=scope!=DEMO_SOURCE and not scope.startswith('local:'))

    def records(self,scope,begin,end,trial,book=None,version=None,hours=None):
        with self.app.storage.connect() as db:
            where='scope=? AND at>=? AND at<?'
            args=[scope,begin,end]
            if book is not None:
                if not isinstance(book,str):
                    raise AppError('剧本筛选无效。')
                where+=' AND book=?'
                args.append(book)
            if version is not None:
                where+=' AND version=?'
                args.append(number(version,0,1000000))
            keys=db.execute('SELECT id FROM playbook_runs WHERE '+where+' ORDER BY at DESC,rowid DESC',args)
            for key, in keys:
                r=self.app.collab.get(scope,key,db)
                if (r['dry'] or scope==DEMO_SOURCE)!=trial:
                    continue
                if hours is not None and r['time_to']-r['time_from']>hours*3600:
                    continue
                yield r

    def jobs(self,scope,begin,end,trial,only_runs=None,team=False):
        desk=self.app.desk
        with desk.connect() as db:
            p=desk.directory(db)
            me=desk.actor
            allowed=bool(desk.team and (desk.lead(p,me) or 'auditor' in p[me]['roles']))
            if team and not allowed:
                raise AppError('跨成员汇总需负责人或审计权限。',403)
            jobs=[]
            for doc, in db.execute('SELECT doc FROM desk.jobs WHERE scope=?',(scope_key(scope),)):
                j=json.loads(doc)
                if not begin<=j['created']<end or (j['trial'] or scope==DEMO_SOURCE)!=trial:
                    continue
                if only_runs is not None and (j['owner']!=me or j['run'] not in only_runs):
                    continue
                if team and not j['shared']:
                    continue
                if not desk.visible(p,j) or (not team and me not in (j['owner'],j['assignee']) and me not in j['reviewers']):
                    continue
                jobs.append({k:j[k] for k in ('id','kind','status','created','ended','unit','responded',
                             'returned','expired','assignee','reviewers') if k in j})
        return jobs,allowed

    def week(self,scope,days,at):
        start,end=window(dict(days=days),at)
        trial=scope==DEMO_SOURCE
        rows=[describe(r) for r in self.records(scope,start,end,trial) if r['status'] in DONE]
        jobs,_=self.jobs(scope,start,end,trial)
        info=summary(rows)
        return dict(ended=info['ended'],finished=info['finished'],failed=info['failed'],tasks=len(jobs),
                    returned=sum(j['returned'] for j in jobs),expired=sum(j['expired'] for j in jobs))

    def query(self,scope,body,hours=None):
        begin,end=window(body)
        trial=body.get('trial',scope==DEMO_SOURCE or scope.startswith('local:'))
        if type(trial) is not bool:
            raise AppError('请选择真实或演练范围。')
        grain=body.get('grain','day')
        if grain not in ('day','week','month'):
            raise AppError('请选择日、周或月。')
        book,version=body.get('book'),body.get('version')
        if version is not None and not book:
            raise AppError('请先选择剧本。')
        groups=defaultdict(list)
        rows=[]
        latest=None
        limited=False
        slots={}
        errors=defaultdict(list)
        traffic=Counter()
        nodes=defaultdict(list)
        for r in self.records(scope,begin,end,trial,book,version,hours):
            if len(rows)==WINDOW_LIMIT:
                limited=True
                break
            entry=describe(r)
            rows.append(entry)
            group=(entry['book'],entry['version'])
            groups[group].append(entry)
            if not latest:
                latest=group
            count_agents(slots,r)
            if r['status'] not in DONE:
                continue
            for k,t in r['tasks'].items():
                unique=group+(r['id'] if r['book_id']=='draft' else '',k,t['name'])
                if t['attempts'] and t['status'] in ('finished','failed'):
                    traffic[unique]+=1
                    if t.get('failures') or t['status']=='failed':
                        errors[unique].append(r['id'])
                if group==latest and (r['book_id']!='draft' or r['id']==rows[0]['id']):
                    out=r['outputs'].get(k)
                    compact={}
                    if out:
                        compact[k]=dict(branch=out['branch'],detail={'history':[
                            dict(action=e['action']) for e in out.get('detail',{}).get('history',[])]})
                    nodes[k].append((dict(id=r['id'],outputs=compact),t))
        failures=[dict(label=key[-1],failed=len(ids),visits=traffic[key],errors=ids)
                  for key,ids in errors.items()]
        by_time=defaultdict(list)
        for row in rows:
            by_time[period(row['at'],grain)].append(row)
        trends=[dict(period=k,**summary(v)) for k,v in sorted(by_time.items())]
        books=[dict(id=k,version=v,name=g[0]['name'],**summary(g)) for (k,v),g in groups.items()]
        node_rows=[node_summary(k,g) for k,g in nodes.items()]
        jobs,allowed=self.jobs(scope,begin,end,trial,{r['id'] for r in rows} if book or hours is not None else None)
        workload=[]
        if allowed and hours is None and not book:
            shared,_=self.jobs(scope,begin,end,trial,team=True)
            buckets=defaultdict(list)
            for j in shared:
                key=j['assignee'] if j['kind'] not in SIGN else tuple(sorted(j['reviewers']))
                buckets[key].append(j)
            workload=[dict(index=i+1,review=isinstance(k,tuple),**job_summary(v))
                      for i,(k,v) in enumerate(sorted(buckets.items(),key=lambda pair:-len(pair[1])))]
        data=summary(rows)
        return dict(start=day_key(begin),end=day_key(end-1),grain=grain,trial=trial,summary=data,books=books,
                    trends=trends,nodes=node_rows,focus=rows[0]['id'] if rows else None,agents=[dict(e,runs=sorted(e['runs'])) for e in slots.values()],
                    jobs=job_summary(jobs),workload=workload,can_team=allowed,runs=rows,limited=limited,
                    suggestions=tips(data,failures,rows,jobs))
