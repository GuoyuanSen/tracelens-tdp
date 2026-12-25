"""Scoped DAG execution. Durable progress and replay share the investigation transaction."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
import json
import threading
import time
import uuid

from . import replay, opsclock
from .desk import ACTIONS,HUMAN,NODES
from .handoffs import Handoffs
from .agent import snapshot_for
from .adviser import project
from .analysts import Evidence, STATES
from .benchmarks import FLAGS
from .collaboration import summary, task_state, Halt
from .demo import DEMO_SOURCE
from .investigation import analyze, markdown_text
from .models import number
from .playbooks import Library, GROUPS, LABELS, CHECKS, FILTERS, TEMPLATES, ports, validate, bindings
from .quality import measure, report as quality_report
from .stixio import fingerprint
from .tdp import AppError
from .workflow_steps import dispatch, collect_inputs

FINAL=('finished','stopped','failed','interrupted','partial')


def brief(r):
    return replay.select(r,'id','case_id','snapshot_id','book_id','book_version','book_name','started_at','ended_at','status','reason',
                         'target','trigger','used','budget','dry','remaining','quality','partial_to','failed_node')


def dependencies(book,stop):
    mapping={n['id']:[] for n in book['nodes']}
    for e in book['edges']:
        mapping[e['target']].append(e)
    if not stop:
        return mapping,set(mapping)
    if not isinstance(stop,str) or stop not in mapping:
        raise AppError('请选择有效的局部试跑终点。')
    wanted=set()
    def visit(k):
        if k not in wanted:
            wanted.add(k)
            for e in mapping[k]:
                visit(e['source'])
    visit(stop)
    return mapping,wanted


def make_run(item,body,target,start,end,context,limit):
    book=item['book']
    now=int(time.time())
    run={'id':uuid.uuid4().hex,'playbook':True,'clock':opsclock.start(),'book_id':item['id'],'book_name':book['name'],
         'book_version':item['version'],'book':book,'mode':'playbook','trigger':context['trigger'],
         'target':target,'time_from':start,'time_to':end,'status':'running','started_at':now,'reason':'',
         'case_id':context.get('cid'),'snapshot_id':context.get('sid'),'dry':context['dry'],
         'sample':body.get('sample') if context['dry'] else None,'partial_to':body.get('until') or '',
         'budget':min(limit,book['budget']),'used':0,'steps':[],'tasks':{},'findings':[],'pending':[],
         'evidence':{},'reviews':[],'advice':{},'log':[],'current':None,'remaining':len(book['nodes']),
         'coverage':dict(FLAGS),'outputs':{},'revision':item['revision'],
         'configuration':{'team':{'name':book['name'],'id':'playbook-'+item['id'],'rev':item['version'],
                                   'policy':context['policy']},'roles':{}}}
    incoming,wanted=dependencies(book,run['partial_to'])
    for n in book['nodes']:
        k=n['id']
        run['tasks'][k]=dict(role=k,name=n['label'],type=n['type'],depends=[e['source'] for e in incoming[k]],
                             status='waiting' if k in wanted else 'skipped',summary='等待前序节点' if k in wanted else '局部试跑范围外',
                             attempts=0,at=now)
    summary(run)
    return run


def markdown(run):
    lines=['# TraceLens · 威胁透镜 | 剧本执行记录','',markdown_text(run['book_name'])+' · v'+str(run['book_version']),
           '对象 '+markdown_text(run['target'])+' · '+run['trigger']+' · '+run['status'],run['reason'],'','## 执行路径','']
    for k,t in run['tasks'].items():
        lines.append('- %s · %s · %s · %s'%(k,markdown_text(t['name']),t['status'],markdown_text(t['summary'])))
    lines+=['','## 调查发现与依据','']
    for f in run['findings']:
        lines.append('- %s · %s · 支持 %s · 反对 %s'%(STATES[f['status']],markdown_text(f['text']),
                  ', '.join(f['support']) or '无',', '.join(f['against']) or '无'))
        if f['next']:
            lines.append('  - '+markdown_text(f['next']))
    for output in run['outputs'].values():
        if output['detail'].get('decision'):
            lines+=['','## 人工协作 · '+output['detail']['decision']['id'][:8],'']
            for e in output['detail']['history']:
                lines.append('- %s · %s · %s · %s %s'%(time.strftime('%Y-%m-%d %H:%M',time.localtime(e['at'])),
                             markdown_text(e['actor']),ACTIONS[e['action']],markdown_text(e['note']),', '.join(e['refs'])))
        for todo in output['detail'].get('todo',[]):
            lines.append('- 补证 · '+markdown_text(todo))
        if 'weekly' in output['detail']:
            overview=output['detail']['weekly']
            lines+=['','## 七日运营摘要','',output['summary'],
                    '- 结束剧本 %d 次 · 完成 %d 次 · 失败 %d 次'%(overview['ended'],overview['finished'],overview['failed']),
                    '- 人工任务 %d 项 · 超时 %d 项 · 退回 %d 项'%(overview['tasks'],overview['expired'],overview['returned'])]
    for key,adv in run['advice'].items():
        lines+=['','## 辅助分析 · '+key+'（需人工核实）']
        lines.extend('- '+markdown_text(c['conclusion']) for c in adv['claims'])
    lines+=['','## 证据索引','']
    for ref,e in run['evidence'].items():
        lines.append('- %s · %s · %s'%(ref,e['provider'],markdown_text(e.get('ref',ref))))
    return '\n'.join(lines)+'\n'+quality_report(run.get('quality'))


class Workflows(Handoffs):
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        self.library=Library(app)
        self.wake=threading.Event()
        self.pending={}
        self.lock=threading.Lock()
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS playbook_runs(
                    scope TEXT,id TEXT PRIMARY KEY,book TEXT,version INTEGER,owner TEXT,at INTEGER,cache BLOB);
                CREATE INDEX IF NOT EXISTS pb_run_scope ON playbook_runs(scope,at);
            """)

    def recent(self,scope,case_id=None):
        with self.store.connect() as db:
            q='SELECT r.id FROM playbook_runs r JOIN collaborations c ON c.id=r.id WHERE r.scope=?'
            args=[scope]
            if case_id:
                q+=' AND c.cid=?'
                args.append(case_id)
            rows=db.execute(q+' ORDER BY r.at DESC,r.rowid DESC LIMIT 50',args).fetchall()
            return [brief(self.app.collab.get(scope,key,db)) for key, in rows]

    def get(self,scope,key):
        run=self.app.collab.get(scope,key)
        if not run.get('playbook'):
            raise AppError('执行记录不属于剧本。',404)
        return run

    def dashboard(self,scope):
        catalog=self.app.profiles.catalog()
        with self.store.connect() as db:
            triggers=[dict(zip(('id','book','version','kind','period','due','task','enabled','last'),row))
                      for row in db.execute('SELECT id,book,version,kind,period,due,task,enabled,last FROM playbook_triggers WHERE scope=?',(scope,))]
            tasks=[dict(zip(('id','target','state'),r)) for r in db.execute(
                "SELECT id,target,state FROM watch_tasks WHERE source=? AND state!='ended'",(scope,))]
        return dict(scope=scope,desk=self.app.desk.info(),books=self.library.list(scope),runs=self.recent(scope),groups=GROUPS,
                    checks=CHECKS,filters=FILTERS,ports={k:ports(k) for k in LABELS},triggers=triggers,watch=tasks,
                    cases=self.app.evaluation.cases(scope),archives=self.store.list(scope),
                    roles={k:p['name'] for k,p in catalog['roles'].items() if p['enabled'] and k not in ('commander','reviewer')},
                    teams={k:p['name'] for k,p in catalog['teams'].items() if p['enabled']})

    def prepare(self,scope,body,draft=False,trigger='web',limit=8):
        if draft:
            book=body.get('book')
            item=dict(id='draft',version=0,revision=0,book=book)
            plan=validate(book,self.app.profiles.catalog())
            if not plan['valid']:
                raise AppError(plan['errors'][0])
            deps=bindings(book,self.app)
        else:
            item,plan,deps=self.library.published(scope,body.get('id'),body.get('version'))
            book=item['book']
        dry=draft or 'sample' in body
        interactive=body.get('interactive') is True
        if trigger=='mcp' and any(n['type'] in NODES for n in book['nodes']):
            raise AppError('含协作节点的剧本需从工作台发起。',403)
        if not dry or interactive:
            self.app.desk.validate(book)
        if not dry and body.get('until'):
            raise AppError('仅案例试跑可以指定局部终点。')
        policies={d['team']['policy'] for d in deps.values() if 'team' in d}
        policy='local' if 'local' in policies else 'internal' if 'internal' in policies else 'normal'
        context={'scope':scope,'dry':dry,'trigger':'debug' if dry else trigger,'policy':policy}
        if dry:
            gold=self.app.evaluation.case(scope,body.get('sample',book['sample']))
            if interactive and gold['source']!='synthetic':
                raise AppError('协作演练只支持合成案例。')
            context.update(gold=gold,trigger='debug',end=0,interactive=interactive)
            target,start,end=gold['title'],0,0
        else:
            cid,sid=body.get('case_id'),body.get('snapshot_id')
            if not isinstance(cid,str) or not isinstance(sid,str):
                raise AppError('需要同平台的档案和快照。')
            case=self.store.get(cid)
            if case['source']!=scope:
                raise AppError('档案不属于当前平台。',403)
            snap=snapshot_for(case,sid)
            a=snap['analysis']
            target,start,end=a['ip'],a['time_from'],a['time_to']
            context.update(cid=cid,sid=sid,comparison=snap.get('remediation_comparison'),
                           end=int(time.time()) if trigger=='timer' else end,target=target,start=start)
            refresh=any(n['config'].get('refresh') for n in book['nodes'])
            if refresh and (body.get('consent') is not True or limit<1 or
                            (scope!=DEMO_SOURCE and self.app.sources.offline())):
                raise AppError('此剧本会只读刷新 TDP，需要确认接收方与查询范围。',403)
        run=make_run(item,body,target,start,end,context,limit)
        if dry:
            run['sample']=gold['id']
        run['versions']={k:fingerprint(v)[:12] for k,v in deps.items()}
        cache={'context':context,'levels':plan['levels'],'bindings':deps,'packets':{},'records':{},'loaded':False}
        return run,cache

    def start(self,scope,body,draft=False,owner='web',authorize=None,limit=8,trigger='web'):
        run,cache=self.prepare(scope,body,draft,trigger,limit)
        return self._launch(scope,owner,run,cache,authorize,False)

    def _launch(self,scope,owner,run,cache,authorize,retry,schedule=None):
        key=run['id']
        self.app.agent._claim(key)
        try:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                if schedule:
                    self._consume_trigger(db,scope,schedule,key)
                prior=None
                if retry:
                    prior=self.app.collab.get(scope,key,db)
                    opsclock.checkpoint(run,'retry')
                    if prior['status']!='failed' or prior['ended_at']!=run['last_end']:
                        raise AppError('此执行已变化，请刷新后重试。',409)
                    db.execute("UPDATE collaborations SET doc=?,command='' WHERE id=?",(json.dumps(run),key))
                else:
                    db.execute('INSERT INTO collaborations VALUES (?,?,?,?,?,?,?)',
                        (key,scope,run['case_id'] or '',run['snapshot_id'] or '',owner,'',json.dumps(run)))
                    db.execute('INSERT INTO playbook_runs VALUES (?,?,?,?,?,?,?)',
                        (scope,key,run['book_id'],run['book_version'],owner,run['started_at'],replay.pack(cache)))
                replay.record(db,run,'retry' if retry else 'start',prior)
            result=copy.deepcopy(run)
            threading.Thread(target=self._worker,args=(scope,run,cache,authorize),daemon=True,
                             name='playbook-'+key[:8]).start()
            return result
        except Exception:
            self.app.agent._release(key)
            raise

    def _commit(self,r,cache,phase,final=False):
        summary(r)
        r['remaining']=sum(t['status'] in ('waiting','running','awaiting') for t in r['tasks'].values())
        notify=[n for n in r['book']['nodes'] if n['type']=='notify' and n['id'] in r['outputs'] and not r['dry']]
        with (self.app.desk.connect(True) if notify else self.store.connect()) as db:
            if not notify:
                db.execute('BEGIN IMMEDIATE')
            doc,cmd=db.execute('SELECT doc,command FROM collaborations WHERE id=?',(r['id'],)).fetchone()
            prior=json.loads(doc)
            for n in notify:
                if n['id'] not in prior['outputs'] and cmd!='stop':
                    target=self.app.desk.resolve(n['config'].get('user'))
                    people=self.app.desk.directory(db)
                    if target in people and (target==self.app.desk.actor or self.app.desk.lead(people,self.app.desk.actor)):
                        self.app.desk.event(db,cache['context']['scope'],None,'notify',recipients=[target])
            if final:
                if cmd=='stop':
                    r.update(status='stopped',reason='已停止，保留已完成节点。')
                r['quality']=measure(r,cache['context'].get('gold'))
            opsclock.checkpoint(r,phase)
            replay.record(db,r,phase,prior)
            db.execute('UPDATE collaborations SET doc=? WHERE id=?',(json.dumps(r,ensure_ascii=False),r['id']))
            db.execute('UPDATE playbook_runs SET cache=? WHERE id=?',(replay.pack(cache),r['id']))
            if final:
                db.execute('DELETE FROM investigation_lease WHERE run_id=?',(r['id'],))

    def retry(self,scope,key):
        run=self.get(scope,key)
        with self.store.connect() as db:
            owner,raw=db.execute('SELECT owner,cache FROM playbook_runs WHERE scope=? AND id=?',(scope,key)).fetchone()
        if owner!='web' or run['status']!='failed' or not run.get('failed_node'):
            raise AppError('只能在工作台重试失败的手动剧本。',409)
        cache=replay.unpack(raw)
        if run['book_id']!='draft':
            self.library.published(scope,run['book_id'],run['book_version'])
        if fingerprint(bindings(run['book'],self.app))!=fingerprint(cache['bindings']):
            raise AppError('角色配置已变化，请重新启动。',409)
        if run['tasks'][run['failed_node']]['attempts']>=3:
            raise AppError('该节点已达到重试次数上限。',409)
        run.update(status='running',last_end=run.pop('ended_at'),reason='',failed_node=None)
        run['coverage']['failed']=False
        run.pop('quality',None)
        for t in run['tasks'].values():
            if t['status'] in ('running','failed','awaiting'):
                t.update(status='waiting',summary='等待重试')
        return self._launch(scope,owner,run,cache,None,True)

    def _check(self,scope,r,cache,authorize):
        while True:
            if (not self.app.agent._continue(r['id']) or not self.app.watch.allowed() or
                    (authorize is not None and not authorize()) or
                    (scope!=DEMO_SOURCE and self.app.intel.scope()!=scope) or
                    (scope==DEMO_SOURCE and authorize is None and self.app.intel.scope()!=scope)):
                raise Halt('授权或来源已变化。')
            with self.store.connect() as db:
                command=db.execute('SELECT command FROM collaborations WHERE id=?',(r['id'],)).fetchone()[0]
                if r['book_id'] not in TEMPLATES and r['book_id']!='draft' and not db.execute(
                    'SELECT 1 FROM playbooks WHERE scope=? AND id=? AND enabled=1',(scope,r['book_id'])).fetchone():
                    raise Halt('剧本已停用。')
            if command=='stop':
                raise Halt('已停止本次执行。')
            if command!='pause':
                if r['status']=='paused':
                    r['status']='running'
                    self._commit(r,cache,'resumed')
                return
            if r['status']!='paused':
                r['status']='paused'
                self._commit(r,cache,'paused')
            self.wake.wait(.4)
            self.wake.clear()

    def _load(self,scope,r,cache):
        ctx=cache['context']
        if r['dry']:
            cache['records']=ctx['gold']['evidence']
            r['coverage'].update(ctx['gold'].get('flags',{}))
        else:
            case=self.store.get(r['case_id'])
            snap=snapshot_for(case,r['snapshot_id'])
            cache['input_signature']=fingerprint(snap['analysis'])
            data=Evidence(self.app,scope,r)
            data.collect(case,snap)
            data.enrich()
            cache['records']=data.snapshot()
            r['coverage'].update(partial=data.partial,missing=data.missing,limited=data.limited)
        cache['loaded']=True

    def _refresh(self,scope,r,cache,k):
        if r['dry'] or cache.get('refreshed'):
            return
        if r['used']>=r['budget'] or (scope!=DEMO_SOURCE and self.app.sources.offline()):
            raise AppError('未获刷新授权或预算不足。')
        case=self.store.get(r['case_id'])
        if case['source']!=scope:
            raise Halt('来源已变化。')
        snap=snapshot_for(case,r['snapshot_id'])
        client=self.app.case_client(case,snap['analysis'])
        start,end=r['time_from'],r['time_to']
        if r['trigger']=='timer':
            end=int(time.time())
            start=max(0,end-(r['time_to']-r['time_from']))
        r['used']+=1
        self._commit(r,cache,'query')
        a=analyze(r['target'],start,end,client.logs(r['target'],start,end))
        a['mode']=client.mode
        if client.mode=='demo':
            a['demo_anchor']=client.anchor
        child=self.store.create(r['target'],scope,a)
        r['steps'].append(dict(case_id=child['id'],snapshot_id=child['snapshots'][0]['id'],target=r['target'],
                               events=len(a['evidence']),depth=0,why='剧本只读刷新',requested_by=[k]))
        # Keep initial evidence IDs stable. Refreshed records have their own snapshot references.
        board=Evidence(self.app,scope,dict(r,time_from=start,time_to=end))
        board.collect(child,child['snapshots'][0])
        fresh={'R'+ref[1:]:e for ref,e in board.tdp.items()}
        cache['records'].update(fresh)
        cache['context']['fresh']=True
        cache['refreshed']=True
        r['coverage'].update(partial=board.partial,missing=not fresh)

    def _ai_data(self,scope,key,nid):
        self.app.adviser._guard()
        run=self.get(scope,key)
        if (scope==DEMO_SOURCE or run.get('awaiting')!=nid or run['status']!='running' or
                run['dry'] or run['trigger']!='web' or self.app.intel.scope()!=scope):
            raise AppError('当前节点不允许模型调用。',403)
        n=next(x for x in run['book']['nodes'] if x['id']==nid)
        profile=self.app.profiles.catalog()['roles'].get(n['config']['profile'])
        if not profile or not profile['enabled'] or fingerprint(bindings(run['book'],self.app)[nid])[:12]!=run['versions'][nid]:
            raise AppError('角色已变更，请停止后重试。',409)
        policy=run['configuration']['team']['policy']
        if policy=='local':
            raise AppError('本地策略不允许模型请求。',403)
        model,secret=self.app.models.resolve(profile['model'],policy=='internal')
        selected={k:run['evidence'][k] for k in run['ai_refs'] if k in run['evidence']}
        packet=project(profile,selected,run['findings'])
        if not packet['evidence']:
            raise AppError('无允许发送的引用，请跳过此节点。',409)
        data=self.app.adviser._data(profile,model,packet)
        data.update(run_id=key,node=nid,retries=0,scope_hash=fingerprint(scope))
        return self.app.adviser._sign(data),model,secret

    def approve(self,scope,body,action):
        key=body.get('run_id')
        nid=body.get('node')
        if not isinstance(key,str) or not isinstance(nid,str):
            raise AppError('操作对象无效。')
        build=lambda:self._ai_data(scope,key,nid)
        if action=='ai-preview':
            data,_,secret=build()
            return self.app.adviser._issue(data,secret)
        if self.get(scope,key).get('awaiting')!=nid:
            raise AppError('当前调查没有等待该节点。',409)
        with self.lock:
            if self.pending.get((key,nid))!='waiting':
                raise AppError('该请求已处理或超时。',409)
            self.pending[(key,nid)]='sent'
        result=None
        try:
            if action=='ai-confirm':
                result=self.app.adviser._send(build,body.get('approval'))
        finally:
            with self.lock:
                if (key,nid) in self.pending:
                    self.pending[(key,nid)]=result
            self.wake.set()
        return {'ok':True}

    def _ai(self,scope,r,n,inputs,cache,check):
        packet=collect_inputs(inputs)
        nid=n['id']
        pair=(r['id'],nid)
        result=None
        if (cache['bindings'][nid].get('available') and r['trigger']=='web' and not r['dry'] and scope!=DEMO_SOURCE and not self.app.sources.offline()
              and cache['context']['policy']!='local' and packet['refs']):
            with self.lock:
                self.pending[pair]='waiting'
            try:
                r.update(awaiting=nid,ai_refs=packet['refs'][:100])
                r['tasks'][nid]['status']='awaiting'
                self._commit(r,cache,'dispatch')
                deadline=time.monotonic()+300
                while time.monotonic()<deadline:
                    check()
                    with self.lock:
                        result=self.pending[pair]
                    if result not in ('waiting','sent'):
                        break
                    self.wake.wait(.5)
                    self.wake.clear()
            finally:
                r.pop('awaiting',None)
                r.pop('ai_refs',None)
                with self.lock:
                    self.pending.pop(pair,None)
        if isinstance(result,dict):
            r['advice'][nid]=result
        return dict(packet=packet,branch='next',detail={'assisted':isinstance(result,dict)},inputs=len(inputs),
                    summary='模型建议已附加，需人工核实' if isinstance(result,dict) else '未调用或未取得模型结果，继续本地分析')

    def _local_step(self,r,scope,node,parents,cache):
        with opsclock.timed(r,node['id']):
            return dispatch(self.app,scope,node,parents,cache['records'],cache['bindings'],r['coverage'],cache['context'])

    def _worker(self,scope,r,cache,authorize):
        check=lambda:self._check(scope,r,cache,authorize)
        book=r['book']
        inputs,wanted=dependencies(book,r['partial_to'])
        nodes={n['id']:n for n in book['nodes']}
        packets=cache['packets']
        failed=None
        try:
            check()
            if not cache['loaded']:
                self._load(scope,r,cache)
            for layer in cache['levels']:
                check()
                active={}
                gates=[]
                for k in layer:
                    t=r['tasks'][k]
                    if k not in wanted or t['status'] in ('finished','skipped'):
                        continue
                    live=[packets[e['source']] for e in inputs[k] if e['source'] in packets and
                          r['outputs'][e['source']]['branch']==e['port']]
                    if inputs[k] and not live:
                        task_state(r,k,'skipped','未选中此路径')
                        continue
                    if nodes[k]['type'] in HUMAN and (not r['dry'] or cache['context'].get('interactive')):
                        gates.append((nodes[k],live))
                    else:
                        active[k]=live
                if gates:
                    while not self.park(scope,r,cache,gates):
                        check()
                    return
                for k,live in active.items():
                    task_state(r,k,'running','已接收 %d 路输入'%len(live))
                if not active:
                    self._commit(r,cache,'collect')
                    continue
                first=next(iter(active))
                r['current']={'target':r['target'],'why':nodes[first]['label'],'depth':0}
                self._commit(r,cache,'dispatch')
                # Serialize calls that may leave the device. Pure analysis uses a bounded pool.
                results={}
                for k,parents in active.items():
                    check()
                    failed=k
                    if nodes[k]['config'].get('refresh'):
                        with opsclock.timed(r,k):
                            self._refresh(scope,r,cache,k)
                    if nodes[k]['type']=='ai':
                        with opsclock.timed(r,k,model=True):
                            results[k]=self._ai(scope,r,nodes[k],parents,cache,check)
                with ThreadPoolExecutor(max_workers=min(4,len(active)),thread_name_prefix='playbook') as pool:
                    work={pool.submit(self._local_step,r,scope,nodes[k],parents,cache):k
                          for k,parents in active.items() if k not in results}
                    errors=set()
                    for job in as_completed(work):
                        k=work[job]
                        try:
                            results[k]=job.result()
                        except Exception:
                            errors.add(k)
                for k in active:
                    if k in errors:
                        task_state(r,k,'failed','节点分析失败，请核对输入与覆盖。')
                        continue
                    out=results[k]
                    packet=out.pop('packet')
                    packets[k]=packet
                    out.update(refs=packet['refs'][:40],count=len(packet['refs']))
                    r['outputs'][k]=out
                    for ref in packet['refs']:
                        r['evidence'][ref]=cache['records'][ref]
                    for f in packet['facts']:
                        if f not in r['findings']:
                            r['findings'].append(f)
                    if nodes[k]['type'] in ('review','team'):
                        r['reviews'].append(dict(at=int(time.time()),used=r['used'],codes=[f['code'] for f in packet['facts']],
                                                 requests=[],retry=False))
                    task_state(r,k,'finished',out['summary'])
                if errors:
                    failed=next(k for k in active if k in errors)
                    raise AppError('节点分析失败。')
                failed=None
                r['current']=None
                self._commit(r,cache,'reviewed' if any(nodes[k]['type']=='review' for k in active) else 'collect')
            check()
            reason='所有已选路径执行完毕。'
            if r['partial_to']:
                reason='局部试跑完成。' if r['partial_to'] in packets else '目标节点未被当前分支选中。'
            r.update(status='finished',reason=reason)
        except Halt as exc:
            r.update(status='stopped',reason=str(exc))
        except Exception:
            key=failed or next((k for k,t in r['tasks'].items() if t['status'] in ('running','waiting')),None)
            r.update(status='failed',reason='节点未完成，请核对输入、授权和数据覆盖。',failed_node=key)
            r['coverage']['failed']=True
            if key:
                task_state(r,key,'failed',r['reason'])
        finally:
            if r['status']!='waiting_human':
                r['current']=None
                r['ended_at']=int(time.time())
                for t in r['tasks'].values():
                    if r['status']=='stopped' and t['status'] in ('waiting','running','awaiting'):
                        t.update(status='skipped',summary='已停止派发')
                try:
                    self._commit(r,cache,'final',True)
                except Exception:
                    self.app.agent._release(r['id'])
                    raise

    def bind(self,scope,body):
        if body.get('consent') is not True or body.get('kind') not in ('timer','watch'):
            raise AppError('请确认触发来源及只读范围。')
        item,_,_=self.library.published(scope,body.get('id'),body.get('version'))
        period=number(body.get('period',60),5,10080)
        cid=sid=task=None
        if body['kind']=='timer':
            case,snap=self.app.memory.snapshot(scope,body)
            cid,sid=case['id'],snap['id']
        else:
            task=body.get('task')
            with self.store.connect() as db:
                if not isinstance(task,str) or not db.execute("SELECT 1 FROM watch_tasks WHERE id=? AND source=? AND state='active'",
                                                             (task,scope)).fetchone():
                    raise AppError('请选择当前平台已启用的值守任务。')
        key=uuid.uuid4().hex
        with self.store.connect() as db:
            db.execute('INSERT INTO playbook_triggers VALUES (?,?,?,?,?,?,?,?,?,?,1,NULL)',
                       (scope,key,item['id'],item['version'],body['kind'],period,int(time.time())+period*60,task,cid,sid))
        return {'id':key}

    def unbind(self,scope,key):
        if not isinstance(key,str):
            raise AppError('请选择触发器。')
        with self.store.connect() as db:
            db.execute('DELETE FROM playbook_triggers WHERE id=? AND scope=?',(key,scope))
            db.execute('DELETE FROM playbook_queue WHERE tid=? AND scope=?',(key,scope))
        return {'removed':True}

    @staticmethod
    def enqueue(db,scope,run):
        if run.get('case_id') and (run['new'] or run['changed']):
            db.execute("""INSERT OR IGNORE INTO playbook_queue SELECT scope,id,?,?,? FROM playbook_triggers
                         WHERE scope=? AND enabled=1 AND kind='watch' AND task=?
                         AND NOT EXISTS (SELECT 1 FROM playbooks b WHERE b.scope=playbook_triggers.scope
                                         AND b.id=playbook_triggers.book AND b.enabled=0)""",
                       (run['id'],run['case_id'],run['snapshot_id'],scope,run['task_id']))

    @staticmethod
    def _consume_trigger(db,scope,schedule,status):
        # Consume the event in the transaction that stores the new run. If another
        # investigation wins the lease, the next scheduler pass can still use it.
        key,rid,due,period=schedule
        if rid and not db.execute("DELETE FROM playbook_queue WHERE scope=? AND tid=? AND rid=?",
                                  (scope,key,rid)).rowcount:
            raise AppError('值守事件已处理。',409)
        now=int(time.time())
        updated=db.execute("""UPDATE playbook_triggers SET due=?,last=?
            WHERE scope=? AND id=? AND enabled=1 AND due=?
            AND (kind='timer' OR EXISTS (SELECT 1 FROM watch_tasks w WHERE w.id=playbook_triggers.task
                AND w.state='active' AND w.source=playbook_triggers.scope))""",
            (now+period*60,status,scope,key,due))
        if not updated.rowcount:
            raise AppError('触发器已停用或更新。',409)

    def tick(self):
        if self.app.watch.allowed():
            current=self.app.intel.scope()
            self.app.desk.housekeeping(current)
            self.pump(current)
        scope=self.app.watch.source()
        now=int(time.time())
        if not scope or not self.app.watch.allowed() or (scope!=DEMO_SOURCE and self.app.sources.offline()):
            return
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM investigation_lease WHERE expires>?',(now,)).fetchone():
                return
            row=db.execute("""SELECT t.id,t.book,t.version,t.kind,t.period,coalesce(q.cid,t.cid),
                coalesce(q.sid,t.sid),q.rid,t.due FROM playbook_triggers t
                LEFT JOIN playbook_queue q ON q.tid=t.id AND q.scope=t.scope
                WHERE t.scope=? AND t.enabled=1
                AND NOT EXISTS (SELECT 1 FROM playbooks b WHERE b.id=t.book AND b.scope=t.scope AND b.enabled=0)
                AND ((t.kind='timer' AND t.due<=?) OR (q.rid IS NOT NULL AND
                EXISTS (SELECT 1 FROM watch_tasks w WHERE w.id=t.task AND w.state='active' AND w.source=t.scope)))
                ORDER BY t.due,q.rowid LIMIT 1""",(scope,now)).fetchone()
            if not row:
                return
        key,book,version,kind,period,cid,sid,rid,due=row
        schedule=(key,rid,due,period)
        try:
            run,cache=self.prepare(scope,dict(id=book,version=version,case_id=cid,snapshot_id=sid,consent=True),
                                   trigger=kind)
        except AppError:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                self._consume_trigger(db,scope,schedule,'failed')
            return
        try:
            self._launch(scope,'auto',run,cache,None,False,schedule)
        except AppError as exc:
            if exc.status!=409:
                raise

    def compare(self,scope,body):
        versions=body.get('versions')
        if not isinstance(versions,list) or len(versions)!=2 or versions[0]==versions[1]:
            raise AppError('请选择两个不同的版本。')
        arms=[]
        for version in versions:
            item=self.library.read(scope,body.get('id'),version)
            book=item['book']
            plan=validate(book,self.app.profiles.catalog())
            if not plan['valid']:
                raise AppError(plan['errors'][0])
            deps=bindings(book,self.app)
            if item.get('binding',fingerprint(deps))!=fingerprint(deps):
                raise AppError('角色配置与发布时不一致，不能公平对比。',409)
            arms.append(dict(version=version,items=self.benchmark(scope,book,plan,deps)))
        return {'arms':arms}

    def benchmark(self,scope,book,plan,deps):
        cases=self.app.evaluation.cases(scope)[:12]
        scores=[]
        for meta in cases:
            gold=self.app.evaluation.case(scope,meta['id'])
            rows=gold['evidence']
            ctx=dict(dry=True,gold=gold,end=0)
            incoming,_=dependencies(book,'')
            nodes={n['id']:n for n in book['nodes']}
            taken={}
            facts=[]
            for layer in plan['levels']:
                for k in layer:
                    live=[taken[e['source']]['packet'] for e in incoming[k] if e['source'] in taken
                          and taken[e['source']]['branch']==e['port']]
                    if incoming[k] and not live:
                        continue
                    if nodes[k]['type']=='ai':
                        taken[k]=dict(packet=collect_inputs(live),branch='next')
                    else:
                        taken[k]=dispatch(self.app,scope,nodes[k],live,rows,deps,gold['flags'],ctx)
                    for f in taken[k]['packet']['facts']:
                        if f not in facts:
                            facts.append(f)
            q=measure(dict(findings=facts,evidence=rows),gold)
            scores.append(dict(case=meta['title'],score=q['score'],facts=q['fact_rate'],forbidden=q['forbidden'],
                               nodes=len(taken),gaps=sum(f['status']=='insufficient' for f in facts)))
        return scores

    def dispatch(self,action,body):
        scope=self.app.intel.check_scope(body)
        if action=='read':
            return self.library.read(scope,body.get('id'),body.get('version'))
        if action=='validate':
            plan=validate(body.get('book'),self.app.profiles.catalog())
            if plan['valid']:
                try:
                    self.app.desk.validate(body['book'])
                except AppError as exc:
                    plan['valid']=False
                    plan['errors'].append(str(exc))
            return plan
        if action in ('save','publish'):
            return self.library.write(scope,body,action=='publish')
        if action=='enable':
            return self.library.enable(scope,body.get('id'),body.get('enabled'))
        if action in ('start','debug'):
            return self.start(scope,body,draft=action=='debug')
        if action=='run':
            return self.get(scope,body.get('run_id'))
        if action in ('pause','resume','stop'):
            key=body.get('run_id')
            if self.get(scope,key)['status']=='waiting_human':
                if action!='stop':
                    raise AppError('等待人工处理的任务必须在协作中心办理。',409)
                if not self.resolve_gate(scope,key,'发起人已停止剧本。'):
                    raise AppError('任务状态已变化，请刷新。',409)
                return self.get(scope,key)
            result=self.app.collab.control(scope,key,action)
            self.wake.set()
            return result
        if action=='retry':
            return self.retry(scope,body.get('run_id'))
        if action=='report':
            return {'markdown':markdown(self.get(scope,body.get('run_id')))}
        if action=='bind':
            return self.bind(scope,body)
        if action=='unbind':
            return self.unbind(scope,body.get('trigger_id'))
        if action=='compare':
            return self.compare(scope,body)
        if action in ('ai-preview','ai-confirm','ai-skip'):
            return self.approve(scope,body,action)
        raise AppError('未知剧本操作。',404)
