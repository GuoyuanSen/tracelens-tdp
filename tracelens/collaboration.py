"""One coordinator per workspace. Only this worker can spend the shared pivot budget."""
from concurrent.futures import ThreadPoolExecutor, as_completed
import copy
import json
import threading
import time
import uuid

from .agent import Plan, snapshot_for
from . import replay, quality
from .analysts import Evidence, MODES, STATES
from .profiles import BY_TOOL, participants, state_for, role_rows, run_role, review_role, team_rows
from .demo import DEMO_SOURCE
from .investigation import markdown_text
from .tdp import AppError

ACTIVE = ('running','paused')
TERMINAL = ('finished','partial','stopped','interrupted','failed')
REASONS = {'offline':'离线复核已完成，未追加平台查询','budget':'达到共享查询上限','complete':'没有更多符合范围的关联对象',
           'failed':'调查未完成，已保留可用记录','stopped':'已停止派发，保留已返回的结果',
           'authorization':'来源、权限或连接状态变化，已停止后续查询',
           'error':'部分任务失败，请核对来源后重试','retry':'单独重试完成，已重新复核',
           'interrupted':'运行服务已中断，未自动重放查询'}


def log(run,role,text):
    run['log'].append({'at':int(time.time()),'role':role,'text':text})
    run['log']=run['log'][-120:]


def task_state(run,role,status,message):
    task=run['tasks'][role]
    if status=='running':
        task['attempts']+=1
    task.update(status=status,summary=message,at=int(time.time()))
    log(run,role,message)


def new_run(case,snap,mode,budget,assisted,configuration):
    cap,depth,rounds=MODES[mode]
    a=snap['analysis']
    run={'id':uuid.uuid4().hex,'case_id':case['id'],'snapshot_id':snap['id'],'target':case['ip'],
         'time_from':a['time_from'],'time_to':a['time_to'],'mode':mode,'budget':min(budget,cap),'used':0,
         'max_depth':depth,'max_reviews':rounds,'reviews':[],'status':'running','reason':'',
         'started_at':int(time.time()),'assisted':assisted,'tasks':{},'steps':[],'pending':[],
         'findings':[],'evidence':{},'gaps':[],'log':[],'remaining':0,'advice':{},'current':None}
    run['configuration']=configuration
    groups=[['commander'],*configuration['team']['groups'],['reviewer']]
    for role,p in configuration['roles'].items():
        name,goal=p['name'],p['goal']
        stage=next(i for i,g in enumerate(groups) if role in g)
        deps=groups[stage-1] if stage else []
        run['tasks'][role]={'role':role,'name':name,'goal':goal,'depends':deps,'attempts':0,
                            'status':'waiting','summary':'等待分配'}
    summary(run)
    task_state(run,'commander','running','已锁定起点、数据源和时间窗口')
    return run


def flags(board,run):
    return {'partial':board.partial,'missing':board.missing,'limited':board.limited,
            'failed':any(t['status']=='failed' for t in run['tasks'].values())
                     or any(s.get('error') for s in run['steps'])}


def combine(run,role,items):
    for f in items:
        if any(k not in run['evidence'] for k in f['support']+f['against']):
            raise ValueError('missing reference')
        f['role']=role
    run['findings']=[f for f in run['findings'] if f['role']!=role]+items
    limited=any(f['status']=='insufficient' for f in items)
    task_state(run,role,'partial' if limited else 'finished',
               '%d 项发现 · %d 项待补证'%(len(items),sum(f['status']=='insufficient' for f in items)))


def summary(run):
    findings=run['findings']
    findings.sort(key=lambda f:list(run['tasks']).index(f['role']))
    gaps=[f['next'] for f in findings if f['status']=='insufficient' and f['next']]
    run['gaps']=list(dict.fromkeys(gaps))
    run['conflicts']=[f['code'] for f in findings if f['status']=='conflicted' and f['role']!='reviewer']
    run['counts']={s:sum(f['status']==s for f in findings if f['role']!='reviewer') for s in STATES}
    run['verdict']=next((s for s in ('conflicted','suspicious','insufficient','supported')
                         if any(f['status']==s for f in findings)),'insufficient')


class Halt(Exception):
    pass


class Collaboration:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        self.wake=threading.Event()
        with self.store.connect() as db:
            db.executescript("""
              CREATE TABLE IF NOT EXISTS collaborations(
                id TEXT PRIMARY KEY, scope TEXT, cid TEXT, sid TEXT, owner TEXT, command TEXT, doc TEXT);
              CREATE INDEX IF NOT EXISTS collab_scope ON collaborations(scope,cid,sid);
            """)
            replay.schema(db)

    def get(self,scope,key,db=None):
        if db is None:
            with self.store.connect() as conn:
                return self.get(scope,key,conn)
        if not isinstance(key,str):
            raise AppError('请选择协同调查。')
        # A completion updates the document and releases the lease in the same commit.
        # Read both from one SQLite snapshot to avoid falsely reporting interruption.
        row=db.execute('''SELECT c.doc,c.command,l.expires FROM collaborations c
            LEFT JOIN investigation_lease l ON l.run_id=c.id WHERE c.scope=? AND c.id=?''',
            (scope,key)).fetchone()
        if not row:
            raise AppError('协同调查不存在。',404)
        run=json.loads(row[0])
        if run['status'] in ACTIVE:
            if row[2] is None or row[2]<=time.time():
                run.update(status='interrupted',reason=REASONS['interrupted'])
            elif row[1]=='stop':
                run['status']='stopping'
            elif row[1]=='pause' and run['status']=='running':
                run['status']='pausing'
        return run

    def recent(self,scope,cid=None,sid=None,flows=False):
        query='SELECT id FROM collaborations WHERE scope=?'
        if not flows:
            query+=' AND id NOT IN (SELECT id FROM playbook_runs)'
        args=[scope]
        if cid:
            query+=' AND cid=?'
            args.append(cid)
            if sid is not None:
                query+=' AND sid=?'
                args.append(sid)
        with self.store.connect() as db:
            ids=db.execute(query+' ORDER BY rowid DESC LIMIT 20',args).fetchall()
            result=[]
            for key, in ids:
                run=self.get(scope,key,db)
                result.append({k:run[k] for k in ('id','case_id','snapshot_id','mode','status','started_at',
                                                  'target','used','budget','reason')})
                if run.get('playbook'):
                    result[-1].update(playbook=True,book_name=run['book_name'],dry=run['dry'])
            return result

    def start(self,case,snap,mode='standard',owner='web',limit=8,authorize=None,approval=None,team='standard'):
        if not isinstance(mode,str) or mode not in MODES:
            raise AppError('请选择快速、标准或深度模式。')
        configuration=self.app.profiles.plan(team)
        if approval is not None:
            self.app.adviser.verify(case,snap,'commander',approval,team=team)
        offline=case['source']!=DEMO_SOURCE and self.app.sources.offline()
        if offline:
            if configuration['team']['policy']!='local' or owner!='web' or case['source']!=self.app.watch.source():
                raise AppError('请在工作台选择仅本地规则团队复核已有快照。',403)
        elif case['source']!=DEMO_SOURCE:
            self.app.case_client(case,snap['analysis'])
        run=new_run(case,snap,mode,limit,approval is not None,configuration)
        if offline:
            run.update(local_snapshot=True,budget=0,max_reviews=1)
        return self._launch(case,snap,run,owner,authorize,approval,None)

    def _launch(self,case,snap,run,owner,authorize,approval,retry):
        scope=case['source']
        key=run['id']
        run['retryable']=owner=='web'
        agent=self.app.agent
        agent._claim(key)
        try:
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                if retry:
                    prev=db.execute('SELECT doc,owner FROM collaborations WHERE id=? AND scope=?',(key,scope)).fetchone()
                    if not prev or prev[1]!='web' or prev[0]!=retry['original']:
                        raise AppError('调查记录已变化，请刷新。',409)
                    db.execute("UPDATE collaborations SET doc=?,command='' WHERE id=?",(json.dumps(run),key))
                else:
                    db.execute('INSERT INTO collaborations VALUES(?,?,?,?,?,?,?)',
                               (key,scope,case['id'],snap['id'],owner,'',json.dumps(run)))
                replay.record(db,run,'retry' if retry else 'start',json.loads(retry['original']) if retry else None)
            initial=copy.deepcopy(run)
            worker=threading.Thread(target=self._work,args=(case,snap,run,authorize,approval,retry),
                                    daemon=True,name='collaboration-'+key[:8])
            worker.start()
        except Exception:
            agent._release(key)
            raise
        return initial

    def control(self,scope,key,command,owner='web'):
        if command not in ('pause','resume','stop'):
            raise AppError('不支持的协同操作。')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            run=self.get(scope,key,db)
            record=db.execute('SELECT command,owner FROM collaborations WHERE id=?',(key,)).fetchone()
            if owner!='web' and record[1]!=owner:
                raise AppError('只能停止当前令牌启动的协同调查。',403)
            if run['status'] in TERMINAL or run['status']=='stopping':
                if command=='stop':
                    return {'id':key,'status':run['status']}
                raise AppError('调查已经结束。',409)
            if command=='resume' and record[0]!='pause':
                raise AppError('当前调查未暂停。',409)
            db.execute('UPDATE collaborations SET command=? WHERE id=?',('' if command=='resume' else command,key))
            replay.record(db,run,command,run)
        self.wake.set()
        return self.get(scope,key)

    def retry(self,scope,key,role):
        if not isinstance(role,str) or role=='commander':
            raise AppError('只可重试失败的任务。')
        with self.store.connect() as db:
            run=self.get(scope,key,db)
            original=db.execute('SELECT doc FROM collaborations WHERE id=?',(key,)).fetchone()[0]
        if run['status'] not in ('partial','failed'):
            raise AppError('请等待本轮结束后重试。',409)
        if role=='pivot':
            if run['used']>=run['budget'] or not any(s.get('error') for s in run['steps']):
                raise AppError('没有可重试的查询或剩余预算。',409)
        elif role not in run['tasks'] or run['tasks'][role]['status']!='failed':
            raise AppError('该角色没有失败任务。',409)
        case=self.store.get(run['case_id'])
        snap=snapshot_for(case,run['snapshot_id'])
        if case['source']!=scope:
            raise AppError('平台已变化。',409)
        run.update(status='running',reason='',current=None)
        run.pop('ended_at',None)
        run.pop('quality',None)
        task_state(run,'commander','running','按原范围重试失败任务')
        return self._launch(case,snap,run,'web',None,None,{'original':original,'role':role})

    def _save(self,run,final=False,phase='collect'):
        summary(run)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            prior=json.loads(db.execute('SELECT doc FROM collaborations WHERE id=?',(run['id'],)).fetchone()[0])
            if final:
                control=db.execute('SELECT command FROM collaborations WHERE id=?',(run['id'],)).fetchone()
                if control and control[0]=='stop' and run['status'] in ('finished','partial'):
                    run.update(status='stopped',reason=REASONS['stopped'])
                    task_state(run,'commander','stopped',run['reason'])
                replay.finalize(run)
            replay.record(db,run,'final' if final else phase,prior)
            db.execute('UPDATE collaborations SET doc=? WHERE id=?',(json.dumps(run,ensure_ascii=False),run['id']))
            if final:
                db.execute('DELETE FROM investigation_lease WHERE run_id=?',(run['id'],))

    def _checkpoint(self,run,scope,authorize):
        while True:
            if (not self.app.agent._continue(run['id']) or not self.app.watch.allowed()
                    or (scope!=DEMO_SOURCE and (self.app.watch.source()!=scope or (self.app.sources.offline() and not run.get('local_snapshot'))))
                    or (authorize and not authorize())):
                raise Halt('authorization')
            with self.store.connect() as db:
                cmd=db.execute('SELECT command FROM collaborations WHERE id=?',(run['id'],)).fetchone()[0]
            if cmd=='stop':
                raise Halt('stopped')
            if cmd!='pause':
                if run['status']=='paused':
                    run['status']='running'
                    log(run,'commander','已继续调查')
                    self._save(run,phase='resumed')
                return
            if run['status']!='paused':
                run['status']='paused'
                log(run,'commander','已暂停派发，保留预算和当前证据')
                self._save(run,phase='paused')
            self.wake.wait(.5)
            self.wake.clear()

    def _analyze(self,run,board,roles,check):
        cfg=state_for(run)
        profiles=cfg['roles']
        enriched=[k for k in roles if set(profiles[k]['tools']) & {'intel','history'}]
        if enriched:
            try:
                board.enrich()
            except Exception:
                run['findings']=[f for f in run['findings'] if f['role'] not in enriched]
                for k in enriched:
                    task_state(run,k,'failed','情报与历史读取失败，可单独重试')
        run['evidence']=team_rows(profiles,board.snapshot())
        run['coverage']=flags(board,run)
        for stage,group in enumerate(cfg['team']['groups'],1):
            check()
            work=[]
            for role in sorted(group,key=lambda k:-profiles[k]['priority']):
                t=run['tasks'][role]
                if role not in roles or t['status']=='failed':
                    continue
                p=profiles[role]
                rows=role_rows(p,run['evidence'])
                matched=any(r['provider'] in BY_TOOL[tool] for tool in p['tools'] for r in rows.values())
                risky=any(r.get('verdict') in ('malicious','suspicious') or
                          str(r.get('severity','')).lower() in ('high','critical','3','4') for r in rows.values())
                needs_match=p['condition']=='matched' or (p['condition']=='auto' and
                             run['mode']=='quick' and p['base'] in ('dns','endpoint'))
                if (needs_match and not matched) or (p['condition']=='risk' and not risky):
                    run['findings']=[f for f in run['findings'] if f['role']!=role]
                    if t['status']!='skipped':
                        task_state(run,role,'skipped','未满足当前角色参与条件')
                    continue
                work.append(role)
                task_state(run,role,'running','阶段 %d · 分析已授权的证据'%stage)
            self._save(run,phase='dispatch')
            if not work:
                continue
            with ThreadPoolExecutor(max_workers=4,thread_name_prefix='local-analyst') as pool:
                jobs={pool.submit(run_role,profiles[k],run['evidence'],run['coverage']):k for k in work}
                for job in as_completed(jobs):
                    role=jobs[job]
                    try:
                        combine(run,role,job.result())
                    except Exception:
                        run['findings']=[f for f in run['findings'] if f['role']!=role]
                        task_state(run,role,'failed','本地分析未完成，可单独重试')
            self._save(run)

    def _review(self,run,board,retry=False):
        task_state(run,'reviewer','running','检查时序、设备身份、历史授权和来源分歧')
        self._save(run,phase='review')
        others=[f for f in run['findings'] if f['role']!='reviewer']
        run['findings']=others[:]
        try:
            result=review_role(state_for(run)['roles']['reviewer'],run['evidence'],others,flags(board,run))
            combine(run,'reviewer',result)
        except Exception:
            task_state(run,'reviewer','failed','交叉复核失败，可单独重试')
            result=[]
        run['reviews'].append({'at':int(time.time()),'used':run['used'],'retry':retry,
                               'codes':[f['code'] for f in result],
                               'requests':list(dict.fromkeys(t for f in result+others
                                   if f['status'] in ('conflicted','suspicious') for t in f['targets']))[:12]})
        self._save(run,phase='reviewed')

    @staticmethod
    def _prioritize(run,plan):
        profiles=state_for(run)['roles']
        votes={}
        for f in run['findings']:
            for target in f['targets']:
                if target in plan.queue:
                    votes.setdefault(target,set()).add(f['role'])
        ordered=sorted(plan.queue.values(),key=lambda item:(
            'reviewer' not in votes.get(item['task']['target'],set()),
            not item['task']['ai_priority'],
            -sum(profiles[k]['priority'] for k in votes.get(item['task']['target'],set())),
            item['rank'],item['task']['target']))
        run['remaining']=len(ordered)
        run['pending']=[dict(item['task'],requested_by=sorted(votes.get(item['task']['target'],{'commander'})))
                        for item in ordered[:6]]
        run['beyond_depth']=len(plan.beyond.difference(plan.used,plan.queue))

    def _pivot(self,run,item,board,check):
        parent=self.store.get(item['parent_id'])
        if parent['source']!=board.scope:
            raise Halt('authorization')
        check()
        run['current']=item
        for role in item['requested_by']:
            t=run['tasks'][role]
            if role!='commander' and t['status'] in ('finished','partial'):
                t['prior']=t['status']
                t['status']='awaiting'
        log(run,'commander','已分配关联查询 · '+item['target'])
        self._save(run,phase='queue')
        check()
        run['used']+=1
        run['remaining']=max(0,run['remaining']-1)
        self._save(run,phase='query')
        try:
            child=self.app.pivot(parent,item['parent_snapshot'],item['target'],item['refs'])
        except Exception:
            run['steps'].append(dict(item,error=True))
            log(run,'network','追加查询失败，保留已使用的预算')
            self._save(run,phase='failed_query')
            return None
        finally:
            run['current']=None
            for t in run['tasks'].values():
                if 'prior' in t:
                    t['status']=t.pop('prior')
        snap=child['snapshots'][0]
        run['steps'].append(dict(item,case_id=child['id'],snapshot_id=snap['id'],
                                 events=len(snap['analysis']['evidence']),partial=snap['analysis']['coverage']['partial']))
        log(run,'network','已保存关联快照 · '+child['ip'])
        self._save(run,phase='result')
        board.collect(child,snap)
        return child

    def _work(self,case,snap,run,authorize,approval,retry):
        scope=case['source']
        check=lambda:self._checkpoint(run,scope,authorize)
        end='complete'
        try:
            check()
            board=Evidence(self.app,scope,run)
            board.collect(case,snap)
            if retry:
                for step in run['steps']:
                    if step.get('case_id'):
                        child=self.store.get(step['case_id'])
                        board.collect(child,snapshot_for(child,step['snapshot_id']))
                role=retry['role']
                roles=[]
                if role=='pivot':
                    task=next(s for s in run['steps'] if s.get('error'))
                    child=self._pivot(run,{k:v for k,v in task.items() if k!='error'},board,check)
                    for attempt in run['steps'][:-1]:
                        if attempt.get('error') and attempt['target']==task['target']:
                            attempt.pop('error')
                            attempt['recovered']=True
                    roles=participants(run)
                elif role!='reviewer':
                    task_state(run,role,'running','单独重试本地分析')
                    roles=[role]
                check()
                if roles:
                    if role=='pivot':
                        self._analyze(run,board,roles,check)
                    elif set(state_for(run)['roles'][role]['tools']) & {'intel','history'}:
                        board.enrich()
                        records=team_rows(state_for(run)['roles'],board.snapshot())
                        run['evidence']={k:v for k,v in run['evidence'].items() if v['provider'] not in ('intel','memory','knowledge')}
                        run['evidence'].update({k:v for k,v in records.items() if v['provider'] in ('intel','memory','knowledge')})
                        combine(run,role,run_role(state_for(run)['roles'][role],run['evidence'],flags(board,run)))
                    else:
                        combine(run,role,run_role(state_for(run)['roles'][role],run['evidence'],flags(board,run)))
                run['advice']={k:v for k,v in run['advice'].items() if k=='commander'}
                self._review(run,board,True)
                end='retry'
            elif run.get('local_snapshot'):
                self._analyze(run,board,participants(run),check)
                check()
                self._review(run,board)
                end='offline'
            else:
                root=snap
                if approval:
                    check()
                    try:
                        advice=self.app.adviser.invoke(case,snap,'commander',approval,team=run['configuration']['team']['id'])
                        run['advice']['commander']=advice
                        root=dict(snap,ai=dict(advice,structure_valid=True))
                        log(run,'commander','已校验模型建议，仅用于调整已有目标的优先级')
                    except AppError:
                        run['assisted']=False
                        log(run,'commander','模型不可用或输出校验失败，继续本地规则调查')
                plan=Plan(case,root,{'budget':run['budget'],'max_depth':run['max_depth'],'use_ai':run['assisted']})
                check()
                self._analyze(run,board,participants(run),check)
                if run['max_reviews']==2:
                    check()
                    self._review(run,board)
                self._prioritize(run,plan)
                while plan.queue and run['used']<run['budget']:
                    check()
                    item=run['pending'].pop(0)
                    plan.run['pending']=[item]
                    plan.take()
                    child=self._pivot(run,item,board,check)
                    if not child:
                        end='error'
                        break
                    check()
                    plan.record(child)
                    self._analyze(run,board,participants(run),check)
                    self._prioritize(run,plan)
                if end!='error' and run['used']>=run['budget']:
                    end='budget'
                check()
                self._review(run,board)
            check()
            run['coverage']=flags(board,run)
            run['status']='partial' if run['coverage']['failed'] else 'finished'
            if run['status']=='partial':
                end='error'
        except Halt as exc:
            end=str(exc)
            run['status']='stopped'
        except Exception:
            if retry and retry['role'] in participants(run):
                task_state(run,retry['role'],'failed','本地重试失败，可再次重试')
            run['status']='failed'
            end='failed'
        finally:
            run['reason']=REASONS[end]
            run['ended_at']=int(time.time())
            run['current']=None
            task_state(run,'commander',run['status'],run['reason'])
            for role,t in run['tasks'].items():
                if 'prior' in t:
                    t['status']=t.pop('prior')
                if t['status'] in ('running','waiting'):
                    t.update(status='skipped',summary='本轮未完成')
            try:
                self._save(run,final=True)
            except Exception:
                self.app.agent._release(run['id'])
                raise


def report(run):
    labels={'standard':'标准','quick':'快速','deep':'深度'}
    lines=['# TraceLens · 威胁透镜 | 协同调查报告','',
           '起点 %s · %s · 追加查询 %d/%d · 复核 %d 次' % (markdown_text(run['target']),labels[run['mode']],
           run['used'],run['budget'],len(run['reviews'])),run['reason'],'',
           '档案 %s · 快照 %s · 窗口 %s 至 %s（Unix 秒）' % (run['case_id'],run['snapshot_id'],
           run['time_from'],run['time_to']),'','## 调查发现','']
    lines.extend(['本轮状态 · '+STATES[run['verdict']]+'。证据冲突 %d 项，补证事项 %d 项。' %
                  (len(run['conflicts']),len(run['gaps'])),''])
    if 'configuration' in run:
        config=run['configuration']
        lines+=['团队 %s · v%d'%(markdown_text(config['team']['name']),config['team']['rev'])]
        for k,p in config['roles'].items():
            lines.append('- %s · 角色 v%d · %s · 配置 %s · %s' %
                         (markdown_text(p['name']),p['rev'],markdown_text(p['model_label']),p['model_rev'] or '—',
                          '已使用 AI 辅助' if k in run['advice'] else '本地分析'))
        lines.append('')
    used=set()
    for f in run['findings']:
        used.update(f['support']+f['against'])
        lines.append('- %s · %s · %s' % (markdown_text(run['tasks'][f['role']]['name']),STATES[f['status']],markdown_text(f['text'])))
        lines.append('  - 支持 %s · 反对或例外 %s' % (', '.join(f['support']) or '无',', '.join(f['against']) or '无'))
        if f['next']:
            lines.append('  - '+markdown_text(f['next']))
    lines+=['','## 查询与证据索引','']
    for s in run['steps']:
        lines.append('- %s · %s · 第 %d 层 · 来源快照 %s · %s' %
                     (markdown_text(s['target']),s.get('case_id','已重试' if s.get('recovered') else '未完成'),
                      s['depth'],s['parent_snapshot'],', '.join(s['refs'][:8])))
    for k in sorted(used):
        e=run['evidence'][k]
        lines.append('- %s · %s · %s · %s · %s' % (k,e['provider'],e.get('case_id',''),e.get('snapshot_id',''),e['ref']))
    lines.extend(['','## 复核过程与待办',''])
    for i,review_round in enumerate(run['reviews'],1):
        lines.append('- 第 %d 轮 · 已使用 %d 次追加查询 · %d 项发现' %
                     (i,review_round['used'],len(review_round['codes'])))
    lines.extend('- '+markdown_text(g) for g in run['gaps'])
    for role,advice in run['advice'].items():
        lines+=['','## 模型辅助 · '+markdown_text(run['tasks'][role]['name'])+'（需人工核对）','']
        for c in advice['claims']:
            lines.append('- '+markdown_text(c['conclusion'])+' · '+', '.join(c['support']+c['against']))
    lines+=['','本报告记录调查时的证据。关联记录不等于失陷，未发现证据不能证明安全。']
    return '\n'.join(lines)+'\n'+quality.report(run.get('quality'))
