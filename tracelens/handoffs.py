"""Persist and resume human gates without keeping an investigator thread or lease alive."""
import json
import threading
import time

from . import replay, opsclock
from .agent import snapshot_for
from .collaboration import Halt, task_state, summary
from .desk import LIVE, now, scope_key
from .playbooks import bindings
from .quality import measure
from .stixio import fingerprint
from .tdp import AppError
from .workflow_steps import collect_inputs


class Handoffs:
    def park(self,scope,r,cache,gates):
        desk=self.app.desk
        with desk.connect(True) as db:
            doc,command=db.execute('SELECT doc,command FROM collaborations WHERE id=?',(r['id'],)).fetchone()
            if command=='pause':
                return False
            if command=='stop':
                raise Halt('已停止。')
            if not db.execute('SELECT 1 FROM investigation_lease WHERE run_id=? AND cancelled=0 AND expires>?',
                              (r['id'],int(time.time()))).fetchone():
                raise Halt('执行权已失效。')
            tasks={}
            for node,parents in gates:
                packet=collect_inputs(parents)
                job=desk.create(db,scope,r,node,packet,cache)
                k=node['id']
                tasks[k]=job['id']
                cache['packets'][k]=packet
                r['tasks'][k]['attempts']+=1
                task_state(r,k,'awaiting','已转交协作中心，等待人工处理')
            cache['gate_signature']=fingerprint([r['book'],r['evidence'],r['findings'],cache['packets']])
            r.update(status='waiting_human',human_tasks=tasks,reason='等待人工处理，已释放工作区。',current=None)
            db.execute('INSERT INTO human_waits VALUES(?,?)',(r['id'],scope))
            self._save_gate(db,r,cache,json.loads(doc),'waiting_human')
            db.execute('DELETE FROM investigation_lease WHERE run_id=?',(r['id'],))
        return True

    def _save_gate(self,db,r,cache,prior,event):
        summary(r)
        r['remaining']=sum(t['status'] in ('waiting','running','awaiting') for t in r['tasks'].values())
        replay.record(db,r,event,prior)
        db.execute("UPDATE collaborations SET doc=?,command='' WHERE id=?",(json.dumps(r,ensure_ascii=False),r['id']))
        db.execute('UPDATE playbook_runs SET cache=? WHERE id=?',(replay.pack(cache),r['id']))

    def pump(self,scope):
        if not self.app.watch.allowed() or self.app.intel.scope()!=scope:
            return
        with self.store.connect() as db:
            keys=db.execute('SELECT run FROM human_waits WHERE scope=? ORDER BY rowid',(scope,)).fetchall()
        for key, in keys:
            run=self.get(scope,key)
            if run['status']!='waiting_human':
                continue
            failure=''
            try:
                if run['book_id']!='draft':
                    self.library.published(scope,run['book_id'],run['book_version'])
                self.app.desk.validate(run['book'])
                versions={k:fingerprint(v)[:12] for k,v in bindings(run['book'],self.app).items()}
                if versions!=run['versions']:
                    failure='依赖配置已变化，请重新发起。'
            except (AppError,KeyError):
                failure='剧本、成员或配置已失效，请复核后重新发起。'
            self.resolve_gate(scope,key,failure)

    def resolve_gate(self,scope,key,failure=''):
        desk=self.app.desk
        with desk.connect(True) as db:
            row=db.execute("""SELECT c.doc,p.cache FROM human_waits h JOIN collaborations c
                ON c.id=h.run JOIN playbook_runs p ON p.id=c.id
                WHERE h.scope=? AND h.run=?""",(scope,key)).fetchone()
            if not row:
                return False
            r=json.loads(row[0])
            cache=replay.unpack(row[1])
            p=desk.directory(db)
            items={}
            for k,jid in r['human_tasks'].items():
                entry=db.execute('SELECT doc FROM desk.jobs WHERE id=? AND scope=? AND owner=? AND run=? AND node=?',
                                 (jid,scope_key(scope),desk.actor,key,k)).fetchone()
                if not entry:
                    failure='协作任务不可用。'
                    continue
                j=json.loads(entry[0])
                items[k]=j
                if j['status'] in ('rejected','cancelled'):
                    failure='人工驳回或撤销，已停止后续执行。'
                if j['status']=='approved' and (len(set(j['votes']))<j['quorum'] or any(
                        x not in j['reviewers'] or not desk.eligible(p,j,x,'reviewer') for x in j['votes'])):
                    failure='审批授权发生变化，已停止后续执行。'
                if j['status']=='submitted' and not desk.eligible(p,j,j['writer'],'analyst'):
                    failure='核查人权限已经变化。'
            if not failure and not r['dry']:
                try:
                    source=self.store.read_case(db,r['case_id'])
                    current=snapshot_for(source,r['snapshot_id'])['analysis']
                    if source['source']!=scope or fingerprint(current)!=cache['input_signature']:
                        failure='原始证据已更新，本轮审批作废。'
                except AppError:
                    failure='起点档案不可用，请重新发起调查。'
            if cache['gate_signature']!=fingerprint([r['book'],r['evidence'],r['findings'],cache['packets']]):
                failure='审批依据已变动，请重新发起。'
            if not failure:
                if any(j['status'] in LIVE for j in items.values()):
                    return False
                if db.execute('SELECT 1 FROM investigation_lease WHERE expires>?',(int(time.time()),)).fetchone():
                    return False
                self.app.agent.claim_in(db,key)
            for k,j in items.items():
                if j['status'] in LIVE:
                    j.update(status='cancelled',ended=now())
                    desk.write(db,scope,j)
                    desk.event(db,scope,j,'cancel',recipients=[j['assignee'],*j['reviewers']])
                decision={x:j[x] for x in ('id','kind','status','round','votes','opinion','writer','refs') if x in j}
                packet=cache['packets'][k]
                packet.setdefault('human',[]).append(decision)
                packet['backup']=None
                opsclock.human(r,k,j)
                records=desk.records(db,scope,j['id'])
                r['outputs'][k]=dict(inputs=1,detail=dict(decision=decision,history=records),
                                     branch='end' if failure else 'next',count=len(packet['refs']),refs=packet['refs'][:40])
                message={'submitted':'已提交核查意见','approved':'人工审批通过','cancelled':'已撤销','rejected':'已驳回'}[j['status']]
                r['outputs'][k]['summary']=message
                task_state(r,k,'finished' if j['status']!='cancelled' else 'skipped',message)
            db.execute('DELETE FROM human_waits WHERE run=?',(key,))
            r.pop('human_tasks',None)
            clock=r.get('clock')
            if clock:
                resume=opsclock.ms()
                opsclock.span(clock,'idle',clock.pop('latest_job',resume),resume)
            if failure:
                opsclock.checkpoint(r,'final')
                r.update(status='stopped',reason=failure,ended_at=now())
                for t in r['tasks'].values():
                    if t['status'] in ('waiting','awaiting','running'):
                        t.update(status='skipped',summary='未放行')
                r['quality']=measure(r,cache['context'].get('gold'))
            else:
                r.update(status='running',reason='')
            self._save_gate(db,r,cache,json.loads(row[0]),'final' if failure else 'human_result')
        if not failure:
            threading.Thread(target=self._worker,args=(scope,r,cache,None),daemon=True,name='resume-'+key[:8]).start()
        return True
