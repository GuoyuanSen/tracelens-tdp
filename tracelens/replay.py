"""Append-only collaboration checkpoints and per-step evidence deltas, scoped to one workspace."""
import json
import time
import zlib
from .quality import measure
from .tdp import AppError

EVENTS={'waiting_human':'等待人工办理','human_result':'收到人工处理结果','start':'锁定初始快照','retry':'重试失败任务','dispatch':'分配专业任务','collect':'合并角色发现',
        'review':'开始交叉复核','reviewed':'复核与补证建议','queue':'选取直接关联对象','query':'追加只读查询',
        'result':'收到关联快照','failed_query':'追加查询失败','pause':'请求暂停','paused':'已暂停',
        'resume':'请求继续','resumed':'继续调查','stop':'请求停止','final':'结束调查',
        'advice':'记录模型辅助结果','legacy':'旧版状态摘要','legacy_log':'旧版活动记录'}


def pack(data):
    return zlib.compress(json.dumps(data,ensure_ascii=False,separators=(',',':')).encode(),3)


def unpack(data):
    return json.loads(zlib.decompress(data))


def schema(db):
    db.executescript("""
        CREATE TABLE IF NOT EXISTS replay_events(
            scope TEXT,run TEXT,seq INTEGER,at_ms INTEGER,phase TEXT,added INTEGER,removed INTEGER,
            count INTEGER,used INTEGER,state BLOB,changes BLOB,PRIMARY KEY(scope,run,seq));
        CREATE TABLE IF NOT EXISTS evaluation_scores(
            scope TEXT,run TEXT,at INTEGER,team TEXT,mode TEXT,doc TEXT,PRIMARY KEY(scope,run));
        CREATE INDEX IF NOT EXISTS quality_history ON evaluation_scores(scope,at);
    """)


def select(d,*keys):
    return {k:d[k] for k in keys if k in d}


def frame(run):
    out=select(run,'playbook','book_name','book_version','status','reason','used','budget','remaining','target','mode','time_from','time_to','gaps',
               'case_id','snapshot_id','conflicts','coverage','quality','reviews')
    if run.get('playbook'):
        out['human_tasks']=run.get('human_tasks',{})
        out['branches']={k:v['branch'] for k,v in run['outputs'].items()}
    out['tasks']={k:select(t,'name','attempts','depends','status','summary','at') for k,t in run['tasks'].items()}
    out['findings']=[select(f,'role','code','text','status','support','against','next') for f in run['findings']]
    out['steps']=[select(s,'case_id','snapshot_id','target','events','error','why','depth','requested_by')
                  for s in run['steps']]
    out['pending']=[select(s,'target','why','requested_by') for s in run['pending']]
    out['current']=select(run.get('current') or {},'target','why','depth','requested_by')
    out['advice']={k:select(a,'model_id','model_rev','role_rev','at','usage','attempts') for k,a in run['advice'].items()}
    out['team']=select(run.get('configuration',{}).get('team',{}),'name','id','rev')
    return out


def record(db,run,phase,prior=None):
    # Called in the same write transaction as the checkpoint, never by a GET or replay action.
    scope=db.execute('SELECT scope FROM collaborations WHERE id=?',(run['id'],)).fetchone()[0]
    key=(scope,run['id'])
    row=db.execute('SELECT max(seq) FROM replay_events WHERE scope=? AND run=?',key).fetchone()
    seq=(row[0] or 0)+1
    if seq==1 and phase!='start':
        return
    before=prior['evidence'] if prior is not None else {}
    current=run['evidence']
    added=[k for k in current if k not in before]
    changed=[k for k in current if k in before and before[k]!=current[k]]
    removed=list(before.keys()-current.keys())
    state=frame(run)
    state.update(added=added,removed=removed,changed=changed)
    if prior:
        state['new_findings']=[i for i,f in enumerate(run['findings']) if f not in prior['findings']]
    else:
        state['new_findings']=list(range(len(run['findings'])))
    keys=list(current) if (seq-1)%12==0 else added+changed
    delta={k:current[k] for k in keys}
    delta.update({k:None for k in removed})
    db.execute('INSERT INTO replay_events VALUES (?,?,?,?,?,?,?,?,?,?,?)',
               (*key,seq,int(time.time()*1000),phase,len(added),len(removed),len(current),run['used'],pack(state),pack(delta)))
    if phase=='final':
        db.execute('INSERT OR REPLACE INTO evaluation_scores VALUES (?,?,?,?,?,?)',
                   (*key,run['ended_at'],state['team'].get('id','standard'),run['mode'],json.dumps(run['quality'])))
    elif phase=='retry':
        db.execute('DELETE FROM evaluation_scores WHERE scope=? AND run=?',key)


def timeline(db,scope,run):
    rows=db.execute('SELECT seq,at_ms,phase,added,removed,count,used FROM replay_events WHERE scope=? AND run=? ORDER BY seq',
                    (scope,run['id'])).fetchall()
    if rows:
        return {'legacy':False,'items':[dict(zip(('seq','at','phase','added','removed','count','used'),r),
                                        label=EVENTS[r[2]]) for r in rows]}
    logs=run.get('log',[])
    items=[dict(seq=i,at=e['at']*1000,phase='legacy_log',label=EVENTS['legacy_log']) for i,e in enumerate(logs,1)]
    items.append(dict(seq=len(items)+1,at=run.get('ended_at',run['started_at'])*1000,
                      phase='legacy',label=EVENTS['legacy'],count=len(run['evidence']),used=run['used']))
    return {'legacy':True,'items':items}


def step(db,scope,run,seq):
    if type(seq) is not int or not 1<=seq<=1000000:
        raise AppError('回放步骤无效。')
    key=(scope,run['id'])
    row=db.execute('SELECT phase,state FROM replay_events WHERE scope=? AND run=? AND seq=?',(*key,seq)).fetchone()
    if not row:
        if db.execute('SELECT 1 FROM replay_events WHERE scope=? AND run=? LIMIT 1',key).fetchone():
            raise AppError('没有这一步记录。',404)
        logs=run.get('log',[])
        if seq<=len(logs):
            return {'legacy':True,'seq':seq,'phase':'legacy_log','log':logs[seq-1],'evidence':{},'findings':[],'tasks':{}}
        if seq==len(logs)+1:
            return dict(frame(run),legacy=True,seq=seq,phase='legacy',evidence=run['evidence'])
        raise AppError('旧版没有这一步记录。',404)
    evidence={}
    start=seq-(seq-1)%12
    for changes, in db.execute('''SELECT changes FROM replay_events WHERE scope=? AND run=?
                                 AND seq BETWEEN ? AND ? ORDER BY seq''',(*key,start,seq)):
        for k,v in unpack(changes).items():
            if v is None:
                evidence.pop(k,None)
            else:
                evidence[k]=v
    return dict(unpack(row[1]),legacy=False,phase=row[0],seq=seq,evidence=evidence)


def finalize(run):
    run['quality']=measure(run)
