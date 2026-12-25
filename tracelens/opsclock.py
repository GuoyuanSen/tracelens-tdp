"""Wall-clock intervals persisted in the existing execution checkpoints."""
from contextlib import contextmanager
import time

from .desk import SIGN


def ms():
    return time.time_ns()//1000000


def start():
    return {'start':ms(),'spans':[]}


def span(clock,kind,a,b):
    if clock and b>a:
        clock['spans'].append([a,b,kind])


def checkpoint(run,phase):
    clock=run.get('clock')
    if not clock:
        return
    t=ms()
    if phase=='retry':
        span(clock,'idle',clock.pop('end',t),t)
    if phase=='paused':
        clock['pause']=t
    if phase in ('resumed','final'):
        span(clock,'idle',clock.pop('pause',t),t)
    if phase=='final':
        clock['end']=t


def human(run,key,job):
    clock=run.get('clock')
    if not clock:
        return
    a=job.get('opened_ms',job['created']*1000)
    b=max(a,job.get('closed_ms',ms()))
    run['tasks'][key]['elapsed_ms']=b-a
    if job['kind'] in SIGN:
        span(clock,'approval',a,b)
    else:
        split=min(b,max(a,job.get('picked_ms',b))) if job['unit'] else a
        span(clock,'queue',a,split)
        span(clock,'human',split,b)
    clock['latest_job']=max(clock.get('latest_job',0),b)


@contextmanager
def timed(run,key,model=False):
    begin=time.perf_counter_ns()
    wall=ms()
    task=run['tasks'][key]
    try:
        yield
    except Exception:
        task['failures']=task.get('failures',0)+1
        raise
    finally:
        elapsed=(time.perf_counter_ns()-begin)/1000000
        task['elapsed_ms']=round(task.get('elapsed_ms',0)+elapsed,3)
        if model:
            end=ms()
            request=run.get('advice',{}).get(key,{}).get('usage',{}).get('ms') or 0
            split=max(wall,end-request)
            span(run.get('clock'),'confirmation',wall,split)
            span(run.get('clock'),'model',split,end)


# Attribute overlapping waits only once, in this order. Parallel node durations
# remain useful for drill-down, but are never added together for elapsed time.
PARTS=('model','idle','approval','human','queue','confirmation','system')


def breakdown(clock,end=None):
    if not clock:
        return None
    first=clock['start']
    last=max(first,clock.get('end',end if end is not None else ms()))
    spans=list(clock['spans'])
    if 'pause' in clock:
        spans.append([clock['pause'],last,'idle'])
    changes=[(first,0,'system'),(last,0,'system')]
    for a,b,kind in spans:
        a=max(first,a)
        b=min(last,b)
        if b>a:
            changes.extend([(a,1,kind),(b,-1,kind)])
    totals=dict.fromkeys(PARTS,0)
    active=dict.fromkeys(PARTS,0)
    prev=first
    for t,delta,kind in sorted(changes):
        bucket=next((name for name in PARTS if active[name]),'system')
        totals[bucket]+=t-prev
        active[kind]+=delta
        prev=t
    return totals
