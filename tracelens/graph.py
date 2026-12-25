"""Bounded, read-only graph projections of retained evidence, rebuilt per scope and window."""
from collections import defaultdict, deque
import json

from .indicators import normalize
from .stixio import fingerprint
from .tdp import AppError, time_range

MAX_NODES=100
MAX_EDGES=220
MAX_PIVOTS=6
NON_PATH=('case','assesses','review','shared-ip','stix')
RISK=('malicious','suspicious','conflict','high')


def walk(graph,start=None,depth=6):
    origin=start or graph['root']
    paths={origin:[]}
    adj=defaultdict(list)
    for e in graph['edges']:
        if e['candidate'] or e['kind'] in NON_PATH:
            continue
        adj[e['source']].append((e['target'],e['id']))
        adj[e['target']].append((e['source'],e['id']))
    queue=deque([origin])
    while queue:
        node=queue.popleft()
        if len(paths[node])>=depth:
            continue
        for target,edge in adj[node]:
            if target not in paths:
                paths[target]=paths[node]+[edge]
                queue.append(target)
    return paths


class Builder:
    def __init__(self,app,scope,start,end):
        self.app=app
        self.scope=scope
        self.start,self.end=time_range(start,end)
        self.nodes={}
        self.edges={}
        self.partial=False
        self.profiles=app.sources.profiles()

    def node(self,kind,key,label=None,risk='unknown',**extra):
        if not key:
            return None
        ident=fingerprint([self.scope,kind,key])[:24]
        if ident not in self.nodes:
            if len(self.nodes)>=MAX_NODES:
                self.partial=True
                return None
            self.nodes[ident]={'id':ident,'kind':kind,'label':label or key,'risk':risk,**extra}
        if risk in RISK:
            self.nodes[ident]['risk']=risk
        return ident

    def indicator(self,value):
        if not value:
            return None
        try:
            value,kind=normalize(value)
        except AppError:
            return None
        return self.node(kind if kind in ('domain','ip') else 'file',value,value,value=value)

    def link(self,a,b,kind,row,candidate=False):
        if not a or not b or a==b:
            return
        weak=candidate or row.get('link')=='candidate'
        key=fingerprint([a,b,kind,row['source'],weak])[:24]
        if key not in self.edges:
            if len(self.edges)>=MAX_EDGES:
                self.partial=True
                return
            self.edges[key]={'id':key,'source':a,'target':b,'kind':kind,'provider':row['source'],
                             'candidate':weak,'refs':[],'count':0,'first':row['time'],'last':row['time']}
        edge=self.edges[key]
        if row['ref'] in {r['ref'] for r in edge['refs']}:
            return
        edge['first']=min(edge['first'],row['time'])
        edge['last']=max(edge['last'],row['time'])
        edge['count']+=1
        if len(edge['refs'])<12:
            edge['refs'].append({k:row[k] for k in ('ref','time','case_id','snapshot_id','evidence','type','blocked',
                                 'offset','sha256','event_id','via') if k in row})

    def ingest(self,value):
        data=self.app.telemetry.timeline(self.scope,value,self.start,self.end)
        self.partial |= data['truncated']
        anchor=self.indicator(value)
        pids=defaultdict(list)
        processes={}
        events=data['events']
        for r in events:
            if r['type']!='process':
                continue
            p=self.node('process',r['ref'],r['process'] or 'PID '+r['pid'],pid=r['pid'])
            processes[r['ref']]=p
            if r['device_id'] and r['pid']:
                pids[(r['source'],r['device_id'],r['pid'])].append((p,r))
        for r in events:
            src=r['source']
            kind=r['type']
            ip=self.indicator(r.get('client_ip'))
            dest=self.indicator(r.get('dest_ip'))
            domain=self.indicator(r.get('domain'))
            if kind=='dns':
                self.link(ip,domain,'blocked' if r['blocked'] is True else 'query',r)
                if r['blocked'] is not True:
                    for addr in r['answers']:
                        self.link(domain,self.indicator(addr),'resolves-to',r)
            elif src in ('edr','onesec'):
                device=self.node('host',[src,r['device_id']],r['hostname'] or r['device_id'],provider=src) if r['device_id'] else None
                self.link(device,ip,'shared-ip' if r.get('shared') else 'address',r,
                          bool(r.get('shared')) or value!=r['client_ip'] or value!=self.seed)
                p=processes.get(r['ref'])
                if not p and r['process']:
                    found=pids[(src,r['device_id'],r['pid'])]
                    if len(found)==1 and found[0][1]['time']<r['time'] and found[0][1]['process']==r['process']:
                        p=found[0][0]
                    else:
                        p=self.node('process',r['ref'],r['process'],pid=r['pid'])
                self.link(device or ip,p,'runs',r,not device)
                self.link(processes.get(r.get('parent')),p,'spawn',r)
                actor=p or device or ip
                self.link(actor,self.indicator(r.get('hash')),'file',r)
                self.link(actor,domain,'observed',r)
                self.link(actor,dest,'connect' if kind=='network' else 'observed',r)
                if kind=='alert':
                    alert=self.node('alert',r['ref'],r['name'] or '终端告警',
                                    'high' if r['severity'] in ('high','critical','3','4') else 'unknown')
                    self.link(actor,alert,'alert',r)
            elif kind=='event':
                case=self.node('case',r['case_id'],'档案 '+r['case_id'][:6],case_id=r['case_id'])
                self.link(ip,dest,'traffic',r)
                indicator=self.indicator(r.get('indicator'))
                self.link(ip,indicator,'observed',r)
                self.link(anchor,case,'case',r)
                if anchor not in (ip,dest,indicator):
                    self.link(anchor,ip or dest,'observed',r,True)
            elif kind=='review':
                self.link(anchor,self.node('review',r['ref'],'值守复查'),'review',r)
        if self.profiles['local']['enabled']:
            related=self.app.exchange.relations(self.scope,value)
            self.partial |= len(related)>100
            for a,rel,b,oid,at in related[:100]:
                if self.start<=at<=self.end:
                    self.link(self.indicator(a),self.indicator(b),'stix',
                              dict(source='stix',ref=oid,time=at,type=rel),True)

    def build(self,target,hops):
        value,_=normalize(target)
        self.seed=value
        root=self.indicator(value)
        self.ingest(value)
        if hops==2:
            choices=[n['value'] for n in self.nodes.values() if n.get('value') and n['id']!=root and
                     any(n['id'] in (e['source'],e['target']) and root in (e['source'],e['target'])
                         and not e['candidate'] and e['kind'] not in NON_PATH for e in self.edges.values())]
            self.partial |= len(choices)>MAX_PIVOTS
            for v in choices[:MAX_PIVOTS]:
                self.ingest(v)
        indicators=[n for n in self.nodes.values() if n.get('value')]
        self.partial |= len(indicators)>25
        for n in indicators[:25]:
            result=self.app.intel.lookup(self.scope,n['value'],False,self.profiles)
            n['risk']=result['verdict']
            self.partial |= len(result['active'])>5
            for r in result['active'][:5]:
                ident=self.node('intel',str(r['seq']),r['source'],r['verdict'])
                self.link(ident,n['id'],'assesses',dict(source='intel',ref='intel-'+str(r['seq']),
                          time=r['captured'],type=r['verdict']))
        linked={root}
        for e in self.edges.values():
            linked.update([e['source'],e['target']])
        graph={'root':root,'target':value,'time_from':self.start,'time_to':self.end,'truncated':self.partial,
               'nodes':[n for n in self.nodes.values() if n['id'] in linked],'edges':list(self.edges.values())}
        paths=walk(graph)
        graph['paths']=paths
        graph['assets']=[{'id':n['id'],'confirmed':n['id'] in paths,'label':n['label'],
                          'path':paths.get(n['id'],[])} for n in graph['nodes'] if n['kind']=='host']
        graph['risk_edges']=sorted({e for n in graph['nodes'] if n['risk'] in RISK for e in paths.get(n['id'],[])})
        return graph


class Graph:
    def __init__(self,app):
        self.app=app

    def build(self,scope,target,start,end,hops=1):
        if type(hops) is not int or hops not in (1,2):
            raise AppError('请选择一跳或两跳。')
        return Builder(self.app,scope,start,end).build(target,hops)

    def query(self,body):
        scope=self.app.intel.check_scope(body)
        return self.build(scope,body.get('target'),body.get('time_from'),body.get('time_to'),body.get('hops',1))

    def record(self,body):
        scope=self.app.intel.check_scope(body)
        start,end=time_range(body.get('time_from'),body.get('time_to'))
        ref=body.get('ref')
        if not isinstance(ref,str):
            raise AppError('缺少事件编号。')
        with self.app.storage.connect() as db:
            row=db.execute('SELECT doc FROM observations WHERE scope=? AND ref=? AND at BETWEEN ? AND ?',
                           (scope,ref,start,end)).fetchone()
        if not row:
            raise AppError('该事件已移除或不在当前范围。',404)
        return json.loads(row[0])

    def impact(self,scope,analysis):
        graph=self.build(scope,analysis['ip'],analysis['time_from'],analysis['time_to'])
        refs={e['id']:e['refs'][0]['ref'] for e in graph['edges']}
        identified=[a for a in graph['assets'] if a['confirmed']]
        return {'confirmed':len(identified),'possible':len(graph['assets'])-len(identified),
                'truncated':graph['truncated'],'objects':len(graph['nodes']),
                'paths':[[refs[k] for k in a['path']] for a in identified[:6]],
                'cases':sum(n['kind']=='case' for n in graph['nodes']),
                'files':sum(n['kind']=='file' and n['id'] in graph['paths'] for n in graph['nodes'])}

    def report(self,scope,analysis):
        data=self.impact(scope,analysis)
        lines=['','## 关系图谱与影响范围（导出时）','',
               '关联终端 %d 台，待核实 %d 台，路径关联文件 %d 个，相关档案 %d 份。' %
               (data['confirmed'],data['possible'],data['files'],data['cases']),
               '关联路径仅反映留存记录的联系。不能据此判定失陷或因果关系。']
        lines.extend('- 证据路径 '+' → '.join(path) for path in data['paths'])
        if data['truncated']:
            lines.append('覆盖有限，请缩短时间范围并复查。')
        return '\n'.join(lines)+'\n'
