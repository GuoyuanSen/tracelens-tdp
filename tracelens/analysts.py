"""Deterministic specialists over a single, bounded, account-scoped evidence set."""
import time

from .indicators import normalize
from .tdp import AppError

ROLES = {
    'commander': ('调查指挥官', '拆分任务，合并重复线索，分配追加查询'),
    'network': ('网络调查', '核对通信对象、方向、连接结果与采集覆盖'),
    'dns': ('DNS 调查', '核对解析地址、客户端和拦截时序'),
    'endpoint': ('终端调查', '关联设备身份、进程、文件与外连'),
    'intel': ('情报与历史', '核对有效情报、同源转载、历史研判和授权'),
    'reviewer': ('交叉复核', '核查支持与反对证据，提出补证要求'),
}
MODES = {'quick':(2,1,1),'standard':(4,2,1),'deep':(8,3,2)}
STATES = {'supported':'证据支持','suspicious':'存在可疑迹象','conflicted':'存在证据冲突','insufficient':'证据不足'}
SPECIALISTS = ('network','dns','endpoint','intel')
MAX_TERMS = 25


def finding(code,status,text,support=(),against=(),next_step='',targets=()):
    positive=list(dict.fromkeys(support))[:8]
    negative=[k for k in dict.fromkeys(against) if k not in positive][:8]
    if status=='supported' and not positive:
        raise ValueError('missing support')
    if status=='conflicted' and not (positive and negative):
        raise ValueError('missing conflict citations')
    return {'code':code,'status':status,'text':text,'support':positive,'against':negative,
            'next':next_step,'targets':list(dict.fromkeys(t for t in targets if t))[:10]}


def gap(code,text,todo):
    return finding(code,'insufficient',text,next_step=todo)


class Evidence:
    """Read each target once per collaboration. Keep provider documents and raw payloads out."""
    def __init__(self,app,scope,run):
        self.app=app
        self.scope=scope
        self.run=run
        self.tdp={}
        self.events={}
        self.seen=set()
        self.terms={}
        self.intel={}
        self.history=None
        self.partial=False
        self.missing=False
        self.limited=False
        self.root=None

    def collect(self,case,snap):
        a=snap['analysis']
        if case['source']!=self.scope or (a['time_from'],a['time_to'])!=(self.run['time_from'],self.run['time_to']):
            raise AppError('调查来源或时间范围发生变化。',409)
        if not self.root:
            self.root=snap
        self.partial |= bool(a['coverage']['partial'])
        self.missing |= not a['evidence']
        self.add_term(a['ip'])
        for e in a['evidence']:
            key=e['provenance']['sha256']
            if key in self.seen:
                continue
            self.seen.add(key)
            if len(self.tdp)>=500:
                self.limited=True
                continue
            ref='N%03d'%(len(self.tdp)+1)
            self.tdp[ref]=dict(provider='tdp',case_id=case['id'],snapshot_id=snap['id'],
                              **{k:e[k] for k in ('ref','time','src_ip','dest_ip','direction','result','type',
                                                  'severity','connected','indicator')})
            for v in (e['indicator'],e['src_ip'],e['dest_ip']):
                self.add_term(v)
        rows,cut=self.app.telemetry.observed(self.scope,a['ip'],a['time_from'],a['time_to'])
        self.limited |= cut
        for r in rows:
            previous=self.events.get(r['ref'])
            if previous and (previous['link']=='exact' or r['link']=='candidate'):
                continue
            if not previous and len(self.events)>=500:
                self.limited=True
                continue
            self.events[r['ref']]=r
            if r['link']!='candidate':
                for k in ('domain','dest_ip','hash'):
                    self.add_term(r.get(k))

    def add_term(self,v):
        if not v:
            return
        try:
            value=normalize(v)[0]
        except AppError:
            return
        if value in self.terms:
            return
        if len(self.terms)<MAX_TERMS:
            self.terms[value]=True
        else:
            self.limited=True

    def enrich(self):
        if self.history is None:
            self.history=self.app.memory.recall(self.scope,self.root['analysis'],self.root['id'])
        profiles=self.app.sources.profiles()
        for v in self.terms:
            if v not in self.intel:
                self.intel[v]=self.app.intel.lookup(self.scope,v,details=False,profiles=profiles)

    def snapshot(self):
        records=dict(self.tdp)
        for i,r in enumerate(self.events.values(),1):
            key=('D' if r['type']=='dns' else 'H')+'%03d'%i
            fields=('ref','time','type','device_id','client_ip','hostname','domain','answers','blocked',
                    'dest_ip','process','pid','hash','shared','link','offset','severity','parent')
            records[key]=dict(provider=r['source'],**{k:r[k] for k in fields if k in r})
        now=int(time.time())
        for v,info in self.intel.items():
            for r in info['active'][:8]:
                if r['expires_at']>now:
                    records['I'+str(r['seq'])]=dict(provider='intel',ref=str(r['seq']),indicator=v,
                        time=r['captured'],verdict=r['verdict'],expires_at=r['expires_at'])
        for i,item in enumerate((self.history or {}).get('similar',[])):
            d=item.get('decision')
            if d and d['active'] and item['identity']!='conflict' and d.get('refs'):
                records['M%03d'%i]=dict(provider='memory',ref=d['refs'][0],snapshot_id=item['snapshot_id'],
                    case_id=item['case_id'],verdict=d['verdict'],time=item['time'],target=item['target'])
        for item in (self.history or {}).get('knowledge',[]):
            if item['expires']>now and item['refs']:
                records['K'+item['id'][:10]]=dict(provider='knowledge',ref=item['refs'][0],
                    case_id=item['case_id'],snapshot_id=item['snapshot_id'],knowledge_id=item['id'],
                    time=item['updated'],revision=item['revision'])
        return records


def network(records,flags):
    rows={k:e for k,e in records.items() if e['provider']=='tdp'}
    result=[]
    confirmed=[k for k,e in rows.items() if e['direction']=='out' and e['connected'] and e['result']!='failed']
    attempts=[k for k,e in rows.items() if e['direction']=='out' and not e['connected']]
    lateral=[k for k,e in rows.items() if e['direction']=='lateral']
    if confirmed:
        result.append(finding('connection','supported','TDP 有 %d 条已连接的出站记录。'%len(confirmed),
            confirmed,targets=[rows[k]['indicator'] for k in confirmed]))
    if attempts:
        result.append(finding('attempt','insufficient','有 %d 条出站记录未确认连接成功。'%len(attempts),attempts,
                              next_step='核对目的地址和连接结果。'))
    if lateral:
        result.append(finding('lateral','suspicious','有内网通信记录，需区分通信方向、授权和实际结果。',lateral,
                              next_step='核对通信双方的角色和对应业务。',targets=[rows[k]['dest_ip'] for k in lateral]))
    if flags['partial'] or flags['missing'] or not result:
        result.append(gap('coverage','当前网络记录不足或存在采集缺口。','核对采集范围、时间窗和未返回的记录。'))
    return result


def dns(records,flags):
    rows={k:e for k,e in records.items() if e['provider']=='onedns' and e['link']=='exact'}
    if not rows:
        return [gap('dns_gap','没有直接命中的 DNS 记录。','补充同一时间窗的解析与拦截记录。')]
    blocked=[k for k,e in rows.items() if e['blocked'] is True]
    resolved=[k for k,e in rows.items() if e['answers'] and e['blocked'] is False]
    domains=sorted({e['domain'] for e in rows.values()})
    out=[finding('dns_query','supported','%d 条查询涉及 %d 个域名、%d 个客户端地址。'%(
        len(rows),len(domains),len({r['client_ip'] for r in rows.values()})),rows,targets=domains)]
    if resolved:
        out.append(finding('resolution','supported','有明确返回解析地址且未拦截的请求。',resolved,
                           targets=[ip for k in resolved for ip in rows[k]['answers']]))
    if blocked:
        out.append(finding('block','supported','发现 %d 次 DNS 拦截，只适用于对应请求。'%len(blocked),
                           blocked,next_step='与同客户端更早的解析及外连记录对照。'))
    return out


def endpoint(records,flags):
    rows={k:e for k,e in records.items() if e['provider'] in ('edr','onesec')}
    result=[]
    uncertain=[k for k,e in rows.items() if e['link']=='candidate' or e['shared'] or not e['device_id']]
    if uncertain:
        result.append(finding('identity','insufficient','部分记录仅有相邻时间、相同 IP 或身份歧义，未合并设备。',
                              uncertain,next_step='补充稳定设备编号和当时的地址分配记录。'))
    direct={k:r for k,r in rows.items() if k not in uncertain}
    starts=[k for k,e in direct.items() if e['type']=='process']
    files=[k for k,e in direct.items() if e.get('hash')]
    links=[k for k,e in direct.items() if e['type']=='network' and e.get('process')]
    if starts:
        result.append(finding('process','supported','记录到 %d 条进程启动事件。'%len(starts),starts))
    if files:
        result.append(finding('file','supported','发现 %d 个关联文件指纹。'%len({rows[k]['hash'] for k in files}),files))
    if links:
        result.append(finding('endpoint_connection','supported','有可定位到进程的终端外连记录。',links,
                              targets=[rows[k].get('domain') or rows[k].get('dest_ip') for k in links]))
    else:
        result.append(gap('endpoint_gap','缺少可定位到进程的终端外连记录。','补查同设备进程树和网络事件。'))
    alerts=[k for k,e in direct.items() if e['type']=='alert']
    if alerts:
        result.append(finding('alert','suspicious','终端告警仍需结合进程来源和业务用途复核。',alerts))
    return result


def intel(records,flags):
    groups={}
    out=[]
    for k,e in records.items():
        if e['provider']=='intel':
            groups.setdefault(e['indicator'],[]).append(k)
    for value,refs in groups.items():
        danger=[k for k in refs if records[k]['verdict'] in ('malicious','suspicious')]
        safe=[k for k in refs if records[k]['verdict']=='clean']
        if danger and safe:
            out.append(finding('intel_conflict','conflicted',value+' 同时存在风险和正常标记。',danger,safe,
                               '核对来源独立性、授权范围和有效期。',[value]))
        elif danger:
            out.append(finding('reputation','suspicious',value+' 命中有效风险情报。',danger,targets=[value]))
    if not out:
        out.append(gap('intel_gap','本地有效情报没有给出明确风险依据。','检查订阅覆盖和情报有效期。'))
    approved=[k for k,r in records.items() if r['provider']=='knowledge']
    if approved:
        out.append(finding('knowledge','supported','已审核的案例知识与本轮证据有关，需核对适用范围。',approved))
    past=[k for k,r in records.items() if r['provider']=='memory']
    if past:
        out.append(finding('history','supported','相似案例包含仍有效的人工研判，仅供当前复核参考。',past))
    return out


ANALYSTS={'network':network,'dns':dns,'endpoint':endpoint,'intel':intel}


def review(records,findings,flags):
    """Join observations by value, direction, identity and time, never by a vote."""
    result=[]
    for f in findings:
        if f['status']=='conflicted':
            result.append(finding('review_intel','conflicted',f['text'],f['support'],f['against'],f['next'],f['targets']))
    dns_rows=[(k,r) for k,r in records.items() if r['provider']=='onedns' and r['link']=='exact']
    flows=[(k,r) for k,r in records.items() if r['provider'] in ('edr','onesec') and r['type']=='network'
           and r['link']=='exact' and r.get('device_id') and not r['shared'] and r.get('process')]
    network_rows=[(k,r) for k,r in records.items() if r['provider']=='tdp' and r['direction']=='out' and
                  r['connected'] and r['result']!='failed']
    resolutions={}
    for k,r in dns_rows:
        if r['blocked'] is False and r['answers']:
            resolutions.setdefault((r['client_ip'],r['domain']),[]).append((k,r))
    matched=set()
    for block,evt in sorted(dns_rows,key=lambda item:item[1]['time']):
        pair=(evt['client_ip'],evt['domain'])
        if evt['blocked'] is not True or pair in matched:
            continue
        for answer,parsed in resolutions.get(pair,[]):
            if not 0<=evt['time']-parsed['time']<=300:
                continue
            for key,flow in flows+network_rows:
                if (flow.get('client_ip',flow.get('src_ip'))!=pair[0] or flow.get('dest_ip') not in parsed['answers']
                        or flow.get('domain',flow.get('indicator'))!=pair[1]
                        or not parsed['time']<=flow['time']<evt['time']):
                    continue
                if any(d.get('device_id') and d['device_id']!=flow.get('device_id') for d in (parsed,evt)):
                    continue
                seconds=evt['time']-flow['time']
                result.append(finding('before_block','supported',
                    '同一客户端地址的%s早于后续 DNS 拦截 %d 秒。'%(
                        '终端外连记录' if key.startswith('H') else 'TDP 连接记录',seconds),
                    [answer,key,block],next_step='该时序不能证明进程触发了解析，也不能证明终端失陷。',targets=[pair[1]]))
                matched.add(pair)
                break
            if pair in matched:
                break
        if len(matched)>=8:
            break
    safe=[k for k,e in records.items() if e['provider']=='memory' and e['verdict'] in ('authorized','false_positive')]
    if safe and network_rows:
        result.append(finding('historical_exception','suspicious','历史授权或误报记录可能适用，需核对范围。',
                              [network_rows[0][0]],safe,'比对终端、业务和授权时段，不自动放行。'))
    if any(f['code']=='identity' for f in findings):
        result.append(gap('identity_gap','存在身份未核实的终端，不能据此扩大影响范围。','补充设备 ID 或地址分配记录。'))
    if flags['partial'] or flags['limited'] or flags['missing'] or flags['failed']:
        result.append(gap('incomplete','调查存在未覆盖的数据或任务。','补查缺失来源或重试失败任务。'))
    if not result:
        result.append(gap('no_corroboration','缺少能交叉印证的独立记录。','补充同一对象、同一时段的其他证据。'))
    return result
