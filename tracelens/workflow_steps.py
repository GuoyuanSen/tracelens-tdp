"""Pure, bounded evidence transformations used by the runner and offline comparison."""
from collections import defaultdict
from .analysts import ANALYSTS, finding, gap, review
from .indicators import normalize
from .playbooks import CHECKS, ports
from .desk import HUMAN
from .profiles import role_rows, run_role, team_rows, review_role
from .quality import measure
from .tdp import AppError
from .watch import day_key

PROVIDERS={'network':('tdp',),'dns':('onedns',),'endpoint':('edr','onesec'),
           'intel':('intel',),'history':('memory','knowledge'),'fusion':('intel','memory','knowledge')}


def collect_inputs(inputs):
    refs,items,facts,filters={},{},[],[]
    for data in inputs:
        refs.update(dict.fromkeys(data['refs']))
        items.update(dict.fromkeys(data['indicators']))
        filters.append(data['filter'])
        for fact in data['facts']:
            if fact not in facts:
                facts.append(fact)
    mask=None if not filters or None in filters else sorted({k for keys in filters for k in keys})
    history={h['id']:h for packet in inputs for h in packet.get('human',[])}
    return dict(refs=list(refs),indicators=list(items),facts=facts,filter=mask,human=list(history.values()),
                backup=inputs[0].get('backup') if len(inputs)==1 else None)


def values(row):
    out=set()
    for v in [row.get(k) for k in ('domain','indicator','dest_ip','src_ip','hash','client_ip')]+list(row.get('answers') or []):
        if v:
            try:
                out.add(normalize(v)[0])
            except AppError:
                continue
    return out


def high(r):
    return str(r.get('severity','')).lower() in ('high','critical','3','4') or r.get('verdict')=='malicious'


def accepts(rule,r):
    return {'high':high(r),'out':r.get('direction')=='out','dns':r.get('type')=='dns',
            'process':bool(r.get('process')),'file':bool(r.get('hash')),'blocked':r.get('blocked') is True,
            'exact':r.get('link')=='exact'}[rule]


def sequence(rows):
    """An absent match is unknown. Compare only explicit, compatible observations."""
    events=list(rows.items())
    answers=defaultdict(list)
    flows=defaultdict(list)
    for key,r in events:
        if type(r.get('time')) is not int or r.get('shared') or r.get('link')=='candidate':
            continue
        if r.get('type')=='dns' and r.get('blocked') is False:
            for addr in r.get('answers') or []:
                answers[(r['client_ip'],r['domain'],addr)].append((r['time'],key,r.get('device_id')))
        if (r.get('type')=='network' and r.get('device_id') and r.get('process') and
                r.get('client_ip') and r.get('domain') and r.get('dest_ip')):
            flows[(r['client_ip'],r['domain'],r['dest_ip'])].append((r['time'],key,r['device_id']))
    matched={}
    for key,r in events:
        if (r.get('type')!='dns' or r.get('blocked') is not True or r.get('link')=='candidate'
                or r.get('shared') or type(r.get('time')) is not int):
            continue
        for marker,items in flows.items():
            if marker[:2]!=(r['client_ip'],r['domain']):
                continue
            for when,ref,device in items:
                delta=r['time']-when
                if not delta or abs(delta)>300 or (r.get('device_id') and device!=r['device_id']):
                    continue
                for at,ans,unit in answers.get(marker,[]):
                    if 0<=when-at<=300 and 0<=r['time']-at<=300 and (not unit or unit==device):
                        branch='yes' if delta>0 else 'no'
                        matched.setdefault(branch,([ans,ref,key],delta))
                        break
    if len(matched)!=1:
        return 'unknown',[],('时序证据相互冲突' if matched else '缺少可匹配的解析、进程外连或拦截时间')
    choice,(refs,delta)=next(iter(matched.items()))
    return choice,refs,'外连%s DNS 拦截 %d 秒'%('早于' if delta>0 else '晚于',abs(delta))


def condition(test,rows,facts,flags,comparison):
    if test=='before_block':
        return sequence(rows)
    if test=='after_action':
        if not comparison or comparison.get('coverage_partial') or comparison.get('baseline_missing'):
            return 'unknown',[],'没有可比的处置前后记录'
        return ('yes' if comparison['post_evidence'] else 'no'),[],'处置后记录 %d 条'%comparison['post_evidence']
    if test=='complete':
        return ('yes' if rows and not any(flags.values()) else 'unknown'),[],'检查数据覆盖'
    if test=='conflict':
        found=[f for f in facts if f['status']=='conflicted']
        if found:
            return 'yes',found[0]['support']+found[0]['against'],'存在相反依据'
        sources=[r for r in rows.values() if r.get('provider')=='intel' and r.get('verdict')!='unknown']
        groups=defaultdict(list)
        for r in sources:
            groups[r.get('indicator')].append(r)
        if not any(len(v)>=2 for v in groups.values()):
            return 'unknown',[],'可核对的情报来源不足'
        return 'no',[],'当前有效结论中未发现冲突'
    checks={
        'connected':lambda r:r.get('connected') if r.get('direction')=='out' and r.get('result')!='unknown' else None,
        'blocked':lambda r:r.get('blocked') if r.get('type')=='dns' else None,
        'high':lambda r:high(r) if r.get('severity') not in ('',None) or r.get('verdict') in ('clean','malicious') else None,
        'identity':lambda r:True if r.get('device_id') and not r.get('shared') and r.get('link')!='candidate' else None,
        'has_file':lambda r:True if r.get('hash') else None}
    results=[(k,checks[test](r)) for k,r in rows.items()]
    yes=[k for k,v in results if v is True]
    no=[k for k,v in results if v is False]
    if yes:
        return 'yes',yes[:8],'有 %d 条直接记录满足条件'%len(yes)
    if no and not any(flags.values()):
        return 'no',no[:8],'有明确相反记录'
    return 'unknown',[],'缺少足够的直接证据'


def dispatch(app,scope,node,inputs,records,bindings,flags,context):
    n=node['id']
    kind=node['type']
    cfg=node['config']
    packet=collect_inputs(inputs)
    selected=packet['filter']
    pool=records if selected is None else {k:records[k] for k in selected}
    current={k:records[k] for k in packet['refs']}
    facts=packet['facts']
    branch='next'
    reason=''
    result={}
    added=[]
    contributors=[]

    def attribute(profile,findings):
        refs={k for f in findings for k in f['support']+f['against']}
        contributors.append(dict(id=profile['id'],base=profile['base'],revision=profile['rev'],
                      name=profile['name'],calls=1,refs=len(refs),facts=len(findings),
                      gaps=sum(f['status']=='insufficient' for f in findings)))
        return findings

    def include(keys):
        packet['refs']=list(dict.fromkeys(packet['refs']+list(keys)))

    if kind=='start':
        reason='锁定输入与执行版本'
    elif kind in HUMAN:
        if not context['dry']:
            raise AppError('人工节点不能自动通过。')
        reason='离线模拟继续路径，未形成真实审批'
        result={'simulated':True}
    elif kind=='escalate':
        packet['backup']=cfg.get('user')
        reason='逾期后通知负责人，禁止自动放行'
    elif kind=='notify':
        reason='已写入站内提醒' if not context['dry'] else '试跑不发送外部通知'
    elif kind in PROVIDERS:
        rows={k:r for k,r in pool.items() if r['provider'] in PROVIDERS[kind]}
        if kind=='network' and context.get('fresh'):
            rows={k:r for k,r in rows.items() if k.startswith('R')}
        include(rows)
        if kind in ('history','fusion'):
            added=ANALYSTS['intel'](rows,flags)
            if kind=='history':
                added=[f for f in added if f['code'] in ('history','knowledge')]
                if not added:
                    added=[gap('history_gap','没有匹配的有效研判。','核对历史授权的时段及范围。')]
        else:
            added=ANALYSTS[kind](rows,flags)
        reason='读取 %d 条记录，形成 %d 项发现'%(len(rows),len(added))
    elif kind=='agent':
        p=bindings[n]
        include(role_rows(p,pool))
        added=attribute(p,run_role(p,pool,flags))
        reason=p['name']+' · v'+str(p['rev'])
    elif kind=='team':
        plan=bindings[n]
        rows=team_rows(plan['roles'],pool)
        include(rows)
        for group in plan['team']['groups']:
            for key in group:
                p=plan['roles'][key]
                data=role_rows(p,rows)
                if (p['condition']=='matched' and not data) or (p['condition']=='risk' and not any(high(r) or r.get('verdict')=='suspicious' for r in data.values())):
                    continue
                added.extend(attribute(p,run_role(p,rows,flags)))
        reviewer=plan['roles']['reviewer']
        added.extend(attribute(reviewer,review_role(reviewer,rows,added,flags)))
        reason=plan['team']['name']+' · %d 个执行阶段'%len(plan['team']['groups'])
    elif kind=='if':
        branch,refs,reason=condition(cfg['test'],current, facts,flags,context.get('comparison'))
        result={'test':cfg['test'],'basis':refs}
        if branch=='unknown':
            added=[gap('no_corroboration',reason,'补查与条件「'+CHECKS[cfg['test']]+'」相关的记录。')]
    elif kind=='switch':
        branch=next((v for v in ('conflicted','suspicious','insufficient','supported')
                     if any(f['status']==v for f in facts)),'insufficient')
        reason='根据上游判断分流'
    elif kind=='parallel':
        reason='并行派发独立分支'
    elif kind=='merge':
        reason='已汇合 %d 路有效输入，去重后 %d 条证据'%(len(inputs),len(current))
    elif kind=='filter':
        keys=[k for k,r in (current or pool).items() if accepts(cfg['rule'],r)]
        packet.update(filter=keys,refs=keys)
        packet['facts']=[f for f in facts if set(f['support']+f['against'])<=set(keys)]
        packet['indicators']=[]
        reason='筛选后保留 %d 条记录'%len(keys)
    elif kind=='extract':
        rows=current or pool
        include(rows)
        indicators=sorted({v for r in rows.values() for v in values(r)})
        packet['indicators']=indicators[:100]
        result={'indicators':packet['indicators'],'truncated':len(indicators)>100}
        reason='提取 %d 个不同指标'%len(indicators)
    elif kind=='foreach':
        p=bindings[n]
        groups=defaultdict(dict)
        for k,r in current.items():
            for value in values(r):
                groups[value][k]=r
        items=[]
        for v in packet['indicators'][:cfg['limit']]:
            matched=attribute(p,run_role(p,groups[v],flags))
            items.append({'indicator':v,'findings':len(matched)})
            added.extend(matched)
        result={'items':items,'truncated':len(packet['indicators'])>len(items)}
        reason='逐项分析 %d 个指标，上限 %d'%(len(items),cfg['limit'])
    elif kind=='review':
        added=review(current,facts,flags)
        reason='核查时序、身份、历史例外与相反引用'
    elif kind in ('graph','impact'):
        rows=current or pool
        include(rows)
        links=[]
        for k,r in rows.items():
            source=r.get('client_ip') or r.get('src_ip')
            dest=r.get('domain') or r.get('dest_ip')
            if source and dest:
                links.append(dict(source=source,target=dest,ref=k,candidate=r.get('link')=='candidate' or bool(r.get('shared'))))
        devices={(r['provider'],r['device_id']) for r in rows.values() if r.get('device_id')
                 and not r.get('shared') and r.get('link')!='candidate'}
        uncertain=[k for k,r in rows.items() if r.get('shared') or r.get('link')=='candidate']
        if uncertain:
            added.append(finding('identity','insufficient','部分终端缺乏稳定关联。',uncertain,next_step='核实设备标识。'))
        result={'links':links[:30],'devices':len(devices),'possible':len(uncertain)}
        reason='%d 条联系，%d 个稳定设备，%d 条待核线索'%(len(links),len(devices),len(uncertain))
        if not context['dry'] and selected is None and kind=='graph':
            graph=app.graph.build(scope,context['target'],context['start'],context['end'])
            result['graph']={'nodes':len(graph['nodes']),'edges':len(graph['edges']),'truncated':graph['truncated'],
                             'risk_edges':len(graph['risk_edges'])}
            reason='本地关系图谱 · %d 个节点 · %d 组联系'%(len(graph['nodes']),len(graph['edges']))
    elif kind=='remediation':
        comp=context.get('comparison')
        if comp:
            result={k:comp[k] for k in ('performed_at','baseline_evidence','post_evidence','coverage_partial','baseline_missing')}
            reason=comp['statement']
        else:
            reason='当前快照没有处置前后对照'
            added=[gap('incomplete',reason,'先记录人工处置并运行后续复查。')]
    elif kind=='brief' and cfg.get('days',1)>1:
        days=cfg['days']
        reason='试跑不读取真实运营数据'
        if not context['dry']:
            briefs=[app.watch.brief(day_key(context['end']-i*86400),scope) for i in range(days)]
            result={k:sum(b[k] for b in briefs) for k in ('runs','attention','new','changed','high','failed','partial')}
            result['weekly']=app.ops.week(scope,days,context['end'])
            reason='%d 天值守 %d 次，需跟进 %d 次'%(days,result['runs'],result['attention'])
    elif kind=='brief':
        brief=app.watch.brief(day_key(context['end']),scope) if not context['dry'] else {}
        result={k:brief[k] for k in ('runs','attention','new','changed','high','failed','partial') if k in brief}
        reason='当日值守 %d 次，需跟进 %d 次'%(brief['runs'],brief['attention']) if brief else '试跑不读取真实值守数据'
    elif kind=='gaps':
        result={'todo':list(dict.fromkeys(f['next'] for f in facts if f.get('next'))) or ['核查事件时序及采集覆盖。']}
        reason='生成 %d 项补证建议'%len(result['todo'])
    elif kind=='knowledge':
        result={'candidate':{'status':'待人工核对','findings':[f['text'] for f in facts[:8]],'refs':list(current)[:16]}}
        reason='已生成候选草稿，未提交或审核'
        if not context['dry']:
            try:
                draft=app.memory.draft(scope,dict(case_id=context['cid'],snapshot_id=context['sid']))
                result['candidate'].update(title=draft['title'],decision_id=draft['decision_id'])
            except AppError:
                reason='已生成草稿，提交知识库前需要有效的人工研判'
    elif kind=='stix':
        items=sorted({v for r in current.values() for v in values(r)})[:100]
        if items and not context['dry']:
            result=app.exchange.export(scope,dict(values=items,level='AMBER',relations=False))
        else:
            result={'values':[],'blocked':[]}
        reason='STIX 共享预览 · %d 项可选，未发送'%len(result['values'])
    elif kind=='archive':
        result={'snapshot_id':context.get('sid'),'case_id':context.get('cid')}
        reason='关联到起始快照，执行记录单独留档' if context.get('cid') else '试跑不写入调查档案'
    elif kind=='score':
        result=measure(dict(findings=facts,evidence=current),context.get('gold'))
        reason='可评权重 %d%%'%result['weight']
    elif kind=='report':
        result={'statements':[f['text'] for f in facts[:40]],'evidence_count':len(current)}
        reason='汇总 %d 项判断和 %d 条引用'%(len(facts),len(current))
    elif kind=='stop':
        branch='end'
        reason='当前路径结束'
    else:
        raise AppError('节点不支持本地分析。')
    for f in added:
        item=dict(f,role=n)
        if not set(f['support']+f['against'])<=records.keys():
            raise AppError('节点生成了无效引用。')
        if not any((prior['code'],prior['support'],prior['against'])==(item['code'],item['support'],item['against'])
                   for prior in packet['facts']):
            packet['facts'].append(item)
    if kind in ('if','switch'):
        reason=ports(kind)[branch]+' · '+reason
    return dict(packet=packet,branch=branch,detail=result,summary=reason,inputs=len(inputs),contributors=contributors)
