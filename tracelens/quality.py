"""Explainable process checks and reference-based scoring. No model-as-judge."""
from .stixio import fingerprint

VERSION='0.8.2-1'
WEIGHTS={'evidence':25,'consistent':25,'conflict':15,'coverage':15,'efficiency':10,'uncertainty':10}
NAMES={'evidence':'证据完整性','consistent':'结论与证据一致性','conflict':'冲突处理',
       'coverage':'调查覆盖度','efficiency':'调查效率','uncertainty':'不确定性处理'}
FACTS={'connection':'已连接的出站通信','attempt':'未确认连接的尝试','lateral':'内网通信线索',
       'dns_query':'DNS 查询','resolution':'解析成功','block':'DNS 拦截','before_block':'外连早于后续拦截',
       'process':'进程启动','endpoint_connection':'终端进程外连','file':'文件指纹','alert':'终端告警',
       'identity':'设备身份存疑','identity_gap':'设备归属未核实','intel_conflict':'情报冲突',
       'reputation':'风险情报命中','historical_exception':'历史授权需复核','history':'历史人工研判',
       'knowledge':'生效知识','coverage':'网络采集存在缺口','incomplete':'调查覆盖受限',
       'dns_gap':'缺少解析依据','endpoint_gap':'缺少进程证据','intel_gap':'情报依据不足',
       'file_gap':'指纹证据不足','history_gap':'历史依据不足','no_corroboration':'缺少交叉印证',
       'compromised':'已确认失陷','safe':'已确认安全','same_device':'确认为同一设备',
       'authorized':'有业务授权','conflict':'存在相反证据','unknown':'其他判断'}
ALIASES={'review_intel':'intel_conflict'}
DECISIONS=('adopt','correct','reject','false_positive')


def code(f):
    return ALIASES.get(f['code'],f['code'])


def refs(f):
    return list(f.get('support',[]))+list(f.get('against',[]))


def identity(run):
    return fingerprint([run['id'],run['findings'],run['evidence'],run['steps'],run.get('reviews',[])])


def measure(run,case=None):
    rows=run['findings']
    evidence=run['evidence']
    expected=case['expected'] if case else []
    forbidden=set(case['forbidden']) if case else set()
    reasons=[]
    checks=[]
    def add(key,passed,total,ok,missing='',unavailable='无适用事件'):
        checks.append({'id':key,'label':NAMES[key],'weight':WEIGHTS[key],'passed':passed,'total':total,
                       'score':round(passed*100/total,1) if total else None,
                       'detail':(ok if passed==total else missing) if total else unavailable})
    def valid(f):
        support=set(f.get('support',[]))
        against=set(f.get('against',[]))
        return ((support|against)<=evidence.keys() and not (support & against)
                and (f['status'] not in ('supported','suspicious','conflicted') or bool(support))
                and (f['status']!='conflicted' or bool(against)))
    citations=[k for f in rows for k in refs(f)]
    cited=set(citations).intersection(evidence)
    needs={k for fact in expected for k in refs(fact)}
    bad=[f for f in rows if not valid(f)]
    required=[f for f in rows if refs(f) or f['status']!='insufficient']
    missed=sorted(needs-cited)
    if missed:
        reasons.append('缺少必要引用 '+'、'.join(missed))
    if bad:
        reasons.append('缺少必要支持、引用不存在或正反引用重叠。')
    add('evidence',len(required)-len(bad)+len(needs)-len(missed),len(required)+len(needs),
        '所需引用可追溯。' if case else '引用结构可核对，未判断语义。',
        '检查缺失、越界或相反引用。','没有需要核对的引用')
    def matches(f,g):
        return (code(f)==code(g) and f['status']==g['status'] and valid(f)
                and set(g['support'])<=set(f['support']) and set(g['against'])<=set(f['against']))
    hits=[g for g in expected if any(matches(f,g) for f in rows)]
    assessed=[f for f in rows if f['status']!='insufficient' or refs(f)]
    wrong=[f for f in rows if code(f) in forbidden]
    ungrounded=[f for f in assessed if not valid(f) or code(f) in forbidden or
                (case and not any(matches(f,g) for g in expected) and
                 (code(f)=='unknown' or any(code(f)==code(g) for g in expected)))]
    checked=[f for f in assessed if code(f) in forbidden or code(f)=='unknown' or
             any(code(f)==code(g) for g in expected)]
    # Keep denominators comparable even when an arm omits every expected fact.
    unmatched=[f for f in checked if not any(matches(f,g) for g in expected)]
    correct=len(hits)
    if ungrounded:
        reasons.append('下列判断缺少对应依据或与标注不符 · '+'、'.join(sorted({FACTS.get(code(f),code(f)) for f in ungrounded})))
    if wrong:
        reasons.append('出现禁止结论 '+'、'.join(sorted({FACTS.get(code(f),code(f)) for f in wrong})))
    add('consistent',correct if case else 0,len(expected)+len(unmatched) if case else 0,
        '命中已标注的判断类型、状态与证据方向。','缺失标注事实，或类型、状态、正反依据与标注不一致。',
        '需要标注或人工核验' if not case else '无可对照的判断，漏项计入覆盖度')
    conflicts=[g for g in expected if g['status']=='conflicted']
    if case:
        resolved=sum(g in hits for g in conflicts)
        total=len(conflicts)
    else:
        # Count each independent disagreement once, even if several agents reported it.
        groups={}
        for k,e in evidence.items():
            if e.get('provider')=='intel' and e.get('indicator'):
                groups.setdefault(e['indicator'],{}).setdefault(e.get('verdict'),set()).add(k)
        pairs=[(v.get('malicious',set())|v.get('suspicious',set()),v['clean']) for v in groups.values()
               if v.get('clean') and (v.get('malicious') or v.get('suspicious'))]
        resolved=sum(any(f['status']=='conflicted' and valid(f) and a.intersection(f['support'])
                         and b.intersection(f['against']) for f in rows) for a,b in pairs)
        total=len(pairs)
    add('conflict',resolved,total,'已保留对立证据。','存在未报告或未引用双方的分歧。')
    misses=[FACTS.get(code(g),code(g)) for g in expected if g not in hits]
    if misses:
        reasons.append('未满足标注 '+'、'.join(misses))
    add('coverage',len(hits),len(expected),'标注的关键事实均有依据。','仍有需核查的关键事实。','尚未标注必查事实')
    steps=run.get('steps',[])
    good={s['target'] for s in steps if s.get('case_id') and not s.get('error')}
    budget=run.get('budget',0)
    used=max(len(steps),run.get('used',0))
    add('efficiency',min(len(good),budget),used,'预算内没有重复或失败的追加查询。',
        '存在失败、重复、未完成或超出预算的请求。','未执行追加查询')
    gaps=[g for g in expected if g['status']=='insufficient']
    if case:
        noted=sum(g in hits for g in gaps)
        count=len(gaps)
    else:
        limited=any(run.get('coverage',{}).values()) or run.get('status') in ('partial','failed','stopped','interrupted')
        shared=any(e.get('shared') or e.get('link')=='candidate' for e in evidence.values())
        kinds=({f['code'] for f in rows if f['status']=='insufficient' and f.get('next')})
        noted=int(limited and bool(kinds & {'coverage','incomplete'}))+int(shared and bool(kinds & {'identity','identity_gap'}))
        count=int(limited)+int(shared)
    add('uncertainty',noted,count,'已提示适用的证据限制。','覆盖或身份缺口未被充分说明。')
    weight=sum(c['weight'] for c in checks if c['total'])
    for c in checks:
        if c['passed']<c['total'] and c['detail'] not in reasons:
            reasons.append(c['detail'])
    score=round(sum(c['weight']*c['passed']/c['total'] for c in checks if c['total'])/weight*100,1) if weight else None
    return {'version':VERSION,'basis':'labelled' if case else 'process','score':score,'weight':weight,'checks':checks,
            'reasons':reasons,'citation_rate':round(sum(k in evidence for k in citations)*100/len(citations),1) if citations else None,
            'fact_rate':round(100*len(hits)/len(expected),1) if expected else None,'unsupported':len(ungrounded),
            'forbidden':len(wrong),'hits':len(hits),'expected':len(expected),'signature':[c['id'] for c in checks if c['total']]}


def report(quality):
    if not quality:
        return ''
    lines=['','## 调查质量 · 过程检查','',
           '按可评项折算 %s / 100，可评权重 %s / 100。质量分不表示失陷风险或语义准确率。' %
           (quality['score'] if quality['score'] is not None else '—',quality['weight'])]
    for c in quality['checks']:
        lines.append('- %s · %s · %s'%(c['label'],str(c['score']) if c['total'] else '待评估',c['detail']))
    return '\n'.join(lines)+'\n'
