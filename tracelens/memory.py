"""Evidence-linked judgments, reviewed guidance and source-scoped recall."""
import json
import time
import uuid

from .agent import snapshot_for
from .demo import DEMO_SOURCE, DemoClient
from .investigation import analyze, markdown_text
from .memory_index import (DIMENSIONS, SAFE, VERDICTS, WEIGHTS, Index, columns, entity_key, features,
                           pack, relation, summary)
from .tdp import AppError

DAY = 86400
CATEGORIES = ('investigation','business','response','detection')


def text(body, key, limit=1500):
    value = body.get(key)
    if not isinstance(value,str) or not value.strip() or len(value.strip())>limit:
        raise AppError('请填写完整内容，单项最多 %d 字。' % limit)
    return value.strip()


def refs_for(snap, values, required=True):
    known = {e['ref'] for e in snap['analysis']['evidence']}
    if (not isinstance(values,list) or len(values)>500 or (required and not values)
            or any(not isinstance(r,str) or r not in known for r in values)):
        raise AppError('请选择该快照中有效的证据编号。')
    return sorted(set(values))


def expiry(body):
    days = body.get('days')
    if type(days) is not int or not 1 <= days <= 365:
        raise AppError('有效期应为 1 至 365 天。')
    return int(time.time()) + days * DAY


def entry_state(row, decision, now):
    if row['state'] in ('retired','rejected'):
        return row['state']
    if not decision or decision['id'] != row['decision']:
        return 'superseded'
    if row['expires'] <= now or not decision['active']:
        return 'expired'
    return row['state']


def event_signal(event):
    from .investigation import field
    return (field(event['raw'],'threat.suuid') or event['name'],event['type'],event['direction'],
            event['role']['security'],event['role']['network'],event['result'])


def overlaps(past, current):
    if event_signal(past) != event_signal(current):
        return False
    if past['indicator'] and current['indicator']:
        return past['indicator'].casefold()==current['indicator'].casefold()
    return bool(past['src_ip'] and past['dest_ip'] and past['src_ip']==current['src_ip']
                and past['dest_ip']==current['dest_ip'])


class Memory(Index):
    def __init__(self, storage, account):
        super().__init__(storage)
        self.actor = account or '本机用户'

    def snapshot(self, source, body):
        cid = text(body,'case_id',32)
        case = self.storage.get(cid)
        if case['source']!=source:
            raise AppError('该档案不属于当前数据源，请先切换平台。',404)
        return case, snapshot_for(case,text(body,'snapshot_id',32))

    def decide(self, source, body):
        case, snap = self.snapshot(source,body)
        verdict = body.get('verdict')
        if verdict not in tuple(VERDICTS) or body.get('confirm') is not True:
            raise AppError('请选择研判结论并确认提交。')
        fields = {'reason':text(body,'reason'), 'scope':text(body,'scope',240),
                  'refs':refs_for(snap,body.get('refs'),verdict!='insufficient')}
        sid = snap['id']
        with self.db(True) as db:
            self.get(db,source,sid,case['id'])
            previous = self.decision(db,source,sid)
            if body.get('previous_id') != (previous['id'] if previous else None):
                raise AppError('研判记录已有更新，请刷新后重新确认。',409)
            db.execute('INSERT INTO mem_decisions VALUES (?,?,?,?,?,?,?,?)',
                       (uuid.uuid4().hex,sid,source,verdict,int(time.time()),expiry(body),self.actor,pack(fields)))
            return self.decision(db,source,sid)

    def _entry(self, db, source, row):
        decision = self.decision(db,source,row['sid'])
        return {**json.loads(row['body']), 'id':row['id'], 'decision_id':row['decision'],
                'updated':row['updated'], 'expires':row['expires'], 'revision':row['revision'],
                'state':entry_state(row,decision,int(time.time()))}

    def _load(self, db, source, key):
        row = db.execute('SELECT * FROM mem_entries WHERE source=? AND id=?',(source,key)).fetchone()
        if not row:
            raise AppError('知识条目不可用。',404)
        return self._entry(db,source,row)

    def entries(self, source, query='', status='', category='', approved_only=False):
        if not isinstance(query,str) or len(query)>180:
            raise AppError('检索词过长。')
        items = []
        with self.db() as db:
            for row in db.execute('SELECT * FROM mem_entries WHERE source=? ORDER BY updated DESC,rowid DESC',(source,)):
                item = self._entry(db,source,row)
                if (approved_only and item['state']!='approved') or (category and item['category']!=category):
                    continue
                if status and item['state']!=status:
                    continue
                if query.strip().casefold() not in ' '.join([item[k] for k in ('title','target','scope','content','tags')]).casefold():
                    continue
                items.append(item)
        return items

    def _origin(self, source, body):
        case, snap = self.snapshot(source, body)
        with self.db() as db:
            decision = self.decision(db,source,snap['id'])
        if not decision or not decision['active'] or not decision['refs']:
            raise AppError('请先保存仍在有效期内且带证据引用的人工研判。')
        return case, snap, decision

    def draft(self, source, body):
        case,snap,d = self._origin(source,body)
        use_ai = body.get('ai') is True
        content = d['reason']
        refs = d['refs']
        if use_ai:
            ai = snap.get('ai') or {}
            if not ai.get('structure_valid') or ai.get('legacy'):
                raise AppError('请先在 AI 辅助分析中预览并生成当前快照的分析。')
            claims = [c for c in ai['claims'] if set(c['support']+c['against']).intersection(refs)]
            if not claims:
                raise AppError('模型判断未引用所选人工研判证据，请手动编写。')
            refs = refs_for(snap,[ref for c in claims[:3] for ref in c['support']+c['against'] if ref in refs])
            content = '\n'.join(c['conclusion']+'\n待核实：'+'、'.join(c['gaps'])+'\n建议：'+'、'.join(c['next_steps'])
                                for c in claims[:3])[:1500]
        return {'case_id':case['id'],'snapshot_id':snap['id'],'decision_id':d['id'],'target':case['ip'],
                'title':VERDICTS[d['verdict']]+' · '+case['ip'][:80], 'scope':d['scope'],'content':content,
                'category':'investigation','tags':'','refs':refs,'origin':'ai' if use_ai else 'manual',
                'expires':d['expires'],'shared_summary':''}

    def save(self, source, body):
        case, snap, d = self._origin(source,body)
        if body.get('decision_id')!=d['id']:
            raise AppError('来源研判已变化，请重新提取。',409)
        category, origin = body.get('category'),body.get('origin')
        if category not in CATEGORIES or origin not in ('manual','ai'):
            raise AppError('分类或提取来源无效。')
        refs = refs_for(snap,body.get('refs'))
        if not set(refs)<=set(d['refs']):
            raise AppError('仅可引用来源研判中的证据。')
        if origin=='ai' and not set(refs)<=set(self.draft(source,{**body,'ai':True})['refs']):
            raise AppError('模型未引用选定证据。')
        fields = {'shared_summary':text(body,'shared_summary',320) if body.get('shared_summary') else '',
                  'title':text(body,'title',120),'scope':text(body,'scope',240),'content':text(body,'content'),
                  'tags':text(body,'tags',160) if body.get('tags') else '', 'refs':refs,'category':category,
                  'origin':origin,'author':self.actor,'case_id':case['id'],'snapshot_id':snap['id'],
                  'target':case['ip'],'verdict':d['verdict'],'reviewer':None}
        key,rev = uuid.uuid4().hex,1
        with self.db(True) as db:
            latest=self.decision(db,source,snap['id'])
            if latest['id']!=d['id'] or not latest['active']:
                raise AppError('来源研判已变化。',409)
            if body.get('id'):
                key = text(body,'id',32)
                prior = self._load(db,source,key)
                if (prior['decision_id']!=d['id'] or prior['revision']!=body.get('revision')
                        or prior['origin']!=origin or prior['state'] not in ('pending','approved','rejected')):
                    raise AppError('条目已变更或失效，请重新打开。',409)
                rev = prior['revision']+1
            db.execute('INSERT OR REPLACE INTO mem_entries VALUES (?,?,?,?,?,?,?,?,?)',
                       (key,source,snap['id'],d['id'],'pending',int(time.time()),min(expiry(body),d['expires']),rev,pack(fields)))
            return self._journal(db,source,key,'submit')

    def _journal(self,db,source,key,action):
        item = self._load(db,source,key)
        db.execute('INSERT INTO mem_reviews VALUES (?,?,?,?,?,?)',
                   (key,item['revision'],action,self.actor,int(time.time()),pack(item)))
        return item

    def review(self,source,body):
        key,action=text(body,'id',32),body.get('action')
        with self.db(True) as db:
            item = self._load(db,source,key)
            if item['revision'] != body.get('revision'):
                raise AppError('条目已经更新，请重新核对。',409)
            expected = {'approved':('pending',),'rejected':('pending',),'retired':('approved',)}
            if action not in tuple(expected) or item['state'] not in expected[action] or body.get('confirm') is not True:
                raise AppError('仅允许审核待审条目或停用已生效条目。')
            if action=='approved' and item.get('shared_summary') and body.get('share_confirm') is not True:
                raise AppError('请明确确认允许 MCP 读取发布摘要。')
            row = db.execute('SELECT body FROM mem_entries WHERE id=?',(key,)).fetchone()
            fields = json.loads(row['body'])
            fields.update(reviewer=self.actor,reviewed=int(time.time()))
            db.execute('UPDATE mem_entries SET state=?,revision=revision+1,updated=?,body=? WHERE id=?',
                       (action,int(time.time()),pack(fields),key))
            return self._journal(db,source,key,action)

    def entity(self,source,target,incidents=False,limit=100):
        key = entity_key(target)
        timeline, related, identities, cases = [],set(),set(),set()
        first,last=None,None
        with self.db() as db:
            rows = db.execute("""SELECT s.* FROM mem_term t JOIN mem_snap s ON s.sid=t.sid
                WHERE t.source=? AND t.kind='entities' AND t.term=? AND s.source=?
                ORDER BY s.observed DESC,s.created DESC""",(source,key,source))
            for row in rows:
                item = columns(row)
                d = self.decision(db,source,item['snapshot_id'])
                if incidents and not (d and d['active'] and d['verdict']=='incident'):
                    continue
                f=item['features']
                hits=f['entities'][key]
                if incidents and not set(hits).intersection(d['refs']):
                    continue
                cases.add(item['case_id'])
                if item['target']==key:
                    identities.update(f['asset'])
                for other,refs in f['entities'].items():
                    if other!=key and set(hits).intersection(refs):
                        related.add(other)
                if hits:
                    times = f['entity_times'][key]
                    item['time']=times[1]
                    first=min(first or times[0],times[0])
                    last=max(last or times[1],times[1])
                timeline.append({**summary(item),'refs':hits,'decision':d,
                                 'asset':f['asset'] if item['target']==key else []})
        timeline.sort(key=lambda r:-r['time'])
        return {'target':key, 'first':first,'last':last,'cases':len(cases),'identities':sorted(identities),
                'timeline':timeline[:limit],'total':len(timeline),'related':sorted(related)[:limit],
                'related_count':len(related),'truncated':len(timeline)>limit or len(related)>limit}

    def compare(self,source,left,right):
        if left==right:
            raise AppError('请选择两份不同的证据快照。')
        with self.db() as db:
            a,b = self.get(db,source,left),self.get(db,source,right)
            score=relation(a,b)
            def side(item):
                return {**summary(item),'decision':self.decision(db,source,item['snapshot_id'])}
            diff = {}
            for k in DIMENSIONS:
                old,new = set(a['features'][k]),set(b['features'][k])
                diff[k]={'added':sorted(new-old),'removed':sorted(old-new),'common':sorted(old & new)}
            return {**score,'left':side(a),'right':side(b),'diff':diff}

    def recall(self,source,analysis,sid=None):
        current={'snapshot_id':sid,'features':features(analysis),'target':analysis['ip']}
        signals, warnings, knowledge, labels = [],[],[],set()
        with self.db() as db:
            similar = self.similar(db,source,current,limit=None)
            for match in similar:
                d=match['decision']
                if not d or not d['active']:
                    continue
                if match['identity']=='conflict':
                    warnings.append('资产标识不同或不唯一，不能归为同一资产。')
                    continue
                past = snapshot_for(self.storage.read_case(db,match['case_id']),match['snapshot_id'])['analysis']
                cited = [e for e in past['evidence'] if e['ref'] in d['refs']]
                if not cited:
                    continue
                hits = [e for e in analysis['evidence'] if any(overlaps(old,e) for old in cited)]
                if not hits:
                    continue
                if not match['same_target'] and match['identity']!='same':
                    warnings.append('关联证据来自其他调查对象，请核实经验的适用范围。')
                labels.add(d['verdict'])
                if d['verdict'] in SAFE:
                    warnings.append('历史有授权或误报记录，请重新核对时间、业务范围和资产身份。')
                if d['verdict']=='incident':
                    # Only later, independent observations of the cited behavior can indicate a repeat.
                    known_ids={e['id'] for e in past['evidence']}
                    fresh=[e for e in hits if e['id'] not in known_ids and
                           e['time']>max(old['time'] for old in cited if overlaps(old,e))]
                    signals.append({'case_id':match['case_id'],'snapshot_id':match['snapshot_id'],
                                    'refs':[e['ref'] for e in hits],'prior_refs':d['refs'],
                                    'possible_repeat':bool(fresh and (match['same_target'] or match['identity']=='same')),
                                    'fresh_refs':[e['ref'] for e in fresh]})
                for row in db.execute('SELECT * FROM mem_entries WHERE source=? AND decision=? AND state=?',
                                      (source,d['id'],'approved')):
                    entry = self._entry(db,source,row)
                    if entry['state']=='approved' and any(overlaps(old,e) for old in cited
                            if old['ref'] in entry['refs'] for e in hits):
                        knowledge.append(entry)
            own=self.decision(db,source,sid) if sid else None
        if own and own['active']:
            labels.add(own['verdict'])
        if 'incident' in labels and labels.intersection(SAFE):
            warnings.append('匹配案例存在不同的人工结论，需逐条核实当前证据。')
        if current['target'] and any(m['same_target'] and m['identity']=='unknown' for m in similar):
            warnings.append('同一地址缺少稳定资产标识，请核实地址是否重新分配。')
        if analysis['coverage']['partial']:
            warnings.append('本次覆盖不完整，可能遗漏历史关联。')
        return {'decision':own,'similar':similar[:10],'signals':signals[:20],'warnings':list(dict.fromkeys(warnings)),
                'knowledge':knowledge[:10]}

    def context(self,source,body):
        case,snap = self.snapshot(source,body)
        data=self.recall(source,snap['analysis'],snap['id'])
        with self.db() as db:
            data['decisions']=[{**{k:r[k] for k in r.keys() if k!='body'},**json.loads(r['body'])} for r in db.execute(
                'SELECT * FROM mem_decisions WHERE source=? AND sid=? ORDER BY rowid DESC',(source,snap['id']))]
        return data

    def overview(self,source):
        with self.db() as db:
            stats = dict(db.execute("""SELECT count(DISTINCT cid) cases,count(*) snapshots FROM mem_snap
                                       WHERE source=?""",(source,)).fetchone())
            stats['entities']=db.execute("""SELECT count(DISTINCT term) FROM mem_term
                    WHERE source=? AND kind='entities'""",(source,)).fetchone()[0]
            counts = {r[0]:r[1] for r in db.execute("""SELECT verdict,count(*) FROM mem_decisions d
                WHERE source=? AND expires>? AND rowid IN (SELECT max(rowid) FROM mem_decisions
                WHERE source=? GROUP BY sid) GROUP BY verdict""",(source,int(time.time()),source))}
            targets = [dict(r) for r in db.execute("""SELECT term target,count(*) hits FROM mem_term
                WHERE source=? AND kind='entities' GROUP BY term ORDER BY hits DESC,term LIMIT 10""",(source,))]
        entries=self.entries(source)
        return {**stats,'source':source,'counts':counts,'targets':targets,'weights':WEIGHTS,
                'pending':sum(e['state']=='pending' for e in entries),'approved':sum(e['state']=='approved' for e in entries),
                'recent':[e for e in entries if e['state']=='approved'][:5]}

    def example(self, source):
        if source != DEMO_SOURCE:
            raise AppError('请先进入演练。')
        now=int(time.time())
        # Every example uses the same frozen synthetic timeline and an explicit training actor.
        demo=DemoClient(now)
        examples=[]
        for ip,start,end in [('192.0.2.10',now-86400,now-5601),('192.0.2.30',now-86400,now),
                             ('192.0.2.20',now-86400,now),('192.0.2.10',now-5600,now)]:
            a=analyze(ip,start,end,demo.logs(ip,start,end))
            a.update(mode='demo',demo_anchor=now)
            case=self.storage.create(ip,source,a)
            examples.append({'case_id':case['id'],'snapshot_id':case['snapshots'][0]['id']})
        trainer=Memory(self.storage,'演练预设')
        for index,verdict,ref,scope,note in [
                (0,'incident','E003','仅限合成财务终端','演练中已由模拟终端记录确认远控活动。复查进程及对应通信。'),
                (1,'authorized','E002','仅限 EXERCISE-CHANGE-001 审批时间和目标','演练运维扫描有变更记录，下一次仍需核对范围。')]:
            trainer.decide(source,{**examples[index],'verdict':verdict,'reason':note,'refs':[ref],
                                   'scope':scope,'confirm':True,'days':30})
            draft=trainer.draft(source,examples[index])
            entry=trainer.save(source,{**draft,'category':'response' if index==0 else 'business',
                                      'tags':'合成演练','days':30})
            if index==0:
                approved=trainer.review(source,{'id':entry['id'],'revision':1,'confirm':True,'action':'approved'})
        return {'left':examples[0],'right':examples[-1],'knowledge_id':approved['id']}

    def ai_context(self, source, analysis, sid):
        data=self.recall(source,analysis,sid)
        return {'conflicts': data['warnings'],
                'matches':[{'snapshot_id':m['snapshot_id'],'score':m['score'],'reasons':m['reasons'],
                            'identity':m['identity'],'verdict':m['decision']['verdict']}
                           for m in data['similar'] if m['decision'] and m['decision']['active']][:5],
                'knowledge':[{k:e[k] for k in ('id','revision','title','scope','content','snapshot_id')}
                             for e in data['knowledge'][:3]]}

    def dispatch(self,source,action,body):
        if action=='example':
            return self.example(source)
        if action=='overview':
            return self.overview(source)
        if action=='entity':
            key=entity_key(body.get('target'))
            result=self.entity(source,key)
            evidence={r['snapshot_id']:set(r['refs']) for r in result['timeline']}
            result['knowledge']=[e for e in self.entries(source,approved_only=True)
                                 if evidence.get(e['snapshot_id'],set()).intersection(e['refs'])][:10]
            return result
        if action=='compare':
            return self.compare(source,text(body,'left',32),text(body,'right',32))
        if action=='entries':
            return {'items':self.entries(source,body.get('q',''),body.get('state',''),body.get('category',''))}
        handlers={'history':self.search,'decision':self.decide,'context':self.context,'draft':self.draft,
                  'save':self.save,'review':self.review}
        if action not in handlers:
            raise AppError('知识库操作不存在。',404)
        return handlers[action](source,body)


def memory_report(data):
    lines = ['', '## 人工研判与调查记忆', '']
    current=data['decision']
    if current:
        lines += ['- %s · %s · 证据 %s · 范围 %s · %s' %
                  (VERDICTS[current['verdict']], '生效中' if current['active'] else '已过期',
                   ', '.join(current['refs']) or '无',markdown_text(current['scope']),markdown_text(current['reason']))]
    for match in data['similar']:
        d=match['decision']
        lines.append('- 档案 %s · 快照 %s · 相关度 %d/100 · %s · %s' %
                     (match['case_id'],match['snapshot_id'],match['score'],','.join(match['reasons']),
                      VERDICTS[d['verdict']] if d and d['active'] else '无有效研判'))
        if match['common']['ioc'] or match['common']['peer']:
            lines.append('  共同指标与通信对象 · '+markdown_text('、'.join(
                (match['common']['ioc']+match['common']['peer'])[:8])))
        if d and d['active']:
            lines.append('  历史引用 %s · 适用范围 %s · 确认人 %s' %
                         (', '.join(d['refs']) or '无',markdown_text(d['scope']),markdown_text(d['actor'])))
    for signal in data['signals']:
        lines.append('- 历史确认事件 %s · 历史证据 %s · 当前证据 %s · %s' %
                     (signal['snapshot_id'], ', '.join(signal['prior_refs']), ', '.join(signal['refs']),
                      '可能再现，待核实' if signal['possible_repeat'] else '同类证据匹配'))
    for entry in data['knowledge']:
        lines.append('- 知识 %s v%d · %s · 来源快照 %s · 证据 %s · 范围 %s' %
                     (entry['id'],entry['revision'],markdown_text(entry['title']),entry['snapshot_id'],
                      ', '.join(entry['refs']),markdown_text(entry['scope'])))
    lines += ['- '+warning for warning in data['warnings']]
    lines.append('相关度用于检索排序。历史授权和误报不能代替本次研判。')
    return '\n'.join(lines)+'\n'
