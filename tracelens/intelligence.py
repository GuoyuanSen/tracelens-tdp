"""Source-scoped local feeds, exact-match lookups and explicit disclosures."""
import hashlib
import json
import threading
import time
import uuid
from urllib.parse import urlsplit

from .stixio import active
from .connectors import LOCAL
from .demo import DEMO_SOURCE
from .indicators import DAY, fuse, local_record, normalize, parse_import, public_indicator
from .providers import ABUSE, ENTERPRISE, PROVIDERS, lookup as provider_lookup
from .investigation import analyze, markdown_text
from .tdp import AppError

OFFLINE = 'local://offline'
MAX_LINKED = 25
EXAMPLE = 'c2-demo.example.com'


def dump(value):
    return json.dumps(value,ensure_ascii=False,separators=(',',':'),sort_keys=True)


class Intelligence:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        self.sources=app.sources
        self._cloud_lock=threading.Lock()
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS intel_records (
                    seq INTEGER PRIMARY KEY, scope TEXT NOT NULL, indicator TEXT NOT NULL, connector TEXT NOT NULL,
                    fingerprint TEXT NOT NULL, captured INTEGER NOT NULL, doc TEXT NOT NULL,
                    UNIQUE(scope,connector,fingerprint));
                CREATE INDEX IF NOT EXISTS intel_key ON intel_records(scope,indicator,seq);
                CREATE TABLE IF NOT EXISTS intel_batches (
                    id TEXT PRIMARY KEY, scope TEXT NOT NULL, at INTEGER NOT NULL, count INTEGER NOT NULL,
                    duplicates INTEGER NOT NULL);
            """)

    def scope(self):
        return self.app.watch.source() or OFFLINE

    def check_scope(self,body):
        scope=self.scope()
        if scope!=body.get('scope'):
            raise AppError('数据源已切换，请刷新后重新选择。',409)
        return scope

    def _write(self, db, scope, connector, record, now, fingerprint=None):
        fp=fingerprint or hashlib.sha256(dump(record).encode()).hexdigest()
        return db.execute("""INSERT OR IGNORE INTO intel_records
            (scope,indicator,connector,fingerprint,captured,doc) VALUES (?,?,?,?,?,?)""",
            (scope,record['indicator'],connector,fp,now,dump(record))).rowcount

    def import_feed(self,body):
        scope=self.check_scope(body)
        self.sources.get(LOCAL)
        now=int(time.time())
        rows=parse_import(body.get('text'),body.get('format'),now)
        if body.get('confirm') is not True:
            return {'count':len(rows),'sample':rows[:5]}
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            added=0
            for row in rows:
                # Re-importing the same file must not renew inferred timestamps or create extra votes.
                previous=db.execute("""SELECT doc FROM intel_records WHERE scope=? AND connector=? AND indicator=?
                    ORDER BY seq DESC""",(scope,LOCAL,row['indicator']))
                identical=False
                for (doc,) in previous:
                    old=json.loads(doc)
                    if old['source']!=row['source'] or old['origin']!=row['origin']:
                        continue
                    identical=old==row or (row['first_seen']==row['last_seen']==now and
                        row['expires_at']==now+30*DAY and all(old[k]==v for k,v in row.items()
                            if k not in ('first_seen','last_seen','expires_at')))
                    break
                if not identical:
                    added+=self._write(db,scope,LOCAL,row,now)
            db.execute('INSERT INTO intel_batches VALUES (?,?,?,?,?)',
                       (uuid.uuid4().hex,scope,now,added,len(rows)-added))
        return {'added':added,'duplicates':len(rows)-added,'indicator':rows[0]['indicator']}

    def exercise(self):
        if self.scope()!=DEMO_SOURCE:
            raise AppError('请先进入合成演练。',409)
        now=int(time.time())
        samples=[
            (EXAMPLE,'模拟情报实验室','lab','malicious',91,'远控通信',now+DAY*7),
            (EXAMPLE,'威胁订阅镜像','lab','malicious',91,'同源转载',now+DAY*7),
            (EXAMPLE,'业务授权清单','business','clean',85,'待核实业务用途',now+DAY*3),
            (EXAMPLE,'历史线索','archive','suspicious',55,'过期记录',now-3600),
            ('203.0.113.40','内部研判','soc','malicious',88,'异常外连',now+DAY*5),
            ('login-demo.example.com','模拟情报实验室','lab','suspicious',60,'可疑站点',now+DAY*4),
            ('a'*64,'样本复核','soc','suspicious',68,'演练文件指纹',now+DAY*3)]
        with self.store.connect() as db:
            for index,(value,name,origin,verdict,confidence,tag,expires) in enumerate(samples):
                r=local_record({'indicator':value,'source':name,'origin':origin,'verdict':verdict,'tags':[tag],
                                'confidence':confidence,'last_seen':now-7200-index*60,'expires_at':expires,
                                'evidence_refs':['TRAINING-%02d'%(index+1)]},now)
                self._write(db,DEMO_SOURCE,LOCAL,r,now,'training-'+str(index))
        if not self.app.memory.entity(DEMO_SOURCE,EXAMPLE)['cases']:
            self.app.post('/api/investigate',{'ip':'192.0.2.10','time_from':self.app.demo_anchor-DAY,
                                             'time_to':self.app.demo_anchor,'expected_source':'demo:'})
        return {'indicator':EXAMPLE}

    def dashboard(self):
        scope=self.scope()
        profiles=self.sources.profiles()
        with self.store.connect() as db:
            count=db.execute('SELECT count(DISTINCT indicator),count(*) FROM intel_records WHERE scope=?',(scope,)).fetchone()
            local=db.execute("SELECT count(DISTINCT indicator),count(*) FROM intel_records WHERE scope=? AND connector=?",
                             (scope,LOCAL)).fetchone()
            recent=db.execute("""SELECT indicator,max(seq) recent FROM intel_records WHERE scope=?
                GROUP BY indicator ORDER BY recent DESC LIMIT 20""",(scope,)).fetchall()
            batches=db.execute('SELECT at,count,duplicates FROM intel_batches WHERE scope=? ORDER BY rowid DESC LIMIT 5',
                               (scope,)).fetchall()
        return {'scope':scope,'local_indicators':local[0],'local_records':local[1],'indicators':count[0],'records':count[1],
                'recent':[self.short(self.lookup(scope,x,details=False,profiles=profiles)) for x,_ in recent],
                'batches':[{'at':t,'added':n,'duplicates':dup} for t,n,dup in batches]}

    def _records(self,scope,value,profiles):
        with self.store.connect() as db:
            rows=db.execute("""SELECT seq,connector,captured,doc FROM intel_records
                               WHERE scope=? AND indicator=? ORDER BY seq DESC""",(scope,value)).fetchall()
            current={(f,oid,sha) for f,oid,sha,doc in db.execute(
                'SELECT s.feed,s.oid,s.sha,s.doc FROM stix_objects s JOIN stix_terms t USING(scope,feed,oid) '
                'WHERE t.scope=? AND t.value=?',(scope,value)) if active(json.loads(doc),int(time.time()))}
        entries=[]
        for seq,key,captured,doc in rows:
            profile=profiles[key]
            row=json.loads(doc)
            row.update(seq=seq,connector=key,captured=captured,enabled=profile['enabled'],
                       priority=profile['prefs']['priority'])
            if 'stix_key' in row and tuple(row['stix_key']) not in current:
                row.update(enabled=False,superseded=True)
            if key in PROVIDERS:
                row['expires_at']=min(row['expires_at'],captured+profile['prefs']['ttl'])
            entries.append(row)
        return entries

    def eligible(self,scope,value,kind,profiles):
        if scope==DEMO_SOURCE or not public_indicator(value,kind):
            return False
        private_hosts = {urlsplit(url).hostname for url in
                         [p['url'] for p in profiles.values() if p['url']] +
                         [f['url'] for f in self.sources.feeds.values()]}
        return value not in private_hosts

    def lookup(self,scope,value,details=True,profiles=None):
        value,kind=normalize(value)
        profiles=profiles or self.sources.profiles()
        now=int(time.time())
        rows=self._records(scope,value,profiles)
        profile=self.app.memory.entity(scope,value,limit=50) if details else None
        confirmations=[]
        high=set()
        if profile:
            for idx,t in enumerate(profile['timeline']):
                if idx<12:
                    case=self.store.get(t['case_id'])
                    snap=next((s for s in case['snapshots'] if s['id']==t['snapshot_id']),None)
                    if snap and case['source']==scope:
                        hits=set(t['refs'])
                        for event in snap['analysis']['evidence']:
                            if event['ref'] in hits and event['severity']>=3:
                                high.add(event['provenance']['sha256'])
                d=t['decision']
                if d and d['active'] and set(t['refs']).intersection(d['refs']):
                    confirmations.append({'case_id':t['case_id'],'snapshot_id':t['snapshot_id'],
                                          'verdict':d['verdict'],'expires':d['expires']})
        result=fuse([r for r in rows if r['enabled']],now,[d['verdict'] for d in confirmations])
        result.update(indicator=value,indicator_type=kind,scope=scope,confirmations=confirmations,
                      cloud_eligible=self.eligible(scope,value,kind,profiles),
                      history=rows[:100],history_count=len(rows))
        if profile:
            if high and (result['counts']['malicious'] or result['counts']['suspicious']):
                result['priority']='high'
            result['high_evidence']=len(high)
            result['relations']={'cases':profile['cases'],'related':profile['related'],'first':profile['first'],
                                 'last':profile['last'],'truncated':profile['truncated'],
                                 'timeline':[{k:t[k] for k in ('case_id','snapshot_id','target','time','refs')}
                                             for t in profile['timeline'][:12]]}
        return result

    @staticmethod
    def short(result):
        return {**{k:result[k] for k in ('indicator','indicator_type','verdict','priority','expired','duplicates')},
                'sources':len(result['active']),'refs':[r['seq'] for r in result['active'][:10]]}

    def query(self,body):
        scope=self.check_scope(body)
        value,kind=normalize(body.get('indicator'))
        selections=body.get('connectors',[])
        if (not isinstance(selections,list) or len(selections)>4 or
                any(not isinstance(k,str) for k in selections) or len(set(selections))!=len(selections)):
            raise AppError('一次最多选取四个不同的查询来源。')
        if selections and (scope==DEMO_SOURCE or self.sources.offline() or body.get('consent') is not True
                           or body.get('confirmed_indicator')!=value):
            raise AppError('请核对规范化对象与查询来源后再确认。',403)
        chosen=[self.sources.get(k) for k in selections]
        profiles=self.sources.profiles()
        for item in chosen:
            if item['kind']=='tdp' and (not isinstance(body.get('destinations'),dict) or
                                        body['destinations'].get(item['id'])!=item['url']):
                raise AppError('TDP 地址已变化，请重新确认。',409)
            if item['kind'] not in ('tdp',*PROVIDERS):
                raise AppError('请选择情报查询来源。')
            if item['id']==ABUSE and kind!='ip':
                raise AppError('AbuseIPDB 仅支持公网 IP。')
            if item['id']==ENTERPRISE and (not isinstance(body.get('destinations'),dict) or
                    body['destinations'].get(ENTERPRISE)!=item['destination']):
                raise AppError('企业网关已变化，请重新确认。',409)
            if item['id'] in PROVIDERS and not self.eligible(scope,value,kind,profiles):
                raise AppError('该指标仅能在本地或受信任的 TDP 中查询。',403)
            if item['kind']=='tdp' and kind not in ('ip','domain'):
                raise AppError('TDP 只支持 IP 和完整域名。')
            if item['kind']=='tdp' and item['url']!=scope and body.get('cross') is not True:
                raise AppError('跨平台查询需要单独确认。',403)
        calls=[]
        for item in sorted(chosen,key=lambda i:-i['prefs']['priority']):
            if self.scope()!=scope:
                raise AppError('当前平台已变化，请重新确认。',409)
            now=int(time.time())
            entry={'id':item['id'],'name':item['name']}
            try:
                if item['id'] in PROVIDERS:
                    with self._cloud_lock:
                        rows=self._records(scope,value,self.sources.profiles())
                        cached=any(r['connector']==item['id'] and r['enabled'] and r['expires_at']>now for r in rows)
                        if cached and body.get('refresh') is not True:
                            entry['status']='cached'
                        else:
                            def fetch(timeout):
                                return provider_lookup(item,value,kind,timeout,now)
                            record=self.sources.execute(item,'reputation',fetch)
                            with self.store.connect() as db:
                                self._write(db,scope,item['id'],record,now)
                            entry['status']='ok'
                else:
                    client=self.sources.client(item)
                    start=now-DAY
                    analysis=analyze(value,start,now,client.logs(value,start,now))
                    analysis['mode']='live'
                    case=self.store.create(value,client.base,analysis)
                    entry.update(status='ok',case_id=case['id'],snapshot_id=case['snapshots'][0]['id'],
                                 events=len(analysis['evidence']),high=sum(e['severity']>=3 for e in analysis['evidence']),
                                 partial=analysis['coverage']['partial'],current=client.base==scope)
            except AppError as exc:
                entry.update(status='error',error='当日额度不足' if exc.status==429 else '查询失败，请检查连接或授权')
            calls.append(entry)
        return {**self.lookup(scope,value),'calls':calls}

    def context(self,scope,analysis):
        # Passive enrichment is local only, including agent, watch, export and MCP paths.
        candidates=[analysis['ip']]
        for event in analysis['evidence']:
            candidates.extend((event['indicator'],event['src_ip'],event['dest_ip']))
        values=[]
        for candidate in candidates:
            try:
                value,_=normalize(candidate)
            except AppError:
                continue
            if value not in values:
                values.append(value)
            if len(values)>MAX_LINKED:
                break
        profiles=self.sources.profiles()
        matches=[]
        for value in values[:MAX_LINKED]:
            result=self.lookup(scope,value,details=False,profiles=profiles)
            if result['active'] or result['expired']:
                matches.append({**self.short(result),'basis':[
                    {k:r[k] for k in ('seq','source','verdict','confidence','expires_at')}
                    for r in result['active'][:5]]})
        return {'matches':matches,'truncated':len(values)>MAX_LINKED}

    def dispatch(self,action,body):
        if action=='import':
            return self.import_feed(body)
        if action=='example':
            return self.exercise()
        if action=='query':
            return self.query(body)
        if action=='context':
            scope=self.check_scope(body)
            case,snap=self.app.memory.snapshot(scope,body)
            return self.context(case['source'],snap['analysis'])
        raise AppError('情报操作不存在。',404)


def report(data):
    lines=['','## 情报来源与冲突复核','','导出时的本地资料与授权缓存，不执行外部查询。']
    for row in data['matches']:
        lines.append('- %s · %s · 优先级 %s · 有效来源 %d · 已过期 %d · 引用 %s' % (
            markdown_text(row['indicator']),row['verdict'],row['priority'],row['sources'],row['expired'],
            ', '.join('#%d'%ref for ref in row['refs']) or '无'))
        for basis in row['basis']:
            lines.append('  - #%d · %s · %s · 可信度 %s · 到期（Unix 秒）%d' %
                         (basis['seq'],markdown_text(basis['source']),basis['verdict'],
                          basis['confidence'] if basis['confidence'] is not None else '未知',basis['expires_at']))
    if not data['matches']:
        lines.append('没有有效匹配，不能据此排除风险。')
    if data['truncated']:
        lines.append('仅检查了当前快照中前 25 个不同的指标。')
    return '\n'.join(lines)+'\n'
