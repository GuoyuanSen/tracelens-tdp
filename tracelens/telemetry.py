"""Local, workspace-bound DNS and endpoint evidence. No command or response operations."""
from collections import Counter, defaultdict
import csv
import hashlib
import io
import json
import time
import uuid

from .demo import DEMO_SOURCE
from .indicators import TYPES, label, normalize, timestamp
from .intelligence import EXAMPLE
from .investigation import field
from .providers import FEEDS
from .tdp import AppError, request_json, time_range

COLUMNS = {
    'time': ('timestamp', 'event_time', '时间'), 'type': ('event_type', '事件类型'),
    'event_id': ('id', '事件编号'), 'client_ip': ('ip', 'src_ip', '终端IP'),
    'device_id': ('agent_id', 'endpoint_id', '设备ID'), 'hostname': ('host', '主机名'),
    'domain': ('query', 'qname', '域名'), 'answers': ('answer', 'resolved_ips', '解析结果'),
    'blocked': ('intercept_by_onedns', '是否拦截'), 'os': ('系统',), 'user': ('username', '用户'),
    'process': ('process_name', '进程名'), 'pid': ('process_id',), 'ppid': ('parent_id',),
    'path': ('file_path', '文件路径'), 'hash': ('sha256', 'sha1', 'md5', '文件哈希'),
    'dest_ip': ('dst_ip', 'remote_ip', '目的IP'), 'name': ('alert_name', '事件名称'),
    'severity': ('级别',), 'status': ('result', '处置结果')
}
ENDPOINT_TYPES = ('asset', 'process', 'file', 'network', 'login', 'alert', 'action')
PROXIMITY = 300
MAX_EVENTS = 500
MAX_BYTES = 512 * 1024


def digest(data):
    return hashlib.sha256(json.dumps(data, sort_keys=True, ensure_ascii=True).encode()).hexdigest()


def decision(value):
    if value in (None, '', 'unknown', '未知'):
        return None
    if value in (True, 1, '1', 'true', 'blocked', 'block', '拦截', '是'):
        return True
    if value in (False, 0, '0', 'false', 'allowed', 'allow', '放行', '否'):
        return False
    raise AppError('拦截状态应为 true、false 或留空。')


def event(source, raw, mapping, offset):
    if not isinstance(raw, dict) or None in raw or len(raw)>128:
        raise AppError('需要列数正确的记录。')
    def read(key):
        names = [mapping[key]] if key in mapping else (key, *COLUMNS[key])
        return next((raw[n] for n in names if n in raw and raw[n] not in ('', None)), '')

    def text(key):
        value = read(key)
        if type(value) is int:
            value = str(value)
        return label(value, 512 if key=='path' else 160) if value!='' else ''

    def indicator(value, kinds):
        val, kind = normalize(value)
        if kind not in kinds:
            raise AppError('请检查 IP、域名和文件哈希。')
        return val

    raw_time = text('time')
    original = int(raw_time)//1000 if len(raw_time)==13 and raw_time.isdecimal() else timestamp(raw_time, 0)
    if not original or not 0 < original + offset <= int(time.time())+86400:
        raise AppError('缺少有效的事件时间。')
    result = {k:text(k) for k in ('event_id','client_ip','device_id','hostname','domain','name','status')}
    result.update(source=source, original_time=original, time=original+offset, offset=offset)
    if source=='onedns':
        ips = read('answers') or []
        if isinstance(ips,str):
            ips = [v.strip() for v in ips.replace(',', '|').split('|')]
        if not isinstance(ips,list) or len(ips)>32 or not result['domain'] or not result['client_ip']:
            raise AppError('DNS 记录需要客户端 IP、域名和可选的解析 IP 列表。')
        result.update(type='dns', blocked=decision(read('blocked')),
                      answers=sorted(set(indicator(v, ('ip',)) for v in ips)))
    else:
        kind = text('type').lower()
        if kind not in ENDPOINT_TYPES or not (result['device_id'] or result['client_ip']):
            raise AppError('终端记录需要设备 ID 或 IP，以及有效事件类型。')
        result.update(type=kind, **{k:text(k) for k in ('os','user','process','pid','ppid','path',
                                                         'hash','dest_ip','severity')})
        if kind=='process' and not (result['process'] or result['pid']):
            raise AppError('进程记录需要进程名或 PID。')
        if kind=='file' and not (result['path'] or result['hash']):
            raise AppError('文件记录需要路径或哈希。')
        if kind=='network' and not (result['domain'] or result['dest_ip']):
            raise AppError('外连记录需要目的 IP 或域名。')
    for key,kinds in [('client_ip',('ip',)),('dest_ip',('ip',)),('domain',('domain',)),('hash',TYPES.values())]:
        if result.get(key):
            result[key] = indicator(result[key], kinds)
    # A repeated export with different column order or additional unrelated fields is still one observation.
    result['fingerprint'] = digest({k:v for k,v in result.items() if k not in ('time','offset')})
    result['sha256'] = digest(raw)
    return result


def terms(row):
    hits = {row.get(k) for k in ('client_ip','domain','dest_ip','hash')} | set(row.get('answers', []))
    if row['device_id']:
        hits.add('device:' + row['source'] + ':' + row['device_id'])
    return hits - {None, ''}


def parse(source, rows, mapping, offset):
    if not isinstance(source, str) or source not in FEEDS:
        raise AppError('请选择 OneDNS、OneSEC 或通用 EDR。')
    if type(offset) is not int or abs(offset)>86400:
        raise AppError('校时秒数不能超过正负一天。')
    if not isinstance(mapping,dict) or any(k not in COLUMNS or not isinstance(v,str) or not v
                                           for k,v in mapping.items()):
        raise AppError('字段映射应为标准字段到导出列名的 JSON 对象。')
    if not isinstance(rows,list) or not 1<=len(rows)<=1000:
        raise AppError('每批应包含 1–1000 条记录。')
    results = []
    for i,raw in enumerate(rows,1):
        try:
            results.append(event(source,raw,mapping,offset))
        except AppError as exc:
            raise AppError('第 %d 条记录 · %s' % (i,exc)) from None
        except (ValueError,UnicodeError,RecursionError):
            raise AppError('第 %d 条记录格式无效。' % i) from None
    return results


def decode(body):
    raw = body.get('data')
    if not isinstance(raw,str) or len(raw.encode('utf-8','replace'))>MAX_BYTES:
        raise AppError('一次最多导入 512 KiB。')
    try:
        raw = raw.lstrip('\ufeff')
        if body.get('format')=='csv':
            reader = csv.DictReader(io.StringIO(raw),strict=True)
            if not reader.fieldnames or len(set(reader.fieldnames))!=len(reader.fieldnames):
                raise AppError('CSV 表头为空或重复。')
            rows = list(reader)
        elif body.get('format')=='json':
            rows = json.loads(raw)
        else:
            raise AppError('请选择 CSV 或 JSON 数组。')
    except (ValueError,csv.Error,RecursionError):
        raise AppError('请检查 UTF-8 编码和文件格式。') from None
    return parse(body.get('source'),rows,body.get('mapping',{}),body.get('offset',0))


def process_links(rows):
    """Return parent evidence IDs only for a unique earlier process on the same stable endpoint."""
    index = defaultdict(list)
    for row in rows:
        if row['type']!='process':
            continue
        device = (row['source'],row['device_id'])
        parents = index[(device,row['ppid'])] if row['device_id'] and row['ppid'] else []
        row['parent'] = None
        if len(parents)==1 and parents[0]['time']<row['time'] and row['pid']!=row['ppid']:
            row['parent'] = parents[0]['ref']
        row['parent_ambiguous'] = bool(parents and not row['parent'])
        if row['pid']:
            index[(device,row['pid'])].append(row)


def hosts(rows):
    groups = {}
    for row in rows:
        if row['type']!='dns':
            continue
        key = (row['client_ip'],row['device_id'])
        group = groups.setdefault(key,{'client_ip':key[0],'device_id':key[1],'count':0,'blocks':0,
                                       'first':row['time'],'last':row['time']})
        group['count'] += 1
        group['blocks'] += int(row['blocked'] is True)
        group['last'] = row['time']
    return list(groups.values())


class Telemetry:
    def __init__(self,app):
        self.app = app
        self.store = app.storage
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS observations (
                    scope TEXT, ref TEXT PRIMARY KEY, source TEXT, batch TEXT, fingerprint TEXT,
                    at INTEGER, doc TEXT, UNIQUE(scope,source,fingerprint));
                CREATE INDEX IF NOT EXISTS obs_scope ON observations(scope,at);
                CREATE TABLE IF NOT EXISTS observation_keys (
                    scope TEXT, term TEXT, at INTEGER, ref TEXT, PRIMARY KEY(scope,term,at,ref));
                CREATE INDEX IF NOT EXISTS obs_ref ON observation_keys(ref);
            """)

    def save(self,scope,rows,preview=False,method='import'):
        batch = uuid.uuid4().hex
        created = 0
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            for item in rows:
                row = dict(item,ref=uuid.uuid4().hex,batch=batch,method=method)
                result = db.execute('INSERT OR IGNORE INTO observations VALUES (?,?,?,?,?,?,?)',
                                    (scope,row['ref'],row['source'],batch,row['fingerprint'],row['time'],json.dumps(row)))
                if result.rowcount:
                    created += 1
                    db.executemany('INSERT INTO observation_keys VALUES (?,?,?,?)',
                                   [(scope,v,row['time'],row['ref']) for v in terms(row)])
            if preview:
                db.rollback()
        return {'created':created,'duplicates':len(rows)-created,'preview':preview,'sample':rows[:2],
                'batch':batch if created and not preview else None}

    def dashboard(self):
        scope = self.app.intel.scope()
        with self.store.connect() as db:
            counts = dict(db.execute('SELECT source,count(*) FROM observations WHERE scope=? GROUP BY source',(scope,)))
            recent = [json.loads(row[0]) for row in db.execute(
                'SELECT doc FROM observations WHERE scope=? ORDER BY at DESC LIMIT 12',(scope,))]
        return {'scope':scope,'counts':counts,'recent':recent}

    def fetch(self,scope,body,target,start,end):
        key = body.get('source')
        if key not in tuple(FEEDS) or body.get('consent') is not True or body.get('target')!=target:
            raise AppError('请明确确认网关和规范化目标。',403)
        item = self.app.sources.get(key)
        if item['destination']!=body.get('destination'):
            raise AppError('网关已变化，请重新确认。',409)
        def request(timeout):
            response = request_json(item['destination'],{'target':target,'time_from':start,'time_to':end},
                                    headers={'Authorization':'Bearer '+item['auth']['apikey']},timeout=timeout)
            if not isinstance(response,dict) or 'events' not in response:
                raise AppError('网关未返回事件列表。',502)
            if item['auth']['apikey'] in json.dumps(response,ensure_ascii=False):
                raise AppError('网关响应疑似包含访问凭据。',502)
            if response['events']==[]:
                return []
            rows = parse(key,response['events'],{},0)
            if any(target not in terms(row) or not start<=row['time']<=end for row in rows):
                raise AppError('网关返回了超出范围的记录。',502)
            return rows
        rows = self.app.sources.execute(item,'observations',request)
        self.app.intel.check_scope(body)
        return self.save(scope,rows,method='gateway')

    @staticmethod
    def select(db,scope,term,start,end,limit):
        return [json.loads(doc) for doc, in db.execute("""
            SELECT o.doc FROM observation_keys k JOIN observations o ON o.ref=k.ref
            WHERE k.scope=? AND k.term=? AND k.at BETWEEN ? AND ? AND o.scope=?
            ORDER BY k.at DESC LIMIT ?""",(scope,term,start,end,scope,limit))]

    def hints(self,scope,analysis):
        hints = {}
        with self.store.connect() as db:
            for rel in [{'target':analysis['ip']},*analysis['related_targets'][:50]]:
                target = rel['target']
                rows = self.select(db,scope,target,analysis['time_from'],analysis['time_to'],4)
                if rows:
                    hints[target] = [{'source':r['source'],'ref':r['ref'],'time':r['time']} for r in rows]
        return hints

    def observed(self,scope,target,start,end):
        with self.store.connect() as db:
            direct = self.select(db,scope,target,start,end,MAX_EVENTS+1)
            rows = {r['ref']:dict(r,link='exact') for r in direct[:MAX_EVENTS]}
            truncated = len(direct)>MAX_EVENTS
            # One hop only. A client IP or host name never establishes identity across products.
            seen = set()
            for row in direct[:MAX_EVENTS]:
                device = row['device_id']
                keys = [('device:'+row['source']+':'+device,'device')] if device else []
                if row['client_ip'] and row['client_ip']!=target:
                    keys.append((row['client_ip'],'candidate'))
                for key,link in keys:
                    bounds = (key,max(start,row['time']-PROXIMITY),min(end,row['time']+PROXIMITY))
                    if bounds in seen:
                        continue
                    if len(seen)>=100 or len(rows)>=MAX_EVENTS:
                        truncated = True
                        break
                    seen.add(bounds)
                    extra = self.select(db,scope,*bounds,MAX_EVENTS+1)
                    for other in extra:
                        if link=='candidate' and other['client_ip']!=key:
                            continue
                        prior = rows.get(other['ref'])
                        if prior and (prior['link']!='candidate' or link!='device'):
                            continue
                        if not prior and len(rows)>=MAX_EVENTS:
                            truncated = True
                            break
                        rows[other['ref']] = dict(other,link=link,via=row['ref'])
        result = sorted(rows.values(),key=lambda r:r['time'])
        devices = defaultdict(set)
        for r in result:
            if r['client_ip'] and r['device_id'] and r['source']!='onedns':
                devices[r['client_ip']].add((r['source'],r['device_id']))
        for r in result:
            r['shared'] = len(devices[r['client_ip']])>1
        process_links(result)
        return result,truncated

    def retained(self,scope,target,start,end):
        rows = []
        seen = set()
        history = self.app.memory.entity(scope,target,limit=25)
        partial = history['truncated']
        for snap in history['timeline']:
            case = self.store.get(snap['case_id'])
            if case['source']!=scope:
                continue
            entry = next((s for s in case['snapshots'] if s['id']==snap['snapshot_id']),None)
            if not entry:
                continue
            refs = set(snap['refs'])
            for e in entry['analysis']['evidence']:
                fingerprint = e['provenance']['sha256']
                if e['ref'] not in refs or fingerprint in seen or not start<=e['time']<=end:
                    continue
                seen.add(fingerprint)
                try:
                    blocked = decision(field(e['raw'],'intercept_by_onedns'))
                except AppError:
                    blocked = None
                rows.append(dict(source='tdp',type='event',time=e['time'],name=e['name'],status=e['result'],
                                 client_ip=e['src_ip'],dest_ip=e['dest_ip'],indicator=e['indicator'],severity=e['severity'],blocked=blocked,
                                 case_id=case['id'],snapshot_id=entry['id'],evidence=e['ref'],sha256=fingerprint,
                                 ref='tdp-'+fingerprint,link='exact'))
                if len(rows)>=MAX_EVENTS:
                    partial = True
                    break
            if len(rows)>=MAX_EVENTS:
                break
        with self.store.connect() as db:
            intel = db.execute("""SELECT seq,captured,doc FROM intel_records WHERE scope=? AND indicator=?
                AND captured BETWEEN ? AND ? ORDER BY captured DESC LIMIT 101""",(scope,target,start,end)).fetchall()
            for seq,at,doc in intel[:100]:
                r = json.loads(doc)
                rows.append(dict(source='intel',type='report',ref='intel-'+str(seq),time=at,name=r['source'],
                                 status=r['verdict'],expires_at=r['expires_at'],link='exact'))
            watch = db.execute("""SELECT doc FROM watch_runs WHERE source=? AND finished BETWEEN ? AND ?
                ORDER BY finished DESC LIMIT 501""",(scope,start,end)).fetchall()
            for doc, in watch[:500]:
                r = json.loads(doc)
                if r['target']==target:
                    rows.append(dict(source='watch',type='review',ref='watch-'+r['id'],time=r['finished'],
                                     case_id=r.get('case_id'),snapshot_id=r.get('snapshot_id'),link='exact',
                                     status='复查失败' if r['failed'] else '新增 %d 条' % r['new']))
        return rows,partial or len(watch)>500 or len(intel)>100

    def timeline(self,scope,target,start,end,full=True):
        target,kind = normalize(target)
        start,end = time_range(start,end)
        rows,partial = self.observed(scope,target,start,end)
        if full:
            extra,cut = self.retained(scope,target,start,end)
            rows.extend(extra)
            partial = partial or cut
        rows.sort(key=lambda r:(r['time'],r['ref']))
        return {'target':target,'kind':kind,'time_from':start,'time_to':end,'events':rows,
                'counts':dict(Counter(r['source'] for r in rows)),'truncated':partial,
                'hosts':hosts([r for r in rows if r['link']=='exact'])}

    def exercise(self):
        if self.app.intel.scope()!=DEMO_SOURCE:
            raise AppError('请先进入合成演练。',409)
        self.app.intel.exercise()
        # Reopening the application must not replay the same scenario as new endpoint activity.
        with self.store.connect() as db:
            # Exhaust the cursor before opening a write transaction on another connection.
            previous = db.execute("SELECT doc FROM observations WHERE scope=? AND source='onedns' AND at>=? "
                                  "ORDER BY at LIMIT 1000",(DEMO_SOURCE,int(time.time())-82800)).fetchall()
            previous_rows = (json.loads(doc) for doc, in previous)
            anchor = next((r['time'] for r in previous_rows
                           if r.get('method')=='demo' and r['blocked'] is False),None)
        base = anchor or self.app.demo_anchor-6300
        ip = '192.0.2.10'
        host = dict(device_id='WS-042',hostname='FIN-042',client_ip=ip,os='Windows 11')
        dns = [dict(time=base,domain=EXAMPLE,client_ip=ip,answers=['203.0.113.40'],blocked=False),
               dict(time=base+40,domain=EXAMPLE,client_ip=ip,blocked=True),
               dict(time=base+47,domain=EXAMPLE,client_ip='192.0.2.30',blocked=True)]
        endpoint = [
            dict(time=base-190,type='asset',name='终端上线'),
            dict(time=base-180,type='login',user='demo-user',status='成功'),
            dict(time=base-80,type='process',process='explorer.exe',pid=820),
            dict(time=base-50,type='file',path='Downloads/preview.exe',hash='a'*64),
            dict(time=base-18,type='process',process='preview.exe',pid=4112,ppid=820,hash='a'*64),
            dict(time=base+6,type='network',process='preview.exe',pid=4112,dest_ip='203.0.113.40',domain=EXAMPLE),
            dict(time=base+14,type='alert',name='异常外连',severity='high',process='preview.exe',pid=4112),
            dict(time=base+95,type='action',name='人工复核',status='已登记')]
        rows = parse('onedns',dns,{},0)
        rows.extend(parse('onesec',[dict(host,**e) for e in endpoint],{},-2))
        rows.extend(parse('edr',[dict(time=base+46,type='alert',client_ip='192.0.2.30',device_id='LT-030',
                                    name='相邻时间告警',severity='medium')],{},0))
        self.save(DEMO_SOURCE,rows,method='demo')
        return {'target':EXAMPLE}

    def dispatch(self,action,body):
        if action=='example':
            return self.exercise()
        scope = self.app.intel.check_scope(body)
        if action=='import':
            rows = decode(body)
            self.app.intel.check_scope(body)
            return self.save(scope,rows,preview=body.get('confirm') is not True)
        if action=='remove':
            batch = body.get('batch')
            if not isinstance(batch,str) or not batch or body.get('confirm') is not True:
                raise AppError('请选择要撤销的导入批次。')
            with self.store.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                db.execute("""DELETE FROM observation_keys WHERE scope=? AND ref IN
                    (SELECT ref FROM observations WHERE scope=? AND batch=?)""",(scope,scope,batch))
                removed = db.execute('DELETE FROM observations WHERE scope=? AND batch=?',(scope,batch)).rowcount
            return {'removed':removed}
        target = normalize(body.get('target'))[0]
        start,end = time_range(body.get('time_from'),body.get('time_to'))
        if action=='query':
            return self.timeline(scope,target,start,end)
        if action=='fetch':
            return self.fetch(scope,body,target,start,end)
        raise AppError('未知证据操作。',404)

    def report(self,scope,analysis):
        rows,partial = self.observed(scope,analysis['ip'],analysis['time_from'],analysis['time_to'])
        if not rows:
            return ''
        lines = ['','## DNS 与终端证据（导出时的本地记录）','',
                 '仅列出精确命中和相邻线索。IP 或时间相近不能证明同一设备，拦截不代表终端已安全。','']
        for row in rows[:30]:
            lines.append('- %d · %s / %s · %s · %s' % (row['time'],FEEDS[row['source']],row['type'],
                         {'exact':'精确命中','device':'同设备','candidate':'待核实'}[row['link']],row['ref']))
        if partial or len(rows)>30:
            lines.append('部分记录省略，请缩小查询时间范围。')
        return '\n'.join(lines)+'\n'
