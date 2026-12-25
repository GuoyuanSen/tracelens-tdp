"""Passive indicator validation, normalized records and source-aware fusion."""
import csv
from datetime import datetime
import io
import ipaddress
import json
import re

from .evidence import canonical_target
from .tdp import AppError, request_json

TYPES = {32:'md5',40:'sha1',64:'sha256'}
VERDICTS = ('malicious','suspicious','clean','unknown')
FIELDS = {'indicator','indicator_type','source','origin','verdict','confidence','first_seen','last_seen',
          'expires_at','tags','evidence_refs','asset_importance'}
PATHS = {'ip':'ip/query','domain':'domain/query','hash':'file/report'}
MAX_ROWS = 1000
DAY = 86400


def normalize(value):
    if not isinstance(value,str) or not value.strip() or '%' in value or len(value)>254:
        raise AppError('请输入一个 IP、完整域名或 MD5 / SHA-1 / SHA-256。')
    value=value.strip()
    if len(value) in TYPES and re.fullmatch('[0-9A-Fa-f]+',value):
        return value.lower(),TYPES[len(value)]
    target,kind=canonical_target(value)
    if kind=='ip':
        ip=ipaddress.ip_address(target)
        if isinstance(ip,ipaddress.IPv6Address) and ip.ipv4_mapped:
            target=str(ip.ipv4_mapped)
    return target,kind


def public_indicator(target,kind):
    if kind=='ip':
        address=ipaddress.ip_address(target)
        return (address.is_global and not address.is_multicast and not address.is_reserved
                and not address.is_loopback and not address.is_link_local and not address.is_unspecified
                and not getattr(address,'is_site_local',False))
    if kind=='domain':
        blocked=('localhost','local','internal','localdomain','corp','lan','home','test','intra','intranet','private',
                 'invalid','example','arpa','onion','example.org','example.com','example.net')
        return not any(target==suffix or target.endswith('.'+suffix) for suffix in blocked)
    return kind in TYPES.values()


def timestamp(value,default):
    if value is None or value=='':
        return default
    if type(value) is int or (isinstance(value,str) and value.isdigit()):
        n=int(value)
        if 0<=n<=253402300799:
            return n
    if isinstance(value,str):
        try:
            moment=datetime.fromisoformat(value.replace('Z','+00:00'))
            if moment.tzinfo is not None:
                return int(moment.timestamp())
        except (ValueError,OverflowError,OSError):
            pass
    raise AppError('时间请使用 Unix 秒或带时区的 ISO 8601。')


def label(value,limit=80):
    if not isinstance(value,str) or not value.strip() or not value.isprintable() or len(value)>limit:
        raise AppError('名称、标签和引用应为有限长度的可打印文本。')
    return value.strip()


def strings(values):
    if values in (None,''):
        return []
    if isinstance(values,str):
        values=values.split('|')
    if not isinstance(values,list) or len(values)>20:
        raise AppError('标签、引用每项最多 20 个。')
    return list(dict.fromkeys(label(v,120) for v in values))


def local_record(row,now):
    if not isinstance(row,dict) or set(row)-FIELDS:
        raise AppError('含有不支持的列。')
    value,kind=normalize(row.get('indicator'))
    if row.get('indicator_type') not in (None,'',kind,'hash' if kind in TYPES.values() else kind):
        raise AppError('指标类型与实际值不一致。')
    verdict=row.get('verdict')
    if verdict not in VERDICTS:
        raise AppError('判定应为 malicious、suspicious、clean 或 unknown。')
    source=label(row.get('source') or '本地导入')
    origin=label(row.get('origin') or source).casefold()
    confidence=row.get('confidence')
    if confidence=='':
        confidence=None
    if isinstance(confidence,str) and confidence.isdigit():
        confidence=int(confidence)
    if confidence is not None and (type(confidence) is not int or not 0<=confidence<=100):
        raise AppError('可信度应为 0–100 的整数或留空。')
    last=timestamp(row.get('last_seen'),now)
    first=timestamp(row.get('first_seen'),last)
    expires=timestamp(row.get('expires_at'),last+30*DAY)
    if first<0 or first>last or last>now or expires<=last or expires>253402300799:
        raise AppError('请检查首次发现、最近发现和过期时间的顺序。')
    importance=row.get('asset_importance') or 'unknown'
    if importance not in ('critical','high','normal','unknown'):
        raise AppError('资产重要性应为 critical、high、normal 或 unknown。')
    return {'indicator':value,'indicator_type':kind,'source':source,'origin':origin,'verdict':verdict,
            'confidence':confidence,'tags':strings(row.get('tags')),'evidence_refs':strings(row.get('evidence_refs')),
            'first_seen':first,'last_seen':last,'expires_at':expires,'asset_importance':importance}


def parse_import(raw,fmt,now):
    if not isinstance(raw,str) or len(raw.encode())>524288:
        raise AppError('单次导入上限 512 KiB。')
    raw=raw.lstrip('\ufeff')
    try:
        if fmt=='csv':
            reader=csv.DictReader(io.StringIO(raw),strict=True)
            if not reader.fieldnames or len(set(reader.fieldnames))!=len(reader.fieldnames):
                raise AppError('CSV 表头为空或重复。')
            rows=list(reader)
        elif fmt=='json':
            rows=json.loads(raw)
        else:
            raise AppError('仅支持 CSV 或 JSON 数组。')
    except (ValueError,csv.Error,RecursionError):
        raise AppError('文件格式错误，请使用 UTF-8 CSV 或 JSON 数组。') from None
    if not isinstance(rows,list) or not 1<=len(rows)<=MAX_ROWS:
        raise AppError('每批应包含 1–1000 条情报。')
    result=[]
    for i,row in enumerate(rows,1):
        try:
            result.append(local_record(row,now))
        except AppError as exc:
            raise AppError('第 %d 条记录 · %s' % (i,exc)) from None
    return result


def threatbook(target,kind,key,timeout,now,ttl):
    # The only supported cloud requests are single-indicator lookups, never sample submission.
    if not public_indicator(target,kind):
        raise AppError('非公网指标只允许本地匹配。',403)
    route=PATHS.get(kind,PATHS['hash'])
    result=request_json('https://api.threatbook.cn/v3/'+route,{'apikey':key,'resource':target},
                        timeout=timeout,form=True)
    if (not isinstance(result,dict) or type(result.get('response_code')) is not int
            or result['response_code']!=0 or not isinstance(result.get('data'),dict)):
        raise AppError('微步查询未成功，请核对 API 授权、额度和可见数据。',502)
    data=result['data']
    verdict='unknown'
    tags=[]
    confidence=None
    if kind in TYPES.values():
        report=data.get('summary')
        if not isinstance(report,dict):
            raise AppError('未返回可用的文件信誉报告。',502)
        for field in TYPES.values():
            if field==kind and report.get(field) and str(report[field]).lower()!=target:
                raise AppError('报告与查询对象不一致。',502)
        if report.get('threat_level') in VERDICTS:
            verdict=report['threat_level']
        tags=[report.get(k) for k in ('malware_type','malware_family')]
    else:
        report=data.get(target)
        if report is None and kind=='ip' and isinstance(data.get('ips'),dict):
            report=data['ips'].get(target)
        if not isinstance(report,dict):
            raise AppError('未返回与指标对应的记录。',502)
        tags=report.get('judgments',[])
        if not isinstance(tags,list):
            raise AppError('微步响应结构不匹配。',502)
        tags=[tag for tag in tags if isinstance(tag,str)]
        names={v.lower() for v in tags}
        # Infrastructure, reputation and absence of labels do not imply compromise or safety.
        if names.intersection({'malicious','c2','botnet','malware','phishing','ransomware','trojan','malwarec2'}):
            verdict='malicious'
        elif names.intersection({'suspicious','spam','scanner','exploit','bruteforce','zombie','suspiciousip'}):
            verdict='suspicious'
        elif names=={'whitelist'}:
            verdict='clean'
        intel=report.get('intelligences',{})
        if isinstance(intel,dict):
            matched=[row for group in intel.values() if isinstance(group,list) for row in group
                     if isinstance(row,dict) and isinstance(row.get('intel_types'),list)
                     and any(t in tags for t in row['intel_types'])]
            if matched and all(row.get('expired') is True for row in matched):
                verdict='unknown'
            confidence=max((row['confidence'] for row in matched if row.get('expired') is False
                            and type(row.get('confidence')) is int and 0<=row['confidence']<=100), default=None)
    return {'indicator':target,'indicator_type':kind,'source':'微步在线 X 情报','origin':'threatbook',
            'verdict':verdict,'confidence':confidence,'first_seen':None,'last_seen':now,'expires_at':now+ttl,
            'tags':[tag[:80] for tag in tags if isinstance(tag,str) and tag.strip() and key not in tag][:15],
            'evidence_refs':['v3/'+route],'asset_importance':'unknown'}


def fuse(rows,now,decisions=()):
    """One vote per provenance. Newest records supersede older ones, including on expiry."""
    seen,active,dead,duplicates=set(),[],0,0
    for r in sorted(rows,key=lambda v:(v['last_seen'],v['captured'],v['seq']),reverse=True):
        if r['origin'] in seen:
            duplicates+=1
            continue
        seen.add(r['origin'])
        if r['expires_at']<=now:
            dead+=1
            continue
        active.append(r)
    active.sort(key=lambda r:(-r['priority'],-r['last_seen']))
    counts={k:sum(r['verdict']==k for r in active) for k in VERDICTS}
    risky=counts['malicious']+counts['suspicious']
    incident='incident' in decisions
    exception=any(d in ('authorized','false_positive') for d in decisions)
    conflicts=[]
    if risky and counts['clean']:
        conflicts.append('有效来源同时存在风险与正常标记。')
    if exception and (risky or incident):
        conflicts.append('存在历史授权或误报判断，请复核适用范围和有效期。')
    if incident and counts['clean']:
        conflicts.append('历史确认事件与正常标记不一致。')
    if conflicts:
        verdict='conflict'
    elif counts['malicious']:
        verdict='malicious'
    elif counts['suspicious'] or incident:
        verdict='suspicious'
    elif counts['clean']:
        verdict='clean'
    else:
        verdict='unknown'
    important=any(r['asset_importance'] in ('critical','high') for r in active)
    strong=any(r['verdict']=='malicious' and (r['confidence'] or 0)>=75 for r in active)
    priority='high' if incident or strong or risky>=2 or (risky and important) else (
        'review' if risky or conflicts else 'normal')
    return {'verdict':verdict,'priority':priority,'active':active,'counts':counts,'expired':dead,
            'duplicates':duplicates,'conflicts':conflicts,'important':important,'as_of':now}
