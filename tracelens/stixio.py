"""Small, explicit STIX 2.1 profile. Patterns are data, never evaluated."""
from datetime import datetime, timezone
import hashlib
import json
import re
import uuid

from .indicators import normalize
from .tdp import AppError

TLP = {name:'marking-definition--'+key for name,key in (
    ('WHITE','613f2e26-407d-48c7-9eca-b8e91df99dc9'),
    ('GREEN','34098fce-860f-48ae-8e50-ebd3cc5e41da'),
    ('AMBER','f88d31f6-486f-44da-b317-01333bde0b82'),
    ('RED','5e57c739-391a-4eb3-b6be-7d15ca92d5ed'))}
MARKS = {key:name for name,key in TLP.items()}
HASHES = {'MD5':'md5','SHA-1':'sha1','SHA-256':'sha256'}
SCO = ('ipv4-addr','ipv6-addr','domain-name','file')
PROFILE = (*SCO,'indicator','relationship')
NAMESPACE = uuid.UUID('00abedb4-aa42-466c-9c01-fed23315a9b7')
PATTERN = re.compile(r"\[\s*(?:(domain-name|ipv4-addr|ipv6-addr):value|file:hashes\.(?:'(MD5|SHA-1|SHA-256)'|(MD5)))\s*=\s*'([^'\\]{1,254})'\s*\]")


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(',',':'),ensure_ascii=False,allow_nan=False)


def fingerprint(data):
    return hashlib.sha256(canonical(data).encode()).hexdigest()


def utc(t):
    return datetime.fromtimestamp(t,timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')


def micros(value):
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z',value):
        raise AppError('时间应为带 Z 的 UTC 时间，最多 6 位小数。')
    try:
        main,_,digits=value[:-1].partition('.')
        dt=datetime.fromisoformat(main).replace(tzinfo=timezone.utc)
        return int(dt.timestamp())*1000000+int(digits.ljust(6,'0'))
    except (ValueError,OSError,OverflowError):
        raise AppError('无效 UTC 时间。') from None


def identifier(value,kind=None):
    if not isinstance(value,str) or not re.fullmatch(r'[a-z][a-z0-9-]{1,60}--[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}',value):
        raise AppError('STIX ID 无效。')
    if kind and not value.startswith(kind+'--'):
        raise AppError('对象类型与 ID 不一致。')
    return value


def typed(value,kind):
    v,k=normalize(value)
    expected={'ip':'ipv6-addr' if ':' in v else 'ipv4-addr','domain':'domain-name'}.get(k,k)
    if expected!=kind:
        raise AppError('指标类型不匹配。')
    return v


def marking(o):
    refs=o.get('object_marking_refs',[])
    if not isinstance(refs,list) or any(not isinstance(r,str) for r in refs):
        raise AppError('标记引用格式错误。')
    if o.get('granular_markings') or any(r not in MARKS for r in refs):
        return 'RESTRICTED'
    return max((MARKS[r] for r in refs),key=list(TLP).index,default='NONE')


def parse_object(o):
    if not isinstance(o,dict) or not isinstance(o.get('type'),str):
        raise AppError('对象结构错误。')
    kind=o['type']
    if kind not in PROFILE:
        return None
    if o.get('spec_version')!='2.1':
        raise AppError('只接收 STIX 2.1。')
    oid=identifier(o.get('id'),kind)
    row={'id':oid,'type':kind,'tlp':marking(o),'revoked':o.get('revoked',False),
         'version':0,'values':[],'links':[],'verdict':'unknown','confidence':o.get('confidence')}
    if type(row['revoked']) is not bool or (row['confidence'] is not None and
           (type(row['confidence']) is not int or not 0<=row['confidence']<=100)):
        raise AppError('撤销或可信度字段无效。')
    if kind not in SCO:
        row['version']=micros(o.get('modified'))
        if micros(o.get('created'))>row['version']:
            raise AppError('版本时间早于创建时间。')
        if row['revoked']:
            return row
    elif 'revoked' in o:
        raise AppError('可观测对象不支持 revoked。')
    if kind=='relationship':
        relation=o.get('relationship_type')
        if relation not in ('related-to','resolves-to','based-on','indicates','derived-from'):
            row['unsupported']=True
        else:
            row['links']=[[identifier(o.get('source_ref')),relation,identifier(o.get('target_ref'))]]
    elif kind=='indicator':
        row['start']=micros(o.get('valid_from'))
        row['end']=micros(o['valid_until']) if 'valid_until' in o else 253402300799000000
        if row['start']>=row['end']:
            raise AppError('有效期顺序错误。')
        pattern=o.get('pattern')
        match=PATTERN.fullmatch(pattern.strip()) if isinstance(pattern,str) and len(pattern)<512 else None
        if not match or o.get('pattern_type')!='stix' or o.get('pattern_version','2.1')!='2.1':
            row['unsupported']=True
        else:
            key,h,md5,value=match.groups()
            row['values']=[typed(value,key or HASHES[h or md5])]
            tags=o.get('indicator_types',[])
            if not isinstance(tags,list) or not all(isinstance(t,str) for t in tags):
                raise AppError('indicator_types 必须为字符串数组。')
            row['verdict']='malicious' if 'malicious-activity' in tags else (
                'suspicious' if 'anomalous-activity' in tags else 'unknown')
    elif kind=='file':
        hashes=o.get('hashes',{})
        if not isinstance(hashes,dict):
            raise AppError('文件指纹格式错误。')
        row['values']=[typed(hashes[k],v) for k,v in HASHES.items() if k in hashes]
        if not row['values']:
            row['unsupported']=True
    else:
        row['values']=[typed(o.get('value'),kind)]
        if kind=='domain-name':
            refs=o.get('resolves_to_refs',[])
            if not isinstance(refs,list) or len(refs)>64:
                raise AppError('域名引用必须是最多 64 个对象 ID 的列表。')
            row['links']=[[oid,'resolves-to',identifier(r)] for r in refs]
    return row


def active(row,now):
    return not (row['revoked'] or row.get('unsupported')) and (
        row.get('start',0)<=now*1000000<row.get('end',253402300799000000))


def read_bundle(text):
    try:
        if not isinstance(text,str) or len(text.encode())>524288:
            raise AppError('单次文件上限 512 KiB。')
        def unique(pairs):
            data=dict(pairs)
            if len(data)!=len(pairs):
                raise ValueError()
            return data
        bundle=json.loads(text.lstrip('\ufeff'),object_pairs_hook=unique)
        if not isinstance(bundle,dict) or bundle.get('type')!='bundle' or not isinstance(bundle.get('objects'),list):
            raise AppError('请选择 STIX 2.1 Bundle。')
        identifier(bundle.get('id'),'bundle')
        if not 1<=len(bundle['objects'])<=1000:
            raise AppError('每个 Bundle 应包含 1–1000 个对象。')
        return bundle['objects']
    except (ValueError,RecursionError,UnicodeError):
        raise AppError('JSON 格式错误或存在重复键名。') from None


def observable(value):
    value,kind=normalize(value)
    if kind in HASHES.values():
        key=next(k for k,v in HASHES.items() if v==kind)
        return 'file',{'hashes':{key:value}},"file:hashes.'%s'" % key
    ty='domain-name' if kind=='domain' else 'ipv6-addr' if ':' in value else 'ipv4-addr'
    return ty,{'value':value},ty+':value'


def export_bundle(values,verdicts,pairs,level,at,expires=None):
    """Build a fresh disclosure from allowlisted fields only. No provider payloads."""
    if level not in TLP:
        raise AppError('请选择共享级别。')
    objects=[]
    date=utc(at)
    marking={'object_marking_refs':[TLP[level]],'spec_version':'2.1'}
    ids={}
    for value in sorted(values):
        ty,attrs,path=observable(value)
        oid=ty+'--'+str(uuid.uuid5(NAMESPACE,canonical(attrs)))
        ids[value]=oid
        objects.append(dict(type=ty,id=oid,**attrs,**marking))
        tag={'malicious':'malicious-activity','suspicious':'anomalous-activity'}.get(verdicts.get(value))
        if tag:
            objects.append(dict(type='indicator',id='indicator--'+str(uuid.uuid4()),created=date,modified=date,
                                pattern_type='stix',pattern="[%s = '%s']"%(path,value),valid_from=date,
                                indicator_types=[tag],**marking))
            until=(expires or {}).get(value)
            if until and at<until<253402300799:
                objects[-1]['valid_until']=utc(until)
    for a,rel,b in sorted(pairs):
        if a in ids and b in ids and a!=b:
            objects.append(dict(type='relationship',id='relationship--'+str(uuid.uuid4()),
                                created=date,modified=date,source_ref=ids[a],target_ref=ids[b],
                                relationship_type=rel,**marking))
    return {'type':'bundle','id':'bundle--'+str(uuid.uuid4()),'objects':objects}
