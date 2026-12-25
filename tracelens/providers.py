"""Read-only reputation reports. No file/URL submission or destinations from tool arguments."""
import urllib.parse

from .indicators import TYPES, local_record, public_indicator, threatbook
from .tdp import AppError, request_json

VT = 'virustotal'
ABUSE = 'abuseipdb'
ENTERPRISE = 'enterprise'
PROVIDERS = {'threatbook':'微步在线 X 情报', VT:'VirusTotal', ABUSE:'AbuseIPDB', ENTERPRISE:'企业情报网关'}
FEEDS = {'onedns':'OneDNS', 'onesec':'OneSEC', 'edr':'通用 EDR'}
HOSTS = {'threatbook':'api.threatbook.cn', VT:'www.virustotal.com', ABUSE:'api.abuseipdb.com'}


def count(value):
    if type(value) is not int or not 0 <= value < 10**9:
        raise AppError('信誉报告缺少有效统计字段。',502)
    return value


def vt_report(target,kind,token,timeout):
    path,expected = {'ip':('ip_addresses','ip_address'),'domain':('domains','domain')}.get(kind,('files','file'))
    url = 'https://www.virustotal.com/api/v3/' + path + '/' + urllib.parse.quote(target,safe='')
    result = request_json(url,None,headers={'x-apikey':token},timeout=timeout)
    try:
        obj = result['data']
        attrs = obj['attributes']
        identity = attrs.get(kind) if kind in TYPES.values() else None
        if obj['type']!=expected or (identity or obj['id']).lower()!=target:
            raise ValueError()
        stats = attrs['last_analysis_stats']
        malicious,suspicious = count(stats['malicious']),count(stats['suspicious'])
        harmless,undetected = count(stats['harmless']),count(stats['undetected'])
    except (KeyError,AttributeError,TypeError,ValueError):
        raise AppError('VirusTotal 未返回对应指标的已有报告。',502) from None
    verdict='malicious' if malicious>=2 else 'suspicious' if malicious or suspicious else 'unknown'
    native={'malicious':malicious,'suspicious':suspicious,'harmless':harmless,'undetected':undetected}
    return verdict,native,attrs.get('last_analysis_date')


def abuse_report(target,token,timeout):
    query = urllib.parse.urlencode({'ipAddress':target,'maxAgeInDays':30})
    result = request_json('https://api.abuseipdb.com/api/v2/check?'+query,None,
                          headers={'Key':token,'Accept':'application/json'},timeout=timeout)
    try:
        data=result['data']
        if data['ipAddress'].lower()!=target:
            raise ValueError()
        score,reports=count(data['abuseConfidenceScore']),count(data['totalReports'])
        if score>100:
            raise ValueError()
    except (KeyError,AttributeError,TypeError,ValueError):
        raise AppError('AbuseIPDB 未返回对应 IP 的举报统计。',502) from None
    verdict='malicious' if score>=75 else 'suspicious' if score else 'unknown'
    return verdict,{'abuse_score':score,'reports':reports,'days':30},None


def lookup(item,target,kind,timeout,now):
    key=item['id']
    ttl=item['prefs']['ttl']
    token=item['auth']['apikey']
    if not public_indicator(target,kind):
        raise AppError('仅允许查询已确认的公开指标。',403)
    if key=='threatbook':
        return threatbook(target,kind,token,timeout,now,ttl)
    if key==ENTERPRISE:
        response=request_json(item['destination'],{'indicator':target,'indicator_type':kind},
                              headers={'Authorization':'Bearer '+token},timeout=timeout)
        row=local_record(response,now)
        if token in row['origin']:
            raise AppError('企业情报来源字段疑似包含凭据。',502)
        if row['indicator']!=target:
            raise AppError('企业情报返回的指标不一致。',502)
        row['expires_at']=min(row['expires_at'],now+ttl)
        row.update(source=PROVIDERS[key],tags=[],evidence_refs=['enterprise/report'])
        return row
    if key==VT:
        verdict,stats,observed=vt_report(target,kind,token,timeout)
    elif key==ABUSE and kind=='ip':
        verdict,stats,observed=abuse_report(target,token,timeout)
    else:
        raise AppError('所选渠道不支持该指标类型。')
    seen=observed if type(observed) is int and 0<observed<=now else now
    return {'indicator':target,'indicator_type':kind,'source':PROVIDERS[key],'origin':key,
            'verdict':verdict,'confidence':None,'native':stats,'first_seen':None,'last_seen':seen,
            'expires_at':now+ttl,'tags':[],'evidence_refs':[key+'/report'],'asset_importance':'unknown'}
