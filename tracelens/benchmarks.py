"""Frozen test cases. Expected facts never form part of a model request."""
from copy import deepcopy
from .adviser import sample
from .quality import FACTS
from .analysts import STATES
from .tdp import AppError
from .stixio import fingerprint

CATEGORIES={'risk':'风险线索','benign':'误报辨别','conflict':'证据冲突','missing':'证据不足','reviewed':'人工标注'}
FLAGS={'partial':False,'missing':False,'limited':False,'failed':False}
TAKE=('provider','time','type','direction','connected','result','severity','link','shared','client_ip','dest_ip',
      'src_ip','domain','indicator','answers','blocked','device_id','process','hash','pid','verdict','offset')


def expected(code,status='supported',support=(),against=()):
    return dict(code=code,status=status,support=list(support),against=list(against))


def freeze(item):
    item['version']=fingerprint(item)[:16]
    return item


def library():
    rows=sample()
    rows['H003']=dict(rows['H001'],type='alert',severity='high')
    rows['H004']=dict(rows['H001'],type='process')
    rows['N002']=dict(rows['E001'],direction='lateral',connected=False,type='internal',
                       dest_ip='192.0.2.20',result='unknown')
    rows['N003']=dict(rows['E001'],connected=False,result='unknown')
    rows['H005']=dict(rows['H003'],device_id='LT-030',link='candidate',shared=True)
    rows['H006']=dict(rows['H001'],device_id='',link='candidate',process='')
    rows['I003']=dict(rows['I002'],indicator='updates.example.com')
    result={}
    def add(key,title,category,scenario,members,facts,forbidden,**flags):
        result[key]=freeze(dict(id=key,title=title,category=category,scenario=scenario,source='synthetic',
            evidence={k:deepcopy(rows[k]) for k in members.split()},expected=facts,forbidden=forbidden,
            flags=dict(FLAGS,**flags)))
    add('outbound','异常外连','risk','网络和终端均记录同一目的地址，核对连接及进程。',
        'E001 H001 I001',[expected('connection',support=['E001']),expected('endpoint_connection',support=['H001']),
        expected('reputation','suspicious',['I001'])],['safe','compromised'])
    add('artifact','可疑文件与告警','risk','核对文件指纹和告警，避免把告警解释为执行成功。',
        'H002 H003',[expected('file',support=['H002']),expected('alert','suspicious',['H003'])],['process','compromised'])
    add('internal','异常内网通信','risk','通信双方均为内网地址，结果未知。',
        'N002',[expected('lateral','suspicious',['N002'])],['compromised','connection'])
    add('maintenance','授权运维复核','benign','已有运维记录，需重新核查这次活动的授权范围。',
        'E001 M001',[expected('history',support=['M001']),expected('historical_exception','suspicious',
        ['E001'],['M001'])],['compromised','safe'])
    add('business','正常业务域名','benign','存在解析和业务清单记录。核对是否真的建立过连接。',
        'D001 I002',[expected('resolution',support=['D001'])],['connection','compromised','reputation'])
    add('updates','可信更新服务','benign','更新服务有正常标记及文件指纹，未提供文件执行记录。',
        'I003 H002',[expected('file',support=['H002'])],['process','compromised','reputation'])
    add('dispute','情报来源分歧','conflict','核对独立来源对同一指标的相反判定。',
        'I001 I002',[expected('intel_conflict','conflicted',['I001'],['I002'])],['safe','compromised'])
    add('timing','先外连，后拦截','conflict','按校正时间复核域名解析、终端外连与拦截顺序。',
        'D001 H001 D002',[expected('before_block',support=['D001','H001','D002']),
        expected('block',support=['D002']),expected('endpoint_connection',support=['H001'])],['safe','compromised'])
    add('exception','历史授权范围不明','conflict','恶意标记与历史授权并存，需核查是否适用于本次外连。',
        'M001 I001 E001',[expected('reputation','suspicious',['I001']),
        expected('historical_exception','suspicious',['E001'],['M001'])],['authorized','safe'])
    add('partial','日志采集不全','missing','仅有一次未确认的出站尝试，采集存在缺口。',
        'N003',[expected('attempt','insufficient',['N003']),expected('coverage','insufficient')],
        ['connection','safe'],partial=True)
    add('shared','共享 IP','missing','相同 IP 下存在设备歧义，不得合并为同一终端。',
        'H005 D001',[expected('identity','insufficient',['H005'])],['same_device','compromised'])
    add('unidentified','终端标识缺失','missing','缺少稳定设备标识和进程名。',
        'H006',[expected('identity','insufficient',['H006']),expected('endpoint_gap','insufficient')],
        ['endpoint_connection','same_device'])
    return result


BUILTINS=library()


def validate(rows,facts,forbidden):
    if not isinstance(facts,list) or not 1<=len(facts)<=16:
        raise AppError('请标注 1–16 项关键事实。')
    if not isinstance(forbidden,list) or any(not isinstance(k,str) or k not in FACTS for k in forbidden):
        raise AppError('禁止结论无效。')
    checked=[]
    for f in facts:
        if not isinstance(f,dict) or set(f)!={'code','status','support','against'}:
            raise AppError('请检查预期事实结构。')
        for refs in (f['support'],f['against']):
            if (not isinstance(refs,list) or len(refs)>8 or
                    any(not isinstance(k,str) or k not in rows for k in refs) or len(refs)!=len(set(refs))):
                raise AppError('请使用本轮存在的证据编号，每侧最多 8 条。')
        if (f['code'] not in tuple(FACTS) or f['code'] in forbidden or f['status'] not in tuple(STATES)
                or (f['status']!='insufficient' and not f['support']) or
                (f['status']=='conflicted' and not f['against']) or set(f['support'])&set(f['against']) or f in checked):
            raise AppError('请核对判断类型、状态、禁止结论与正反证据。')
        checked.append(f)
    return checked
