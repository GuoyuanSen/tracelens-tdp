"""Per-account Chat Completions connections and atomic, content-free request accounting."""
import hashlib
import json
import os
import re
import time
import uuid
from urllib.parse import urlsplit

from .tdp import AppError, validate_url

PRESETS=('openai','deepseek','qwen','ollama','vllm','custom')
PARAMS={'temperature':None,'max_tokens':None,'timeout':60,'retries':0,'quota':200,
        'token_field':'max_tokens'}


def day():
    return (int(time.time())+28800)//86400


def string(value,size,empty=False):
    if not isinstance(value,str) or len(value)>size or not value.isprintable() or (not empty and not value.strip()):
        raise AppError('请检查名称、模型或配置字段的长度和格式。')
    return value.strip()


def number(value,lo,hi):
    if type(value) is not int or not lo<=value<=hi:
        raise AppError('数值超出允许范围 %d–%d。'%(lo,hi))
    return value


def address(raw,managed):
    try:
        value=string(raw,1024).rstrip('/')
        parsed=urlsplit(value)
        if (not value.isascii() or re.search(r'[\s\\@?#]',value) or '/..' in value or not parsed.hostname or
                value.endswith('/chat/completions') or parsed.port==0):
            raise ValueError()
        if not managed and parsed.scheme=='http' and parsed.hostname in ('127.0.0.1','::1','localhost'):
            return value
        return validate_url(value)
    except (ValueError,AppError):
        raise AppError('请填写 HTTPS 基础地址，不含凭据、查询串或 /chat/completions。Local 允许回环 HTTP。') from None


def limits(body):
    p={**PARAMS,**{k:v for k,v in body.items() if k in PARAMS}}
    for k,low,high in [('timeout',2,60),('retries',0,1),('quota',1,100000)]:
        number(p[k],low,high)
    if p['max_tokens'] is not None:
        number(p['max_tokens'],16,65536)
    if p['token_field'] not in ('max_tokens','max_completion_tokens'):
        raise AppError('输出上限参数无效。')
    t=p['temperature']
    if t is not None and (type(t) not in (int,float) or not 0<=t<=2):
        raise AppError('Temperature 应为 0–2 或留空。')
    return p


class Models:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        self.managed=self.store.managed is not None
        self.allowed=set()
        self.internal=set()
        if self.managed:
            try:
                for env,roots in [('TEAM_AI_URLS',self.allowed),('TEAM_AI_INTERNAL_URLS',self.internal)]:
                    values=json.loads(os.getenv(env) or '[]')
                    if not isinstance(values,list):
                        raise ValueError()
                    roots.update(address(v,True) for v in values)
                base=self.store.managed.get('ai_url')
                if base:
                    self.allowed.add(address(base,True))
                self.internal.intersection_update(self.allowed)
            except (ValueError,AppError):
                raise AppError('请检查管理员模型 HTTPS 地址列表。') from None
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS agent_models(id TEXT PRIMARY KEY, rev INTEGER,doc TEXT,credential TEXT);
                CREATE TABLE IF NOT EXISTS model_calls(seq INTEGER PRIMARY KEY,model TEXT,rev TEXT,role TEXT,
                    at INTEGER,day INTEGER,status TEXT,ms INTEGER,input_tokens INTEGER,output_tokens INTEGER,total INTEGER);
                CREATE INDEX IF NOT EXISTS model_usage_by_day ON model_calls(model,day,seq);
            """)

    def _legacy(self):
        cfg=self.store.base_config()
        url=cfg.get('ai_url','')
        name=cfg.get('ai_model','')
        key=cfg.get('ai_key','')
        rev=hashlib.sha256(json.dumps([url,name]).encode()).hexdigest()[:12]
        return dict(PARAMS,id='default',name='默认模型',model=name,url=url,preset='custom',rev=rev,
                    enabled=bool(url and name),internal=url in self.internal,has_key=bool(key)),key

    def rows(self):
        model,token=self._legacy()
        entries={'default':(model,token)}
        with self.store.connect() as db:
            for key,rev,doc,secret in db.execute('SELECT * FROM agent_models ORDER BY rowid'):
                data=json.loads(doc)
                entries[key]=(dict(data,id=key,rev=rev,has_key=bool(secret)),secret)
        for item,_ in entries.values():
            if self.managed:
                item['internal']=item['url'] in self.internal
            item['permitted']=not self.managed or item['url'] in self.allowed
        return entries

    def public(self):
        return {key:p for key,(p,_) in self.rows().items()}

    def save(self,body):
        fields={'id','rev','name','model','preset','url','enabled','internal','secret','clear_key',*PARAMS}
        if set(body)-fields:
            raise AppError('包含未知模型设置。')
        key=body.get('id')
        if key is not None and (not isinstance(key,str) or not re.fullmatch('[a-f0-9]{32}',key)):
            raise AppError('默认模型由连接设置维护。')
        url=address(body.get('url'),self.managed)
        if self.managed and url not in self.allowed:
            raise AppError('管理员未允许该模型接收方。',403)
        if body.get('preset','custom') not in PRESETS or any(type(body.get(k,False)) is not bool
                                      for k in ('internal','enabled','clear_key')):
            raise AppError('服务类型或开关无效。')
        item=dict(limits(body),name=string(body.get('name'),48),model=string(body.get('model'),150),
                  url=url,preset=body.get('preset','custom'),enabled=body.get('enabled',True),
                  internal=url in self.internal if self.managed else body.get('internal',False))
        secret=body.get('secret','')
        if not isinstance(secret,str) or not re.fullmatch('[!-~]{0,2048}',secret):
            raise AppError('API Key 格式错误。')
        if secret and body.get('clear_key'):
            raise AppError('清除密钥时请留空。')
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            old=db.execute('SELECT rev,doc,credential FROM agent_models WHERE id=?',(key,)).fetchone()
            if key and (not old or body.get('rev')!=old[0]):
                raise AppError('模型配置已更新，请刷新。',409)
            if old and not secret and not body.get('clear_key'):
                if json.loads(old[1])['url']!=url:
                    raise AppError('更换接收地址需重新输入密钥或明确选择无密钥。',409)
                secret=old[2]
            if not key and db.execute('SELECT count(*) FROM agent_models').fetchone()[0]>=50:
                raise AppError('每个工作区最多 50 个专用模型。')
            key=key or uuid.uuid4().hex
            rev=old[0]+1 if old else 1
            db.execute('INSERT OR REPLACE INTO agent_models VALUES (?,?,?,?)',
                       (key,rev,json.dumps(item),secret))
        return {'id':key,'rev':rev}

    def resolve(self,key,private=False):
        if key=='local':
            raise AppError('该角色仅运行本地规则。',403)
        item,secret=self.rows().get(key,(None,None))
        if not item or not item['enabled'] or not item['permitted'] or (private and not item['internal']):
            raise AppError('模型未配置、已停用或不符合团队的内网限制。',403)
        address(item['url'],self.managed)
        return item,secret

    def classic(self,generate,config,analysis,history):
        model,_=self.resolve('default')
        if config.get('ai_url')!=model['url'] or config.get('ai_model')!=model['model']:
            raise AppError('默认模型已变更，请重新预览。',409)
        seq=self.reserve(model,'case')
        started=time.monotonic()
        result=None
        try:
            result=generate(config,analysis,history)
            return result
        finally:
            self.finish(seq,result is not None,int((time.monotonic()-started)*1000),result)

    def usage(self):
        with self.store.connect() as db:
            rows=db.execute("""SELECT model,count(*),sum(status='ok'),sum(status='error'),
                 round(avg(ms)),sum(input_tokens),sum(output_tokens),sum(total),count(total)
                 FROM model_calls WHERE day=? GROUP BY model""",(day(),)).fetchall()
            last=db.execute("""SELECT model,status,at FROM model_calls WHERE seq IN
                 (SELECT max(seq) FROM model_calls GROUP BY model)""").fetchall()
        recent={key:{'last_status':status,'last_at':at} for key,status,at in last}
        counts={r[0]:r[1:] for r in rows}
        return {k:{**recent.get(k,{}),**dict(zip(('calls','ok','failed','avg_ms','input','output','tokens','reported'),
                 counts.get(k,(0,0,0,None,None,None,None,0))))} for k in self.public()}

    def reserve(self,model,role):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            today=day()
            n=db.execute('SELECT count(*) FROM model_calls WHERE model=? AND day=?',(model['id'],today)).fetchone()[0]
            if n>=model['quota']:
                raise AppError('该模型今日调用额度已用完。',429)
            return db.execute("""INSERT INTO model_calls(model,rev,role,at,day,status)
                    VALUES (?,?,?,?,?,'pending')""",(model['id'],str(model['rev']),role,int(time.time()),today)).lastrowid

    def finish(self,seq,ok,ms,reply):
        usage=reply.get('usage') if isinstance(reply,dict) else None
        def tokens(key):
            n=usage.get(key) if isinstance(usage,dict) else None
            return n if type(n) is int and 0<=n<=10**9 else None
        i,o,total=tokens('prompt_tokens'),tokens('completion_tokens'),tokens('total_tokens')
        if total is None and None not in (i,o):
            total=i+o
        with self.store.connect() as db:
            db.execute("""UPDATE model_calls SET status=?,ms=?,input_tokens=?,output_tokens=?,total=? WHERE seq=?""",
                       ('ok' if ok else 'error',ms,i,o,total,seq))
            db.execute('DELETE FROM model_calls WHERE day<?',(day()-90,))
        return {'ms':ms,'input':i,'output':o,'tokens':total}
