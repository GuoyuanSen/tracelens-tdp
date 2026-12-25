"""Per-workspace TDP profiles and bounded, auditable outbound calls."""
import json
import os
import re
import time
import uuid
from datetime import datetime, timedelta, timezone

from .tdp import AppError, TDPClient, validate_url
from .providers import ABUSE, ENTERPRISE, FEEDS, HOSTS, PROVIDERS, VT

DEFAULT = 'primary'
CLOUD = 'threatbook'
LOCAL = 'local'
DEFAULTS = {'priority': 50, 'timeout': 15, 'retries': 0, 'quota': 500, 'ttl': 3600}
LIMITS = {'priority': (1,100), 'timeout': (2,30), 'retries': (0,1), 'quota': (1,100000), 'ttl': (60,86400)}
TDP_FIELDS = ('tdp_url', 'tdp_key', 'tdp_secret')


def options(data, previous):
    result = {**DEFAULTS, **previous}
    for field, (low, high) in LIMITS.items():
        value = data.get(field, result[field])
        if type(value) is not int or not low <= value <= high:
            raise AppError('优先级、超时、重试、每日额度或缓存时间超出允许范围。')
        result[field] = value
    return result


def today():
    return datetime.now(timezone(timedelta(hours=8))).date().isoformat()


def endpoint(value):
    url = validate_url(value, origin_only=True)
    if re.search(r'[\s\\]',url) or not url.isascii():
        raise AppError('请输入标准 HTTPS 根地址。')
    return url


class Sources:
    def __init__(self, storage, allowed=(), cloud_allowed=False):
        self.storage = storage
        self.allowed = {endpoint(x) for x in allowed}
        self.managed = storage.managed is not None
        self.cloud_allowed = not self.managed or cloud_allowed
        self.permitted = {CLOUD:self.cloud_allowed,
                          VT:not self.managed or os.getenv('TEAM_VIRUSTOTAL_ENABLED')=='1',
                          ABUSE:not self.managed or os.getenv('TEAM_ABUSEIPDB_ENABLED')=='1'}
        self.feeds = {}
        try:
            config = json.loads(os.getenv('TRACELENS_FEEDS') or '{}')
            for key,item in config.items():
                if key not in (*FEEDS,ENTERPRISE):
                    raise ValueError()
                url = validate_url(item['url'])
                if re.search(r'[\s\\]',url) or not url.isascii():
                    raise ValueError()
                self.feeds[key] = {'url':url,'scope':endpoint(item['tdp'])}
        except (AttributeError,ValueError,KeyError,TypeError,AppError):
            raise AppError('请检查管理员设置的 TRACELENS_FEEDS 地址映射。') from None
        with storage.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS connector (
                    id TEXT PRIMARY KEY, name TEXT NOT NULL, url TEXT UNIQUE,
                    enabled INTEGER NOT NULL, prefs TEXT NOT NULL, auth TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS connector_state (id INTEGER PRIMARY KEY, active TEXT NOT NULL);
                INSERT OR IGNORE INTO connector_state VALUES (1,'primary');
                CREATE TABLE IF NOT EXISTS connector_flags (id INTEGER PRIMARY KEY, offline INTEGER NOT NULL);
                INSERT OR IGNORE INTO connector_flags VALUES (1,0);
                CREATE TABLE IF NOT EXISTS connector_log (
                    id INTEGER PRIMARY KEY, connector TEXT NOT NULL, day TEXT, at INTEGER,
                    action TEXT, status TEXT, ms INTEGER);
                CREATE INDEX IF NOT EXISTS source_usage ON connector_log(connector,day);
            """)

    def profiles(self, db=None):
        if db is None:
            with self.storage.connect() as conn:
                return self.profiles(conn)
        records = {}
        primary = self.storage.base_config()
        base = primary.get('tdp_url','').rstrip('/')
        for key,name,url,enabled,prefs,auth in db.execute('SELECT * FROM connector ORDER BY rowid'):
            if key not in (DEFAULT, LOCAL, *PROVIDERS, *FEEDS) and self.managed and url not in self.allowed:
                enabled = False
            if not self.permitted.get(key, True):
                enabled = False
            records[key] = {'id':key,'name':name,'url':url,'enabled':bool(enabled),
                            'prefs':json.loads(prefs),'auth':json.loads(auth)}
        for key,name in [(DEFAULT,'默认 TDP'),(LOCAL,'本地情报库'),*PROVIDERS.items(),*FEEDS.items()]:
            records.setdefault(key, {'id':key,'name':name,'url':None,'enabled':key in (DEFAULT,LOCAL),
                            'prefs':dict(DEFAULTS, timeout=30) if key==DEFAULT else dict(DEFAULTS),
                            'auth':{}})
        records[DEFAULT].update(url=base, auth={k:primary.get(k,'') for k in TDP_FIELDS[1:]})
        active = db.execute('SELECT active FROM connector_state WHERE id=1').fetchone()[0]
        for key, item in records.items():
            item['kind'] = key if key in (LOCAL,*PROVIDERS,*FEEDS) else 'tdp'
            item['permitted']=self.permitted.get(key,True)
            item['destination']=HOSTS.get(key)
            if key in (*FEEDS,ENTERPRISE):
                binding=self.feeds.get(key)
                item['permitted']=bool(binding and binding['scope']==records[active]['url'] and records[active]['enabled'])
                item['destination']=binding['url'] if item['permitted'] else None
                if not item['permitted'] or item['auth'].get('binding')!=binding:
                    item.update(auth={},enabled=False)
            item['selected'] = key==active
            item['ready'] = (key==LOCAL or (bool(item['auth'].get('apikey')) if key in (*PROVIDERS,*FEEDS) else
                             bool(item['url'] and all(item['auth'].get(k) for k in TDP_FIELDS[1:]))))
            if item['kind']=='tdp' and key!=DEFAULT and base and item['url'].lower()==base.lower():
                item['enabled'] = False
        return records

    def offline(self):
        with self.storage.connect() as db:
            return bool(db.execute('SELECT offline FROM connector_flags WHERE id=1').fetchone()[0])

    def mode(self, value):
        if type(value) is not bool:
            raise AppError('离线模式参数无效。')
        with self.storage.connect() as db:
            db.execute('UPDATE connector_flags SET offline=? WHERE id=1',(value,))
        return self.storage.public_config()

    def effective(self, base):
        profiles = self.profiles()
        item = next(entry for entry in profiles.values() if entry['selected'])
        if item['id']==DEFAULT and item['enabled']:
            return base
        # Never silently fall back to a different platform after an administrator disables an instance.
        result = dict(base,tdp_url=item['url'] or '',tdp_key='',tdp_secret='')
        if item['enabled']:
            result.update(item['auth'])
        return result

    def selected(self):
        return next(p for p in self.profiles().values() if p['selected'])

    def public(self):
        with self.storage.connect() as db:
            entries = []
            for key, item in self.profiles(db).items():
                safe = {k:v for k,v in item.items() if k!='auth'}
                safe['used'] = db.execute('SELECT count(*) FROM connector_log WHERE connector=? AND day=?',
                                         (key,today())).fetchone()[0]
                row = db.execute('SELECT at,status,ms FROM connector_log WHERE connector=? ORDER BY id DESC LIMIT 1',
                                 (key,)).fetchone()
                safe['last'] = dict(zip(('at','status','ms'),row)) if row else None
                entries.append(safe)
            logs = [dict(zip(('id','at','action','status','ms'),row)) for row in db.execute(
                'SELECT connector,at,action,status,ms FROM connector_log ORDER BY id DESC LIMIT 30')]
        return {'offline':self.offline(), 'items':sorted(entries,key=lambda x:-x['prefs']['priority']),'logs':logs,
                'managed':self.managed,'allowed':sorted(self.allowed),'cloud_allowed':self.cloud_allowed}

    def get(self, key, require=True):
        item = self.profiles().get(key) if isinstance(key,str) else None
        if not item:
            raise AppError('数据源不存在。',404)
        if require and not (item['enabled'] and item['ready']):
            raise AppError('请先配置并启用数据源。',409)
        return item

    def save(self, body):
        key = body.get('id') or uuid.uuid4().hex
        if not isinstance(key,str) or not isinstance(body.get('name'),str) or not 1<=len(body['name'].strip())<=60:
            raise AppError('请填写 1–60 字的数据源名称。')
        name = body['name'].strip()
        if not name.isprintable():
            raise AppError('数据源名称不能包含控制符。')
        with self.storage.lock, self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            profiles = self.profiles(db)
            previous=profiles.get(key,{})
            if body.get('id') and not previous:
                raise AppError('数据源不存在。',404)
            prefs = options(body,previous.get('prefs',{}))
            enabled = body.get('enabled',True)
            if type(enabled) is not bool:
                raise AppError('启用状态无效。')
            if not enabled and previous.get('selected') and key!=DEFAULT:
                raise AppError('请先切换至其他 TDP 再停用当前实例。')
            url,auth=None,{}
            if key in (*PROVIDERS,*FEEDS):
                if not previous['permitted']:
                    raise AppError('管理员未开放此来源或当前平台未绑定。',403)
                token = body.get('apikey') or previous['auth'].get('apikey','')
                if (not isinstance(token,str) or len(token)>1024 or (enabled and not token.strip())
                        or (token and (not token.isascii() or not token.isprintable()))):
                    raise AppError('请提供有效的 API Key。')
                if body.get('clear') is True:
                    token,enabled='',False
                auth={'apikey':token.strip()}
                if key in self.feeds:
                    auth['binding']=self.feeds[key]
            elif key not in (LOCAL,DEFAULT):
                url=endpoint(body.get('url',''))
                if self.managed and url not in self.allowed:
                    raise AppError('请使用管理员分配的 TDP 地址。',403)
                if previous and url!=previous['url']:
                    raise AppError('已有实例不能更换地址，请添加新实例。')
                if any(p['id']!=key and p['url'] and p['url'].lower()==url.lower() for p in profiles.values()):
                    raise AppError('该 TDP 地址已配置。',409)
                for field in TDP_FIELDS[1:]:
                    value=body.get(field) or previous.get('auth',{}).get(field,'')
                    if not isinstance(value,str) or not 1<=len(value.strip())<=4096:
                        raise AppError('请提供当前实例的 Key 和 Secret。')
                    auth[field]=value.strip()
            db.execute('INSERT OR REPLACE INTO connector VALUES (?,?,?,?,?,?)',
                       (key,name,url,int(enabled),json.dumps(prefs),json.dumps(auth)))
        return {'id':key}

    def select(self,key):
        item=self.get(key,require=False)
        if item['kind']!='tdp' or (key!=DEFAULT and not (item['enabled'] and item['ready'])):
            raise AppError('无法切换到此来源。')
        with self.storage.connect() as db:
            db.execute('UPDATE connector_state SET active=? WHERE id=1',(key,))
        return self.storage.public_config()

    def execute(self, item, action, invoke):
        prefs=item['prefs']
        for attempt in range(prefs['retries']+1):
            if self.offline() or self.storage.base_config().get('mode')=='demo':
                raise AppError('演练或离线模式不允许外部查询。',403)
            current=self.get(item['id'])
            if current['url']!=item['url'] or current['auth']!=item['auth']:
                raise AppError('数据源已变化，请刷新。',409)
            day=today()
            with self.storage.connect() as db:
                db.execute('BEGIN IMMEDIATE')
                used=db.execute('SELECT count(*) FROM connector_log WHERE connector=? AND day=?',
                                (item['id'],day)).fetchone()[0]
                if used>=prefs['quota']:
                    raise AppError('该数据源今天的本地查询额度已用完。',429)
                n=db.execute('INSERT INTO connector_log(connector,day,at,action,status) VALUES (?,?,?,?,?)',
                             (item['id'],day,int(time.time()),action,'pending')).lastrowid
            status='failed'
            started=time.monotonic()
            try:
                value=invoke(prefs['timeout'])
                status='ok'
                return value
            except AppError as exc:
                if attempt==prefs['retries'] or exc.status!=502 or not getattr(exc,'retryable',False):
                    raise
            finally:
                with self.storage.connect() as db:
                    db.execute('UPDATE connector_log SET status=?,ms=? WHERE id=?',
                               (status,int((time.monotonic()-started)*1000),n))
                    db.execute('DELETE FROM connector_log WHERE at<? AND connector=?',
                               (int(time.time())-90*86400,item['id']))

    def bind(self,config,item=None):
        item=item or self.selected()
        if not item['enabled'] or item['kind']!='tdp':
            raise AppError('当前 TDP 已停用。',409)
        if item['url']!=config.get('tdp_url','').rstrip('/') or any(
                item['auth'].get(k,'')!=config.get(k,'') for k in TDP_FIELDS[1:]):
            raise AppError('当前数据源已变化，请刷新页面。',409)
        return dict(config,_request=lambda action,fn:self.execute(item,action,fn))

    def client(self,item):
        return TDPClient(self.bind(dict(item['auth'],tdp_url=item['url']),item))

    def test(self,key):
        item=self.get(key)
        if item['kind']!='tdp' or self.storage.config().get('mode')=='demo':
            raise AppError('请在真实模式下测试 TDP，演练不会发出请求。')
        now=int(time.time())
        self.client(item).security(now-3600,now)
        return {'ok':True}
