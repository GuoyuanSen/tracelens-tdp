"""Read-only TAXII 2.1 client with fixed API roots and commit-on-completion cursors."""
import json
import os
import re
import ssl
import threading
import time
from urllib.parse import quote, urlencode
import urllib.request

from .demo import DEMO_SOURCE
from .stixio import fingerprint, micros
from .tdp import AppError, NoRedirect, validate_url

POLL = (0,15,60,360,1440)
MEDIA = 'application/taxii+json;version=2.1'


def root_url(raw):
    try:
        root=validate_url(raw)
    except ValueError:
        raise AppError('请输入有效的 TAXII API Root。') from None
    if not root.isascii() or re.search(r'[\s\\@?#]',root) or '/..' in root:
        raise AppError('TAXII 根地址不能包含凭据、查询串或相对路径。')
    return root


def get_page(url,token):
    headers={'Accept':MEDIA}
    if token:
        headers['Authorization']='Bearer '+token
    try:
        tls=ssl.create_default_context(cafile=os.getenv('TRACELENS_CA_FILE') or None)
        opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=tls))
        with opener.open(urllib.request.Request(url,headers=headers,method='GET'),timeout=12) as res:
            if res.headers.get_content_type()!='application/taxii+json':
                raise AppError('服务端未返回 TAXII JSON。',502)
            raw=res.read(2097153)
            if len(raw)>2097152 or (token and token.encode() in raw):
                raise AppError('响应过大或可能包含访问凭据。',502)
            return json.loads(raw),res.headers.get('X-TAXII-Date-Added-Last')
    except (OSError,ValueError,RecursionError,UnicodeError):
        raise AppError('TAXII 查询失败，请检查地址、授权和证书。',502) from None


def pages(url,token,since,check,discover=False):
    query={} if discover else {'limit':200}
    if since:
        query['added_after']=since
    data,seen=[],set()
    cursor=since
    for _ in range(10):
        check()
        body,last=get_page(url+('?' + urlencode(query) if query else ''),token)
        field='collections' if discover else 'objects'
        if not isinstance(body,dict) or type(body.get('more',False)) is not bool:
            raise AppError('分页响应格式无效。',502)
        rows=body.get(field,[] if not body else None)
        if not isinstance(rows,list) or len(rows)+len(data)>1000:
            raise AppError('响应格式无效或超过每次同步 1000 个对象的限制。',502)
        data.extend(rows)
        if rows and not discover:
            if not last or (cursor and micros(last)<micros(cursor)):
                raise AppError('增量时间戳缺失或回退。',502)
            micros(last)
            cursor=last
        if not body.get('more'):
            return data,cursor
        nxt=body.get('next')
        if nxt is not None:
            if not isinstance(nxt,str) or not 1<=len(nxt)<=2048:
                raise AppError('分页游标无效。',502)
            query['next']=nxt
        elif last and not discover and last!=query.get('added_after'):
            query={'limit':200,'added_after':last}
        else:
            raise AppError('分页缺少下一页游标。',502)
        key=urlencode(query)
        if key in seen:
            raise AppError('分页游标重复。',502)
        seen.add(key)
    raise AppError('已达分页上限，本次未推进同步位置。',502)


class Subscriptions:
    def __init__(self,exchange):
        self.exchange=exchange
        self.app=exchange.app
        self.store=exchange.store
        self.lock=threading.Lock()
        self.managed=self.store.managed is not None
        try:
            roots=json.loads(os.getenv('TRACELENS_TAXII_ROOTS') or '[]')
            if not isinstance(roots,list):
                raise ValueError()
            self.roots=sorted(set(root_url(r) for r in roots))
        except (ValueError,TypeError,AppError):
            raise AppError('请检查 TRACELENS_TAXII_ROOTS。') from None
        with self.store.connect() as db:
            db.execute("""CREATE TABLE IF NOT EXISTS taxii_subs(
                scope TEXT,id TEXT,root TEXT,cid TEXT,token TEXT,minutes INTEGER,cursor TEXT,due INTEGER,
                status TEXT,at INTEGER, PRIMARY KEY(scope,id))""")

    def public(self,scope):
        with self.store.connect() as db:
            subs=[dict(zip(('id','root','cid','minutes','cursor','due','status','at'),r)) for r in db.execute(
                'SELECT id,root,cid,minutes,cursor,due,status,at FROM taxii_subs WHERE scope=?',(scope,))]
        return {'subscriptions':subs,'managed':self.managed,'roots':self.roots,
                'offline':self.app.sources.offline() or scope==DEMO_SOURCE}

    def guard(self,scope,root):
        if (scope==DEMO_SOURCE or not self.app.watch.allowed() or self.app.sources.offline() or
                self.app.intel.scope()!=scope or (self.managed and root not in self.roots)):
            raise AppError('演练、离线、非当前平台或未开放地址不能请求 TAXII。',403)
        self.app.sources.get('local')

    def dispatch(self,scope,action,body):
        if action=='sync':
            return self.sync(scope,body.get('id'))
        if action in ('pause','remove'):
            if not isinstance(body.get('id'),str) or body.get('confirm') is not True:
                raise AppError('请确认订阅操作。')
            with self.lock,self.store.connect() as db:
                op='DELETE FROM taxii_subs' if action=='remove' else 'UPDATE taxii_subs SET minutes=0,due=0'
                result=db.execute(op+' WHERE scope=? AND id=?',(scope,body['id']))
                if not result.rowcount:
                    raise AppError('订阅不存在。',404)
                self.log(db,scope,action,{'id':body['id']})
            return {'ok':True}
        if action not in ('discover','subscribe'):
            raise AppError('未知交换操作。',404)
        root=root_url(body.get('root'))
        token=body.get('token','')
        if body.get('consent') is not True or not isinstance(token,str) or not re.fullmatch(r'[!-~]{0,1024}',token):
            raise AppError('请确认只读地址和访问权限。')
        check=lambda:self.guard(scope,root)
        rows,_=pages(root+'/collections/',token,None,check,True)
        collections=[]
        for row in rows:
            if (isinstance(row,dict) and row.get('can_read') is True and isinstance(row.get('id'),str)
                    and re.fullmatch('[a-zA-Z0-9_-]{1,128}',row['id'])):
                collections.append({'id':row['id'],'title':str(row.get('title') or row['id'])[:100]})
        if action=='discover':
            return {'collections':collections}
        cid=body.get('cid')
        mins=body.get('minutes')
        if cid not in [r['id'] for r in collections] or type(mins) is not int or mins not in POLL:
            raise AppError('请选择可读集合和同步周期。')
        key=fingerprint([root,cid])[:32]
        check()
        with self.lock,self.store.connect() as db:
            db.execute("""INSERT INTO taxii_subs VALUES (?,?,?,?,?,?,NULL,?,'ready',0)
                        ON CONFLICT(scope,id) DO UPDATE SET minutes=excluded.minutes,token=excluded.token,due=excluded.due""",
                       (scope,key,root,cid,token,mins,int(time.time())+mins*60 if mins else 0))
            self.log(db,scope,'subscribe',{'id':key})
        return {'id':key}

    @staticmethod
    def log(db,scope,action,summary):
        from .exchange import audit
        audit(db,scope,action,summary)

    def sync(self,scope,key,scheduled=False):
        if not isinstance(key,str) or not self.lock.acquire(False):
            raise AppError('请检查集合，或等待当前同步结束。',409)
        try:
            with self.store.connect() as db:
                row=db.execute('SELECT root,cid,token,minutes,cursor,due FROM taxii_subs WHERE scope=? AND id=?',
                               (scope,key)).fetchone()
            if not row:
                raise AppError('订阅不存在。',404)
            root,cid,token,mins,cursor,due=row
            if scheduled and (not mins or due>time.time()):
                return
            def check():
                self.guard(scope,root)
            try:
                rows,next_cursor=pages(root+'/collections/'+quote(cid,safe='')+'/objects/',token,cursor,check)
                check()
                now=int(time.time())
                with self.store.connect() as db:
                    db.execute('BEGIN IMMEDIATE')
                    stats=self.exchange.write(db,scope,key,rows,now)
                    stats.pop('sample')
                    stats.pop('issues')
                    db.execute("""UPDATE taxii_subs SET cursor=?,status='ok',at=?,due=? WHERE scope=? AND id=?""",
                               (next_cursor,now,now+mins*60 if mins else 0,scope,key))
                    self.log(db,scope,'sync',dict(stats,id=key))
                return stats
            except AppError as exc:
                now=int(time.time())
                with self.store.connect() as db:
                    db.execute("UPDATE taxii_subs SET status='failed',at=?,due=? WHERE scope=? AND id=?",
                               (now,now+mins*60 if mins else 0,scope,key))
                    self.log(db,scope,'sync',{'id':key,'failed':True,'status':exc.status})
                raise
        finally:
            self.lock.release()

    def tick(self):
        if self.lock.locked() or self.app.sources.offline() or not self.app.watch.allowed():
            return
        scope=self.app.intel.scope()
        if scope==DEMO_SOURCE:
            return
        with self.store.connect() as db:
            row=db.execute('SELECT id FROM taxii_subs WHERE scope=? AND minutes>0 AND due<=? ORDER BY due LIMIT 1',
                           (scope,int(time.time()))).fetchone()
        if row:
            def run():
                try:
                    self.sync(scope,row[0],True)
                except AppError:
                    return  # The transaction recorded the failure. The next scheduled run can retry.
            threading.Thread(target=run,name='taxii-reader',daemon=True).start()
