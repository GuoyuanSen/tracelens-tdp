"""Transactional local STIX index, import preview, sharing policy and audit."""
import json
import time
import uuid

from .connectors import LOCAL
from .demo import DEMO_SOURCE
from .indicators import normalize, public_indicator
from .stixio import PROFILE, TLP, active, export_bundle, fingerprint, parse_object, read_bundle
from .taxii import Subscriptions
from .tdp import AppError

MANUAL='file'


def audit(db,scope,action,summary):
    db.execute('INSERT INTO exchange_audit(scope,at,action,summary) VALUES (?,?,?,?)',
               (scope,int(time.time()),action,json.dumps(summary)))


def load_rows(objects):
    prepared=[]
    for n,obj in enumerate(objects,1):
        try:
            row=parse_object(obj)
            if row is not None:
                prepared.append((row,fingerprint(obj)))
        except AppError as exc:
            raise AppError('对象 %d · %s'%(n,exc)) from None
        except (KeyError,TypeError,ValueError,RecursionError,UnicodeError):
            raise AppError('对象 %d 格式无效。'%n) from None
    return prepared


class Exchange:
    def __init__(self,app):
        self.app=app
        self.store=app.storage
        with self.store.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS stix_objects (
                    scope TEXT,feed TEXT,oid TEXT,version INTEGER,sha TEXT,at INTEGER,doc TEXT,
                    PRIMARY KEY(scope,feed,oid));
                CREATE TABLE IF NOT EXISTS stix_terms (
                    scope TEXT,feed TEXT,oid TEXT,value TEXT, PRIMARY KEY(scope,feed,oid,value));
                CREATE INDEX IF NOT EXISTS stix_lookup ON stix_terms(scope,value);
                CREATE TABLE IF NOT EXISTS stix_edges (
                    scope TEXT,feed TEXT,oid TEXT,src TEXT,rel TEXT,dst TEXT,PRIMARY KEY(scope,feed,oid,src,rel,dst));
                CREATE INDEX IF NOT EXISTS stix_left ON stix_edges(scope,feed,src);
                CREATE INDEX IF NOT EXISTS stix_right ON stix_edges(scope,feed,dst);
                CREATE TABLE IF NOT EXISTS exchange_audit (
                    seq INTEGER PRIMARY KEY,scope TEXT,at INTEGER,action TEXT,summary TEXT);
                CREATE INDEX IF NOT EXISTS exchange_recent ON exchange_audit(scope,seq);
            """)
        self.taxii=Subscriptions(self)

    def write(self,db,scope,feed,objects,now):
        rows=load_rows(objects)
        stats={'added':0,'updated':0,'duplicates':0,'revoked':0,'skipped':len(objects)-len(rows)}
        skipped=[{'index':i,'reason':'对象类型未支持'} for i,o in enumerate(objects,1)
                 if o['type'] not in PROFILE]
        for row,sha in rows:
            key=(scope,feed,row['id'])
            old=db.execute('SELECT version,sha,doc FROM stix_objects WHERE scope=? AND feed=? AND oid=?',key).fetchone()
            if old:
                if old[0]==row['version'] and old[1]!=sha:
                    raise AppError('同一 STIX ID 和版本的内容冲突，未写入此批。',409)
                if old[0]>=row['version'] or json.loads(old[2])['revoked']:
                    stats['duplicates']+=1
                    continue
                for table in ('stix_terms','stix_edges'):
                    db.execute('DELETE FROM '+table+' WHERE scope=? AND feed=? AND oid=?',key)
            if row.get('unsupported'):
                stats['skipped']+=1
                skipped.append({'id':row['id'],'reason':'复杂模式或未支持的关系、指纹'})
            elif row['revoked']:
                stats['revoked']+=1
            else:
                stats['updated' if old else 'added']+=1
            db.execute('INSERT OR REPLACE INTO stix_objects VALUES (?,?,?,?,?,?,?)',
                       (*key,row['version'],sha,now,json.dumps(row)))
            db.executemany('INSERT OR IGNORE INTO stix_terms VALUES (?,?,?,?)',[(*key,v) for v in row['values']])
            db.executemany('INSERT OR IGNORE INTO stix_edges VALUES (?,?,?,?,?,?)',[(*key,*e) for e in row['links']])
            if row['tlp'] in ('RED','RESTRICTED'):
                continue
            for v in row['values']:
                # Feed identity is stable across revisions. Plain observables never imply maliciousness.
                record={'indicator':v,'indicator_type':normalize(v)[1],'source':'STIX 文件' if feed==MANUAL else 'TAXII 集合',
                        'origin':'stix-'+row['id'],'confidence':row['confidence'],'verdict':row['verdict'],
                        'first_seen':None,'last_seen':now,'expires_at':row.get('end',253402300799000000)//1000000,
                        'asset_importance':'unknown','tags':['TLP:'+row['tlp']] if row['tlp']!='NONE' else [],
                        'evidence_refs':[row['id']],'stix_key':[feed,row['id'],sha]}
                self.app.intel._write(db,scope,LOCAL,record,now)
        return {**stats,'sample':[r for r,_ in rows[:5]],'issues':skipped[:30]}

    def ingest(self,scope,objects,confirm=False):
        self.app.sources.get(LOCAL)
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            result=self.write(db,scope,MANUAL,objects,int(time.time()))
            if confirm:
                audit(db,scope,'import',{k:v for k,v in result.items() if k not in ('sample','issues')})
            else:
                db.rollback()
        return {**result,'preview':not confirm}

    @staticmethod
    def objects(db,scope,value):
        return [(feed,json.loads(doc)) for feed,doc in db.execute("""
          SELECT o.feed,o.doc FROM stix_objects o JOIN stix_terms t USING(scope,feed,oid)
          WHERE t.scope=? AND t.value=? ORDER BY o.at DESC LIMIT 101""",(scope,value)).fetchall()]

    def relations(self,scope,value,level=None):
        now=int(time.time())
        result=[]
        with self.store.connect() as db:
            rows=db.execute("""SELECT DISTINCT e.feed,l.doc,r.doc,e.rel,p.doc,p.at
                FROM stix_terms t JOIN stix_edges e ON e.scope=t.scope AND e.feed=t.feed AND (e.src=t.oid OR e.dst=t.oid)
                JOIN stix_objects l ON l.scope=e.scope AND l.feed=e.feed AND l.oid=e.src
                JOIN stix_objects r ON r.scope=e.scope AND r.feed=e.feed AND r.oid=e.dst
                JOIN stix_objects p ON p.scope=e.scope AND p.feed=e.feed AND p.oid=e.oid
                WHERE t.scope=? AND t.value=? ORDER BY p.at DESC LIMIT 101""",(scope,value)).fetchall()
        for feed,left,right,rel,doc,at in rows:
            a,b,o=map(json.loads,(left,right,doc))
            if level and any(r['tlp'] in TLP and list(TLP).index(r['tlp'])>list(TLP).index(level)
                             for r in (a,b,o)):
                continue
            if all(active(r,now) and r['tlp'] not in ('RESTRICTED','RED') for r in (a,b,o)):
                for src in a['values']:
                    for dst in b['values']:
                        if src!=dst and value in (src,dst):
                            result.append((src,rel,dst,o['id'],at))
        return result

    def dashboard(self,scope):
        with self.store.connect() as db:
            count=db.execute('SELECT count(*) FROM stix_objects WHERE scope=?',(scope,)).fetchone()[0]
            log=[{'at':t,'action':a,**json.loads(s)} for t,a,s in db.execute(
                'SELECT at,action,summary FROM exchange_audit WHERE scope=? ORDER BY seq DESC LIMIT 60',(scope,))]
            recent=[dict(json.loads(doc),at=at) for at,doc in db.execute(
                'SELECT at,doc FROM stix_objects WHERE scope=? ORDER BY at DESC,rowid DESC LIMIT 30',(scope,))]
        return {'scope':scope,'count':count,'recent':recent,'audit':log,**self.taxii.public(scope)}

    def export(self,scope,body):
        level=body.get('level','AMBER')
        values=body.get('values')
        if (not isinstance(values,list) or not 1<=len(values)<=100 or
                not isinstance(level,str) or level not in TLP):
            raise AppError('请选择共享标记和 1–100 个指标。')
        requested=sorted(set(normalize(v)[0] for v in values))
        now=int(time.time())
        allowed,blocked,verdicts,pairs=set(),[],{},set()
        expires={}
        profiles=self.app.sources.profiles()
        for v in requested:
            _,kind=normalize(v)
            with self.store.connect() as db:
                objs=self.objects(db,scope,v)
                old=db.execute('SELECT doc FROM intel_records WHERE scope=? AND indicator=? AND connector=?',
                               (scope,v,LOCAL)).fetchall()
            reason=''
            if not self.app.intel.eligible(scope,v,kind,profiles) and not (scope==DEMO_SOURCE and
                    v in ('c2-demo.example.com','login-demo.example.com','203.0.113.40','a'*64)):
                reason='非公开或保留指标'
            elif len(objs)>100 or any(r['tlp'] in ('RED','RESTRICTED') or
                    (r['tlp'] in TLP and list(TLP).index(r['tlp'])>list(TLP).index(level)) for _,r in objs):
                reason='来源限制或共享级别不兼容'
            elif any(not active(r,now) for _,r in objs) or (not objs and any('stix_key' in json.loads(doc) for doc, in old)):
                reason='存在失效、撤销或被替换的对象'
            if reason:
                blocked.append({'value':v,'reason':reason})
                continue
            allowed.add(v)
            # Only emit a verdict for locally supplied, non-conflicting active assessments.
            info=self.app.intel.lookup(scope,v,details=False,profiles=profiles)
            if info['active'] and all(r['connector']==LOCAL for r in info['active']):
                verdicts[v]=info['verdict']
                expires[v]=min(r['expires_at'] for r in info['active'])
        if body.get('relations') is True:
            for v in allowed:
                for a,rel,b,_,_ in self.relations(scope,v,level):
                    if a in allowed and b in allowed and rel in ('related-to','resolves-to'):
                        pairs.add((a,rel,b))
                if normalize(v)[1]!='domain':
                    continue
                with self.store.connect() as db:
                    observations=self.app.telemetry.select(db,scope,v,0,now,500)
                for r in observations:
                    if r['type']=='dns' and r['domain']==v and r['blocked'] is False:
                        pairs.update((v,'resolves-to',ip) for ip in r['answers'] if ip in allowed)
        summary={'values':sorted(allowed),'level':level,'blocked':blocked,'pairs':sorted(pairs),'verdicts':verdicts,'expires':expires}
        if len(pairs)>800:
            raise AppError('关系数量过多，请缩小导出范围。')
        check=fingerprint([scope,summary])
        if body.get('confirm') is True:
            if not allowed or check!=body.get('preview'):
                raise AppError('导出内容已变化或没有可共享对象，请重新预览。',409)
            with self.store.connect() as db:
                audit(db,scope,'export',{'added':len(allowed),'skipped':len(blocked),'level':level})
            return export_bundle(allowed,verdicts,pairs,level,now,expires)
        return {**summary,'preview':check}

    def dispatch(self,action,body):
        scope=self.app.intel.check_scope(body)
        try:
            if action=='import':
                return self.ingest(scope,read_bundle(body.get('text')),body.get('confirm') is True)
            if action=='export':
                return self.export(scope,body)
            if action=='example':
                if scope!=DEMO_SOURCE:
                    raise AppError('请先进入合成演练。')
                return {'text':json.dumps(EXAMPLE,indent=2)}
            return self.taxii.dispatch(scope,action,body)
        except AppError as exc:
            if action in ('import','export','discover','subscribe'):
                with self.store.connect() as db:
                    audit(db,scope,action,{'failed':True,'status':exc.status})
            raise


EXAMPLE=export_bundle(['c2-demo.example.com','203.0.113.40'],{'203.0.113.40':'suspicious'},
                      [('c2-demo.example.com','resolves-to','203.0.113.40')],'AMBER',1704067200)
for i,obj in enumerate(EXAMPLE['objects']):
    if obj['type'] in ('indicator','relationship'):
        obj['id']=obj['type']+'--'+str(uuid.UUID(int=i+1,version=4))
