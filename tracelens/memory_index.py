"""Rebuildable, source-scoped search index over immutable evidence snapshots."""
from contextlib import contextmanager
import json
import re
import sqlite3
import time

from .evidence import canonical_target, enrich_case
from .investigation import field
from .tdp import AppError

WEIGHTS = {'ioc': 30, 'rule': 20, 'asset': 20, 'behavior': 15, 'peer': 10, 'time': 5}
DIMENSIONS = ('ioc', 'rule', 'asset', 'behavior', 'peer')
VERDICTS = {'incident': '已确认安全事件', 'false_positive': '已确认误报', 'authorized': '授权行为',
            'suspicious': '可疑行为', 'insufficient': '证据不足'}
SAFE = ('authorized', 'false_positive')


def pack(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def entity_key(value):
    if not isinstance(value, str) or not value.strip() or len(value) > 512:
        raise AppError('请输入 IP、完整域名或 IOC。')
    try:
        return canonical_target(value)[0]
    except AppError:
        return value.strip().casefold()


def asset_id(asset):
    if not isinstance(asset, dict):
        return None
    for key in ('asset_id', 'uuid', 'id'):
        value = asset.get(key)
        if isinstance(value, list) and len(value) == 1:
            value = value[0]
        if type(value) in (str, int) and str(value).strip().lower() not in ('', '0', '-', 'null', 'unknown'):
            return key + '=' + str(value).strip()[:150]
    return None


def features(analysis, refs=None):
    target = analysis['ip']
    f = {key: set() for key in DIMENSIONS}
    entities = {target: []}
    times, names, spans = [], set(), {}
    for e in analysis['evidence']:
        if refs is not None and e['ref'] not in refs:
            continue
        times.append(e['time'])
        names.add(e['name'][:180])
        rule = field(e['raw'], 'threat.suuid')
        if rule:
            f['rule'].add(str(rule)[:180])
        if e['type'] and e['direction']:
            f['behavior'].add('/'.join([e['type'], e['direction'], e['result'] or 'unknown',
                                       e['role']['security']])[:240])
        objects = {target}
        if e.get('indicator','').strip() and len(e['indicator']) <= 512:
            key = entity_key(e['indicator'])
            f['ioc'].add(key)
            objects.add(key)
        for address, asset in ((e['src_ip'], e.get('assets')), (e['dest_ip'], e.get('dest_assets'))):
            if not address:
                continue
            try:
                key = canonical_target(address)[0]
            except AppError:
                continue
            objects.add(key)
            if key == target:
                identity = asset_id(asset)
                if identity:
                    f['asset'].add(identity)
            else:
                f['peer'].add(key)
        for key in objects:
            entities.setdefault(key, []).append(e['ref'])
            first,last = spans.get(key,(e['time'],e['time']))
            spans[key] = [min(first,e['time']),max(last,e['time'])]
    return {**{k: sorted(v) for k,v in f.items()}, 'entities':entities, 'entity_times':spans, 'names':sorted(names),
            'first': min(times,default=None), 'last':max(times,default=None)}


def relation(left, right):
    a, b = left['features'], right['features']
    common = {k: sorted(set(a[k]).intersection(b[k])) for k in DIMENSIONS}
    identity = 'unknown'
    if a['asset'] and b['asset']:
        if len(a['asset']) == len(b['asset']) == 1 and common['asset']:
            identity = 'same'
        else:
            identity = 'conflict' if left['target']==right['target'] else 'distinct'
    if identity != 'same':
        common['asset'] = []
    keys = [k for k in DIMENSIONS if common[k]]
    if keys and a['last'] and b['last'] and abs(a['last']-b['last']) <= 7 * 86400:
        keys.append('time')
    return {'score': sum(WEIGHTS[k] for k in keys), 'reasons':keys, 'identity':identity,
            'same_target':left['target']==right['target'], 'common':common}


def columns(row):
    return {'case_id':row['cid'],'snapshot_id':row['sid'],'target':row['target'],'time':row['observed'],
            'created':row['created'],'events':row['events'],'partial':bool(row['partial']),
            'kind':row['kind'],'features':json.loads(row['features'])}


def summary(item):
    return {k:v for k,v in item.items() if k not in ('features','common','source')}


class Index:
    def __init__(self, storage):
        self.storage = storage
        with storage.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS mem_snap(
                    sid TEXT PRIMARY KEY,cid TEXT NOT NULL,source TEXT NOT NULL,target TEXT NOT NULL,
                    observed INTEGER,created INTEGER,events INTEGER,partial INTEGER,kind TEXT,
                    features TEXT,search_text TEXT);
                CREATE INDEX IF NOT EXISTS mem_case ON mem_snap(cid);
                CREATE INDEX IF NOT EXISTS mem_history ON mem_snap(source,observed DESC);
                CREATE TABLE IF NOT EXISTS mem_term(source TEXT,kind TEXT,term TEXT,sid TEXT,
                    PRIMARY KEY(source,kind,term,sid));
                CREATE INDEX IF NOT EXISTS mem_term_sid ON mem_term(sid);
                CREATE TABLE IF NOT EXISTS mem_dirty(cid TEXT PRIMARY KEY);
                CREATE TRIGGER IF NOT EXISTS mem_new AFTER INSERT ON cases BEGIN
                  INSERT OR IGNORE INTO mem_dirty VALUES (NEW.id);
                END;
                CREATE TRIGGER IF NOT EXISTS mem_changed AFTER UPDATE OF document ON cases BEGIN
                  INSERT OR IGNORE INTO mem_dirty VALUES (NEW.id);
                END;
                CREATE TABLE IF NOT EXISTS mem_decisions(
                    id TEXT PRIMARY KEY,sid TEXT,source TEXT,verdict TEXT,created INTEGER,expires INTEGER,
                    actor TEXT,body TEXT);
                CREATE INDEX IF NOT EXISTS mem_decisions_sid ON mem_decisions(source,sid);
                CREATE TABLE IF NOT EXISTS mem_entries(
                    id TEXT PRIMARY KEY,source TEXT,sid TEXT,decision TEXT,state TEXT,updated INTEGER,
                    expires INTEGER,revision INTEGER,body TEXT);
                CREATE INDEX IF NOT EXISTS mem_by_source ON mem_entries(source,state,updated);
                CREATE TABLE IF NOT EXISTS mem_reviews(entry TEXT,revision INTEGER,action TEXT,actor TEXT,
                    created INTEGER,body TEXT,PRIMARY KEY(entry,revision));
                INSERT OR IGNORE INTO mem_dirty SELECT id FROM cases
                    WHERE NOT EXISTS(SELECT 1 FROM mem_snap WHERE cid=cases.id);
            """)
            try:
                db.execute("CREATE VIRTUAL TABLE IF NOT EXISTS mem_fts USING fts5(sid UNINDEXED, words)")
                db.execute('SELECT sid FROM mem_fts LIMIT 0')
                self.fts = True
            except sqlite3.OperationalError:
                self.fts = False
        self.sync()

    def sync(self):
        # The queue is updated in the same transaction as any new case, pivot, watch or recheck.
        with self.storage.connect() as db:
            while db.execute('SELECT 1 FROM mem_dirty LIMIT 1').fetchone():
                db.execute('BEGIN IMMEDIATE')
                rows = db.execute('SELECT c.id,c.document FROM cases c JOIN mem_dirty d ON d.cid=c.id LIMIT 25').fetchall()
                if not rows:
                    db.execute('DELETE FROM mem_dirty')
                    break
                for cid,doc in rows:
                    case = enrich_case(json.loads(doc))
                    present = {row[0]:row[1] for row in db.execute('SELECT sid,source FROM mem_snap WHERE cid=?',(cid,))}
                    for snap in case['snapshots']:
                        sid = snap['id']
                        if present.get(sid) != case['source']:
                            self._index(db,case,snap)
                    db.execute('DELETE FROM mem_dirty WHERE cid=?',(cid,))
                db.commit()

    def _index(self, db, case, snap):
        a = snap['analysis']
        f = features(a)
        sid, source = snap['id'], case['source']
        words = ' '.join([case['ip'],case.get('title',''),*f['entities'],*f['names'],*f['rule'],*f['behavior'],*f['asset']]).casefold()
        db.execute('INSERT OR REPLACE INTO mem_snap VALUES (?,?,?,?,?,?,?,?,?,?,?)',
                   (sid,case['id'],source,case['ip'],f['last'] or a['time_to'],snap['created_at'],len(a['evidence']),
                    a['coverage']['partial'],'watch' if snap.get('watch') else snap['kind'],pack(f),words))
        db.execute('DELETE FROM mem_term WHERE sid=?',(sid,))
        db.executemany('INSERT OR IGNORE INTO mem_term VALUES (?,?,?,?)',
                       ((source,k,v,sid) for k in (*DIMENSIONS,'entities') for v in f[k]))
        if self.fts:
            db.execute('DELETE FROM mem_fts WHERE sid=?',(sid,))
            db.execute('INSERT INTO mem_fts VALUES (?,?)',(sid,words))

    @contextmanager
    def db(self, write=False):
        self.sync()
        with self.storage.connect() as db:
            db.row_factory = sqlite3.Row
            db.execute('BEGIN IMMEDIATE' if write else 'BEGIN')
            yield db

    @staticmethod
    def get(db, source, sid, cid=None):
        row = db.execute('SELECT * FROM mem_snap WHERE source=? AND sid=?',(source,sid)).fetchone()
        if not row or (cid is not None and row['cid'] != cid):
            raise AppError('未找到当前来源的快照。',404)
        return columns(row)

    @staticmethod
    def decision(db, source, sid):
        row = db.execute('SELECT * FROM mem_decisions WHERE sid=? AND source=? ORDER BY rowid DESC LIMIT 1',
                         (sid,source)).fetchone()
        if not row:
            return None
        return {**{k:row[k] for k in row.keys() if k!='body'},**json.loads(row['body']),
                'active':row['expires']>int(time.time())}

    def search(self, source, body):
        query = body.get('q','')
        verdict = body.get('verdict','')
        kind = body.get('kind','')
        page = body.get('page',1)
        if (not isinstance(query,str) or len(query)>180 or type(page) is not int or not 1<=page<=100000
                or verdict not in ('',*VERDICTS) or kind not in ('','initial','recheck','watch')):
            raise AppError('检索条件无效。')
        where, params = ['s.source=?'], [source]
        if kind:
            where.append('s.kind=?')
            params.append(kind)
        if verdict:
            where.append('d.verdict=? AND d.expires>?')
            params.extend([verdict,int(time.time())])
        if query.strip():
            term = query.strip().casefold()
            match = 'instr(s.search_text,?) OR instr(lower(d.body),?)'
            params.extend([term,term])
            matched = [code for code,label in VERDICTS.items() if term in label]
            if matched:
                match += ' OR d.verdict IN ('+','.join('?'*len(matched))+')'
                params.extend(matched)
            if self.fts and re.search(r'\w',term):
                match += ' OR s.sid IN (SELECT sid FROM mem_fts WHERE mem_fts MATCH ?)'
                params.append('"' + term.replace('"','""') + '"')
            where.append('('+match+')')
        tables = ''' FROM mem_snap s LEFT JOIN mem_decisions d ON d.rowid=(
            SELECT max(rowid) FROM mem_decisions WHERE source=s.source AND sid=s.sid)
            WHERE ''' + ' AND '.join(where)
        with self.db() as db:
            total = db.execute('SELECT count(*)'+tables,params).fetchone()[0]
            rows = db.execute('SELECT s.*'+tables+' ORDER BY observed DESC, s.rowid DESC LIMIT 25 OFFSET ?',
                              [*params,(page-1)*25]).fetchall()
            items = []
            for row in rows:
                item=columns(row)
                items.append({**summary(item),'names':item['features']['names'][:3],
                              'decision':self.decision(db,source,item['snapshot_id'])})
        return {'items':items,'total':total,'page':page}

    def similar(self, db, source, item, limit=10):
        # Candidate lookup is indexed, then scored once per feature family.
        sids = set()
        for kind in DIMENSIONS:
            terms = item['features'][kind]
            for start in range(0,len(terms),300):
                group = terms[start:start+300]
                sql = 'SELECT sid FROM mem_term WHERE source=? AND kind=? AND term IN ('+','.join('?'*len(group))+')'
                sids.update(row[0] for row in db.execute(sql,[source,kind,*group]))
        matches = []
        for sid in sids:
            if sid == item.get('snapshot_id'):
                continue
            other = self.get(db,source,sid)
            score = relation(item,other)
            if score['score']:
                decision = self.decision(db,source,sid)
                matches.append({**summary(other),**score,'decision':decision})
        # Repeated, unreviewed query snapshots must not crowd out equal-scoring human findings.
        matches.sort(key=lambda m:(-m['score'],not (m['decision'] and m['decision']['active']),
                                   -m['time'],m['snapshot_id']))
        return matches[:limit] if limit is not None else matches
