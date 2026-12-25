"""Persistent, scoped monitoring of existing investigations, including offline exercises."""
from datetime import datetime, timedelta, timezone
import json
import re
import threading
import time
import uuid

from .agent import snapshot_for
from .demo import DEMO_SOURCE, DemoClient
from .evidence import group_key, remediation_comparison
from .investigation import analyze, markdown_text
from .notify import Notifications
from .tdp import AppError

ZONE = timezone(timedelta(hours=8))
DAY = 86400
POLL = 15
LEASE = 300
MAX_PERIOD = 7 * 24 * 60


def day_key(timestamp):
    return datetime.fromtimestamp(timestamp, ZONE).date().isoformat()


def next_run(schedule, now):
    if schedule['kind'] == 'daily':
        hour, minute = map(int, schedule['at'].split(':'))
        at = datetime.fromtimestamp(now, ZONE).replace(hour=hour, minute=minute, second=0, microsecond=0)
        return int(at.timestamp()) + (DAY if at.timestamp() <= now else 0)
    return now + schedule['minutes'] * 60


def options(body):
    if not isinstance(body, dict):
        raise AppError('值守设置格式错误。')
    kind = body.get('kind', 'hourly')
    if kind == 'daily':
        at = body.get('at')
        if not isinstance(at, str) or not re.fullmatch(r'(?:[01][0-9]|2[0-3]):[0-5][0-9]', at):
            raise AppError('请填写每天复查的时间。')
        schedule = {'kind': kind, 'at': at}
    elif kind in ('hourly', 'interval'):
        minutes = 60 if kind == 'hourly' else body.get('minutes')
        if type(minutes) is not int or not 5 <= minutes <= MAX_PERIOD:
            raise AppError('自定义周期为 5 到 10080 整分钟。')
        schedule = {'kind': kind, 'minutes': minutes}
    else:
        raise AppError('不支持的复查周期。')
    for key in ('notify', 'follow'):
        if type(body.get(key, False)) is not bool:
            raise AppError('自动关联和通知选项须为布尔值。')
        schedule[key] = body.get(key, False)
    return schedule


def delta(analysis, previous):
    """Classify each new record against earlier snapshots, never against its own batch."""
    known, routes = set(), set()
    for event in previous:
        known.add(group_key(event, False))
        routes.add(group_key(event))
    refs = {'new': [], 'repeat': [], 'changed': []}
    for event in analysis['evidence']:
        if group_key(event) in routes:
            key = 'repeat'
        elif group_key(event, False) in known:
            key = 'changed'
        else:
            key = 'new'
        refs[key].append(event['ref'])
    return refs


def dumps(value):
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def daily(rows, day):
    summary = {'day': day, 'runs': 0, 'targets': [], 'attention': 0, 'failed': 0, 'new': 0,
               'repeat': 0, 'changed': 0, 'partial': 0, 'after_action': 0, 'high': 0}
    targets = {}
    for run in rows:
        item = targets.setdefault(run['target'], {'target': run['target'], 'runs': 0, 'attention': 0,
            'failed': 0, 'new': 0, 'repeat': 0, 'changed': 0, 'partial': 0, 'after_action': 0, 'high': 0})
        for group in (summary, item):
            group['runs'] += run.get('runs', 1)
            for key in ('new', 'repeat', 'changed', 'attention', 'partial', 'failed', 'after_action', 'high'):
                group[key] += int(run[key])
        if run.get('case_id'):
            item['case_id'] = run['case_id']
    summary['targets'] = sorted(targets.values(), key=lambda t: (-t['attention'], -t['high'], t['target']))
    return summary


def brief_text(brief, source):
    lines = ['# TraceLens · 威胁透镜 | 每日安全简报 · ' + brief['day'], '',
             '合成演练数据' if source.startswith('demo:') else '平台 ' + markdown_text(source),
             '按复查完成日统计（UTC+8），同一事件可能出现在不同监控对象中。', '',
             '复查 %d 次，待跟进 %d 次，失败 %d 次，有覆盖缺口 %d 次。' %
             (brief['runs'], brief['attention'], brief['failed'], brief['partial']),
             '新增行为 %d 条，同类再现 %d 条，对端或指标变化 %d 条，高危记录 %d 条。' %
             (brief['new'], brief['repeat'], brief['changed'], brief['high']),
             '处置后仍有同类记录 %d 次。' % brief['after_action'], '', '## 对象与待办', '']
    for item in brief['targets']:
        lines.append('- %s · 复查 %d 次 · 待跟进 %d 次 · 新增 %d 条 · 再现 %d 条 · 变化 %d 条 · 处置后同类行为 %d 次' %
                     (markdown_text(item['target']), item['runs'], item['attention'], item['new'], item['repeat'],
                      item['changed'], item['after_action']))
        if item['failed'] or item['partial']:
            lines.append('  - 核实查询权限和采集覆盖，再补查缺口。')
        if item['after_action'] or item['high']:
            lines.append('  - 查看高危或处置后的关联记录，结合终端证据核实。')
        if item.get('case_id'):
            lines.append('  - 最近证据档案 ' + item['case_id'])
    if not brief['runs']:
        lines.append('当日尚无值守记录。')
    lines += ['', '未返回记录不能证明风险消除。通信关联不能证明主机失陷。']
    return '\n'.join(lines) + '\n'


class Watch:
    def __init__(self, app, hooks=None, clock=time.time):
        self.app = app
        self.storage = app.storage
        self.clock = clock
        self.channels = Notifications(self.storage, {} if hooks is None and self.storage.managed is not None else hooks)
        self.shutdown = threading.Event()
        self.worker = None
        self.allowed = lambda: True
        with self.storage.connect() as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS watch_tasks (
                    id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL, state TEXT NOT NULL,
                    due INTEGER NOT NULL, token TEXT, expires INTEGER NOT NULL DEFAULT 0, doc TEXT NOT NULL);
                CREATE UNIQUE INDEX IF NOT EXISTS watch_scope ON watch_tasks(source,target) WHERE state!='ended';
                CREATE TABLE IF NOT EXISTS watch_runs (
                    id TEXT PRIMARY KEY, task TEXT NOT NULL, source TEXT NOT NULL, day TEXT NOT NULL,
                    finished INTEGER NOT NULL, doc TEXT NOT NULL);
                CREATE INDEX IF NOT EXISTS watch_history ON watch_runs(task, finished);
                CREATE INDEX IF NOT EXISTS watch_date ON watch_runs(source, day);
                CREATE TABLE IF NOT EXISTS watch_daily (source TEXT NOT NULL, day TEXT NOT NULL,
                    target TEXT NOT NULL, doc TEXT NOT NULL, PRIMARY KEY(source, day, target));
                CREATE TABLE IF NOT EXISTS watch_channel (id INTEGER PRIMARY KEY, settings TEXT NOT NULL);
            """)

    def source(self):
        config = self.storage.config()
        return DEMO_SOURCE if config.get('mode') == 'demo' else config.get('tdp_url', '').rstrip('/')

    def tasks(self, db):
        result = []
        for state, due, expires, doc in db.execute(
                'SELECT state,due,expires,doc FROM watch_tasks ORDER BY rowid DESC'):
            task = json.loads(doc)
            task.update(state=state, due=due, running=expires > self.clock())
            result.append(task)
        return result

    def exercise(self):
        # Replay a known synthetic window, never an invented event in an existing case.
        now = int(self.clock())
        host = '192.0.2.10'
        with self.storage.connect() as db:
            if any(t['source'] == DEMO_SOURCE and t['target'] == host and t['state'] != 'ended'
                   for t in self.tasks(db)):
                raise AppError('财务终端已有值守任务，可先查看执行记录。', 409)
        client = DemoClient(now)
        start, end = now - DAY, now - 5601
        data = analyze(host, start, end, client.logs(host, start, end))
        data.update(mode='demo', demo_anchor=now)
        case = self.storage.create(host, DEMO_SOURCE, data)
        item = self.app.post('/api/cases/' + case['id'] + '/remediation',
                             {'performed_at': end + 1, 'action': '演练：核实异常连接', 'scope': host,
                              'verification': '合成场景，无真实处置'})
        task = self.create({'case_id': case['id'], 'snapshot_id': case['snapshots'][0]['id'],
                            'remediation_id': item['remediations'][0]['id']})
        self.run(task['id'], manual=True)
        return task

    def create(self, body):
        now = int(self.clock())
        schedule = options(body)
        if not isinstance(body.get('case_id'), str) or not isinstance(body.get('snapshot_id'), str):
            raise AppError('请选择基准档案和快照。')
        case = self.storage.get(body['case_id'])
        snap = snapshot_for(case, body.get('snapshot_id'))
        analysis = snap['analysis']
        if case['source'] != self.source():
            raise AppError('请切回这份档案对应的数据源。', 409)
        self.app.case_client(case, analysis)
        if schedule['notify'] and (case['source'].startswith('demo:') or not self.channels.public()['configured']):
            raise AppError('仅在真实环境配置通知渠道后可开启通知。')
        cursor = analysis['time_to']
        action = None
        if body.get('remediation_id'):
            action = next((r for r in case['remediations'] if r['id'] == body['remediation_id']), None)
            if not action:
                raise AppError('处置记录不属于此档案。')
            cursor = action['performed_at'] - 1
        if cursor > now:
            raise AppError('基准窗口尚未结束。')
        task = {'id': uuid.uuid4().hex, 'target': case['ip'], 'source': case['source'], 'schedule': schedule,
                'case_id': case['id'], 'snapshot_id': snap['id'], 'created': now, 'cursor': cursor,
                'remediation_id': action['id'] if action else None, 'performed_at': action['performed_at'] if action else None,
                'last': None, 'previous': None, 'failures': 0,
                'intel_state': self.app.intel.context(case['source'],analysis)['matches']}
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute("SELECT 1 FROM watch_tasks WHERE source=? AND target=? AND state!='ended'",
                          (case['source'], case['ip'])).fetchone():
                raise AppError('该对象已在值守中心，请调整已有任务。', 409)
            db.execute('INSERT INTO watch_tasks (id,source,target,state,due,doc) VALUES (?,?,?,?,?,?)',
                       (task['id'], case['source'], case['ip'], 'active', next_run(schedule, now), dumps(task)))
        return {'id': task['id']}

    def control(self, task_id, command, body):
        now = int(self.clock())
        source = self.source()
        configured = self.channels.public()['configured'] if command=='edit' else False
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state, due, expires, doc = self._task(db, task_id)
            if state == 'ended' or expires > now:
                raise AppError('任务已结束或正在复查。', 409)
            task = json.loads(doc)
            if task['source']!=source:
                raise AppError('请先切回该任务的来源平台。',409)
            if command == 'edit':
                schedule = options(body)
                if schedule['notify'] and (task['source'].startswith('demo:') or not configured):
                    raise AppError('请先配置真实环境通知渠道。')
                task['schedule'] = schedule
                due = next_run(schedule, now)
            elif command == 'pause':
                state = 'paused'
            elif command == 'resume':
                state = 'active'
                due = now
            elif command == 'end':
                state = 'ended'
            else:
                raise AppError('未知值守操作。', 404)
            db.execute('UPDATE watch_tasks SET state=?,due=?,doc=?,token=NULL,expires=0 WHERE id=?',
                       (state, due, dumps(task), task_id))
        return {'state': state}

    @staticmethod
    def _task(db, task_id):
        row = db.execute('SELECT state,due,expires,doc FROM watch_tasks WHERE id=?', (task_id,)).fetchone()
        if not row:
            raise AppError('值守任务不存在。', 404)
        return row

    def _claim(self, task_id, manual):
        now = int(self.clock())
        # Resolve settings before reserving the SQLite writer, not from a nested connection.
        source = self.source()
        offline = self.app.sources.offline()
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            state, due, expires, doc = self._task(db, task_id)
            task = json.loads(doc)
            if state != 'active' or expires > now or (not manual and due > now):
                raise AppError('任务未启用、正在执行或尚未到期。', 409)
            if task['source']!=DEMO_SOURCE and offline:
                raise AppError('离线模式下已暂停真实平台复查。',409)
            if not self.allowed() or task['source'] != source:
                raise AppError('当前账号或数据源不可用。', 409)
            if now <= task['cursor'] + 1:
                raise AppError('还没有新的可查时间段，请稍后再试。', 409)
            token = uuid.uuid4().hex
            db.execute('UPDATE watch_tasks SET token=?,expires=? WHERE id=?', (token, now + LEASE, task_id))
        return task, token, due, now

    def run(self, task_id, manual=False):
        task, token, due, now = self._claim(task_id, manual)
        start = task['cursor'] + 1
        end = min(start + 31 * DAY, now)
        run = {'id': token, 'task_id': task_id, 'target': task['target'], 'start': start, 'end': end,
               'manual': manual, 'failed': False, 'partial': False, 'attention': False, 'after_action': False,
               'new': 0, 'changed': 0, 'repeat': 0, 'high': 0, 'notice': 'off', 'follow': 'off'}
        try:
            analysis, comparison = self._query(task, run)
        except Exception:
            # Preserve the last successful cursor, and never store request or credential details.
            analysis, comparison = None, None
            run.update(failed=True, attention=True, error='复查失败，请检查连接、权限与来源平台。')
            task['failures'] += 1
        else:
            task.update(cursor=end, failures=0)
        finished = int(self.clock())
        run['finished'] = finished
        next_due = due if manual and due > finished else next_run(task['schedule'], finished)
        if not run['failed'] and end < now:
            next_due = finished + 60
        if run['failed']:
            next_due = min(next_due, finished + min(3600, 300 * 2 ** min(task['failures'] - 1, 4)))
        # Snapshot, run record and cursor are committed together. A stale worker cannot publish twice.
        child = None
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            if not db.execute('SELECT 1 FROM watch_tasks WHERE id=? AND token=?', (task_id, token)).fetchone():
                raise AppError('本次任务已由其他进程接手。', 409)
            if analysis and analysis['evidence']:
                child = self.storage.new_case(task['target'], task['source'], analysis)
                child['title'] = task['target'] + ' 值守复查'
                snap = child['snapshots'][0]
                snap['watch'] = {'task_id': task_id, 'case_id': task['case_id'], 'snapshot_id': task['snapshot_id'],
                                 'refs': run['refs'], 'previous': task['previous'], 'history_hits':run['history_hits']}
                if comparison:
                    snap['remediation_comparison'] = comparison
                db.execute('INSERT INTO cases VALUES (?,?,?)', (child['id'], dumps(child), child['updated_at']))
                run.update(case_id=child['id'], snapshot_id=snap['id'])
                task['previous'] = child['id']
            task['last'] = token
            db.execute('UPDATE watch_tasks SET token=NULL,expires=0,due=?,doc=? WHERE id=?',
                       (next_due, dumps(task), task_id))
            self.app.workflows.enqueue(db,task['source'],run)
            db.execute('INSERT INTO watch_runs VALUES (?,?,?,?,?,?)',
                       (token, task_id, task['source'], day_key(finished), finished, dumps(run)))
            key = (task['source'], day_key(finished), task['target'])
            prior = db.execute('SELECT doc FROM watch_daily WHERE source=? AND day=? AND target=?', key).fetchone()
            totals = daily(([json.loads(prior[0])] if prior else []) + [run], key[1])['targets'][0]
            db.execute('INSERT OR REPLACE INTO watch_daily VALUES (?,?,?,?)', (*key, dumps(totals)))
        if self.allowed() and self.source() == task['source'] and (task['source']==DEMO_SOURCE or not self.app.sources.offline()):
            self._follow(task, run, child)
        return run

    def _query(self, task, run):
        case = self.storage.get(task['case_id'])
        before = snapshot_for(case, task['snapshot_id'])['analysis']
        client = self.app.case_client(case, before)
        start, end = run['start'], run['end']
        analysis = analyze(task['target'], start, end, client.logs(task['target'], start, end))
        analysis['mode'] = client.mode
        if client.mode == 'demo':
            analysis['demo_anchor'] = client.anchor
        earlier = before['evidence']
        comparison = None
        if task['remediation_id']:
            action = next(r for r in case['remediations'] if r['id'] == task['remediation_id'])
            earlier = [e for e in earlier if e['time'] < action['performed_at']]
            comparison = remediation_comparison(before, analysis, action)
            run['after_action'] = bool(comparison['repeated_evidence'] or comparison['changed_peer_evidence'])
            run['missing_baseline'] = comparison['baseline_missing']
        partial = before['coverage']['partial'] or analysis['coverage']['partial']
        if task['previous']:
            previous = self.storage.get(task['previous'])['snapshots'][0]['analysis']
            earlier = earlier + previous['evidence']
            partial = partial or previous['coverage']['partial']
        refs = delta(analysis, earlier)
        run.update({key: len(values) for key, values in refs.items()})
        run.update(refs=refs, partial=partial, coverage=analysis['coverage'],
                   high=sum(e['severity'] >= 3 for e in analysis['evidence']))
        memory = self.app.memory.recall(task['source'],analysis)
        run['history_hits'] = [s for s in memory['signals'] if s['possible_repeat']]
        run['history_warnings'] = memory['warnings']
        # Compare the same monitored indicators even when this window has no new logs.
        rows=self.app.intel.context(task['source'],before)['matches']
        prior={r['indicator']:r for r in task.get('intel_state',rows)}
        current={r['indicator']:r for r in rows}
        run['intel_changes']=[{'indicator':k,'before':prior.get(k,{}).get('verdict','unknown'),
                               'after':current.get(k,{}).get('verdict','unknown')} for k in sorted(set(prior)|set(current))
                              if prior.get(k)!=current.get(k)]
        task['intel_state']=rows
        run['attention'] = bool(run['intel_changes'] or run['history_hits'] or run['high'] or run['changed'] or run['repeat'] or run['after_action']
                                or run['partial'] or run.get('missing_baseline') or analysis['summary']['remote']
                                or analysis['summary']['success'])
        return analysis, comparison

    def _follow(self, task, run, child):
        if not run['attention']:
            return
        if task['schedule']['follow'] and child:
            try:
                result = self.app.agent.start(child, {'snapshot_id': run['snapshot_id'], 'budget': 2, 'max_depth': 1})
                run['follow'] = 'started' if result['status'] == 'running' else 'empty'
            except Exception:
                run['follow'] = 'skipped'
        if task['schedule']['notify'] and not task['source'].startswith('demo:'):
            if task['failures'] > 1:
                run['notice'] = 'muted'
            else:
                try:
                    run['notice'] = self.channels.send(run)
                except Exception:
                    run['notice'] = 'failed'
        with self.storage.connect() as db:
            db.execute('UPDATE watch_runs SET doc=? WHERE id=?', (dumps(run), run['id']))

    def tick(self):
        if not self.allowed():
            return
        now = int(self.clock())
        source = self.source()
        if source!=DEMO_SOURCE and (self.app.sources.offline() or not self.app.sources.selected()['enabled']):
            return
        with self.storage.connect() as db:
            rows = db.execute("""SELECT id FROM watch_tasks WHERE state='active' AND source=?
                AND due<=? AND expires<=? ORDER BY due LIMIT 10""", (source, now, now)).fetchall()
        for (task_id,) in rows:
            if self.shutdown.is_set() or not self.allowed():
                return
            try:
                self.run(task_id)
            except AppError:
                continue

    def start(self):
        if self.worker is not None:
            return

        def loop():
            while not self.shutdown.is_set():
                try:
                    self.tick()
                    self.app.workflows.tick()
                    self.app.exchange.taxii.tick()
                    self.app.desk.deliver_one(self.app.intel.scope())
                except Exception:
                    # A temporary storage or configuration error must not kill the scheduler.
                    self.shutdown.wait(POLL)
                    continue
                self.shutdown.wait(POLL)
        self.worker = threading.Thread(target=loop, name='watch-scheduler', daemon=True)
        self.worker.start()

    def stop(self):
        self.shutdown.set()
        if self.worker:
            self.worker.join(timeout=1)

    def history(self, task_id, source=None):
        with self.storage.connect() as db:
            task=self._task(db, task_id)
            if source is not None and json.loads(task[3])['source']!=source:
                raise AppError('请先切回该任务的来源平台。',409)
            rows = db.execute('SELECT doc FROM watch_runs WHERE task=? ORDER BY finished DESC,rowid DESC LIMIT 100',
                              (task_id,)).fetchall()
        return [json.loads(row[0]) for row in rows]

    def brief(self, day, source=None):
        if not isinstance(day, str) or not re.fullmatch(r'[0-9]{4}-[0-9]{2}-[0-9]{2}', day):
            raise AppError('日期格式错误。')
        source = self.source() if source is None else source
        with self.storage.connect() as db:
            rows = db.execute('SELECT doc FROM watch_daily WHERE source=? AND day=? ORDER BY target',
                              (source, day))
            return daily((json.loads(doc) for doc, in rows), day)

    def dashboard(self):
        now = int(self.clock())
        source = self.source()
        with self.storage.connect() as db:
            all_tasks = self.tasks(db)
            tasks = [t for t in all_tasks if t['source']==source]
            waiting = sum(1 for t in all_tasks if t['source']!=source and t['state']=='active')
            for task in tasks:
                if task['last']:
                    row = db.execute('SELECT doc FROM watch_runs WHERE id=?', (task['last'],)).fetchone()
                    task['last'] = json.loads(row[0])
                    task['last'].pop('refs', None)
        trend = [self.brief(day_key(now - i * DAY)) for i in reversed(range(7))]
        return {'now':now, 'source':source, 'tasks':tasks, 'waiting':waiting, 'trend':trend,
                'offline':source!=DEMO_SOURCE and self.app.sources.offline(), 'channel':self.channels.public()}
