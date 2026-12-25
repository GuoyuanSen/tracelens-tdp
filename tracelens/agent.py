"""Bounded, evidence-driven read-only investigations. No model or generic tool access."""
import copy
import threading
import time
import uuid

from .evidence import canonical_target
from .tdp import AppError

MAX_QUERIES = 8
MAX_DEPTH = 3
REMOTE_TYPES = ('c2', 'rat', 'trojan', 'botnet')
ACTIVE = ('running', 'stopping')


def snapshot_for(case, snapshot_id):
    for snap in case['snapshots']:
        if snap['id'] == snapshot_id:
            return snap
    raise AppError('调查快照不存在，请刷新后重试。', 409)


def priority(event, target, kind):
    """Only pursue direct endpoints or exact IP/domain indicators, never URL substrings."""
    if event['result'] == 'failed':
        return None
    endpoint = target in (event['src_ip'], event['dest_ip'])
    if not endpoint:
        try:
            if canonical_target(event['indicator'])[0] != target:
                return None
        except AppError:
            return None
    if event['type'] in REMOTE_TYPES:
        if kind == 'domain':
            return 0, '核查远控类记录中的域名是否还关联其他通信源'
        if target == event['src_ip']:
            return 1, '核查远控类记录中的通信源及其连接结果'
        return 3, '核查远控类记录的关联地址'
    if event['direction'] == 'lateral' and endpoint:
        return 2, '核实内网通信对端的角色和后续活动'
    if event['result'] == 'success' or event['severity'] >= 3:
        return 4, '核查高危或标记成功的记录所涉及的对象'
    return None


def observation(case, snap, depth):
    analysis = snap['analysis']
    summary = analysis['summary']
    coverage = analysis['coverage']
    findings = []
    if analysis['target_kind'] == 'domain':
        findings.append('域名命中仅表示关联，需核查对应主机。')
    else:
        if summary['remote']:
            findings.append('存在远控类主动连接记录。')
        if summary['success']:
            findings.append('有记录标记该主机为受害方且攻击成功。')
        if summary['lateral']:
            findings.append('存在由该主机发起的内网通信。')
    if not analysis['evidence']:
        findings = ['本次未返回可用证据。']
    return {'target': case['ip'], 'case_id': case['id'], 'snapshot_id': snap['id'], 'depth': depth,
            'time_from': analysis['time_from'], 'time_to': analysis['time_to'],
            'events': summary['events'], 'groups': summary['groups'], 'partial': coverage['partial'],
            'attention': bool(summary['remote'] or summary['success']),
            'finding': ''.join(findings) or '当前记录不足以确认主机失陷。',
            'support': [ref for h in analysis['hypotheses'] for ref in h['evidence'][:1]]}


class Plan:
    """An adaptive frontier. Candidate evidence always belongs to one specific parent snapshot."""
    def __init__(self, case, snap, options, memory=None, intel=None, telemetry=None):
        self.telemetry = telemetry
        self.intel = intel
        self.memory = memory
        limit = options.get('budget', 4)
        depth = options.get('max_depth', 2)
        assisted = options.get('use_ai', False)
        if type(limit) is not int or not 1 <= limit <= MAX_QUERIES:
            raise AppError('追加查询预算应为 1 至 %s 次。' % MAX_QUERIES)
        if type(depth) is not int or not 1 <= depth <= MAX_DEPTH:
            raise AppError('关联深度应为 1 至 %s 层。' % MAX_DEPTH)
        ai = snap.get('ai') or {}
        can_assist = (ai.get('structure_valid') and not ai.get('legacy') and ai.get('claims')
                      and not case['source'].startswith('demo:'))
        if type(assisted) is not bool or (assisted and not can_assist):
            raise AppError('仅可使用当前快照已确认生成的有效 AI 分析。')
        self.used = {case['ip']}
        self.queue = {}
        self.beyond = set()
        self.run = {'id': uuid.uuid4().hex, 'started_at': int(time.time()), 'status': 'running',
                    'budget': limit, 'max_depth': depth, 'used': 0, 'use_ai': assisted,
                    'root': observation(case, snap, 0), 'steps': [], 'current': None,
                    'reason': '', 'pending': [], 'remaining': 0, 'beyond_depth': 0}
        if telemetry:
            self.run['impact'] = telemetry.app.graph.impact(case['source'],snap['analysis'])
        supported = {ref for claim in ai.get('claims', []) if claim['status'] == 'supported'
                     for ref in claim['support']} if assisted else set()
        self.discover(case, snap, 0, supported)
        self.update()

    def discover(self, case, snap, depth, supported=()):
        analysis = snap['analysis']
        events = {e['ref']: e for e in analysis['evidence']}
        signals = self.memory.recall(case['source'],analysis,snap['id'])['signals'] if self.memory else []
        history_refs = {ref for match in signals for ref in match['refs']}
        observations = self.telemetry.hints(case['source'],analysis) if self.telemetry else {}
        if depth==0 and observations.get(analysis['ip']):
            self.run['root']['observations'] = observations[analysis['ip']]
        matches_by_target = {}
        if self.intel:
            local = self.intel.context(case['source'],analysis)
            matches_by_target = {x['indicator']:x for x in local['matches']
                                 if x['verdict'] in ('malicious','suspicious','conflict')}
        for relation in analysis['related_targets']:
            target, kind = canonical_target(relation['target'])
            if target in self.used:
                continue
            matches = []
            for ref in relation['evidence']:
                signal = priority(events[ref], target, kind)
                if signal:
                    matches.append((signal[0], ref, signal[1]))
            if not matches:
                continue
            if depth >= self.run['max_depth']:
                self.beyond.add(target)
                continue
            matches.sort()
            refs = [ref for _, ref, _ in matches]
            boosted = any(ref in supported for ref in refs)
            # Independent observations break ties. Repeated heartbeats do not raise urgency.
            previous = self.queue.get(target)
            origins = previous['origins'] if previous else set()
            origins.add(snap['id'])
            task = {'target': target, 'depth': depth + 1, 'why': matches[0][2],
                    'parent_id': case['id'], 'parent_target': case['ip'], 'parent_snapshot': snap['id'],
                    'refs': refs, 'ai_priority': boosted}
            task['memory_matches'] = [s['snapshot_id'] for s in signals if set(refs).intersection(s['refs'])]
            task['intelligence'] = matches_by_target.get(target)
            task['observations'] = observations.get(target, [])
            rank = (not bool(history_refs.intersection(refs)), not bool(task['intelligence']),
                    not bool(task['observations']),
                    not boosted, matches[0][0], depth)
            if not previous or rank < previous['rank']:
                self.queue[target] = {'task': task, 'rank': rank, 'origins': origins}

    def finish(self, status, reason):
        self.run.update(status=status, reason=reason, ended_at=int(time.time()), current=None)

    def update(self):
        run = self.run
        ordered = sorted(self.queue.values(), key=lambda c: (
            *c['rank'][:-1], -len(c['origins']), c['rank'][-1], c['task']['target']))
        run['pending'] = [c['task'] for c in ordered[:4]]
        run['remaining'] = len(ordered)
        run['beyond_depth'] = len(self.beyond.difference(self.used, self.queue))
        if not ordered:
            self.finish('finished', '达到关联深度上限。' if run['beyond_depth'] else '没有更多符合条件的未查对象。')
        elif run['used'] >= run['budget']:
            self.finish('finished', '已用完追加查询预算，仍有未查线索。')

    def take(self):
        task = self.run['pending'][0]
        self.used.add(task['target'])
        del self.queue[task['target']]
        self.run['used'] += 1
        self.run['current'] = task
        self.run['pending'] = self.run['pending'][1:]
        self.run['remaining'] -= 1
        return task

    def record(self, child):
        task = self.run['current']
        snap = child['snapshots'][0]
        self.run['steps'].append({**task, **observation(child, snap, task['depth'])})
        self.run['current'] = None
        self.discover(child, snap, task['depth'])
        self.update()


class Investigator:
    """One local worker at a time. A stop request never starts another query."""
    def __init__(self, storage, pivot, memory=None, intel=None, telemetry=None):
        self.telemetry = telemetry
        self.intel = intel
        self.memory = memory
        self.storage = storage
        self.pivot = pivot
        self.lock = threading.Lock()
        self.active_id = None
        self.cancel = threading.Event()
        with self.storage.connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS investigation_lease (
                slot INTEGER PRIMARY KEY, run_id TEXT NOT NULL, expires INTEGER NOT NULL, cancelled INTEGER NOT NULL)''')

    @staticmethod
    def claim_in(db,run_id):
        now = int(time.time())
        db.execute('DELETE FROM investigation_lease WHERE expires<=?', (now,))
        if db.execute('SELECT 1 FROM investigation_lease').fetchone():
            raise AppError('当前工作区已有自主调查正在执行。', 409)
        db.execute('INSERT INTO investigation_lease VALUES (1,?,?,0)', (run_id, now + 180))

    def _claim(self, run_id):
        with self.storage.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            self.claim_in(db,run_id)

    def _release(self, run_id):
        with self.storage.connect() as db:
            db.execute('DELETE FROM investigation_lease WHERE run_id=?', (run_id,))

    def _continue(self, run_id):
        with self.storage.connect() as db:
            return bool(db.execute('UPDATE investigation_lease SET expires=? WHERE run_id=? AND cancelled=0',
                                   (int(time.time())+180, run_id)).rowcount)

    def start(self, case, body, authorize=None):
        if set(body) - {'snapshot_id', 'budget', 'max_depth', 'use_ai'}:
            raise AppError('不支持自定义查询对象或参数。')
        snap = snapshot_for(case, body.get('snapshot_id'))
        plan = Plan(case, snap, body, self.memory, self.intel, self.telemetry)
        run = plan.run
        with self.lock:
            if self.active_id:
                raise AppError('已有自主调查正在执行，请等它结束或先停止。', 409)

            def attach(item):
                origin = snapshot_for(item, snap['id'])
                origin.setdefault('agent_runs', []).append(run)
            if run['status'] == 'running':
                self._claim(run['id'])
            try:
                self.storage.mutate(case['id'], attach)
            except Exception:
                self._release(run['id'])
                raise
            initial = copy.deepcopy(run)
            if run['status'] == 'running':
                self.active_id = run['id']
                self.cancel.clear()
                worker = threading.Thread(target=self._execute, args=(plan,authorize), daemon=True)
                try:
                    worker.start()
                except RuntimeError:
                    self._release(run['id'])
                    self.active_id = None
                    plan.finish('failed', '无法启动调查，请稍后重试。')
                    self._save(run)
                    raise AppError(run['reason'], 503) from None
            return initial

    def stop(self, case, body):
        snap = snapshot_for(case, body.get('snapshot_id'))
        run_id = body.get('run_id')
        if not run_id or not any(r['id'] == run_id for r in snap.get('agent_runs', [])):
            raise AppError('此调查已不在运行，请刷新查看结果。', 409)
        with self.lock, self.storage.connect() as db:
            if not db.execute('UPDATE investigation_lease SET cancelled=1 WHERE run_id=? AND expires>?',
                              (run_id, int(time.time()))).rowcount:
                raise AppError('此调查已不在运行，请刷新查看结果。', 409)
            if self.active_id == run_id:
                self.cancel.set()
        return {'status': 'stopping'}

    def read(self, case_id):
        """Annotate persisted work after service restarts without replaying any query."""
        with self.lock:
            case = self.storage.get(case_id)
            with self.storage.connect() as db:
                lease = db.execute('SELECT run_id, cancelled FROM investigation_lease WHERE expires>?',
                                   (int(time.time()),)).fetchone()
            for snap in case['snapshots']:
                for run in snap.get('agent_runs', []):
                    if run['status'] in ACTIVE:
                        if not lease or run['id'] != lease[0]:
                            run.update(status='interrupted', reason='服务已中断，未自动重试。请核对最后一条查询。')
                        elif lease[1]:
                            run['status'] = 'stopping'
        return case

    def _save(self, run):
        def update(item):
            runs = snapshot_for(item, run['root']['snapshot_id'])['agent_runs']
            for index, previous in enumerate(runs):
                if previous['id'] == run['id']:
                    runs[index] = run
                    return
            raise AppError('自主调查记录不存在。', 409)
        self.storage.mutate(run['root']['case_id'], update)

    def _execute(self, plan, authorize):
        run = plan.run
        try:
            while run['status'] == 'running':
                if self.cancel.is_set() or not self._continue(run['id']):
                    self.cancel.set()
                    break
                if authorize is not None and not authorize():
                    plan.finish('stopped', 'MCP 授权已变化，停止后续查询。')
                    break
                task = plan.take()
                self._save(run)
                parent = self.storage.get(task['parent_id'])
                if self.cancel.is_set():
                    run['used'] -= 1
                    run['remaining'] += 1
                    run['pending'].insert(0, task)
                    break
                child = self.pivot(parent, task['parent_snapshot'], task['target'], task['refs'])
                plan.record(child)
            if self.cancel.is_set():
                plan.finish('stopped', '已按要求停止，已保存返回的证据。')
        except Exception as exc:
            # Transport and malformed log details can contain secrets. Never persist their text.
            if run['current']:
                run['steps'].append({**run['current'], 'error': True})
            reason = '只读查询未完成，请检查来源平台、连接及权限。'
            if isinstance(exc, AppError) and exc.status == 409:
                reason = '调查来源或快照已发生变化。'
            plan.finish('failed', reason)
        finally:
            try:
                self._save(run)
            finally:
                with self.lock:
                    self.active_id = None
                    self._release(run['id'])
