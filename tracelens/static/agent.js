import {esc, stamp, localInput, inputField, badge, icon, examples} from './ui.js';

const statuses = {
  running: ['执行中', 'blue'], stopping: ['正在停止', 'orange'], stopped: ['已停止', 'outline'],
  finished: ['已结束', 'green'], failed: ['未完成', 'red'], interrupted: ['已中断', 'orange'],
};

export function isActive(run) {
  return run?.status === 'running' || run?.status === 'stopping';
}

export function agentForm(source, snap, range, seed='') {
  const demo = source.startsWith('demo:');
  const ai = snap?.ai;
  const canUseAI = !demo && ai?.structure_valid && !ai.legacy && ai.claims?.length;
  return `<form id="agent-form" class="panel agent-form">
    <div class="panel-header"><h2>${snap ? '从这份快照开始' : '调查范围'}</h2>${badge('只读查询', 'green')}</div>
    <div class="panel-body">
      <div class="form-grid">
        ${snap ? `<div class="field full"><strong class="ip">${esc(snap.analysis.ip)}</strong>
          <small>沿用所选快照的时间范围，从已保存的证据开始，不重复查询起点。</small></div>` :
          `<div class="field full"><label for="agent-target">起始对象</label>
            <input id="agent-target" name="ip" placeholder="IPv4、IPv6 或完整域名" required
              value="${esc(seed || (demo ? '192.0.2.10' : ''))}" maxlength="253" autocomplete="off">
            ${demo ? `<div class="presets">${examples.map(([ip,host,label])=>
              `<button type="button" data-action="preset" data-ip="${ip}" title="${host} · ${ip}" aria-pressed="${(seed||examples[0][0])===ip}">${label}</button>`).join('')}</div>` : ''}
          </div>
          <div class="range-options full">
            <strong>查询窗口</strong>
            <div class="presets">${[[24,'24 小时'],[72,'3 天'],[168,'7 天']].map(([hours,label])=>
              `<button type="button" data-action="range" data-hours="${hours}" aria-pressed="${range.time_to-range.time_from===hours*3600}">${label}</button>`).join('')}</div>
          </div>
          ${inputField('开始时间', 'time_from', localInput(range.time_from), 'datetime-local', '', 'required')}
          ${inputField('结束时间', 'time_to', localInput(range.time_to), 'datetime-local', '本机时区，最长 31 天', 'required')}`}
        ${inputField('追加查询上限', 'budget', 4, 'number', '1–8 次，不含起始对象', 'min="1" max="8" required')}
        <div class="field"><label for="max-depth">关联深度</label>
          <select id="max-depth" name="max_depth">
            <option value="1">1 层 · 直接关联</option><option value="2" selected>2 层 · 继续核查</option>
            <option value="3">3 层 · 扩展调查</option>
          </select><small>起始对象为第 0 层</small>
        </div>
        ${canUseAI ? `<label class="check full"><input type="checkbox" name="use_ai">优先核查已有 AI 分析中支持判断的证据。只调整顺序，不重新发送数据。</label>` : ''}
      </div>
      <div class="agent-scope"><strong>${demo ? '合成数据演练' : esc(source)}</strong>
        <p>${demo ? '仅使用本地演练记录。' : '仅向此 TDP 查询窗口内的关联日志。'}自动保存关联档案，不调用模型或执行处置。离开页面后服务会继续执行，可回到档案停止。</p>
      </div>
      <button class="button primary" type="submit">${icon('agent')} ${snap ? '从快照启动' : '启动自主调查'} →</button>
      <p role="alert" class="inline-error"></p>
    </div></form>`;
}

export function agentPage(config, range, cases, seed) {
  const recent = cases.filter(c => c.agent_snapshot).slice(0, 6);
  const source = config.mode === 'demo' ? 'demo:' : config.tdp_url;
  const entry = agentForm(source, null, range, seed);
  return `<div class="agent-layout">
    ${entry}
    <section class="panel plan">
      <div class="panel-header"><h2>调查计划</h2>${badge('本地规则', 'outline')}</div>
      <div class="plan-visual">
        <svg viewBox="0 0 360 100" role="img" aria-label="从单一起点扩展到多个线索，最后汇总证据">
          <path d="M44 50C120 50 99 16 173 16S246 50 316 50 M44 50H316 M44 50C120 50 99 84 173 84S246 50 316 50"/>
          ${[[44,50],[173,16],[173,50],[173,84],[316,50]].map(([x,y])=>`<circle cx="${x}" cy="${y}" r="7"/>`).join('')}
        </svg>
        <div><span>起始对象</span><span>关联查询</span><span>证据汇总</span></div>
      </div>
      <ol class="agent-plan">
        <li><strong>核查起始对象</strong><p>区分通信方向与攻击角色，记录可复核的证据编号。</p></li>
        <li><strong>逐步追查关联对象</strong><p>从远控、内网通信和高危记录中选择 IP 或域名。每次返回后重新排序，跳过已查对象。</p></li>
        <li><strong>汇总证据和缺口</strong><p>达到限制或没有新线索时停止，列出优先核查对象、未查线索和数据缺口。</p></li>
      </ol>
    </section>
  </div>
  ${recent.length ? `<section class="panel agent-recent">
    <div class="panel-header"><h2>最近的自主调查</h2><a href="#cases">全部档案 →</a></div>
    ${recent.map(c => `<a href="#case/${esc(c.id)}/agent/${esc(c.agent_snapshot)}">
      <strong class="ip">${esc(c.ip)}</strong>${badge(c.source.startsWith('demo:') ? '合成演练' : 'TDP', 'outline')}
      <small>${stamp(c.updated_at)}</small><span>查看进度 →</span></a>`).join('')}
  </section>` : ''}`;
}

function refs(caseId, snapshot, evidence) {
  if (!evidence.length) return '';
  const list = evidence.slice(0, 4).map(ref =>
    `<button class="ref" data-action="agent-evidence" data-case="${esc(caseId)}" data-snapshot="${esc(snapshot)}" data-ref="${esc(ref)}">${esc(ref)} ↗</button>`);
  if (evidence.length > 4) list.push(`<small>等 ${evidence.length} 条</small>`);
  return list.join(' ');
}

function stepView(step, index) {
  const {case_id: id, snapshot_id: snap, target} = step;
  const origin = index ? `<div class="agent-source">来自 ${esc(step.parent_target)}
    ${refs(step.parent_id, step.parent_snapshot, step.refs)}</div>` : '';
  return `<li class="agent-step" id="step-${index}">
    <div class="agent-target"><strong class="ip">${esc(target)}</strong>
      ${badge(index ? '第 ' + step.depth + ' 层' : '起点')}
      ${step.observations?.length ? `<a href="#fusion/${encodeURIComponent(step.target)}/${step.time_from}/${step.time_to}">${badge('DNS / 终端证据','green')}</a>` : ''}
      ${step.intelligence ? badge(step.intelligence.verdict==='conflict'?'情报冲突':'情报关联','orange') : ''}
      ${step.memory_matches?.length ? badge('历史事件关联','orange') : ''}
      ${step.ai_priority ? badge('AI 引用优先', 'blue') : ''}
      ${step.attention ? badge('优先核查', 'orange') : ''}
      ${step.partial ? badge('覆盖不足', 'orange') : ''}
      ${step.error ? badge('未完成', 'red') : ''}
    </div>
    ${index ? `<p>${esc(step.why)}</p>${origin}` : ''}
    ${id ? `<div class="agent-result"><p>${esc(step.finding)} ${refs(id, snap, step.support)}</p>
      <div>${step.events} 条记录 · ${step.groups} 个归并事件
        <a href="#case/${esc(id)}/overview/${esc(snap)}">查看快照 →</a>
      </div></div>` : '<p>未取得可用结果，不能据此排除风险。</p>'}
  </li>`;
}

function agentReview(run) {
  const done = [run.root, ...run.steps.filter(step => !step.error)];
  const flagged = done.filter(step => step.attention);
  const gaps = done.filter(step => step.partial);
  return `<section class="panel">
    <div class="panel-header"><h2>核查摘要</h2>${icon('shield')}</div>
    <div class="panel-body agent-review">
      <h3>优先核查 · ${flagged.length}</h3>
      ${flagged.length ? flagged.map(s => `<a class="focus-host" href="#case/${esc(s.case_id)}/overview/${esc(s.snapshot_id)}">${icon('monitor')} <span class="ip">${esc(s.target)}</span>${icon('arrow')}</a>`).join('') :
        '<p>暂无明确受害成功或主动远控连接的字段证据。</p>'}
      ${gaps.length ? `<h3>覆盖不完整或未知</h3><p>${gaps.map(s => esc(s.target)).join('、')}。请缩短窗口补查，并确认采集与权限。</p>` : ''}
      <h3>需要人工确认</h3><p>核对终端进程、登录记录和业务用途。域名命中或通信关联不能单独证明主机失陷。</p>
    </div>
  </section>`;
}

export function agentPanel(source, snap, selected) {
  const runs = snap.agent_runs || [];
  const run = runs.find(r => r.id === selected) || runs.at(-1);
  if (!run) return agentForm(source, snap);
  const active = isActive(run);
  const complete=[run.root,...run.steps.filter(step=>!step.error)];
  const attention=complete.filter(step=>step.attention).length;
  const gaps=complete.filter(step=>step.partial).length;
  const latest=runs.at(-1);
  const history = runs.length < 2 ? '' : `<select aria-label="调查轮次" id="agent-history">
    ${runs.map((r, i) => `<option value="${esc(r.id)}" ${run === r ? 'selected' : ''}>
      第 ${i + 1} 次 · ${stamp(r.started_at)} · ${statuses[r.status][0]}</option>`).join('')}
  </select>`;
  return `<section class="run-summary panel">
    <div class="run-title">
      <h2>${icon('agent')} 自主调查</h2>${badge(...statuses[run.status])}
      <small>${run.use_ai ? '已有 AI 引用优先' : '本地规则'} · 深度上限 ${run.max_depth} 层</small>
      ${history}
      ${isActive(latest) && latest!==run ? `<button class="button small" data-action="agent-latest">查看进行中的调查</button>` : ''}
      ${run.status === 'running' ? `<button class="button small stop" data-action="agent-stop" data-id="${esc(run.id)}">${icon('stop')} 停止调查</button>` : ''}
    </div>
    <div class="run-metrics">
      <div><span>追加查询</span><strong>${run.used}<small> / ${run.budget}</small></strong>
        <progress max="${run.budget}" value="${run.used}" aria-label="已用查询预算"></progress></div>
      <div><span>已查对象</span><strong>${complete.length}</strong></div>
      <div class="${attention?'alert':''}"><span>优先核查</span><strong>${attention}</strong></div>
      <div class="${gaps?'alert':''}"><span>覆盖不足</span><strong>${gaps}</strong></div>
      <div><span>待查线索</span><strong>${run.remaining}</strong></div>
    </div>
    <div class="agent-progress" role="status">
      ${run.current ? `<span>${active ? '<span class="spinner"></span> 正在核查' : '结果未确认'} <strong class="ip">${esc(run.current.target)}</strong> · ${esc(run.current.why)}</span>` : ''}
      <span>${esc(run.reason || (run.status === 'stopping' ? '当前请求结束后停止。' : run.current ? '' : '按证据选择下一个对象…'))}</span>
      <p id="agent-error" role="alert" class="inline-error"></p>
    </div>
  </section>
  <div class="agent-layout agent-results">
    <section class="panel">
      <div class="panel-header"><h2>调查过程</h2><small>点击证据编号查看原始记录</small></div>
      ${run.impact?`<div class="ti-inline"><strong>起点影响范围</strong> 有记录支持 ${run.impact.confirmed} 台 · 待核实 ${run.impact.possible} 台 · 关联文件 ${run.impact.files} 个 · 历史档案 ${run.impact.cases} 份
        ${run.impact.truncated?badge('覆盖有限','orange'):''}<a href="#graph/${encodeURIComponent(run.root.target)}/${run.root.time_from}/${run.root.time_to}">查看关系图谱 ↗</a></div>`:''}
      <ol class="agent-track">${[run.root, ...run.steps].map(stepView).join('')}</ol>
    </section>
    <aside class="stack">
      ${agentReview(run)}
      ${run.remaining || run.beyond_depth ? `<section class="panel">
        <div class="panel-header"><h2>未查线索</h2><small>${run.remaining} 个待查 · ${run.beyond_depth} 个超出层数</small></div>
        <div class="panel-body agent-review">
          ${run.pending.map(task => `<div><strong class="ip">${esc(task.target)}</strong><p>${esc(task.why)}</p></div>`).join('')}
          ${run.remaining > run.pending.length ? '<p>仅展示优先级最高的四项。</p>' : ''}
          ${run.beyond_depth ? '<p>可打开关联快照继续人工调查。</p>' : ''}
        </div></section>` : ''}
      ${!isActive(runs.at(-1)) ? `<details class="agent-again panel"><summary>用这份快照重新调查</summary>${agentForm(source, snap)}</details>` : ''}
    </aside>
  </div>`;
}
