import {esc,stamp,badge,icon} from './ui.js';

const labels={
  list_playbook_templates:'模板目录',get_playbook_template:'模板摘要',list_installed_templates:'已安装模板',
  get_operations_overview:'运营总览',get_playbook_metrics:'剧本统计',get_node_metrics:'节点指标',
  get_role_contributions:'角色贡献',get_workflow_efficiency:'协作效率',get_operations_trends:'运营趋势',
  get_workflow_bottlenecks:'优化建议',
  list_my_tasks:'我的待办',list_review_queue:'待审批',list_issued_tasks:'我发起的任务',list_overdue_tasks:'超时任务',
  get_approval_status:'审批状态',get_task_activity:'协作事件',get_task_stats:'协作统计',list_task_notices:'任务通知',
  list_playbooks:'剧本列表',get_playbook:'剧本结构',validate_playbook:'剧本校验',run_playbook:'启动剧本',
  get_playbook_status:'剧本进度',get_playbook_steps:'剧本步骤',get_playbook_report:'剧本报告',stop_playbook:'停止剧本',
  get_investigation_score:'调查质量',get_evaluation_details:'评分依据',get_replay_timeline:'回放时间线',
  get_replay_step:'步骤摘要',list_evaluation_cases:'评测案例',get_model_comparison:'效果对比',
  get_agent_performance:'角色表现',get_quality_trends:'质量趋势',
  list_agent_profiles:'角色配置列表',get_agent_profile:'角色能力',list_agent_teams:'团队列表',
  get_agent_team:'团队编排',get_model_status:'模型状态',get_model_usage:'模型用量',
  list_agents:'调查团队',start_collaborative_investigation:'启动协同调查',get_investigation_plan:'协同计划',
  get_agent_tasks:'角色进度',get_agent_findings:'协同发现',get_evidence_conflicts:'证据冲突',
  get_collaborative_report:'协同报告',stop_collaborative_investigation:'停止协同调查',
  get_entity_graph:'关系图谱',get_graph_neighbors:'相邻对象',find_evidence_path:'证据路径',get_affected_assets:'关联终端',
  get_graph_evidence:'图谱证据',get_stix_object:'STIX 对象',list_intel_collections:'订阅集合',get_intel_sync_status:'同步状态',
  search_dns_logs:'DNS 查询',get_dns_blocks:'DNS 拦截',get_domain_hosts:'域名关联主机',get_endpoint_info:'终端信息',
  get_endpoint_alerts:'终端告警',get_process_tree:'进程树',get_file_evidence:'文件证据',get_endpoint_actions:'处置记录',
  compare_intelligence:'来源对比',get_unified_timeline:'统一时间线',
  list_data_sources:'数据源列表',get_source_health:'来源状态',lookup_indicator:'情报查询',
  get_intelligence_history:'情报历史',get_intelligence_conflicts:'判定冲突',get_indicator_relations:'指标关联',
  search_similar_cases:'相似案例', get_entity_memory:'实体记忆', get_incident_history:'历史确认事件',
  compare_cases:'案例对比', search_knowledge:'检索知识', get_knowledge:'知识依据',
  get_security_overview:'安全态势', list_alert_hosts:'告警主机', investigate_host:'主机调查',
  investigate_domain:'域名调查', start_investigation:'启动自主调查', get_investigation_status:'调查进度',
  get_evidence:'证据摘要', search_cases:'搜索档案', get_case:'档案详情', list_watch_tasks:'值守任务',
  get_watch_history:'复查历史', get_daily_brief:'每日简报',
};
const outcomes={ok:'成功',denied:'拒绝',failed:'失败',pending:'执行中',limited:'限流'};
const pages={connect:'接入配置',policy:'工具与数据权限',tokens:'访问令牌',debug:'在线调试',audit:'调用审计'};

function snippet(connection,client) {
  const remote=connection.transport==='http';
  if(client==='codex') {
    const settings=remote?[
      'url = '+JSON.stringify(connection.url),
      'bearer_token_env_var = "TRACELENS_MCP_TOKEN"',
    ]:[
      'command = '+JSON.stringify(connection.command),
      'args = '+JSON.stringify(connection.args),
      'env_vars = ["TRACELENS_MCP_TOKEN"]',
    ];
    return ['[mcp_servers.tracelens]',...settings].join('\n');
  }
  const spec=remote?{type:'http',url:connection.url,headers:{Authorization:'Bearer <YOUR_TOKEN>'}}:
    {command:connection.command,args:connection.args,env:{TRACELENS_MCP_TOKEN:'<YOUR_TOKEN>'}};
  return JSON.stringify({mcpServers:{tracelens:spec}},null,2);
}

function connect(data,client) {
  const remote=data.connection.transport==='http';
  return `<div class="mcp-grid">
    <section class="panel"><div class="panel-header"><h2>客户端配置</h2>
      <div class="presets">${[['codex','Codex'],['claude',remote?'Claude Code':'Claude Desktop']].map(([id,title])=>
        `<button data-action="mcp-client" data-key="${id}" aria-pressed="${client===id}">${title}</button>`).join('')}</div>
    </div><div class="panel-body">
      <div class="mcp-line">${badge(remote?'Streamable HTTP':'stdio','green')}
        <span>${remote?'使用 HTTPS 和独立 Bearer 令牌':'由客户端启动独立进程，无需启动浏览器'}</span></div>
      <pre id="mcp-snippet" class="code">${esc(snippet(data.connection,client))}</pre>
      <div class="actions"><button data-action="mcp-copy" data-key="mcp-snippet" class="button">复制配置</button>
      <button class="button ghost" data-action="mcp-tab" data-key="tokens">管理令牌 →</button></div>
      <p class="subtitle">${client==='codex'?'将片段放入 ~/.codex/config.toml，在客户端的环境中设置 TRACELENS_MCP_TOKEN 并重启客户端。':
        '将占位符替换为自己的令牌，合并到客户端的 MCP 配置。请勿分享含令牌的配置文件。'}</p>
      ${remote?'<p class="subtitle">Team 需先信任网关的 HTTPS 证书。当前仅支持能够配置 Bearer 请求头的客户端。</p>':''}
    </div></section>
    <aside class="panel"><div class="panel-header"><h2>首次接入</h2>${icon('shield')}</div>
      <ol class="mcp-steps">
        <li>先在 <button data-action="mcp-tab" data-key="debug">在线调试</button> 中试跑合成案例，调试不会读取真实平台。</li>
        <li>启用 MCP，在 <button data-action="mcp-tab" data-key="policy">权限设置</button> 选择工具和查询上限。新工作区默认选择 83 个只读工具。</li>
        <li>创建客户端专用令牌，保存配置，在客户端刷新工具列表。</li>
      </ol>
      <div class="mcp-example">可以这样问<p>用 TraceLens 查看今天的值守简报，列出需要复核的对象和证据档案。</p></div>
    </aside></div>`;
}

function policyForm(data) {
  const p=data.policy;
  return `<form id="mcp-policy" class="mcp-grid">
    <section class="panel"><div class="panel-header"><h2>工具管理</h2><small>新增档案的工具需同时取得令牌授权</small></div>
      ${data.definitions.map(tool=>`<label class="mcp-tool">
        <input type="checkbox" name="tool" value="${tool.name}" ${p.tools.includes(tool.name)?'checked':''}>
        <span><strong>${labels[tool.name]}</strong> <code>${tool.name}</code><small>${esc(tool.description)}</small></span>
        ${data.write_tools.includes(tool.name)?badge('本地写入','orange'):badge('只读','outline')}
      </label>`).join('')}
    </section>
    <aside class="panel mcp-policy"><div class="panel-header"><h2>数据安全与预算</h2>${icon('shield')}</div>
    <div class="panel-body">
      <label class="check"><input name="live" type="checkbox" ${p.live?'checked':''}> 允许签发真实平台令牌</label>
      <label class="check"><input name="mask" type="checkbox" ${p.mask?'checked':''}> 强制隐藏真实 IP 和域名</label>
      <p class="subtitle">对象代号在同一令牌下可用于继续查询。完整地址需在创建令牌时另行授权。</p>
      <div class="form-grid">${[['hours','查询窗口（小时）',168],['rows','单次最多返回',50],['budget','追加查询次数',8],['rpm','每分钟调用次数',120]].map(([key,label,max])=>
        `<label class="field">${label}<input type="number" required name="${key}" min="1" max="${max}" value="${p[key]}"><small>1–${max}</small></label>`).join('')}</div>
      <label class="check"><input type="checkbox" name="consent"> 如开启真实访问，我确认允许客户端及其模型接收授权范围内的数据。</label>
      <p class="subtitle">${data.live_ready?'当前平台 '+esc(data.live_source)+'，切换来源后原授权不能用于新平台。':'真实访问需要先退出演练并配置 TDP。'}</p>
      <p role="alert" class="inline-error"></p>
      <button class="button primary" type="submit">保存权限</button>
    </div></aside></form>`;
}

function tokens(data) {
  return `<section class="panel">
    <div class="panel-header"><h2>访问令牌</h2><button class="button primary" data-action="mcp-new" ${data.policy.enabled?'':'disabled'}>＋ 创建令牌</button></div>
    <div class="panel-body"><p class="subtitle">每个客户端单独配置。令牌仅在创建时显示一次，撤销后无法再次使用。${data.policy.enabled?'':'请先启用 MCP。'}</p></div>
    ${data.tokens.length?`<div class="table-wrap"><table><thead><tr><th>客户端</th><th>权限上限</th><th>有效期至</th><th>最近访问</th><th>状态</th><th></th></tr></thead>
      <tbody>${data.tokens.map(t=>`<tr><td>${esc(t.name)}<small class="cell-secondary">${t.id.slice(0,8)}</small></td>
      <td>${t.mode==='demo'?'合成演练':t.unmasked?'真实 · 可见地址':'真实 · 脱敏'} · ${t.writes?'允许调查':'只读'}${t.collab_start?' · 协同启动':''}${t.collab_stop?' · 协同停止':''}${t.playbook_start?' · 剧本启动':''}${t.playbook_stop?' · 剧本停止':''}</td>
      <td>${stamp(t.expires)}</td><td>${t.seen?stamp(t.seen):'尚未访问'}</td>
      <td>${t.revoked?badge('已撤销'):t.active?badge('有效','green'):badge('已过期','orange')}</td>
      <td>${t.active?`<button class="button small stop" data-action="mcp-revoke" data-id="${t.id}">撤销</button>`:''}</td></tr>`).join('')}</tbody></table></div>`:
      '<div class="empty"><h3>尚无接入令牌</h3><p>可先创建一个短期演练令牌。</p></div>'}
  </section>`;
}

function tokenForm(data) {
  const live=data.live_ready && data.policy.live;
  const writes=data.write_tools.some(t=>data.policy.tools.includes(t));
  return `<form class="watch-form" id="mcp-token">
    <label class="field">客户端名称<input name="name" required maxlength="48" placeholder="例如 Codex · 演练"></label>
    <div class="form-grid"><label class="field">数据范围<select id="mcp-mode" name="mode"><option value="demo">合成演练</option>
      <option value="live" ${live?'':'disabled'}>当前真实 TDP</option></select></label>
    <label class="field">有效天数<input type="number" value="7" name="days" min="1" max="90" required></label></div>
    <label class="check"><input type="checkbox" name="writes" ${writes?'':'disabled'}>允许写入工具新增调查档案</label>
    <label class="check"><input type="checkbox" name="collab_start" ${data.policy.tools.includes('start_collaborative_investigation')?'':'disabled'}>额外允许启动协同调查</label>
    <label class="check"><input type="checkbox" name="collab_stop" ${data.policy.tools.includes('stop_collaborative_investigation')?'':'disabled'}>额外允许停止本令牌启动的协同调查</label>
    <label class="check"><input type="checkbox" name="playbook_start" ${data.policy.tools.includes('run_playbook')?'':'disabled'}>允许用当前已发布且启用的剧本版本分析已存快照</label>
    <label class="check"><input type="checkbox" name="playbook_stop" ${data.policy.tools.includes('stop_playbook')?'':'disabled'}>允许停止本令牌启动的剧本</label>
    <div id="mcp-live-grant" hidden>
      <div class="callout warning">工具返回内容可能传到外部 AI 服务。请核实接收方与组织的数据使用政策。</div>
      <label class="check"><input type="checkbox" name="consent">授权此客户端处理 ${esc(data.live_source)} 的真实数据摘要</label>
      ${data.policy.mask?'<small>客户端将收到脱敏后的地址代号。</small>':'<label class="check"><input type="checkbox" name="show_targets">我确认允许返回完整 IP 和域名。</label>'}
    </div>
    <p class="inline-error" role="alert"></p>
    <div class="actions"><button class="button primary" type="submit">创建令牌</button><button class="button" type="button" data-action="close">取消</button></div>
  </form>`;
}

function audit(data) {
  const actors=new Map(data.tokens.map(t=>[t.id,t.name]));
  return `<section class="panel"><div class="panel-header"><h2>调用审计</h2><small>最近 100 条 · 不存储参数或响应正文</small></div>
    ${data.audit.length?`<div class="table-wrap"><table><thead><tr><th>时间</th><th>客户端</th><th>传输</th><th>工具</th><th>耗时</th><th>结果</th></tr></thead>
      <tbody>${data.audit.map(row=>`<tr><td>${stamp(row.at)}</td>
        <td>${esc(actors.get(row.actor)||'在线调试')}</td><td>${esc(row.transport)}</td><td><code>${esc(row.tool)}</code></td>
        <td>${row.ms==null?'—':row.ms+' ms'}</td><td>${badge(outcomes[row.status]||'待确认',row.status==='ok'?'green':'orange')}</td></tr>`).join('')}</tbody>
      </table></div>`:'<div class="empty">尚无调用。可在在线调试中试跑工具。</div>'}
    </section>`;
}

function debug(data,key) {
  const tool=data.definitions.find(t=>t.name===key);
  return `<section class="panel">
    <div class="panel-header"><h2>在线调试</h2>${badge('隔离演练 · 不访问真实数据','orange')}</div>
    <div class="panel-body mcp-grid">
      <form id="mcp-preview" class="watch-form">
        <label class="field">选择工具<select id="mcp-method" name="name">${data.definitions.map(t=>
          `<option value="${t.name}" ${key===t.name?'selected':''}>${labels[t.name]} · ${t.name}</option>`).join('')}</select></label>
        <span>${esc(tool.description)}</span>
        <label class="field">参数 JSON · 留空时自动填入演练样例<textarea name="args" spellcheck="false" placeholder="使用默认演练参数"></textarea></label>
        <details><summary>查看参数定义</summary><pre class="code">${esc(JSON.stringify(tool.inputSchema,null,2))}</pre></details>
        <small>使用独立临时档案及默认限制。可在 MCP 停用时调试全部工具，不消耗外部客户端配额。</small>
        <p class="inline-error" role="alert"></p><button type="submit" class="button primary">运行演练</button>
      </form>
      <div class="mcp-output"><h3>结构化结果</h3><pre class="code" id="mcp-result" role="status">等待执行…</pre></div>
    </div>
  </section>`;
}

export function createMcpUI({api,modal,toast}) {
  let data, page='connect', client='codex', tool='get_daily_brief', version=0;
  const current=()=>location.hash==='#mcp';
  function render() {
    if(!current()) return;
    const {policy:p,now}=data;
    const active=data.tokens.filter(t=>t.active && t.seen && t.seen>=now-600);
    const panel={connect:()=>connect(data,client),policy:()=>policyForm(data),tokens:()=>tokens(data),
      debug:()=>debug(data,tool),audit:()=>audit(data)}[page];
    document.querySelector('#main').innerHTML=`<div class="page-heading"><div><h1>MCP 管理中心</h1>
      <p class="subtitle">为 AI 客户端分配工具和数据权限，查看每一次工具调用。</p></div>
      <div class="actions"><button class="button" data-action="mcp-refresh">${icon('refresh')} 刷新</button>
      <button class="button ${p.enabled?'stop':'primary'}" data-action="mcp-toggle">${p.enabled?'停用 MCP':'启用 MCP'}</button></div></div>
      <section class="panel mcp-summary">
        <div><span>服务状态</span><strong class="${p.enabled?'mcp-on':''}">${p.enabled?'已启用':'已停用'}</strong><small>${data.connection.transport==='http'?'Streamable HTTP':'本机 stdio'}</small></div>
        <div><span>已开放工具</span><strong>${p.tools.length} <small>/ ${data.definitions.length}</small></strong><small>${p.live?'允许单独授权真实数据':'仅限合成演练'}</small></div>
        <div><span>近期活跃令牌</span><strong>${active.length}</strong><small>过去 10 分钟</small></div>
        <div><span>工具调用</span><strong>${data.calls}</strong><small>近 24 小时 · 不含调试</small></div>
      </section>
      <div class="tabs mcp-tabs">${Object.entries(pages).map(([k,v])=>`<button class="tab ${page===k?'active':''}" data-action="mcp-tab" data-key="${k}">${v}</button>`).join('')}</div>
      ${panel()}`;
  }
  async function show() {
    const ticket=++version;
    const next=await api('/api/mcp');
    if(ticket===version && current()) {data=next;render();}
  }
  async function click(button) {
    const {action,id,key}=button.dataset;
    if(action==='mcp-tab'){page=key;return show();}
    if(action==='mcp-client'){client=key;return render();}
    if(action==='mcp-new')return modal('创建访问令牌',tokenForm(data));
    if(action==='mcp-copy'){
      const node=document.getElementById(key);
      try {
        await navigator.clipboard.writeText(node.value||node.textContent);
        if(!button.closest('dialog')) toast('配置已复制');
        else document.querySelector('#copy-status').textContent='已复制，请妥善保存。';
      } catch {
        const range=document.createRange();
        if(node.select) node.select();
        else {range.selectNodeContents(node);window.getSelection().removeAllRanges();window.getSelection().addRange(range);}
        if(button.closest('dialog')) document.querySelector('#copy-status').textContent='请使用系统快捷键复制。';
        else toast('已选中，请使用系统快捷键复制。');
      }
      return;
    }
    if(action==='mcp-toggle'){
      const enabled=!data.policy.enabled;
      if(enabled && data.policy.live && !window.confirm('启用后，已有的有效真实令牌将恢复访问当前授权平台，确定继续吗？'))return;
      await api('/api/mcp/policy',{...data.policy,enabled,consent:enabled&&data.policy.live});
    }
    if(action==='mcp-revoke'){
      if(!window.confirm('撤销后客户端将无法继续调用。确定撤销这个令牌？')) return;
      await api('/api/mcp/revoke',{id});
    }
    return show();
  }
  async function submit(form,v) {
    try {
      if(form.id==='mcp-policy'){
        await api('/api/mcp/policy',{enabled:data.policy.enabled,tools:new FormData(form).getAll('tool'),
          live:v.live==='on',mask:v.mask==='on',consent:v.consent==='on',hours:+v.hours,rows:+v.rows,budget:+v.budget,rpm:+v.rpm});
        await show();toast('权限已保存，请在客户端刷新工具列表。');
      }
      if(form.id==='mcp-token'){
        const result=await api('/api/mcp/tokens',{name:v.name,mode:v.mode,days:+v.days,writes:v.writes==='on',collab_start:v.collab_start==='on',collab_stop:v.collab_stop==='on',playbook_start:v.playbook_start==='on',playbook_stop:v.playbook_stop==='on',
          consent:v.consent==='on',show_targets:v.show_targets==='on'});
        if(!current()||!form.isConnected) return;
        modal('请立即保存令牌',`<p>仅显示一次。请在客户端安全设置此值，不要发给模型。</p>
          <textarea id="issued-key" readonly spellcheck="false">${esc(result.token)}</textarea><p id="copy-status" role="status"></p>`,
          '<button class="button primary" data-action="mcp-copy" data-key="issued-key">复制令牌</button><button class="button" data-action="close">完成</button>');
        await show();
      }
      if(form.id==='mcp-preview'){
        document.querySelector('#mcp-result').textContent='等待演练结果…';
        const payload={name:v.name};
        if(v.args.trim()) payload.arguments=JSON.parse(v.args);
        const result=await api('/api/mcp/preview',payload);
        if(!form.isConnected) return;
        form.elements.args.value=JSON.stringify(result.arguments,null,2);
        document.querySelector('#mcp-result').textContent=JSON.stringify(result.result,null,2);
        form.querySelector('.inline-error').textContent='';
      }
    } catch(error) {
      if(form.id==='mcp-preview' && form.isConnected) document.querySelector('#mcp-result').textContent='本次演练未完成';
      form.querySelector('.inline-error').textContent=error instanceof SyntaxError?'请输入合法的 JSON。':error.message;
    }
  }
  function change(field) {
    if(field.id==='mcp-mode') document.querySelector('#mcp-live-grant').hidden=field.value!=='live';
    if(field.id==='mcp-method'){tool=field.value;render();}
  }
  return {show,click,submit,change};
}
