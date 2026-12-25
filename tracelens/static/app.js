import {createShell} from './shell.js';
import {createWorkspace,welcome} from './workspace.js';
import {createLibrary} from './library.js';
import {createMarket} from './market.js';
import {createOperations} from './operations.js';
import {createDesk} from './desk.js';
import {createPlaybookUI} from './playbooks.js';
import {createEvaluationUI} from './evaluation.js';
import {createManagementUI} from './management.js';
import {createCollabUI} from './collab.js';
import {createGraphUI} from './graph.js';
import {createExchangeUI} from './exchange.js';
import {createFusionUI} from './fusion.js';
import {createIntelUI} from './intel.js';
import {createMemoryUI,entityLink} from './memory.js';
import {createMcpUI} from './mcp.js';
import {createWatchUI, watchEvidence} from './watch.js';
import {esc, stamp, localInput, inputField, badge, icon} from './ui.js';
import {agentPage, agentPanel, isActive} from './agent.js';

const $ = (selector, root = document) => root.querySelector(selector);
const state = {token:'', config:{}, page:1, keyword:'', severity:'', hours:24, case:null, tab:'overview', snapshot:0, routeVersion:0};
const caseTabs=Object.fromEntries([['overview','调查判断'],['work','执行与复核'],['memory','历史与研判'],['agent','自主调查'],['groups','归并事件'],['timeline','证据时间线'],['network','通信关系'],['related','关联调查'],['notes','人工记录'],['remediation','处置与复查'],['ai','AI 辅助分析']]);
const statuses = {investigating:'调查中', monitoring:'持续观察', closed:'已归档'};
const directions = {in:'外部攻击', out:'失陷破坏', lateral:'内网渗透'};
const severities = ['信息','低危','中危','高危','严重'];
let toastTimer,agentTimer;
const noteDrafts=new Map(),timelineFilters=new Map();
const market=createMarket({state,api,modal,closeModal,toast,route});
const ops=createOperations({state,api,modal,toast,route});
const desk=createDesk({state,api,modal,closeModal,toast,route});
const shell=createShell({state,api,modal,closeModal,toast,route});
const workspace=createWorkspace({state,api,desk,modal,closeModal,toast,setConfig,route});
const library=createLibrary({state,api,modal,closeModal,toast,route});
const playbooks=createPlaybookUI({state,api,modal,closeModal,toast,route});
const evaluation=createEvaluationUI({api,state,modal,closeModal,toast,route});
const management=createManagementUI({api,state,modal,closeModal,toast,route});
const collab=createCollabUI({api,state,setConfig,modal,closeModal,toast,route});
const graph=createGraphUI({api,state,route,toast});
const exchange=createExchangeUI({api,state,route,toast});
const fusion=createFusionUI({state,api,setConfig,modal,closeModal,toast,route});
const intel=createIntelUI({state,api,setConfig,modal,closeModal,toast,route});
const memory=createMemoryUI({api,state,modal,closeModal,toast,setConfig,currentSnapshot,route});
const mcp=createMcpUI({api,modal,toast});
$('#dialog').addEventListener('close',()=>{if(!$('#dialog').open) $('#dialog-content').replaceChildren();});
const watch = createWatchUI({state,api,modal,closeModal,toast,setConfig,currentSnapshot});
function toast(text, error=false) { const el=$('#toast'); el.textContent=text; el.className='toast'+(error?' error':''); el.hidden=false; clearTimeout(toastTimer); toastTimer=setTimeout(()=>el.hidden=true,6000); }
function windowRange() {const end=Math.floor(Date.now()/1000);return {time_from:end-state.hours*3600,time_to:end};}
function severityBadge(value) {const n=Number(value);return badge(severities[n]||'未知',n>=3?'red':n===2?'orange':'blue');}
function statusBadge(value) {return badge(statuses[value]||value,value==='closed'?'green':value==='monitoring'?'orange':'blue');}
function busy(message='正在查询…') {return `<div class="loading"><span class="spinner"></span>${esc(message)}</div>`;}
function empty(title,text,action='') {return `<div class="empty"><div class="empty-symbol">◎</div><h3>${esc(title)}</h3><p>${esc(text)}</p>${action}</div>`;}
async function api(path, body) {
  const read=body===undefined,controller=new AbortController();
  const timer=setTimeout(()=>controller.abort(),read?30000:240000);
  try{
    const response=await fetch(path,{method:read?'GET':'POST',headers:{'Content-Type':'application/json','X-TraceLens-Token':state.token},
      body:JSON.stringify(body),signal:controller.signal});
    if(response.status===401)throw new Error('登录状态失效，请重新登录。');
    if(!response.headers.get('content-type')?.includes('application/json'))throw new Error('服务未返回有效数据，请检查代理或工作台服务。');
    const data=await response.json();
    if(!response.ok)throw new Error(data.error||'本次操作未完成，请检查连接和权限。');
    return data;
  }catch(e){
    if(e.name==='AbortError'||e instanceof TypeError){
      const reason=e.name==='AbortError'?'请求超时':'工作台连接中断';
      throw new Error(reason+(read?'，请检查服务后重新加载。':'，操作结果待核实。请先刷新记录，避免重复提交。'));
    }
    throw e;
  }finally{clearTimeout(timer)}
}
async function action(button, fn) {
  if(button?.disabled) return;
  const original=button ? [...button.childNodes] : [];
  if(button){button.disabled=true;button.textContent='处理中…';}
  try {await fn();} catch(error){toast(error.message,true);} finally {if(button?.isConnected){button.disabled=false;if(button.textContent==='处理中…')button.replaceChildren(...original);}}
}
function setConfig(config) {
  if(state.config.mode!==config.mode||state.config.tdp_url!==config.tdp_url){
    shell.reset();Object.assign(state,{page:1,range:null,keyword:'',severity:'',seed:'',case:null});
  }
  state.config=config;
  const demo=config.mode==='demo', node=$('#connection-badge');
  node.textContent=demo?'演练 · 合成数据':config.offline?'离线模式':config.ready?config.instance:'未配置连接';
  node.title=demo?'合成演练':config.tdp_url||'管理数据源';
  node.className=demo?'demo':config.ready?'ready':'';
  $('.exit-demo').hidden=!demo;
}

function heading(eyebrow,title,subtitle,buttons='') {
  return `<div class="page-heading"><div><h1>${title}</h1>${subtitle?`<p class="subtitle">${subtitle}</p>`:''}</div>
    ${buttons?`<div class="actions">${buttons}</div>`:''}</div>`;
}
function modal(title,body,footer='') {$('#dialog').classList.remove('evidence-drawer');$ ('#dialog-content').innerHTML=`<div class="dialog-header"><h2 id="dialog-title">${esc(title)}</h2><button class="close-button" data-action="close" aria-label="关闭">×</button></div><div class="dialog-body">${body}</div>${footer?`<div class="dialog-footer">${footer}</div>`:''}`;if(!$('#dialog').open)$('#dialog').showModal();const field=$('input:not([type=checkbox])',$('#dialog'));if(field)field.focus();}
function closeModal() {$('#dialog').close();}
async function route() {
  workspace.destroy();
  market.destroy();
  ops.destroy();
  desk.destroy();
  playbooks.destroy();
  evaluation.destroy();
  management.destroy();
  collab.destroy();
  graph.destroy();
  exchange.clear();
  watch.stop();
  clearTimeout(toastTimer);
  $('#toast').hidden=true;
  const version=++state.routeVersion;
  clearTimeout(agentTimer);
  const [page,id,tab,snapshotId]=location.hash.replace('#','').split('/');
  shell.sync(page,id);
  $('#main').innerHTML=busy('正在加载…');
  try {
    if(!page||page==='home')return await workspace.show();
    if(page==='system')return await shell.system();
    if(page==='about')return shell.about();
    if(page==='market')return await market.show(id,tab,snapshotId);
    if(page==='ops')return await ops.show(id,tab,snapshotId);
    if(page==='desk')return await desk.show(id,tab);
    if(page==='playbooks')return await playbooks.show(id,tab,snapshotId);
    if(page==='evaluation')return await evaluation.show(id,tab);
    if(page==='management')return await management.show(id,tab);
    if(page==='collab')return await collab.show(id,tab,snapshotId);
    if(page==='graph')return await graph.show(id,tab,snapshotId,location.hash.split('/')[4]);
    if(page==='exchange')return await exchange.show(id,tab);
    if(page==='fusion')return await fusion.show(id,tab,snapshotId);
    if(page==='intel'||page==='sources')return await intel.show(page,id);
    if(page==='memory') return await memory.show(id,tab);
    if(page==='mcp') return await mcp.show();
    if(page==='watch') return await watch.show();
    if(page==='agent') {
      const cases=await api('/api/cases');
      if(version!==state.routeVersion) return;
      $('#main').innerHTML=state.config.ready
        ? heading('AGENT','自主调查','选择起始对象和查询范围，Agent 会逐步追查与它相关的 IP 和域名。','<a class="button" href="#collab">切换到协同调查</a>')+
          agentPage(state.config,state.seed&&state.range?state.range:windowRange(),cases,state.seed)
        : welcome();
      state.seed='';
      return;
    }
    if(page==='settings') return renderSettings();
    if(page==='cases')return await library.show();
    if(page==='case'&&id) {
      const data=await api('/api/cases/'+encodeURIComponent(id));
      if(version!==state.routeVersion) return;
      const index=snapshotId ? data.snapshots.findIndex(s=>s.id===snapshotId) : data.snapshots.length-1;
      if(index<0) throw new Error('没有找到这份快照。');
      state.case=data;
      state.snapshot=index;
      state.tab=Object.hasOwn(caseTabs,tab)?tab:'overview';
      state.agentRun=null;
      renderCase();
      return;
    }
    renderOverview();
    if(state.config.ready) await loadOverview(version);
  } catch(error){if(version===state.routeVersion)$('#main').innerHTML=heading('WORKSPACE','暂时无法加载','请检查连接后重试。')+`<div class="callout error">${esc(error.message)}</div><div class="actions"><button class="button" data-action="refresh">重新加载</button><a class="button" href="#system">检查配置</a><a href="#home">返回工作台</a></div>`;}
  finally{shell.restore(version)}
}
function renderOverview() {
  if(state.config.offline&&state.config.mode!=='demo'){
    $('#main').innerHTML=heading('OFFLINE','离线工作台','真实查询、值守、通知及模型请求已暂停。可以继续查阅当前平台的历史档案和本地情报。')+
      '<div class="panel panel-body actions"><a class="button primary" href="#intel">查询本地情报</a><a class="button" href="#cases">调查档案</a><a class="button" href="#sources">管理数据源</a></div>';
    return;
  }
  if(!state.config.ready) {
    $('#main').innerHTML=welcome();
    return;
  }
  $('#main').innerHTML=heading('SECURITY INVESTIGATIONS','调查总览',
    state.config.mode==='demo'?'以下为合成日志，演练过程不会连接真实 TDP。':'按时间和严重程度筛选告警主机。',`
    <button class="button" data-action="new">${icon('search')} 单次调查</button>
    <a class="button primary" href="#collab">${icon('agent')} 协同调查</a>`)+`
  <div class="range-bar" id="overview-range">
    <label for="hours">${icon('clock')} 查询范围</label>
    <select id="hours">${[[24,'过去 24 小时'],[72,'过去 3 天'],[168,'过去 7 天']].map(([v,t])=>`<option value="${v}" ${state.hours===v?'selected':''}>${t}</option>`).join('')}</select>
    <button class="button small" data-action="refresh-overview">${icon('refresh')} 刷新</button>
  </div>
  <div id="stats" class="stats">${busy('正在获取安全态势…')}</div>
  <section class="panel"><div class="panel-header"><h2>告警主机</h2>${badge('只读查询','outline')}</div><form id="host-filter" class="toolbar"><input id="keyword" name="keyword" placeholder="搜索 IP、主机或威胁名称" aria-label="搜索告警主机" value="${esc(state.keyword)}"><select name="severity" aria-label="严重级别"><option value="">全部严重级别</option>${severities.map((s,i)=>`<option value="${i}" ${state.severity===String(i)?'selected':''}>${s}</option>`).join('')}</select><button class="button small" type="submit">筛选</button><span class="spacer"></span><small>按严重程度排序</small></form><div id="host-list">${busy()}</div></section>`;
}
async function loadOverview(version=state.routeVersion) {
  const requestVersion=(state.overviewVersion||0)+1;state.overviewVersion=requestVersion;
  const range=windowRange();state.range=range;
  const results=await Promise.allSettled([api('/api/security',range),api('/api/hosts',{...range,keyword:state.keyword,page:state.page,severity:state.severity===''?null:Number(state.severity)})]);
  if(version!==state.routeVersion||requestVersion!==state.overviewVersion||!$('#stats'))return;
  const [security,hosts]=results;
  if(security.status==='fulfilled') {const d=security.value;$('#stats').innerHTML=[[state.config.mode==='demo'?'合成演练态势':'安全态势',d.level_desc||d.level||'未知','所选时间窗口内的安全级别','◈'],['待处理失陷主机',d.compromised_host_count??'—','优先核查的失陷主机','◎'],['全部待处理主机',d.unhandled_host_count??'—','仍需人工研判和处理','▤'],['阻断中主机',d.block_host_count??'—','平台当前返回的阻断数量','⊘']].map(([label,value,foot,glyph],i)=>`<div class="stat"><span class="stat-icon">${glyph}</span><div class="stat-label">${label}</div><div class="stat-value ${i===0&&['HIGH','CRITICAL'].includes(d.level)?'danger':''}">${esc(value)}</div><div class="stat-foot">${foot}</div></div>`).join('');}
  else $('#stats').innerHTML=`<div class="callout error">安全态势查询失败：${esc(security.reason.message)}</div>`;
  if(hosts.status==='fulfilled') renderHosts(hosts.value); else $('#host-list').innerHTML=empty('主机查询未完成',hosts.reason.message,`<button class="button" data-action="refresh-overview">重试</button>`);
}
function renderHosts(data) {
  const items=data.items||[];
  $('#host-list').innerHTML=items.length?`<div class="table-wrap"><table><thead><tr><th>告警主机 / 资产</th><th>严重级别</th><th>最近威胁</th><th>最近发现</th><th>处置状态</th><th></th></tr></thead><tbody>${items.map(row=>`<tr><td>${row.machine?entityLink(row.machine):'未知'}<span class="cell-secondary">${esc(row.asset_name||row.machine_name||'未命名资产')}</span></td><td>${severityBadge(row.max_severity??row.threat?.severity)}</td><td class="row-title">${esc(row.threat_name||row.threat?.name||'—')}<span class="cell-secondary">${esc(directions[row.direction]||row.direction||'')}</span></td><td>${esc(stamp(row.last_occ_time||row.time))}</td><td>${badge(row.host_disposal_status===3?'已处理':'待复核',row.host_disposal_status===3?'green':'orange')}</td><td><div class="actions"><button class="button ghost" data-action="new" data-ip="${esc(row.machine||'')}">单次调查</button><button class="button small" data-action="agent-host" data-ip="${esc(row.machine||'')}">${icon('agent')} 自主调查</button></div></td></tr>`).join('')}</tbody></table></div>`:empty('当前范围没有告警主机','可调整时间或筛选条件；无结果不代表环境没有风险。');
  $('#host-list').innerHTML+=`<div class="pagination"><span>第 ${state.page} 页 · 当前返回 ${items.length} 条${data.page?.total_num!==undefined?' · 共 '+esc(data.page.total_num)+' 条':''}</span><div class="actions"><button class="button small" data-action="prev-page" ${state.page<=1?'disabled':''}>上一页</button><button class="button small" data-action="next-page" ${items.length<20?'disabled':''}>下一页</button></div></div>`;
}
function renderSettings() {
  const c=state.config;
  const configured=!c.offline&&c.tdp_url&&c.tdp_key_set&&c.tdp_secret_set;
  const attr=k=>c.locked?.includes(k) || (state.account && !c[k.startsWith('tdp_')?'tdp_url':'ai_url']) ?'disabled':'autocomplete="off"';
  $('#main').innerHTML=heading('CONNECTIONS','连接设置',state.account?'服务地址由管理员指定。凭据保存在部署服务器的个人账号目录中。':'凭据保存在本机服务端，浏览器不会回显已保存的密钥。')+`<div class="settings-layout"><form id="settings-form" class="settings-stack"><section class="panel"><div class="panel-header"><h2>TDP 数据源 · ${esc(c.instance)}</h2><a href="#sources">管理多实例 ↗</a>${badge(configured?'已配置':'待配置',configured?'green':'orange')}</div><div class="panel-body"><div class="form-grid"><div class="field full"><label for="tdp_url">TDP 平台地址</label><input id="tdp_url" name="tdp_url" type="url" placeholder="https://your-tdp.example.com" value="${esc(c.tdp_url)}" required ${attr('tdp_url')}><small>填写 HTTPS 地址，不包含页面路径。仅查询开放 API。</small></div>${inputField('API Key','tdp_key','','password',c.tdp_key_set?'已保存，留空保持不变。':'由 TDP 管理员创建专用请求方。',attr('tdp_key'))}${inputField('Secret','tdp_secret','','password',c.tdp_secret_set?'已保存，留空保持不变。':'用于本地生成请求签名。',attr('tdp_secret'))}</div><div class="form-footer"><button type="button" class="button" data-action="test-connection" ${configured && c.mode!=='demo'?'':'disabled'}>验证已保存连接</button>${c.mode==='demo'?'<small>请退出演练后验证真实连接。</small>':''}</div><div id="connection-result"></div></div></section>
  <section class="panel"><div class="panel-header"><h2>AI 辅助分析</h2>${badge('可选','outline')}</div><div class="panel-body"><div class="callout"><p>未配置模型时仍可使用真实查询、规则判断和调查留档。只有在调查页预览并确认后，才会向模型服务发送证据摘要。</p></div><div class="form-grid"><div class="field full"><label for="ai_url">兼容 Chat Completions 的服务地址</label><input id="ai_url" name="ai_url" type="url" placeholder="https://your-model.example.com/v1" value="${esc(c.ai_url)}" ${attr('ai_url')}><small>填到 API 基础路径，程序追加 /chat/completions。支持配置使用 HTTPS 的内网模型服务。</small></div>${inputField('模型名称','ai_model',c.ai_model,'text','填写服务商实际支持的模型 ID。',attr('ai_model'))}${inputField('模型 API Key','ai_key','','password',c.ai_key_set?'已保存，留空保持不变。':'无鉴权的内网服务可留空。',attr('ai_key'))}<label class="check"><input type="checkbox" name="clear_ai_key" ${c.locked?.includes('ai_key')?'disabled':''}>清除已保存的模型密钥</label></div></div></section><div class="actions save-settings"><button class="button primary" type="submit">保存连接配置</button></div></form><aside class="panel aside-note"><h3>配置与数据归属</h3><p>${state.account?'账号使用独立凭据。地址为空表示管理员尚未开放此服务。':'每位使用者连接自己的 TDP。项目代码不附带平台账号、测试地址或 API 密钥。'}</p><hr><h3>数据存在哪里？</h3><p>${state.account?'配置和档案按账号分开保存在服务器数据卷中。主机管理员拥有存储访问权限。':'连接配置和调查档案保存在本机用户数据目录中。'}密钥以文件形式存储，请保护数据目录。</p><hr><h3>没有 TDP 环境？</h3><p>可以使用内置的合成案例演练，无需任何 Key。</p><button class="button small" type="button" data-action="demo-mode">进入案例演练</button><hr><h3>访问范围</h3><p>${state.account?'浏览器会缓存登录信息。在共享设备上请使用独立隐私窗口，用完后关闭全部隐私窗口。':'本地版只监听本机回环地址，请在本机使用。'}</p><hr><h3>接口兼容性</h3><p>按 TDP 3.3.13 开放 API 适配。其他版本需确认日志调查接口兼容性；接口失败会明确报错，不自动替换为演示数据。</p></aside></div>`;
}
function newInvestigation(ip='', chosenRange=null) {
  const range=chosenRange||state.range||windowRange();
  modal('发起调查',`<form id="investigate-form"><div class="field"><label for="target-ip">调查对象</label><input id="target-ip" name="ip" placeholder="输入 IPv4、IPv6 或完整域名" value="${esc(ip)}" required></div><div class="divider"></div><div class="form-grid">${inputField('开始时间','time_from',localInput(range.time_from),'datetime-local','','required')}${inputField('结束时间','time_to',localInput(range.time_to),'datetime-local','','required')}</div><p class="subtitle">使用本机时区。单次不超过 31 天；建议先从最近 24 小时开始。只读查询会自动保存一份调查快照。</p><div class="form-footer"><button class="button primary" type="submit">查询并建立调查</button><button class="button" type="button" data-action="close">取消</button></div><p id="form-error" class="inline-error"></p></form>`);
}
function currentSnapshot(){return state.case?.snapshots[state.snapshot];}
function caseNavigation(){
  const groups=[['调查判断','overview'],['证据时间线','timeline','groups','network','related'],['执行与复核','work','agent'],
    ['记录与复查','notes','memory','remediation'],['AI 辅助分析','ai']];
  const current=groups.find(g=>g.slice(1).includes(state.tab));
  return `<div class="tabs tl-case-tabs" role="tablist">${groups.map(g=>`<button class="tab ${current===g?'active':''}" role="tab" aria-selected="${current===g}" data-action="case-tab" data-tab="${g[1]}">${g[0]}</button>`).join('')}</div>
    ${current?.length>2?`<div class="tl-group tl-jump">${current.slice(1).map(k=>`<button class="button small ${k===state.tab?'':'ghost'}" data-action="case-tab" data-tab="${k}" aria-pressed="${k===state.tab}">${caseTabs[k]}</button>`).join('')}</div>`:''}`;
}
function renderCase() {
  const c=state.case, snap=currentSnapshot(), a=snap.analysis;
  document.title=c.ip+' · TraceLens';
  shell.rememberCase(c,snap,state.tab);
  const coverage=a.coverage, demo=c.source.startsWith('demo:');
  $('#main').innerHTML=`<div class="case-heading">
    <div class="case-title"><a href="#cases" class="back">调查档案</a><span class="muted">/</span><h1>${esc(c.ip)}</h1>
      ${statusBadge(c.status)}${demo?badge('合成演练','orange'):badge('真实档案','blue')}</div>
    <div class="actions">
      <a class="button" href="#collab/new/${c.id}/${snap.id}">${icon('agent')} 协同调查</a>
      <a class="button" href="#playbooks/case/${c.id}/${snap.id}">${icon('playbooks')} 剧本调查</a>
      <details class="tl-extra"><summary class="button">更多操作 ⌄</summary>
        <div class="panel"><button class="button ghost" data-action="watch-join">${icon('watch')} 加入值守</button>
        <button class="button ghost" data-action="recheck">${icon('refresh')} 后续复查</button></div></details>
      <button class="button primary" data-action="export">${icon('download')} 预览与导出</button></div></div>
    <div class="snapshot-bar">
      <select id="snapshot" aria-label="证据快照">${c.snapshots.map((s,i)=>`<option value="${i}" ${state.snapshot===i?'selected':''}>快照 ${i+1} · ${s.kind==='initial'?'首次调查':'后续复查'} · ${stamp(s.created_at)}</option>`).join('')}</select>
      <span>${stamp(a.time_from)} — ${stamp(a.time_to)}</span>
      <details class="coverage ${coverage.partial?'incomplete':''}">
        <summary>${coverage.partial?'覆盖不完整或未知':'未发现截断'} · 保留 ${coverage.retained} 条</summary>
        <div class="panel"><strong>查询覆盖与来源</strong><p>返回 ${coverage.returned} · 总量 ${coverage.reported_total??'未知'} · 去重 ${coverage.duplicate_rows??'未知'}</p>
          <p>来源为 ${esc(demo?'合成演练':c.source)}，采集于 ${stamp(a.collected_at||snap.created_at)}。</p>
          <p>${esc(coverage.scope_note||'仅覆盖当前时间范围和请求方可见数据。')}</p>
          ${coverage.partial?'<button class="button small" type="button" data-action="narrow-window">缩小窗口继续查询</button>':''}</div>
      </details>
    </div>
  ${c.playbook_runs?.some(r=>r.snapshot_id===snap.id)?`<div class="callout actions">关联剧本 ${c.playbook_runs.filter(r=>r.snapshot_id===snap.id).slice(0,5).map(r=>`<a href="#playbooks/run/${r.id}">${esc(r.book_name)} · v${r.book_version} ↗</a>`).join('')}</div>`:''}
  ${watchEvidence(snap.watch,refButtons)}
  ${snap.comparison?`<div class="callout"><p><strong>复查观察：</strong>${esc(snap.comparison.statement)}<br>前次 ${snap.comparison.before_events} 条 → 本次 ${snap.comparison.after_events} 条。${esc(snap.comparison.note)}</p></div>`:''}
  ${snap.remediation_comparison?remediationResult(snap.remediation_comparison):''}
  ${caseNavigation()}
  ${state.tab==='overview'?`<div class="stats">${[['归并事件',a.summary.groups??a.summary.events,`${a.summary.events} 条原始证据`],['目标受害且成功',a.target_kind==='domain'?'不适用':a.summary.success,a.target_kind==='domain'?'域名不是主机身份':'要求明确受害角色字段'],['远控类连接记录',a.target_kind==='domain'?'不适用':a.summary.remote,a.target_kind==='domain'?'请选择关联 IP 继续调查':'原始记录数，重复记录见归并事件'],['目标发起内网通信',a.target_kind==='domain'?'不适用':a.summary.lateral,a.target_kind==='domain'?'域名不具有通信源角色':'通信源角色，不等于攻击成功']].map(([label,v,foot])=>`<div class="stat"><div class="stat-label">${label}</div><div class="stat-value">${v}</div><div class="stat-foot">${foot}</div></div>`).join('')}</div>`:''}
  ${state.tab==='ai'?'<div id="mem-banner"></div><div id="ti-inline"></div>':''}
  <div id="case-content"></div>`;
  renderCaseContent();
  const tabs=$('.tl-case-tabs'), selected=$('.tl-case-tabs .tab.active');
  if(selected) tabs.scrollLeft=selected.offsetLeft-(tabs.clientWidth-selected.clientWidth)/2;
}

function renderCaseContent() {
  const c=state.case,snap=currentSnapshot(),a=snap.analysis;
  clearTimeout(agentTimer);
  if(state.tab==='ai'&&$('#ti-inline'))intel.context($('#ti-inline'),snap);
  if(state.tab==='ai'&&$('#mem-banner')) memory.loadCase($('#mem-banner'));
  if(state.tab==='work')return renderWork(c,snap);
  if(state.tab==='memory'){
    $('#case-content').innerHTML='<div id="mem-case">正在检索历史证据…</div>';
    memory.loadCase($('#mem-case'));
  } else if(state.tab==='agent') {
    $('#case-content').innerHTML=agentPanel(c.source,snap,state.agentRun);
    if(isActive(snap.agent_runs?.at(-1))) scheduleProgress(c,snap);
  } else if(state.tab==='overview') {
    $('#case-content').innerHTML=`<div class="case-layout"><div class="stack"><section class="assessment-card"><div class="assessment-icon">${icon('shield')}</div><div><h2>${esc(a.assessment)}</h2><p>依据 ${a.summary.events} 条记录整理 · 规则辅助判断 · 尚待人工确认</p></div></section>${a.hypotheses.map(h=>`<section class="panel question"><div class="question-top"><h3>${esc(h.question)}</h3>${badge(h.state,h.evidence.length?'orange':'outline')}</div><p>${esc(h.finding)}</p><div class="refs">${h.evidence.slice(0,12).map(ref=>`<button class="ref" data-action="evidence" data-ref="${ref}">${ref} ↗</button>`).join('')}${h.evidence.length>12?`<span class="muted">另有 ${h.evidence.length-12} 条，见时间线</span>`:''}</div>${h.opposing_evidence?.length?`<p class="subtitle">对应失败记录（不能否定其他成功事件）：${refButtons(h.opposing_evidence)}</p>`:''}<p class="subtitle">缺失：${esc((h.missing||[]).join('、'))}</p></section>`).join('')}<section class="panel"><div class="panel-header"><h2>待核实事项</h2></div><div class="panel-body"><ul class="checklist">${a.gaps.map(g=>`<li>${esc(g)}</li>`).join('')}</ul></div></section></div><aside class="stack"><div id="mem-banner"></div><div id="ti-inline"></div><section class="panel"><div class="panel-header"><h2>下一步调查</h2></div><div class="panel-body"><ul class="checklist">${a.next_steps.map(g=>`<li>${esc(g)}</li>`).join('')}</ul></div></section><section class="panel"><div class="panel-header"><h2>调查状态</h2></div><div class="panel-body"><select id="case-status" aria-label="调查状态">${Object.entries(statuses).map(([v,t])=>`<option value="${v}" ${c.status===v?'selected':''}>${t}</option>`).join('')}</select><button class="button small" data-action="save-status">更新状态</button><p class="subtitle">只更新调查档案，不修改 TDP 处置状态。归档不代表风险已消除。</p></div></section><section class="panel"><div class="panel-header"><h2>关联资产快照</h2></div><div class="panel-body">${assetCards(a)}</div></section></aside></div>`;
    intel.context($('#ti-inline'),snap);
    memory.loadCase($('#mem-banner'));
    if(state.identity.roles.includes('auditor')){
      $('#case-status').disabled=true;
      $('[data-action="save-status"]').hidden=true;
    }
  } else if(state.tab==='groups') {
    renderGroups(a);
  } else if(state.tab==='related') {
    renderRelated(c,a);
  } else if(state.tab==='remediation') {
    renderRemediations(c);
  } else if(state.tab==='timeline') {
    $('#case-content').innerHTML=`<section class="panel"><div class="panel-header"><h2>证据时间线 <small>· ${a.evidence.length} 条</small></h2><span class="muted">按事件时间升序</span></div><div class="toolbar"><input id="evidence-search" placeholder="筛选威胁名称、IP 或 IOC" aria-label="筛选证据"><select id="evidence-direction" aria-label="证据方向"><option value="">全部方向</option>${Object.entries(directions).map(([k,v])=>`<option value="${k}">${v}</option>`).join('')}</select></div><div id="timeline-items"></div></section>`;
    const filters=timelineFilters.get(snap.id);
    if(filters){$('#evidence-search').value=filters.term;$('#evidence-direction').value=filters.direction}
    renderTimeline();
  } else if(state.tab==='network') {
    renderNetwork(a);
  } else if(state.tab==='notes') {
    $('#case-content').innerHTML=`<section class="panel narrow"><div class="panel-header"><h2>人工调查记录</h2>${badge('所有快照共享','outline')}</div><div class="panel-body"><form id="note-form"><label for="note" class="block">记录判断、核查结果或处置时间</label><p class="subtitle">明确哪些操作已执行，哪些仍待验证。</p><textarea id="note" name="text" required maxlength="5000" placeholder="例如：已联系资产责任人，确认该外连不属于正常业务。下一步核查终端进程。"></textarea><div class="form-footer"><button class="button primary" type="submit">保存记录</button></div></form><div>${c.notes.length?c.notes.slice().reverse().map(n=>`<div class="note"><small>${stamp(n.created_at)} · 人工记录</small><p>${esc(n.text)}</p></div>`).join(''):empty('还没有人工记录','可记录已确认的事实、待查问题和处置时间。')}</div></div></section>`;
    const note=$('#note');note.value=noteDrafts.get(c.id)||'';
    note.oninput=()=>{if(note.value)noteDrafts.set(c.id,note.value);else noteDrafts.delete(c.id)};
  } else {
    const ai=snap.ai, latest=state.snapshot===c.snapshots.length-1&&!c.source.startsWith('demo:');
    $('#case-content').innerHTML=`<section class="panel"><div class="panel-header"><h2>AI 辅助分析</h2>${badge('需人工复核','orange')}</div><div class="panel-body"><div class="callout"><p>AI 只接收所选快照前 100 条证据的字段摘要，不接收原始日志载荷或 TDP 凭据。分析不会自动执行处置操作。</p></div>${ai?`<p class="subtitle">模型：${esc(ai.model)} · ${stamp(ai.created_at)} · 发送 ${ai.sent_evidence} 条证据</p>${ai.warnings.map(w=>`<div class="callout warning">${esc(w)}</div>`).join('')}${ai.claims?ai.claims.map(renderClaim).join(''):`<div class="report-text">${esc(ai.text)}</div>`}<div class="divider"></div>`:empty('尚未生成模型分析',state.config.ai_ready?'可以先预览即将发送的字段，再决定是否分析。':'在连接设置中配置模型后即可使用。真实查询和规则判断不依赖模型。')}${latest?`<label class="check mem-consent"><input id="include-memory" type="checkbox">附带历史研判、已审核知识正文和本地情报摘要（发送前预览）</label><button class="button primary" data-action="ai-preview" ${state.config.ai_ready?'':'disabled'}>预览数据并分析</button>`:'<p class="muted">历史快照及合成演练不执行模型调用；真实调查的最新快照可生成分析。</p>'} <a class="button" href="#settings">模型设置</a></div></section>`;
  }
}
function assetCards(a) {
  if(a.target_kind==='domain')return '<p class="subtitle">域名不是主机身份。可从关联调查选择通信 IP 查看资产快照。</p>';
  const seen=new Set(),assets=[];
  for(const e of a.evidence)for(const [ip,asset] of [[e.src_ip,e.assets],[e.dest_ip,e.dest_assets]]) {
    if(ip!==a.ip||!asset||typeof asset!=='object'||!Object.keys(asset).length)continue;
    const name=Array.isArray(asset.name)?asset.name.join(' / '):asset.name||'未命名资产';
    const key=JSON.stringify([name,asset.group_name,asset.section]);
    if(seen.has(key))continue;seen.add(key);assets.push({name,group:asset.group_name,section:asset.section});
  }
  return assets.length?`<div class="asset-list">${assets.slice(0,5).map(a=>`<div class="asset"><strong>${esc(a.name)}</strong><br>${esc(a.group||'未分组')} · ${esc(a.section||'类型未知')}</div>`).join('')}</div>`:'<p class="subtitle">当前证据中没有可关联到该 IP 的资产快照。</p>';
}
function peerGroups(analysis) {
  const peers=new Map();
  for(const event of analysis.evidence) {
    const peer=event.src_ip===analysis.ip?event.dest_ip:event.dest_ip===analysis.ip?event.src_ip:'';
    if(!peer||peer===analysis.ip)continue;
    if(!peers.has(peer))peers.set(peer,[]);
    peers.get(peer).push(event);
  }
  return [...peers.entries()].sort((a,b)=>b[1].length-a[1].length);
}
function renderNetwork(analysis) {
  if(analysis.target_kind==='domain'){$('#case-content').innerHTML='<section class="panel">'+empty('域名查询不推断主机通信拓扑','请从关联调查选择对应 IP，再查看该主机的通信关系。')+'</section>';return;}
  const all=peerGroups(analysis),shown=all.slice(0,8),height=Math.max(280,Math.ceil(shown.length/2)*95+40),cy=height/2;
  const nodes=shown.map(([ip,events],i)=>({ip,events,x:i%2===0?145:755,y:55+Math.floor(i/2)*95}));
  $('#case-content').innerHTML=`<section class="panel"><div class="panel-header"><h2>主机通信关系</h2>${badge('来自当前证据快照','outline')}</div><div class="panel-body"><p class="subtitle">只显示直接涉及目标 IP 的通信。连线代表日志记录，不代表已经证实的攻击路径；点击地址可查看关联证据。</p>${nodes.length?`<div class="network-wrap"><svg class="network-svg" viewBox="0 0 900 ${height}" role="img" aria-label="当前主机与关联地址的通信关系图"><title>目标 ${esc(analysis.ip)} 的通信对端</title>${nodes.map(n=>`<path d="M ${n.x<450?n.x+105:n.x-105} ${n.y} C 380 ${n.y}, 520 ${cy}, 450 ${cy}" fill="none" stroke="#c0d3ce" stroke-width="2"/><text x="${n.x<450?300:600}" y="${(n.y+cy)/2-8}" text-anchor="middle" class="edge-count">${n.events.length} 条</text>`).join('')}<rect x="350" y="${cy-38}" width="200" height="76" rx="9" fill="#254a50"/><text x="450" y="${cy-5}" text-anchor="middle" fill="#ffffff" class="graph-ip">${esc(analysis.ip)}</text><text x="450" y="${cy+17}" text-anchor="middle" fill="#a6c8c0" class="graph-label">当前调查主机</text>${nodes.map(n=>`<g class="graph-node" role="button" tabindex="0" aria-label="查看 ${esc(n.ip)} 的 ${n.events.length} 条证据" data-action="peer" data-peer="${esc(n.ip)}"><rect x="${n.x-105}" y="${n.y-27}" width="210" height="54" rx="7" fill="#f8fbf9" stroke="#d0ded7"/><text x="${n.x}" y="${n.y+4}" text-anchor="middle" fill="#426357" class="graph-ip">${esc(n.ip)}</text></g>`).join('')}</svg></div><div class="peer-list">${shown.map(([ip,events])=>`<button class="peer-chip" data-action="peer" data-peer="${esc(ip)}"><span class="ip">${esc(ip)}</span><span>${events.length} 条记录 →</span></button>`).join('')}</div><p class="subtitle">${all.length} 个直接通信对端，图中最多显示记录数最多的 8 个。完整明细可在证据时间线查询。</p>`:empty('没有可绘制的通信关系','当前记录未包含直接涉及该目标的源 / 目的 IP 对。')}</div></section>`;
}
function peerModal(ip) {
  const pair=peerGroups(currentSnapshot().analysis).find(([peer])=>peer===ip);if(!pair)return;
  modal(ip+' · 关联证据',`<p class="subtitle">以下 ${pair[1].length} 条记录直接涉及该地址与当前调查主机。</p><div class="peer-evidence">${pair[1].slice(0,50).map(e=>`<div class="peer-evidence-row"><div><strong>${esc(e.name)}</strong><small>${stamp(e.time)} · ${esc(e.src_ip)} → ${esc(e.dest_ip)}</small></div><button class="ref" data-action="evidence" data-ref="${e.ref}">${e.ref} ↗</button></div>`).join('')}</div>${pair[1].length>50?'<p class="subtitle">此处显示前 50 条；其余见时间线。</p>':''}`,`<button class="button primary" data-action="pivot" data-target="${esc(ip)}">继续调查该地址</button>`);
}
function renderTimeline() {
  const term=($('#evidence-search')?.value||'').toLowerCase(),direction=$('#evidence-direction')?.value||'';
  timelineFilters.set(currentSnapshot().id,{term:$('#evidence-search').value,direction});
  const events=currentSnapshot().analysis.evidence.filter(e=>(!direction||e.direction===direction)&&(!term||[e.name,e.src_ip,e.dest_ip,e.indicator,e.ref].join(' ').toLowerCase().includes(term)));
  $('#timeline-items').innerHTML=events.length?`<div class="timeline">${events.map(e=>`<article class="timeline-item"><div class="time">${new Date(e.time*1000).toLocaleTimeString('zh-CN',{hour12:false})}<small>${new Date(e.time*1000).toLocaleDateString('zh-CN')}</small></div><div class="track-dot"></div><div class="timeline-content"><h3>${esc(e.name)}</h3><p>${e.src_ip?entityLink(e.src_ip):'未知'} → ${e.dest_ip?entityLink(e.dest_ip):'未知'}</p>${e.indicator?`<p class="wrap-anywhere">线索：${e.indicator.length<=512?entityLink(e.indicator):esc(e.indicator)}</p>`:''}<div class="timeline-tags">${severityBadge(e.severity)}${badge(e.role?.label||'角色未知','outline')}${badge(directions[e.direction]||'方向未知')}${badge(e.result==='success'?'TDP 标记成功':e.result==='failed'?'TDP 标记失败':'结果待确认',e.result==='success'?'red':'outline')}<button class="ref" data-action="evidence" data-ref="${e.ref}">${e.ref} · 查看原始证据 ↗</button></div></div></article>`).join('')}</div>`:empty('没有匹配的证据','可调整筛选条件或调查时间范围。');
}
function evidenceModal(ref, snap=currentSnapshot(), origin=state.case) {const e=snap.analysis.evidence.find(e=>e.ref===ref);if(!e)return;modal(origin.ip+' · '+ref+' · 原始证据',`<div class="detail-grid"><div><label>事件</label>${esc(e.name)}</div><div><label>时间</label>${stamp(e.time)}</div><div><label>目标角色</label>${esc(e.role?.label||'未知')}</div><div><label>采集时间</label>${stamp(e.provenance?.collected_at)}<small class="block">${esc(e.provenance?.time_basis||'')}</small></div><div><label>来源节点</label>${esc(e.provenance?.node||'未返回')}</div><div><label>平台来源</label><span class="wrap-anywhere">${esc(e.provenance?.source||origin.source)}</span></div><div class="field full"><label>规范化原始记录 SHA-256</label><span class="wrap-anywhere">${esc(e.provenance?.sha256||'未计算')}</span><small>用于内容一致性核对，不是数字签名或完整取证保全链。</small></div><div><label>原始 ID</label><span class="wrap-anywhere">${esc(e.id)}</span>${e.provenance?.original_id_returned===false?'<small class="block">原记录无 ID，此处使用内容指纹。</small>':''}</div><div><label>记录来源</label>${origin.source.startsWith('demo:')?'合成案例演练':'TDP 日志调查 API'}</div></div><pre class="code">${esc(JSON.stringify(e.raw,null,2))}</pre><p class="subtitle">原始证据是外部数据，可能包含攻击者控制的内容。此处仅作为文本展示。</p>`);$('#dialog').classList.add('evidence-drawer');}
async function updateCase(data) {
  const prior=currentSnapshot()?.id;
  const longer=data.snapshots.length>state.case.snapshots.length;
  data.playbook_runs=state.case.playbook_runs;data.collab_runs=state.case.collab_runs;
  state.case=data;
  const index=data.snapshots.findIndex(x=>x.id===prior);
  state.snapshot=longer||index<0?data.snapshots.length-1:index;
  syncCaseLocation();
  renderCase();
}
async function previewAI() {const action=$('#include-memory')?.checked?'ai-memory-preview':'ai-preview';const data=await api(`/api/cases/${state.case.id}/${action}`);state.aiPreview=data;modal('确认分析数据的去向',`<div class="callout warning"><p>以下摘要将发送到 <strong class="wrap-anywhere">${esc(data.endpoint)}</strong>。包含调查对象、时间、源/目的 IP、威胁名称与 IOC。${data.packet.history?'本次还会发送历史结论、冲突提示、经验正文和本地情报摘要。':''}请核对数据范围。</p></div><pre class="code">${esc(JSON.stringify(data.packet,null,2))}</pre><label class="check"><input id="ai-consent" type="checkbox">我确认可将上述证据摘要发送到该模型服务进行分析。</label>`,`<button class="button" data-action="close">取消</button><button class="button primary" data-action="ai-generate">发送并分析</button>`);}
document.addEventListener('click',event=>{
  const button=event.target.closest('[data-action]');if(!button)return;
  const name=button.dataset.action;
  if(button.closest('.tl-extra'))button.closest('.tl-extra').open=false;
  if(name.startsWith('tl-'))return action(button,()=>['tl-find','tl-theme','tl-launch','tl-domain','tl-fill'].includes(name)?shell.click(button):workspace.click(button));
  if(name.startsWith('lib-'))return action(button,()=>library.click(button));
  if(name.startsWith('mk-'))return action(button,()=>market.click(button));
  if(name.startsWith('op-'))return action(button,()=>ops.click(button));
  if(name.startsWith('dk-'))return action(button,()=>desk.click(button));
  if(name.startsWith('pb-'))return action(button,()=>playbooks.click(button));
  if(name.startsWith('ev-'))return action(button,()=>evaluation.click(button));
  if(name.startsWith('mg-'))return action(button,()=>management.click(button));
  if(name.startsWith('co-'))return action(button,()=>collab.click(button));
  if(name.startsWith('gr-'))return action(button,()=>graph.click(button));
  if(name.startsWith('ex-'))return action(button,()=>exchange.click(button));
  if(name.startsWith('fx-')) return action(button,()=>fusion.click(button));
  if(name.startsWith('ti-')) return action(button,()=>intel.click(button));
  if(name.startsWith('mem-')) return action(button,()=>memory.click(button));
  if(name.startsWith('mcp-')) return action(button,()=>mcp.click(button));
  if(name.startsWith('watch-')) return action(button,()=>watch.click(button));
  if(name==='preset'){
    $('#agent-target').value=button.dataset.ip;
    $('#agent-target').dispatchEvent(new Event('input',{bubbles:true}));
    return;
  }
  if(name==='range'){
    const now=Math.floor(Date.now()/1000);
    $('#time_to').value=localInput(now);
    $('#time_from').value=localInput(now-Number(button.dataset.hours)*3600);
    document.querySelectorAll('[data-action=range]').forEach(el=>el.setAttribute('aria-pressed',el===button));
    return;
  }
  if(name==='agent-latest'){state.agentRun=null;return renderCaseContent();}
  if(name==='close')return closeModal();
  if(name==='new')return action(button,()=>shell.launch(button.dataset.ip||''));
  if(name==='case-tab'){
    state.tab=button.dataset.tab;
    syncCaseLocation();
    if(['agent','related'].includes(state.tab)) return route();
    return renderCase();
  }
  if(name==='evidence'){evidenceModal(button.dataset.ref);$('#dialog').classList.add('evidence-drawer');return}
  if(name==='peer')return peerModal(button.dataset.peer);
  if(name==='group')return groupModal(button.dataset.group);
  if(name==='narrow-window')return narrowModal();
  if(name==='recheck')return recheckModal();
  action(button,async()=>{
    if(name==='agent-demo'||name==='agent-host'){
      if(name==='agent-demo') {
        setConfig(await api('/api/mode',{mode:'demo'}));
        state.range=null;
      }
      state.seed=button.dataset.ip||'';
      if(location.hash==='#agent') return route();
      location.hash='agent';
      return;
    }
    if(name==='agent-evidence'){
      const version=state.routeVersion;
      const origin=await api('/api/cases/'+button.dataset.case);
      const snap=origin.snapshots.find(s=>s.id===button.dataset.snapshot);
      if(!snap) throw new Error('来源快照不存在。');
      if(state.routeVersion===version && state.tab==='agent' && $('#case-content')) evidenceModal(button.dataset.ref,snap,origin);
      return;
    }
    if(name==='agent-stop'){
      const c=state.case,snap=currentSnapshot();
      await api(`/api/cases/${c.id}/agent-stop`,{snapshot_id:snap.id,run_id:button.dataset.id});
      if(state.case===c && currentSnapshot()===snap && state.tab==='agent') scheduleProgress(c,snap,0);
      return;
    }
    if(name==='demo-mode'||name==='live-mode'){
      if(name==='demo-mode'&&state.config.ready&&state.config.mode!=='demo'&&!confirm('进入演练会暂停真实环境的自动任务，确认继续？'))return;
      setConfig(await api('/api/mode',{mode:name==='demo-mode'?'demo':'live'}));
      Object.assign(state,{page:1,keyword:'',severity:'',range:null});
      if(location.hash==='#home'||!location.hash)return route();
      location.hash='home';
      return;
    }
    if(name==='refresh')return route();
    if(['refresh-overview','next-page','prev-page'].includes(name)){if(name==='next-page')state.page++;if(name==='prev-page')state.page--;return loadOverview();}
    if(name==='test-connection'){const result=await api('/api/connection/test',{});$('#connection-result').innerHTML=`<div class="callout"><p>连接成功 · ${stamp(result.checked_at)}<br>过去 24 小时待处理失陷主机：${esc(result.data.compromised_host_count??'—')} 台。</p></div>`;toast('TDP 签名鉴权和只读查询验证成功');}
    if(name==='pivot'){const parent=state.case.id,snapshot=currentSnapshot().id;const child=await api(`/api/cases/${parent}/pivot`,{target:button.dataset.target,snapshot_id:snapshot});closeModal();state.tab='overview';location.hash='case/'+child.id;toast('已建立关联调查并保留双向来源');return;}
    if(name==='save-status'){await updateCase(await api(`/api/cases/${state.case.id}/status`,{status:$('#case-status').value}));toast('已更新调查状态');}
    if(name==='export')return reportPreview();
    if(name==='ai-preview')await previewAI();
    if(name==='ai-generate'){if(!$('#ai-consent').checked)throw new Error('请先确认数据发送范围。');const data=await api(`/api/cases/${state.case.id}/ai`,{consent:true,endpoint:state.aiPreview.endpoint,snapshot_id:state.aiPreview.snapshot_id,history:state.aiPreview.packet.history});closeModal();state.tab='ai';await updateCase(data);toast('分析完成，请核对证据引用');}
  });
});
document.addEventListener('submit',event=>{
  event.preventDefault();const form=event.target,button=form.querySelector('button[type="submit"]');
  const values=Object.fromEntries(new FormData(form));
  action(button,async()=>{
    if(form.id==='tl-launch')return shell.submit(form,values);
    if(form.id.startsWith('lib-'))return library.submit(form,values);
    if(form.id.startsWith('mk-'))return market.submit(form,values);
    if(form.id.startsWith('op-'))return ops.submit(form,values);
    if(form.id.startsWith('dk-')){
      if(form.id==='dk-act'&&['','#home'].includes(location.hash))workspace.follow();
      return desk.submit(form,values);
    }
    if(form.id.startsWith('pb-'))return playbooks.submit(form,values);
    if(form.id.startsWith('ev-'))return evaluation.submit(form,values);
    if(form.id.startsWith('mg-'))return management.submit(form,values);
    if(form.id==='co-form')return collab.submit(form,values);
    if(form.id==='gr-query')return graph.submit(values);
    if(form.id.startsWith('ex-'))return exchange.submit(form,values);
    if(form.id.startsWith('fx-'))return fusion.submit(form,values);
    if(form.id.startsWith('ti-'))return intel.submit(form,values);
    if(form.id.startsWith('mem-'))return memory.submit(form,values);
    if(form.id.startsWith('mcp-')) return mcp.submit(form,values);
    if(['watch-form','channel-form'].includes(form.id)) return watch.submit(form,values);
    if(form.id==='agent-form') return launchAgent(form,values);
    if(form.id==='settings-form'){values.clear_ai_key=values.clear_ai_key==='on';const config=await api('/api/config',values);setConfig(config);renderSettings();toast('连接配置已保存');}
    if(form.id==='host-filter'){state.keyword=values.keyword;state.severity=values.severity;state.page=1;await loadOverview();}
    if(['investigate-form','recheck-form'].includes(form.id)){
      const payload={...values,time_from:Math.floor(new Date(values.time_from).getTime()/1000),time_to:Math.floor(new Date(values.time_to).getTime()/1000)};
      try {const data=await api(form.id==='investigate-form'?'/api/investigate':`/api/cases/${state.case.id}/recheck`,payload);closeModal();state.tab='overview';if(form.id==='recheck-form')await updateCase(data);else location.hash='case/'+data.id;toast('调查快照已保存');}
      catch(error){$('#form-error').textContent=error.message;throw error;}
    }
    if(form.id==='remediation-form'){await updateCase(await api(`/api/cases/${state.case.id}/remediation`,{...values,performed_at:Math.floor(new Date(values.performed_at).getTime()/1000)}));state.tab='remediation';renderCase();toast('已保存用户声明的处置记录，未执行远端操作');}
    if(form.id==='note-form'){
      const id=state.case.id,doc=await api(`/api/cases/${id}/note`,{text:values.text});
      if(noteDrafts.get(id)===values.text)noteDrafts.delete(id);
      if(state.case?.id===id&&form.isConnected)await updateCase(doc);
      toast('记录已保存');
    }
  });
});
document.addEventListener('change',event=>{
  fusion.change(event.target).catch(e=>toast(e.message,true));
  intel.change(event.target).catch(e=>toast(e.message,true));
  mcp.change(event.target);
  watch.change(event.target);
  if(event.target.id==='hours'){state.hours=Number(event.target.value);state.page=1;loadOverview().catch(e=>toast(e.message,true));}
  if(event.target.id==='snapshot'){
    state.snapshot=Number(event.target.value);state.agentRun=null;syncCaseLocation();renderCase();
  }
  if(event.target.id==='agent-history'){state.agentRun=event.target.value;renderCaseContent();}
  if(event.target.id==='evidence-direction')renderTimeline();
  if(event.target.id==='remediation-select'){const record=state.case.remediations.find(r=>r.id===event.target.value);$('#time_from').value=localInput(Math.ceil((record?record.performed_at:state.case.snapshots.at(-1).analysis.time_to)/60)*60);}
});
document.addEventListener('input',event=>{
  const field=event.target;
  if(field.id==='evidence-search') renderTimeline();
  if(field.id==='agent-target') document.querySelectorAll('[data-action=preset]').forEach(el=>
    el.setAttribute('aria-pressed',el.dataset.ip===field.value.trim()));
  if(field.matches('#agent-form input[type=datetime-local]')) document.querySelectorAll('[data-action=range]').forEach(el=>el.setAttribute('aria-pressed','false'));
});
document.addEventListener('keydown',event=>{if((event.key==='Enter'||event.key===' ')&&event.target.matches('.graph-node')){event.preventDefault();peerModal(event.target.dataset.peer);}});
window.addEventListener('beforeunload',e=>{if(noteDrafts.size){e.preventDefault();e.returnValue=''}});
window.addEventListener('hashchange',()=>{closeModal();route();});
try {const bootstrap=await api('/api/bootstrap');state.token=bootstrap.token;
  state.account=bootstrap.account;state.identity=bootstrap.identity;state.version=bootstrap.version;
  $('#app-version').textContent='v'+bootstrap.version;
  if(state.account) {
    $('.local-mark').textContent='Team · '+state.account;

    $('.avatar').textContent=state.account.slice(0,2).toUpperCase();
    $('.avatar').title=state.account;
  }
  setConfig(bootstrap.config);
  await route();} catch(error){$('#main').innerHTML=empty('工作台启动失败',error.message);}

function refButtons(refs) {return refs.map(ref=>`<button class="ref" data-action="evidence" data-ref="${esc(ref)}">${esc(ref)} ↗</button>`).join(' ');}
function renderGroups(a) {
  $('#case-content').innerHTML=`<section class="panel"><div class="panel-header"><h2>${a.groups.length} 个归并事件 · ${a.evidence.length} 条原始记录</h2>${badge('保留原始证据','outline')}</div><div class="panel-body"><p class="subtitle">按规则、类型、通信对象、角色、结果及节点归并。不同结果或节点不合并；同组不代表已确认同一攻击活动。</p></div><div class="table-wrap"><table><thead><tr><th>事件</th><th>目标角色</th><th>记录数</th><th>首次 / 最后发现</th><th></th></tr></thead><tbody>${a.groups.map(g=>`<tr><td>${esc(g.name)}<span class="cell-secondary">${esc(g.src_ip)} → ${esc(g.dest_ip)}</span></td><td>${esc(g.role)}</td><td>${g.count}</td><td>${stamp(g.first_seen)}<span class="cell-secondary">${stamp(g.last_seen)}</span></td><td><button class="button ghost" data-action="group" data-group="${g.id}">查看证据</button></td></tr>`).join('')}</tbody></table></div>${a.groups.length?'':empty('没有可归并的记录','请检查查询窗口和数据覆盖。')}</section>`;
}
function groupModal(id) {const group=currentSnapshot().analysis.groups.find(g=>g.id===id);if(!group)return;modal(group.name,`<p>${group.count} 条记录 · ${stamp(group.first_seen)} — ${stamp(group.last_seen)}</p><p class="subtitle">${esc(group.role)} · 结果：${esc(group.result)}</p><div class="refs">${refButtons(group.evidence)}</div>`);}
function renderRelated(c,a) {
  $('#case-content').innerHTML=`<section class="panel"><div class="panel-header"><h2>关联调查</h2>${badge('相同来源与时间窗口','outline')}</div><div class="panel-body"><p class="subtitle">域名使用完整域名精确匹配 data / IOC 字段，不包含 URL 路径子串或子域名模糊检索。</p>${c.links.length?`<div class="related-links">${c.links.map(link=>`<a class="button" href="#case/${esc(link.case_id)}">${link.direction==='parent'?'来源调查':'继续调查'}：${esc(link.target)} →</a>`).join('')}</div>`:''}</div><div class="table-wrap"><table><thead><tr><th>关联对象</th><th>类型</th><th>来源证据</th><th></th></tr></thead><tbody>${a.related_targets.map(item=>`<tr><td class="ip">${esc(item.target)}</td><td>${item.kind==='ip'?'IP':'域名'}</td><td>${refButtons(item.evidence.slice(0,5))}${item.evidence.length>5?` 等 ${item.evidence.length} 条`:''}</td><td><button class="button" data-action="pivot" data-target="${esc(item.target)}">建立关联调查 →</button></td></tr>`).join('')}</tbody></table></div>${a.related_targets.length?'':empty('当前没有可继续调查的对象','相关对象从原始通信 IP 与 IOC 字段中提取。')}</section>`;
}
function renderRemediations(c) {
  $('#case-content').innerHTML=`<section class="panel"><div class="panel-header"><h2>处置记录与复查</h2>${badge('只记录，不执行处置','outline')}</div><div class="panel-body"><div class="callout"><p>记录实际发生的处置动作与时间，再选择基准快照进行复查。这里的记录由用户声明，工具没有执行封禁、隔离或修复。</p></div><form id="remediation-form" class="narrow"><div class="form-grid">${inputField('处置时间','performed_at',localInput(Math.floor(Date.now()/1000)),'datetime-local','','required')}${inputField('处置对象范围','scope','','text','例如某台主机或明确的目的地址。','required maxlength="3000"')}<div class="field full"><label for="remediation-action">已执行的动作</label><textarea id="remediation-action" name="action" required maxlength="3000" placeholder="记录已经执行的动作，不要填写计划。"></textarea></div><div class="field full"><label for="verification">执行依据</label><textarea id="verification" name="verification" required maxlength="3000" placeholder="例如工单号、执行人确认、设备回执，或注明尚未核验。"></textarea></div></div><div class="form-footer"><button class="button primary" type="submit">保存处置记录</button></div></form><hr class="divider">${c.remediations.length?c.remediations.slice().reverse().map(r=>`<article class="note"><h3>${esc(r.action)}</h3><p>处置时间：${stamp(r.performed_at)}<br>对象：${esc(r.scope)}<br>执行依据：${esc(r.verification)}</p><small>记录于 ${stamp(r.recorded_at)} · 用户声明，工具未执行</small></article>`).join(''):empty('暂无处置记录','可先核查证据，实际处置后再记录。')}</div></section>`;
}
function remediationResult(r) {
  return `<section class="callout ${r.baseline_missing||r.coverage_partial?'warning':''}"><div><strong>基于处置时间的复查</strong><p>${esc(r.action)} · ${stamp(r.performed_at)}<br>${esc(r.statement)}<br>处置前基准 ${r.baseline_evidence} 条 · 处置后 ${r.post_evidence} 条 · 相同对象同类记录 ${r.repeated_evidence.length} 条 · 对象变化的同类记录 ${r.changed_peer_evidence.length} 条</p>${r.baseline_missing?'<p>缺少处置前基准证据，无法判断是否复发。</p>':''}${r.coverage_partial?'<p>前后查询存在覆盖缺口，不能据此确认处置有效。</p>':''}<div class="refs">${refButtons([...r.repeated_evidence,...r.changed_peer_evidence].slice(0,12))}</div><small>${esc(r.note)}</small></div></section>`;
}
function recheckModal() {
  const c=state.case,last=c.snapshots.at(-1).analysis,end=Math.floor(Date.now()/1000);
  modal('复查查询',`<form id="recheck-form"><div class="field"><label for="remediation-select">关联处置记录</label><select id="remediation-select" name="remediation_id"><option value="">普通后续窗口复查</option>${c.remediations.map(r=>`<option value="${esc(r.id)}">${stamp(r.performed_at)} · ${esc(r.action)}</option>`).join('')}</select></div><div class="field"><label for="baseline-snapshot">处置前基准快照</label><select id="baseline-snapshot" name="baseline_snapshot_id">${c.snapshots.map((snap,i)=>`<option value="${snap.id}" ${i===state.snapshot?'selected':''}>${i+1}. ${stamp(snap.created_at)}</option>`).join('')}</select><small>关联处置时，仅比较基准快照中早于处置时间的记录。</small></div><div class="form-grid">${inputField('开始时间','time_from',localInput(Math.ceil(last.time_to/60)*60),'datetime-local','','required')}${inputField('结束时间','time_to',localInput(end),'datetime-local','','required')}</div><p class="subtitle">普通复查从上次查询结束后开始；关联处置的复查从处置时间后开始。无记录不能证明风险消失。</p><div class="form-footer"><button class="button primary" type="submit">查询并保存复查</button></div><p id="form-error" class="inline-error"></p></form>`);
}
function narrowModal(){const a=currentSnapshot().analysis;newInvestigation(a.ip,{time_from:Math.max(a.time_from,a.time_to-3600),time_to:a.time_to});}
function renderClaim(claim) {
  const label={supported:'有支持证据',uncertain:'待核实',conflicted:'证据存在分歧'}[claim.status];
  return `<section class="panel question ai-claim"><div class="question-top"><h3>${esc(claim.conclusion)}</h3>${badge(label,'orange')}</div><p>支持证据</p><div class="refs">${claim.support.length?refButtons(claim.support):'无'}</div><p class="subtitle">反对证据</p><div class="refs">${claim.against.length?refButtons(claim.against):'未提供，不代表判断成立'}</div><p class="subtitle">缺失信息：${esc(claim.gaps.join('；'))}</p><p class="subtitle">下一步：${esc(claim.next_steps.join('；'))}</p></section>`;
}

function syncCaseLocation() {
  const view=state.tab;
  history.replaceState(null,'',`#case/${state.case.id}/${view}/${currentSnapshot().id}`);
}

async function launchAgent(form, values) {
  const version=state.routeVersion;
  const fresh='ip' in values;
  let origin=fresh?null:state.case, snap=currentSnapshot();
  try {
    if(fresh) {
      origin=await api('/api/investigate',{
        ip:values.ip,
        time_from:Math.floor(new Date(values.time_from).getTime()/1000),
        time_to:Math.floor(new Date(values.time_to).getTime()/1000),
        expected_source:state.config.mode==='demo'?'demo:':state.config.tdp_url,
      });
      snap=origin.snapshots[0];
      if(version!==state.routeVersion) return;
    }
    const run=await api(`/api/cases/${origin.id}/agent`,{
      snapshot_id:snap.id, budget:Number(values.budget), max_depth:Number(values.max_depth),
      use_ai:values.use_ai==='on',
    });
    if(version!==state.routeVersion || !form.isConnected) return;
    if(fresh) {
      location.hash=`case/${origin.id}/agent/${snap.id}`;
    } else {
      state.agentRun=run.id;
      (snap.agent_runs??=[]).push(run);
      renderCaseContent();
    }
  } catch(error) {
    const message=$('.inline-error',form);
    message.textContent=error.message;
    if(fresh && origin?.id && version===state.routeVersion) {
      const link=document.createElement('a');
      link.href=`#case/${origin.id}/agent/${snap.id}`;
      link.textContent=' 起始查询已保存，打开档案 →';
      message.append(link);
    }
  }
}

function scheduleProgress(c,snap,delay=750) {
  clearTimeout(agentTimer);
  const showing=()=>state.case===c && currentSnapshot()===snap && state.tab==='agent' && $('#case-content');
  agentTimer=setTimeout(async()=>{
    try {
      const progress=await api(`/api/cases/${c.id}/agent/${snap.id}`);
      if(!showing()) return;
      if(JSON.stringify(snap.agent_runs)===JSON.stringify(progress.runs) && isActive(progress.runs.at(-1))) {
        if($('#agent-error')) $('#agent-error').textContent='';
        return scheduleProgress(c,snap);
      }
      snap.agent_runs=progress.runs;
      if(!isActive(progress.runs.at(-1))) {
        const updated=await api('/api/cases/'+c.id);
        if(!showing()) return;
        c.links=updated.links;
      }
      renderCaseContent();
    } catch(error) {
      if(!showing()) return;
      const target=$('#agent-error');
      if(target) target.textContent='进度更新失败，正在重试。'+error.message;
      scheduleProgress(c,snap,3500);
    }
  },delay);
}

function renderWork(c,snap){
  const flows=(c.playbook_runs||[]).filter(r=>r.snapshot_id===snap.id);
  const rounds=(c.collab_runs||[]).filter(r=>r.snapshot_id===snap.id);
  const label={running:'执行中',waiting_human:'待人工处理',failed:'失败',finished:'已完成',interrupted:'已中断',stopped:'已停止',paused:'暂停'};
  const all=[...flows.map(r=>({...r,href:'playbooks/run/'+r.id,title:r.book_name})),
    ...rounds.map(r=>({...r,href:'collab/'+r.id,title:'协同调查'})),
    ...(snap.agent_runs||[]).map(r=>({...r,href:'case/'+c.id+'/agent/'+snap.id,title:'自主调查'}))].sort((a,b)=>b.started_at-a.started_at);
  const target=encodeURIComponent(c.ip),a=snap.analysis;
  $('#case-content').innerHTML=`<div class="tl-recents"><section class="panel"><div class="panel-header"><h2>本次快照的调查记录</h2>${badge(all.length+' 轮','blue')}</div>
    ${all.map(r=>`<a class="tl-recent" href="#${r.href}">${icon('activity')}<div><strong>${esc(r.title)}</strong><small>${stamp(r.started_at)}</small></div>
       ${badge(label[r.status]||r.status,'outline')}${icon('arrow')}</a>`).join('')||empty('暂无执行记录','可直接从这份快照开始协同或剧本调查。')}</section>
    <section class="panel panel-body"><h2>围绕同一对象继续调查</h2><p class="subtitle">沿用本次快照的对象和查询窗口。关联结果取自当前平台已留存的数据。</p>
       <div class="tl-group"><a href="#fusion/${target}/${a.time_from}/${a.time_to}">统一时间线 ↗</a><a href="#graph/${target}/${a.time_from}/${a.time_to}">关系图谱 ↗</a>
       <a href="#playbooks/case/${c.id}/${snap.id}">发起剧本复核 ↗</a>
       <a href="#collab/new/${c.id}/${snap.id}">发起协同调查 ↗</a></div>
       <button class="button primary" data-action="export">预览当前快照报告</button></section></div>`;
}

async function reportPreview(){
  const c=state.case,snap=currentSnapshot(),version=state.routeVersion;
  const data=await api('/api/cases/'+c.id+'/export/'+snap.id);
  if(state.routeVersion!==version||snap!==currentSnapshot())return;
  modal('调查报告 · '+c.ip,`<div class="op-row"><span class="tl-code">快照 ${state.snapshot+1} · ${stamp(snap.created_at)}</span>
    ${badge(c.source.startsWith('demo:')?'合成演练':'包含调查数据','orange')}</div>
    <p class="subtitle">调查数据来自当前快照，人工记录和档案状态使用最新值。分享前请核对敏感内容。</p>
    <pre class="tl-report">${esc(data.markdown)}</pre>`,`<button class="button" data-action="close">关闭</button><button class="button primary" id="tl-report-save">下载 Markdown</button>`);
  $('#tl-report-save').onclick=()=>{
    const a=document.createElement('a');
    a.href=URL.createObjectURL(new Blob([data.markdown],{type:'text/markdown;charset=utf-8'}));
    a.download='TraceLens-'+c.ip.replaceAll(':','-')+'-'+snap.id.slice(0,8)+'.md';a.click();
    setTimeout(()=>URL.revokeObjectURL(a.href),2000);toast('已导出所选快照报告，请妥善保存。');
  };
}
