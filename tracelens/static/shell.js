import {icon,esc,stamp,badge} from './ui.js';

const $=id=>document.getElementById(id);
const areas=[
  ['工作台','home',[['home','工作台'],['overview','告警总览']]],
  ['调查','cases',[['cases','调查档案'],['overview','告警主机'],['agent','自主调查'],['collab','协同调查']]],
  ['情报','intel',[['intel','情报中心'],['fusion','证据关联'],['graph','关系图谱'],['exchange','情报交换'],['memory','知识库']]],
  ['自动化','playbooks',[['playbooks','剧本中心'],['market','模板市场'],['playbooks/runs','执行中心'],['playbooks/triggers','自动触发'],['watch','持续值守']]],
  ['协作','desk',[['desk','协作中心']]],
  ['分析','ops',[['ops','运营分析'],['evaluation','评估中心']]],
  ['设置','system',[['system','系统检查'],['sources','数据源'],['settings','连接设置'],['management','Agent 与模型'],['mcp','MCP 管理'],['about','关于']]],
];
const shortcuts=[['desk/mine','我的待办'],['desk/review','审批中心'],['desk/audit','操作审计'],['desk/notices','站内通知'],
  ['playbooks/review','人工复核模板'],['memory/history','历史案例'],['fusion/import','导入日志'],['ops/nodes','耗时热力图'],
  ['ops/trends','趋势与报表'],['evaluation/compare','效果对比'],['management/models','模型管理']];
const navLink=([key,name],active)=>`<a href="#${key}" ${active?'aria-current="page" class="active"':''}>${esc(name)}</a>`;
const names=Object.fromEntries(areas.flatMap(g=>g[2]));
const themeKey='tracelens.ui.theme.v1';
function applyTheme(theme){
  document.documentElement.dataset.theme=theme==='light'?'light':'dark';
  const label=theme==='light'?'切换到深色':'切换到浅色';
  $('tl-theme').innerHTML=icon(theme==='light'?'moon':'sun');
  $('tl-theme').title=label;$('tl-theme').setAttribute('aria-label',label);
}
export function createShell({state,api,modal,closeModal,route,toast}){
  const top=$('primary'),sub=$('secondary');
  let cache,activeCase,previous='',positions=new Map();
  try{applyTheme(localStorage.getItem(themeKey))}catch{applyTheme('dark')}
  $('quick-find').innerHTML=icon('search')+'<span>搜索</span><kbd>'+(navigator.platform.includes('Mac')?'⌘':'Ctrl')+' K</kbd>';
  $('system-link').innerHTML=icon('settings');
  top.innerHTML=areas.slice(0,6).map(([title,key])=>`<a data-nav="${key}" href="#${key}">${title}</a>`).join('');
  document.querySelector('.tl-skip').onclick=e=>{e.preventDefault();$('main').focus()};
  function sync(page,id){
    const current=location.hash||'#home';
    if(previous)positions.set(previous,window.scrollY);
    if(positions.size>64)positions.delete(positions.keys().next().value);
    previous=current;
    const key=page==='case'?'cases':page||'home';
    const group=key==='overview'?areas[1]:areas.find(g=>g[2].some(a=>a[0]===key))||areas[0];
    const label=names[page]||({case:'调查详情'})[page]||'工作台';
    document.title=label+' · TraceLens 威胁透镜';
    for(const a of top.children){
      const active=a.dataset.nav===group[1];
      a.classList.toggle('active',active);
      if(active)a.setAttribute('aria-current','page');else a.removeAttribute('aria-current');
    }
    $('system-link').classList.toggle('active',group[1]==='system');
    const exact=group[2].find(([path])=>path===key+'/'+id)?.[0]||key;
    const links=[...group[2]];
    if(group[1]==='system'&&state.identity?.admin)links.push(['desk/members','成员与权限']);
    sub.hidden=group[1]==='home'||links.length<2||page==='case';
    sub.innerHTML=`<div class="tl-sub">${links.map(entry=>navLink(entry,entry[0]===exact)).join('')}
      ${group[1]==='cases'&&page!=='cases'?'<button class="tl-link" data-action="tl-launch">＋ 发起调查</button>':''}
      ${activeCase&&group[1]==='intel'?`<a class="tl-back" href="${activeCase.url}">← 返回调查 · ${esc(activeCase.target)}</a>`:''}</div>`;
    const link=sub.querySelector('.active');
    if(link&&!sub.hidden)link.parentNode.scrollLeft=link.offsetLeft-link.parentNode.offsetLeft-80;
  }
  function rememberCase(c,snap,tab){activeCase={url:`#case/${c.id}/${tab}/${snap.id}`,target:c.ip}}
  function restore(version){
    const y=positions.get(location.hash||'#home')||0;
    requestAnimationFrame(()=>{if(version===state.routeVersion)window.scrollTo(0,y)});
  }
  function reset(){activeCase=null;positions.clear();previous='';cache=null}
  async function search(){
    const serial=state.routeVersion;
    modal('全局搜索',`<div class="tl-search"><input type="search" id="tl-query" aria-label="搜索功能、对象或任务" placeholder="输入功能、IP、域名或任务编号" autocomplete="off">
      <div id="tl-results"></div><small>↑ ↓ 选择　Enter 打开　Esc 关闭</small></div>`);
    const input=$('tl-query'),results=$('tl-results');
    const shortcutsList=[...new Map([...Object.entries(names),...shortcuts,...(state.identity?.admin?[['desk/members','成员与权限']]:[])])].map(([key,title])=>[key,title,'功能']);
    let items=shortcutsList,at=0;
    function paint(){
      const word=input.value.trim().toLowerCase();
      const list=items.filter(row=>row.join(' ').toLowerCase().includes(word)).slice(0,30);
      if(at>=list.length)at=0;
      results.innerHTML=list.map(([url,title,type],i)=>`<a href="#${esc(url)}" class="${i===at?'chosen':''}"><span>${esc(title)}</span><small>${esc(type)}</small></a>`).join('')||'<p class="op-hint">未找到匹配的功能、档案或任务</p>';
      results.children[at]?.scrollIntoView({block:'nearest'});
    }
    input.oninput=()=>{at=0;paint()};
    input.onkeydown=e=>{
      const rows=results.querySelectorAll('a');
      if(!rows.length)return;
      if(['ArrowUp','ArrowDown','Enter'].includes(e.key))e.preventDefault();
      if(e.key==='Enter')rows[at]?.click();
      if(e.key==='ArrowUp'||e.key==='ArrowDown'){at=(at+rows.length+(e.key==='ArrowDown'?1:-1))%rows.length;paint()}
    };
    results.onclick=e=>{if(e.target.closest('a'))closeModal()};
    paint();
    const [archive,work]=await Promise.allSettled([api('/api/workspace/library'),api('/api/desk')]);
    if(serial!==state.routeVersion||!input.isConnected)return;
    if(archive.status==='fulfilled')items=items.concat(archive.value.cases.map(c=>['case/'+c.id+'/overview/'+c.snapshot,c.title,'调查档案 · '+c.ip]));
    if(work.status==='fulfilled')items=items.concat(work.value.jobs.map(j=>['desk/task/'+j.id,j.label,'协作 · TL-'+j.id.slice(0,7)]));
    paint();
  }
  document.addEventListener('keydown',e=>{
    if((e.metaKey||e.ctrlKey)&&e.key.toLowerCase()==='k'&&!$('dialog').open){
      e.preventDefault();search().catch(err=>toast(err.message,true));
    }
  });
  async function system(){
    const v=state.routeVersion,info=await api('/api/workspace/health');
    if(v!==state.routeVersion)return;
    const rows=[
      ['sources','数据源',info.demo?'合成演练':info.offline?'已离线':info.configured?'已配置':'待配置',info.platform+' · '+(info.last?'最近请求 '+stamp(info.last.at)+' · '+info.last.status:'尚无请求记录'),'sources'],
      ['cases','档案与协作','可读取','档案库和任务记录可访问 · 当前待人工处理 '+info.stats.waiting+' 轮','cases'],
      ['watch','后台调度',info.scheduler?'运行中':'未运行',info.stats.watch+' 个值守任务 · '+info.stats.triggers+' 个触发器','watch'],
      ['playbooks','调查执行权',info.occupied?'占用中':'空闲','同一工作区同时执行一轮调查，人工等待会释放执行权','playbooks/runs'],
      ['management','默认模型',info.model?'已配置':'未配置','模型为可选能力，可以使用本地规则调查','management/models'],
      ['mcp','MCP 服务',info.mcp?'已启用':'已关闭','90 个工具 · 83 个只读，实际能力以令牌授权为准','mcp']];
    $('main').innerHTML=`<div class="page-heading"><div><h1>系统检查</h1><p class="subtitle">本地状态 · ${stamp(info.at)} · 不向数据源或模型发出请求</p></div>
      <button class="button" data-action="refresh">${icon('refresh')} 重新检查</button></div>
      <div class="tl-services">${rows.map(([i,title,status,desc,url])=>`<a class="panel" href="#${url}"><div class="op-row">
      <h2>${icon(i)} ${title}</h2>${badge(status,/可读取|已配置|空闲|运行中|已启用/.test(status)?'green':'outline')}</div><p>${esc(desc)}</p></a>`).join('')}</div>
      <div class="op-split"><section class="panel panel-body"><h2>运行记录</h2><p class="subtitle">按功能查看最近请求、失败和授权情况。</p>
        <div class="tl-group"><a href="#sources">连接记录 ↗</a><a href="#mcp">MCP 审计 ↗</a><a href="#desk/audit">协作审计 ↗</a><a href="#playbooks/runs">执行日志 ↗</a></div>
        ${info.logs.slice(0,8).map(x=>`<div class="tl-kv"><span>${stamp(x.at)}</span>批量调整 · ${{'status-investigating':'调查中','status-closed':'已归档','status-monitoring':'持续观察'}[x.action]||'状态'} · ${x.count} 份</div>`).join('')}</section>
        <section class="panel panel-body"><h2>升级与恢复</h2><p class="subtitle">先停止写入并备份工作区。备份文件包含凭据与敏感证据，恢复时使用独立目录复核，再切换实例。</p>
         <a href="https://github.com/GuoyuanSen/tracelens-tdp/blob/v1.0.0/docs/backup.md" rel="noreferrer" target="_blank">查看备份与恢复手册 ↗</a></section></div>`;
  }
  function about(){
    $('main').innerHTML=`<section class="panel tl-about"><img src="/favicon.svg" alt="" width="76" height="76"><h1>TraceLens · 威胁透镜</h1>
      <div class="actions">${badge('v'+state.version,'green')}${badge(state.account?'Team 私有部署':'Local 本地运行','outline')}</div>
      <h2>面向企业安全团队的多 Agent 威胁调查与运营平台</h2>
      <p>核对网络、DNS、终端与威胁情报，在同一份证据上调查、协作和复盘。</p>
      <p>TraceLens 为独立的非官方项目，未获得 ThreatBook 官方背书。支持与已授权的 ThreatBook TDP 环境对接，产品名称仅用于说明兼容性。</p>
      <div class="actions"><a href="#system" class="button primary">系统检查</a><a target="_blank" rel="noreferrer" class="button" href="https://github.com/GuoyuanSen/tracelens-tdp/tree/v1.0.0/docs">使用文档 ↗</a></div></section>`;
  }
  async function launch(target='',mode='single'){
    const version=state.routeVersion;
    const [catalog,management]=await Promise.all([api('/api/playbooks'),api('/api/management')]);
    if(version!==state.routeVersion)return;
    const demo=state.config.mode==='demo';
    const books=catalog.books.filter(b=>b.version&&b.enabled);
    const teams=Object.values(management.teams).filter(t=>t.enabled);
    cache={scope:catalog.scope,books};
    if((state.config.mode==='demo')!==catalog.scope.startsWith('demo:')||
       (state.config.mode!=='demo'&&state.config.ready&&state.config.tdp_url.replace(/\/$/,'')!==catalog.scope))
      throw new Error('连接已改变，请刷新工作台再发起调查。');
    const now=Math.floor(Date.now()/1000);
    const range=location.hash==='#overview'&&state.range?state.range:{time_from:now-86400,time_to:now};
    modal('发起调查',`<form class="tl-start" id="tl-launch">
      <div class="op-row"><span class="muted">数据来源</span>${badge(demo?'合成演练':state.config.ready?state.config.instance:'未连接',demo?'orange':'blue')}</div>
      <label class="field">调查对象<input name="target" value="${esc(target)}" placeholder="输入 IP 地址或完整域名" required autocomplete="off"></label>
      ${demo?'<div class="actions"><button class="button small" data-action="tl-fill" type="button">财务终端 · 192.0.2.10</button><button class="button small" data-action="tl-domain" type="button">示例域名</button></div>':''}
      <div class="tl-range"><label class="field">开始时间<input type="datetime-local" name="start" value="${local(range.time_from)}" required></label>
      <label class="field">结束时间<input type="datetime-local" name="end" value="${local(range.time_to)}" required></label></div>
      <div class="tl-modes">${[['single','search','单次查询','留存当前证据'],['agent','agent','自主调查','最多追加 2 次查询'],['collab','collab','协同调查','专业角色交叉复核'],['playbook','playbooks','剧本调查','按发布版本执行']].map(([k,i,title,desc])=>`<label><input type="radio" name="kind" value="${k}" ${k===mode?'checked':''}><span>${icon(i)}<strong>${title}</strong><small>${desc}</small></span></label>`).join('')}</div>
      <label class="field" id="tl-plan">已发布剧本<select name="plan">${books.map(b=>`<option value="${esc(b.id)}">${esc(b.published_name||b.name)} · v${b.version}</option>`).join('')}</select></label>
      <label class="field" id="tl-team">分析团队<select name="team">${teams.map(t=>`<option value="${esc(t.id)}">${esc(t.name)}</option>`).join('')}</select></label>
      <div class="op-hint" id="tl-scope"></div>
      ${!state.config.ready?'<div class="actions"><a href="#settings">连接 TDP ↗</a><a href="#fusion/import">导入已有数据 ↗</a><button type="button" class="button small" data-action="tl-demo">体验离线调查</button></div>':''}
      <div class="form-footer"><span role="alert" class="inline-error"></span><button type="submit" class="button primary" ${state.config.ready?'':'disabled'}>开始调查</button></div></form>`);
    const f=$('tl-launch');
    const update=()=>{
      const type=f.elements.kind.value;
      $('tl-team').hidden=type!=='collab';$('tl-plan').hidden=type!=='playbook';
      $('tl-scope').textContent=!state.config.ready?'未配置可用连接。可以使用已有快照，或体验离线调查。':type==='playbook'?
        '确认后建立起点快照并运行剧本。按剧本设置可能刷新 TDP、创建共享任务和发送提醒，模型调用仍需逐次授权。':
        type==='collab'?'保存起点快照并启动标准协同调查，按团队预算追加只读查询。本次不请求模型。':
        '将只读查询并保存证据快照，本次不请求模型。';
    };
    f.onchange=update;update();
  }
  async function submit(form,v){
    const serial=state.routeVersion;
    let c;
    const scope=cache.scope,book=cache.books.find(b=>b.id===v.plan);
    try{
      if(v.kind==='playbook'&&!book)throw new Error('请先选择已发布剧本');
      if(v.kind==='collab'&&!v.team)throw new Error('请先启用分析团队');
      c=await api('/api/investigate',{ip:v.target.trim(),time_from:Math.floor(Date.parse(v.start)/1000),
        time_to:Math.floor(Date.parse(v.end)/1000),expected_source:scope.startsWith('demo:')?'demo:':scope});
      if(serial!==state.routeVersion||!form.isConnected)return;
      const snap=c.snapshots[0],args={case_id:c.id,snapshot_id:snap.id};
      let to='case/'+c.id+'/overview/'+snap.id;
      if(v.kind==='agent'){
        await api('/api/cases/'+c.id+'/agent',{snapshot_id:snap.id,budget:2,max_depth:2,use_ai:false});
        to='case/'+c.id+'/agent/'+snap.id;
      }else if(v.kind==='collab'){
        const r=await api('/api/collab/start',{...args,mode:'standard',team:v.team});
        to='collab/'+r.id;
      }else if(v.kind==='playbook'){
        const r=await api('/api/playbooks/start',{...args,scope,id:book.id,version:book.version,consent:true});
        to='playbooks/run/'+r.id;
      }
      if(serial===state.routeVersion){closeModal();location.hash=to}
    }catch(err){
      if(!form.isConnected)return;
      const node=form.querySelector('.inline-error');node.textContent=err.message;
      if(c){const a=document.createElement('a');a.href='#case/'+c.id;a.textContent=' 起点已保存，返回档案 ↗';node.append(a)}
    }
  }
  function local(seconds){
    const d=new Date(seconds*1000);d.setMinutes(d.getMinutes()-d.getTimezoneOffset());return d.toISOString().slice(0,16);
  }
  async function click(b){
    const name=b.dataset.action.slice(3);
    if(name==='theme'){
      const theme=document.documentElement.dataset.theme==='light'?'dark':'light';
      applyTheme(theme);
      try{localStorage.setItem(themeKey,theme)}catch{toast('当前浏览器不会保留主题偏好。')}
    }
    if(name==='find')return search();
    if(name==='launch')return launch(b.dataset.ip||'');
    if(name==='domain'||name==='fill')$('tl-launch').elements.target.value=name==='domain'?'c2-demo.example.com':'192.0.2.10';
  }
  return {sync,reset,restore,system,about,launch,submit,click,rememberCase};
}
