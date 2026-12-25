import {badge,esc,icon,localInput,stamp} from './ui.js';

const feeds={onedns:'OneDNS',onesec:'OneSEC',edr:'通用 EDR'};
const sources={...feeds,tdp:'TDP',intel:'威胁情报',watch:'值守复查'};
const kinds={dns:'DNS 查询',asset:'终端信息',login:'登录',process:'进程启动',file:'文件',network:'网络连接',
  alert:'终端告警',action:'处置记录',event:'网络事件',report:'情报入库',review:'值守复查'};
const links={exact:'精确命中',device:'同设备',candidate:'待核实'};
const statusMap={malicious:'恶意标记',clean:'正常标记',unknown:'未知',suspicious:'可疑标记'};
const byId=id=>document.getElementById(id);
const action=(name,text,key='',cls='small')=>`<button type="button" class="button ${cls}" data-action="fx-${name}" data-id="${esc(key)}">${text}</button>`;
const url=(target,start,end)=>'#fusion/'+encodeURIComponent(target)+(start?`/${start}/${end}`:'');
const point=r=>r.domain||r.client_ip||r.hash||r.dest_ip;
const timeInput=s=>localInput(s)+':'+String(new Date(s*1000).getSeconds()).padStart(2,'0');
const title=r=>r.name||r.process||r.path||r.domain||r.hostname||r.user||r.device_id||r.client_ip||kinds[r.type];
const deviceKey=r=>r.source+'/'+r.device_id;
const sourceTag=r=>`<span class="fx-src fx-${r.source}">${sources[r.source]}</span>`;
const navLink=(value,t)=>`<a class="ip" href="${url(value,t.time_from,t.time_to)}">${esc(value)}</a>`;

function queryForm(t) {
  const end=t?.time_to||Math.floor(Date.now()/1000), start=t?.time_from||end-86400;
  return `<form id="fx-search" class="panel fx-search">
    <label class="field">调查对象<input required name="target" maxlength="254" value="${esc(t?.target)}" placeholder="IP、完整域名或文件哈希"></label>
    <label class="field">开始时间<input required type="datetime-local" step="1" name="start" value="${timeInput(start)}"></label>
    <label class="field">结束时间<input required type="datetime-local" step="1" name="end" value="${timeInput(end)}"></label>
    <button type="submit" class="button primary">${icon('search')} 查询本地证据</button></form>`;
}

function importForm(source,scope) {
  return `<form id="fx-import" class="ti-form">
    <div class="ti-hint">导入到 ${esc(scope)} · UTF-8，单次最多 1000 条、512 KiB。请先移除无关敏感列。</div>
    <div class="form-grid"><label class="field">来源<select name="source">${Object.entries(feeds).map(([id,name])=>
      `<option value="${id}" ${id===source?'selected':''}>${name}</option>`).join('')}</select></label>
      <label class="field">时钟修正（秒）<input type="number" min="-86400" max="86400" name="offset" value="0" required></label></div>
    <div class="form-grid"><label class="field">选择文件<input type="file" accept=".csv,.json" id="fx-file"></label>
      <label class="field">格式<select name="format"><option value="csv">CSV</option><option value="json">JSON 数组</option></select></label></div>
    <label class="field">文件内容或粘贴数据<textarea required name="data" placeholder="time,client_ip,domain,answers,blocked"></textarea></label>
    <div class="actions">${action('sample','填入合成示例')}<small>时间支持 Unix 秒、毫秒和带时区的 ISO 8601</small></div>
    <details><summary>自定义字段映射</summary>
      <label class="field">标准字段 → 导出列名<input name="mapping" placeholder='{"time":"发生时间","client_ip":"来源地址"}'></label>
      <small>终端事件的 type 可选 asset、login、process、network、file、alert、action。device_id 用于关联进程。</small></details>
    <div id="fx-preview"></div><p class="inline-error" role="alert"></p>
    <div class="actions"><button type="submit" class="button primary">校验并预览</button>${action('close','取消')}</div></form>`;
}

function overview(info) {
  return `<div class="fx-sources">${Object.entries(feeds).map(([key,name])=>
    `<section class="panel"><span class="scenario-icon">${icon(key==='onedns'?'globe':'monitor')}</span>
      <div><h2>${name}</h2><small>${info.counts[key]||0} 条本地证据</small></div>${action('import','导入',key)}</section>`).join('')}</div>
    <section class="panel"><div class="panel-header"><h2>最近的 DNS 与终端记录</h2><small>按校正时间排序</small></div>
    ${info.recent.length?info.recent.map(r=>`<div class="fx-recent">${sourceTag(r)}<span>${esc(title(r))}</span>
      <small>${stamp(r.time)}</small>${point(r)?`<a href="${url(point(r),Math.max(0,r.time-3600),Math.min(Math.floor(Date.now()/1000)+86400,r.time+3600))}">关联查询 ↗</a>`:''}
      ${action('remove','撤销此批',r.batch,'ghost')}</div>`).join(''):
    `<div class="empty"><h3>从一条日志开始</h3><p>导入 DNS 查询、终端告警或进程记录，按同一时间范围对照本地 TDP 档案。</p></div>`}</section>`;
}

function row(r) {
  const when=new Date(r.time*1000);
  const desc=[r.client_ip,r.dest_ip||r.answers?.join(' / '),r.pid?'PID '+r.pid:'',r.user,
    r.type==='report'?statusMap[r.status]:r.status,r.severity?'级别 '+r.severity:''].filter(Boolean);
  return `<article class="fx-event fx-${r.source}">
    <time datetime="${when.toISOString()}">${when.toTimeString().slice(0,8)}<small>${when.getMonth()+1} 月 ${when.getDate()} 日</small></time>
    <i></i><div class="fx-summary"><div>${sourceTag(r)}<small>${kinds[r.type]}</small>
      ${r.blocked===true?badge('已拦截','orange'):r.blocked===false?badge('未拦截','blue'):r.type==='dns'?badge('拦截未知'):''}
      ${r.shared?badge('IP 对应多个设备','orange'):''}${r.offset?badge((r.offset>0?'+':'')+r.offset+' s','outline'):''}</div>
      <strong>${esc(title(r))}</strong><small>${esc(desc.join('  ·  '))}</small></div>
    <div class="fx-row-end">${badge(links[r.link],r.link==='candidate'?'orange':r.link==='exact'?'green':'outline')}
      ${action('detail','证据 ↗',r.ref,'ghost')}</div></article>`;
}

function endpointPanel(t) {
  const groups=new Map();
  for(const r of t.events.filter(e=>['edr','onesec'].includes(e.source)&&e.device_id)){
    const key=deviceKey(r);
    if(!groups.has(key))groups.set(key,[]);
    groups.get(key).push(r);
  }
  return `<section class="panel"><div class="panel-header"><h2>终端与进程树</h2><small>${groups.size} 台</small></div>
    ${[...groups.values()].map(records=>{
      const asset=records.find(r=>r.type==='asset')||records[0];
      const procs=records.filter(r=>r.type==='process'), depths=new Map();
      return `<div class="fx-device"><div class="actions">${sourceTag(asset)}<strong>${esc(asset.hostname||asset.device_id)}</strong>
        ${records.every(r=>r.link==='candidate')?badge('待核实','orange'):''}</div>
        <small>${esc([asset.device_id,asset.os,asset.client_ip].filter(Boolean).join(' · '))}</small>
        ${procs.map(p=>{
          const depth=p.parent?(depths.get(p.parent)||0)+1:0;
          depths.set(p.ref,depth);
          return `<button class="fx-proc" data-action="fx-detail" data-id="${p.ref}">
            <span>${depth?'　'.repeat(Math.min(5,depth-1))+'└─ ':'• '}${esc(p.process||'进程')}</span>
            <small>${p.parent_ambiguous?'父进程不唯一':p.ppid&&!p.parent?'父进程待核实':''} PID ${esc(p.pid||'未知')}</small></button>`;
        }).join('')||'<p class="subtitle">无可关联的进程记录</p>'}
        ${action('device','查看终端活动 →',deviceKey(asset),'ghost')}</div>`;
    }).join('')||'<p class="panel-body subtitle">缺少稳定设备 ID，无法重建进程树。</p>'}</section>`;
}

function side(t) {
  return `<aside class="fx-aside">
    <section class="panel"><div class="panel-header"><h2>DNS 客户端</h2><small>${t.hosts.length} 组</small></div>
    ${t.hosts.map(h=>`<div class="fx-host">${navLink(h.client_ip,t)}<small>${h.count} 次查询</small>${badge(h.blocks+' 次拦截',h.blocks?'orange':'outline')}</div>`).join('')||
      '<p class="panel-body subtitle">此对象未直接命中 DNS 记录。</p>'}</section>
    ${endpointPanel(t)}
    <section class="panel panel-body fx-rule"><h3>${icon('shield')} 关联依据</h3>
    <p>精确命中仅表示记录含有该对象。同设备需同一来源与设备 ID，时间相差最多 5 分钟。</p>
    <p>仅客户端 IP 和时间相近的记录需核实。DNS 拦截不能排除终端曾经外连。</p></section></aside>`;
}

function detail(r,t) {
  const fields={event_id:'来源事件 ID',device_id:'设备 ID',hostname:'主机',os:'操作系统',client_ip:'客户端 / 源 IP',dest_ip:'目的 IP',
    domain:'域名',answers:'解析地址',user:'用户',process:'进程',pid:'PID',ppid:'父 PID',path:'文件路径',hash:'文件哈希',
    severity:'级别',status:'状态',evidence:'快照引用',ref:'证据 ID',sha256:'记录摘要 SHA-256',batch:'批次'};
  const pivot=['domain','client_ip','dest_ip','hash'];
  return `<div class="fx-detail"><div class="actions">${sourceTag(r)}${badge(links[r.link])}
    ${badge(kinds[r.type])}${r.blocked!=null?badge(r.blocked?'已拦截':'未拦截','blue'):''}</div>
    <h3>${esc(title(r))}</h3><p>${stamp(r.time)} ${r.offset?` · 原始时间 ${stamp(r.original_time)} · 修正 ${r.offset} 秒`:''}</p>
    <dl>${Object.entries(fields).filter(([k])=>String(r[k]??'')).map(([key,name])=>
      `<dt>${name}</dt><dd>${key==='answers'?r.answers.map(ip=>navLink(ip,t)).join(' / '):pivot.includes(key)?navLink(r[key],t):esc(r[key])}</dd>`).join('')}</dl>
    <div class="actions">${r.parent?action('detail','父进程记录',r.parent):''}${r.via?action('detail','关联依据',r.via):''}
      ${r.case_id?`<a href="#case/${r.case_id}/timeline/${r.snapshot_id}">档案时间线 ↗</a>`:''}
      ${r.hash?`<a href="#intel/${r.hash}">文件情报 ↗</a>`:''}
      ${r.batch?action('remove','撤销此批',r.batch,'ghost'):''}</div></div>`;
}

export function createFusionUI({state,api,setConfig,modal,closeModal,toast,route}) {
  let info,t,gateways,preview,filter,device;
  const send=(action,body)=>api('/api/telemetry/'+action,{scope:info.scope,...body});
  const navigate=hash=>hash===location.hash?route():(location.hash=hash);
  const clear=()=>{preview=null;};
  byId('dialog').addEventListener('close',clear);
  byId('dialog').addEventListener('click',event=>{if(event.target.closest('.fx-detail a'))closeModal();});
  function renderEvents(){
    const kind=byId('fx-type').value, term=byId('fx-term').value.trim().toLowerCase();
    const rows=t.events.filter(r=>(!filter||r.source===filter)&&(!device||deviceKey(r)===device)&&
      (!kind||r.type===kind)&&(!term||[r.name,r.process,r.hash,r.hostname,r.user,r.domain,r.device_id,r.client_ip,r.dest_ip,
        r.status,r.pid,r.path].some(v=>v&&String(v).toLowerCase().includes(term))));
    byId('fx-size').textContent=rows.length+' 条';
    byId('fx-list').innerHTML=rows.map(row).join('')||'<div class="empty"><h3>未找到匹配记录</h3><p>请调整筛选条件或时间范围。缺少日志不能证明安全。</p></div>';
    byId('fx-active').innerHTML=device?action('reset',esc(device)+' ×'):'';
    document.querySelectorAll('[data-action="fx-filter"]').forEach(b=>b.setAttribute('aria-pressed',String(b.dataset.id===filter&&!device)));
  }
  function results(){
    const counts={'':t.events.length,...t.counts};
    return `<section class="panel fx-title"><div><small>调查对象 · ${t.kind.toUpperCase()}</small>
      <h2 class="ip">${esc(t.target)}</h2></div>
      <div class="fx-metric"><b>${t.events.length}</b><small>关联记录</small></div>
      <div class="fx-metric"><b>${Object.keys(t.counts).length}</b><small>数据来源</small></div>
      <div class="fx-metric"><b>${t.events.filter(r=>r.link==='candidate').length}</b><small>待核实</small></div>
      <div class="actions"><a class="button small primary" href="#graph/${encodeURIComponent(t.target)}/${t.time_from}/${t.time_to}">${icon('agent')} 关系图谱</a>
        <a class="button small" href="#intel/${encodeURIComponent(t.target)}">情报对比 ↗</a>
        ${gateways.length?action('fetch','读取网关'):''}</div></section>
      ${t.truncated?'<div class="callout warning">结果受到数量限制，请缩短时间范围。进程树可能不完整。</div>':''}
      <div class="fx-layout"><section class="panel"><div class="panel-header"><h2>统一时间线 <small id="fx-size"></small></h2>
        <div class="actions"><input id="fx-term" aria-label="过滤当前记录" placeholder="进程、主机或文件">
          <select id="fx-type" aria-label="事件类型"><option value="">全部类型</option>${[...new Set(t.events.map(r=>r.type))].map(k=>`<option value="${k}">${kinds[k]}</option>`).join('')}</select></div></div>
        <div class="fx-filters">${Object.entries(counts).map(([k,n])=>action('filter',(sources[k]||'全部')+' '+n,k,'small')).join('')}<span id="fx-active"></span></div>
        <div id="fx-list"></div></section>${side(t)}</div>`;
  }
  async function show(id,start,end) {
    const version=state.routeVersion;
    const [data,profiles]=await Promise.all([api('/api/telemetry'),api('/api/sources')]);
    if(version!==state.routeVersion)return;
    if(data.scope!==profiles.scope)throw new Error('数据源已变化，请刷新。');
    info=data;
    const demo=info.scope.startsWith('demo:');
    gateways=profiles.items.filter(p=>!demo&&!profiles.offline&&feeds[p.id]&&p.enabled&&p.ready);
    const now=Math.floor(Date.now()/1000);
    const next=id&&id!=='import'?await send('query',{target:decodeURIComponent(id),time_from:start?Number(start):now-86400,time_to:end?Number(end):now}):null;
    if(version!==state.routeVersion)return;
    t=next;filter='';device='';
    byId('main').innerHTML=`<div class="page-heading"><div><h1>证据关联</h1>
      <p class="subtitle">${esc(demo?'合成演练':info.scope.startsWith('local:')?'本机离线库':info.scope)} · 仅查询本地记录，时间按本机时区显示</p></div>
      <div class="actions">${t?'<a class="button small" href="#fusion">最近记录</a>':action('demo',demo?'载入演练案例':'进入合成演练')}
        <a class="button small" href="#sources">${icon('sources')} 数据源</a>${action('import','＋ 导入日志','','primary')}</div></div>
      ${queryForm(t)}${t?results():overview(info)}`;
    if(t){
      renderEvents();
      byId('fx-term').addEventListener('input',renderEvents);
    }
    if(id==='import'){
      history.replaceState(null,'','#fusion');
      openImport(start);
    }
  }
  function openImport(key) {
    clear();
    modal('导入 DNS 与终端日志',importForm(key,info.scope.startsWith('demo:')?'合成演练（仅限模拟数据）':info.scope));
  }
  async function click(button) {
    const name=button.dataset.action.slice(3), id=button.dataset.id;
    if(name==='import')return openImport(id);
    if(name==='close')return closeModal();
    if(name==='demo'){
      if(state.config.mode!=='demo')setConfig(await api('/api/mode',{mode:'demo'}));
      const reply=await api('/api/telemetry/example',{});
      return navigate(url(reply.target));
    }
    if(name==='sample'){
      const f=byId('fx-import'), now=Math.floor(Date.now()/1000)-60;
      f.elements.format.value='csv';f.elements.mapping.value='';
      f.elements.data.value=f.elements.source.value==='onedns'?
        `time,client_ip,domain,answers,blocked\n${now},192.0.2.10,c2-demo.example.com,203.0.113.40,false`:
        `time,client_ip,device_id,type,process,pid,ppid\n${now},192.0.2.10,WS-001,process,viewer.exe,105,4`;
      return change(f.elements.data);
    }
    if(['device','filter','reset'].includes(name)){
      filter=name==='filter'?id:'';device=name==='device'?id:'';
      byId('fx-type').value='';byId('fx-term').value='';renderEvents();
      if(device)byId('fx-size').scrollIntoView({block:'center'});
    }
    if(name==='detail'){
      const r=t.events.find(r=>r.ref===id);
      if(r)modal('证据详情',detail(r,t));
    }
    if(name==='remove'){
      if(!confirm('将从本平台移除这一批导入的全部 DNS 或终端记录。历史报告与调查引用会保留。确认撤销？'))return;
      const result=await send('remove',{batch:id,confirm:true});
      closeModal();await route();toast(`已撤销 ${result.removed} 条记录`);
    }
    if(name==='fetch'){
      modal('授权网关查询',`<form id="fx-fetch" class="ti-form"><p>将发送 ${esc(t.target)} 和以下时间范围，并保存返回的匹配记录。</p>
        <small>${stamp(t.time_from)} 至 ${stamp(t.time_to)}</small>
        <label class="field">接收方<select name="source">${gateways.map(g=>`<option value="${g.id}">${esc(g.name)} · ${esc(g.destination)}</option>`).join('')}</select></label>
        <label class="check"><input type="checkbox" name="consent" required>已授权接收方读取该对象的记录</label>
        <p class="inline-error" role="alert"></p><button type="submit" class="button primary">确认查询</button></form>`);
    }
  }
  async function change(field){
    if(field.id==='fx-type')return renderEvents();
    if(field.form?.id!=='fx-import')return;
    clear();byId('fx-preview').innerHTML='';
    field.form.querySelector('[type=submit]').textContent='校验并预览';
    if(field.id==='fx-file'&&field.files.length){
      const file=field.files[0];
      if(file.size>524288){field.form.querySelector('.inline-error').textContent='超过 512 KiB，请拆分导入。';return;}
      field.form.elements.format.value=file.name.toLowerCase().endsWith('.json')?'json':'csv';
      field.form.elements.data.value=await file.text();
    }
  }
  async function submit(form,v){
    const version=state.routeVersion;
    try{
      if(form.id==='fx-search'){
        const start=Math.floor(Date.parse(v.start)/1000), end=Math.floor(Date.parse(v.end)/1000);
        if(end<=start||end-start>31*86400||end>Date.now()/1000+86400)throw new Error('请选择有效时间范围，最长 31 天。');
        const value=v.target.trim();
        if(!value||/[\s/%?#]/.test(value))throw new Error('请输入单个 IP、完整域名或文件哈希。');
        return navigate(url(value,start,end));
      }
      if(form.id==='fx-fetch'){
        const gateway=gateways.find(g=>g.id===v.source);
        const result=await send('fetch',{source:v.source,destination:gateway.destination,consent:v.consent==='on',
          target:t.target,time_from:t.time_from,time_to:t.time_to});
        if(version!==state.routeVersion)return;
        closeModal();await route();toast(`新增 ${result.created} 条，重复 ${result.duplicates} 条`);return;
      }
      const payload={...v,mapping:JSON.parse(v.mapping||'{}'),offset:Number(v.offset)};
      const confirm=preview===JSON.stringify(payload);
      const reply=await send('import',{...payload,confirm});
      if(version!==state.routeVersion||!form.isConnected)return;
      if(!confirm){
        preview=JSON.stringify(payload);
        form.querySelector('.inline-error').textContent='';
        byId('fx-preview').innerHTML=`<strong>预计新增 ${reply.created} 条 · 重复 ${reply.duplicates} 条</strong>${reply.sample.map(r=>
          `<p>${stamp(r.time)} · ${kinds[r.type]} · ${esc(title(r))}</p>`).join('')}`;
        form.querySelector('[type=submit]').textContent='确认导入';return;
      }
      closeModal();await navigate('#fusion');toast(`新增 ${reply.created} 条，重复 ${reply.duplicates} 条`);
    }catch(error){
      const area=form.querySelector('.inline-error');
      if(area)area.textContent=error instanceof SyntaxError?'字段映射需要合法的 JSON 对象。':error.message;
      else throw error;
    }
  }
  return {show,click,submit,change};
}
