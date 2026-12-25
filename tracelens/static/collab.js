import {icon,esc,badge,stamp,localInput} from './ui.js';

const $=id=>document.getElementById(id);
const modes={quick:['快速',2,1,1],standard:['标准',4,2,1],deep:['深度',8,3,2]};
const builtins={
  commander:['调查指挥官','agent','制定计划与分配预算'],network:['网络调查','globe','TDP 通信与连接结果'],
  dns:['DNS 调查','sources','域名解析与拦截'],endpoint:['终端调查','monitor','进程、文件与设备身份'],
  intel:['情报与历史','intel','来源冲突与历史授权'],reviewer:['交叉复核','shield','检查分歧和证据缺口']
};
let roles=builtins,agents=Object.keys(builtins),stages=[agents.slice(1,-1)];
function useProfiles(config){
  if(!config){
    roles=builtins;agents=Object.keys(roles);stages=[agents.slice(1,-1)];return;
  }
  stages=config.team.groups.map(group=>group.filter(k=>config.roles[k]?.enabled)).filter(g=>g.length);
  agents=['commander',...stages.flat(),'reviewer'];
  roles=Object.fromEntries(agents.map(k=>{
    const p=config.roles[k];return [k,[esc(p.name),p.icon,esc(p.goal),p.color]];
  }));
}
const states={running:'调查中',waiting:'等待中',awaiting:'等待补证',pausing:'正在暂停',paused:'已暂停',stopped:'已停止',stopping:'正在停止',
  finished:'已完成',partial:'部分完成',failed:'失败',interrupted:'已中断',skipped:'已跳过'};
const verdicts={supported:'证据支持',suspicious:'可疑迹象',conflicted:'证据冲突',insufficient:'证据不足'};
const sources={onedns:'OneDNS',onesec:'OneSEC',edr:'EDR',tdp:'TDP',memory:'历史案例',knowledge:'已审核知识',intel:'威胁情报'};
const colors={finished:'green',running:'blue',partial:'orange',failed:'red',conflicted:'orange',supported:'green',suspicious:'orange'};
const active=r=>['running','pausing','paused','stopping'].includes(r.status);
const tag=v=>badge(states[v]||verdicts[v]||v,colors[v]||'outline');
const btn=(name,text,key='',cls='small')=>`<button class="button ${cls}" type="button" data-action="co-${name}" data-id="${esc(key)}">${text}</button>`;
const cardIcon=k=>`<span class="co-icon co-${k} ${roles[k][3]?'mg-'+roles[k][3]:''}">${icon(roles[k][1])}</span>`;
const refs=(arr=[])=>arr.map(id=>btn('evidence',esc(id),id,'small co-cite')).join('');
const archive=(cid,sid)=>`#case/${cid}/timeline/${sid}`;
const linked=(view,r)=>`#${view}/${encodeURIComponent(r.target)}/${r.time_from}/${r.time_to}`;
const fields={type:'事件类型',client_ip:'客户端地址',dest_ip:'目的地址',src_ip:'源地址',indicator:'指标',process:'进程名',pid:'进程 ID',
  parent:'父进程引用',device_id:'设备编号',hostname:'终端名',domain:'域名',answers:'解析地址',offset:'校时秒数',blocked:'已拦截',
  link:'关联方式',shared:'共享地址',severity:'级别',connected:'已连接',hash:'文件指纹',verdict:'判定',direction:'方向',
  result:'结果',target:'对象',expires_at:'有效至',revision:'版本',knowledge_id:'知识编号'};
const demoText='合成演练 · 所有分析在本地完成';
const clock=seconds=>[Math.floor(seconds/3600),Math.floor(seconds/60)%60,seconds%60].map(n=>String(n).padStart(2,'0')).join(':');

function heading(caption,actions){
  return `<div class="page-heading"><div><h1>协同调查</h1><p class="subtitle">${esc(caption)}</p></div><div class="actions">${actions}</div></div>`;
}
function node(k,run,selected){
  const t=run?.tasks[k];
  const count=run?.findings.filter(f=>f.role===k).length;
  const label=!run?roles[k][2]:k==='commander'?`已查 ${1+run.steps.filter(s=>s.case_id).length} 个对象`:
    k==='reviewer'?`复核 ${run.reviews.length} / ${run.max_reviews} 轮`:`${count} 项发现`;
  const body=`${cardIcon(k)}<strong>${roles[k][0]}</strong><small>${label}</small>`;
  return run?`<button class="co-node" data-action="co-select" data-id="${k}" aria-pressed="${selected===k}" data-status="${t.status}">${body}</button>`:
    `<div class="co-node">${body}</div>`;
}
function diagram(run,selected){
  if(stages.length!==1||stages[0].length!==4){
    return `<div class="co-canvas co-staged"><div class="co-stage">${node('commander',run,selected)}</div>
      ${stages.map((g,i)=>`<div class="co-stage-name">↓　阶段 ${i+1} · ${g.length} 个角色</div><div class="co-workers co-rows">${g.map(k=>node(k,run,selected)).join('')}</div>`).join('')}
      <div class="co-stage">${node('reviewer',run,selected)}</div></div>`;
  }
  const lines=[12.5,37.5,62.5,87.5].map(x=>`<path d="M50 0V18Q50 25 ${x} 25V50 M${x} 50V72Q${x} 75 50 75V100"/>`).join('');
  return `<div class="co-canvas ${run&&active(run)&&run.status!=='paused'?'co-running':''}">
    <svg class="co-lines" viewBox="0 0 100 100" preserveAspectRatio="none" role="img" aria-label="指挥官分配四个专业任务，复核角色汇总证据">${lines}</svg>
    <div class="co-stage">${node('commander',run,selected)}</div>
    <div class="co-workers">${agents.slice(1,5).map(k=>node(k,run,selected)).join('')}</div>
    <div class="co-stage">${node('reviewer',run,selected)}</div></div>`;
}
function setup(config,history,origin,seed,library,team){
  const demo=config.mode==='demo',now=Math.floor(Date.now()/1000);
  const enabled=!!origin||config.ready;
  return heading(demo?demoText:'从同一份快照出发，分工核查网络、DNS、终端和情报。',
    `<a class="button" href="#management">Agent 管理</a><a class="button" href="#agent">单 Agent 模式</a>${btn('demo','运行合成演练 →','','primary')}`)+
    `<div class="co-setup"><section class="panel"><div class="panel-header"><h2>新建协同调查</h2>${badge('只读查询','green')}</div>
      <form class="panel-body ti-form" id="co-form">
      ${origin?`<div><h2 class="ip">${esc(origin.ip)}</h2><small>${stamp(origin.time_from)} — ${stamp(origin.time_to)} · 沿用快照</small></div>`:
         `<label class="field">调查对象<input name="ip" maxlength="253" required value="${esc(seed||(demo?'192.0.2.10':''))}" placeholder="IP 或完整域名"></label>
         <div class="form-grid"><label class="field">开始时间<input type="datetime-local" name="start" value="${localInput(now-86400)}" required></label>
         <label class="field">结束时间<input type="datetime-local" name="end" value="${localInput(now)}" required></label></div>`}
      <label class="field">调查团队<select name="team">${Object.values(library.teams).filter(t=>t.enabled).map(t=>
        `<option value="${t.id}" ${team.id===t.id?'selected':''}>${esc(t.name)} · v${t.rev}</option>`).join('')}</select></label>
      <div class="field">调查模式<div class="co-choices">${Object.entries(modes).map(([k,m])=>`<label>
        <input type="radio" name="mode" value="${k}" ${k==='standard'?'checked':''}><b>${m[0]}</b>
        <small>${m[1]} 次追加 · ${m[2]} 层</small><small>${m[3]} 轮复核</small></label>`).join('')}</div></div>
      ${!demo?'<label id="co-enable-ai" class="check" hidden><input type="checkbox" name="ai">AI 辅助规划 · 启动前预览接收方与内容</label>':''}
      <div class="ti-hint">${demo?'演练不会连接真实平台或模型。':config.offline?'离线模式下，选择「纯本地分析」团队从已有快照复核，不发起外部请求。':enabled?'仅向当前 TDP 查询证据直接关联的对象。':'请先连接 TDP，或通过合成演练体验。'}起始查询另计，多个角色共享追加预算。快速模式按数据启用角色。</div>
      <p class="inline-error" role="alert"></p>
      <div class="actions">${enabled?`<button type="submit" class="button primary">${icon('agent')} 启动协同调查</button>`:'<a class="button" href="#settings">连接 TDP</a>'}
      ${origin?'<a href="#collab">更换起点</a>':''}</div></form></section>
      <section class="panel"><div class="panel-header"><h2>调查团队</h2><small id="co-team-name"></small></div>
        <div id="co-preview">${diagram()}</div><div class="co-note">专业角色共享证据编号。复核时保留相反记录和待核实事项，不按多数意见下结论。</div></section></div>
    <section class="panel"><div class="panel-header"><h2>最近的协同调查</h2><small>当前平台 · 最多 20 轮</small></div>
      ${history.runs.map(r=>`<a class="co-history" href="#collab/${r.id}"><strong class="ip">${esc(r.target)}</strong>
        ${tag(r.status)}<small>${modes[r.mode][0]} · 追加 ${r.used}/${r.budget}</small><small>${stamp(r.started_at)}</small>${icon('arrow')}</a>`).join('')||
        '<div class="empty">完成第一轮调查后，可在这里回看任务和证据。</div>'}</section>`;
}

function header(run,config){
  const actions=active(run)?`${run.status==='paused'?btn('resume','继续调查'):run.status==='running'?btn('pause','暂停调查'):''}
    ${run.status!=='stopping'?btn('stop','停止调查','','small stop'):''}`:'';
  const metric=(name,value)=>`<div><small>${name}</small><b>${value}</b></div>`;
  return heading(config.mode==='demo'?demoText:config.tdp_url,`<a class="button small" href="#collab">调查列表</a>${actions}
    ${!active(run)?`<a class="button small" href="#evaluation/review/${run.id}">调查评估</a><a class="button small" href="#evaluation/replay/${run.id}">回放调查</a>`:''}
    <a class="button small" href="${linked('graph',run)}">${icon('agent')} 关系图谱</a>${btn('export',icon('download')+' 导出报告','','primary')}`)+
    `<section class="panel co-overview"><div><div class="actions">${tag(run.status)}${run.configuration?badge(run.configuration.team.name+' · v'+run.configuration.team.rev):''}${badge(modes[run.mode][0]+'模式 · '+run.max_depth+' 层')}
    ${badge(run.assisted?'AI 辅助规划':'本地规则','blue')}</div><h2 class="ip">${esc(run.target)}</h2>
    <small>${stamp(run.time_from)} — ${stamp(run.time_to)}</small></div>
    ${metric('追加查询',run.used+' / '+run.budget)}${metric('复核轮次',run.reviews.length+' / '+run.max_reviews)}
    ${metric('共享证据',Object.keys(run.evidence).length)}${metric('待核线索',run.remaining)}
    ${metric('运行时长','<span id="co-clock"></span>')}</section>`;
}
function findings(run,list){
  return list.map(f=>`<div class="co-finding"><div class="actions">${tag(f.status)}<small>${roles[f.role][0]}</small></div>
    <p>${esc(f.text)}</p>
    ${f.support.length?`<div class="actions"><small>支持</small>${refs(f.support)}</div>`:''}
    ${f.against.length?`<div class="actions"><small>反对 / 例外</small>${refs(f.against)}</div>`:''}
    ${f.next?`<small>${esc(f.next)}</small>`:''}</div>`).join('')||'<div class="co-note">当前暂无匹配项。</div>';
}
function renderFocus(run,selected,canAI){
  const t=run.tasks[selected],a=run.advice[selected];
  return `<div class="panel-header"><h2>${esc(t.name)}</h2>${tag(t.status)}</div>
    <div class="co-note">${esc(t.goal)}<br>${esc(t.summary)}
      ${run.configuration?`<br><small>角色 v${run.configuration.roles[selected].rev} · ${esc(run.configuration.roles[selected].model_label)} · ${canAI?'可按需辅助':'仅本地分析'}</small>`:''}
      ${t.status==='failed'&&selected!=='commander'&&!active(run)&&run.retryable?btn('retry','单独重试',selected):''}</div>
    ${selected==='commander'?`<div class="co-note">已分配 ${run.used} 次追加查询，最多追查 ${run.max_depth} 层。${run.pending.length?'剩余目标按支持证据排序。':''}</div>`:
     findings(run,run.findings.filter(f=>f.role===selected))}
    ${canAI&&selected!=='commander'&&['finished','partial'].includes(run.status)?`<div class="co-note">${btn('ai','预览 AI 辅助分析',selected)}</div>`:''}
    ${a?`<div class="co-note"><b>模型建议 · 需人工核对</b><br><small>${esc(a.model)} · ${a.usage?.ms??'—'} ms · ${a.usage?.tokens??'未报告'} Token</small>${a.claims.map(c=>`<p>${esc(c.conclusion)}</p><small>${esc([...c.support,...c.against].join(' · '))}</small>`).join('')}</div>`:''}`;
}
function trail(run){
  const steps=run.steps.map((s,i)=>`<div class="co-step"><small>0${i+1} · 第 ${s.depth} 层</small>
    ${s.case_id?`<a class="ip" href="${archive(s.case_id,s.snapshot_id)}">${esc(s.target)} ↗</a>`:`<strong class="ip">${esc(s.target)}</strong>`}
    ${s.error?badge('失败','red'):s.recovered?badge('已重试'):badge(s.events+' 条记录','outline')}
    <small>${esc(s.why)} · ${s.requested_by.map(k=>roles[k][0]).join(' / ')}</small></div>`).join('');
  return `${steps}${run.current?`<div class="co-note">查询中 · ${esc(run.current.target)}</div>`:''}
    ${run.steps.some(s=>s.error)&&run.used<run.budget&&!active(run)&&run.retryable?`<div class="co-note">${btn('retry','重试失败查询 · 消耗 1 次预算','pivot')}</div>`:''}
    ${run.pending.length?`<div class="co-note">待查对象 · ${run.pending.map(s=>esc(s.target)).join(' / ')}</div>`:''}
    <div class="co-note">${esc(run.reason||'按现有快照的直接证据选择关联对象。')}</div>`;
}

export function createCollabUI({api,state,setConfig,modal,closeModal,toast,route}){
  let run,selected,tab,origin,request,interval,timer;
  function destroy(){clearTimeout(timer);clearInterval(interval);run=null;request=null;origin=null}
  const post=(key,payload)=>api('/api/collab/'+key,payload);
  function draw(){
    const top=header(run,state.config);
    const groups={trail:'查询路径',conflicts:'证据冲突',gaps:'补证清单',reviews:'复核记录'};
    const list=tab==='trail'?trail(run):tab==='gaps'?run.gaps.map(g=>`<div class="co-note">${esc(g)}</div>`).join('')||'<div class="co-note">暂未提出补证要求。</div>':
      tab==='conflicts'?findings(run,run.findings.filter(f=>f.status==='conflicted'&&f.role!=='reviewer')):
      run.reviews.map((r,i)=>`<div class="co-note">${stamp(r.at)} · 第 ${i+1} 轮 · 已追加 ${r.used} 次 · ${r.codes.length} 项结论
        <p>${r.requests.length?'建议核查 '+r.requests.map(esc).join(' / '):'没有新增追查建议'}</p></div>`).join('')||'<div class="co-note">等待复核。</div>';
    const roleButtons=agents.map(k=>`<button class="co-agent" data-action="co-select" data-id="${k}" aria-pressed="${k===selected}">${cardIcon(k)}
      <span><b>${roles[k][0]}</b><small>${states[run.tasks[k].status]} · ${run.tasks[k].attempts} 次执行</small></span></button>`);
    const scroll=$('co-inspector')?.scrollTop||0;
    $('main').innerHTML=top+`<div class="co-work">
      <section class="panel co-roster"><div class="panel-header"><h2>调查团队</h2><small>${agents.length}</small></div>${roleButtons.join('')}
      <div class="co-note"><a href="${archive(run.case_id,run.snapshot_id)}">起始快照 ↗</a><br><a href="${linked('fusion',run)}">统一时间线 ↗</a></div></section>
      <div class="co-center"><section class="panel"><div class="panel-header"><h2>协同调查画布</h2><small>${run.reason?esc(run.reason):'按来源和窗口共享证据'}</small></div>
      ${diagram(run,selected)}</section>
      <section class="panel"><div class="co-switch">${Object.entries(groups).map(([k,title])=>`<button aria-pressed="${tab===k}" data-action="co-tab" data-id="${k}">${title}${k==='conflicts'?' '+run.conflicts.length:k==='gaps'?' '+run.gaps.length:''}</button>`).join('')}</div>
      <div class="co-detail">${list}</div></section></div>
      <aside class="panel co-inspector" id="co-inspector">${renderFocus(run,selected,state.config.mode!=='demo'&&!state.config.offline&&(run.configuration?.roles[selected]?.ai_ready??state.config.ai_ready))}</aside>
      </div><section class="panel co-log"><div class="panel-header"><h2>活动日志</h2><small>按时间倒序 · 最近 120 条</small></div>
      <div>${[...run.log].reverse().map(l=>`<p><small>${stamp(l.at)}</small><b>${roles[l.role][0]}</b><span>${esc(l.text)}</span></p>`).join('')}</div></section>`;
    $('co-inspector').scrollTop=scroll;
    tick();
  }
  function tick(){
    if(!run||!$('co-clock'))return;
    const elapsed=Math.max(0,(run.ended_at||Math.floor(Date.now()/1000))-run.started_at);
    $('co-clock').textContent=run.status==='interrupted'?'—':run.ended_at&&!elapsed?'< 1 秒':clock(elapsed);
  }
  async function refresh(id,version){
    clearTimeout(timer);
    try{
      const r=await api('/api/collab/'+id);
      if(version!==state.routeVersion)return;
      const changed=!run||JSON.stringify(run)!==JSON.stringify(r);
      run=r;useProfiles(run.configuration);if(changed)draw();
      if(active(r))timer=setTimeout(()=>refresh(id,version),850);
    }catch(error){
      if(version!==state.routeVersion)return;
      if(!run)throw error;
      toast(error.message,true);timer=setTimeout(()=>refresh(id,version),3500);
    }
  }
  async function show(id,cid,sid){
    const version=state.routeVersion;
    selected='reviewer';tab='trail';
    if(id&&id!=='new'&&id!=='team'){
      await refresh(id,version);
      if(version===state.routeVersion)interval=setInterval(tick,1000);
      return;
    }
    const [history,library]=await Promise.all([api('/api/collab'),api('/api/management')]);
    const team=Object.values(library.teams).find(t=>t.enabled&&t.id===(id==='team'?cid:state.config.offline&&state.config.mode!=='demo'?'offline':'standard'))||
      Object.values(library.teams).find(t=>t.enabled);
    if(!team)throw new Error('请先在 Agent 管理中启用一个团队。');
    let info=null;
    if(cid&&sid){
      const c=await api('/api/cases/'+encodeURIComponent(cid));
      const snap=c.snapshots.find(s=>s.id===sid);
      if(!snap)throw new Error('无法读取该快照。');
      info={...snap.analysis,case_id:c.id,snapshot_id:sid};
    }
    if(version!==state.routeVersion)return;
    origin=info;
    useProfiles({team,roles:library.roles});
    $('main').innerHTML=setup(state.config,history,info,state.seed,library,team);
    const field=$('co-form').elements.team;
    field.onchange=()=>{
      const selectedTeam=library.teams[field.value];
      useProfiles({team:selectedTeam,roles:library.roles});
      $('co-team-name').textContent=(agents.length-2)+' 个专业角色 · '+stages.length+' 个阶段';
      $('co-preview').innerHTML=stages.length?diagram():'<p class="co-note">该团队的专业角色均已停用，请在 Agent 管理更新。</p>';
      const cmd=library.roles.commander,model=library.models[cmd.model];
      const ai=$('co-enable-ai');
      if(ai){
        ai.hidden=!model?.enabled||!model.permitted||selectedTeam.policy==='local'||state.config.offline||
          (selectedTeam.policy==='internal'&&!model.internal);
        ai.querySelector('input').checked=false;
      }
      document.querySelectorAll('#co-form [type=submit],[data-action=co-demo]').forEach(b=>{
        b.disabled=!stages.length||(b.type==='submit'&&state.config.offline&&state.config.mode!=='demo'&&selectedTeam.policy!=='local');
      });
    };
    field.onchange();
    state.seed='';
  }
  async function start(body){
    const version=state.routeVersion;
    const result=await post('start',body);
    if(version===state.routeVersion)location.hash='collab/'+result.id;
    else toast('调查已启动，可在协同调查列表查看。');
  }
  async function preview(body,role,mode){
    const current=state.routeVersion;
    const input={...body,role};
    const result=await post('preview',input);
    if(current!==state.routeVersion)return;
    request={input,mode,approval:{digest:result.digest,ticket:result.ticket,consent:true}};
    modal('确认单次 AI 辅助请求',`<p>${roles[role][0]} · ${esc(result.model)}</p>
      <p class="subtitle">${esc(result.endpoint)}/chat/completions</p>
      <p class="co-note">角色 v${result.role_rev} · 模型版本 ${esc(result.model_rev)} · ${result.masked?'已替换敏感字段':'保留允许的原值'} · 最长 ${result.timeout} 秒，最多重试 ${result.retries} 次。请核对外发范围。</p>
      <pre class="code">${esc(JSON.stringify({instructions:result.instructions,packet:result.packet,parameters:result.parameters},null,2))}</pre>
      <div class="actions">${btn('approve',mode?'同意发送并开始调查':'确认发送','','primary')}${btn('cancel','取消')}</div>`);
  }
  async function submit(form,v){
    const version=state.routeVersion;
    try{
      let args;
      if(origin)args={case_id:origin.case_id,snapshot_id:origin.snapshot_id};
      else{
        const c=await api('/api/investigate',{ip:v.ip,time_from:Math.floor(Date.parse(v.start)/1000),
          time_to:Math.floor(Date.parse(v.end)/1000),expected_source:state.config.mode==='demo'?'demo:':state.config.tdp_url});
        if(version!==state.routeVersion)return;
        args={case_id:c.id,snapshot_id:c.snapshots[0].id};
      }
      args.team=v.team;
      if(v.ai)return await preview(args,'commander',v.mode);
      await start({...args,mode:v.mode});
    }catch(e){form.querySelector('.inline-error').textContent=e.message}
  }
  async function click(button){
    const name=button.dataset.action.slice(3),key=button.dataset.id, version=state.routeVersion;
    if(name==='demo'){
      const mode=$('co-form')?.elements.mode.value||'standard',team=$('co-form')?.elements.team.value||'standard';
      if(state.config.mode!=='demo'){
        if(state.config.ready&&!confirm('切换到合成演练会暂停真实平台的自动复查，确认继续？'))return;
        setConfig(await api('/api/mode',{mode:'demo'}));
      }
      await api('/api/telemetry/example',{});
      const now=Math.floor(Date.now()/1000);
      const c=await api('/api/investigate',{ip:'192.0.2.10',time_from:now-86400,time_to:now,expected_source:'demo:'});
      if(version===state.routeVersion)await start({case_id:c.id,snapshot_id:c.snapshots[0].id,mode,team});
      return;
    }
    if(name==='cancel'){request=null;closeModal();return}
    if(name==='approve'){
      if(!request)return;
      const {input,mode,approval}=request;
      request=null;closeModal();
      if(mode)return start({case_id:input.case_id,snapshot_id:input.snapshot_id,mode,team:input.team,approval});
      await post('advise',{...input,approval});
      if(version===state.routeVersion)await refresh(input.run_id,version);return;
    }
    if(!run)return;
    const rid=run.id;
    if(name==='select'){
      selected=key;draw();$('co-inspector').scrollTop=0;
      if(window.innerWidth<960)$('co-inspector').scrollIntoView({block:'center'});
      return;
    }
    if(name==='tab'){tab=key;draw();return}
    if(name==='ai')return preview({case_id:run.case_id,snapshot_id:run.snapshot_id,run_id:rid},key);
    if(name==='evidence'){
      const r=run.evidence[key];
      const rows=Object.entries(r).filter(([k,v])=>!['provider','ref','case_id','snapshot_id','time'].includes(k)&&v!==''&&v!=null);
      modal('共享证据 · '+key,`<div class="actions">${badge(sources[r.provider]||r.provider,'blue')}<small>${stamp(r.time)}</small></div>
        <div class="co-evidence"><strong>原始引用</strong><code>${esc(r.ref)}</code>
        ${rows.map(([k,v])=>`<small>${esc(fields[k]||k)}</small><span>${esc(k==='expires_at'?stamp(v):typeof v==='boolean'?(v?'是':'否'):v)}</span>`).join('')}</div>
        <div class="actions">${r.case_id?`<a class="button" href="${archive(r.case_id,r.snapshot_id)}">打开证据快照 ↗</a>`:''}
        ${r.provider==='intel'?`<a class="button" href="#intel/${encodeURIComponent(r.indicator)}">情报对比 ↗</a>`:''}
        ${r.provider==='knowledge'?'<a class="button" href="#memory">知识库 ↗</a>':''}
        <a href="${linked('fusion',run)}">统一时间线 ↗</a></div>`);return;
    }
    if(name==='export'){
      const reply=await post('report',{run_id:rid});
      const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([reply.markdown],{type:'text/markdown;charset=utf-8'}));
      a.download='TraceLens-Collaboration-'+rid.slice(0,8)+'.md';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
      toast('已导出当前调查报告，请妥善保存。');return;
    }
    if(name==='stop'&&!confirm('停止后续任务并保存已返回的结果，确认停止？'))return;
    if(['pause','resume','stop','retry'].includes(name)){
      await post(name,{run_id:rid,role:key});
      if(version===state.routeVersion)await refresh(rid,version);
    }
  }
  return {show,destroy,submit,click};
}
