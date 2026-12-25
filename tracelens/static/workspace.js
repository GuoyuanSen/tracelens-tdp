import {esc,badge,icon,stamp} from './ui.js';
import {mine,pending,buttons,status,whom} from './desk.js';

const $=id=>document.getElementById(id);
const btn=(action,title,id='',cls='small')=>`<button type="button" data-action="tl-${action}" data-id="${esc(id)}" class="button ${cls}">${title}</button>`;
const link=(hash,title,cls='small')=>`<a class="button ${cls}" href="#${hash}">${title}</a>`;
const clock=t=>new Date(t*1000).toLocaleTimeString('zh-CN',{hour12:false});
const remaining=j=>{
  if(!pending(j))return stamp(j.ended||j.updated);
  const minutes=Math.ceil((j.due-Date.now()/1000)/60);
  return minutes<=0||j.status==='overdue'?'已逾期':minutes>=60?'剩余 '+Math.floor(minutes/60)+' 小时'+(minutes%60?' '+minutes%60+' 分':''):'剩余 '+minutes+' 分钟';
};
const refNames={tdp:'TDP',onedns:'OneDNS',onesec:'OneSEC',edr:'EDR',intel:'情报',knowledge:'知识',memory:'历史'};
const eventTitle=e=>e.type==='dns'?e.blocked===true?'DNS 查询被拦截':e.blocked===false?'DNS 解析记录':'DNS 查询':
  e.type==='network'?'终端进程外连':e.type==='file'?'文件记录':e.type==='process'?'进程活动':e.type==='alert'?'终端告警':e.connected?'已建立连接':'关联记录';
const code=j=>'TL-'+j.id.slice(0,7).toUpperCase();
const empty=title=>`<div class="tl-empty">${icon('archive')}<h3>${title}</h3></div>`;

export function welcome(){
  return `<div class="tl-startpage"><section class="tl-welcome">
    <div class="tl-pitch"><div class="tl-kicker">${icon('shield')} TRACELENS　/　威胁透镜</div>
      <h1>威胁调查工作台</h1>
      <p>从一个 IP、域名或已有告警开始。关联网络、DNS 与终端证据，核实每个判断，和团队一起复盘。</p>
      <div class="actions">${btn('demo','体验离线调查 '+icon('arrow'),'','primary')}
        <a class="button" href="#settings">${icon('settings')} 连接数据源</a>
        <a class="button" href="#fusion/import">导入证据</a></div>
      <div class="tl-note">${icon('check')} 内置合成案例，无需 TDP 或模型密钥</div>
    </div><img class="tl-scene" src="/scene.svg" alt="DNS 解析、进程外连和拦截三条证据汇合到同一份调查"></section>
    <section><div class="op-row tl-section"><h2>从场景开始</h2><a href="#market">浏览 20 个模板 →</a></div>
    <div class="tl-scenarios">${[
      ['co-demo','agent','协同调查','多角色复核','核对解析、外连和拦截时间，查看支持与反对证据。'],
      ['tl-trial','playbooks','剧本编排','流程回放','跟随分支核查异常外连，定位调查过程中的证据缺口。'],
      ['tl-demo','desk','人工复核','审批演练','提交核查意见，尝试退回补证，完成后导出调查报告。']
    ].map(([act,i,title,label,desc])=>`<button class="panel tl-scene-card" data-action="${act}"><span class="op-row"><span class="tl-tile">${icon(i)}</span>${icon('arrow')}</span>
       <strong>${title}</strong><span>${desc}</span><small>${label}　↗</small></button>`).join('')}</div></section>
    <div class="tl-guides"><a href="#system">${icon('settings')} 配置检查</a><a href="#about">${icon('help')} 关于 TraceLens</a>
    <a href="#cases">${icon('archive')} 历史档案</a></div></div>`;
}
function headline(j){
  const fact=j.basis.find(f=>f.code==='before_block'&&f.status==='supported');
  if(fact){
    const evidence=j.evidence.filter(e=>fact.support.includes(e.ref)&&e.time);
    const net=evidence.find(e=>e.type==='network'),block=evidence.find(e=>e.blocked);
    if(net&&block&&block.time>net.time)return '进程外连早于 DNS 拦截 '+(block.time-net.time)+' 秒';
  }
  return j.basis.find(f=>f.status==='conflicted')?.title||j.basis.find(f=>f.status==='supported')?.title||j.label;
}
function jobView(d,j){
  const proof=[...j.evidence].sort((a,b)=>(a.time||0)-(b.time||0));
  const note=d.events.find(e=>e.job===j.id&&e.note);
  const advice=j.basis.filter(f=>f.status==='insufficient'||f.status==='conflicted');
  const last=[...j.prior].reverse().find(x=>x.opinion);
  const log=d.events.filter(e=>e.job===j.id);
  const actions=['take','submit','revise','return','reject','approve'].filter(k=>j.actions.includes(k)).map(k=>
    `<button type="button" class="button ${['take','submit','revise','approve'].includes(k)?'primary':k==='reject'?'stop':''}" data-action="dk-${k}" data-id="${j.id}">${buttons[k]}</button>`).join('');
  return `<div class="tl-detail-head"><div class="op-row"><div class="actions"><span class="tl-code">${code(j)}</span>${j.trial?badge('合成演练','blue'):''}${status(j)}</div>
      <a href="#desk/task/${j.id}">任务详情 ↗</a></div>
     <h2>${esc(j.label)}</h2>
     <div class="tl-subtitle">${esc(d.labels[j.kind])}　·　${esc(j.owner)} 发起　·　第 ${j.round} 轮　·　${esc(remaining(j))}</div></div>
    <div class="tl-detail-body">
     <div class="tl-insight"><strong>${esc(headline(j))}</strong><p>${esc(advice.map(x=>x.title).slice(0,3).join(' · ')||'结论限于当前证据范围，需核实设备身份和业务授权。')}</p></div>
     ${last||j.opinion?`<div class="tl-opinion"><small>${esc(j.writer||last?.writer)} · 核查意见</small><p>${esc(j.opinion||last?.opinion)}</p></div>`:''}
     ${j.status==='returned'&&note?`<div class="callout warning">补证要求 · ${esc(note.note)}</div>`:''}
     <div class="op-row tl-section"><h3>关键证据 <small>${proof.length} 条</small></h3><small>仅展示获授权的摘要</small></div>
     <div class="tl-evidence">${proof.slice(0,6).map(e=>`<button data-action="tl-proof" data-id="${esc(e.ref)}">
      <time>${e.time?clock(e.time):'—'}</time><i class="${e.blocked?'blocked':''}"></i>
      <span>${esc(eventTitle(e))}</span><small>${esc(refNames[e.source]||'其他')}</small><b>${esc(e.ref)} ↗</b></button>`).join('')||
      '<p class="tl-subtitle">领取后查看分配给你的证据。没有可见引用时请向发起人核实。</p>'}</div>
      ${proof.length>6?link('desk/task/'+j.id,'查看全部证据 →','small ghost'):''}
      <details class="tl-history"><summary>办理记录 · ${log.length}</summary>${log.map(e=>`<p><small>${stamp(e.at)}</small> ${esc(e.actor)} · ${esc(d.actions[e.action])}　${esc(e.note)}</p>`).join('')}</details></div>
     <div class="tl-detail-footer">${j.run?link('playbooks/run/'+j.run,'执行记录与报告 ↗','ghost small'):'<small>仅限本次协作</small>'}
       <div class="actions">${actions||(!pending(j)?badge('已办结','green'):link('desk/task/'+j.id,'查看办理进度'))}</div></div>`;
}

export function createWorkspace({state,api,desk,modal,closeModal,toast,setConfig,route}){
  let w,selected='',filter='all',term='',timer,scope,job,pinned='';
  const role=d=>d.roles.includes('auditor')?'审计员':d.admin?'协作管理员':d.lead?'值班负责人':
    d.roles.map(k=>d.role_names[k]).join(' · ')||(d.team?'团队成员':'个人工作区');
  function renderQueue(){
    const d=w.desk,rows=d.jobs.filter(pending),due=j=>pending(j)&&j.due<=Date.now()/1000+1800;
    const sorted=[...d.jobs].sort((a,b)=>Number(pending(b))-Number(pending(a))||Number(!!mine(b))-Number(!!mine(a))||
      (pending(a)?a.due-b.due:b.updated-a.updated));
    const list=sorted.filter(j=>(filter==='all'||filter==='mine'&&mine(j)||filter==='due'&&due(j)||filter==='done'&&!pending(j))&&
      [j.label,j.owner,j.assignee,j.id,code(j),...j.reviewers].join(' ').toLowerCase().includes(term.toLowerCase()));
    job=list.find(j=>j.id===selected)||list[0];
    selected=job?.id||'';
    const modes=[['all','全部',d.jobs.length],...(!d.roles.includes('auditor')?[['mine','我的待办',d.jobs.filter(mine).length]]:[]),
      ['due','临期',rows.filter(due).length],['done','已办结',d.jobs.length-rows.length]];
    $('tl-filters').innerHTML=modes.map(([k,label,n])=>`<button data-action="tl-filter" data-id="${k}" aria-pressed="${k===filter}">${label} <b>${n}</b></button>`).join('');
    $('tl-list').innerHTML=list.length?list.map(j=>`<button class="tl-job" data-action="tl-choose" data-id="${j.id}" aria-pressed="${selected===j.id}">
        <span class="op-row"><span class="tl-code">${code(j)}</span>${status(j)}</span>
        <strong>${esc(j.label)}</strong><span class="op-row"><small>${esc(whom(j))}</small><small class="${due(j)?'tl-gold':''}">${esc(remaining(j))}</small></span></button>`).join(''):empty('暂无匹配任务');
    $('tl-detail').innerHTML=job?jobView(d,job):`<div class="tl-empty">${icon('check')}<h2>当前队列没有匹配任务</h2><p>查看最近调查或切换筛选条件。</p>${btn('filter','查看全部','all')}</div>`;
  }
  function recent(){
    const states={running:'执行中',waiting_human:'等待办理',finished:'已完成',paused:'暂停中',failed:'失败',interrupted:'中断',stopped:'已停止',investigating:'调查中',monitoring:'持续观察',closed:'已归档'};
    const line=(url,i,title,desc,r)=>`<a class="tl-recent" href="#${url}"><span class="tl-tile">${icon(i)}</span>
      <div><strong>${esc(title)}</strong><small>${esc(desc)}</small></div>${badge(states[r.status]||r.status,r.status==='finished'?'green':'outline')}${icon('arrow')}</a>`;
    return `<div class="tl-recents"><section class="panel">${head('最近调查','cases','全部档案')}
      ${w.cases.slice(0,5).map(c=>line('case/'+c.id,'archive',c.ip,stamp(c.updated_at),c)).join('')||empty('还没有调查档案')}</section>
      <section class="panel">${head('剧本执行','playbooks/runs','执行中心')}
      ${w.runs.slice(0,5).map(r=>line('playbooks/run/'+r.id,'playbooks',r.book_name,r.target+' · '+stamp(r.started_at),r)).join('')||empty('还没有剧本执行记录')}</section></div>`;
  }
  function head(title,key,text){return `<div class="panel-header"><h2>${title}</h2><a href="#${key}">${text} ↗</a></div>`}

  async function show(){
    const version=state.routeVersion;
    const data=await api('/api/workspace');
    if((state.config.mode==='demo')!==data.scope.startsWith('demo:'))throw new Error('平台已切换，请刷新浏览器获取当前工作区。');
    if(version!==state.routeVersion)return;
    w=data;const d=w.desk;desk.attach(d);
    const context=d.actor+'|'+w.scope;
    if(d.actor!==state.identity.actor)throw new Error('账号已切换，请刷新后重新进入。');
    if(scope!==context){filter='all';term='';selected='';scope=context}
    const audit=d.roles.includes('auditor');
    if(pinned){
      const entry=d.jobs.find(j=>j.run===pinned&&pending(j));
      if(entry){selected=entry.id;pinned=''}
      else if(w.runs.some(r=>r.id===pinned&&['stopped','failed','finished','interrupted'].includes(r.status)))pinned='';
    }
    if(!state.config.ready&&!state.config.offline&&!d.jobs.length&&!w.cases.length&&!w.runs.length&&!audit&&!d.admin&&!d.lead&&!d.roles.length){
      $('main').innerHTML=welcome();return;
    }
    state.identity={actor:d.actor,admin:d.admin,lead:d.lead,team:d.team,roles:d.roles,scope:w.scope};
    const unread=d.notices.filter(n=>!n.seen).length;
    const actions=audit?[['desk/audit','操作审计'],['ops/team','协作统计']]:d.admin?[['system','系统检查'],['desk/members','成员管理'],['ops','运营分析']]:
      d.lead?[['desk/board','团队看板'],['ops/team','团队效率']]:[['overview','告警总览'],['market','模板市场']];
    const subtitle=audit?'核对授权范围内的办理意见和事件记录':d.lead?'跟进团队积压、临期任务和协作进度':'核查证据、办理任务，继续最近的调查';
    const queue=`<div class="tl-grid"><section class="panel tl-queue">
        <div class="op-row"><h2>工作队列</h2><small>${w.active} 项未完成</small></div>
        <input type="search" placeholder="搜索任务、成员或编号" id="tl-keyword" aria-label="搜索任务" value="${esc(term)}">
        <div class="tl-filters" id="tl-filters"></div><div id="tl-list"></div></section>
        <section id="tl-detail" class="panel tl-detail"></section></div>`;
    const inbox=`<section class="panel tl-inbox-empty"><span class="tl-tile">${icon('check')}</span><div><h2>暂无待办任务</h2>
        <p class="subtitle">可从档案继续调查，或查看当前平台的任务进度。</p></div>${link('desk/board','查看任务看板')}</section>`;
    $('main').innerHTML=`<div class="page-heading"><div><h1>${audit?'审计工作台':d.lead?'团队工作台':'调查工作台'}</h1>
      <p class="subtitle">${esc(role(d))}　/　${subtitle}</p></div><div class="actions">
      ${btn('reload',icon('refresh')+' 刷新')}${link('desk/notices','通知'+(unread?' · '+unread:''))}
      ${!audit?btn('launch',icon('plus')+' 发起调查','','primary'):link('desk/audit','审计记录','primary')}</div></div>
      ${!state.config.ready?`<div class="callout actions">${state.config.offline?'当前已离线，仍可使用留存证据。':'尚未连接 TDP，可以先用合成案例体验。'} ${link('settings','配置连接')} ${link('fusion/import','导入证据')}</div>`:''}
      <div class="tl-strip"><div class="actions">${actions.map(([key,t])=>link(key,t,'small ghost')).join('')}</div>
        <div class="actions">${!audit?btn('demo','新建演练')+link('desk',d.lead?'团队分派 ↗':'协作中心 ↗','small ghost'):''}</div></div>
      ${d.jobs.length?queue:inbox}${recent()}`;
    if(d.jobs.length){
      renderQueue();
      $('tl-keyword').oninput=e=>{term=e.target.value.trim();renderQueue()};
    }
    const poll=async()=>{
      if(version!==state.routeVersion)return;
      if(!$('dialog').open&&!document.hidden&&!$('tl-keyword')?.matches(':focus')){
        try{
          const next=await api('/api/desk');
          if(version!==state.routeVersion)return;
          if(!$('dialog').open&&(next.scope!==d.scope||next.jobs.length!==d.jobs.length||next.jobs.some((j,i)=>j.rev!==d.jobs[i].rev||j.id!==d.jobs[i].id)))return route();
        }catch(e){toast(e.message,true)}
      }
      if(version===state.routeVersion)timer=setTimeout(poll,15000);
    };
    timer=setTimeout(poll,pinned?800:15000);
  }
  async function demo(){
    closeModal();
    if(state.config.mode!=='demo'){
      if(state.config.tdp_url&&!confirm('切换到演练会暂停当前平台的自动复查，确认继续？'))return;
      setConfig(await api('/api/mode',{mode:'demo'}));
    }
    const d=await api('/api/desk');
    const book=await api('/api/desk/example',{scope:d.scope});
    const r=await api('/api/playbooks/debug',{book,scope:d.scope,sample:'timing',interactive:true});
    filter='all';selected='';term='';pinned=r.id;
    for(let i=0;i<45;i++){
      const result=await api('/api/playbooks/run',{scope:d.scope,run_id:r.id});
      if(result.status==='waiting_human')break;
      if(result.status!=='running'){location.hash='playbooks/run/'+r.id;return}
      await new Promise(resolve=>setTimeout(resolve,100));
    }
    if(location.hash==='#home'||!location.hash)await route();else location.hash='home';
  }
  async function click(b){
    const action=b.dataset.action.slice(3),id=b.dataset.id;
    if(action==='reload')return route();
    if(action==='demo')return demo();
    if(action==='trial'){
      const meta=await api('/api/playbooks');
      const r=await api('/api/playbooks/start',{scope:meta.scope,id:'outbound',sample:'timing'});
      location.hash='playbooks/run/'+r.id;return;
    }
    if(action==='filter'||action==='choose'){
      if(action==='filter'){filter=id;term='';$('tl-keyword').value=''}
      else selected=id;
      renderQueue();
      if(action==='choose'&&innerWidth<820)$('tl-detail').scrollIntoView({block:'start'});
      return;
    }
    if(action==='proof'){
      const e=job.evidence.find(x=>x.ref===id);
      if(!e)return;
      modal('证据摘要 · '+id,`<div class="tl-kv">来源<b>${esc(refNames[e.source]||'其他')}</b></div>
        <div class="tl-kv">记录<b>${esc(eventTitle(e))}</b></div><div class="tl-kv">时间<b>${e.time?stamp(e.time):'未知'}</b></div>
        <p class="op-hint">当前任务共享了脱敏摘要。请结合设备标识、原始记录和覆盖范围判断，避免仅凭单个事件推断失陷。</p>
        ${job.run?link('playbooks/run/'+job.run,'回到原始调查 ↗'):''}`);
      $('dialog').classList.add('evidence-drawer');
    }
  }
  function follow(){if(job?.run){pinned=job.run;selected='';filter='all';term=''}}
  return {show,click,follow,destroy(){clearTimeout(timer);w=null;job=null}};
}
