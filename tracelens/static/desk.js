import {esc,icon,badge,stamp} from './ui.js';

const $=id=>document.getElementById(id);
const names={queued:'待领取',working:'办理中',review:'待审批',returned:'补证中',overdue:'已超时',
  submitted:'已提交',approved:'已通过',cancelled:'已撤销',rejected:'已驳回'};
const priority={high:'高优先级',normal:'普通',low:'低优先级'};
const buttons={take:'领取任务',move:'重新分派',replace:'重选审批人',cancel:'撤销任务',approve:'同意',
  reject:'驳回',submit:'提交核查',return:'退回补证',revise:'补证后重新提交'};
const stages=[['queued','待领取'],['working','办理中'],['review','待审批'],['done','已结束']];
const pending=j=>['queued','working','review','returned','overdue'].includes(j.status);
const mine=j=>j.actions.some(a=>['take','submit','approve','revise'].includes(a))||
  (j.status==='overdue'&&j.actions.length);
const tone=status=>({approved:'green',submitted:'green',overdue:'red',rejected:'red',review:'orange',
  returned:'orange',working:'blue',queued:'blue'})[status]||'outline';
const status=j=>badge(names[j.status],tone(j.status));
const btn=(action,title,id='',cls='small')=>`<button class="button ${cls}" type="button" data-action="dk-${action}" data-id="${esc(id)}">${title}</button>`;
const choice=(name,label,values,selected)=>`<label class="field">${label}<select name="${name}">${Object.entries(values)
  .map(([k,v])=>`<option value="${esc(k)}" ${String(selected)===k?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`;
const checkbox=(name,label,key,checked)=>`<label class="check"><input name="${name}" type="checkbox" value="${esc(key)}" ${checked?'checked':''}>${esc(label)}</label>`;
const formEnd=label=>`<div class="form-footer"><span role="alert" class="inline-error"></span><button class="button primary" type="submit">${label}</button></div></form>`;
const people=(d,role)=>Object.keys(d.members).filter(k=>!role||d.members[k].roles.includes(role)||role==='lead'&&d.members[k].admin);
function recipients(d,role,group=false){
  return {'':'本人',...Object.fromEntries(people(d,role).filter(k=>k!==d.actor).map(k=>['u:'+k,k])),
    ...Object.fromEntries((group?d.groups:[]).map(k=>['g:'+k,k+' · 组内领取']))};
}
function signers(d,list){
  const rows=people(d,'reviewer');
  return `<div class="field">会签人<div class="actions">${rows.map(k=>checkbox('reviewers',k,k,list.includes(k))).join('')||
    '<small>请先在 Team 成员管理中配置审批人。</small>'}</div></div>`;
}
export function humanFields(d,type,c){
  const work=['assign','supply'].includes(type),vote=['approve','cosign'].includes(type);
  const role=work?'analyst':vote?'reviewer':type==='escalate'?'lead':null;
  const target=c.unit?'g:'+c.unit:c.user?'u:'+c.user:'';
  const choices=recipients(d,role,work);
  if(target&&!Object.hasOwn(choices,target))choices[target]='原成员不可用，请重新选择';
  const help={escalate:'连接到下一项人工任务。超时后同时通知负责人并等待改派。',
    notify:'通知只含状态提醒。外部渠道由接收人单独订阅，演练不外发。',
    cosign:'Team 专用。每人每轮一票，退回补证后重新计票。',approve:'通过后继续，退回后由提交人补证，驳回会停止后续执行。'};
  const count=(c.reviewers||[]).length;
  return (type==='cosign'?signers(d,c.reviewers||[])+choice('quorum','通过票数',
    {'':'全员同意',...Object.fromEntries(Array.from({length:count},(_,i)=>[i+1,i+1+' 票']))},c.quorum||''):
    choice('recipient',work?'执行人 / 分组':vote?'审批人':type==='escalate'?'超时通知对象':'接收人',choices,target))+
    (work||vote?`<label class="field">办理时限（分钟）<input type="number" name="minutes" min="1" max="43200" value="${c.minutes??60}"></label>`+
       choice('priority','优先级',priority,c.priority||'normal'):'')+
    (vote?checkbox('independent','禁止发起人和提交人审批','on',c.independent):'')+
    `<small>${help[type]||'显示名称为任务标题，避免填写敏感信息。'}${d.team&&!d.lead?' 跨账号分派需要负责人权限。':''}</small>`;
}

const locationLabel=d=>d.scope.startsWith('demo:')?'合成演练':d.scope.startsWith('local:')?'本机离线库':d.scope;
const jobLink=j=>'#desk/task/'+j.id;
const roleText=(d,k)=>[d.members[k]?.admin?'管理员':'',...(d.members[k]?.roles||[]).map(x=>d.role_names[x])].filter(Boolean).join(' · ')||'个人权限';
const whom=j=>j.status==='queued'?j.unit+' · 待领取':j.status==='review'?j.reviewers.filter(u=>!j.votes.includes(u)).join('、'):
   j.status==='overdue'?j.backup:j.votes.length?j.votes.join('、'):j.assignee||j.owner;
const duration=n=>n==null?'—':n<60?n+' 秒':n<3600?Math.round(n/60)+' 分':(n/3600).toFixed(1)+' 小时';
const due=j=>j.ended?stamp(j.ended)+' 结束':j.due<=Date.now()/1000?'已过期':stamp(j.due)+' 前';
const caption=(d,j)=>`<div class="actions"><span class="dk-serial">TL-${j.id.slice(0,7).toUpperCase()}</span>
  ${j.trial?badge('演练','outline'):''}${badge(d.labels[j.kind],'blue')}${j.priority==='high'?badge('高优先级','orange'):''}</div>`;
const summary=(d,j)=>`<a class="dk-item" href="${jobLink(j)}">
  <div>${caption(d,j)}<strong>${esc(j.label)}</strong><small>${esc(j.owner)} 发起 · ${j.evidence.length} 条引用 · 第 ${j.round} 轮</small></div>
  <div>${status(j)}<small>${esc(whom(j))}</small></div><div><small>${esc(due(j))}</small>${j.quorum?`<b>${j.votes.length} / ${j.quorum} 票</b>`:esc(priority[j.priority])}</div>
  ${icon('arrow')}</a>`;
function timeline(data,events){
  return `<div class="dk-audit">${events.map(e=>`<div><i></i><div><strong>${esc(e.actor)} · ${esc(data.actions[e.action]||e.action)}</strong>
    ${e.job?`<a class="dk-serial" href="#desk/task/${e.job}"> TL-${e.job.slice(0,7).toUpperCase()}</a>`:''}
    ${e.note?`<p>${esc(e.note)}</p>`:''}${e.refs?.length?`<small>${e.refs.map(esc).join(' · ')}</small>`:''}
    </div><small>${stamp(e.at)}</small></div>`).join('')||'<div>暂无操作记录</div>'}</div>`;
}
function board(d,jobs){
  return `<div class="dk-board">${stages.map(([key,label])=>{
    const items=jobs.filter(j=>(pending(j)?j.status==='returned'||j.status==='overdue'?'working':j.status:'done')===key);
    return `<section><div class="dk-lane"><strong>${label}</strong>${badge(items.length,'outline')}</div>${items.map(j=>`<a class="dk-tile panel" href="${jobLink(j)}">
      ${caption(d,j)}<strong>${esc(j.label)}</strong><div class="actions">${status(j)}<small>${esc(whom(j))}</small></div>
      <small>${esc(due(j))}</small></a>`).join('')||'<small>暂无任务</small>'}</section>`;
  }).join('')}</div>`;
}
function members(d){
  return `<div class="panel"><div class="panel-header"><h2>成员与分组</h2><small>登录账号由部署端管理</small></div>
    ${Object.entries(d.members).map(([name,p])=>`<div class="dk-member"><b>${esc(name)}</b><span>${esc(p.unit||'未分组')}</span>
      <span>${esc(roleText(d,name))}</span>${btn('roles','编辑权限',name)}</div>`).join('')}</div>`;
}
function notices(d){
  const enabled=d.channel.configured&&!d.scope.startsWith('demo:');
  return `<div class="panel"><div class="panel-header"><h2>站内通知</h2><div class="actions">
    ${enabled?btn('subscribe',d.subscribed?'关闭外部提醒':'订阅外部提醒'):''}${btn('read','全部已读')}</div></div>
    <div class="dk-hint">${d.scope.startsWith('demo:')?'演练仅保留站内通知。':enabled?'外部提醒仅发送协作状态。':'可先在值守中心配置企业微信、飞书或 Webhook 渠道。'}</div>
    ${d.notices.map(n=>`<div class="dk-member"><span>${n.seen?'已读':badge('未读','green')}</span>
      ${n.job?`<a href="#desk/task/${n.job}">${esc(d.actions[n.action])} ↗</a>`:esc(d.actions[n.action])}
      <small>${({internal:'站内',pending:'待发送',attempted:'已尝试',delivered:'已送达',failed:'发送失败'})[n.delivery]}</small>
      <small>${stamp(n.at)}</small></div>`).join('')||'<div class="empty">暂无通知</div>'}</div>`;
}
function metrics(d){
  const s=d.stats,rate=v=>s.total?(v*100/s.total).toFixed(1)+'%':'—';
  const rows=[['平均响应',duration(s.response)],['平均处理',duration(s.duration)],['超时率',rate(s.expired)],['退回率',rate(s.returned)]];
  return `<div class="dk-stats">${rows.map(([k,v])=>`<article class="panel"><small>${k}</small><strong>${v}</strong></article>`).join('')}</div>
    <div class="panel panel-body"><h2>当前可见任务 · ${s.total} 项</h2>
    ${Object.entries(names).map(([key,label])=>{
      const n=d.jobs.filter(j=>j.status===key).length;
      return `<div class="dk-stat"><span>${label}</span><progress value="${n}" max="${s.total||1}"></progress><b>${n}</b></div>`;
    }).join('')}<small>按当前平台可见任务统计，含演练。响应统计首次领取或办理，处理时长仅统计已提交、通过或驳回的任务。超时、退回按发生过的任务计数。</small></div>`;
}
function detail(d,j,events){
  const ordered=[...j.evidence].sort((a,b)=>(a.time||0)-(b.time||0));
  const marks={onedns:'OneDNS',edr:'EDR',onesec:'OneSEC',tdp:'TDP',intel:'情报',memory:'历史',knowledge:'知识'};
  const records=ordered.map((r,index)=>{
    const previous=ordered[index-1];
    const delta=r.time&&previous?.time?r.time-previous.time:null;
    const label=r.blocked===true?'DNS 拦截':r.blocked===false?'DNS 解析':r.connected===true?'已连接':r.type==='network'?'进程外连':r.source==='edr'?'终端活动':'关联记录';
    return `<div class="dk-proof"><b>${esc(r.ref)}</b><span>${esc(marks[r.source]||'其他')} · ${label}</span>
       <small>${r.time?stamp(r.time):'时间未知'}</small><em>${delta!==null?'+'+duration(delta):'—'}</em></div>`;
  }).join('');
  const review=!!j.quorum;
  const hint=j.status==='overdue'?'任务已超时或授权有变，等待负责人重新分派。':pending(j)?'此节点正在等待人工处理，其他调查可继续运行。':
     j.status==='rejected'||j.status==='cancelled'?'后续执行已停止。':'办理结果已保存，原工作区将在可用时继续执行。';
  const opinions=[...j.prior,...(j.opinion?[j]:[])].filter(x=>x.opinion);
  return `<div class="dk-detail"><div class="dk-stack">
    <section class="panel"><div class="panel-header">${caption(d,j)}${status(j)}</div><div class="panel-body">
    <h2>${esc(j.label)}</h2><p class="subtitle">${hint}</p>
    <div class="dk-kv">${[['发起人',j.owner],['当前办理',whom(j)],['时限',due(j)],['审批轮次',review?'第 '+j.round+' 轮':'—']].map(([k,v])=>`<div><small>${k}</small><strong>${esc(v)}</strong></div>`).join('')}</div>
    ${review?`<div class="actions">${badge(j.votes.length+' / '+j.quorum+' 票','blue')}${j.reviewers.map(a=>`<span class="dk-user">${esc(a)} ${j.votes.includes(a)?'✓':'待签'}</span>`).join('')}${j.independent?badge('独立审批','outline'):''}</div>`:''}
    ${opinions.map(x=>`<div class="dk-opinion"><b>${esc(x.writer)} · 核查意见</b><p>${esc(x.opinion)}</p><small>${x.refs.map(esc).join(' · ')}</small></div>`).join('')}
    </div></section>
    <section class="panel"><div class="panel-header"><h2>证据摘要</h2><small>限本次任务 · ${j.evidence.length} 条</small></div>
    ${records||'<div class="dk-hint">暂无可见引用，领取后可查看分配给你的摘要。</div>'}
    ${j.basis.length?`<div class="dk-basis">${j.basis.map(f=>`<div>${badge(({supported:'有支持',suspicious:'可疑',insufficient:'待补证',conflicted:'冲突'})[f.status]||'待复核',f.status==='supported'?'green':'orange')}
      <span>${esc(f.title||f.code)}</span><small>${f.support.map(esc).join(' · ')} ${f.against.length?'反证 '+f.against.map(esc).join(' · '):''}</small></div>`).join('')}</div>`:''}
    </section></div><aside class="dk-stack"><section class="panel"><div class="panel-header"><h2>办理任务</h2>${badge(priority[j.priority],j.priority==='high'?'orange':'outline')}</div>
      <div class="panel-body"><div class="actions">${['take','submit','revise','approve','return','reject','move','replace','cancel'].filter(k=>j.actions.includes(k)&&(d.team||!['move','replace'].includes(k)||j.status==='overdue')).map(k=>
        btn(k,!d.team&&['move','replace'].includes(k)?'重新计时':buttons[k],j.id,['take','submit','revise','approve'].includes(k)?'primary':['reject','cancel'].includes(k)?'stop small':'small')).join('')||'<small>当前无可用操作</small>'}</div>
      <p class="dk-note">${review?'同意仅对本轮意见有效。退回补证将清空当前票数。驳回会终止本次剧本。':'提交核查时请附上可验证的依据及引用，意见将随剧本传给下游复核人。'}</p>
      ${j.run?`<a href="#playbooks/run/${j.run}">查看剧本执行与报告 ↗</a>`:''}</div></section>
    <section class="panel"><div class="panel-header"><h2>办理记录</h2><small>最新在前</small></div>${timeline(d,events)}</section></aside></div>`;
}

export function createDesk({state,api,modal,closeModal,toast,route}){
  let data,page,timer,operation,boardMode=true;
  const send=(kind,body={})=>api('/api/desk/'+kind,{scope:data.scope,...body});
  const task=id=>data.jobs.find(j=>j.id===id);
  const href=path=>{if(location.hash==='#desk/'+path)return route();location.hash='desk/'+path};
  function inTab(d,j){
    if(page==='mine')return mine(j);
    if(page==='issued')return j.owner===d.actor;
    if(page==='review')return j.quorum>0&&(j.reviewers.includes(d.actor)||j.owner===d.actor||d.lead);
    return true;
  }
  function list(d){
    const rows=d.jobs.filter(j=>inTab(d,j));
    return `<div class="dk-filters">
      ${choice('owner','办理人',{'':'全部成员',...Object.fromEntries([...new Set(rows.map(whom))].map(k=>[k,k]))},'')}
      ${choice('status','状态',{'':'全部状态',...names},'')}
      ${choice('priority','优先级',{'':'全部优先级',...priority},'')}
      <div class="actions">${page==='board'?btn('switch',boardMode?'列表视图':'看板视图'):''}<small id="dk-count"></small></div>
      </div><div id="dk-results"></div>`;
  }
  function redraw(){
    const filters=document.querySelector('.dk-filters');if(!filters)return;
    const val=name=>filters.querySelector('[name="'+name+'"]').value;
    const d=data,rows=d.jobs.filter(j=>inTab(d,j)&&
      (!val('owner')||whom(j)===val('owner'))&&(!val('priority')||j.priority===val('priority'))&&(!val('status')||j.status===val('status')));
    $('dk-count').textContent=rows.length+' 项';
    $('dk-results').innerHTML=rows.length?page==='board'&&boardMode?board(d,rows):
      `<div class="panel">${rows.map(j=>summary(d,j)).join('')}</div>`:
      `<section class="panel dk-empty">${icon('desk')}<h2>${page==='mine'?'暂无需要你办理的任务':'没有匹配的任务'}</h2>
        <p>可以用合成案例演练分派、补证和审批，或在剧本中添加人工协作节点。</p>
        <a href="#playbooks/review" class="button small">查看人工复核模板 ↗</a></section>`;
    filters.onchange=redraw;
  }
  async function show(tab,id){
    const v=state.routeVersion,d=await api('/api/desk');
    if(v!==state.routeVersion)return;
    data=d;
    const unread=d.notices.filter(n=>!n.seen).length;
    const tabs={mine:'我的待办 '+d.jobs.filter(mine).length,board:'团队看板',review:'审批中心',issued:'我发起的',
                 notices:'通知 '+unread,audit:'操作审计',metrics:'协作统计',...(d.admin?{members:'成员管理'}:{})};
    if(!d.team)tabs.board='任务看板';
    page=tab==='task'?'task':Object.hasOwn(tabs,tab)?tab:'mine';
    const j=task(id);
    const readOnly=d.roles.includes('auditor');
    $('main').innerHTML=`<div class="page-heading"><div><h1>协作中心</h1><p class="subtitle">${esc(locationLabel(d))} ·
      ${d.team?esc(d.actor)+' · '+esc(roleText(d,d.actor)):'Local · 个人审批'}</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+' 刷新')}
      ${readOnly?'':`<a href="#playbooks/review" class="button small">编排人工任务</a>${btn('example','发起协作演练','','primary')}`}</div></div>
      <div class="tabs mg-tabs">${Object.entries(tabs).map(([k,t])=>`<a href="#desk/${k}" class="tab ${k===page?'active':''}">${esc(t)}</a>`).join('')}
      ${page==='task'?'<span class="tab active">任务详情</span>':''}</div>
      ${page==='task'?j?detail(d,j,d.events.filter(e=>e.job===j.id)):'<div class="empty">当前平台未找到该任务或已无权限。</div>':
      page==='notices'?notices(d):page==='metrics'?metrics(d):page==='members'?members(d):
      page==='audit'?`<section class="panel"><div class="panel-header"><h2>操作审计</h2><small>当前可见范围 · 最近 500 条</small></div>${timeline(d,d.events)}</section>`:list(d)}
      <div class="dk-note">仅显示当前平台授权范围内的任务。演练不会发送外部通知。${d.team&&!d.lead?' 分派给其他账号需要值班负责人权限。':''}</div>`;
    redraw();
    if(page==='task'&&j&&pending(j)){
      const poll=async()=>{
        if(v!==state.routeVersion)return;
        if($('dialog').open){timer=setTimeout(poll,10000);return}
        try{
          const fresh=await api('/api/desk');
          if(v===state.routeVersion&&!$('dialog').open&&fresh.jobs.find(x=>x.id===id)?.rev!==j.rev)await route();
        }catch(err){toast(err.message,true)}
        if(v===state.routeVersion)timer=setTimeout(poll,10000);
      };
      timer=setTimeout(poll,10000);
    }
  }
  function destroy(){clearTimeout(timer);operation=null}
  function demo(){
    modal('新建协作演练',`<form class="pb-form" id="dk-demo">
      <div class="dk-opinion"><b>外连核查与人工复核</b><p>合成案例 · 进程外连早于 DNS 拦截 36 秒。先核实终端归属，再复核时序结论。</p></div>
      ${choice('assignee','核查人 / 组队列',recipients(data,'analyst',true),'')}
      ${choice('reviewer','审批人',recipients(data,'reviewer'),'')}
      ${checkbox('independent','禁止发起人和核查人审批','on',false)}
      <small>本次演练会创建站内待办。接收人可以看到任务名称、脱敏证据和人工意见。不会查询外部服务。</small>${formEnd('开始演练')}`);
  }
  async function click(b){
    const action=b.dataset.action.slice(3),id=b.dataset.id;
    if(action==='refresh')return route();
    if(action==='switch'){boardMode=!boardMode;b.textContent=boardMode?'列表视图':'看板视图';return redraw()}
    if(action==='example')return demo();
    if(action==='read'){await send('seen');return route()}
    if(action==='subscribe'){
      const enabled=!data.subscribed;
      if(!confirm(enabled?'确认向 '+data.channel.host+' 发送协作状态提醒？不包含人员、任务内容和证据。':'关闭当前平台的协作提醒？'))return;
      await send('subscribe',{enabled,consent:true});return route();
    }
    if(action==='roles'){
      const p=data.members[id];
      operation={member:id,revision:p.rev};
      return modal('配置成员 · '+id,`<form id="dk-member" class="pb-form">
       <label class="field">分组<input name="unit" maxlength="32" placeholder="例如，终端组" value="${esc(p.unit)}"></label>
       <div class="actions">${Object.entries(data.role_names).map(([k,v])=>checkbox('roles',v,k,p.roles.includes(k))).join('')}</div>
       <small>协作角色在本部署所有平台生效。负责人能查看共享任务并分派，分析员可办理，审批人可投票。审计员只读且不能兼任。管理员由部署配置指定。</small>
       ${formEnd('保存权限')}`);
    }
    const j=task(id);
    if(!j?.actions.includes(action))return;
    operation={action,id,revision:j.rev};
    if(action==='take'){
      await send('act',operation);await route();toast('已领取，只有当前办理人可提交。');return;
    }
    const needRefs=['submit','revise'].includes(action);
    const risk={return:'已投的票将全部失效，补证后重新审批。',reject:'驳回后停止后续执行。',cancel:'撤销后本轮剧本停止，保留审计记录。',
      approve:'仅确认当前版本的意见和证据。达到要求票数后继续执行。',
      replace:'重新计时并作废旧票。请保持原审批人数。',move:'改派会重新计时。'};
    modal(buttons[action],`<form class="pb-form" id="dk-act"><strong>${esc(j.label)} · 第 ${j.round} 轮</strong>
     ${risk[action]?`<p>${risk[action]}</p>`:''}
     ${action==='move'?choice('member','办理人',Object.fromEntries([...new Set([data.actor,...people(data,'analyst')])].map(k=>[k,k])),j.assignee):''}
     ${action==='replace'?`<div class="actions">${[...new Set([data.actor,...people(data,'reviewer')])].map(k=>checkbox('reviewers',k,k,j.reviewers.includes(k))).join('')}</div>`:''}
     ${needRefs&&j.evidence.length?`<div class="field">引用证据 · 至少选择一条<div class="actions">${j.evidence.map(e=>checkbox('refs',e.ref,e.ref,false)).join('')}</div></div>`:''}
     <label class="field">${needRefs?'核查意见':'办理理由'}<textarea name="note" maxlength="500" required rows="3" placeholder="请说明依据和仍需核实的内容"></textarea></label>
     <small>意见会留在审批和审计记录里。请勿填写密钥、原始日志或敏感身份信息。</small>${formEnd('确认'+buttons[action])}`);
  }
  async function submit(form,v){
    const values=name=>new FormData(form).getAll(name);
    const version=state.routeVersion;
    try{
      if(form.id==='dk-demo'){
        const book=await send('example');
        const a=book.nodes.find(n=>n.type==='assign'),r=book.nodes.find(n=>n.type==='approve');
        if(v.assignee)a.config[v.assignee.startsWith('g:')?'unit':'user']=v.assignee.slice(2);
        r.config.user=v.reviewer.slice(2);r.config.independent=!!v.independent;
        if(r.config.independent&&(!v.reviewer||v.assignee===v.reviewer))throw new Error('请选择独立的审批人。');
        const result=await api('/api/playbooks/debug',{scope:data.scope,book,sample:'timing',interactive:true});
        if(version!==state.routeVersion)return;
        closeModal();location.hash='playbooks/run/'+result.id;return;
      }
      if(form.id==='dk-member')await send('configure',{...operation,unit:v.unit,roles:values('roles')});
      else await send('act',{...operation,note:v.note,refs:values('refs'),reviewers:values('reviewers'),member:v.member});
      if(version!==state.routeVersion)return;
      closeModal();
      if(form.id==='dk-act'&&['','#home'].includes(location.hash.split('/')[0])){
        await route();
      }else if(form.id==='dk-act'&&['submit','revise','return','approve'].includes(operation.action)){
        await href('mine');
      }else await route();
      toast('已保存，任务进度可在协作中心查看。');
    }catch(err){form.querySelector('.inline-error').textContent=err.message}
  }
  function attach(d){data=d}
  return {show,destroy,click,submit,attach};
}
export {mine,pending,buttons,status,whom};
