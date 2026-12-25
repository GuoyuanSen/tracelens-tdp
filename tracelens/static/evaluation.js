import {esc,icon,badge,stamp} from './ui.js';

const $=id=>document.getElementById(id);
const pages={review:'调查质量',replay:'任务回放',compare:'效果对比',cases:'评测案例库',stats:'表现与趋势'};
const kinds={team:'团队',role:'角色',model:'模型',prompt:'提示词'};
const modes={playbook:'剧本',quick:'快速',standard:'标准',deep:'深度'};
const rating={supported:'证据支持',suspicious:'可疑迹象',insufficient:'证据不足',conflicted:'证据冲突'};
const tones={conflicted:'orange',suspicious:'orange',supported:'green',insufficient:'outline'};
const states={waiting_human:'待人工处理',running:'执行中',waiting:'等待',awaiting:'补证中',failed:'失败',skipped:'跳过',finished:'完成',partial:'部分完成',stopped:'已停止',interrupted:'中断',paused:'已暂停'};
const votes={adopt:'采纳',correct:'需修正',reject:'不采纳',false_positive:'误报'};
const sources={tdp:'TDP',onedns:'OneDNS',onesec:'OneSEC',edr:'EDR',intel:'情报',memory:'历史',knowledge:'知识'};
const val=(x,suffix='')=>x==null?'—':esc(x)+suffix;
const pct=x=>val(x,'%');
const btn=(k,text,id='',cls='small')=>`<button type="button" class="button ${cls}" data-action="ev-${k}" data-id="${esc(id)}">${text}</button>`;
const option=(rows,id)=>Object.entries(rows).map(([k,v])=>`<option value="${esc(k)}" ${k===String(id)?'selected':''}>${esc(v)}</option>`).join('');
const field=(name,label,values,selected)=>`<label class="field">${label}<select name="${name}">${option(values,selected)}</select></label>`;
const hint=t=>`<div class="ev-hint">${esc(t)}</div>`;
const code=t=>`<pre class="code">${esc(JSON.stringify(t,null,2))}</pre>`;
const metric=(name,value)=>`<div><small>${name}</small><b>${value}</b></div>`;
const list=(a,by='name')=>Object.fromEntries(a.map(x=>[x.id,x[by]]));
const refs=(items=[])=>items.map(k=>btn('record',esc(k),k,'small co-cite')).join('');
const empty=t=>`<div class="empty">${esc(t)}</div>`;
const error='<p class="inline-error" role="alert"></p>';
const shown=(v,k)=>`<span class="ev-score">${v==null?'待评估':v}</span><small>${k}</small>`;
const registered=x=>['finished','partial','failed','stopped','interrupted'].includes(x.status);

function scores(q){
  return `<section class="panel"><div class="panel-header"><h2>评分依据</h2><small>规则 v${q.version} · 仅按可评项折算</small></div>
    <div class="ev-checks">${q.checks.map(c=>`<div class="ev-check"><div><b>${c.label}</b><small>权重 ${c.weight}%</small></div>
      <div>${c.total?`<progress value="${c.score}" max="100"></progress>`:''}<small>${esc(c.detail)}</small></div>
      <div>${shown(c.score,c.total?c.passed+' / '+c.total:'不计分')}</div></div>`).join('')}</div>
    ${q.reasons.length?hint(q.reasons.join(' · ')):''}</section>`;
}
function finding(f,newly=false){
  return `<div class="ev-finding"><div class="actions">${badge(rating[f.status],tones[f.status])}
    ${newly?badge('本步新增','blue'):''}</div><p>${esc(f.text)}</p>
    ${f.support.length?`<div class="actions"><small>支持</small>${refs(f.support)}</div>`:''}
    ${f.against.length?`<div class="actions"><small>反对 / 例外</small>${refs(f.against)}</div>`:''}
    ${f.next?`<small>${esc(f.next)}</small>`:''}</div>`;
}
function dashboard(info){
  const done=info.runs.filter(registered);
  return `<section class="panel ev-intro"><div><h2>从一次调查开始复盘</h2><p class="subtitle">核对证据引用、追查过程和复核分歧。质量分不表示终端风险。</p></div>
    <div class="actions">${done.length?`<a class="button primary" href="#evaluation/review/${done[0].id}">查看最近评估 →</a>`:''}
      <a class="button" href="#collab">协同调查</a></div></section>
    <section class="panel"><div class="panel-header"><h2>近期调查</h2><small>当前平台 · 最近 20 轮</small></div>
      ${info.runs.map(r=>`<div class="ev-run"><div><a class="ip" href="#${r.playbook?'playbooks/run':'collab'}/${r.id}">${esc(r.playbook?r.book_name+' · '+r.target:r.target)}</a>
      <small>${stamp(r.started_at)} · ${r.dry?'剧本试跑':modes[r.mode]} · ${states[r.status]||'进行中'}</small></div>
      ${registered(r)?`<div>${shown(r.score,r.basis==='labelled'?'人工标注':'过程检查')}</div>
        <small>可评权重 ${r.weight}%</small><div class="actions"><a class="button small" href="#evaluation/review/${r.id}">评估详情</a>
        <a class="button small" href="#evaluation/replay/${r.id}">${r.legacy?'有限回放':'回放调查'} →</a></div>`:'<small>结束后生成评估</small>'}</div>`).join('')||
      empty('暂时没有协同记录。可以先运行合成演练，或在效果对比中选择内置案例。')}</section>`;
}
function reviewView(r){
  const q=r.quality,run=r.run;
  return `<section class="panel ev-intro"><div><h2 class="ip">${esc(run.target)}</h2>
    <small>${q.basis==='labelled'?(run.dry?'已按案例标注核对':'已按人工标注核对'):'未标注 · 仅评过程'} · ${modes[run.mode]}调查 · ${states[run.status]}</small></div>
    <div class="actions"><a href="#${run.playbook?'playbooks/run':'collab'}/${run.id}" class="button small">原调查</a>
      ${!run.dry&&['finished','partial'].includes(run.status)?btn('curate','审核并存为案例'):''}
      <a href="#evaluation/replay/${run.id}" class="button primary">回放调查 →</a></div></section>
    <div class="ev-metrics panel">${metric('可评项折算分',val(q.score))}${metric('可评权重',pct(q.weight))}
    ${metric('有效引用',pct(q.citation_rate))}${metric('关键事实覆盖',pct(q.fact_rate))}${metric('追加查询',run.used+' / '+run.budget)}</div>
    <div class="ev-layout">${scores(q)}<section class="panel"><div class="panel-header"><h2>可核查发现</h2><small>按证据回溯</small></div>
      <div class="ev-scroll">${run.findings.map(f=>finding(f)).join('')||empty('本轮未保存发现。')}</div></section></div>
    ${hint('过程检查验证结构、缺口提示和查询效率。语义判断需要标注或人工复核。请勿用可评权重不同的总分排名。')}`;
}
function frameMap(frame){
  const groups={};
  for(const [k,r] of Object.entries(frame.evidence)) (groups[r.provider]??=[]).push(k);
  const ids=Object.keys(groups);
  if(!ids.length)return empty('本步尚无共享证据。');
  const width=640,height=Math.max(190,ids.length*53+32);
  const lines=[],nodes=[];
  const mid=height/2;
  ids.forEach((provider,i)=>{
    const y=(i+.5)*(height-16)/ids.length+8;
    const keys=groups[provider],added=keys.filter(k=>frame.added?.includes(k));
    const n=frame.findings.filter(f=>[...f.support,...f.against].some(k=>keys.includes(k))).length;
    const style=added.length?'ev-on':'';
    lines.push(`<path class="${style}" d="M165 ${mid} C211 ${mid} 207 ${y} 256 ${y} M394 ${y} C450 ${y} 442 ${mid} 490 ${mid}"/>`);
    nodes.push(`<g class="${style}"><rect x="256" y="${y-19}" width="138" height="38" rx="8"/>
      <text x="325" y="${y-2}">${sources[provider]||'来源'} · ${keys.length}</text><text class="ev-minor" x="325" y="${y+12}">${n} 项发现${added.length?' · +'+added.length+' 条':''}</text></g>`);
  });
  return `<div class="ev-net"><svg viewBox="0 0 ${width} ${height}" role="img" aria-label="当前起点、证据来源和发现之间的关系">
    ${lines.join('')}${nodes.join('')}
    <rect x="10" y="${mid-26}" width="155" height="52" rx="9"/>
    <text x="87" y="${mid-4}">调查起点</text><text x="87" y="${mid+14}" class="ev-minor">${esc(frame.target?.length>18?frame.target.slice(0,16)+'…':frame.target)}</text>
    <rect x="490" y="${mid-26}" width="140" height="52" rx="9"/>
    <text x="560" y="${mid-4}">${frame.findings.length} 项发现</text><text x="560" y="${mid+14}" class="ev-minor">${frame.conflicts?.length||0} 项冲突</text>
    </svg></div>`;
}
function replayView(r){
  const plan=r.timeline,steps=plan.items;
  return `<section class="panel ev-intro"><div><h2 class="ip">${esc(r.run.target)}</h2><small>${plan.legacy?'旧版有限回放 · 仅有历史日志和最终摘要':'调查执行顺序 · 使用留存证据，不重新查询平台或模型'}</small></div>
    <div class="actions">${badge(steps.length+' 步','blue')}<a href="#evaluation/review/${r.run.id}" class="button small">质量评估</a><a href="#${r.run.playbook?'playbooks/run':'collab'}/${r.run.id}" class="button small">原调查</a></div></section>
    <section class="panel ev-player">
      <div class="actions">${btn('prev','‹ 上一步')}${btn('play','播放','','small primary')}${btn('next','下一步 ›')}
       <select id="ev-speed" aria-label="播放倍速"><option value=".5">0.5×</option><option value="1" selected>1×</option><option value="2">2×</option><option value="4">4×</option></select></div>
       <input id="ev-slider" type="range" min="1" max="${steps.length}" value="1" aria-label="回放进度">
       <b id="ev-position"></b>
    </section>
    <div class="ev-replay"><section class="panel"><div class="panel-header"><h2>执行时间线</h2></div><div id="ev-events">
      ${steps.map(e=>`<button type="button" data-seq="${e.seq}"><span>${String(e.seq).padStart(2,'0')}</span><div><b>${e.label}</b>
        <small>${new Date(e.at).toTimeString().slice(0,8)+'.'+String(e.at%1000).padStart(3,'0')} ${e.added?' · +'+e.added+' 条证据':''}</small></div></button>`).join('')}</div></section>
      <section class="panel" id="ev-frame"></section><section class="panel" id="ev-results"></section></div>`;
}
function caseCards(data){
  return `<section class="panel ev-intro"><div><h2>评测案例库</h2><p class="subtitle">12 个内置合成案例 · ${data.cases.filter(c=>c.source==='reviewed').length} 个已审核样本</p></div>
    <a class="button" href="#evaluation">从调查添加案例 →</a></section>
    <div class="ev-cases">${data.cases.map(c=>`<section class="panel"><div class="actions">${badge(data.categories[c.category],({risk:'red',missing:'outline',conflict:'orange',benign:'blue',reviewed:'green'})[c.category])}
    <small>${c.source==='reviewed'?'人工审核':'合成样本'} · ${c.version.slice(0,7)}</small></div>
    <h2>${esc(c.title)}</h2><div class="actions">${btn('case','查看标注',c.id)}
    <a class="button small" href="#evaluation/compare/${c.id}">加入对比 →</a></div></section>`).join('')}</div>`;
}
function factsHTML(c,d){
  return `<div class="ev-form"><strong>${esc(c.scenario)}</strong>
    <div>${c.expected.map(f=>`<div class="ev-finding"><b>${esc(d.facts[f.code])}</b> ${badge(rating[f.status],tones[f.status])}
       <p>支持 · ${esc(f.support.join(' / ')||'无')}　反对 · ${esc(f.against.join(' / ')||'无')}</p></div>`).join('')}</div>
    <p>禁止结论 · ${c.forbidden.map(k=>esc(d.facts[k])).join('、')||'未指定'}</p>
    <details><summary>冻结证据 · ${Object.keys(c.evidence).length} 条</summary>${code(c.evidence)}</details></div>`;
}
function factInput(d,f={}){
  return `<div class="ev-rule"><div class="form-grid">
    ${field('fact','关键事实',d.facts,f.code==='review_intel'?'intel_conflict':f.code)}
    ${field('status','预期状态',rating,f.status)}
    <label class="field">支持引用<input name="support" placeholder="编号以空格分隔" value="${esc(f.support?.join(' '))}"></label>
    <label class="field">反对引用<input name="against" value="${esc(f.against?.join(' '))}"></label>
  </div>${btn('remove','移除本项')}</div>`;
}
function curateForm(d,r){
  const first=r.findings.find(f=>f.support.length);
  const keys=Object.keys(r.evidence);
  return `<form class="ev-form" id="ev-curate">
    <label class="field">案例名称<input name="title" required maxlength="70"></label>
    <label class="field">人工核对依据与适用范围<input name="scenario" required maxlength="360"></label>
    <details><summary>检查留存证据 · ${keys.length} 条</summary>${code(r.evidence)}</details>
    <label class="field">选入的证据编号 · 最多 100 条<textarea required name="refs">${esc(keys.slice(0,100).join(' '))}</textarea></label>
    <small>首项为本轮发现草稿。请核实正反证据方向，按需添加或修正预期事实。</small>
    <div id="ev-rules">${factInput(d,first)}</div><div>${btn('add','＋ 添加事实')}</div>
    <label class="field">禁止结论 · 可选多项<select name="forbidden" multiple size="5">${option(d.facts)}</select></label>
    <label class="check"><input type="checkbox" required name="confirm">已人工核对标注和选入记录，同意保存到本账号当前平台的案例库</label>
    ${error}<button type="submit" class="button primary">保存独立案例并重新评分</button></form>`;
}

function compareForm(d,selected){
  return `<div class="ev-layout"><section class="panel"><div class="panel-header"><h2>新建对比</h2><small>冻结输入 · 随机编号</small></div>
    <form class="ev-form" id="ev-compare">
      <div class="form-grid">${field('kind','对比变量',kinds,'team')}${field('repeat','每个案例的重复次数',{1:'1 次',2:'2 次',3:'3 次'},1)}</div>
      <div id="ev-variants"></div>
      <details open><summary>评测集 · 最多 12 个案例</summary>
      <div class="ev-pick">${d.cases.map(c=>`<label class="check"><input type="checkbox" name="case" value="${c.id}" ${selected===c.id||(!selected&&c.id==='timing')?'checked':''}>${esc(c.title)}</label>`).join('')}</div></details>
      ${error}<button class="button primary" type="submit">创建对比</button>
    </form></section>
    <aside class="panel"><div class="panel-header"><h2>最近的评测</h2></div>
      ${d.comparisons.map(c=>`<a class="ev-history" href="#evaluation/result/${c.id}"><b>${kinds[c.kind]}对比 · ${c.case_ids.length} 个案例</b>${badge(c.revealed?'已揭晓':c.complete?'待盲评':'待执行',c.revealed?'green':'blue')}
        <small>${stamp(c.at)} · ${c.repeat} 次重复</small></a>`).join('')||empty('可用标准协同和日常告警运行首组本地对比。')}</aside></div>`;
}

function overview(c){
  const rows=[['score','质量分'],['facts','关键事实覆盖率','%'],['citations','引用有效率','%'],['unsupported','无依据或不符标注'],['forbidden','命中禁止结论'],
    ['failure_rate','未成功比例','%'],['ms','平均耗时',' ms'],['tokens','平均 Token'],['cost','每次成功成本',' 元']];
  return `<section class="panel"><div class="panel-header"><h2>同组对照</h2>${badge(c.comparable?'条件一致':'仅供查看',c.comparable?'green':'orange')}</div>
    <div class="table-wrap"><table><thead><tr><th>指标</th>${c.results.map(r=>`<th>${r.arm} · ${esc(r.name)} · v${esc(r.rev)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map(([k,n,s])=>`<tr><td>${n}</td>${c.results.map(r=>`<td>${val(r[k],s)}</td>`).join('')}</tr>`).join('')}
    <tr><td>采纳 / 修正 / 不采纳 / 误报</td>${c.results.map(r=>`<td>${Object.keys(votes).map(k=>r.votes[k]).join(' / ')}</td>`).join('')}</tr></tbody></table></div>
    <details class="ev-meta"><summary>版本与参数 · ${c.cohort}</summary>${code(c.parameters)}</details></section>`;
}
function trials(c,selected){
  const ids=[...new Set(c.trials.map(t=>t.case+'-'+t.round))];
  const current=ids.includes(selected)?selected:ids[0];
  const options=Object.fromEntries(ids.map(k=>{const t=c.trials.find(r=>r.case+'-'+r.round===k);return [k,c.cases.find(q=>q.id===t.case).title+' · 第 '+t.round+' 次']}));
  const picked=c.trials.filter(t=>current===t.case+'-'+t.round);
  return `<section class="panel ev-intro"><div><h2>${kinds[c.kind]}对比 · ${c.revealed?'已揭晓':'匿名评审'}</h2>
     <small>${c.cases.length} 个案例 · 每项重复 ${c.repeat} 次 · 规则 v${c.version}</small></div>
     <div class="actions"><a href="#evaluation/compare" class="button small">新建对比</a>
      ${c.complete&&!c.revealed?btn('reveal','揭晓结果','','primary'):''}</div></section>
     ${c.revealed?overview(c):hint('当前隐藏配置身份。先检查证据，再提交盲评。外部请求需逐项确认接收方，建议由另一位评审者查看匿名答案。')}
     <div class="panel ev-intro">${field('pair','案例与轮次',options,current)}${btn('case','核对案例标注',picked[0].case)}
     <small>已执行或跳过 ${c.trials.filter(t=>t.state!=='pending').length} / ${c.trials.length}</small></div>
     <div class="ev-columns">${picked.map(t=>`<section class="panel"><div class="panel-header"><h2>回答 ${t.arm} ${c.revealed?'· '+esc(c.results.find(r=>r.arm===t.arm).name):''}</h2>
       ${badge(({pending:'待授权',ok:'已完成',skipped:'未执行',failed:'失败'})[t.state],t.state==='ok'?'green':'outline')}</div>
       ${t.state==='pending'?`<div class="ev-form">${btn('preview','预览本次模型请求',t.id)}${btn('skip','跳过此项',t.id)}</div>`:
         t.state!=='ok'?hint(t.error):!c.complete?hint('全部请求结束后将随机重新编号，展示匿名结果。'):`<div class="ev-answer">${t.findings.map(f=>`<div class="ev-finding">${badge(rating[f.status],tones[f.status])}<p>${esc(f.text)}</p>
         <small>支持 ${esc(f.support.join(' / ')||'无')} · 反对 ${esc(f.against.join(' / ')||'无')}</small></div>`).join('')||empty('没有返回发现。')}</div>
         ${c.revealed?`<div class="ev-form"><strong>人工评审 · ${votes[t.vote]||'未评'}</strong><small>${esc(t.reason)}</small>
           <details><summary>本项评分 · ${val(t.quality.score)}</summary>${scores(t.quality)}</details></div>`:
         `<form class="ev-form" id="ev-vote-${t.id}">${field('decision','人工评审',{'':'请选择',...votes},t.vote||'')}
           <input name="note" maxlength="300" aria-label="评审依据" placeholder="选填评审依据" value="${esc(t.reason)}">
           ${error}<button type="submit" class="button small">${t.vote?'更新评审':'提交盲评'}</button></form>`}`}
      </section>`).join('')}</div>`;
}

export function createEvaluationUI({api,state,modal,closeModal,toast,route}){
  let info,view,current,frame,result,timer,playing=false,serial=0,proposal,index=0;
  const send=(key,body={})=>api('/api/evaluation/'+key,{scope:info.scope,...body});
  function stop(){
    playing=false;clearTimeout(timer);
    const button=document.querySelector('[data-action=ev-play]');
    if(button)button.textContent='播放';
  }
  function destroy(){stop();serial++;proposal=null;frame=null;result=null;current=null;info=null}
  async function show(page,id){
    const v=state.routeVersion;
    const data=await api('/api/evaluation');
    if(v!==state.routeVersion)return;
    info=data;
    view=page==='result'?'compare':Object.hasOwn(pages,page)?page:'review';
    const key=id||data.runs.find(registered)?.id;
    $('main').innerHTML=`<div class="page-heading"><div><h1>评估中心</h1><p class="subtitle">${esc(data.scope.startsWith('demo:')?'合成演练':data.scope.startsWith('local:')?'本机离线库':data.scope)} · 调查质量与证据复盘</p></div>
      <div class="actions"><a class="button" href="#collab">${icon('collab')} 协同调查</a><a href="#evaluation/compare" class="button primary">＋ 新建对比</a></div></div>
      <div class="tabs mg-tabs">${Object.entries(pages).map(([k,t])=>`<a href="#evaluation/${k}" class="tab ${k===view?'active':''}">${t}</a>`).join('')}</div>
      <div id="ev-main"></div>`;
    if(view==='cases')return put(caseCards(data));
    if(view==='stats'||view==='compare'){
      const config=await api('/api/management');
      if(v!==state.routeVersion)return;
      info.config=config;
      if(view==='stats')return stats();
      if(page==='result'){
        const c=await send('comparison',{comparison_id:id});
        if(v===state.routeVersion)renderResults(c);return;
      }
      put(compareForm(data,id));
      const form=$('ev-compare');
      form.elements.kind.onchange=()=>variants().catch(e=>toast(e.message,true));
      return variants();
    }
    if((view==='review'&&!id)||!key)return put(dashboard(data));
    const r=await send('review',{run_id:key});
    if(v!==state.routeVersion)return;
    current=r;
    if(view==='review')return put(reviewView(r));
    put(replayView(r));
    $('ev-events').onclick=e=>{const b=e.target.closest('[data-seq]');if(b){stop();jump(+b.dataset.seq)}};
    $('ev-slider').oninput=e=>{stop();jump(+e.target.value)};
    return jump(r.timeline.items.length);
  }
  function put(html){$('ev-main').innerHTML=html}
  async function jump(n){
    const all=current.timeline.items;
    index=Math.max(1,Math.min(n,all.length));
    const event=all[index-1],tick=++serial;
    $('ev-position').textContent=index+' / '+all.length;$('ev-slider').value=index;
    for(const el of $('ev-events').querySelectorAll('button')){
      const on=+el.dataset.seq===index;el.setAttribute('aria-pressed',String(on));
      if(on)$('ev-events').scrollTop=el.offsetTop-$('ev-events').clientHeight/2+20;
    }
    try{
      const data=await send('step',{run_id:current.run.id,seq:index});
      if(tick!==serial)return;
      frame=data;
      const target=data.current?.target;
      $('ev-frame').innerHTML=`<div class="panel-header"><h2>${event.label}</h2><small>${stamp(event.at/1000)}</small></div>
        ${frame.log?hint(frame.log.text):`<div class="ev-counts">${metric('已用查询',data.used+' / '+data.budget)}${metric('已知证据',Object.keys(data.evidence).length)}
         ${metric('本步新增',data.legacy?'—':'+'+(data.added?.length||0))}</div>
         ${target?hint(target+' · '+data.current.why):''}
         ${frameMap(data)}
         <div class="ev-links">${Object.entries(data.evidence).filter(([,r])=>r.type==='dns'||r.type==='network'||r.connected).sort((a,b)=>Number(!!a[1].connected)-Number(!!b[1].connected)).slice(0,4).map(([k,r])=>
          `<div>${refs([k])}<span>${esc(r.process||r.client_ip||r.src_ip||'—')}</span> ${icon('arrow')} <span>${esc(r.domain||r.dest_ip||'—')}</span></div>`).join('')}</div>
         <div class="ev-roles">${Object.values(data.tasks).map(t=>`<div><b>${esc(t.name)}</b>${badge(states[t.status]||t.status,t.status==='finished'?'green':t.status==='failed'?'red':'outline')}<small>${esc(t.summary)}</small></div>`).join('')}</div>
         ${data.added?.length?`<details class="ev-meta"><summary>新增证据 · ${data.added.length}</summary><div class="actions">${refs(data.added)}</div></details>`:''}
         ${data.changed?.length?`<div class="ev-meta">更新引用 ${refs(data.changed)}</div>`:''}
         ${data.removed?.length?hint('本步移除 '+data.removed.join('、')):''}
         ${data.reviews.length?`<div class="ev-meta"><strong>第 ${data.reviews.length} 次复核</strong>
            <p>建议核查 · ${data.reviews.at(-1).requests.map(esc).join(' / ')||'没有新增对象'}</p></div>`:''}
         ${data.steps.length?`<details class="ev-meta"><summary>已查路径 · ${data.steps.length}</summary>${data.steps.map(s=>`<p>${esc(s.target)} · ${esc(s.why)} · ${s.error?'失败':(s.events??'—')+' 条'}</p>`).join('')}</details>`:''}
         ${data.reason?hint(data.reason):''}`}`;
      const findings=data.findings.map((f,i)=>({f,added:data.new_findings?.includes(i)})).sort((a,b)=>Number(b.added)-Number(a.added)||Number(b.f.role==='reviewer')-Number(a.f.role==='reviewer'));
      $('ev-results').innerHTML=`<div class="panel-header"><h2>当时的发现</h2><small>${findings.length} 项</small></div>
       <div class="ev-scroll">${findings.map(x=>finding(x.f,x.added)).join('')||empty(data.legacy?'没有历史中间状态':'本步未产生判断')}</div>`;
      if(playing&&index<all.length)timer=setTimeout(()=>jump(index+1),1300/Number($('ev-speed').value));
      else stop();
    }catch(e){if(tick===serial){stop();toast(e.message,true)}}
  }
  async function variants(){
    const form=$('ev-compare'),config=info.config;
    const kind=form.elements.kind.value;
    const remote=['prompt','model'].includes(kind);
    const roles=Object.values(config.roles).filter(p=>p.enabled);
    const models=Object.values(config.models).filter(m=>m.enabled&&m.permitted);
    let choices=kind==='team'?Object.values(config.teams).filter(t=>t.enabled):
      kind==='role'?roles.filter(p=>!['commander','reviewer'].includes(p.id)):models;
    const role=roles.filter(p=>p.model!=='local');
    const target=$('ev-variants');
    target.innerHTML=`${remote?field('role','冻结角色',list(role),role.find(p=>p.id==='reviewer')?.id):''}
      <div id="ev-options"></div>${remote?hint('每次外发均单独预览并确认。只发送脱敏证据，不附带标准答案。已授权判断仍需人工复核。'):hint('只在本地运行已保存的规则配置，使用相同的冻结案例。不会调用模型或 TDP。')}`;
    const update=async()=>{
      const key=form.elements.role?.value;
      if(kind==='prompt'&&key){
        const history=await send('history',{id:key});
        if(!form.isConnected||form.elements.kind.value!==kind||form.elements.role.value!==key)return;
        choices=history.items.map(h=>({id:String(h.rev),name:'v'+h.rev+' · '+(h.prompt||'内置指令').slice(0,40)}));
      }
      const blocked=remote&&(config.demo||config.offline);
      const pricing=kind==='model'?models:kind==='prompt'?models.filter(m=>m.id===config.roles[key]?.model):[];
      $('ev-options').innerHTML=`<strong>选择 2–3 个${kinds[kind]}配置</strong>
        <div class="ev-pick">${choices.map((a,i)=>`<label class="check"><input name="variant" type="checkbox" value="${a.id}" ${i<2?'checked':''}>${esc(a.name)}</label>`).join('')}</div>
        ${blocked?hint('演练或离线模式不允许模型请求。仍可进行团队和角色对比。'):choices.length<2?hint('至少需要两个配置。可在 Agent 管理中添加。'):''}
        ${pricing.length?`<details><summary>选填单价 · 元 / 百万 Token</summary>${pricing.map(m=>`<small>${esc(m.name)}</small><div class="form-grid">
           <input aria-label="输入单价" type="number" step="any" min="0" name="in-${m.id}" placeholder="输入单价">
           <input aria-label="输出单价" type="number" step="any" min="0" name="out-${m.id}" placeholder="输出单价"></div>`).join('')}</details>`:''}`;
      form.querySelector('[type=submit]').disabled=blocked||choices.length<2;
    };
    if(remote)form.elements.role.onchange=()=>update().catch(e=>toast(e.message,true));
    await update();
  }
  function renderResults(c,pair){
    result=c;
    put(trials(c,pair));
    const field=$('ev-main').querySelector('[name=pair]');
    field.onchange=()=>renderResults(c,field.value);
  }
  async function changeResult(action,body={}){
    const v=state.routeVersion;
    const pair=$('ev-main').querySelector('[name=pair]').value;
    const c=await send(action,{comparison_id:result.id,...body});
    if(state.routeVersion===v)renderResults(c,pair);
  }
  async function stats(){
    const config=info.config;
    put(`<form id="ev-filters" class="panel ev-filters">
      ${field('days','时间范围',{7:'近 7 天',30:'近 30 天',90:'近 90 天',365:'近一年'},30)}
      ${field('team','团队',{'':'全部团队',...list(Object.values(config.teams))},'')}
      ${field('role','角色',{'':'全部角色',...list(Object.values(config.roles))},'')}
      ${field('model','实际使用模型',{'':'全部模型',...list(Object.values(config.models))},'')}
      <button type="submit" class="button primary">筛选</button></form><div id="ev-trends"></div>`);
    await updateStats({days:30});
  }
  async function updateStats(v){
    const version=state.routeVersion;
    const data=await send('trends',{...v,days:+v.days});
    if(state.routeVersion!==version)return;
    const name=(o,k)=>esc(o[k]?.name||k);
    const cfg=info.config;
    const same=info.comparisons.filter(c=>c.revealed&&c.comparable&&c.at>=Date.now()/1000-Number(v.days)*86400&&
      (!v.model||c.results.some(r=>r.model===v.model))&&(!v.role||c.results.some(r=>r.role===v.role||(c.kind==='role'&&r.id===v.role)))&&
      (!v.team||c.kind==='team'&&c.results.some(r=>r.id===v.team)));
    const tables=same.map(c=>{
      const sorted=[...c.results].sort((a,b)=>b.score-a.score);
      return `<div class="ev-rank"><b>${kinds[c.kind]} · ${c.cohort}</b><small>${stamp(c.at)} · ${c.case_ids.length} 个案例 × ${c.repeat} 轮</small>
        ${sorted.map(r=>`<div><strong>${esc(r.name)}</strong><b>${val(r.score)}</b>
          <small>采纳 ${pct(r.reviewed?Math.round(100*r.votes.adopt/r.reviewed):null)} · 修正 ${pct(r.reviewed?Math.round(100*r.votes.correct/r.reviewed):null)} · 误报标记 ${pct(r.reviewed?Math.round(100*r.votes.false_positive/r.reviewed):null)}</small></div>`).join('')}</div>`;
    });
    $('ev-trends').innerHTML=`<div class="ev-layout"><section class="panel"><div class="panel-header"><h2>调查质量趋势</h2><small>按 UTC+8 与可评项分组</small></div>
       ${data.daily.map(d=>`<div class="ev-bar"><small>${d.day} · ${name(cfg.teams,d.team)} / ${modes[d.mode]} · ${d.n} 轮</small>
         <div><progress max="100" value="${d.score||0}"></progress><b>${val(d.score)}</b></div><small>${d.signature.map(k=>({evidence:'引用',consistent:'一致性',coverage:'覆盖',efficiency:'效率',conflict:'冲突',uncertainty:'不确定性'})[k]).join(' · ')}</small></div>`).join('')||empty('暂无匹配的新版本调查。')}
       ${data.limited?hint('最多统计最近 500 轮。'):''}</section>
       <section class="panel"><div class="panel-header"><h2>同组排名</h2><small>按筛选条件 · 各组独立</small></div>${tables.join('')||empty('仅显示已揭晓且条件可比的评测。')}</section></div>
       <section class="panel"><div class="panel-header"><h2>角色表现</h2><small>按实际使用的角色版本分类</small></div>
       <div class="table-wrap"><table><thead><tr><th>角色</th><th>轮次</th><th>跳过</th><th>失败</th><th>发现</th><th>证据缺口</th><th>模型均耗时</th><th>平均 Token</th></tr></thead>
       <tbody>${data.agents.map(a=>`<tr><td>${name(cfg.roles,a.role)} · v${a.rev}</td><td>${a.runs}</td><td>${a.skipped}</td><td>${a.failed}</td><td>${a.findings}</td><td>${a.gaps}</td><td>${val(a.ms,' ms')}</td><td>${val(a.tokens)}</td></tr>`).join('')}</tbody></table></div></section>`;
  }
  async function click(button){
    const name=button.dataset.action.slice(3),id=button.dataset.id;
    const v=state.routeVersion;
    if(name==='record'){
      stop();
      const row=(frame||current.run).evidence[id];
      if(row)modal('证据 '+id,code(row));return;
    }
    if(name==='prev'||name==='next'){stop();return jump(index+(name==='prev'?-1:1))}
    if(name==='play'){
      if(playing)return stop();
      playing=true;button.textContent='暂停';
      return jump(index===current.timeline.items.length?1:index);
    }
    if(name==='case'){
      const c=await send('case',{case_id:id});
      if(v===state.routeVersion)modal(c.title,factsHTML(c,info));return;
    }
    if(name==='curate')return modal('审核并存为评测案例',curateForm(info,current.run));
    if(name==='add')return $('ev-rules').insertAdjacentHTML('beforeend',factInput(info));
    if(name==='remove')return button.closest('.ev-rule').remove();
    if(name==='reveal'){
      if(confirm('揭晓配置后将锁定本次盲评，确认继续？'))return changeResult('reveal');return;
    }
    if(name==='skip'){
      if(confirm('跳过后本组不参与排名。确认继续？'))return changeResult('skip',{trial:id});return;
    }
    if(name==='preview'){
      const p=await send('preview',{comparison_id:result.id,trial:id});
      if(v!==state.routeVersion)return;
      proposal={trial:id,approval:{ticket:p.ticket,digest:p.digest,consent:true}};
      modal('确认单次评测请求',`<div class="ev-form"><b>${esc(p.model)} · ${esc(p.endpoint)}/chat/completions</b>
       <small>本次计入模型调用额度。仅在确认有权发送后继续。</small>
       ${code({instructions:p.instructions,packet:p.packet,parameters:p.parameters})}
       ${btn('execute','确认发送本次请求','','primary')}</div>`);return;
    }
    if(name==='execute'&&proposal){
      const payload=proposal;proposal=null;closeModal();return changeResult('execute',payload);
    }
  }
  async function submit(form,v){
    const args=new FormData(form);
    const err=form.querySelector('.inline-error');
    const words=s=>s.trim().split(/[\s,，]+/).filter(Boolean);
    const version=state.routeVersion;
    try{
      if(form.id==='ev-filters')return await updateStats(v);
      if(form.id==='ev-curate'){
        const expected=[...form.querySelectorAll('.ev-rule')].map(row=>{
          const read=k=>row.querySelector('[name="'+k+'"]').value;
          return {code:read('fact'),status:read('status'),support:words(read('support')),against:words(read('against'))};
        });
        const item=await send('curate',{run_id:current.run.id,title:v.title,scenario:v.scenario,refs:words(v.refs),
             expected,forbidden:args.getAll('forbidden'),signature:current.quality.signature_id,confirm:v.confirm==='on'});
        if(version!==state.routeVersion)return;
        closeModal();await route();toast('已保存案例并按标注重新评分 · '+item.title);return;
      }
      if(form.id==='ev-compare'){
        const rates={};
        for(const [k,x] of args)if(k.startsWith('in-')&&x!==''){
          const mid=k.slice(3),out=args.get('out-'+mid);
          if(!out)throw new Error('如需估算成本，请同时填写输入单价与输出单价。');
          rates[mid]=[+x,+out];
        }
        const c=await send('compare',{kind:v.kind,cases:args.getAll('case'),variants:args.getAll('variant'),
                       repeat:+v.repeat,role:v.role,rates});
        if(version===state.routeVersion)location.hash='evaluation/result/'+c.id;
        return;
      }
      if(form.id.startsWith('ev-vote-')){
        await changeResult('vote',{trial:form.id.slice(8),decision:v.decision,note:v.note});
        toast('已保存评审。');
      }
    }catch(e){if(err)err.textContent=e.message;else throw e}
  }
  return {show,destroy,click,submit};
}
