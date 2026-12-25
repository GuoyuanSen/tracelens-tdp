import {esc,badge,stamp,icon} from './ui.js';
import {layout,canvasShell,createCanvas} from './canvas.js';

const $=id=>document.getElementById(id);
const tabs={overview:'运营总览',books:'剧本分析',nodes:'节点分析',agents:'Agent 分析',team:'团队效率',trends:'趋势与报表'};
const parts={system:'系统执行',queue:'等待领取',human:'人工核查',approval:'审批与补证',confirmation:'模型确认',model:'模型请求',idle:'暂停与调度'};
const grains={day:'日',week:'周',month:'月'};
const heat={green:'稳定',amber:'耗时波动 / 重试',red:'失败 / 逾期',gray:'样本不足'};
const states={finished:'已完成',failed:'失败',stopped:'已停止',interrupted:'已中断',waiting_human:'待人工',running:'执行中',paused:'暂停'};
const sources={web:'发起调查',debug:'试跑',timer:'定时复核',watch:'值守触发',mcp:'MCP'};
const ratio=n=>n==null?'—':n+'%';
const duration=n=>n==null?'—':n<1&&n>0?'<1 ms':n<1000?Math.round(n)+' ms':n<60000?+(n/1000).toFixed(1)+' 秒':n<3600000?+(n/60000).toFixed(1)+' 分':+(n/3600000).toFixed(1)+' 小时';
const seconds=n=>duration(n==null?null:n*1000);
const pick=(name,title,options,value)=>`<label class="field">${title}<select name="${name}">${Object.entries(options)
  .map(([k,v])=>`<option value="${esc(k)}" ${String(value)===k?'selected':''}>${esc(v)}</option>`).join('')}</select></label>`;
const btn=(k,text,i='',cls='small')=>`<button type="button" class="button ${cls}" data-action="op-${k}" data-key="${esc(i)}">${text}</button>`;
const label=(k,val,sub)=>`<article class="panel op-stat"><small>${k}</small><strong>${esc(val)}</strong><small>${esc(sub)}</small></article>`;
const title=(text,side='')=>`<div class="panel-header"><h2>${text}</h2>${side}</div>`;
const blank=message=>`<div class="empty">${message}</div>`;
const table=(columns,rows)=>rows.length?`<div class="table-wrap"><table><thead><tr>${columns.map(c=>`<th>${c}</th>`).join('')}</tr></thead>
  <tbody>${rows.map(row=>`<tr>${row.map(cell=>`<td>${cell}</td>`).join('')}</tr>`).join('')}</tbody></table></div>`:blank('当前范围没有可用记录');
const sum=values=>values.reduce((a,b)=>a+b,0);
const subdate=(day,n)=>new Date(Date.parse(day+'T00:00:00Z')-n*86400000).toISOString().slice(0,10);
const totalTime=d=>sum(Object.values(d.summary.parts));
function timeline(d){
  const all=totalTime(d),rows=Object.entries(parts).filter(([k])=>d.summary.parts[k]);
  if(!all)return blank('此范围没有已结束的精确计时记录');
  return `<div class="panel-body op-time"><div class="op-row"><strong>${duration(all)}</strong><small>${d.summary.measured} 次累计 · 并行时段仅计一次</small></div>
    <div class="op-stack">${rows.map(([k])=>`<div class="op-segment op-${k}" data-share="${d.summary.parts[k]*100/all}"></div>`).join('')}</div>
    ${rows.map(([k,v])=>`<div class="op-time-row"><span><i class="op-${k}"></i>${v}</span>
      <b>${duration(d.summary.parts[k])}</b><small>${(100*d.summary.parts[k]/all).toFixed(1)}%</small></div>`).join('')}
    <small>只统计有完整计时的记录。人工节点包含等待时间，无法据此推算实际人力投入。</small></div>`;
}
function trends(d){
  const rows=d.trends,peak=Math.max(1,...rows.map(r=>r.total));
  return table([grains[d.grain]+'期起点','执行量','完成率','失败','P50','P95','质量均分'],rows.map((t,i)=>[
    btn('period',t.period,i,'ghost small'),`<div class="op-scale"><progress value="${t.total}" max="${peak}"></progress> ${t.total}</div>`,
    ratio(t.success),t.failed,duration(t.p50),duration(t.p95),t.score??'—']));
}
function evidence(rows){
  return table(['剧本 / 触发','启动时间','结果','总耗时','详情'],rows.map(r=>[
    `<a href="#playbooks/run/${r.id}">${esc(r.name)} · v${r.version}</a><small class="block">${sources[r.trigger]||'其他'}${r.partial?' · 局部':''} · ${r.id.slice(0,8)}</small>`,
    stamp(r.at),badge(states[r.status]||r.status,r.status==='finished'?'green':r.status==='failed'?'red':'orange'),duration(r.elapsed),
    `<a href="#playbooks/run/${r.id}">查看路径 ↗</a>${r.elapsed!=null?`　<a href="#evaluation/replay/${r.id}">回放 ↗</a>`:''}`]));
}
function overview(d,prior){
  const s=d.summary;
  const diff=(a,b,unit)=>a==null||b==null?'上期不可比':'较上期 '+(a>=b?'+':'')+Number((a-b).toFixed(1))+' '+unit;
  return `<div class="op-stats">
    ${label('调查执行',s.total,diff(s.total,prior.total,'次'))}
    ${label('完成率',ratio(s.success),s.finished+' / '+s.ended+' 次已结束 · '+diff(s.success,prior.success,'百分点'))}
    ${label('待完成',s.pending,s.waiting+' 次等待人工 · 按启动期筛选')}
    ${label('耗时 P95',duration(s.p95),'中位数 '+duration(s.p50)+' · '+s.samples+' 次')}
    </div>
    <div class="op-split"><section class="panel">${title('流程耗时分布',btn('forecast','效率试算'))}${timeline(d)}</section>
      <section class="panel">${title('优化建议',badge('本地规则','outline'))}
      ${d.suggestions.map((v,i)=>`<div class="op-tip"><span>${icon('evaluation')}</span><div><b>${esc(v.text)}</b><small>${esc(v.evidence)}</small>
        ${btn('tip','查看依据 →',i,'small ghost')}</div></div>`).join('')||blank('暂未发现满足规则的瓶颈')}
      <p class="op-hint">建议仅供复核，不会改动已发布剧本。</p></section></div>
    <section class="panel">${title('最近执行',btn('records','全部记录 →'))}${evidence(d.runs.slice(0,6))}</section>`;
}
function bookPage(d){
  const pairs=d.books.filter(b=>b.id!=='draft'&&d.books.some(x=>x.id===b.id&&x.version!==b.version));
  return `<section class="panel">${title('按剧本与发布版本统计',pairs.length?btn('compare','对比两个版本','','primary small'):'')}
    ${table(['剧本','版本','执行','完成率','失败 / 重试','平均耗时','P95','质量均分','详情'],d.books.map((b,i)=>[
    btn('book',esc(b.name),i,'small ghost'),b.version?'v'+b.version:'草稿',b.total,ratio(b.success),b.failed+' / '+b.retries,
    duration(b.mean),duration(b.p95),b.score??'—',btn('heat','热力图',i)]))}
    <div class="op-hint">重试按节点追加尝试次数统计。质量分来自评估中心，样本难度与标注覆盖不同会影响对比。${pairs.length?'':'同一剧本的两个发布版本均有运行记录后可以对比。'}</div></section>`;
}
function agentPage(d){
  return `<section class="panel">${title('分析角色贡献',badge('当前筛选范围','outline'))}
    ${table(['角色','配置版本','调用次数','证据引用','发现 / 缺口','模型请求','总用量','模型耗时'],d.agents.map((a,i)=>[
       btn('agent',esc(a.name)+(a.base==='ai'?' · AI':''),i,'ghost small'),'v'+esc(a.revision),a.calls,a.refs,a.facts+' / '+a.gaps,a.requests,
       a.tokens==null?'—':a.tokens+' tokens',a.requests?duration(a.ms):'—']))}
    <p class="op-hint">仅统计有角色记录的专业角色、团队、逐项分析和成功返回的模型辅助。引用在单次角色调用内去重，模型没有报告的用量显示为 —。</p></section>`;
}
function teamPage(d,filtered){
  const j=d.jobs;
  return `<div class="op-stats">${label('人工任务',j.total,j.backlog+' 项未办结')+
    label('平均首次响应',seconds(j.response),'组内待领均值 '+seconds(j.queued.mean))+
    label('审批周期 P95',seconds(j.approvals.p95),j.approvals.samples+' 项已结束审批')+
    label('超时率',ratio(j.expired_rate),'退回率 '+ratio(j.returned_rate))}</div>
    <section class="panel">${title('个人参与效率','<a href="#desk">协作中心 ↗</a>')}
    <div class="op-hint">按任务创建日期统计。本人参与的任务平均处理时长 ${seconds(j.duration)}，${j.expired} 项曾超时、${j.returned} 项曾退回。人工任务周期含等待时间。</div></section>
    ${d.can_team?`<section class="panel">${title('共享任务工作量',badge('脱敏汇总','blue'))}
      ${filtered?blank('清除剧本筛选后查看当前平台跨成员汇总。'):table(['办理单元','任务量','积压','首次响应','平均处理','超时率','退回率'],d.workload.map(w=>[
       (w.review?'审批组合 ':'分析队列 ')+w.index,w.total,w.backlog,seconds(w.response),seconds(w.duration),ratio(w.expired_rate),ratio(w.returned_rate)]))}
      <p class="op-hint">仅统计当前平台授权可见的共享任务。按执行人或会签组合聚合，序号按本次任务量排序，不对应固定成员。</p></section>`:''}`;
}
function saveFile(name,content,type){
  const el=document.createElement('a');el.href=URL.createObjectURL(new Blob([content],{type}));
  el.download=name;el.click();setTimeout(()=>URL.revokeObjectURL(el.href),2000);
}
function exportReport(d,csv){
  const s=d.summary;
  const rows=[['周期起点','启动','已结束','完成','完成率','失败','待办','重试','平均毫秒','P50 毫秒','P95 毫秒','质量均分'],
    ...d.trends.map(r=>[r.period,r.total,r.ended,r.finished,ratio(r.success),r.failed,r.pending,r.retries,r.mean,r.p50,r.p95,r.score])];
  const name='TraceLens-'+(d.trial?'trial':'live')+'-'+d.grain+'-'+d.start+'-'+d.end;
  if(csv)return saveFile(name+'.csv','\uFEFF'+rows.map(row=>row.map(v=>v??'').join(',')).join('\r\n'),'text/csv;charset=utf-8');
  const lines=['# TraceLens · 威胁透镜 | 运营'+grains[d.grain]+'报','',d.start+' 至 '+d.end+' · UTC+8 · '+(d.trial?'演练与试跑':'真实调查'),
    '','共 '+s.total+' 次执行，已结束 '+s.ended+' 次，完成率 '+ratio(s.success)+'，积压 '+s.pending+' 次。',
    '平均耗时 '+duration(s.mean)+'，P50 '+duration(s.p50)+'，P95 '+duration(s.p95)+'。','',
    '## 耗时构成（完整计时 '+s.measured+' 次）','',...Object.entries(parts).map(([k,v])=>'- '+v+' · '+duration(s.parts[k])),
    '','## 协作','', '任务 '+d.jobs.total+' 项，超时 '+d.jobs.expired+' 项，曾退回 '+d.jobs.returned+' 项。','',
    '## 变化趋势','',...rows.map((r,i)=>'| '+r.map(x=>x??'—').join(' | ')+' |'+(i?'':'\n|'+r.map(()=>'---').join('|')+'|')),
    '','## 建议依据','',...d.suggestions.map(x=>'- '+x.evidence),'','完成率按已结束轮次计算。人工环节包含等待时间。'+(d.limited?'仅统计最近 2000 次。':'')];
  saveFile(name+'.md',lines.join('\n'),'text/markdown;charset=utf-8');
}

export function createOperations({state,api,modal,toast,route}){
  let settings,scope,data,filter={},page,canvas,serial=0,catalog,chosen;
  const call=extra=>api('/api/ops/query',{scope,...filter,...extra});
  const message=rows=>modal('执行依据 · '+rows.length+' 次',evidence(rows));
  const subset=ids=>data.runs.filter(r=>ids.includes(r.id));
  function destroy(){serial++;canvas?.destroy();canvas=null}
  function controls(){
    const dates=filter.from?{from:filter.from,to:filter.to}:{from:subdate(settings.today,filter.days-1),to:settings.today};
    return `<div class="page-heading"><div><h1>运营分析</h1><p class="subtitle">${esc(settings.live?scope:scope.startsWith('demo:')?'合成演练':'本机离线库')} · 按启动日期统计 · UTC+8</p></div>
       <div class="actions">${btn('refresh',icon('refresh')+' 刷新')}${btn('export','导出报表','','primary')}</div></div>
      <div class="tabs mg-tabs">${Object.entries(tabs).map(([k,value])=>`<a class="tab ${page===k?'active':''}" href="#ops/${k}">${value}</a>`).join('')}</div>
      <form class="op-filters" id="op-range">
        ${pick('trial','数据范围',{'1':'演练与试跑',...(settings.live?{'0':'真实调查'}:{})},+filter.trial)}
        ${pick('days','统计周期',{7:'最近 7 天',30:'最近 30 天',90:'最近 90 天',custom:'自定义'},filter.days||'custom')}
        <div id="op-dates" ${filter.from?'':'hidden'}>${['from','to'].map(k=>`<label class="field">${k==='from'?'开始':'结束'}日期<input type="date" required max="${settings.today}" name="${k}" value="${dates[k]}"></label>`).join('')}</div>
        ${pick('grain','报表粒度',{day:'按日',week:'按周',month:'按月'},filter.grain)}
        <button class="button small" type="submit">应用</button>
        ${filter.book?btn('clear','清除剧本筛选 ×'):''}
        <small>${data.start} 至 ${data.end}${data.limited?' · 范围过大，显示最近 2000 次':''}</small>
      </form>`;
  }
  async function heatmap(){
    const epoch=serial;
    const first=data.runs[0];
    if(!first)return;
    const [r,meta]=await Promise.all([api('/api/playbooks/run',{scope,run_id:first.id}),api('/api/playbooks')]);
    if(serial!==epoch||scope!==meta.scope)return;
    const heatMap=Object.fromEntries(data.nodes.map(n=>[n.key,{...n,caption:n.visits?duration(n.p95)+' · '+n.visits+' 次':'未执行'}]));
    const book=r.book;
    layout(book);
    function select(key){
      const x=heatMap[key];
      if(!x){$('op-inspect').innerHTML=blank('选择有记录的节点');return}
      chosen=x;
      $('op-inspect').innerHTML=`${title(esc(x.label),badge(heat[x.heat],x.heat==='amber'?'orange':x.heat))}
        <div class="panel-body op-node-details">
        ${[['到达 / 跳过',x.visits+' / '+x.skipped],['有效耗时样本',x.samples],['平均耗时',duration(x.mean)],['P50',duration(x.p50)],
           ['P95',duration(x.p95)],['失败率',ratio(x.failure_rate)],['重试次数',x.retries],['超时 / 退回',x.expired+' / '+x.returned]]
         .map(([k,v])=>`<div class="op-row"><small>${k}</small><b>${v}</b></div>`).join('')}
        ${Object.entries(x.branches).map(([port,value])=>`<div class="op-row"><small>分支 · ${esc(meta.ports[x.kind][port]||port)}</small><b>${value} 次 · ${ratio(x.branch_rates[port])}</b></div>`).join('')}
        ${Object.entries(x.reasons).map(([reason,count])=>`<p>${esc(reason)} · ${count} 次</p>`).join('')}
        <div class="actions">${x.runs.length?btn('trace','关联执行 ↗'):''}${x.failed?btn('failure','失败记录 ↗'):''}</div></div>`;
    }
    canvas=createCanvas(book,{...meta,heat:heatMap},false,select,()=>{},toast);
    const ranked=[...data.nodes].sort((a,b)=>b.failed-a.failed||b.expired-a.expired||(b.p95||0)-(a.p95||0));
    if(ranked.length)canvas.choose(ranked[0].key);
  }
  function forecast(){
    const s=data.summary,groups=Object.entries(parts).filter(([k])=>s.parts[k]>0&&k!=='idle');
    if(!groups.length){toast('需要有完整耗时的执行记录。',true);return}
    const largest=groups.sort(([a],[b])=>s.parts[b]-s.parts[a])[0][0];
    modal('效率试算 · 保留现有审核',`<div class="pb-form" id="op-forecast">
      ${pick('part','模拟缩短的环节',Object.fromEntries(groups),largest)}
      <label class="field">假设缩短比例<input type="range" name="ratio" min="0" max="80" value="25" step="5"></label>
      <div id="op-projection" aria-live="polite"></div>
      <small>以本期 ${s.measured} 次完整计时为基准，其余环节耗时保持不变。结果是用时假设，不代表已节省的工时。</small></div>`);
    const box=$('op-forecast');
    const compute=()=>{
      const share=+box.querySelector('[name=ratio]').value;
      const k=box.querySelector('[name=part]').value,base=totalTime(data),saved=s.parts[k]*share/100;
      $('op-projection').innerHTML=`<div class="op-note">${parts[k]} 缩短 ${share}%<h2>${duration(base)} → ${duration(base-saved)}</h2>
       <b>累计用时预计减少 ${duration(saved)} · ${(saved*100/base).toFixed(1)}%</b></div>`;
    };
    box.oninput=compute;compute();
  }
  function compare(){
    const list=data.books.filter(b=>b.id!=='draft'&&data.books.some(x=>x.id===b.id&&b.version!==x.version));
    const options=Object.fromEntries(list.map((b,i)=>[i,b.name+' · v'+b.version]));
    modal('历史版本表现',`<div id="op-comparison" class="pb-form">${pick('first','基准版本',options,0)}
      <div id="op-other"></div><div id="op-compare"></div>
      <small>比较同一剧本、同一时段的实际记录。样本量、案例难度和覆盖会影响结果。可前往剧本中心，用 12 个固定案例核查版本差异。</small>
      <a href="#playbooks/library">前往剧本中心 ↗</a></div>`);
    const box=$('op-comparison'),base=box.querySelector('[name=first]');
    function update(e){
      const x=list[+base.value];
      if(!e||e.target===base){
        const candidates=Object.fromEntries(Object.entries(options).filter(([k])=>list[k].id===x.id&&k!==base.value));
        $('op-other').innerHTML=pick('second','比较版本',candidates,Object.keys(candidates)[0]);
      }
      const y=list[+box.querySelector('[name=second]').value];
      $('op-compare').innerHTML=table(['指标','v'+x.version,'v'+y.version],
        [['执行量',x.total,y.total],['完成率',ratio(x.success),ratio(y.success)],['平均耗时',duration(x.mean),duration(y.mean)],
         ['P95',duration(x.p95),duration(y.p95)],['质量均分',x.score??'—',y.score??'—']]);
    }
    box.onchange=update;update();
  }
  async function show(tab,book,version){
    const epoch=++serial;
    const config=await api('/api/ops');
    if(epoch!==serial)return;
    settings=config;
    if(scope!==config.scope){scope=config.scope;catalog=[];filter={trial:!config.live,days:30,grain:'day'}}
    page=Object.hasOwn(tabs,tab)?tab:'overview';
    if(book&&version){filter.book=book;filter.version=Number(version)}
    const d=await call({});
    if(filter.book&&(!catalog?.length||!catalog.some(x=>x.id===filter.book&&x.version===filter.version))){
      const all=await call({book:undefined,version:undefined});
      if(epoch!==serial)return;
      catalog=all.books;
    }
    if(epoch!==serial)return;
    data=d;
    if(!filter.book)catalog=d.books;
    const days=1+(Date.parse(d.end)-Date.parse(d.start))/86400000;
    const last=page==='overview'?await call({from:subdate(d.start,days),to:subdate(d.start,1)}):null;
    if(epoch!==serial)return;
    let content='';
    if(page==='overview')content=overview(d,last.summary);
    if(page==='books')content=bookPage(d);
    if(page==='agents')content=agentPage(d);
    if(page==='team')content=teamPage(d,!!filter.book);
    if(page==='trends')content=`<section class="panel">${title('按'+grains[d.grain]+'汇总',btn('csv','CSV 明细'))}${trends(d)}
      <p class="op-hint">按各周期起点展示有记录的区间。周一为周起点，首尾可能只覆盖部分日期。时间以启动日为准。</p></section>`;
    if(page==='nodes'&&d.focus){
      const selected=d.books[0];
      const all=catalog?.length&&catalog.some(x=>x.id===selected.id&&x.version===selected.version)?catalog:d.books;
      const index=all.findIndex(x=>x.id===selected.id&&x.version===selected.version);
      catalog=all;
      content=`<div class="op-row op-heat-head">
        ${pick('heat','剧本与版本',Object.fromEntries(all.map((x,i)=>[i,x.name+(x.id==='draft'?' · 最近草稿':' · v'+x.version)])),index)}
        <div class="actions">${Object.entries(heat).map(([k,v])=>`<span class="op-legend"><i class="op-${k}"></i>${v}</span>`).join('')}</div></div>
        <div class="mk-detail op-heat"><section class="panel">${canvasShell(false)}</section><aside class="panel" id="op-inspect"></aside></div>
        <p class="op-hint">统计同一发布版本的已结束记录，草稿只展示最近一轮。节点显示 P95 和到达次数。失败或逾期优先标红，缺少 3 个计时样本时标灰。重试或 P95 同时超过 1 秒和中位数的两倍时标黄。未计时的旧记录不补算。</p>`;
    }
    const empty=`<section class="panel op-empty">${icon('ops')}<h2>当前范围暂无剧本执行</h2><p>可以先用异常外连模板进行一次合成试跑，或切换统计范围。</p>
      <div class="actions">${btn('demo','合成试跑','','primary')}<a class="button" href="#market">浏览模板</a></div></section>`;
    $('main').innerHTML=controls()+`<div class="op-screen">${filter.book?`<small>剧本筛选 · ${esc(d.books[0]?.name||filter.book)} · v${filter.version}</small>`:''}
      ${!d.summary.total&&page!=='team'?empty:content}</div>`;
    document.querySelectorAll('.op-segment').forEach(el=>{el.style.width=el.dataset.share+'%'});
    const form=$('op-range');
    form.elements.days.onchange=()=>{$('op-dates').hidden=form.elements.days.value!=='custom'};
    const selector=document.querySelector('[name=heat]');
    if(selector)selector.onchange=()=>setBook(catalog[+selector.value]);
    if(page==='nodes'&&d.focus)await heatmap();
  }
  function setBook(b){
    filter.book=b.id;filter.version=b.version;
    if(location.hash==='#ops/nodes')return route();
    location.hash='ops/nodes';
  }
  async function click(b){
    const k=b.dataset.action.slice(3),i=+b.dataset.key;
    if(k==='clear'){
      delete filter.book;delete filter.version;
      if(location.hash==='#ops/'+page)return route();location.hash='ops/'+page;return;
    }
    if(k==='refresh'){catalog=[];return route()}
    if(k==='heat')return setBook(data.books[i]);
    if(k==='compare')return compare();
    if(k==='forecast')return forecast();
    if(k==='records')return message(data.runs);
    if(k==='agent')return message(subset(data.agents[i].runs));
    if(k==='book')return message(data.runs.filter(r=>r.book===data.books[i].id&&r.version===data.books[i].version));
    if(k==='trace'||k==='failure')return message(subset(k==='trace'?chosen.runs:chosen.errors));
    if(k==='period'){
      const [year,month,day=1]=data.trends[i].period.split('-').map(Number);
      const at=Date.UTC(year,month-1,day,-8);
      const end=data.grain==='month'?Date.UTC(year,month,1,-8):at+(data.grain==='week'?7:1)*86400000;
      return message(data.runs.filter(x=>x.at*1000>=at&&x.at*1000<end));
    }
    if(k==='tip'){
      const v=data.suggestions[i];
      if(v.tasks.length)return modal('协作任务依据',`<div class="pb-form">${v.tasks.map(id=>`<a href="#desk/task/${id}">TL-${id.slice(0,7)} ↗</a>`).join('')}</div>`);
      return message(subset(v.runs));
    }
    if(k==='export'||k==='csv')return exportReport(data,k==='csv');
    if(k==='demo'){
      const v=serial;
      let r=await api('/api/playbooks/start',{scope,id:'outbound',sample:'timing'});
      for(let n=0;n<60&&r.status==='running'&&v===serial;n++){
        await new Promise(resolve=>setTimeout(resolve,120));
        r=await api('/api/playbooks/run',{scope,run_id:r.id});
      }
      if(v!==serial)return;
      filter={trial:true,days:30,grain:'day'};
      if(location.hash==='#ops/overview')return route();
      location.hash='ops/overview';
    }
  }
  function submit(form,v){
    if(v.days==='custom'&&(v.from>v.to||Date.parse(v.to)-Date.parse(v.from)>=365*86400000))throw new Error('选择 1–365 天的有效日期。');
    filter={trial:v.trial==='1',grain:v.grain,...(v.days==='custom'?{from:v.from,to:v.to}:{days:+v.days})};
    if(location.hash==='#ops/'+page)return route();location.hash='ops/'+page;
  }
  return {show,destroy,click,submit};
}
