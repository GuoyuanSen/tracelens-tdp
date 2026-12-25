import {humanFields} from './desk.js';
import {esc,icon,stamp,badge} from './ui.js';
import {createCanvas,canvasShell,glyph,layout} from './canvas.js';

const $=id=>document.getElementById(id);
const tabs={library:'我的剧本',templates:'模板库',runs:'执行中心',triggers:'自动触发'};
const states={waiting_human:'待人工处理',finished:'已完成',failed:'失败',skipped:'已跳过',running:'运行中',paused:'已暂停',pausing:'暂停中',
  stopped:'已停止',stopping:'停止中',interrupted:'已中断',waiting:'等待中',awaiting:'待确认'};
const source={web:'手动执行',mcp:'MCP',debug:'案例试跑',timer:'定时执行',watch:'值守触发'};
const active=r=>['running','paused','pausing','stopping','waiting_human'].includes(r.status);
const status=s=>badge(states[s]||s,({finished:'green',failed:'red',running:'blue',paused:'orange',awaiting:'orange'})[s]||'outline');
const btn=(name,title,id='',cls='small')=>`<button type="button" class="button ${cls}" data-action="pb-${name}" data-id="${esc(id)}">${title}</button>`;
const options=(choices,value)=>Object.entries(choices).map(([k,v])=>`<option value="${esc(k)}" ${String(value)===k?'selected':''}>${esc(v)}</option>`).join('');
const pick=(name,label,choices,value)=>`<label class="field">${label}<select name="${name}">${options(choices,value)}</select></label>`;
const textField=(name,title,v,attr='')=>`<label class="field">${title}<input name="${name}" value="${esc(v)}" ${attr}></label>`;
const code=x=>`<pre class="code">${esc(JSON.stringify(x,null,2))}</pre>`;
const error='<p class="inline-error" role="alert"></p>';
const empty=t=>`<div class="empty">${esc(t)}</div>`;
const clone=v=>JSON.parse(JSON.stringify(v));
const sampleNames=d=>Object.fromEntries(d.cases.map(q=>[q.id,(q.source==='synthetic'?'演练':'已审核')+' · '+q.title]));
const submitButton=t=>`${error}<button type="submit" class="button primary">${t}</button>`;
function download(name,v,type){
  const link=document.createElement('a');
  link.href=URL.createObjectURL(new Blob([v],{type}));link.download=name;link.click();setTimeout(()=>URL.revokeObjectURL(link.href),1800);
}
function cards(data,builtins){
  const books=data.books.filter(b=>b.builtin===builtins);
  const images=['globe','monitor','cases','search','sources','agent','clock','intel','shield','watch'];
  return `<div class="pb-cards">${books.map((b,i)=>`<section class="panel pb-card">
    <div class="actions"><span class="mg-symbol mg-${['mint','blue','violet','amber'][i%4]}">${icon(b.builtin?images[i%images.length]:'playbooks')}</span>
    <h2>${esc(b.name)}</h2>${badge(b.builtin?'内置':b.enabled?'已启用':'草稿 / 停用',b.enabled&&!b.builtin?'green':'outline')}</div>
    <p class="subtitle">${esc(b.description||'草稿 r'+b.revision+' · '+(b.version?'已发布 v'+b.version:'尚未发布')+' · '+stamp(b.updated))}</p>
    <div class="actions">
      <a href="#playbooks/edit/${b.id}" class="button small primary">${b.builtin?'使用模板':'编辑'}</a>
      ${b.enabled?btn('start','运行',b.id):''}
      ${btn('copy','复制',b.id)}
      ${b.version&&!b.builtin?btn('toggle',b.enabled?'停用':'启用',b.id):''}
      ${!b.builtin&&b.version?btn('history','版本',b.id):''}
      ${b.version?`<a class="button small" href="#ops/nodes/${b.id}/${b.version}">运行分析</a>`:''}
      ${!b.builtin&&b.version?`<a class="button small" href="#market/new/${b.id}">存为模板</a>`:''}
    </div></section>`).join('')}</div>${!books.length?`<div class="panel empty"><h2>创建第一个调查剧本</h2><p>可以先从异常外连模板试跑，再根据调查需求调整条件。</p>
    <div class="actions"><a href="#playbooks/templates" class="button primary">浏览 20 个模板</a>${btn('import','导入 JSON')}</div></div>`:''}`;
}
function historyRows(items){
  return `<section class="panel"><div class="panel-header"><h2>执行记录</h2><small>当前平台最近 50 次</small></div>
    ${items.map(r=>`<a class="pb-run" href="#playbooks/run/${r.id}"><div><b>${esc(r.book_name)} · ${r.book_version?'v'+r.book_version:'草稿'}</b>
    <small>${source[r.trigger]} · ${stamp(r.started_at)}</small></div><strong>${esc(r.target)}</strong>
    <small>质量分 ${r.quality?.score??'—'}</small>${status(r.status)}${icon('arrow')}</a>`).join('')||empty('暂无记录。从模板或已发布剧本发起调查。')}</section>`;
}
function triggers(data){
  const map=Object.fromEntries(data.books.map(b=>[b.id,b.published_name||b.name]));
  return `<section class="panel"><div class="panel-header"><h2>自动触发</h2>${btn('bind','＋ 创建触发器','','primary')}</div>
    <div class="co-note">只绑定已发布版本。定时任务默认复核原快照，显式开启 TDP 刷新时查询滚动窗口。值守只在出现新增或变化记录时触发。自动执行不调用模型。</div>
    ${data.triggers.map(t=>`<div class="pb-run"><div><b>${esc(map[t.book])} · v${t.version}</b>
      <small>${t.kind==='timer'?'每 '+t.period+' 分钟 · 下次 '+stamp(t.due):'值守 · '+esc(data.watch.find(w=>w.id===t.task)?.target||'任务已结束')}</small></div>
      ${!data.books.find(b=>b.id===t.book)?.enabled?'剧本已停用':t.last?.length===32?`<a href="#playbooks/run/${t.last}">上次执行 ↗</a>`:esc(t.last==='failed'?'分派失败，请检查剧本或数据权限':'等待触发')}
      ${btn('unbind','移除',t.id)}</div>`).join('')||empty('尚未创建自动触发器。')}</section>`;
}
function palette(meta){
  return `<aside class="panel pb-palette"><div class="panel-header"><h2>节点库</h2></div>
    <input type="search" id="pb-search" placeholder="搜索节点" aria-label="搜索节点">
    <div class="pb-options">${Object.entries(meta.groups).map(([group,items])=>`<details open><summary>${group}</summary>
      ${Object.entries(items).map(([k,title])=>`<button draggable="true" type="button" data-kind="${k}">${glyph(k)}${esc(title)}</button>`).join('')}</details>`).join('')}</div></aside>`;
}

export function createPlaybookUI({state,api,modal,closeModal,toast,route}){
  let meta,doc,book,canvas,run,selected,dirty,timer,previous,prompt,validation,caseArg,editingKey;
  const unsaved=new Map();
  const send=(name,fields={})=>api('/api/playbooks/'+name,{scope:meta.scope,...fields});
  const read=(id,version)=>send('read',{id,version});
  const go=hash=>{if(location.hash==='#'+hash)return route();location.hash=hash};
  function destroy(){
    if(dirty&&book&&doc&&editingKey)unsaved.set(editingKey,{...doc,book:clone(book),installed:false});
    editingKey=null;
    clearTimeout(timer);canvas?.destroy();canvas=null;run=null;book=null;doc=null;dirty=false;validation=null;
    previous=null;prompt=null;caseArg=null;selected=null;
  }
  function changed(){
    dirty=true;validation=null;
    clearTimeout(timer);
    $('pb-log-preview')?.remove();
    if($('pb-dirty'))$('pb-dirty').textContent='有未保存更改';
    if($('pb-message')){$('pb-message').className='';$('pb-message').textContent='请在发布前重新校验。'}
  }
  function details(key){
    selected=key;
    const node=book.nodes.find(n=>n.id===key);
    if(!node){$('pb-side').innerHTML=empty('选择画布上的节点查看详情。');return}
    const type=node.type,cfg=node.config,labels=Object.assign({},...Object.values(meta.groups));
    if(run){
      const task=run.tasks[key],output=run.outputs[key];
      $('pb-side').innerHTML=`<div class="panel-header"><h2>${esc(node.label)}</h2>${status(task.status)}</div>
        <div class="pb-form"><small>${esc(task.summary)}</small><small>执行 ${task.attempts} 次 · ${esc(task.at?stamp(task.at):'未执行')}</small>
        ${run.human_tasks?.[key]||output?.detail?.decision?`<a class="button small primary" href="#desk/task/${run.human_tasks?.[key]||output.detail.decision.id}">协作任务 ↗</a>`:''}
        ${output?`<p>输入 ${output.inputs} 路 · 引用 ${output.count} 条</p><div class="actions">
        ${output.refs.map(k=>btn('evidence',esc(k),k,'small co-cite')).join('')}</div>
        ${Object.keys(output.detail).length?code(output.detail):''}`:''}
        ${run.advice[key]?code(run.advice[key].claims):''}
        ${run.findings.filter(f=>f.role===key).map(f=>`<div class="pb-fact">${esc(f.text)}<small>${esc(f.next)}</small></div>`).join('')}
        ${run.versions[key]?`<small>配置快照 · ${esc(run.versions[key])}</small>`:''}
        ${['graph','impact'].includes(type)&&run.snapshot_id?`<a href="#graph/${encodeURIComponent(run.target)}/${run.time_from}/${run.time_to}">查看当前平台图谱 ↗</a>`:''}
        ${run.snapshot_id?`<a href="#case/${run.case_id}/timeline/${run.snapshot_id}">原始档案 ↗</a>`:''}
        ${type==='knowledge'&&run.case_id?`<a href="#case/${run.case_id}/memory/${run.snapshot_id}">人工核对并提交知识 ↗</a>`:''}
        ${type==='stix'&&output?.detail?.values?.length?'<a href="#exchange/export">前往情报交换 ↗</a>':''}
        </div>`;return;
    }
    const outgoing=meta.ports[type];
    const incoming=book.edges.filter(e=>e.target===key);
    const names=Object.fromEntries(book.nodes.map(n=>[n.id,n.label]));
    const extra=Object.hasOwn(meta.groups['人工协作'],type)?humanFields(meta.desk,type,cfg):type==='if'?pick('test','判断条件',meta.checks,cfg.test):
      type==='brief'?pick('days','汇总周期',{1:'当日',7:'七日运营汇总'},cfg.days||1):
      type==='filter'?pick('rule','保留以下记录',meta.filters,cfg.rule):
      type==='network'?`<label class="check"><input name="refresh" type="checkbox" ${cfg.refresh?'checked':''}>运行时刷新当前对象</label>
        <small>默认读取快照。刷新前须确认，试跑不出站。</small>`:
      type==='team'?pick('team','已启用团队',meta.teams,cfg.team):
      ['ai','agent','foreach'].includes(type)?pick('profile','分析角色',type==='ai'?{...meta.roles,reviewer:'交叉复核'}:meta.roles,cfg.profile)+
         (type==='foreach'?textField('limit','指标上限',cfg.limit,'type="number" min="1" max="20"'):type==='ai'?'<small>仅手动真实调查可逐次确认，5 分钟内未确认将跳过。</small>':''):
      type==='start'?'<small>支持手动输入、档案或评测案例。发布后可绑定定时和值守任务。</small>':'';
    $('pb-side').innerHTML=`<div class="panel-header"><h2>节点属性</h2>${glyph(type)}</div><div class="pb-form">
      <small>${esc(labels[type])} · ${esc(key)}</small>
      ${textField('label','显示名称',node.label,'maxlength="48"')}${extra}
      <div class="pb-io"><b>输入</b><small>${incoming.map(e=>esc(names[e.source])).join(' / ')||'无上游'}</small></div>
      ${Object.entries(outgoing).map(([port,title])=>{
        const edges=book.edges.map((e,i)=>({...e,i})).filter(e=>e.source===key&&e.port===port);
        return `<div class="pb-io"><div class="actions"><b>${title}</b>${btn('wire','＋ 连接',port,'ghost')}</div>
          ${edges.map(e=>`<div class="pb-target"><small>→ ${esc(names[e.target])}</small>${btn('unlink','×',String(e.i),'ghost')}</div>`).join('')||'<small>尚未连接</small>'}</div>`;
      }).join('')}
      <div class="actions">${btn('until','运行至此',key)}${btn('duplicate','复制') }${btn('remove','删除','','ghost')}</div></div>`;
    $('pb-side').onchange=e=>{
      const f=e.target;
      if(!f.name)return;
      canvas.change(()=>{
        if(f.name==='label')node.label=f.value;
        else if(f.name==='recipient'){
          delete node.config.unit;delete node.config.user;
          if(f.value)node.config[f.value.startsWith('g:')?'unit':'user']=f.value.slice(2);
        }else if(f.name==='reviewers'){
          node.config.reviewers=Array.from($('pb-side').querySelectorAll('[name=reviewers]:checked'),c=>c.value);
          if(node.config.quorum>node.config.reviewers.length)delete node.config.quorum;
        }else if(f.name==='quorum'){
          if(!f.value)delete node.config.quorum;else node.config.quorum=Number(f.value);
        }else node.config[f.name]=f.type==='checkbox'?f.checked:f.type==='number'||f.name==='days'?Number(f.value):f.value;
      });
    };
  }
  function edit(item,copy=false){
    doc=item;book=clone(item.book);
    if(copy||item.builtin){
      doc={id:null,revision:0,version:0,builtin:false,history:[]};
      book.name=(book.name+' · 副本').slice(0,64);
    }
    if(item.builtin||item.installed&&item.revision===1)layout(book);
    $('main').innerHTML=`<div class="pb-header"><div class="actions"><a href="#playbooks" class="button small">← 剧本中心</a>
      <input id="pb-title" maxlength="64" value="${esc(book.name)}" aria-label="剧本名称"><small id="pb-dirty">${doc.id?'草稿 r'+doc.revision:'未保存草稿'}</small></div>
      <div class="actions">${btn('undo','撤销') }${btn('redo','重做') }${btn('settings','设置') }${btn('export','导出')}
      ${doc.history.length?btn('history','历史',doc.id):''}${btn('validate','校验') }${btn('save','保存草稿') }${btn('debug','试运行') }${btn('interactive','人工演练') }${btn('publish','发布','','primary')}</div></div>
      <div class="pb-editor">${palette(meta)}<section class="panel pb-middle">${canvasShell(true)}</section>
      <aside id="pb-side" class="panel"></aside></div>
      <section class="panel pb-bottom"><div class="actions"><b>调试</b>
      <select id="pb-sample" aria-label="试跑案例">${options(sampleNames(meta),book.sample)}</select>
      <span id="pb-message">拖入节点，点击输出端口连接目标。点击连线可移除。</span></div></section>`;
    canvas=createCanvas(book,meta,true,details,changed,toast);
    $('pb-title').onchange=e=>{book.name=e.target.value.trim();changed()};
    $('pb-sample').onchange=e=>{book.sample=e.target.value;changed()};
    $('pb-search').oninput=e=>{
      const term=e.target.value.toLowerCase();
      document.querySelectorAll('[data-kind]').forEach(el=>el.hidden=!el.textContent.toLowerCase().includes(term)&&!el.dataset.kind.includes(term));
      document.querySelectorAll('.pb-options details').forEach(el=>{el.hidden=!el.querySelector('[data-kind]:not([hidden])');el.open=true});
    };
    document.querySelectorAll('[data-kind]').forEach(el=>{
      el.ondragstart=e=>e.dataTransfer.setData('text/plain',el.dataset.kind);
      el.onclick=()=>canvas.insert(el.dataset.kind);
    });
  }
  function execution(r){
    const canRetry=r.status==='failed'&&r.failed_node&&['web','debug'].includes(r.trigger);
    return `<div class="pb-header"><div class="actions"><a class="button small" href="#playbooks/runs">← 执行中心</a>
      <h1>${esc(r.book_name)}</h1>${badge(r.book_version?'v'+r.book_version:'草稿','outline')}${status(r.status)}</div>
      <div class="actions">${btn('back','编辑副本')}
        ${active(r)?(r.status==='running'?btn('pause','暂停'):r.status==='paused'?btn('resume','继续'):'')+btn('stop','停止','','small stop'):
         `${canRetry?btn('retry','从失败节点重试'):''}<a class="button small" href="#evaluation/replay/${r.id}">任务回放</a>
         <a class="button small" href="#evaluation/review/${r.id}">评估详情</a>`}
        ${r.book_version?`<a class="button small" href="#ops/nodes/${r.book_id}/${r.book_version}">运行分析</a>`:''}
        ${btn('report','导出报告','','primary')}</div></div>
      ${r.status==='waiting_human'?`<div class="callout warning actions">进度已保存，工作区可运行其他调查。${Object.entries(r.human_tasks).map(([k,key])=>`<a class="button small primary" href="#desk/task/${key}">${esc(r.tasks[k].name)} ↗</a>`).join('')}</div>`:''}
      <div class="panel pb-stats"><strong class="ip">${esc(r.target)}</strong><span>${source[r.trigger]}</span>
      <span>已完成 <b>${Object.values(r.tasks).filter(t=>t.status==='finished').length} / ${r.book.nodes.length}</b></span>
      <span>引用 <b>${Object.keys(r.evidence).length}</b></span><span>平台刷新 <b>${r.used} / ${r.budget}</b></span>
      <span>质量分 <b>${r.quality?.score??'—'}</b></span><small>${esc(r.reason||'执行中')}</small></div>
      ${r.awaiting?`<div class="callout warning actions"><strong>AI 节点等待确认</strong>${btn('ai-preview','预览发送内容',r.awaiting)}${btn('ai-skip','跳过',r.awaiting)}</div>`:''}`;
  }
  function showRun(r){
    run=r;book=r.book;
    if(meta.books.some(b=>b.id===r.book_id&&b.builtin))layout(book);
    const logs=r.log.map(l=>`<div><small>${stamp(l.at)}</small><strong>${esc(r.tasks[l.role]?.name||'调度')}</strong><span>${esc(l.text)}</span></div>`).reverse().join('');
    const steps=Object.entries(r.tasks).map(([k,t])=>`<button data-step="${k}">${glyph(t.type)}<span>${esc(t.name)}</span>${status(t.status)}</button>`).join('');
    if(!canvas){
      $('main').innerHTML=`<div id="pb-exec"></div><div class="pb-editor pb-runner"><section class="panel pb-steps" id="pb-steps"></section>
       <section class="panel pb-middle">${canvasShell(false)}</section><aside class="panel" id="pb-side"></aside></div>
       <section class="panel pb-bottom"><div class="panel-header"><h2>执行日志</h2><small>仅高亮实际选中的路径</small></div><div id="pb-log"></div></section>`;
      $('pb-exec').innerHTML=execution(r);
      canvas=createCanvas(book,meta,false,details,()=>{},toast,r);
      const initial=r.failed_node||book.nodes.find(n=>n.type==='if'||n.type==='switch')?.id||book.nodes.find(n=>n.type==='review')?.id||book.nodes[0].id;
      canvas.choose(initial);
    }else{
      $('pb-exec').innerHTML=execution(r);canvas.update(r);
    }
    $('pb-steps').innerHTML=`<div class="panel-header"><h2>节点状态</h2></div>${steps}`;
    $('pb-steps').onclick=e=>{const k=e.target.closest('[data-step]')?.dataset.step;if(k)canvas.choose(k)};
    $('pb-log').innerHTML=logs;
  }
  async function refresh(key,version){
    clearTimeout(timer);
    try{
      const r=await send('run',{run_id:key});
      if(version!==state.routeVersion)return;
      showRun(r);
      if(active(r))timer=setTimeout(()=>refresh(key,version),r.status==='waiting_human'?4000:800);
    }catch(e){
      if(!run)throw e;
      if(version===state.routeVersion){toast(e.message,true);timer=setTimeout(()=>refresh(key,version),3000)}
    }
  }
  async function show(page,id,extra){
    const version=state.routeVersion;
    const data=await api('/api/playbooks');
    if(version!==state.routeVersion)return;
    meta=data;
    const prefix=meta.scope+'|';
    if(['new','review','edit','copy'].includes(page)){
      editingKey=prefix+page+'/'+(id||'');
      if(unsaved.has(editingKey)){
        const restore=unsaved.get(editingKey);
        unsaved.delete(editingKey);edit(restore);changed();toast('已恢复当前窗口中未保存的改动。');return;
      }
    }
    if(page==='run')return refresh(id,version);
    if(page==='edit'||page==='copy'){
      const item=await read(id);
      if(version===state.routeVersion)edit(item,page==='copy');return;
    }
    if(page==='review'){
      const sample=await api('/api/desk/example',{scope:meta.scope});
      if(version!==state.routeVersion)return;
      layout(sample);
      edit({id:null,revision:0,version:0,history:[],book:sample});return;
    }
    if(page==='new'){
      edit({id:null,revision:0,version:0,history:[],book:{schema:'tracelens.playbook/1',name:'新建调查剧本',description:'',
       sample:'timing',budget:2,nodes:[{id:'start',type:'start',label:'调查起点',x:400,y:100,config:{}},
        {id:'end',type:'stop',label:'结束',x:400,y:400,config:{}}],edges:[]}});return;
    }
    if(page==='case'){caseArg={case_id:id,snapshot_id:extra};page='templates'}
    const tab=Object.hasOwn(tabs,page)?page:meta.books.some(b=>!b.builtin)?'library':'templates';
    $('main').innerHTML=`<div class="page-heading"><div><h1>剧本中心</h1>
      <p class="subtitle">${esc(meta.scope.startsWith('demo:')?'合成演练':meta.scope.startsWith('local:')?'本机离线库':meta.scope)} · 以证据条件驱动调查，按版本留存结果</p></div>
      <div class="actions"><a href="#market" class="button primary">模板市场 ↗</a><a href="#playbooks/review" class="button">人工复核模板</a>${btn('import','导入 JSON','','')}<a href="#playbooks/new" class="button primary">＋ 新建剧本</a></div></div>
      <div class="tabs mg-tabs">${Object.entries(tabs).map(([k,label])=>`<a class="tab ${tab===k?'active':''}" href="#playbooks/${k}">${label}</a>`).join('')}</div>
      ${[...unsaved.entries()].filter(([k])=>k.startsWith(prefix)).map(([k,d])=>`<div class="callout actions">
        未保存 · ${esc(d.book.name)}<a href="#playbooks/${esc(k.slice(prefix.length))}">继续编辑 ↗</a>${btn('discard','放弃改动',k)}</div>`).join('')}
      ${caseArg?`<div class="callout actions">已选择调查快照，选择一个已发布剧本。${btn('case-start','选择剧本','','primary')}</div>`:''}
      ${tab==='runs'?historyRows(data.runs):tab==='triggers'?triggers(data):cards(data,tab==='templates')}`;
  }
  async function check(){
    validation=await send('validate',{book});
    if($('pb-message')){
      $('pb-message').textContent=validation.valid?'校验通过 · '+book.nodes.length+' 个节点 · '+validation.levels.length+' 个阶段':validation.errors.join('　');
      $('pb-message').className=validation.valid?'pb-ok':'pb-err';
    }
    if(!validation.valid)throw new Error(validation.errors[0]);
    return validation;
  }
  function contextForm(key,bind){
    const entries=Object.fromEntries(meta.archives.map(c=>[c.id,c.ip+' · '+stamp(c.updated_at)]));
    const books=Object.fromEntries(meta.books.filter(b=>b.enabled&&b.version).map(b=>[b.id,b.published_name||b.name]));
    const demo=meta.scope.startsWith('demo:');
    const types=bind?{timer:'定时复核',watch:'值守新增或变化'}:{sample:'评测案例',snapshot:'既有档案快照',manual:'手动输入 IP 或域名'};
    modal(bind?'创建自动触发器':'运行已发布剧本',`<form class="pb-form" id="pb-launch">
      ${pick('book','发布版本',books,key)}
      ${pick('kind','触发方式',types,caseArg?'snapshot':bind?'timer':'sample')}
      <div id="pb-version"></div>
      <div data-source-pane="sample">${pick('sample','评测案例',sampleNames(meta),meta.books.find(b=>b.id===key)?.sample||'timing')}</div>
      <div data-source-pane="timer snapshot">${pick('case','调查档案',entries,caseArg?.case_id)}<div id="pb-snap"></div></div>
      <div data-source-pane="timer">${textField('period','间隔（分钟）',60,'type="number" min="5" max="10080"')}</div>
      <div data-source-pane="watch">${pick('task','启用中的值守任务',Object.fromEntries(meta.watch.filter(w=>w.state==='active').map(w=>[w.id,w.target])))}</div>
      <div data-source-pane="manual">${textField('ip','调查对象','','placeholder="IP 或完整域名"')}
       ${pick('hours','查询范围',{1:'最近 1 小时',24:'最近 24 小时',72:'最近 3 天'},24)}</div>
      <label class="check" id="pb-consent"><input type="checkbox" name="consent">确认该平台、对象和时段的只读查询、配置的成员共享及本次触发设置</label>
      ${submitButton(bind?'保存触发器':'开始执行')}</form>`);
    const form=$('pb-launch');
    const fields=form.elements;
    const snapshot=async()=>{
      const id=fields.case.value;
      $('pb-snap').innerHTML='';
      if(!id){$('pb-snap').textContent='请先创建调查档案。';return}
      const c=await api('/api/cases/'+id);
      if(form.isConnected&&fields.case.value===id)$('pb-snap').innerHTML=pick('snapshot','起点快照',
          Object.fromEntries([...c.snapshots].reverse().map(s=>[s.id,stamp(s.created_at)+' · '+s.kind])),caseArg?.snapshot_id);
    };
    const change=()=>{
      const kind=fields.kind.value,b=meta.books.find(x=>x.id===fields.book.value);
      form.querySelectorAll('[data-source-pane]').forEach(e=>e.hidden=!e.dataset.sourcePane.split(' ').includes(kind));
      fields.consent.checked=false;
      if(b?.sample)fields.sample.value=b.sample;
      $('pb-consent').hidden=kind==='sample';
      $('pb-version').textContent=b?`v${b.version} · ${kind==='sample'?'冻结案例，模拟人工节点，不发待办':demo?'合成演练':meta.scope} · ${kind==='manual'?'将先查询起始对象并保存快照。':''}${b.refresh&&kind!=='sample'?'包含 TDP 刷新，运行时将再次查询起点。':''}${bind?'固定发布版本，不会调用模型。':''}`:'请先启用剧本。';
      if(['snapshot','timer'].includes(kind))snapshot().catch(e=>toast(e.message,true));
    };
    form.oninput=e=>{if(e.target!==fields.consent)fields.consent.checked=false};
    fields.case.onchange=()=>{fields.consent.checked=false;snapshot().catch(e=>toast(e.message,true))};
    fields.kind.onchange=fields.book.onchange=change;change();
  }
  async function openHistory(key){
    const item=await read(key);previous=item;
    const versions=Object.fromEntries(item.history.map(h=>[h.version,'v'+h.version+' · '+stamp(h.at)]));
    modal('发布历史 · '+item.name,`<div class="pb-form">${pick('old','选择已发布版本',versions,item.version)}
     <div class="actions">${btn('restore','恢复为草稿') }${btn('version-export','导出该版本')}</div>
     ${item.version>1?`${pick('other','与下列版本对比',versions,item.version-1)}
      ${btn('compare','用 12 个合成案例对比','','primary')}<small>仅执行本地节点，固定案例和评分规则，不发送外部请求。</small>`:''}
     <div id="pb-diff"></div></div>`);
    const field=$('dialog').querySelector('[name=old]');
    const inspect=async()=>{
      const old=await read(key,+field.value);
      if(field.isConnected)$('pb-diff').innerHTML=`<strong>所选版本 · ${old.book.nodes.length} 个节点，${old.book.edges.length} 条连线</strong>
        <p>当前草稿 · ${item.book.nodes.length} 个节点，${item.book.edges.length} 条连线</p>
        <details><summary>查看发布定义</summary>${code(old.book)}</details>`;
    };
    field.onchange=()=>inspect().catch(e=>toast(e.message,true));await inspect();
  }
  function compareView(data){
    const [a,b]=data.arms;
    const avg=(arm,key)=>(arm.items.reduce((s,x)=>s+(x[key]||0),0)/arm.items.length).toFixed(1);
    modal('版本对比 · 固定案例集',`<div class="pb-form"><p>v${a.version} 与 v${b.version} 平均质量分 ${avg(a,'score')} / ${avg(b,'score')}</p>
       <div class="table-wrap"><table><thead><tr><th>合成案例</th><th>质量分</th><th>事实覆盖 %</th><th>缺口</th><th>节点数</th></tr></thead>
       <tbody>${a.items.map((row,i)=>`<tr><td>${esc(row.case)}</td>
       ${['score','facts','gaps','nodes'].map(k=>`<td>${row[k]??'—'} / ${b.items[i][k]??'—'}</td>`).join('')}</tr>`).join('')}</tbody></table></div>
       <small>质量分按各案例可评项目折算，不能作为终端风险结论。</small></div>`);
  }

  async function click(button){
    const action=button.dataset.action.slice(3),id=button.dataset.id,version=state.routeVersion;
    if(['undo','redo','unlink','duplicate','remove'].includes(action)){
      canvas.command(action==='duplicate'?'copy':action,id);
      $('pb-title').value=book.name;$('pb-sample').value=book.sample;return;
    }
    if(action==='wire')return canvas.connect(selected,id);
    if(action==='discard'){
      if(confirm('放弃此窗口中的未保存改动？已保存的草稿和发布版本不受影响。')){unsaved.delete(id);return route()}
      return;
    }
    if(action==='copy')return go('playbooks/copy/'+id);
    if(action==='back'){
      const item={book:run.book},key=meta.scope+'|new/';
      if(unsaved.has(key))throw new Error('有未保存的新剧本，请先在剧本中心恢复或放弃改动。');
      destroy();editingKey=key;history.replaceState(null,'','#playbooks/new');edit(item,true);changed();return;
    }
    if(action==='settings'){
      return modal('剧本设置',`<form id="pb-settings" class="pb-form">${textField('description','说明',book.description,'maxlength="220"')}
        ${textField('budget','TDP 刷新预算',book.budget,'type="number" min="0" max="8" required')}
        <small>仅可刷新当前对象。同次执行对相同查询去重。试跑不会消耗平台额度。</small>${submitButton('应用设置')}</form>`);
    }
    if(action==='validate'){await check();return}
    if(action==='export'){download('TraceLens-playbook.json',JSON.stringify(book,null,2),'application/json');return}
    if(action==='import'){
      modal('导入剧本 JSON',`<form id="pb-import" class="pb-form"><input type="file" accept=".json" id="pb-file">
        <label class="field">剧本定义<textarea required name="content" rows="10"></textarea></label>
        <small>导入后创建独立草稿，绑定当前账号已有角色。触发器、密钥和历史结果不随定义导入。</small>${submitButton('校验并导入')}</form>`);
      $('pb-file').onchange=async e=>{
        const file=e.target.files[0];if(!file)return;
        if(file.size>49152){$('pb-import').querySelector('.inline-error').textContent='请使用不超过 48 KiB 的 JSON 定义。';return}
        $('pb-import').elements.content.value=await file.text();
      };return;
    }
    if(action==='publish'||action==='save'){
      if(action==='publish'){
        await check();
        if(!confirm('确认发布当前定义为不可变版本？首次发布会启用此剧本。人工节点会向指定成员共享节点名称、证据摘要和意见，自动触发需要另行绑定。'))return;
      }
      const submitted=JSON.stringify(book);
      const result=await send(action,{book,id:doc.id,revision:doc.revision});
      if(version!==state.routeVersion)return;
      if(submitted!==JSON.stringify(book)){
        doc={...doc,...result};
        toast('已保存前一版，请保存最新改动。');return;
      }
      dirty=false;
      unsaved.delete(editingKey);editingKey=meta.scope+'|edit/'+result.id;
      if(action==='publish'){go('playbooks/library');return}
      doc={...doc,...result};history.replaceState(null,'','#playbooks/edit/'+result.id);
      $('pb-dirty').textContent='已保存 r'+result.revision;toast('已保存草稿');return;
    }
    if(action==='interactive'){
      await check();
      if(!book.nodes.some(n=>['assign','supply','approve','cosign'].includes(n.type)))throw new Error('请先添加人工任务节点。');
      if(!confirm('仅限合成样本。将按当前配置创建真实的演练待办，共享节点名称、证据摘要和任务意见，保留未保存的编辑页。继续？'))return;
      const r=await send('debug',{book,sample:$('pb-sample').value,interactive:true});
      if(version!==state.routeVersion)return;
      $('pb-message').innerHTML=`已启动人工演练 · <a target="_blank" rel="noopener" href="#playbooks/run/${r.id}">查看执行 ↗</a> · <a target="_blank" rel="noopener" href="#desk">办理待办 ↗</a>`;
      return;
    }
    if(action==='debug'||action==='until'){
      await check();
      const result=await send('debug',{book,sample:$('pb-sample').value,until:id});
      if(version!==state.routeVersion)return;
      await previewRun(result,version);return;
    }
    if(action==='start'||action==='bind'||action==='case-start')return contextForm(id,action==='bind');
    if(action==='toggle'){
      const b=meta.books.find(x=>x.id===id);
      if(b.enabled&&!confirm('停用后将阻止新的派发，运行中的剧本会在检查点停止。确认停用？'))return;
      await send('enable',{id,enabled:!b.enabled});return route();
    }
    if(action==='unbind'&&confirm('移除该自动触发器？已保存的执行记录会保留。')){
      await send('unbind',{trigger_id:id});return route();
    }
    if(action==='history')return openHistory(id);
    if(action==='restore'||action==='version-export'){
      const old=await read(previous.id,+$('dialog').querySelector('[name=old]').value);
      if(action==='version-export')return download('TraceLens-v'+old.version+'.json',JSON.stringify(old.book,null,2),'application/json');
      if(!confirm('使用选定版本覆盖当前草稿？已发布的版本不受影响。'))return;
      await send('save',{book:old.book,id:previous.id,revision:previous.revision});closeModal();return go('playbooks/edit/'+previous.id);
    }
    if(action==='compare'){
      const versions=['old','other'].map(name=>+$('dialog').querySelector('[name="'+name+'"]').value);
      const result=await send('compare',{id:previous.id,versions});
      if(version===state.routeVersion)compareView(result);return;
    }
    if(action==='evidence'){modal('本轮证据 · '+id,code(run.evidence[id]));return}
    if(action==='report'){
      const d=await send('report',{run_id:run.id});download('TraceLens-playbook-'+run.id.slice(0,8)+'.md',d.markdown,'text/markdown');return;
    }
    if(action==='ai-preview'){
      const result=await send('ai-preview',{run_id:run.id,node:id});
      if(version!==state.routeVersion)return;
      prompt={run_id:run.id,node:id,approval:{digest:result.digest,ticket:result.ticket,consent:true}};
      modal('单次模型请求',`<div class="pb-form"><strong>${esc(result.model)} · ${esc(result.endpoint)}/chat/completions</strong>
      ${code({instructions:result.instructions,parameters:result.parameters,packet:result.packet})}
      ${btn('ai-confirm','确认本次发送','','primary')}</div>`);return;
    }
    if(['ai-confirm','ai-skip','stop','pause','resume','retry'].includes(action)){
      if(['stop','retry'].includes(action)&&!confirm(action==='stop'?'停止后续节点并保留已取得证据？':'从失败节点重试？已有成功节点不会重新执行，重试刷新将继续占用预算。'))return;
      const body=action==='ai-confirm'?prompt:{run_id:run.id,node:id};
      if(action==='ai-confirm'){closeModal();prompt=null}
      await send(action,body);
      if(version===state.routeVersion)await refresh(body.run_id,version);
    }
  }
  async function previewRun(r,version){
    if(version!==state.routeVersion)return;
    if(active(r)){
      $('pb-message').textContent='试运行 · 剩余 '+r.remaining+' 个节点';
      timer=setTimeout(()=>send('run',{run_id:r.id}).then(next=>previewRun(next,version)).catch(e=>toast(e.message,true)),350);
      return;
    }
    const box=$('pb-message');
    box.innerHTML=`${status(r.status)} ${esc(r.reason)} · 得分 ${r.quality?.score??'—'} <a class="button small" target="_blank" rel="noopener" href="#playbooks/run/${r.id}">完整记录 ↗</a>`;
    $('pb-log-preview')?.remove();
    box.parentElement.parentElement.insertAdjacentHTML('beforeend',`<div id="pb-log-preview">${r.log.slice(-20).reverse().map(l=>`<div><small>${stamp(l.at)}</small>
      <strong>${esc(r.tasks[l.role].name)}</strong><span>${esc(l.text)}</span></div>`).join('')}</div>`);
    canvas.update(r);
  }
  async function submit(form,v){
    const version=state.routeVersion;
    const err=form.querySelector('.inline-error');
    if(err)err.textContent='';
    try{
      if(form.id==='pb-settings'){
        canvas.change(()=>{book.description=v.description;book.budget=+v.budget});closeModal();return;
      }
      if(form.id==='pb-import'){
        const raw=JSON.parse(v.content);
        const result=await send('validate',{book:raw});
        if(!result.valid)throw new Error(result.errors.join(' '));
        const item=await send('save',{book:raw});closeModal();return go('playbooks/edit/'+item.id);
      }
      if(form.id==='pb-launch'){
        const item=meta.books.find(b=>b.id===v.book);
        if(!item)throw new Error('请选择有效剧本。');
        const args={id:item.id,version:item.version,consent:v.consent==='on'};
        if(v.kind!=='sample'&&!args.consent)throw new Error('请先确认查询范围。');
        if(v.kind==='sample')args.sample=v.sample;
        else if(v.kind==='manual'){
          if(!state.config.ready||!v.ip.trim())throw new Error('请先连接当前平台并填写目标，或使用评测案例。');
          const end=Math.floor(Date.now()/1000);
          const c=await api('/api/investigate',{ip:v.ip,time_from:end-Number(v.hours)*3600,time_to:end,
                         expected_source:state.config.mode==='demo'?'demo:':meta.scope});
          if(version!==state.routeVersion)return;
          Object.assign(args,{case_id:c.id,snapshot_id:c.snapshots[0].id});
        }else if(v.kind==='watch'){
          if(!v.task)throw new Error('当前平台没有可用值守任务。');
          args.task=v.task;
        }else{
          if(!v.case||!v.snapshot)throw new Error('请选择有效档案与快照。');
          Object.assign(args,{case_id:v.case,snapshot_id:v.snapshot});
        }
        const bind=['timer','watch'].includes(v.kind);
        if(bind)Object.assign(args,{kind:v.kind,period:+v.period||60});
        const result=await send(bind?'bind':'start',args);
        if(version!==state.routeVersion)return;
        closeModal();return go(bind?'playbooks/triggers':'playbooks/run/'+result.id);
      }
    }catch(e){if(err)err.textContent=e instanceof SyntaxError?'JSON 格式错误。':e.message;else throw e}
  }
  window.addEventListener('beforeunload',e=>{if(dirty||unsaved.size){e.preventDefault();e.returnValue=''}});
  return {show,destroy,click,submit};
}
