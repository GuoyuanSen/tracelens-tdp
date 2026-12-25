import {esc,icon,badge,stamp} from './ui.js';
import {createCanvas,canvasShell,layout} from './canvas.js';

const $=id=>document.getElementById(id);
const source={builtin:'内置',team:'团队',personal:'个人'};
const statuses={pending:'待审核',published:'已发布',rejected:'已退回'};
const types={network:'globe',endpoint:'monitor',intel:'intel',ops:'ops',incident:'shield'};
const tones={network:'mint',endpoint:'blue',intel:'violet',ops:'mint',incident:'amber'};
const btn=(action,title,id='',cls='small')=>`<button type="button" class="button ${cls}" data-action="mk-${action}" data-id="${esc(id)}">${title}</button>`;
const options=(values,value)=>Object.entries(values).map(([k,v])=>`<option value="${esc(k)}" ${String(value)===k?'selected':''}>${esc(v)}</option>`).join('');
const field=(name,label,values,value)=>`<label class="field">${esc(label)}<select name="${esc(name)}" required>${options(values,value)}</select></label>`;
const input=(name,title,value,size)=>`<label class="field">${title}<input name="${name}" required value="${esc(value)}" maxlength="${size}"></label>`;
const submit=title=>`<div class="form-footer"><span class="inline-error" role="alert"></span><button type="submit" class="button primary">${title}</button></div></form>`;
const link=(t,label,cls='small')=>`<a href="#market/detail/${t.id}/${t.version}" class="button ${cls}">${label}</a>`;
const chips=list=>list.map(x=>badge(x,'outline')).join(' ');
const star=t=>btn('star',t.favorite?'★ 已收藏':'☆ 收藏',t.id,'ghost small');
const teamID=(d,role)=>Object.keys(d.members).filter(k=>!role||d.members[k].roles.includes(role)||role==='lead'&&d.members[k].admin);

function mapping(t,meta){
  const d=meta.desk;
  return t.slots.map(s=>{
    const node=t.book.nodes.find(n=>n.id===s.node),title=node.label+' · '+s.node;
    const key='slot-'+s.node;
    if(s.field==='profile'){
      const roles=s.kind==='ai'?{...meta.roles,reviewer:'交叉复核'}:meta.roles;
      return field(key,title,{'':'重新选择角色',...roles},s.default);
    }
    if(s.field==='team')return field(key,title,{'':'重新选择团队',...meta.teams},s.default);
    if(s.field==='reviewers')return `<div class="field">${esc(title)} · 会签 ${node.config.quorum||'全部'} 票<div class="actions">
        ${teamID(d,'reviewer').map(k=>`<label class="check"><input type="checkbox" name="${key}" value="${esc(k)}">${esc(k)}</label>`).join('')||'<small>需在 Team 中配置会签成员</small>'}</div></div>`;
    const work=['assign','supply'].includes(s.kind);
    const role=work?'analyst':s.kind==='approve'?'reviewer':s.kind==='escalate'?'lead':null;
    const choices={'':'请指定接收方',...(!node.config.independent?{self:'本人'}:{}),
      ...Object.fromEntries(teamID(d,role).filter(k=>k!==d.actor).map(k=>['user:'+k,k])),
      ...Object.fromEntries((work?d.groups:[]).map(k=>['unit:'+k,k+' · 组内领取']))};
    return field(key,title,choices,'');
  }).join('');
}

export function createMarket({state,api,modal,closeModal,toast,route}){
  let data,meta,canvas,item,tab,editing,query='',category='';
  const send=(action,body={})=>api('/api/market/'+action,{scope:data.scope,...body});
  const copy=t=>({id:t.id,version:t.version,digest:t.digest});
  const card=t=>{
    const installed=data.installed.filter(x=>x.id===t.id),latest=Math.max(0,...installed.map(x=>x.version));
    const update=latest>0&&latest<t.version;
    return `<article class="panel mk-card">
      <div class="op-row"><div class="actions"><span class="mg-symbol mg-${tones[t.category]}">${icon(types[t.category])}</span>
        <span class="mk-category">${esc(data.categories[t.category])}</span></div>
        ${t.status==='published'?star(t):badge(statuses[t.status],'orange')}</div>
      <h2><a href="#market/detail/${t.id}/${t.version}">${esc(t.name)}</a> <small>r${t.version}</small></h2>
      <p>${esc(t.description||t.note||'只读调查剧本')}</p>
      <div class="actions">${chips(t.dependencies.slice(0,4))}${t.permissions.includes('人工协作')?badge('人工复核','orange'):''}</div>
      <div class="mk-tail op-row"><span class="actions">${icon('playbooks')} ${t.nodes} 节点 · ${t.edges} 连线
      ${update?badge('可更新','orange'):latest?badge('已安装','green'):''}</span>
      ${link(t,update?'查看更新 →':t.status==='pending'?'查看审核 →':'预览模板 →','ghost small')}</div>
      ${tab==='installed'?`<div class="mk-installed">${installed.map(v=>`<a href="#playbooks/edit/${v.book}">打开 r${v.version} 副本 · ${stamp(v.at)} ↗</a>`).join('')}</div>`:''}
    </article>`;
  };
  function filtered(){
    const pool=tab==='queue'?data.queue:data.items;
    return pool.filter(t=>(tab==='queue'||tab===t.source||tab==='favorite'&&t.favorite||
        tab==='installed'&&data.installed.some(x=>x.id===t.id))&&(!category||category===t.category)&&
        [t.name,t.description,...t.dependencies].join(' ').toLowerCase().includes(query.toLowerCase()));
  }
  function paint(){
    const items=filtered();
    $('mk-grid').innerHTML=items.map(card).join('')||
      `<div class="panel empty">暂无匹配模板。${tab==='personal'||tab==='team'?'可从已发布剧本创建。':''}</div>`;
    $('mk-count').textContent=items.length+' 个模板';
  }
  function listing(){
    const team=data.desk.team;
    const tabs={builtin:'内置模板',...(team?{team:'团队模板'}:{}),personal:'我的模板',installed:'已安装',favorite:'收藏',
              ...(team?{queue:'审核记录 '+data.queue.filter(x=>x.status==='pending').length}:{})};
    if(!Object.hasOwn(tabs,tab))tab='builtin';
    $('main').innerHTML=`<div class="page-heading"><div><h1>剧本模板市场</h1>
      <p class="subtitle">当前平台 · ${team?'团队私有目录':'Local 离线目录'} · 安装为独立草稿，保留已有版本</p></div><div class="actions">
      <a href="#playbooks/library" class="button">我的剧本</a>${btn('new','＋ 创建模板','','primary')}</div></div>
      <div class="tabs mg-tabs">${Object.entries(tabs).map(([k,v])=>`<a class="tab ${k===tab?'active':''}" href="#market/${k}">${v}</a>`).join('')}</div>
      <div class="mk-filter"><input type="search" id="mk-search" placeholder="搜索场景、模板或数据源" aria-label="搜索模板" value="${esc(query)}">
      <select id="mk-category" aria-label="场景分类">${options({'':'全部场景',...data.categories},category)}</select>
      <small id="mk-count"></small></div><div class="mk-grid" id="mk-grid"></div>`;
    $('mk-search').oninput=e=>{query=e.target.value.trim();paint()};
    $('mk-category').onchange=e=>{category=e.target.value;paint()};
    paint();
  }
  function edit(t,bookID){
    if(!data.books.length){
      modal('先发布一份剧本','<p>从内置模板安装草稿，在编辑器校验并发布后即可创建个人或团队模板。</p><a class="button primary" href="#playbooks/library">前往剧本中心</a>');
      return;
    }
    editing=t;
    const sources=t?{[t.source]:source[t.source]}:{personal:'我的模板',...(data.desk.team&&!data.desk.roles.includes('auditor')?{team:'提交团队审核'}:{})};
    const chosen=data.books.find(x=>x.id===bookID)||data.books[0];
    modal(t?'提交新修订':'从已发布剧本创建',`<form class="pb-form" id="mk-edition">
      ${field('source','发布范围',sources,t?.source||(tab==='team'?'team':'personal'))}
      ${field('book_id','剧本 · 当前发布版本',Object.fromEntries(data.books.map(b=>[b.id,(b.published_name||b.name)+' · v'+b.version])),chosen.id)}
      ${field('category','适用场景',data.categories,t?.category||'incident')}
      ${input('title','模板名称',t?.name||'',64)}${input('description','适用场景与证据要求',t?.description||'',220)}
      ${input('note','修订说明',t?'':'首次发布',180)}
      <div class="op-hint">移除成员、组和私有角色绑定，关闭平台刷新，不复制触发器。团队模板还会重置节点名和编号。请检查标题、说明和修订内容。</div>
      <label class="check" id="mk-grant"><input type="checkbox" name="consent">确认这些文字和流程可以在当前平台共享，提交其他管理员审核。</label>
      ${submit('提交模板')}`);
    const f=$('mk-edition');
    const change=()=>{$('mk-grant').hidden=f.elements.source.value!=='team';f.elements.consent.checked=false};
    f.elements.source.onchange=change;change();
  }
  function display(t){
    const canSubmit=t.source==='personal'||t.mine;
    const approved=t.status==='published';
    const reviewable=data.desk.admin&&t.status==='pending'&&!t.mine;
    const latest=data.items.find(x=>x.id===t.id);
    const titles=Object.assign({},...Object.values(meta.groups));
    const preview=JSON.parse(JSON.stringify(t.book));layout(preview);
    $('main').innerHTML=`<div class="page-heading"><div><small><a href="#market/${approved?t.source:'queue'}">← 模板市场</a>　/　${source[t.source]} · ${esc(data.categories[t.category])}</small>
      <h1>${esc(t.name)} <small>r${t.version}</small> ${badge(statuses[t.status],approved?'green':'orange')}</h1><p class="subtitle">${esc(t.description)}</p>
      </div><div class="actions">${approved?star({...t,favorite:latest?.favorite}):''}
      ${canSubmit&&t.version===t.history[0].version&&t.status!=='pending'?btn('revise','提交新修订'):''}
      ${reviewable?btn('moderate','审核本修订','','primary'):''}</div></div>
      <div class="mk-detail"><section class="panel"><div class="panel-header"><h2>流程预览 · ${t.nodes} 个节点</h2><small>只读</small></div>
        ${canvasShell(false)}<div class="op-hint" id="mk-focus">点击节点查看参数</div></section>
      <aside class="panel"><div class="panel-header"><h2>依赖与权限</h2><small>r${t.version}</small></div>
      <form id="mk-install" class="pb-form panel-body">
        <div class="actions">${chips(t.dependencies)||badge('无外部依赖','outline')}</div><div class="actions">${t.permissions.map(k=>badge(k,k==='本地证据'?'green':'orange')).join('')}</div>
        <small>按当前平台已有数据源读取。没有数据时会保留证据缺口。安装不会创建触发器或启动调查。</small>
        ${mapping(t,meta)}
        <div class="actions">${btn('benchmark','用 12 个案例评测')}<small id="mk-score">离线 · 模拟人工节点</small></div>
        ${approved?submit('安装为独立草稿'):'</form>'}
        <div class="mk-history"><h2>版本与变更</h2>
        <div class="actions">${t.history.map(x=>link(x,'r'+x.version+' · '+statuses[x.status],x.version===t.version?'small primary':'small')).join('')}</div>
        <p>${esc(t.note)}</p>${t.changes.map(x=>`<small>${esc(x)}</small>`).join('')}
        ${t.author?`<small>提交人 ${esc(t.author)} ${t.reviewer?' · 审核人 '+esc(t.reviewer):''}</small>`:''}
        ${t.decision?`<p>${esc(t.decision)}</p>`:''}<small>定义摘要　${t.digest}</small>
        <details><summary>查看完整定义</summary><pre class="code">${esc(JSON.stringify(t.book,null,2))}</pre></details></div>
      </aside></div>`;
    canvas=createCanvas(preview,meta,false,k=>{
      const n=preview.nodes.find(x=>x.id===k);
      $('mk-focus').textContent=n?titles[n.type]+' · '+n.label+'　'+JSON.stringify(n.config):'选择节点可查看类型与配置';
    },()=>{},toast);
  }
  async function show(page,id,version){
    const serial=state.routeVersion;
    const result=await api('/api/market');
    if(serial!==state.routeVersion)return;
    data=result;tab=page;
    if(page==='detail'){
      const [t,catalog]=await Promise.all([send('inspect',{id,version:version?Number(version):undefined}),api('/api/playbooks')]);
      if(serial!==state.routeVersion)return;
      if(catalog.scope!==data.scope)throw new Error('平台已切换，请刷新。');
      item=t;meta=catalog;display(t);return;
    }
    listing();
    if(page==='new')edit(null,id);
  }
  function mapInputs(){
    const values=new FormData($('mk-install'));
    return Object.fromEntries(item.slots.map(s=>[s.node,s.field==='reviewers'?values.getAll('slot-'+s.node):values.get('slot-'+s.node)]));
  }
  async function click(b){
    const action=b.dataset.action.slice(3),id=b.dataset.id;
    if(action==='star'){
      const t=data.items.find(x=>x.id===id);
      await send('favorite',{id,value:!t.favorite});return route();
    }
    if(action==='new'||action==='revise')return edit(action==='new'?null:item);
    if(action==='moderate'){
      modal('审核模板 · '+item.name,`<form id="mk-review" class="pb-form"><p>r${item.version} · ${item.digest}</p>
        ${field('vote','审核意见',{rejected:'退回修改',published:'发布到团队模板'},'rejected')}
        ${input('reason','理由','',160)}${submit('确认审核')}`);return;
    }
    if(action==='benchmark'){
      const serial=state.routeVersion;
      const {scores}=await send('benchmark',{...copy(item),links:mapInputs()});
      if(serial!==state.routeVersion)return;
      const rated=scores.filter(x=>x.score!=null);
      const mean=rated.length?(rated.reduce((s,x)=>s+x.score,0)/rated.length).toFixed(1):'—';
      $('mk-score').textContent='平均质量分 '+mean;
      modal('离线评测 · '+item.name,`<div class="op-hint">固定合成案例 · 平均质量分 ${mean} · 不调用模型或发送任务</div>
       <div class="table-wrap"><table><thead><tr><th>案例</th><th>质量分</th><th>事实覆盖</th><th>禁判命中</th></tr></thead>
        <tbody>${scores.map(x=>`<tr><td>${esc(x.case)}</td><td>${x.score??'—'}</td><td>${x.facts==null?'—':x.facts+'%'}</td><td>${x.forbidden}</td></tr>`).join('')}</tbody></table></div>`);
    }
  }
  async function submitForm(form,v){
    try{
      if(form.id==='mk-install'){
        const result=await send('install',{...copy(item),links:mapInputs()});
        location.hash='playbooks/edit/'+result.id;return;
      }
      if(form.id==='mk-review'){
        await send('review',{...copy(item),...v});closeModal();location.hash=v.vote==='published'?'market/team':'market/queue';return;
      }
      const b=data.books.find(x=>x.id===v.book_id);
      const out=await send('submit',{...v,book_version:b.version,id:editing?.id,base:editing?.version,consent:v.consent==='on'});
      closeModal();location.hash='market/detail/'+out.id+'/'+out.version;
    }catch(e){form.querySelector('.inline-error').textContent=e.message}
  }
  return {show,click,submit:submitForm,destroy(){canvas?.destroy();canvas=null;item=null;editing=null}};
}
