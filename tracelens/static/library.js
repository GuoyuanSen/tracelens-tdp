import {esc,stamp,badge,icon} from './ui.js';
const $=id=>document.getElementById(id);
const status={investigating:'调查中',monitoring:'持续观察',closed:'已归档'};
const methods={solo:'单次',collab:'协同',agent:'自主',book:'剧本'};
const columns={source:'来源',method:'调查方式',status:'状态',coverage:'覆盖',events:'证据',created:'创建时间',updated:'最后更新'};
const initial=()=>({keyword:'',status:'',coverage:'',method:'',days:0,sort:'updated',desc:true,size:20,columns:['method','status','coverage','events','updated']});
const options=(items,value)=>Object.entries(items).map(([k,label])=>`<option value="${esc(k)}" ${String(value)===k?'selected':''}>${esc(label)}</option>`).join('');
const sel=(key,label,items,value)=>`<select id="lib-${key}" aria-label="${label}">${options(items,value)}</select>`;
const btn=(k,label,cls='small',attr='')=>`<button type="button" data-action="lib-${k}" class="button ${cls}" ${attr}>${label}</button>`;
const submit=label=>`<div class="form-footer"><span class="inline-error" role="alert"></span><button class="button primary" type="submit">${label}</button></div></form>`;
const cell=(c,k)=>{
  if(k==='source')return esc(c.source.startsWith('demo:')?'合成演练':c.source);
  if(k==='status')return badge(status[c.status],c.status==='closed'?'green':c.status==='monitoring'?'blue':'orange');
  if(k==='coverage')return badge(c.partial?'待核实':'未见截断',c.partial?'orange':'outline');
  if(k==='method')return c.methods.map(m=>methods[m]).join(' / ');
  if(k==='events')return c.events;
  return stamp(c[k+'_at']);
};
export function createLibrary({api,state,modal,closeModal,toast,route}){
  let scope,filter=initial(),active='',page=1,rows=[],views=[],slice=[],selection=new Set(),readOnly=false;
  const send=(key,body)=>api('/api/workspace/'+key,{scope,...body});
  function render(){
    const f=filter;
    $('main').innerHTML=`<div class="page-heading"><div><h1>调查档案</h1><p class="subtitle">${esc(scope.startsWith('demo:')?'合成演练':scope.startsWith('local:')?'离线档案':scope)} · 个人工作区</p></div>
      <div class="actions">${btn('refresh',icon('refresh')+' 刷新')}${readOnly?'':'<button class="button primary" data-action="tl-launch">＋ 发起调查</button>'}</div></div>
      <section class="panel tl-library">
       <div class="toolbar tl-views">${sel('view','已保存视图',{'':'当前筛选',...Object.fromEntries(views.map(v=>[v.name,v.name]))},active)}
       ${btn('save','保存视图')}${active?btn('remove','删除视图','small ghost'):''}<span class="spacer"></span>
       ${btn('columns',icon('columns')+' 配置列')}</div>
       <div class="toolbar tl-library-filters"><input id="case-filter" type="search" maxlength="160" placeholder="查找 IP、域名或标题" aria-label="搜索档案" value="${esc(f.keyword)}">
       ${sel('status','调查状态',{'':'全部状态',...status},f.status)}
       ${sel('method','调查方式',{'':'全部方式',...methods},f.method)}
       ${sel('coverage','证据覆盖',{'':'全部覆盖',partial:'覆盖待核实',complete:'未见截断'},f.coverage)}
       ${sel('days','更新时间',{0:'全部时间',1:'最近 24 小时',7:'最近 7 天',30:'最近 30 天',90:'最近 90 天'},f.days)}
       ${btn('reset','重置','ghost small')}</div><div id="lib-grid"></div>
       </section>`;
    $('case-filter').oninput=e=>{f.keyword=e.target.value;reset()};
    for(const key of ['status','method','coverage','days'])$('lib-'+key).onchange=e=>{f[key]=key==='days'?+e.target.value:e.target.value;reset()};
    $('lib-view').onchange=e=>{
      active=e.target.value;
      filter={...(views.find(v=>v.name===active)?.settings||initial())};page=1;selection.clear();render();
    };
    draw();
  }
  function reset(){page=1;selection.clear();draw()}
  function draw(){
    const f=filter,term=f.keyword.trim().toLowerCase(),cut=Date.now()/1000-f.days*86400;
    const sorted=rows.filter(c=>(c.ip+' '+c.title).toLowerCase().includes(term)&&(!f.status||f.status===c.status)
      &&(!f.method||c.methods.includes(f.method))&&(!f.days||c.updated_at>=cut)
      &&(!f.coverage||c.partial===(f.coverage==='partial')));
    const key={updated:'updated_at',created:'created_at',object:'ip',events:'events'}[f.sort];
    sorted.sort((a,b)=>(key==='ip'?a.ip.localeCompare(b.ip,'zh-CN',{numeric:true}):a[key]-b[key])*(f.desc?-1:1));
    const pages=Math.max(1,Math.ceil(sorted.length/f.size));
    page=Math.min(page,pages);slice=sorted.slice((page-1)*f.size,page*f.size);
    const heading=(k,label)=>['object','events','created','updated'].includes(k)?
      `<button type="button" data-action="lib-sort" data-key="${k}" class="tl-sort">${label} ${f.sort===k?f.desc?'↓':'↑':'↕'}</button>`:label;
    const table=`<div class="table-wrap"><table><thead><tr><th><input type="checkbox" aria-label="选择本页" id="lib-all"></th><th>${heading('object','调查对象')}</th>
      ${f.columns.map(k=>`<th>${heading(k,columns[k])}</th>`).join('')}<th>操作</th></tr></thead>
      <tbody>${slice.map(c=>`<tr><td><input type="checkbox" data-pick="${c.id}" aria-label="选择 ${esc(c.ip)}" ${selection.has(c.id)?'checked':''}></td>
        <td><a href="#case/${c.id}/overview/${c.snapshot}" class="ip">${esc(c.ip)}</a><small class="block">TL-${c.id.slice(0,8)}</small></td>
        ${f.columns.map(k=>`<td>${cell(c,k)}</td>`).join('')}
        <td><div class="actions"><a href="#case/${c.id}/overview/${c.snapshot}">打开 ↗</a>
        ${c.collab_run?`<a href="#collab/${c.collab_run}">协同</a>`:''}
        ${c.agent_snapshot?`<a href="#case/${c.id}/agent/${c.agent_snapshot}">自主</a>`:''}
        ${c.book_run?`<a href="#playbooks/run/${c.book_run}">剧本</a>`:''}</div></td></tr>`).join('')}</tbody></table></div>`;
    $('lib-grid').innerHTML=`<div class="toolbar tl-batch"><small>共 ${sorted.length} 份档案</small><span class="spacer"></span><span id="lib-selected"></span>
      ${btn('csv','导出摘要 CSV')}${readOnly?'':btn('batch','批量改状态')}</div>
      ${sorted.length?table:'<div class="empty">暂无符合条件的档案。可调整筛选条件或发起调查。</div>'}
      <div class="pagination">${sel('size','每页条数',{10:'10 条 / 页',20:'20 条 / 页',50:'50 条 / 页'},f.size)}
        <small>第 ${page} / ${pages} 页</small><div class="actions">${btn('prev','上一页','small',page===1?'disabled':'')}${btn('next','下一页','small',page>=pages?'disabled':'')}</div></div>`;
    $('lib-size').onchange=e=>{filter.size=+e.target.value;reset()};
    function mark(){
      const n=slice.filter(c=>selection.has(c.id)).length;
      if($('lib-all')){$('lib-all').checked=n===slice.length;$('lib-all').indeterminate=n>0&&n<slice.length}
      $('lib-selected').textContent='已选 '+selection.size+' 份';
      document.querySelectorAll('[data-action="lib-batch"],[data-action="lib-csv"]').forEach(b=>b.disabled=!selection.size);
    }
    $('lib-grid').onchange=e=>{
      const t=e.target;
      if(t.id==='lib-all'){
        $('lib-grid').querySelectorAll('[data-pick]').forEach(x=>{x.checked=t.checked;t.checked?selection.add(x.dataset.pick):selection.delete(x.dataset.pick)});
      }
      if(t.dataset.pick)t.checked?selection.add(t.dataset.pick):selection.delete(t.dataset.pick);
      mark();
    };
    mark();
  }
  const chosen=()=>rows.filter(c=>selection.has(c.id));
  async function show(){
    const serial=state.routeVersion;
    const d=await api('/api/workspace/library');
    if(serial!==state.routeVersion)return;
    if(scope!==d.scope){page=1;filter=initial();active=''}
    rows=d.cases;scope=d.scope;views=d.views;readOnly=state.identity.roles.includes('auditor');
    selection.clear();render();
  }
  async function click(b){
    const k=b.dataset.action.slice(4);
    if(k==='refresh')return route();
    if(k==='reset'){filter=initial();active='';selection.clear();page=1;return render()}
    if(k==='prev'||k==='next'){page+=k==='prev'?-1:1;return draw()}
    if(k==='sort'){filter.desc=filter.sort===b.dataset.key?!filter.desc:false;filter.sort=b.dataset.key;page=1;return draw()}
    if(k==='columns')return modal('配置档案列',`<form id="lib-columns" class="pb-form"><div class="form-grid">${Object.entries(columns).map(([key,title])=>
      `<label class="check"><input type="checkbox" name="columns" value="${key}" ${filter.columns.includes(key)?'checked':''}>${title}</label>`).join('')}</div>${submit('应用配置')}`);
    if(k==='save')return modal('保存个人视图',`<form id="lib-save" class="pb-form"><label class="field">名称<input required name="name" maxlength="36" value="${esc(active)}"></label>
      <small>在当前平台保存关键词、条件、列配置与排序。其他成员不可见。</small>${submit('保存')}`);
    if(k==='remove'&&active&&confirm('删除这个筛选视图？调查档案不会被删除。')){
      views=(await send('delete-view',{name:active})).views;active='';render();return;
    }
    const selected=chosen();
    if(k==='batch'){
      if(selected.length>100)throw new Error('单次最多修改 100 份档案。');
      return modal('更新 '+selected.length+' 份档案',`<form class="pb-form" id="lib-batch"><label class="field">目标状态<select name="status" required><option value="">请选择</option>${options(status,'')}</select></label>
        <details><summary>核对所选对象</summary>${selected.map(c=>`<p>${esc(c.ip)} · ${c.id.slice(0,8)} · ${status[c.status]}</p>`).join('')}</details>
        <label class="check"><input type="checkbox" required name="confirm">仅更新当前工作区档案状态并保留记录，不执行设备处置。</label>${submit('确认更新')}`);
    }
    if(k==='csv'){
      const matrix=[['档案 ID','对象','状态','最后更新','证据数','覆盖'],...selected.map(c=>[c.id,c.ip,status[c.status],stamp(c.updated_at),c.events,c.partial?'待核实':'未发现截断'])];
      const encode=v=>'"'+(/^[=+@-]/.test(String(v))?"'":'')+String(v).replaceAll('"','""')+'"';
      const a=document.createElement('a');
      a.href=URL.createObjectURL(new Blob(['\uFEFF',matrix.map(r=>r.map(encode).join(',')).join('\r\n')],{type:'text/csv;charset=utf-8'}));
      a.download='TraceLens-cases.csv';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
      toast('已导出 '+selected.length+' 份档案摘要，请妥善保管。');
    }
  }
  async function save(form,v){
    try{
      if(form.id==='lib-save'){
        const name=v.name.trim();
        if(views.some(x=>x.name===name)&&!confirm('该视图已存在，确认覆盖？'))return;
        views=(await send('save-view',{name,settings:filter})).views;active=name;
      }else if(form.id==='lib-columns'){
        const keys=new FormData(form).getAll('columns');
        if(!keys.length)throw new Error('请至少选择一列。');
        filter.columns=keys;
      }else{
        const items=chosen().map(({id,status,snapshot,updated_at})=>({id,status,snapshot,updated_at}));
        const r=await send('status',{items,status:v.status,confirm:v.confirm==='on'});
        closeModal();await route();toast('已更新 '+r.count+' 份档案');return;
      }
      closeModal();render();
    }catch(e){form.querySelector('.inline-error').textContent=e.message}
  }
  return {show,click,submit:save};
}
