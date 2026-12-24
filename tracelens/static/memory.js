import {esc,stamp,badge,icon} from './ui.js';

const pages={overview:'知识总览',history:'历史案例',entity:'实体记忆',knowledge:'经验知识',review:'待审核'};
const verdicts={incident:'已确认安全事件',false_positive:'已确认误报',authorized:'授权行为',suspicious:'可疑行为',insufficient:'证据不足'};
const categories={investigation:'调查方法',business:'业务背景',response:'处置经验',detection:'检测规则'};
const labels={ioc:'IOC / 域名',rule:'检测规则',asset:'资产身份',behavior:'行为特征',peer:'通信对象',time:'时间接近'};
const kinds={initial:'首次调查',recheck:'后续复查',watch:'值守复查'};
const states={pending:'待审核',approved:'生效中',rejected:'已驳回',retired:'已停用',expired:'已过期',superseded:'研判已更新'};
const optionList=(list,selected)=>Object.entries(list).map(([k,v])=>`<option value="${k}" ${k===selected?'selected':''}>${v}</option>`).join('');
const jump=(item,label='打开案例')=>`<a href="#case/${esc(item.case_id)}/memory/${esc(item.snapshot_id)}">${label} ↗</a>`;
export const entityLink=target=>`<a class="ip" href="#memory/entity/${encodeURIComponent(target)}">${esc(target)}</a>`;
const button=(action,title,id='',cls='small')=>`<button type="button" class="button ${cls}" data-action="mem-${action}" data-id="${esc(id)}">${title}</button>`;
const empty=msg=>`<div class="empty"><h3>${msg}</h3></div>`;
const current=d=>d?.active ? badge(verdicts[d.verdict],d.verdict==='incident'?'red':d.verdict==='suspicious'?'orange':'blue'):
  badge(d?'研判已过期':'未研判','outline');
const showState=s=>badge(states[s],s==='approved'?'green':s==='pending'?'orange':'outline');
const line=(key,value)=>`<div><small>${key}</small><strong class="${typeof value==='string'?'mem-date':''}">${value}</strong></div>`;
const warnings=list=>list.length?`<div class="callout warning"><div>${list.map(t=>`<p>${esc(t)}</p>`).join('')}</div></div>`:'';

function score(item) {
  return `<div class="mem-score"><b>${item.score}<small> / 100</small></b>
    ${item.reasons.map(k=>badge(labels[k],'outline')).join('')}
    ${item.identity==='conflict'?badge('资产身份冲突','orange'):''}</div>`;
}
function overviewPage(data) {
  const peak=Math.max(1,...Object.values(data.counts));
  return `<section class="panel mem-numbers">
    ${line('调查档案',data.cases)}${line('证据快照',data.snapshots)}${line('关联实体',data.entities)}
    ${line('有效知识',data.approved)}${line('待审核',data.pending)}
    </section>
    <div class="mem-layout">
      <section class="panel"><div class="panel-header"><h2>当前有效研判</h2><small>按快照统计</small></div>
      <div class="panel-body mem-bars">${Object.entries(verdicts).map(([key,label])=>`<div>
        <span>${label}</span><progress value="${data.counts[key]||0}" max="${peak}" aria-label="${label}" class="${key}"></progress>
        <b>${data.counts[key]||0}</b></div>`).join('')}</div></section>
      <section class="panel"><div class="panel-header"><h2>高频关联实体</h2><small>涉及快照数</small></div>
        <div class="mem-targets">${data.targets.slice(0,6).map(t=>`<div>${entityLink(t.target)}<span>${t.hits}</span></div>`).join('')||
        empty('完成调查后会自动建立索引')}</div></section>
    </div>
    <section class="panel"><div class="panel-header"><h2>近期生效的经验</h2><a href="#memory/knowledge">全部知识 →</a></div>
      ${data.recent.map(entryCard).join('')||empty('从一份带证据的人工研判创建知识，审核后在这里查看')}</section>`;
}

function historyPage(result,filter,first) {
  return `<section class="panel">
    <form class="toolbar" id="mem-search"><input name="q" type="search" aria-label="查询历史案例" maxlength="180" placeholder="IP、域名、规则或研判依据" value="${esc(filter.q)}">
    <select name="verdict" aria-label="研判结论"><option value="">全部结论</option>${optionList(verdicts,filter.verdict)}</select>
    <select name="kind" aria-label="调查类型"><option value="">全部类型</option>${optionList(kinds,filter.kind)}</select>
    <button class="button small" type="submit">检索</button><span class="spacer"></span><small>${result.total} 份快照</small></form>
    ${first?`<div class="mem-hint">已选 ${esc(first.target)} · ${stamp(first.time)}，请再选一份快照。${button('unpick','取消选择')}</div>`:''}
    <div class="mem-rows">${result.items.map(item=>`<article>
      <div><strong>${entityLink(item.target)}</strong><small>${kinds[item.kind]} · ${stamp(item.time)}</small></div>
      <div>${current(item.decision)}<small>${item.events} 条证据 · ${item.partial?'覆盖不足':'本次未见截断'}</small></div>
      <div class="mem-name">${esc(item.names.join('、')||'无命中记录')}</div>
      <div class="actions">${jump(item)}${button('pick',first?.snapshot_id===item.snapshot_id?'已选择':first?'与所选对比':'对比',item.snapshot_id)}</div>
    </article>`).join('')||empty('没有匹配的案例')}</div>
    <div class="pagination"><span>第 ${result.page} 页</span><div class="actions">
    ${result.page>1?button('page','上一页',result.page-1):''}${result.total>result.page*25?button('page','下一页',result.page+1):''}</div></div>
  </section>`;
}

function profilePage(data,overview) {
  const header=`<form class="toolbar panel" id="mem-entity"><input type="search" name="target" maxlength="512" aria-label="实体" placeholder="IP、域名或完整 IOC" value="${esc(data?.target||'')}" required>
    <button class="button small" type="submit">查看画像</button><span class="spacer"></span><small>按当前平台精确匹配</small></form>`;
  if(!data) return header+`<section class="panel panel-body"><h2>从已关联的对象开始</h2><div class="mem-links">${overview.targets.map(t=>entityLink(t.target)).join('')||'暂无已索引实体'}</div></section>`;
  if(!data.total)return header+empty('未找到该实体的历史记录');
  return header+`<section class="panel mem-numbers">
    ${line('涉及档案',data.cases)}${line('相关快照',data.total)}${line('关联对象',data.related_count)}
    ${line('首次出现',stamp(data.first))}${line('最近出现',stamp(data.last))}
    </section>
    ${warnings(data.identities.length>1?['同一地址对应多个资产标识。请按标识和时间区分，切勿合并认定为同一台设备。']:
      ['地址和指标仅用于关联。缺少稳定资产标识时，需另行确认主机身份。'])}
    <div class="mem-layout">
      <section class="panel"><div class="panel-header"><h2>历史活动</h2><small>最近 100 份快照</small></div>
        ${data.timeline.map(t=>`<article class="mem-row"><div class="actions"><strong class="ip">${esc(t.target)}</strong>${current(t.decision)}${jump(t)}</div>
          <p>${stamp(t.time)} · ${kinds[t.kind]} · ${t.refs.length} 条关联证据</p>
          <small>${esc(t.asset.join('、')||'未确认资产身份')}</small></article>`).join('')}
      </section>
      <aside class="stack"><section class="panel panel-body"><h2>直接关联对象</h2><div class="mem-links">${data.related.map(entityLink).join('')||'暂无关联'}</div></section>
        <section class="panel"><div class="panel-header"><h2>相关知识</h2></div>${data.knowledge.map(entryCard).join('')||empty('暂无生效经验')}</section>
      </aside>
    </div>`;
}

function entryCard(item) {
  return `<article class="mem-row">
    <div class="actions"><h3>${esc(item.title)}</h3>${showState(item.state)}${badge(categories[item.category])}
      ${item.origin==='ai'?badge('AI 提取','blue'):''}</div>
    <p class="mem-copy">${esc(item.content)}</p>
    <p>适用范围 · ${esc(item.scope)}</p>
    <small>${item.tags?esc(item.tags)+' · ':''}${esc(item.author)} · 修订 ${item.revision} · 到期 ${stamp(item.expires)}</small>
    <div class="actions">${jump(item,'核对来源')}${item.state==='pending'?button('detail','审核',item.id,'primary small'):button('detail','查看详情',item.id)}</div>
  </article>`;
}

function entriesPage(items,filter,pending) {
  return `<section class="panel"><form class="toolbar" id="mem-entries">
    <input type="search" name="q" placeholder="标题、内容、对象、范围或标签" aria-label="检索知识" value="${esc(filter.q)}">
    <select name="category" aria-label="分类"><option value="">全部分类</option>${optionList(categories,filter.category)}</select>
    ${pending?'':`<select name="state" aria-label="知识状态"><option value="">全部状态</option>${optionList(states,filter.state)}</select>`}
    <button class="button small" type="submit">检索</button><span class="spacer"></span><small>${items.length} 条</small></form>
    ${pending?'':'<div class="mem-hint">从有证据的研判中提取经验，审核通过后生效。<a href="#memory/history">选择来源案例 →</a></div>'}
    ${items.map(entryCard).join('')||empty(pending?'暂无待审核知识':'暂无匹配条目，可从历史案例中提取经验')}</section>`;
}

function entryDetail(item) {
  const canEdit=['pending','approved','rejected'].includes(item.state);
  return `<div class="mem-dialog">
    <div class="actions">${showState(item.state)}${badge(categories[item.category])}${badge(verdicts[item.verdict],'blue')}</div>
    <p class="mem-copy">${esc(item.content)}</p>
    <p>适用范围 · ${esc(item.scope)}</p>
    <p>对象 · <span class="ip">${esc(item.target)}</span>　${jump(item,'查看研判')}</p>
    ${item.shared_summary?`<p>MCP 发布摘要 · ${esc(item.shared_summary)}</p>${item.state==='pending'?'<label class="check"><input id="mem-share" type="checkbox">确认允许有完整地址权限的客户端读取以上摘要</label>':''}`:''}
    <p>证据 · ${esc(item.refs.join('、'))}</p><p>标签 · ${esc(item.tags||'无')}</p>
    <small>创建人 ${esc(item.author)} · 审核人 ${esc(item.reviewer||'待审核')} · 有效至 ${stamp(item.expires)}</small>
    ${item.state==='pending'?'<div class="callout warning">请核对来源、证据和适用范围。通过后可作为其他调查的参考，不能据此跳过新告警。</div>':''}
    <div class="actions">${item.state==='pending'?button('approved','审核通过',item.id,'primary')+button('rejected','驳回',item.id):''}
    ${canEdit?button('edit','编辑后重新送审',item.id):''}${item.state==='approved'?button('retired','停用',item.id,'stop'):''}</div>
    <div role="alert" class="inline-error"></div>
  </div>`;
}

function compareView(data) {
  const side=t=>`<div><strong class="ip">${esc(t.target)}</strong><p>${stamp(t.time)} · ${t.events} 条证据</p>${current(t.decision)} ${jump(t)}</div>`;
  return `<div class="mem-dialog">
    <div class="form-grid">${side(data.left)}${side(data.right)}</div>${score(data)}
    <small>以下变化从第一份快照对照第二份快照。相关度只表示历史相似性。</small>
    ${warnings(data.left.partial||data.right.partial?['快照覆盖不足，未再观察到不代表风险已经消除。']:[])}
    ${Object.entries(data.diff).map(([key,d])=>`<div class="mem-diff"><strong>${labels[key]}</strong>
      <p>共同 · ${esc(d.common.join('、')||'无')}</p><p>新增 · ${esc(d.added.join('、')||'无')}</p>
      <p>未再观察到 · ${esc(d.removed.join('、')||'无')}</p></div>`).join('')}
  </div>`;
}

function decisionForm(snap,previous) {
  return `<form class="mem-dialog" id="mem-decision">
    <div class="form-grid"><label class="field">研判结论<select required name="verdict"><option value="">请选择结论</option>${optionList(verdicts,previous?.verdict)}</select></label>
      <label class="field">有效天数<input type="number" min="1" max="365" name="days" value="30" required></label></div>
    <label class="field">适用范围<input name="scope" maxlength="240" required value="${esc(previous?.scope)}" placeholder="资产、业务、授权时段和条件"></label>
    <label class="field">判断依据<textarea required name="reason" maxlength="1500" placeholder="说明核实结果、反证和仍缺少的证据">${esc(previous?.reason)}</textarea></label>
    <fieldset><legend>引用当前快照证据</legend><div class="mem-evidence">${snap.analysis.evidence.map(e=>`<label class="check">
      <input type="checkbox" name="ref" value="${e.ref}" ${previous?.refs.includes(e.ref)?'checked':''}>
      <span><b>${e.ref}</b> ${esc(e.name)} · ${stamp(e.time)}<small>${esc(e.src_ip)} → ${esc(e.dest_ip)}</small></span></label>`).join('')||'没有可用证据，仅可选择证据不足。'}</div></fieldset>
    <label class="check"><input type="checkbox" required name="confirm">已复核本次判断。保存会替代旧结论并使依赖它的知识失效。</label>
    <p class="inline-error" role="alert"></p><button class="button primary" type="submit">确认研判</button>
  </form>`;
}

function editEntry(item) {
  return `<form class="mem-dialog" id="mem-save">
    <label class="field">知识标题<input name="title" maxlength="120" required value="${esc(item.title)}"></label>
    <div class="form-grid"><label class="field">分类<select name="category">${optionList(categories,item.category)}</select></label>
    <label class="field">有效天数<input name="days" required type="number" min="1" max="365" value="30"></label></div>
    <label class="field">适用范围<input name="scope" maxlength="240" required value="${esc(item.scope)}"></label>
    <label class="field">经验与建议<textarea name="content" maxlength="1500" required>${esc(item.content)}</textarea></label>
    <label class="field">标签<input name="tags" maxlength="160" placeholder="例如 远控、运维" value="${esc(item.tags)}"></label>
    <label class="field">MCP 发布摘要（可选）<input name="shared_summary" maxlength="320" placeholder="仅填写允许外部客户端读取的内容，勿包含密钥" value="${esc(item.shared_summary)}"></label>
    <small>来源证据 ${esc(item.refs.join('、'))} · 有效期不超过来源研判。编辑后需重新审核。</small>
    <p class="inline-error" role="alert"></p><button class="button primary" type="submit">提交审核</button>
  </form>`;
}

function caseMemory(snap,context) {
  const d=context.decision;
  return `${warnings(context.warnings)}
    <div class="mem-layout"><div class="stack">
    <section class="panel"><div class="panel-header"><h2>本次人工研判</h2>${current(d)}</div>
    <div class="panel-body">
      ${d?`<p class="mem-copy">${esc(d.reason)}</p><p>范围 · ${esc(d.scope)}</p>
        <p class="subtitle">${esc(d.actor)} · ${stamp(d.created)} 确认 · 有效至 ${stamp(d.expires)}</p>
        <div class="refs">${d.refs.map(r=>`<button class="ref" data-action="evidence" data-ref="${r}">${r} ↗</button>`).join('')}</div>`:
      '<p class="subtitle">请选择当前快照的证据并记录判断。调查状态与研判结论分别保存。</p>'}
      <div class="actions">${button('decide',d?'重新研判':'确认研判结果','','primary')}
      ${d?.active&&d.refs.length?button('draft','提取经验')+(snap.ai?.structure_valid&&!snap.ai.legacy?button('ai','从已保存的 AI 判断提取'):''):''}</div>
      ${context.decisions.length>1?`<details><summary>历次研判 · ${context.decisions.length}</summary>
        ${context.decisions.map(r=>`<p>${stamp(r.created)} · ${verdicts[r.verdict]} · ${esc(r.actor)}<br>${esc(r.reason)} · ${esc(r.refs.join('、'))}</p>`).join('')}</details>`:''}
    </div></section>
    ${context.signals.length?`<section class="panel"><div class="panel-header"><h2>历史确认事件线索</h2></div>
      ${context.signals.map(s=>`<div class="mem-row"><div class="actions">${badge(s.possible_repeat?'可能再现 · 待核实':'同类记录','orange')} ${jump(s,'核查来源')}</div>
        <p>本次证据 ${esc(s.refs.slice(0,8).join('、'))} · 历史引用 ${esc(s.prior_refs.slice(0,8).join('、'))}</p></div>`).join('')}</section>`:''}
    <section class="panel"><div class="panel-header"><h2>相似历史案例</h2><small>相关度不代表失陷概率</small></div>
      ${context.similar.map(t=>`<article class="mem-row">
        <div class="actions">${entityLink(t.target)}${current(t.decision)}<small>${stamp(t.time)}</small></div>
        ${score(t)}
        ${t.decision?`<p>范围 · ${esc(t.decision.scope)}</p>`:''}
        <div class="actions">${jump(t)}${button('compare','与当前快照对比',t.snapshot_id)}</div></article>`).join('')||empty('暂无匹配的历史证据')}</section>
    </div><aside class="stack">
      <section class="panel panel-body"><h2>实体画像</h2><div class="mem-links">${entityLink(snap.analysis.ip)}
        ${snap.analysis.related_targets.slice(0,8).map(t=>entityLink(t.target)).join('')}</div>
        <p class="subtitle">按当前平台精确查找。IP 一致不代表资产身份一致。</p></section>
      <section class="panel"><div class="panel-header"><h2>匹配的有效经验</h2><a href="#memory/knowledge">知识库 →</a></div>
        ${context.knowledge.map(entryCard).join('')||empty('暂无匹配且通过审核的经验')}</section>
      <section class="panel panel-body"><h3>相关度计算</h3><p class="subtitle">IOC 30 · 规则 20 · 资产身份 20 · 行为 15 · 通信对象 10 · 7 天内 5。只有时间相近不会入选。</p></section>
    </aside></div>`;
}

export function createMemoryUI({api,state,modal,closeModal,toast,setConfig,currentSnapshot,route}) {
  const req=(name,body={})=>api('/api/memory/'+name,body);
  const currentKey=()=>({case_id:state.case.id,snapshot_id:currentSnapshot().id});
  let seq=0,tab='overview',filter={},first,history=[],entries=[],ctx,draft;
  const $=selector=>document.querySelector(selector);

  async function show(page,key) {
    const ticket=++seq;
    const version=state.routeVersion;
    const next=Object.hasOwn(pages,page)?page:'overview';
    if(next!==tab){filter={};first=null;}
    tab=next;
    const stats=await req('overview');
    if(ticket!==seq||version!==state.routeVersion) return;
    const demo=stats.source.startsWith('demo:');
    let panel='';
    entries=stats.recent;
    if(tab==='overview')panel=overviewPage(stats);
    if(tab==='history'){
      const result=await req('history',filter);
      history=result.items;
      panel=historyPage(result,filter,first);
    }
    if(tab==='entity'){
      const profile=key?await req('entity',{target:decodeURIComponent(key)}):null;
      entries=profile?.knowledge||[];
      panel=profilePage(profile,stats);
    }
    if(tab==='knowledge'||tab==='review'){
      const query=tab==='review'?{...filter,state:'pending'}:{state:'approved',...filter};
      entries=(await req('entries',query)).items;
      panel=entriesPage(entries,query,tab==='review');
    }
    if(ticket!==seq||version!==state.routeVersion) return;
    $('#main').innerHTML=`<div class="page-heading">
      <div><h1>调查知识库</h1><p class="subtitle">${esc(demo?'合成演练':stats.source||'未配置数据源')} · 仅当前工作区可见。历史结论不会自动放行新告警。</p></div>
      <div class="actions">${(demo||!stats.source)?button('example','载入演练案例'):''}
      <a class="button primary" href="#cases">${icon('cases')} 从档案研判</a></div></div>
      <div class="tabs mem-tabs">${Object.entries(pages).map(([id,label])=>`<a class="tab ${tab===id?'active':''}" href="#memory/${id}">${label} ${id==='review'?badge(stats.pending,'orange'):''}</a>`).join('')}</div>
      <div class="mem-content">${panel}</div>`;
    const active=$('.mem-tabs .active');
    active.parentElement.scrollLeft=active.offsetLeft-32;
  }

  async function loadCase(host) {
    ctx=null;
    const snapshot=currentSnapshot();
    const version=state.routeVersion;
    try {
      const result=await req('context',currentKey());
      if(!host.isConnected || version!==state.routeVersion || snapshot!==currentSnapshot()) return;
      ctx=result;
      entries=ctx.knowledge;
      const n=ctx.signals.filter(t=>t.possible_repeat).length;
      if(state.tab==='memory') host.innerHTML=caseMemory(snapshot,ctx);
      else host.innerHTML=`<div class="panel mem-banner">
        ${icon('memory')} ${current(ctx.decision)}
        <span>${ctx.similar.length} 个相似快照 · ${ctx.knowledge.length} 条有效经验</span>
        ${n?badge(n+' 条历史事件线索','orange'):''}
        ${ctx.warnings.length?badge('需核查历史差异','orange'):''}
        <a href="#case/${state.case.id}/memory/${snapshot.id}">历史与研判 →</a>
        </div>`;
    } catch(e) {
      if(host.isConnected) host.innerHTML=`<p class="callout warning">${esc(e.message)}</p>`;
    }
  }
  function reload(){return show(tab,location.hash.split('/')[2]);}
  async function compare(left,right) {
    const diff=await req('compare',{left,right});
    modal('历史案例对比',compareView(diff));
  }
  async function click(btn) {
    const {id}=btn.dataset,cmd=btn.dataset.action.slice(4);
    const item=entries.find(e=>e.id===id);
    if(cmd==='example') {
      if(!confirm('将建立四份合成演练档案，包含两次模拟研判、一条已审演练经验和一条待审核知识。是否继续？'))return;
      if(state.config.mode!=='demo')setConfig(await api('/api/mode',{mode:'demo'}));
      await req('example');
      return reload();
    }
    if(cmd==='page'){filter.page=Number(id);return reload();}
    if(cmd==='unpick'){first=null;return reload();}
    if(cmd==='pick'){
      if(!first){first=history.find(t=>t.snapshot_id===id);return reload();}
      if(first.snapshot_id!==id)await compare(first.snapshot_id,id);
      first=null;
      return reload();
    }
    if(cmd==='compare')return compare(id,currentSnapshot().id);
    if(cmd==='decide')return modal('确认研判结果',decisionForm(currentSnapshot(),ctx.decision));
    if(cmd==='draft'||cmd==='ai') {
      draft=await req('draft',{...currentKey(),ai:cmd==='ai'});
      return modal(cmd==='ai'?'从 AI 判断提取 · 待人工复核':'新建经验知识',editEntry(draft));
    }
    if(!item)throw new Error('知识已变化，请刷新。');
    if(cmd==='detail')return modal(item.title,entryDetail(item));
    if(cmd==='edit'){draft=item;return modal('编辑经验知识',editEntry(item));}
    if(['approved','rejected','retired'].includes(cmd)){
      if(!confirm('确认将此条知识标记为“'+states[cmd]+'”？'))return;
      try{
        await req('review',{id,revision:item.revision,action:cmd,confirm:true,share_confirm:$('#mem-share')?.checked});
        closeModal();
        await route();
        toast('知识状态已更新');
      }catch(e){$('#dialog .inline-error').textContent=e.message;}
    }
  }
  async function submit(form,v) {
    if(form.id==='mem-entity'){
      const hash='#memory/entity/'+encodeURIComponent(v.target.trim());
      if(hash===location.hash)return reload();
      location.hash=hash;
      return;
    }
    if(form.id==='mem-search'||form.id==='mem-entries'){filter={...v,page:1};return reload();}
    try{
      if(form.id==='mem-decision') {
        await req('decision',{...currentKey(),...v,confirm:v.confirm==='on',days:Number(v.days),
          refs:new FormData(form).getAll('ref'),previous_id:ctx.decision?.id});
        closeModal();
        await route();
        toast('已保存研判，证据快照保持不变。');
      } else if(form.id==='mem-save'){
        await req('save',{...draft,...v,days:Number(v.days)});
        closeModal();
        filter={};
        if(location.hash==='#memory/review')await reload();
        else location.hash='memory/review';
      }
    }catch(e){form.querySelector('.inline-error').textContent=e.message;}
  }
  return {show,loadCase,click,submit};
}
