import {icon,esc,badge,stamp} from './ui.js';

const risk={malicious:'恶意标记',suspicious:'可疑线索',unknown:'暂无定论',clean:'正常标记',conflict:'情报冲突'};
const tones={malicious:'red',suspicious:'orange',clean:'green',unknown:'outline',conflict:'orange'};
const priority={normal:'常规',review:'需复核',high:'优先核查'};
const gateway=p=>['onedns','onesec','edr'].includes(p?.id);
const provider=p=>['threatbook','virustotal','abuseipdb','enterprise'].includes(p?.id);
const accepts=(p,r)=>provider(p)&&r.cloud_eligible&&(p.id!=='abuseipdb'||r.indicator_type==='ip');
const stats=r=>r.connector==='virustotal'&&r.native?
  `恶意 ${r.native.malicious} · 可疑 ${r.native.suspicious} · 无害 ${r.native.harmless} · 未检出 ${r.native.undetected}`:
  r.connector==='abuseipdb'&&r.native?`滥用评分 ${r.native.abuse_score}/100 · 30 天 ${r.native.reports} 次举报`:r.tags.join(' · ')||'—';
const actionNames={observations:'网关证据',security:'安全态势 / 测试',hosts:'告警主机',logs:'日志调查',reputation:'指标查询'};
const verdicts={incident:'已确认事件',false_positive:'已确认误报',authorized:'授权行为',suspicious:'可疑行为',insufficient:'证据不足'};
const tag=v=>badge(risk[v],tones[v]);
const link=v=>`<a class="ip" href="#intel/${encodeURIComponent(v)}">${esc(v)}</a>`;
const btn=(name,text,id='',cls='small')=>`<button class="button ${cls}" type="button" data-action="ti-${name}" data-id="${esc(id)}">${text}</button>`;
const scopeName=v=>v.startsWith('demo:')?'合成演练':v.startsWith('local:')?'本机离线库':v;
const sample='indicator,source,origin,verdict,confidence,tags\nc2-demo.example.com,内部订阅,lab,malicious,91,异常外连\nc2-demo.example.com,业务清单,business,clean,80,待核实范围';

function sourceCard(p,config) {
  const cloud=provider(p), feed=gateway(p), local=p.id==='local';
  const restricted=!p.permitted;
  const active=p.enabled&&p.ready&&!restricted;
  const health=!p.last?'尚未请求':p.last.status==='ok'?'请求成功':p.last.status==='pending'?'请求中':'最近请求失败';
  return `<article class="panel ti-card">
    <div class="ti-head">
      <span class="scenario-icon">${icon(local?'cases':cloud?'globe':'monitor')}</span>
      <div><h2>${esc(p.name)} ${p.selected?badge('当前实例','green'):''}</h2>
        <small>${esc(local?'CSV / JSON · 按当前平台隔离':feed?(p.destination||'可离线导入 · 未绑定网关'):cloud?(p.destination||'需绑定企业网关'):p.url||'尚未设置地址')}</small></div>
      ${badge(restricted?(feed?'仅离线导入':'未开放'):!p.enabled?'已停用':!p.ready?'待配置':'已启用',active?'green':'outline')}
    </div>
    <div class="ti-spec">
      <div><small>优先级</small><b>${p.prefs.priority}</b></div>
      ${local?`<div><small>当前指标</small><b>${config.local_indicators}</b></div><div><small>情报记录</small><b>${config.local_records}</b></div>`:`
      <div><small>今日请求 / 上限</small><b>${p.used} / ${p.prefs.quota}</b></div>
      <div><small>最近耗时</small><b>${p.last?.ms==null?'—':p.last.ms+' ms'}</b></div>`}
    </div>
    <div class="ti-actions"><small>${local?'离线匹配':esc(health)}</small>
      ${p.kind==='tdp'&&!p.selected&&active?btn('select','切换至此实例',p.id,'small primary'):''}
      ${p.id==='primary'&&!p.selected?btn('select','切回默认实例',p.id):''}
      ${p.kind==='tdp'&&active&&!config.offline&&!config.scope.startsWith('demo:')?btn('test','测试连接',p.id):''}
      ${p.id==='primary'&&p.selected?'<a class="button small" href="#settings">连接凭据</a>':''}
      ${feed?`<a href="#fusion/import/${p.id}" class="button small">导入日志</a>`:''}
      ${cloud&&active?'<a href="#intel" class="button small">查询与验证</a>':''}
      ${local&&active?btn('import','导入情报'):''}
      ${restricted?'':btn('edit','管理',p.id)}
    </div>
  </article>`;
}

function sourcePage(data,dashboard) {
  const ready=data.items.filter(x=>x.enabled&&x.ready).length;
  const scope=scopeName(data.scope);
  return `<div class="page-heading"><div><h1>数据源中心</h1><p class="subtitle">当前范围 · ${esc(scope)}　${ready} 个数据源可用</p></div>
    <div class="actions">${btn('offline',data.offline?'退出离线模式':'进入离线模式','','')}<a class="button" href="#intel">${icon('intel')} 情报中心</a>${btn('add','＋ 添加 TDP 实例','','primary')}</div></div>
    ${data.offline?'<div class="callout warning">离线模式已启用。暂停真实 TDP、云情报、模型和外部通知请求，仍可查阅本地记录。</div>':''}
    ${data.scope.startsWith('demo:')?'<div class="callout warning">演练中禁用真实查询。配置完成后请退出演练，再测试已授权的数据源。</div>':''}
    <div class="ti-cards">${data.items.map(p=>sourceCard(p,{...data,...dashboard})).join('')}</div>
    <section class="panel"><div class="panel-header"><h2>最近请求</h2><small>仅记录操作、结果与耗时 · UTC+8 统计</small></div>
      ${data.logs.length?`<div class="table-wrap"><table><thead><tr><th>数据源</th><th>操作</th><th>时间</th><th>耗时</th><th>状态</th></tr></thead>
      <tbody>${data.logs.map(r=>`<tr><td>${esc(data.items.find(x=>x.id===r.id)?.name||'—')}</td><td>${actionNames[r.action]||'查询'}</td>
        <td>${stamp(r.at)}</td><td>${r.ms==null?'—':r.ms+' ms'}</td>
        <td>${r.status==='ok'?badge('成功','green'):r.status==='pending'?badge('执行中','blue'):badge('失败','red')}</td></tr>`).join('')}</tbody></table></div>`:
        '<div class="empty"><h3>尚无外部请求</h3><p>本地情报匹配和离线演练不会消耗外部额度。</p></div>'}
    </section>`;
}

function settingsForm(item,sources) {
  const prefs=item?.prefs||{priority:50,timeout:15,retries:0,quota:500,ttl:3600};
  const local=item?.id==='local',cloud=provider(item)||gateway(item);
  const extra=!local&&!cloud&&item?.id!=='primary';
  const number=(key,name,lo,hi)=>`<label class="field">${name}<input required type="number" name="${key}" value="${prefs[key]}" min="${lo}" max="${hi}"></label>`;
  return `<form id="ti-source" class="ti-form" data-id="${item?.id||''}">
    <label class="field">显示名称<input name="name" required maxlength="60" value="${esc(item?.name)}"></label>
    ${extra?`<label class="field">TDP HTTPS 根地址
      ${sources.managed&&!item?`<select required name="url"><option value="">选择管理员开放的地址</option>${sources.allowed.map(v=>`<option>${esc(v)}</option>`).join('')}</select>`:
      `<input type="url" name="url" required value="${esc(item?.url)}" ${item?'readonly':''} placeholder="https://tdp.example.com">`}
      </label><div class="form-grid">${['tdp_key','tdp_secret'].map((k,i)=>`<label class="field">${i?'Secret':'API Key'}
        <input type="password" name="${k}" autocomplete="new-password" ${item?'placeholder="留空保留原值"':'required'}></label>`).join('')}</div>`:''}
    ${cloud?`<label class="field">${esc(item.name)} API Key<input type="password" name="apikey" autocomplete="new-password"
      placeholder="${item.ready?'留空保留原值':'填写自己的 API Key'}"></label>
      <small>接收方 · ${esc(item.destination)}。保存后不回显密钥。${gateway(item)?'仅在手动确认后读取日志。':'仅查询已有报告，不上传文件。'}${item.id==='virustotal'?'请确认授权范围。Public API 不可用于商业产品或服务。':''}</small>
      ${item.ready?'<label class="check"><input type="checkbox" name="clear">清除密钥并停用</label>':''}`:''}
    <div class="form-grid">${number('priority','优先级（1–100）',1,100)}
      ${!local?number('timeout','超时秒数（2–30）',2,30)+number('quota','每日请求上限（1–100000）',1,100000)+number('retries','临时故障重试次数（0 或 1）',0,1):''}
      ${provider(item)?number('ttl','缓存有效秒数（60–86400）',60,86400):''}
    </div>
    <label class="check"><input type="checkbox" name="enabled" ${!item||item.enabled||!item.ready?'checked':''}>启用此数据源</label>
    <div class="ti-hint">优先级控制查询和展示顺序。停用来源后，已有记录仅供回看，不计入融合。${extra?'切换实例后，其他平台的值守任务会等待切回。':''}</div>
    <p class="inline-error" role="alert"></p>
    <div class="actions"><button class="button primary" type="submit">保存数据源</button>${buttonClose()}</div></form>`;
}
const buttonClose=()=>'<button class="button" type="button" data-action="close">取消</button>';

function importForm(scope) {
  return `<form id="ti-import" class="ti-form">
    <div class="ti-hint">导入范围 · ${esc(scopeName(scope))}<br>UTF-8，最多 1000 条、512 KiB。请保留原始来源 origin 以识别转载。</div>
    <div class="form-grid"><label class="field">选择文件<input id="ti-file" type="file" accept=".csv,.json"></label>
      <label class="field">格式<select name="format"><option value="csv">CSV</option><option value="json">JSON 数组</option></select></label></div>
    <label class="field">文件内容或粘贴数据<textarea name="text" required placeholder="indicator,source,verdict,confidence"></textarea></label>
    <div>${btn('sample','填入合成示例')}</div>
    <div id="ti-preview"></div><p class="inline-error" role="alert"></p>
    <div class="actions"><button type="submit" class="button primary">校验并预览</button>${buttonClose()}</div></form>`;
}

function lookupPage(data,dashboard,result) {
  const demo=data.scope.startsWith('demo:');
  const local=data.items.find(x=>x.id==='local');
  return `<div class="page-heading"><div><h1>威胁情报中心</h1>
    <p class="subtitle">当前范围 · ${esc(scopeName(data.scope))}　默认仅查询本地情报、已保存的缓存和历史证据。</p></div>
    <div class="actions"><a href="#exchange" class="button">情报交换</a><a href="#sources" class="button">${icon('sources')} 数据源中心</a>${local.enabled?btn('import','导入情报'):''}</div></div>
    <form class="ti-search panel" id="ti-search">${icon('search')}
      <input placeholder="输入 IP、完整域名或文件哈希" aria-label="查询指标" maxlength="254" required name="indicator" value="${esc(result?.indicator)}">
      <button type="submit" class="button primary">本地查询</button></form>
    ${!result&&(demo||data.scope.startsWith('local:'))?`<div class="callout ti-exercise"><p><strong>离线演练</strong>　对比远控域名的恶意标记与授权记录，查看同源转载和过期情报。</p>
      ${btn('demo',demo?'载入情报案例 →':'进入情报演练 →')}</div>`:''}
    ${result?details(result,data):''}
    <section class="panel ti-recent"><div class="panel-header"><h2>情报库 · 最近更新</h2><small>${dashboard.indicators} 个指标 · ${dashboard.records} 条记录</small></div>
      ${dashboard.recent.length?dashboard.recent.map(r=>`<div class="ti-recent-row">${link(r.indicator)}${badge(r.indicator_type.toUpperCase())}
        ${tag(r.verdict)}<small>${r.sources} 个有效来源</small></div>`).join(''):'<div class="empty"><h3>尚无情报记录</h3><p>导入本地情报，或输入一个指标查看当前平台已有的证据。</p></div>'}
    </section>`;
}

function recordTable(rows,result) {
  if(!rows.length)return '<div class="empty"><h3>没有可用的来源记录</h3><p>暂无结果不能证明指标安全。</p></div>';
  const active=new Set(result.active.map(r=>r.seq));
  return `<div class="table-wrap"><table><thead><tr><th>来源 / 原始来源</th><th>判定</th><th>可信度</th><th>原始统计 / 标签与引用</th><th>有效至</th></tr></thead>
    <tbody>${rows.map(r=>`<tr><td><strong>${esc(r.source)}</strong><small class="cell-secondary">${esc(r.origin)} · #${r.seq}</small></td>
      <td>${tag(r.verdict)}<small class="cell-secondary">${r.superseded?'版本或有效期已变化':!r.enabled?'已停用':active.has(r.seq)?'已计入':r.expires_at<=result.as_of?'已过期':'同源旧版'}</small></td>
      <td>${r.confidence??'未提供'}</td><td>${esc(stats(r))}<small class="cell-secondary">${esc(r.evidence_refs.join(' · '))}</small></td>
      <td>${stamp(r.expires_at)}<small class="cell-secondary">${r.connector==='threatbook'?'查询':'最近发现'} ${stamp(r.last_seen)}</small></td></tr>`).join('')}</tbody>
  </table></div>`;
}

function details(r,data) {
  const queryable=['ip','domain'].includes(r.indicator_type);
  const demo=data.scope.startsWith('demo:');
  const count=r.counts;
  const extra=data.items.filter(x=>x.enabled&&x.ready&&(x.kind==='tdp'&&queryable||accepts(x,r)));
  const metric=(k,n)=>`<div><small>${k}</small><strong>${n}</strong></div>`;
  return `<section class="panel ti-profile">
    <div class="ti-head"><span class="ti-signal ${tones[r.verdict]}">${icon('intel')}</span>
      <div><div class="actions">${badge(r.indicator_type.toUpperCase())}${tag(r.verdict)}${badge(priority[r.priority],r.priority==='high'?'orange':'outline')}</div>
      <h2 class="ip">${esc(r.indicator)}</h2></div>
      <div class="actions">
        <a class="button" href="#graph/${encodeURIComponent(r.indicator)}">关系图谱</a>
        <a class="button" href="#fusion/${encodeURIComponent(r.indicator)}">统一时间线</a>
        ${queryable&&!r.scope.startsWith('local:')?`<button class="button" data-action="agent-host" data-ip="${esc(r.indicator)}">${icon('agent')} 自主调查</button>
          ${btn('watch','加入值守')}`:''}
        ${!demo&&!data.offline&&extra.length?btn('remote','选择来源查询 →','','primary'):''}
      </div></div>
    <div class="ti-metrics">${metric('有效来源',r.active.length)}${metric('恶意 / 可疑',count.malicious+count.suspicious)}
      ${metric('同源归并',r.duplicates)}${metric('过期来源',r.expired)}${metric('关联档案',r.relations.cases)}</div>
    ${r.conflicts.length?`<div class="ti-conflict">${icon('shield')}<div><strong>需要人工复核</strong><p>${esc(r.conflicts.join(' '))}</p></div></div>`:''}
    <div class="ti-note">${demo?'合成演练 · 无真实请求。':!r.cloud_eligible?'非公网或保留地址不向外部情报平台发送。':''}
      ${r.important?'包含重要资产标记。':''}来源判定用于复核，不代表关联主机已失陷。${btn('explain','查看判定规则','','ghost')}</div>
  </section>
  ${r.calls?.length?`<section class="panel ti-results"><div class="panel-header"><h2>本次查询结果</h2><small>各平台分别留档</small></div>
    ${r.calls.map(c=>`<div class="ti-recent-row"><strong>${esc(c.name)}</strong>
      ${badge(c.status==='error'?c.error:c.status==='cached'?'命中缓存':'查询成功',c.status==='error'?'red':'green')}
      ${c.case_id?`<span>${c.events} 条记录 · ${c.high} 条高危 · ${c.partial?'覆盖不足':'未发现截断'}</span>
      ${c.current?`<a href="#case/${c.case_id}">打开证据 ↗</a>`:'<small>切换至该实例后查看档案</small>'}`:''}</div>`).join('')}
    </section>`:''}
  <div class="ti-layout">
    <section class="panel">
      <div class="panel-header"><h2>来源对比</h2><div class="presets">
        <button data-action="ti-list" data-id="active" aria-pressed="true">有效判定</button><button data-action="ti-list" data-id="history" aria-pressed="false">历史 ${r.history_count}</button></div></div>
      <div id="ti-records">${recordTable(r.active,r)}</div>
    </section>
    <aside class="panel">
      <div class="panel-header"><h2>本地关联证据</h2><a href="#memory/entity/${encodeURIComponent(r.indicator)}">实体画像 ↗</a></div>
      <div class="panel-body"><h3>通信对象与指标</h3>
        <p class="subtitle">最近 12 份关联快照有 ${r.high_evidence} 条去重高危记录，需结合攻防角色复核。</p>
        <div class="mem-links">${r.relations.related.slice(0,8).map(link).join('')||'暂无关联'}</div>
        ${r.confirmations.map(c=>`<p class="subtitle">${badge(verdicts[c.verdict],'blue')} <a href="#case/${c.case_id}/memory/${c.snapshot_id}">核查历史研判 ↗</a></p>`).join('')}
        ${r.relations.timeline.slice(0,6).map(t=>`<div class="ti-case"><a class="ip" href="#case/${t.case_id}/timeline/${t.snapshot_id}">${esc(t.target)} ↗</a>
          <small>${t.refs.length} 条证据 · ${stamp(t.time)}</small></div>`).join('')}
      </div></aside>
  </div>`;
}

function remoteForm(data,result) {
  return `<form id="ti-remote" class="ti-form"><div class="callout warning"><p>将向勾选的来源发送以下单个指标。云情报查询可能消耗额度。TDP 将查最近 24 小时并保存对应平台的档案。</p></div>
    <strong class="ip">${esc(result.indicator)}</strong>
    ${data.items.filter(p=>p.enabled&&p.ready&&((p.kind==='tdp'&&['ip','domain'].includes(result.indicator_type))||
      (accepts(p,result)))).map(p=>`<label class="ti-choice check">
        <input type="checkbox" name="connector" value="${esc(p.id)}"><span><strong>${esc(p.name)}</strong>
          <small>${p.kind==='tdp'?esc(p.url)+(p.selected?' · 当前平台':' · 跨平台'):esc(p.destination)+' · 外部查询'} · 已用 ${p.used}/${p.prefs.quota}</small></span>
      </label>`).join('')}
    <label class="check"><input type="checkbox" name="cross">允许将本次指标发给所选的其他 TDP 实例</label>
    ${result.cloud_eligible?'<label class="check"><input type="checkbox" name="refresh">忽略已有云情报缓存，重新查询</label>':''}
    <label class="check"><input type="checkbox" required name="consent">我确认该指标允许提供给以上接收方，且拥有查询权限。</label>
    <p class="inline-error" role="alert"></p>
    <div class="actions"><button type="submit" class="button primary">确认并查询</button>${buttonClose()}</div></form>`;
}

export function createIntelUI({state,api,setConfig,modal,closeModal,toast,route}) {
  let data,dashboard,result,preview;
  document.querySelector('#dialog').addEventListener('close',()=>{preview=null;});
  const $=s=>document.querySelector(s);
  const active=()=>location.hash.startsWith('#intel');
  async function show(page,key) {
    const version=state.routeVersion;
    const [next,summary]=await Promise.all([api('/api/sources'),api('/api/intel')]);
    if(version!==state.routeVersion) return;
    if(next.scope!==summary.scope) throw new Error('数据源已变化，请刷新页面。');
    const query=page==='intel'&&key?await api('/api/intel/query',{scope:next.scope,indicator:decodeURIComponent(key)}):null;
    if(version!==state.routeVersion) return;
    data=next;dashboard=summary;result=query;
    $('#main').innerHTML=page==='sources'?sourcePage(data,dashboard):lookupPage(data,dashboard,result);
  }
  function navigate(indicator) {
    const hash='#intel/'+encodeURIComponent(indicator);
    if(hash===location.hash)return route();
    location.hash=hash;
  }
  async function context(host,snap) {
    const request={scope:state.case.source,case_id:state.case.id,snapshot_id:snap.id};
    try {
      const reply=await api('/api/intel/context',request);
      if(!host.isConnected)return;
      host.innerHTML=`<div class="panel ti-inline">${icon('intel')}<strong>关联情报</strong>
        ${reply.matches.map(m=>`<span>${link(m.indicator)} ${tag(m.verdict)}</span>`).join('')||'<small>本地资料与缓存暂无匹配</small>'}
        ${reply.truncated?'<small>仅查前 25 个指标</small>':''}<a href="#fusion/${encodeURIComponent(snap.analysis.ip)}/${snap.analysis.time_from}/${snap.analysis.time_to}">统一时间线 →</a>
        <a href="#intel/${encodeURIComponent(snap.analysis.ip)}">情报中心 →</a></div>`;
    } catch(e){if(host.isConnected)host.innerHTML=`<p class="subtitle">${esc(e.message)}</p>`;}
  }
  async function click(button) {
    const name=button.dataset.action.slice(3), id=button.dataset.id;
    const item=data?.items.find(p=>p.id===id);
    if(name==='offline'){
      if(!confirm(data.offline?'退出离线模式会恢复已启用任务和通知。确认继续？':'暂停后续的真实平台请求。已发出的请求仍可能完成。确认进入离线模式？'))return;
      setConfig(await api('/api/sources/offline',{offline:!data.offline}));
      return route();
    }
    if(name==='add'||name==='edit'){
      if(name==='add'&&data.managed&&!data.allowed.length)throw new Error('请先由管理员设置 TEAM_TDP_URLS。');
      modal(name==='add'?'添加 TDP 实例':'管理数据源',settingsForm(item,data));return;
    }
    if(name==='select'){
      if(!confirm('切换 TDP 实例后，其他平台的值守任务将等待切回。确认切换？'))return;
      setConfig(await api('/api/sources/select',{id}));
      Object.assign(state,{range:null,keyword:'',severity:'',page:1,case:null,seed:''});
      await route();toast('已切换 TDP 实例，原档案按平台保留。');return;
    }
    if(name==='test'){
      try {await api('/api/sources/test',{id});await route();toast('只读连接测试成功');}
      catch(error){await route();throw error;}
      return;
    }
    if(name==='import'){preview=null;modal('导入本地情报',importForm(data.scope));return;}
    if(name==='sample'){
      const form=$('#ti-import');
      form.elements.format.value='csv';form.elements.text.value=sample;
      clearPreview(form);return;
    }
    if(name==='demo'){
      if(state.config.mode!=='demo') setConfig(await api('/api/mode',{mode:'demo'}));
      const value=await api('/api/intel/example',{});
      return navigate(value.indicator);
    }
    if(name==='watch'){state.watchSeed=result.indicator;location.hash='watch';return;}
    if(name==='explain'){
      modal('情报判定规则',`<div class="ti-form"><p>同一原始来源只保留最新判定，过期后不会回退到更老的结论。没有有效标记时显示暂无定论。</p>
      <p>风险与正常判定并存，或有效历史授权与风险标记不一致时，突出显示冲突，保留各方证据。</p>
      <p>历史确认事件、高可信恶意标记（≥75）、多个独立风险来源，或重要资产及本地高危记录命中风险时优先核查。可信度是来源属性，不代表主机失陷概率。</p>
      <p>VirusTotal 至少两项恶意检出映射为恶意，单项恶意或可疑检出提示复核。AbuseIPDB 评分达到 75 为恶意，1–74 提示可疑。没有检出或举报仍保留为未知。各来源量纲不同，不相加。</p>
      <p>联查 TDP 的记录各自留档。不同平台出现相同 IP 不能证明属于同一资产。</p></div>`);return;
    }
    if(name==='remote'){modal('确认查询范围',remoteForm(data,result));return;}
    if(name==='list'){
      $('#ti-records').innerHTML=recordTable(result[id],result)+(id==='history'&&result.history_count>100?'<p class="ti-hint">显示最近 100 条记录。</p>':'');
      document.querySelectorAll('[data-action=ti-list]').forEach(b=>b.setAttribute('aria-pressed',b===button));
    }
  }
  function clearPreview(form) {
    preview=null;
    $('#ti-preview').innerHTML='';
    form.querySelector('[type=submit]').textContent='校验并预览';
  }
  async function change(field){
    if(field.form?.id!=='ti-import')return;
    clearPreview(field.form);
    if(field.id==='ti-file'&&field.files.length){
      const file=field.files[0], form=field.form;
      if(file.size>524288){form.querySelector('.inline-error').textContent='文件超过 512 KiB，请拆分后导入。';return;}
      form.elements.format.value=file.name.toLowerCase().endsWith('.json')?'json':'csv';
      form.elements.text.value=await file.text();
    }
  }
  async function submit(form,v) {
    const version=state.routeVersion;
    try{
      if(form.id==='ti-source'){
        const body={...v,id:form.dataset.id,enabled:v.enabled==='on',clear:v.clear==='on'};
        for(const field of ['priority','timeout','retries','quota','ttl']) if(field in v)body[field]=Number(v[field]);
        await api('/api/sources/save',body);
        setConfig((await api('/api/bootstrap')).config);
        closeModal();await route();toast('数据源已保存');return;
      }
      if(form.id==='ti-import'){
        const confirm=preview?.format===v.format&&preview?.text===v.text;
        const feedback=await api('/api/intel/import',{...v,scope:data.scope,confirm});
        if(!form.isConnected||version!==state.routeVersion)return;
        if(confirm){
          preview=null;closeModal();await navigate(feedback.indicator);
          toast(`新增 ${feedback.added} 条 · 重复 ${feedback.duplicates} 条`);return;
        }
        preview=v;
        form.querySelector('.inline-error').textContent='';
        $('#ti-preview').innerHTML=`<strong>共 ${feedback.count} 条 · 预览前 5 条</strong>${feedback.sample.map(r=>
          `<div class="ti-recent-row">${esc(r.indicator)} ${tag(r.verdict)} <small>${esc(r.source)}</small></div>`).join('')}`;
        form.querySelector('[type=submit]').textContent='确认导入';return;
      }
      if(form.id==='ti-search'){
        const reply=await api('/api/intel/query',{indicator:v.indicator,scope:data.scope});
        if(version===state.routeVersion) return navigate(reply.indicator);
        return;
      }
      if(form.id==='ti-remote'){
        const connectors=new FormData(form).getAll('connector');
        if(!connectors.length)throw new Error('请勾选查询来源。');
        const reply=await api('/api/intel/query',{indicator:result.indicator,confirmed_indicator:result.indicator,
          destinations:Object.fromEntries(data.items.map(p=>[p.id,p.destination||p.url])),scope:data.scope,connectors,consent:v.consent==='on',cross:v.cross==='on',refresh:v.refresh==='on'});
        if(!active()||version!==state.routeVersion)return;
        closeModal();
        await route();
        if(active()&&result?.indicator===reply.indicator){
          result=reply;
          $('#main').innerHTML=lookupPage(data,dashboard,result);
        }
      }
    }catch(error){
      const field=form.querySelector('.inline-error');
      if(field)field.textContent=error.message;else throw error;
    }
  }
  return {show,click,submit,change,context};
}
