import {esc,icon,badge,stamp} from './ui.js';

const $=id=>document.getElementById(id);
const tabs={roles:'角色管理',models:'模型管理',teams:'团队编排',debug:'调试中心'};
const strategies={normal:'按角色绑定',internal:'仅内网模型',local:'仅本地规则'};
const presets={openai:['OpenAI','https://api.openai.com/v1'],deepseek:['DeepSeek','https://api.deepseek.com'],
  qwen:['通义千问 Qwen',''],ollama:['Ollama','http://127.0.0.1:11434/v1'],vllm:['vLLM','http://127.0.0.1:8000/v1'],custom:['企业网关 / 兼容服务','']};
const tones={mint:'青绿',blue:'蓝色',violet:'紫色',amber:'琥珀',rose:'玫红',cyan:'湖蓝'};
const names={agent:'协同',globe:'网络',sources:'来源',monitor:'终端',intel:'情报',shield:'复核',memory:'知识',cases:'档案',watch:'值守',search:'调查',clock:'时间'};
const conditions={auto:'跟随调查模式',always:'始终参与',matched:'存在匹配记录',risk:'高危或风险命中'};
const outputs={balanced:'平衡呈现',risk:'风险与反证优先',gaps:'缺口与补证优先'};
const labels={goal:'职责',prompt:'补充提示词',name:'名称',enabled:'启用',model:'模型',priority:'优先级',condition:'参与条件',tools:'只读能力',sources:'来源',fields:'字段',mask:'脱敏',output:'输出重点',groups:'执行阶段',policy:'模型策略',color:'颜色',icon:'图标',timeout:'超时',retries:'重试'};
const actions=(k,text,id='',cls='small')=>`<button type="button" data-action="mg-${k}" data-id="${esc(id)}" class="button ${cls}">${text}</button>`;
const input=(label,key,value,attr='')=>`<label class="field">${label}<input name="${key}" value="${esc(value)}" ${attr}></label>`;
const check=(label,key,value,attr='')=>`<label class="check"><input type="checkbox" name="${key}" ${value?'checked':''} ${attr}>${esc(label)}</label>`;
const options=(choices,value)=>Object.entries(choices).map(([key,text])=>
  `<option value="${esc(key)}" ${key===String(value)?'selected':''}>${esc(text)}</option>`).join('');
const select=(label,key,choices,value)=>`<label class="field">${label}<select name="${key}">${options(choices,value)}</select></label>`;
const number=(label,key,value,lo,hi,extra='required')=>input(label,key,value,`type="number" min="${lo}" max="${hi}" ${extra}`);
const tags=(label,key,items,values)=>`<div class="mg-picks"><b>${label}</b><div>${Object.entries(items).map(([id,text])=>
  check(text,key,values.includes(id),`value="${esc(id)}"`)).join('')}</div></div>`;
const error='<p class="inline-error" role="alert"></p>';
const symbol=p=>`<span class="mg-symbol mg-${p.color}">${icon(p.icon)}</span>`;
const title=(text,desc)=>`<div class="mg-section"><h3>${text}</h3><small>${desc}</small></div>`;
const submit=(label,extra='')=>`${error}<div class="actions"><button type="submit" class="button primary">${label}</button>${extra}</div>`;
const special=k=>k==='commander'||k==='reviewer';
const pre=v=>`<pre class="code">${esc(typeof v==='string'?v:JSON.stringify(v,null,2))}</pre>`;
const version=v=>v?'v'+v:'草稿';

function rolePage(data,p,creating){
  const profiles=Object.values(data.roles);
  const models=Object.fromEntries(Object.values(data.models).map(m=>[m.id,(m.id==='default'?'继承默认模型':m.name)+(m.enabled&&m.permitted?'':' · 不可用')]));
  const locked=special(p.base);
  const id=creating?'':p.id;
  return `<div class="mg-grid">
    <aside class="panel mg-list"><div class="panel-header"><h2>角色库</h2><small>${profiles.filter(r=>r.enabled).length} 个启用</small></div>
      ${profiles.map(r=>`<a class="mg-entry" href="#management/roles/${r.id}" aria-current="${r.id===id?'page':'false'}">
      ${symbol(r)}<div><strong>${esc(r.name)}</strong><small>${r.enabled?esc(data.models[r.model]?.name||'仅本地规则'):'已停用'}</small></div>
      <span class="mg-dot ${r.enabled?'ready':''}"></span></a>`).join('')}
      <div class="mg-actions">${actions('create','＋ 新建角色','','small primary')}</div></aside>
    <section class="panel"><div class="panel-header mg-head"><div class="actions">${symbol(p)}<div><h2>${creating?'新建角色':esc(p.name)}</h2>
      <small>${data.defaults.roles.includes(id)?'内置模板':'自定义角色'} · ${version(creating?0:p.rev)}</small></div></div>
      <div class="actions">${!creating&&!locked?actions('copy','复制角色',id):''}${!creating?actions('history','版本记录',id)+`<a href="#management/debug/${id}" class="button small">调试 ↗</a>`:''}</div></div>
      <form id="mg-role" class="mg-form">
      <div class="mg-row">${input('角色名称','name',p.name,'required maxlength="36"')}
       ${select('图标','icon',names,p.icon)}${select('标识色','color',tones,p.color)}</div>
      ${input('调查职责','goal',p.goal,'required maxlength="160"')}
      ${title('模型绑定','仅在用户确认后调用，失败时保留本地结果')}
      <div class="form-grid">${select('本角色的模型','model',{local:'仅本地规则',...models},p.model)}
        ${select('输出重点','output',outputs,p.output)}</div>
      <div class="mg-hint" id="mg-destination"></div>
      <label class="field">补充提示词<textarea name="prompt" maxlength="2400" placeholder="例如，检查同一设备的文件指纹和外连事件，列明无法核实的部分。">${esc(p.prompt)}</textarea>
        <small>补充要求不会替换内置的引用校验、数据权限和输出格式。</small></label>
      ${title('证据与能力','选择允许使用的本地分析能力和字段')}
      ${locked?'<small>指挥与复核保留固定职责。字段限制适用于证据分析和模型摘要，不改变内置调度权限。</small>':tags('只读能力','tools',data.tools,p.tools)}
      ${tags('数据来源','sources',data.sources,p.sources)}
      ${tags('可读字段','fields',data.fields,p.fields)}
      ${check('发送前把地址、域名、设备、文件指纹和进程替换为本次请求的代号','mask',p.mask)}
      <details class="mg-detail"><summary>执行策略 · 优先级 ${p.priority} · 最长 ${p.timeout} 秒</summary>
      <div class="form-grid">${locked?'':select('参与条件','condition',conditions,p.condition)+number('调度优先级（1–100）','priority',p.priority,1,100)}
        ${number('模型超时（秒）','timeout',p.timeout,2,60)}${select('临时故障重试','retries',{0:'不重试',1:'最多 1 次'},p.retries)}</div>
        <small>超时和重试取模型与角色设置的较小值。重试也会消耗调用额度。</small></details>
      ${locked?'':check('启用此角色','enabled',p.enabled)}
      ${submit(creating?'创建角色':'保存新版本',creating?actions('cancel','取消'):data.defaults.roles.includes(id)?actions('reset','恢复默认',id):'')}
      </form></section></div>`;
}

function modelPage(data){
  return `<div class="mg-models">${Object.values(data.models).map(m=>{
    const u=data.usage[m.id],available=m.enabled&&m.permitted;
    const allowed=available&&!data.demo&&!data.offline;
    const status=!m.permitted?'管理员未开放':!m.enabled?(m.id==='default'?'未配置':'已停用'):u.last_status==='error'?'上次失败':u.last_status==='ok'?'上次成功':'已配置';
    return `<section class="panel"><div class="panel-header"><div class="actions"><span class="mg-symbol mg-blue">${icon('sources')}</span>
      <div><h2>${esc(m.name)}</h2><small>${esc(m.model||'尚未选择模型')}</small></div></div>${badge(status,available?u.last_status==='error'?'orange':'green':'outline')}</div>
      <div class="mg-form"><span class="ip">${esc(m.url||'请在连接设置配置默认模型')}</span>
      <small>${m.internal?'内网模型':'常规模型'} · ${m.has_key?'已设置密钥':'无密钥'} · 超时 ${m.timeout} 秒 · ${m.retries} 次重试</small>
      <div class="mg-metrics"><div><small>今日请求 / 上限</small><b>${u.calls} / ${m.quota}</b></div>
      <div><small>平均耗时</small><b>${u.avg_ms==null?'—':u.avg_ms+' ms'}</b></div><div><small>已报告 Token</small><b>${u.tokens??'—'}</b></div></div>
      <small>成功 ${u.ok} · 失败 ${u.failed} · 提供用量 ${u.reported} 次 · 输入 ${u.input??'—'} / 输出 ${u.output??'—'}</small>
      <div class="actions">${m.id==='default'?'<a class="button small" href="#settings">连接设置</a>':actions('model','编辑',m.id)}
      ${allowed?actions('connection','测试连接',m.id)+actions('structure','测试结构化输出',m.id):''}</div></div></section>`;
  }).join('')}</div><p class="subtitle">按 UTC+8 分日统计调查和调试请求。未返回的用量显示为 —，不估算。演练与离线模式暂停模型测试。</p>`;
}
function modelForm(d,m){
  return `<form id="mg-model" class="ti-form">
    <div class="form-grid">${input('配置名称','name',m.name,'required maxlength="48"')}
    ${select('服务模板','preset',Object.fromEntries(Object.entries(presets).map(([k,v])=>[k,v[0]])),m.preset)}</div>
    ${d.managed?select('管理员开放的基础地址','url',Object.fromEntries(d.allowed.map(v=>[v,v])),m.url):
      input('API 基础地址','url',m.url,'type="url" placeholder="https://gateway.example.com/v1" required')}
    <small id="mg-base-help">应用自动追加 /chat/completions。通义千问请使用所属地域和工作空间提供的兼容地址。</small>
    ${input('模型 ID','model',m.model,'required maxlength="150" placeholder="填写服务端实际提供的模型名称"')}
    ${input('API Key','secret','','type="password" autocomplete="new-password" placeholder="'+(m.has_key?'留空保留当前密钥':'可选，保存后不回显')+'"')}
    ${m.id?check('清除密钥并使用无密钥连接','clear_key',false):''}
    <div class="form-grid">${number('Temperature · 可留空','temperature',m.temperature,0,2,'step="0.01"')}
      ${number('最大输出 Token · 可留空','max_tokens',m.max_tokens,16,65536,'')}
      ${select('输出上限参数','token_field',{max_tokens:'max_tokens',max_completion_tokens:'max_completion_tokens'},m.token_field)}
      ${number('每日调用上限','quota',m.quota,1,100000)}${number('模型超时（秒）','timeout',m.timeout,2,60)}
      ${select('临时故障重试','retries',{0:'不重试',1:'最多 1 次'},m.retries)}</div>
    ${d.managed?'<small>内网模型标记由管理员统一配置。</small>':check('确认此接收方是可信内网或本机模型','internal',m.internal)}
    ${check('启用此模型','enabled',m.enabled)}
    <div class="ti-hint">保存配置不会请求服务。更换地址需要重新输入密钥或明确清除。密钥保存在当前工作区 SQLite 中，请保护数据目录。</div>
    ${submit('保存模型',actions('close','取消'))}</form>`;
}

function teamsPage(d){
  return `<div class="mg-models">${Object.values(d.teams).map(t=>`<section class="panel">
    <div class="panel-header"><h2>${esc(t.name)} <small>v${t.rev}</small></h2>${badge(t.enabled?strategies[t.policy]:'已停用',t.enabled?'green':'outline')}</div>
    <div class="mg-form"><div class="mg-flow">${[['commander'],...t.groups,['reviewer']].map((g,i)=>`<div><small>${i===0?'调度':i>t.groups.length?'复核':'阶段 '+i}</small>
      <div class="actions">${g.map(k=>`<span class="mg-chip">${symbol(d.roles[k])}${esc(d.roles[k].name)}${d.roles[k].enabled?'':' · 已停用'}</span>`).join('')}</div></div>`).join('')}</div>
      <div class="actions">${actions('team','编辑编排',t.id)}${actions('team-copy','复制',t.id)}${actions('history','版本记录',t.id)}
        ${t.enabled?`<a href="#collab/team/${t.id}" class="button small primary">开始调查</a>`:''}</div></div></section>`).join('')}</div>`;
}
function teamForm(d,t){
  return `<form id="mg-team" class="ti-form">
    ${input('团队名称','name',t.name,'maxlength="36" required')}
    ${select('模型策略','policy',strategies,t.policy)}
    <div class="ti-hint">固定保留指挥和复核。最多 8 名专业角色，同阶段并行，按阶段顺序执行。停用的角色自动跳过。</div>
    ${Object.values(d.roles).filter(p=>!special(p.id)).map(p=>{
      const index=t.groups.findIndex(g=>g.includes(p.id));
      return `<label class="mg-member">${symbol(p)}<span>${esc(p.name)}${p.enabled?'':' · 已停用'}</span>
        <select name="stage-${p.id}">${options({0:'不参与',1:'阶段 1',2:'阶段 2',3:'阶段 3',4:'阶段 4'},index+1)}</select></label>`;
    }).join('')}
    ${check('启用团队','enabled',t.enabled)}${submit('保存团队',actions('close','取消'))}</form>`;
}

function compare(data,changes){
  const section=(r,name)=>`<section class="panel"><div class="panel-header"><h2>${name} · v${r.rev}</h2>${badge(r.findings.length+' 项发现')}</div>
    <div class="mg-form"><small>实际生效的角色指令</small>${pre(r.instructions)}
       <div class="mg-hint">允许的样本记录 ${r.before.evidence.length} 条 · 模型策略 ${esc(data.models[r.model]?.name||'仅本地规则')}</div>
       ${r.findings.map(f=>`<div>${badge(f.code,'blue')} ${esc(f.text)}<small> · ${esc([...f.support,...f.against].join(' / '))}</small></div>`).join('')}
       <details class="mg-detail"><summary>字段过滤后 · 脱敏前</summary>${pre(r.before)}</details>
       <details class="mg-detail"><summary>脱敏后候选摘要</summary>${pre(r.after)}</details></div></section>`;
  return `<div class="mg-models">${section(changes.current,'当前配置')}${changes.previous?section(changes.previous,'对比版本'):'<section class="panel panel-body">保存新版本后，可在此对照同一组样本的发现、提示词和证据范围。</section>'}</div>`;
}

export function createManagementUI({api,state,modal,closeModal,toast,route}){
  let data,page,key,draft,editing,history,testing;
  const send=(name,params)=>api('/api/management/'+name,params);
  function destroy(){data=null;page=null;draft=null;editing=null;testing=null}
  function navigate(to){if(location.hash==='#'+to)return route();location.hash=to}
  function showModel(){
    const f=$('mg-role');
    if(!f)return;
    const m=data.models[f.elements.model.value];
    $('mg-destination').textContent=!m?'仅使用工作区本地规则，不请求模型。':
      (m.url?m.url+' · '+m.model:'尚未设置默认连接')+' · '+(m.internal?'内网':'常规')+' · '+
      (m.enabled&&m.permitted?'逐次预览和确认':'不可用，保留本地分析');
  }
  function editor(p,creating){
    draft={p,creating};
    $('mg-main').innerHTML=rolePage(data,p,creating);
    const f=$('mg-role');
    f.elements.model.onchange=showModel;
    showModel();
    const repaint=()=>{
      const symbol=$('mg-main').querySelector('.mg-head .mg-symbol');
      symbol.className='mg-symbol mg-'+f.elements.color.value;
      symbol.innerHTML=icon(f.elements.icon.value);
    };
    f.elements.color.onchange=f.elements.icon.onchange=repaint;
  }
  async function show(view,id){
    const v=state.routeVersion;
    const d=await api('/api/management');
    if(v!==state.routeVersion)return;
    data=d;page=Object.hasOwn(tabs,view)?view:'roles';key=Object.hasOwn(d.roles,id)?id:'network';
    $('main').innerHTML=`<div class="page-heading"><div><h1>Agent 管理</h1>
      <p class="subtitle">角色与模型按工作区保存 · 调查开始时记录配置版本</p></div><div class="actions">
      <a href="#collab" class="button">${icon('collab')} 协同调查</a>
      ${page==='teams'?actions('team','＋ 新建团队','','primary'):page==='models'?actions('model','＋ 添加模型','','primary'):''}</div></div>
      <div class="tabs mg-tabs">${Object.entries(tabs).map(([k,text])=>`<a class="tab ${k===page?'active':''}" href="#management/${k}">${text}</a>`).join('')}</div>
      <div id="mg-main"></div>`;
    if(page==='roles')return editor(data.roles[key],false);
    if(page==='models')$('mg-main').innerHTML=modelPage(data);
    if(page==='teams')$('mg-main').innerHTML=teamsPage(data);
    if(page==='debug'){
      const versions=await send('history',{kind:'roles',id:key});
      if(v!==state.routeVersion)return;
      $('mg-main').innerHTML=`<section class="panel mg-form"><div class="form-grid">
        ${select('调试角色','role',Object.fromEntries(Object.values(d.roles).map(r=>[r.id,r.name])),key)}
        ${select('历史版本','revision',versions.items.length>1?Object.fromEntries(versions.items.slice(1).map(r=>[r.rev,'v'+r.rev])):{0:'暂无旧版'},versions.items[1]?.rev||0)}
        </div><div class="actions">${actions('sample','运行本地对比')}${!d.demo&&!d.offline&&data.roles[key].model!=='local'?actions('role','预览合成样本请求',key):''}
        <small>仅使用合成记录。演练和离线模式不调用模型。</small></div></section><div id="mg-comparison"></div>`;
      $('mg-main').querySelector('[name=role]').onchange=e=>navigate('management/debug/'+e.target.value);
      return debug();
    }
  }
  async function debug(){
    const v=state.routeVersion;
    const result=await send('debug',{id:key,revision:Number($('mg-main').querySelector('[name=revision]').value)});
    if(v===state.routeVersion)$('mg-comparison').innerHTML=compare(data,result);
  }
  function differences(index){
    const old=history.items[index],now=history.items[0];
    const changes=Object.keys(labels).filter(k=>JSON.stringify(old[k])!==JSON.stringify(now[k]));
    $('mg-diff').innerHTML=changes.map(k=>`<div class="mg-diff"><b>${labels[k]}</b>
       <div><small>v${old.rev}</small><p>${esc(JSON.stringify(old[k]))}</p></div>
       <div><small>当前</small><p>${esc(JSON.stringify(now[k]))}</p></div></div>`).join('')||'<small>配置内容一致。</small>';
  }
  async function click(b){
    const act=b.dataset.action.slice(3), id=b.dataset.id;
    const v=state.routeVersion;
    if(act==='close')return closeModal();
    if(act==='cancel')return route();
    if(act==='copy'){const p=data.roles[id];return editor({...p,name:(p.name+' 副本').slice(0,36)},true)}
    if(act==='create'){
      modal('从专业角色创建',`<form class="ti-form" id="mg-create">${select('基础模板','base',Object.fromEntries(Object.values(data.roles).filter(r=>!special(r.id)&&data.defaults.roles.includes(r.id)).map(r=>[r.id,r.name])),'network')}${submit('继续编辑')}</form>`);return;
    }
    if(act==='history'||act==='reset'){
      const kind=page==='teams'?'teams':'roles';
      const reply=await send('history',{kind,id});
      if(v!==state.routeVersion)return;
      history={...reply,kind,id};
      if(act==='reset')return restore(reply.items.length-1);
      modal('配置版本 · '+reply.items[0].name,`<div class="ti-form">
        ${select('与当前版本比较','revision',Object.fromEntries(reply.items.map((r,i)=>[i,'v'+r.rev+' · '+(r.updated?stamp(r.updated):'内置默认')])),reply.items.length>1?1:0)}
        <div id="mg-diff"></div><div class="actions">${actions('restore','恢复所选版本') }${actions('close','关闭')}</div></div>`);
      const field=$('dialog').querySelector('[name=revision]');
      field.onchange=()=>differences(+field.value);differences(+field.value);return;
    }
    if(act==='restore')return restore(+$('dialog').querySelector('[name=revision]').value);
    if(act==='team'||act==='team-copy'){
      const source=data.teams[id]||{name:'',groups:[],policy:'normal',enabled:true};
      editing=act==='team-copy'?{...source,id:null,name:source.name+' 副本'}:source;
      modal(editing.id?'编辑团队':'创建团队',teamForm(data,editing));return;
    }
    if(act==='model'){
      if(data.managed&&!data.allowed.length)throw new Error('管理员尚未开放模型服务地址。');
      editing=data.models[id]||{name:'',preset:'custom',enabled:true,timeout:30,retries:0,quota:200,token_field:'max_tokens'};
      modal(id?'编辑模型':'添加模型',modelForm(data,editing));
      const f=$('mg-model');
      f.elements.preset.onchange=()=>{
        const k=f.elements.preset.value;
        if(!data.managed)f.elements.url.value=presets[k][1];
        f.elements.token_field.value=k==='openai'?'max_completion_tokens':'max_tokens';
        f.elements.secret.value='';
      };
      return;
    }
    if(act==='sample')return debug();
    if(['connection','structure','role'].includes(act)){
      const p=await send('test-preview',{id,test:act});
      if(v!==state.routeVersion)return;
      testing={id,test:act,approval:{digest:p.digest,ticket:p.ticket,consent:true}};
      modal('确认单次合成测试',`<div class="ti-form"><strong>${esc(p.model)}</strong><small>${esc(p.endpoint)}/chat/completions · 超时 ${p.timeout} 秒 · 最多重试 ${p.retries} 次</small>
        ${pre({instructions:p.instructions,packet:p.packet,parameters:p.parameters})}
        <div class="actions">${actions('confirm','同意发送','','primary')}${actions('close','取消')}</div><p role="alert" id="mg-test-error" class="inline-error"></p></div>`);
      return;
    }
    if(act==='confirm'&&testing){
      const payload=testing;testing=null;
      try{
        const result=await send('test',payload);
        if(v!==state.routeVersion)return;
        if(page==='models')await show('models');
        modal('合成测试结果',`<div class="ti-form"><div class="actions">${badge(result.connected?'连接成功':'结构与引用已通过','green')}
          <small>${result.usage.ms} ms · ${result.usage.tokens??'未报告'} Token</small></div>${pre(result.claims||{connected:true})}
          <small>仅验证连接或结构与引用，内容仍需人工核对。</small></div>`);
      }catch(e){if($('mg-test-error'))$('mg-test-error').textContent=e.message;else throw e}
    }
  }
  async function restore(i){
    if(!confirm('把所选配置恢复为新版本？历史记录会保留。'))return;
    await send('restore',{kind:history.kind,id:history.id,revision:history.items[i].rev,rev:history.items[0].rev});
    closeModal();await route();toast('已恢复为新版本。');
  }
  async function submit(form,v){
    const values=new FormData(form);
    const err=form.querySelector('.inline-error');
    if(err)err.textContent='';
    try{
      if(form.id==='mg-create'){
        closeModal();return editor({...data.roles[v.base],name:''},true);
      }
      if(form.id==='mg-role'){
        const {p,creating}=draft;
        const payload={base:p.base,name:v.name,goal:v.goal,icon:v.icon,color:v.color,enabled:special(p.base)||!!v.enabled,
          model:v.model,condition:v.condition||'auto',output:v.output,priority:Number(v.priority||50),timeout:+v.timeout,
          retries:+v.retries,prompt:v.prompt,tools:values.getAll('tools'),sources:values.getAll('sources'),fields:values.getAll('fields'),mask:!!v.mask};
        if(!creating)Object.assign(payload,{id:p.id,rev:p.rev});
        const result=await send('roles',payload);await navigate('management/roles/'+result.id);
        toast('已保存角色 v'+result.rev);return;
      }
      const id=editing.id?{id:editing.id,rev:editing.rev}:{};
      if(form.id==='mg-team'){
        const groups=[1,2,3,4].map(n=>Object.keys(data.roles).filter(k=>+v['stage-'+k]===n)).filter(g=>g.length);
        await send('teams',{...id,name:v.name,policy:v.policy,enabled:!!v.enabled,groups});
      }else if(form.id==='mg-model'){
        await send('models',{...id,name:v.name,preset:v.preset,url:v.url,model:v.model,secret:v.secret,internal:!!v.internal,
          enabled:!!v.enabled,clear_key:!!v.clear_key,temperature:v.temperature===''?null:+v.temperature,
          token_field:v.token_field,max_tokens:v.max_tokens===''?null:+v.max_tokens,timeout:+v.timeout,quota:+v.quota,retries:+v.retries});
      }
      closeModal();await route();toast('配置已保存。');
    }catch(e){if(err)err.textContent=e.message;else throw e}
  }
  return {show,destroy,click,submit};
}
