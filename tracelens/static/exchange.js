import {esc,stamp,icon,badge} from './ui.js';

const tabs={import:'情报导入',subscriptions:'情报订阅',export:'情报导出',audit:'交换记录'};
const labels={import:'文件导入',export:'导出',subscribe:'订阅',sync:'同步',pause:'暂停',remove:'移除',discover:'获取集合'};
const button=(command,title,id='')=>`<button class="button small" type="button" data-action="ex-${command}" data-id="${esc(id)}">${title}</button>`;
const $=s=>document.querySelector(s);
const notice='<p role="alert" class="inline-error"></p>';
const stats=r=>`新增 ${r.added} · 更新 ${r.updated} · 重复或旧版 ${r.duplicates} · 撤销 ${r.revoked} · 跳过 ${r.skipped}`;
const indicators=values=>values.map(v=>`<a class="ip" href="#graph/${encodeURIComponent(v)}">${esc(v)}</a>`).join(' ');
function records(rows){
  return rows.map(r=>`<div class="ex-object"><div class="actions">${badge(r.type,'blue')}
    ${r.tlp==='NONE'?'':badge('TLP:'+r.tlp,'outline')}${r.revoked?badge('已撤销','red'):r.unsupported?badge('未支持','orange'):
    r.end&&r.end<=Date.now()*1000?badge('已过期','outline'):r.start&&r.start>Date.now()*1000?badge('尚未生效','outline'):''}</div>
    <div>${indicators(r.values)}</div><small>${esc(r.id)}</small></div>`).join('')||'<div class="empty">暂无 STIX 对象</div>';
}
function incoming(info){
  return `<div class="ex-grid"><section class="panel panel-body"><form id="ex-import" class="ti-form">
    <div class="actions"><h2>STIX 2.1 Bundle</h2>${info.scope.startsWith('demo:')?button('sample','填入合成样本'):''}</div>
    <small>支持域名、IP、文件指纹、单值相等的 Indicator 和常用关系。复杂规则会单独标记，无法识别的类型计入跳过。</small>
    <label class="field">JSON 文件 · 最多 512 KiB / 1000 个对象<input id="ex-file" type="file" accept=".json,.stix"></label>
    <label class="field">粘贴或检查对象<textarea name="text" required placeholder='{"type":"bundle","id":"bundle--…","objects":[…]}'></textarea></label>
    <div id="ex-preview"></div>${notice}<div><button class="button primary" type="submit">校验并预览</button></div>
  </form></section><section class="panel"><div class="panel-header"><h2>已保存对象</h2><small>共 ${info.count} 个 · 最近 30 个</small></div>
    ${records(info.recent)}</section></div>`;
}
function outgoing(value){
  return `<div class="ex-grid"><section class="panel panel-body"><form id="ex-export" class="ti-form">
    <h2>选择共享内容</h2><label class="field">IP、域名或文件哈希 · 每行一个，最多 100 个<textarea name="values" required placeholder="每行一个指标">${esc(value)}</textarea></label>
    <label class="field">共享标记 · STIX 2.1 预定义 TLP<select name="level">
      <option value="AMBER">TLP:AMBER · 限定知情范围</option><option value="GREEN">TLP:GREEN · 社群内</option>
      <option value="WHITE">TLP:WHITE · 可公开</option><option value="RED">TLP:RED · 仅指定接收者</option>
    </select></label>
    <label class="check"><input type="checkbox" name="relations">包含所选对象之间的 DNS 解析和允许共享的 STIX 关联</label>
    <div class="ti-hint">仅导出规范化对象、符合条件的本地风险判定及选中的关系。剔除用户名、设备名、文件路径和原始日志。导出仅生成本地文件。</div>
    ${notice}<div><button type="submit" class="button primary">生成脱敏预览</button></div>
    </form></section><section class="panel"><div class="panel-header"><h2>共享预览</h2>${icon('shield')}</div>
    <div id="ex-preview" class="panel-body">请核对授权范围，内部域名也可能使用公开后缀。只有下方列出的内容会写入文件。</div></section></div>`;
}
function subscriptions(d){
  const disabled=d.offline||d.managed&&!d.roots.length;
  return `<div class="ex-grid"><section class="panel panel-body"><form class="ti-form" id="ex-sub">
    <h2>TAXII 2.1 · 只读订阅</h2>
    ${disabled?`<div class="callout warning">${d.offline?'演练或离线模式暂停外部请求。':'管理员尚未配置 TRACELENS_TAXII_ROOTS。'}</div>`:''}
    <label class="field">HTTPS API Root${d.managed?`<select name="root" required>${d.roots.map(r=>`<option>${esc(r)}</option>`).join('')}</select>`:
      '<input type="url" required name="root" placeholder="https://taxii.example.com/api/">'} </label>
    <label class="field">Bearer 令牌（可选）<input type="password" autocomplete="new-password" name="token" maxlength="1024"></label>
    <small>订阅凭据存放在当前工作区的 SQLite 中。重新订阅同一集合会替换令牌和同步周期，保留进度。</small>
    <label class="check"><input type="checkbox" required name="consent">已确认服务地址，并授权按所选周期读取该集合</label>
    <div id="ex-discover"></div>${notice}<div><button type="submit" class="button primary" ${disabled?'disabled':''}>获取可读集合</button></div>
    </form></section><section class="panel"><div class="panel-header"><h2>已订阅集合</h2><small>${d.subscriptions.length} 个</small></div>
    ${d.subscriptions.map(r=>`<div class="ex-object"><strong>${esc(r.cid)}</strong><p>${esc(r.root)}</p>
      <small>${r.minutes?'每 '+r.minutes+' 分钟':'手动同步'} · ${r.at?stamp(r.at):'尚未同步'} · ${r.status==='failed'?'同步失败':r.status==='ok'?'同步成功':'已就绪'}</small>
      <p>增量位置 · ${esc(r.cursor||'首次同步')}</p><div class="actions">${disabled?'':button('sync','立即同步',r.id)}
      ${r.minutes?button('pause','暂停定时',r.id):''}${button('remove','移除订阅',r.id)}</div></div>`).join('')||'<div class="empty">尚未订阅集合</div>'}
    </section></div>`;
}
function historyView(data){
  return `<section class="panel"><div class="panel-header"><h2>交换记录</h2><small>当前平台最近 60 次</small></div>
    ${data.audit.map(r=>`<div class="ex-object"><div class="actions"><strong>${labels[r.action]}</strong>
      ${badge(r.failed?'失败 · '+r.status:'完成',r.failed?'red':'green')}<small>${stamp(r.at)}</small></div>
      ${r.failed?'<small>操作未完成，请核对文件、服务地址或授权。失败的同步不会推进游标。</small>':
        r.level?`TLP:${r.level} · 导出 ${r.added} 个指标 · 排除 ${r.skipped} 个`:r.added!=null?stats(r):''}
      ${r.id?`<small>集合代号 · ${esc(r.id)}</small>`:''}</div>`).join('')||'<div class="empty">暂无交换记录</div>'}</section>`;
}

export function createExchangeUI({api,state,route,toast}){
  let data,preview,discovered;
  const send=(key,body)=>api('/api/exchange/'+key,{scope:data.scope,...body});
  const fresh=fn=>{const v=state.routeVersion;return result=>{if(v===state.routeVersion)return fn(result)}};
  async function show(page,id){
    const v=state.routeVersion;
    const next=await api('/api/exchange');
    if(v!==state.routeVersion)return;
    data=next;preview=null;discovered=null;
    if(!Object.hasOwn(tabs,page))page='import';
    const value=decodeURIComponent(id||'');
    $('#main').innerHTML=`<div class="page-heading"><div><h1>情报交换</h1>
      <p class="subtitle">${esc(data.scope.startsWith('demo:')?'合成演练 · 请勿导入真实数据':data.scope.startsWith('local:')?'本机离线库':data.scope)} · STIX 2.1 / TAXII 2.1</p>
      </div><div class="actions"><a class="button" href="#intel">情报中心</a><a class="button" href="#fusion">证据关联</a></div></div>
      <div class="ex-tabs">${Object.entries(tabs).map(([key,name])=>`<a class="button ${key===page?'primary':''}" href="#exchange/${key}">${name}</a>`).join('')}</div>
      ${page==='import'?incoming(data):page==='export'?outgoing(value):page==='subscriptions'?subscriptions(data):historyView(data)}`;
    const form=$('#main form');
    form?.addEventListener('input',e=>{
      if(form.id==='ex-sub'){
        if(['root','token','consent'].includes(e.target.name)){
          discovered=null;$('#ex-discover').replaceChildren();form.querySelector('[type=submit]').textContent='获取可读集合';
        }
      }else if(preview){
        preview=null;$('#ex-preview').replaceChildren();
        form.querySelector('[type=submit]').textContent=form.id==='ex-import'?'校验并预览':'生成脱敏预览';
      }
    });
    $('#ex-file')?.addEventListener('change',async e=>{
      const file=e.target.files[0];
      if(!file)return;
      if(file.size>524288){form.querySelector('.inline-error').textContent='文件超过 512 KiB';return}
      try{form.elements.text.value=await file.text()}catch{form.querySelector('.inline-error').textContent='文件读取失败'}
    });
  }
  async function click(button){
    const action=button.dataset.action.slice(3);
    if(action==='sample'){
      return send('example',{}).then(fresh(r=>{
        const el=$('#ex-import textarea');el.value=r.text;el.dispatchEvent(new Event('input',{bubbles:true}));
      }));
    }
    if(!confirm(action==='remove'?'移除订阅及令牌，保留已导入的情报和交换记录？':action==='sync'?'读取已授权集合的增量数据并写入当前平台？':'暂停定时同步，保留手动同步？'))return;
    try{
      const reply=await send(action,{id:button.dataset.id,confirm:true});
      await route();toast(action==='sync'?stats(reply):'已更新订阅');
    }catch(e){await route();throw e}
  }
  async function submit(form,v){
    const version=state.routeVersion;
    const submit=form.querySelector('[type=submit]'),error=form.querySelector('.inline-error');
    error.textContent='';
    try{
      if(form.id==='ex-import'){
        const confirm=preview===v.text;
        const reply=await send('import',{text:v.text,confirm});
        if(version!==state.routeVersion)return;
        if(confirm){await route();toast(stats(reply));return}
        if(form.elements.text.value!==v.text)return;
        preview=v.text;
        $('#ex-preview').innerHTML=`<strong>${stats(reply)}</strong>
          ${reply.issues.map(x=>`<p class="subtitle">${esc(x.id||'第 '+x.index+' 个对象')} · ${esc(x.reason)}</p>`).join('')}
          ${records(reply.sample)}`;
        submit.textContent='确认导入';return;
      }
      if(form.id==='ex-export'){
        const payload={values:v.values.split(/\s+/).filter(Boolean),level:v.level,relations:!!v.relations};
        const confirm=preview?.key===JSON.stringify(payload);
        if(confirm&&!window.confirm('我确认可以按所选 TLP 范围共享预览内容，生成本地文件。'))return;
        const reply=await send('export',{...payload,confirm,preview:preview?.digest});
        if(version!==state.routeVersion)return;
        if(confirm){
          const a=document.createElement('a');
          a.href=URL.createObjectURL(new Blob([JSON.stringify(reply,null,2)],{type:'application/stix+json'}));
          a.download='TraceLens-STIX-2.1.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),2000);
          toast('已生成 STIX 2.1 Bundle');return;
        }
        preview={key:JSON.stringify(payload),digest:reply.preview};
        $('#ex-preview').innerHTML=`<strong>TLP:${reply.level} · ${reply.values.length} 个可共享指标</strong>
          ${reply.values.map(value=>`<div class="ex-object"><b class="ip">${esc(value)}</b> ${badge(({malicious:'恶意',suspicious:'可疑'})[reply.verdicts[value]]||'仅对象')}
            ${['malicious','suspicious'].includes(reply.verdicts[value])&&reply.expires[value]<253402300799?`<small>有效至 ${stamp(reply.expires[value])}</small>`:''}</div>`).join('')}
          ${reply.pairs.map(([a,rel,b])=>`<p>${esc(a)} → ${esc(b)} · ${esc(rel)}</p>`).join('')}
          ${reply.blocked.map(r=>`<p class="subtitle">${badge('已排除','orange')} ${esc(r.value)} · ${esc(r.reason)}</p>`).join('')}`;
        submit.textContent=reply.values.length?'确认并下载 Bundle':'生成脱敏预览';
        if(!reply.values.length)preview=null;
        return;
      }
      const body={token:v.token,root:v.root,consent:!!v.consent};
      if(discovered===JSON.stringify(body)&&v.cid){
        await send('subscribe',{...body,cid:v.cid,minutes:Number(v.minutes)});
        if(version===state.routeVersion){await route();toast('已保存订阅，可立即同步。')}
        return;
      }
      const result=await send('discover',body);
      if(version!==state.routeVersion||form.elements.root.value!==v.root||form.elements.token.value!==v.token)return;
      if(!result.collections.length)throw new Error('没有可读集合。');
      discovered=JSON.stringify(body);
      $('#ex-discover').innerHTML=`<div class="form-grid">
        <label class="field">集合<select name="cid">${result.collections.map(c=>`<option value="${esc(c.id)}">${esc(c.title)} · ${esc(c.id)}</option>`).join('')}</select></label>
        <label class="field">同步周期<select name="minutes"><option value="0">仅手动</option>${[15,60,360,1440].map(n=>`<option value="${n}">每 ${n} 分钟</option>`).join('')}</select></label></div>`;
      submit.textContent='确认订阅';
    }catch(e){error.textContent=e.message}
  }
  return {show,submit,click,clear(){preview=null;discovered=null}};
}
