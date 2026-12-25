import {esc, stamp, icon, badge} from './ui.js';

const channels={wecom:'企业微信',feishu:'飞书',webhook:'通用 Webhook'};
const states={active:'值守中',paused:'已暂停',ended:'已结束'};
const kinds={hourly:'每小时',daily:'每天',interval:'自定义周期'};
const notices={off:'未发送',disabled:'渠道已关闭',sent:'已发送',failed:'发送失败',muted:'连续失败，已静默'};
const flags={new:'新增行为',repeat:'同类再现',changed:'对端或指标变化'};

function scheduleLabel({kind,minutes,at}) {
  if(kind==='daily') return `每天 ${esc(at)} UTC+8`;
  return kind==='interval'?`每 ${minutes} 分钟`:kinds[kind];
}
const intelligenceLabels={malicious:'恶意标记',suspicious:'可疑线索',clean:'正常标记',conflict:'情报冲突',unknown:'暂无判定'};
function resultLabel(run) {
  if(!run) return badge('等待首轮','outline');
  if(run.failed) return badge('查询失败','red');
  if(run.intel_changes?.length) return badge('情报变化','orange');
  if(run.history_hits?.length) return badge('历史事件线索','orange');
  if(run.after_action) return badge('处置后再现','orange');
  if(run.partial || run.missing_baseline) return badge('证据不足','orange');
  if(run.attention) return badge('需复核','orange');
  return badge(run.new?'有新记录':'本次无记录','outline');
}
function metrics(row) {
  return Object.entries(flags).map(([k,label])=>
    `<div><span>${label}</span><strong class="${row[k]&&k!=='new'?'watch-warn':''}">${row[k]}</strong></div>`).join('');
}
function trendGraph(days) {
  const peak=Math.max(1,...days.map(day=>day.runs));
  return `<div class="watch-chart">${days.map(day=>{
    const height=Math.round(92*day.runs/peak);
    const warn=Math.round(92*day.attention/peak);
    return `<button type="button" data-action="watch-day" data-day="${day.day}"
      title="${day.day} · 复查 ${day.runs} 次，待跟进 ${day.attention} 次">
      <svg viewBox="0 0 64 116" role="img" aria-label="复查 ${day.runs} 次，待跟进 ${day.attention} 次">
        <rect x="20" width="24" rx="3" y="${112-height}" height="${height}" fill="#38c9b5"/>
        <rect x="20" width="24" rx="3" y="${112-warn}" height="${warn}" fill="#ffbd71"/>
        <text x="32" y="${104-height}" fill="#c3d5e6" text-anchor="middle" font-size="12">${day.runs}</text>
      </svg>${day.day.slice(5).replace('-','/')}</button>`;
  }).join('')}</div>`;
}
function taskRow(task,source) {
  const waiting=task.source!==source;
  const live=task.state==='active';
  const last=task.last;
  const id=task.id;
  const button=(command,label,disabled=false)=>`<button class="button small" data-action="watch-${command}" data-id="${id}" ${disabled?'disabled':''}>${label}</button>`;
  return `<article class="watch-row">
    <div><div class="watch-target"><a class="ip" href="#case/${task.case_id}/overview/${task.snapshot_id}">${esc(task.target)}</a>
      ${task.remediation_id?badge('处置跟踪','blue'):''}</div>
      <small>${esc(task.source.startsWith('demo:')?'合成演练':task.source)} · #${id.slice(0,8)}</small>
    </div>
    <div>${task.running?badge('复查中','blue'):live&&waiting?badge('等待切回数据源','orange'):badge(states[task.state],live?'green':'outline')}
      <small>${scheduleLabel(task.schedule)}</small>
    </div>
    <div>${resultLabel(last)}<small>${last?stamp(last.finished):'暂无记录'}</small></div>
    <div class="watch-due">${live&&!waiting?task.running?'正在执行':stamp(task.due):'—'}
      <small>${task.schedule.follow?'自动关联 · ':''}${task.schedule.notify?'已订阅通知':'通知关闭'}</small></div>
    <div class="actions">
      ${button('history','记录')}
      ${task.state==='ended'?'':`${live?button('run','立即复查',waiting||task.running):''}
        ${button(live?'pause':'resume',live?'暂停':'恢复',task.running)}
        ${button('edit','设置',task.running)}`}
    </div>
  </article>`;
}
function board(data, team, filter) {
  const {tasks,trend,source,channel}=data, today=trend.at(-1), demo=source.startsWith('demo:');
  const active=tasks.filter(t=>t.state==='active'&&t.source===source);
  const count=data.waiting;
  const visible=tasks.filter(t=>filter==='open'?t.state!=='ended':filter==='attention'?t.last?.attention:t.state===filter);
  const demoTask=tasks.some(t=>t.source===source&&t.target==='192.0.2.10'&&t.state!=='ended');
  return `<div class="page-heading">
    <div><h1>值守中心</h1><p class="subtitle">${team?'后台随 Team 服务持续运行。':'保持本地应用运行，退出后暂停调度。'}统计按复查完成日汇总，日界线为 UTC+8。</p></div>
    <div class="actions">
      <button class="button" data-action="watch-channel">${icon('settings')} 通知渠道${channel.configured?' · '+channels[channel.channel]:''}</button>
      ${source?`<button class="button primary" data-action="watch-add">${icon('watch')} 新建值守</button>`:'<a class="button primary" href="#settings">连接 TDP</a>'}
    </div></div>
    ${demo||!source?`<div class="callout watch-exercise">
      <p><strong>${demo?'合成数据演练':'先试一次离线值守'}</strong>　${demoTask?'演练不会发送外部通知。':'回放财务终端处置后的异常连接，自动生成一份复查记录。全程不连接真实环境。'}</p>
      ${demoTask?'':`<button class="button small" data-action="watch-demo">${demo?'运行复发演练':'进入并运行演练'} →</button>`}
    </div>`:''}
    ${data.offline?'<div class="callout warning">离线模式已暂停真实平台任务。退出离线模式后会从上次进度继续。</div>':''}
    ${count?`<div class="callout warning">${count} 个任务属于其他数据源，切回原平台后自动补查。</div>`:''}
    <div class="watch-grid">
      <section class="panel">
        <div class="panel-header"><h2>${icon('watch')} 今日值守</h2>${badge(active.length+' 个任务启用','green')}</div>
        <div class="watch-metrics">
          <div><span>复查次数</span><strong>${today.runs}</strong></div>
          ${metrics(today)}
        </div>
        <div class="watch-today">
          <span>待跟进 <b>${today.attention}</b> 次 · 处置后再现 <b>${today.after_action}</b> 次 · 查询失败 <b>${today.failed}</b> 次</span>
          <button class="button small" data-action="watch-day" data-day="${today.day}">每日简报 →</button>
        </div>
      </section>
      <section class="panel">
        <div class="panel-header"><h2>最近 7 天</h2><small><i></i>复查次数　<i></i>其中待跟进</small></div>
        ${trendGraph(trend)}
      </section>
    </div>
    <section class="panel watch-tasks">
      <div class="panel-header"><h2>值守任务</h2>
        <div class="presets">${[['open','当前'],['attention','待跟进'],['paused','已暂停'],['ended','已结束']].map(([key,text])=>
          `<button data-action="watch-filter" data-filter="${key}" aria-pressed="${filter===key}">${text}</button>`).join('')}</div>
      </div>
      ${visible.length?`<div class="watch-cols"><span>监控对象 / 基准档案</span><span>状态 / 周期</span><span>上次结果</span><span>下次复查</span><span>操作</span></div>
        ${visible.map(task=>taskRow(task,source)).join('')}`:`<div class="empty"><h3>${tasks.length?'此筛选下没有记录':'尚无值守任务'}</h3>
        <p>可以从调查档案选定基准快照，或新建任务监控 IP 和完整域名。</p><a href="#cases">查看档案 →</a></div>`}
    </section>
    <div class="watch-bottom"><small>${esc(demo?'合成数据':source||'未连接数据源')} · ${stamp(data.now)} 更新 · 每 15 秒自动刷新</small>
    <button class="button ghost" data-action="watch-refresh">${icon('refresh')} 刷新</button></div>`;
}

function watchForm(data, task, origin, snap) {
  const schedule=task?.schedule||{kind:'hourly'};
  const source=task?.source||origin?.source||data.source;
  const notify=data.channel.configured && !source.startsWith('demo:');
  return `<form id="watch-form" class="watch-form" data-id="${task?.id||''}" data-case="${origin?.id||''}" data-snap="${snap?.id||''}">
    ${task||origin?`<strong class="ip">${esc(task?.target||origin.ip)}</strong>`:`<div class="field">
      <label for="watch-target">监控对象</label><input name="target" id="watch-target" maxlength="253" placeholder="IPv4、IPv6 或完整域名" required>
      <small>先查询过去 24 小时的日志，保存为初始基准。</small></div>`}
    ${origin?`<p class="subtitle">基准窗口结束于 ${stamp(snap.analysis.time_to)}</p>
      ${origin.remediations.length?`<div class="field"><label for="watch-remediation">关联处置记录</label>
        <select id="watch-remediation" name="remediation_id"><option value="">不绑定，从快照结束后复查</option>
        ${origin.remediations.map(r=>`<option value="${r.id}">${esc(r.action)} · ${stamp(r.performed_at)}</option>`).join('')}</select>
        <small>选择处置后，将从处置时刻开始复查，与基准中处置前的证据比较。</small></div>`:''}`:''}
    <div class="form-grid">
      <div class="field"><label for="watch-kind">复查周期</label><select id="watch-kind" name="kind">
        ${Object.entries(kinds).map(([k,label])=>`<option value="${k}" ${schedule.kind===k?'selected':''}>${label}</option>`).join('')}</select></div>
      <div class="field" data-kind="daily" ${schedule.kind==='daily'?'':'hidden'}><label for="watch-at">每天复查时间（UTC+8）</label>
        <input id="watch-at" type="time" name="at" value="${esc(schedule.at||'09:00')}"></div>
      <div class="field" data-kind="interval" ${schedule.kind==='interval'?'':'hidden'}><label for="watch-minutes">每隔多少分钟</label>
        <input id="watch-minutes" type="number" name="minutes" min="5" max="10080" value="${schedule.minutes||60}"><small>5 到 10080 分钟</small></div>
    </div>
    <label class="check"><input type="checkbox" name="follow" ${schedule.follow?'checked':''}>发现待跟进记录时自动调查关联对象，最多追加 2 次查询、1 层</label>
    <label class="check"><input type="checkbox" name="notify" ${schedule.notify&&notify?'checked':''} ${notify?'':'disabled'}>
      ${notify?'向 '+esc(data.channel.host)+' 发送待跟进摘要':'外部通知不可用，演练不发送通知，真实环境请先配置渠道'}</label>
    <div class="watch-hint">仅查询 ${esc(source.startsWith('demo:')?'本地演练记录':source)}。暂停期间不查询，恢复后从上次进度继续。查询不会执行处置。</div>
    <p class="inline-error" role="alert"></p>
    <div class="form-footer">
      <button class="button primary" type="submit">${task?'保存设置':'加入持续值守'}</button>
      <button class="button" data-action="close" type="button">取消</button>
      ${task?`<button class="button ghost" data-action="watch-end" data-id="${task.id}" type="button">结束任务</button>`:''}
    </div>
  </form>`;
}

function channelForm(channel) {
  return `<form id="channel-form" class="watch-form">
    <p>当前渠道　${channel.configured?esc(channels[channel.channel]+' · '+channel.host):'未启用'}</p>
    ${channel.options.length?`<div class="field"><label for="watch-channel">渠道</label>
      <select name="channel" id="watch-channel">${channel.options.map(key=>`<option value="${key}" ${channel.channel===key?'selected':''}>${channels[key]}</option>`).join('')}</select></div>
      ${channel.managed?'<small>接收地址由部署管理员按账号指定。</small>':`<div class="field"><label for="watch-url">HTTPS Webhook 地址</label>
        <input id="watch-url" type="password" name="url" autocomplete="off" required placeholder="地址只写入本机，不回显">
        <small>完整地址含机器人密钥，以明文存入本机数据库。仅配置可信接收端。</small></div>`}
      <label class="check"><input type="checkbox" name="consent" required>同意向该渠道发送任务短编号、变化统计和失败状态。已订阅任务也会切换至此渠道。</label>
      <div class="watch-hint">设置渠道后，仍需在值守任务里勾选通知。只在待跟进时发送，不包含 IP、域名、原始日志或凭据。</div>`:
      '<p class="subtitle">请联系管理员，在 Team 服务中为当前账号配置可用渠道。</p>'}
    <p class="inline-error" role="alert"></p>
    <div class="form-footer">${channel.options.length?'<button type="submit" class="button primary">保存渠道</button>':''}
      ${channel.channel?'<button class="button" type="button" data-action="watch-disable">关闭并清除</button>':''}
      <button class="button" type="button" data-action="close">取消</button></div>
  </form>`;
}

function history(task, runs) {
  return `<div class="watch-history">
    <strong class="ip">${esc(task.target)}</strong>
    <p class="subtitle">${scheduleLabel(task.schedule)} · 最近 100 次复查 · <a href="#case/${task.case_id}/overview/${task.snapshot_id}">查看基准快照 ↗</a></p>
    ${task.remediation_id?`<p class="subtitle">处置时间 ${stamp(task.performed_at)}</p>`:''}
    ${runs.length?runs.map(r=>`<article>
      <div class="section-heading">${resultLabel(r)}<small>${r.manual?'手动':'定时'} · ${stamp(r.finished)}</small></div>
      <p class="subtitle">${stamp(r.start)} — ${stamp(r.end)}</p>
      ${r.failed?`<p class="watch-warn">${esc(r.error)} 下次将重试此时间段。</p>`:`<div class="watch-metrics">${metrics(r)}</div>
        ${r.partial||r.missing_baseline?'<p class="watch-warn">当前或对照窗口存在覆盖缺口，需补查。</p>':''}
        ${(r.intel_changes||[]).map(c=>`<p>情报变化 · <a href="#intel/${encodeURIComponent(c.indicator)}">${esc(c.indicator)}</a>　${c.before===c.after?'来源或有效期变化':intelligenceLabels[c.before]+' → '+intelligenceLabels[c.after]}</p>`).join('')}
        ${(r.history_hits||[]).map(h=>`<p class="watch-warn">可能再现 · <a href="#case/${h.case_id}/memory/${h.snapshot_id}">查看历史研判 ↗</a></p>`).join('')}
        ${(r.history_warnings||[]).map(w=>`<p class="subtitle">${esc(w)}</p>`).join('')}
        ${r.case_id?`<a href="#case/${r.case_id}/overview/${r.snapshot_id}">增量证据 ↗</a>`:'<p>未返回记录，不能据此判断风险消除。</p>'}
        ${r.follow==='started'||r.follow==='empty'?`　<a href="#case/${r.case_id}/agent/${r.snapshot_id}">关联调查 ↗</a>`:''}
        ${r.follow==='skipped'?'<p>自动关联未启动，请从证据页手动重试。</p>':''}`}
      <small>通知 · ${notices[r.notice]}</small></article>`).join(''):'<div class="empty">等待首次复查，可点击“立即复查”提前执行。</div>'}
  </div>`;
}

function dailyPanel(brief) {
  return `<div class="watch-history">
    <div class="actions"><label for="brief-date">统计日期 · UTC+8</label><input id="brief-date" type="date" value="${brief.day}"></div>
    <div class="watch-metrics">${metrics(brief)}</div>
    <p>复查 ${brief.runs} 次，待跟进 ${brief.attention} 次，失败 ${brief.failed} 次。</p>
    <p class="subtitle">高危记录 ${brief.high} 条 · 处置后再现 ${brief.after_action} 次 · 覆盖不足 ${brief.partial} 次</p>
    ${brief.targets.map(t=>`<article><strong class="ip">${esc(t.target)}</strong>
      <p>复查 ${t.runs} 次 · 待跟进 ${t.attention} 次 · 新增 ${t.new} 条 · 再现 ${t.repeat} 条 · 变化 ${t.changed} 条</p>
      ${t.failed||t.partial?'<p class="watch-warn">请检查采集与查询权限。</p>':''}
      ${t.case_id?`<a href="#case/${t.case_id}">最近证据档案 ↗</a>`:''}</article>`).join('')}
    <p class="subtitle">按各监控对象分别统计。同一事件可能涉及多个对象。</p>
    <button class="button primary" data-action="watch-download">${icon('download')} 导出 Markdown</button>
  </div>`;
}

export function watchEvidence(watch,refButtons) {
  if(!watch) return '';
  return `<section class="panel watch-evidence"><div class="actions"><a href="#watch">值守中心 ↗</a>
    <small>任务 #${watch.task_id.slice(0,8)}</small>
    <a href="#case/${watch.case_id}/overview/${watch.snapshot_id}">基准快照 ↗</a>
    ${watch.previous?`<a href="#case/${watch.previous}">上次有记录的复查 ↗</a>`:''}</div>
    ${Object.entries(flags).map(([key,label])=>`<details><summary>${label} · ${watch.refs[key].length} 条</summary>
      <div class="refs">${refButtons(watch.refs[key])||'无'}</div></details>`).join('')}</section>`;
}

export function createWatchUI({state,api,modal,closeModal,toast,setConfig,currentSnapshot}) {
  let data,report,timer,filter='open',seq=0;
  const dialog=document.querySelector('#dialog');
  const main=document.querySelector('#main');
  const endpoint='/api/watch';
  function stop() {
    clearTimeout(timer);
    seq++;
  }
  async function show(background=false) {
    stop();
    const request=seq;
    try {
      const next=await api(endpoint);
      if(request!==seq || location.hash!=='#watch') return;
      if(background && dialog.open) return;
      const focused=main.contains(document.activeElement)?document.activeElement:null;
      const content=board(next,!!state.account,filter);
      data=next;
      main.innerHTML=content;
      if(state.watchSeed&&data.source){
        modal('新建值守',watchForm(data));
        document.getElementById('watch-target').value=state.watchSeed;
        state.watchSeed='';
      }
      if(focused?.dataset.action) {
        const match=[...main.querySelectorAll('[data-action]')].find(el=>el.dataset.action===focused.dataset.action &&
          el.dataset.id===focused.dataset.id && el.dataset.filter===focused.dataset.filter && el.dataset.day===focused.dataset.day);
        match?.focus({preventScroll:true});
      }
    } catch(error) {
      if(!background) throw error;
      if(seq===request) toast('值守进度更新失败，请刷新。',true);
    } finally {
      if(request===seq && location.hash==='#watch') timer=setTimeout(()=>show(true),15000);
    }
  }
  async function day(date) {
    const version=state.routeVersion;
    const result=await api(endpoint+'/brief/'+date);
    if(version!==state.routeVersion) return;
    report=result;
    modal('每日安全简报 · '+(data.source.startsWith('demo:')?'合成演练':'当前平台'),dailyPanel(result.brief));
  }
  async function done(message) {
    closeModal();
    filter='open';
    if(location.hash==='#watch') await show();
    else location.hash='watch';
    toast(message);
  }
  async function click(button) {
    const {action,id}=button.dataset;
    const task=data?.tasks.find(t=>t.id===id);
    if(action==='watch-filter') {
      filter=button.dataset.filter;
      main.innerHTML=board(data,!!state.account,filter);
      return;
    }
    if(action==='watch-refresh') return show();
    if(action==='watch-day') return day(button.dataset.day);
    if(action==='watch-download') {
      const a=document.createElement('a');
      a.href=URL.createObjectURL(new Blob([report.markdown],{type:'text/markdown;charset=utf-8'}));
      a.download='TraceLens-'+report.brief.day+'.md';
      a.click();
      setTimeout(()=>URL.revokeObjectURL(a.href),1000);
      return;
    }
    if(action==='watch-join') {
      const version=state.routeVersion, origin=state.case, snap=currentSnapshot();
      const config=await api(endpoint);
      if(state.routeVersion!==version || !button.isConnected) return;
      if(config.source!==origin.source) throw new Error('请切回原数据源后加入值守。');
      data=config;
      modal('从当前快照加入值守',watchForm(config,null,origin,snap));
      return;
    }
    if(action==='watch-demo') {
      if(state.config.mode!=='demo') setConfig(await api('/api/mode',{mode:'demo'}));
      const result=await api(endpoint+'/demo',{});
      await done('演练复查已完成');
      if(location.hash==='#watch') {
        const sample=data.tasks.find(t=>t.id===result.id);
        if(sample) modal('演练复查记录',history(sample,await api(endpoint+'/history/'+result.id)));
      }
      return;
    }
    if(action==='watch-channel') return modal('消息通知',channelForm(data.channel));
    if(action==='watch-disable') {
      await api(endpoint+'/channel',{disable:true});
      return done('通知已关闭');
    }
    if(action==='watch-add'||action==='watch-edit') return modal(task?'值守设置':'新建值守',watchForm(data,task));
    if(!task) throw new Error('任务已变化，请刷新。');
    if(action==='watch-history') {
      const runs=await api(endpoint+'/history/'+id);
      if(location.hash==='#watch') modal('复查记录',history(task,runs));
      return;
    }
    if(action==='watch-end'&&!window.confirm('结束后停止定时查询，保留已有记录。确定结束此任务？')) return;
    const command=action.slice(6);
    const result=await api(endpoint+'/'+id+'/'+command,{});
    if(location.hash!=='#watch') return;
    await done(result.failed?'查询失败，已保留进度':command==='run'?'已完成复查':'任务已更新');
    if(command==='run') modal('本次复查',history(task,[result]));
  }
  async function submit(form,values) {
    try {
      if(form.id==='channel-form') {
        await api(endpoint+'/channel',{...values,consent:values.consent==='on'});
        return done('通知渠道已保存');
      }
      const {id}=form.dataset;
      const payload={kind:values.kind,minutes:Number(values.minutes),at:values.at,
                     notify:values.notify==='on',follow:values.follow==='on'};
      if(!id && !form.dataset.case) {
        const end=Math.floor(Date.now()/1000);
        const origin=await api('/api/investigate',{ip:values.target,time_from:end-86400,time_to:end,
          expected_source:data.source.startsWith('demo:')?'demo:':data.source});
        if(!form.isConnected||!dialog.open) return;
        form.dataset.case=origin.id;
        form.dataset.snap=origin.snapshots[0].id;
        form.elements.target.readOnly=true;
      }
      if(!id) Object.assign(payload,{case_id:form.dataset.case,snapshot_id:form.dataset.snap,remediation_id:values.remediation_id});
      await api(id?endpoint+'/'+id+'/edit':endpoint,payload);
      await done('已保存值守任务');
    } catch(error) {
      form.querySelector('.inline-error').textContent=error.message;
    }
  }
  function change(field) {
    if(field.id==='watch-kind') {
      for(const box of field.form.querySelectorAll('[data-kind]')) {
        box.hidden=box.dataset.kind!==field.value;
        box.querySelector('input').disabled=box.hidden;
      }
    }
    if(field.id==='brief-date' && field.value) day(field.value).catch(e=>toast(e.message,true));
  }
  return {show,stop,click,submit,change};
}
