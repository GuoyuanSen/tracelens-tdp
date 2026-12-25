import {esc,icon,badge,stamp,localInput} from './ui.js';

const kinds={domain:'域名',ip:'IP',host:'终端',file:'文件',process:'进程',case:'档案',review:'复查',alert:'告警',intel:'情报'};
const colors={domain:'#54ead4',ip:'#74bfff',host:'#a8b6ff',file:'#dba6ff',process:'#80dfbc',case:'#abbcd1',review:'#8bdfe6',alert:'#ff8094',intel:'#ffc079'};
const relations={address:'设备地址','shared-ip':'共享 IP',runs:'运行',spawn:'派生',file:'文件指纹',query:'查询',
  blocked:'拦截','resolves-to':'解析至',connect:'外连',observed:'记录关联',alert:'告警',traffic:'通信',case:'见于档案',
  review:'值守复查',stix:'情报引用',assesses:'判定'};
const sources={onedns:'OneDNS',onesec:'OneSEC',edr:'EDR',tdp:'TDP',intel:'情报',watch:'值守',stix:'STIX'};
const risks={malicious:'恶意标记',high:'高危告警',suspicious:'可疑',conflict:'判定冲突',clean:'正常标记',unknown:'未定'};
const $=s=>document.querySelector(s);
const short=n=>n.label.length>22?n.label.slice(0,10)+'…'+n.label.slice(-6):n.label;
const btn=(name,title,key='')=>`<button type="button" class="button small" data-action="gr-${name}" data-id="${esc(key)}">${title}</button>`;
const risk=n=>['malicious','suspicious','high','conflict'].includes(n.risk);
const shade=n=>risk(n)?n.risk==='conflict'||n.risk==='suspicious'?'#ffc074':'#ff8999':colors[n.kind];
const url=(page,v,g)=>`#${page}/${encodeURIComponent(v)}/${g.time_from}/${g.time_to}`;
const time=s=>localInput(s)+':'+String(new Date(s*1000).getSeconds()).padStart(2,'0');

function download(blob,ext) {
  const a=document.createElement('a');
  a.href=URL.createObjectURL(blob);a.download='TraceLens-graph.'+ext;a.click();
  setTimeout(()=>URL.revokeObjectURL(a.href),2000);
}

// Compact domain investigations use lanes for endpoint activity, DNS and evidence.
function domainLanes(g){
  const root=g.nodes.find(n=>n.id===g.root);
  if(root.kind!=='domain')return null;
  const lanes={
    seed:[[427,277]],resolver:[[660,305]],client:[[193,261],[188,450]],
    device:[[157,142]],weak:[[4,450]],parent:[[6,59]],proc:[[437,102]],
    file:[[304,-9]],alert:[[675,80]],weakAlert:[[0,275]],case:[[773,471]],
    finding:[[362,475],[558,475]],fileIntel:[[552,-9]],ipIntel:[[825,228]]
  };
  const pos=new Map(),byId=new Map(g.nodes.map(n=>[n.id,n]));
  const outgoing=g.edges.filter(e=>e.kind==='resolves-to').map(e=>e.target);
  for(const n of g.nodes){
    const connected=g.edges.filter(e=>e.source===n.id||e.target===n.id);
    const weak=connected.every(e=>e.candidate);
    let key=n.kind;
    if(n.id===g.root)key='seed';
    else if(key==='host')key=weak?'weak':'device';
    else if(key==='process')key=connected.some(e=>e.kind==='spawn'&&e.source===n.id)?'parent':'proc';
    else if(key==='alert'&&weak)key='weakAlert';
    else if(key==='ip')key=outgoing.includes(n.id)?'resolver':'client';
    else if(key==='intel')key=({domain:'finding',ip:'ipIntel',file:'fileIntel'})[byId.get(connected[0]?.target)?.kind];
    const xy=lanes[key]?.shift();
    if(!xy)return null;
    pos.set(n.id,{x:xy[0],y:xy[1]});
  }
  return pos;
}

// Deterministic layout. Hold the seed in the centre and keep labels apart.
function positions(graph){
  const count=graph.nodes.length;
  const points=new Map(graph.nodes.map((n,i)=>{
    const angle=i*2.39996, d=115*Math.sqrt(i);
    return [n.id,{x:Math.cos(angle)*d*1.3,y:Math.sin(angle)*d}];
  }));
  const values=[...points.values()];
  for(let round=0;round<170;round++){
    for(const e of graph.edges){
      const a=points.get(e.source),b=points.get(e.target),dx=b.x-a.x,dy=b.y-a.y;
      const force=(1-165/Math.max(1,Math.hypot(dx,dy)))*.045;
      a.x+=dx*force;a.y+=dy*force;b.x-=dx*force;b.y-=dy*force;
    }
    for(let i=0;i<count;i++){
      const a=values[i];
      for(let j=0;j<i;j++){
        const b=values[j],dx=a.x-b.x,dy=a.y-b.y;
        const d=Math.max(1,Math.hypot(dx/1.6,dy));
        const force=(Math.max(0,115-d)*.25+Math.min(5,17000/d/d))/d;
        a.x+=dx*force;a.y+=dy*force;b.x-=dx*force;b.y-=dy*force;
      }
      a.x*=.988;a.y*=.976;
    }
    Object.assign(points.get(graph.root),{x:0,y:0});
  }
  return points;
}

function render(g){
  const coords=domainLanes(g)||positions(g);
  const symbols={domain:'globe',ip:'sources',process:'agent',host:'monitor',case:'cases',review:'watch',alert:'shield',intel:'intel',file:'memory'};
  const glyph=n=>'data:image/svg+xml;charset=utf-8,'+encodeURIComponent(icon(symbols[n.kind])
    .replace('<svg ','<svg xmlns="http://www.w3.org/2000/svg" width="20" height="20" ').replace('currentColor',shade(n)));
  const nodes=g.nodes.map(n=>({data:{...n,glyph:glyph(n),title:short(n),color:shade(n),shape:({host:'round-rectangle',
    process:'diamond',file:'hexagon',alert:'hexagon',intel:'round-diamond',case:'round-rectangle'})[n.kind]||'ellipse'},
    position:coords.get(n.id),classes:n.id===g.root?'seed':''}));
  const edges=g.edges.map(e=>({data:{...e,title:relations[e.kind]+(e.count>1?' ×'+e.count:'')},
    classes:[e.candidate?'uncertain':'',['query','connect','resolves-to','spawn','case','blocked','alert'].includes(e.kind)?'caption':'',
             e.kind==='traffic'?'arc':''].join(' ')}));
  return window.cytoscape({container:$('#gr-plane'),elements:[...nodes,...edges],minZoom:.12,maxZoom:3,
    layout:{name:'preset',padding:38},style:[
      {selector:'node',style:{width:34,height:34,shape:'data(shape)','background-color':'#142d44',
        'background-image':n=>n.data('glyph'),'background-width':16,'background-height':16,'background-opacity':.94,'border-color':'data(color)','border-width':2,label:'data(title)',
        'font-family':'system-ui','font-size':14,'font-weight':500,color:'#e0edf9','text-valign':'bottom','text-margin-y':7,
        'text-background-color':'#091627','text-background-opacity':.96,'text-background-padding':3}},
      {selector:'.seed',style:{width:49,height:49,'border-width':3,'background-width':24,'background-height':24,'underlay-color':'#59e2cf','underlay-padding':8,'underlay-opacity':.11}},
      {selector:'edge',style:{width:1.6,'line-color':'#517993','target-arrow-color':'#739eb2','target-arrow-shape':'triangle',
        'curve-style':'bezier','control-point-step-size':68,label:'','font-size':12,'font-family':'system-ui',
        color:'#acc5da','text-rotation':'autorotate','text-background-color':'#091627','text-background-padding':3,'text-background-opacity':1}},
      {selector:'.arc',style:{'curve-style':'unbundled-bezier','control-point-distances':148,'control-point-weights':.5}},
      {selector:'edge.caption,edge.picked,edge.bright,edge.hover',style:{label:'data(title)'}},
      {selector:'.uncertain',style:{'line-style':'dashed','line-color':'#da994e','target-arrow-color':'#da994e',color:'#ffbe77'}},
      {selector:'.fade',style:{opacity:.15}},
      {selector:'.bright',style:{width:3,'line-color':'#61ead5','target-arrow-color':'#61ead5',color:'#70f4dc','z-index':6}},
      {selector:'node:locked',style:{'border-style':'double','border-width':5}},
      {selector:'.picked',style:{'overlay-color':'#5ee2cf','overlay-opacity':.16,'overlay-padding':7,'z-index':8}},
    ]});
}

function vector(cy){
  const nodes=cy.nodes(':visible'), edges=cy.edges(':visible');
  const b=nodes.boundingBox();
  const parts=[`<svg xmlns="http://www.w3.org/2000/svg" viewBox="${b.x1-110} ${b.y1-90} ${b.w+220} ${b.h+180}" font-family="sans-serif">`,
    `<rect x="${b.x1-110}" y="${b.y1-90}" width="${b.w+220}" height="${b.h+180}" fill="#091627"/>`,
    '<defs><marker id="tip" markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto"><path d="M0 0L8 4L0 8Z" fill="#8db1ca"/></marker></defs>'];
  edges.forEach(e=>{
    const a=e.sourceEndpoint(),z=e.targetEndpoint(),mid=e.midpoint(),cp=e.controlPoints()?.[0];
    parts.push(`<path d="M${a.x} ${a.y} ${cp?'Q'+cp.x+' '+cp.y:'L'} ${z.x} ${z.y}" stroke="${e.data('candidate')?'#ffba71':'#739eb2'}" stroke-width="1.5" stroke-dasharray="${e.data('candidate')?'6 4':'none'}" fill="none" marker-end="url(#tip)"/>`,
      `<text x="${mid.x}" y="${mid.y-5}" font-size="11" text-anchor="middle" fill="#b8cfe2">${esc(e.data('title'))}</text>`);
  });
  nodes.forEach(n=>{
    const {x,y}=n.position();
    parts.push(`<circle cx="${x}" cy="${y}" r="17" fill="#112a41" stroke="${n.data('color')}" stroke-width="2"/>`,
      `<text x="${x}" y="${y+4}" font-size="11" text-anchor="middle" fill="#eff6ff">${kinds[n.data('kind')]}</text>`,
      `<text x="${x}" y="${y+38}" font-size="13" text-anchor="middle" fill="#eff6ff">${esc(n.data('title'))}</text>`);
  });
  return new Blob([...parts,'</svg>'],{type:'image/svg+xml'});
}

export function createGraphUI({api,state,route,toast}){
  let cy,g,scope,observer,depth,focus;
  function destroy(){
    observer?.disconnect();cy?.destroy();cy=null;
  }
  const node=id=>g.nodes.find(n=>n.id===id);
  function inspect(id,highlight=true){
    const element=cy.$id(id);
    if(!element.length)return;
    const n=node(id), e=g.edges.find(r=>r.id===id);
    cy.elements().removeClass('picked fade');
    if(highlight)cy.elements().removeClass('bright');
    element.addClass('picked');
    const ids=n?g.paths[id]||[]:[id];
    if(highlight)ids.forEach(k=>{const edge=cy.$id(k);if(!edge.data('candidate'))edge.addClass('bright')});
    const panel=$('#gr-detail');
    panel.scrollTop=0;
    if(n){
      $('#gr-nodes').value=n.id;
      const around=g.edges.filter(x=>(x.source===id||x.target===id)&&cy.$id(x.id).visible());
      panel.innerHTML=`<div class="gr-cap">${badge(kinds[n.kind],'blue')} ${badge(risks[n.risk],risk(n)?'orange':'outline')}</div>
        <h2>${esc(n.label)}</h2><small>${n.provider?esc(sources[n.provider])+' · ':''}${n.pid?'PID '+esc(n.pid)+' · ':''}${around.length} 组关联</small>
        <div class="actions">${btn('pin',element.locked()?'取消固定':'固定节点',id)}${btn('isolate','仅看邻居',id)}
        ${n.value?`<a class="button small" href="${url('graph',n.value,g)}">设为起点</a>
        <a class="button small" href="#intel/${encodeURIComponent(n.value)}">情报</a><a class="button small" href="#exchange/export/${encodeURIComponent(n.value)}">交换预览</a>`:''}
        ${n.case_id?`<a href="#case/${n.case_id}">打开档案 ↗</a>`:''}</div>
        <h3>相邻关系</h3>${around.map(r=>`<button class="gr-ref" data-edge="${r.id}"><span>${esc(short(node(r.source===id?r.target:r.source)))}</span>
          <small>${relations[r.kind]} · ${r.count} 条 ${r.candidate?'· 待核实':''}</small></button>`).join('')||'<small>当前范围无可用关系</small>'}`;
    }else{
      panel.innerHTML=`<div class="gr-cap">${badge(sources[e.provider],'blue')} ${badge(e.candidate?'待核实':'直接记录',e.candidate?'orange':'green')}</div>
        <h2>${esc(short(node(e.source)))} → ${esc(short(node(e.target)))}</h2>
        <p>${relations[e.kind]} · ${e.count} 条记录</p>
        <small>${stamp(e.first)} 至 ${stamp(e.last)}</small>
        <div class="actions">${btn('pick','起始节点',e.source)}${btn('pick','目标节点',e.target)}</div>
        <h3>证据引用 ${e.count>12?'· 前 12 条':''}</h3>
        ${e.refs.map(r=>`<div class="gr-evidence"><strong>${stamp(r.time)}</strong>
          <small>${esc(r.type)} ${r.blocked===true?'· 已拦截':''} ${r.offset?'· 校时 '+r.offset+' 秒':''}</small>
          <code>${esc(r.ref)}</code>
          ${r.case_id?`<a href="#case/${r.case_id}/timeline/${r.snapshot_id}">打开档案 ${esc(r.evidence)} ↗</a>`:''}
          ${r.sha256?`<details><summary>摘要与来源</summary><code>${esc(r.sha256)}</code>${esc(r.event_id)}</details>`:''}
          ${['onedns','onesec','edr'].includes(e.provider)?btn('record','查看事件',r.ref):''}</div>`).join('')}`;
    }
  }

  function filter(){
    const source=$('#gr-src').value, mode=$('#gr-risk').value;
    cy.elements().show().removeClass('fade bright');
    let edges=cy.edges().filter(e=>(!source||e.data('provider')===source)&&
       (mode!=='risk'||g.risk_edges.includes(e.id())||[e.source(),e.target()].some(n=>risk(n.data())))&&
       (!Object.hasOwn(risks,mode)||[e.source(),e.target()].some(n=>n.data('risk')===mode))&&
       (mode!=='direct'||!e.data('candidate'))&&(!focus||e.source().id()===focus||e.target().id()===focus));
    cy.elements().removeClass('bright');
    if(mode==='risk')edges.filter(e=>!e.data('candidate')).addClass('bright');
    cy.edges().difference(edges).hide();
    const visible=edges.connectedNodes().union(cy.$id(focus||g.root));
    cy.nodes().difference(visible).hide();
    inspect(focus||g.root,false);
    $('#gr-count').textContent=visible.length+' 个节点 · '+edges.length+' 组关系';
    cy.fit(cy.elements(':visible'),40);
    if(cy.zoom()>1.4){cy.zoom(1.4);cy.center(cy.elements(':visible'));}
  }
  async function show(id,start,end,hops){
    if(!id){location.hash='fusion';return;}
    const version=state.routeVersion;
    const data=await api('/api/telemetry');
    const now=Math.floor(Date.now()/1000);
    const next=await api('/api/graph',{scope:data.scope,target:decodeURIComponent(id),
      time_from:start?Number(start):now-86400,time_to:end?Number(end):now,hops:Number(hops||1)});
    if(version!==state.routeVersion)return;
    g=next;scope=data.scope;depth=Number(hops||1);focus='';
    $('#main').innerHTML=`<div class="page-heading"><div><h1>证据关联</h1><p class="subtitle">${esc(scope.startsWith('demo:')?'合成演练':scope)} · 仅本地留存记录</p></div>
      <div class="actions"><a class="button" href="${url('fusion',g.target,g)}">${icon('clock')} 统一时间线</a>
        <a href="#exchange" class="button">${icon('exchange')} 情报交换</a></div></div>
      <form id="gr-query" class="panel fx-search">
        <label class="field">调查对象<input name="target" required value="${esc(g.target)}"></label>
        <label class="field">开始时间<input name="start" type="datetime-local" required step="1" value="${time(g.time_from)}"></label>
        <label class="field">结束时间<input name="end" type="datetime-local" required step="1" value="${time(g.time_to)}"></label>
        <button class="button primary" type="submit">${icon('search')} 查询图谱</button></form>
      <div class="gr-layout"><section class="panel"><div class="gr-toolbar">
        <h2>${icon('agent')} 关系图谱</h2>
        <select id="gr-depth" aria-label="查询范围"><option value="1">一跳关联</option><option value="2">两跳展开</option></select>
        <select id="gr-src" aria-label="证据来源"><option value="">全部来源</option>${[...new Set(g.edges.map(e=>e.provider))].map(k=>`<option value="${k}">${sources[k]}</option>`).join('')}</select>
        <select id="gr-risk" aria-label="风险过滤"><option value="">全部关系</option><option value="direct">仅直接记录</option><option value="risk">风险路径</option>${Object.entries(risks).map(([k,label])=>`<option value="${k}">${label}</option>`).join('')}</select>
        ${btn('reset','重置')}</div>
        <div class="gr-field"><div id="gr-plane" role="group" aria-label="关系图谱"></div>
        <div class="gr-zoom">${btn('out','−') }${btn('in','＋')}</div></div>
        <div class="gr-toolbar gr-legend"><small id="gr-count"></small><span>直接记录</span><span>待核实</span>
        <div class="actions">${['PNG','SVG','JSON'].map(k=>btn('save',k,k)).join('')}</div></div></section>
        <aside class="panel gr-aside"><div class="gr-top"><h2>影响范围</h2><small>${g.truncated?'结果已截断':'按留存记录关联'}</small>
        ${g.assets.map(a=>`<button class="gr-ref" data-edge="${a.id}"><strong>${esc(a.label)}</strong>${badge(a.confirmed?'有记录支持':'待核实',a.confirmed?'green':'orange')}</button>`).join('')||'<p class="subtitle">没有关联到稳定设备标识</p>'}</div>
        <div class="gr-top"><select id="gr-nodes" aria-label="选择节点">${g.nodes.map(n=>`<option value="${n.id}">${kinds[n.kind]} · ${esc(short(n))}</option>`).join('')}</select>
        <div id="gr-detail"></div></div></aside></div>
        <p class="subtitle">双击节点展开关联，点连线查看证据。当前有效情报单独叠加，时间窗口限定观测记录。待核实关系不参与路径推断。</p>`;
    cy=render(g);
    $('#gr-depth').value=String(depth);
    $('#gr-depth').onchange=()=>{location.hash=url('graph',g.target,g)+'/'+$('#gr-depth').value};
    const reveal=id=>{
      if(!cy.$id(id).visible()){focus='';$('#gr-src').value=$('#gr-risk').value='';filter()}
      inspect(id);
    };
    $('#gr-nodes').onchange=e=>reveal(e.target.value);
    $('#gr-src').onchange=$('#gr-risk').onchange=filter;
    $('.gr-aside').onclick=e=>{const trigger=e.target.closest('[data-edge]');if(trigger)reveal(trigger.dataset.edge)};
    cy.on('mouseover','edge',e=>e.target.addClass('hover'));
    cy.on('mouseout','edge',e=>e.target.removeClass('hover'));
    cy.on('tap','node,edge',e=>{inspect(e.target.id());if(e.target.isNode())$('#gr-nodes').value=e.target.id()});
    cy.on('dbltap','node',e=>{
      const n=e.target.data();
      if(n.value)location.hash=url('graph',n.value,g)+'/2';
      else {focus=n.id;filter();inspect(n.id)}
    });
    filter();inspect(g.root);
    observer=new ResizeObserver(()=>{if(cy){cy.resize();cy.fit(cy.elements(':visible'),32);if(cy.zoom()>1.4){cy.zoom(1.4);cy.center(cy.elements(':visible'))}}});
    observer.observe($('#gr-plane'));
  }
  function submit(v){
    const start=Date.parse(v.start)/1000,end=Date.parse(v.end)/1000;
    if(end<=start||end-start>2678400)throw new Error('请选择不超过 31 天的有效范围。');
    const hash=url('graph',v.target.trim(),{time_from:start,time_to:end})+'/'+depth;
    if(hash===location.hash)return route();
    location.hash=hash;
  }
  async function click(button){
    const name=button.dataset.action.slice(3),id=button.dataset.id;
    if(name==='pin'){
      const item=cy.$id(id);item.locked()?item.unlock():item.lock();inspect(id);
    }
    if(name==='pick')inspect(id);
    if(name==='isolate'){focus=id;filter();inspect(id)}
    if(name==='reset'){focus='';$('#gr-src').value=$('#gr-risk').value='';filter();inspect(g.root)}
    if(name==='in'||name==='out')cy.zoom({level:cy.zoom()*(name==='in'?1.22:.82),renderedPosition:{x:cy.width()/2,y:cy.height()/2}});
    if(name==='record'){
      const obj=await api('/api/graph/record',{scope,ref:id,time_from:g.time_from,time_to:g.time_to});
      const panel=$('#gr-detail');
      if(!panel||!button.isConnected)return;
      button.outerHTML=`<dl class="gr-record">${Object.entries(obj).filter(([key,v])=>v&&['name','process','pid','device_id','hostname','domain','answers','client_ip','dest_ip','path','hash','status','user'].includes(key)).map(([key,v])=>`<dt>${esc(key)}</dt><dd>${esc(v)}</dd>`).join('')}</dl>`;
    }
    if(name==='save'){
      if(!confirm('导出当前可见图谱，可能包含内部地址、设备和证据编号。仅限授权范围内使用。对外分享请使用情报交换的脱敏预览。'))return;
      const nodes=cy.nodes(':visible').map(n=>node(n.id())),edges=cy.edges(':visible').map(e=>e.data());
      const blob=id==='PNG'?cy.png({output:'blob',full:true,bg:'#091627',maxWidth:4000,maxHeight:4000}):
        id==='SVG'?vector(cy):new Blob([JSON.stringify({time_from:g.time_from,time_to:g.time_to,nodes,edges},null,2)],{type:'application/json'});
      download(blob,id.toLowerCase());toast('已生成 '+id+' 图谱');
    }
  }
  return {show,submit,click,destroy};
}
