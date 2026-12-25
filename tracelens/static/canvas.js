import {esc,icon} from './ui.js';

export const symbols={assign:'management',supply:'cases',approve:'shield',cosign:'collab',escalate:'clock',notify:'watch',start:'arrow',network:'globe',dns:'sources',endpoint:'monitor',intel:'intel',history:'memory',
 graph:'agent',agent:'agent',team:'collab',parallel:'management',merge:'fusion',if:'settings',switch:'management',
 filter:'search',foreach:'refresh',stop:'stop',report:'cases',score:'evaluation',gaps:'search',ai:'intel',
 archive:'cases',knowledge:'memory',stix:'exchange',impact:'shield',brief:'watch',extract:'search',review:'shield',
 remediation:'clock',fusion:'intel'};
export const category=k=>['start','stop'].includes(k)?'mint':['if','switch','merge','parallel','filter','foreach'].includes(k)?'amber':
 ['team','agent','review','ai','impact','fusion','extract','remediation'].includes(k)?'violet':
 ['report','archive','knowledge','gaps','score','stix'].includes(k)?'cyan':'blue';
export const glyph=k=>`<span class="pb-icon mg-${category(k)}">${icon(symbols[k]||'agent')}</span>`;
const $=id=>document.getElementById(id);
const width=174;
const height=n=>['start','stop','merge','parallel'].includes(n.type)?40:58;
const clamp=(x,lo,hi)=>Math.max(lo,Math.min(x,hi));
const clone=v=>JSON.parse(JSON.stringify(v));
const id=()=> 'n'+crypto.getRandomValues(new Uint32Array(2)).join('');
const control=(k,text)=>`<button type="button" class="button small" data-pb-canvas="${k}">${text}</button>`;

export function layout(book){
  const cy=window.cytoscape({headless:true,elements:[
    ...book.nodes.map(n=>({data:{id:n.id}})),
    ...book.edges.map(e=>({data:{source:e.source,target:e.target}}))
  ]});
  const ranks=new Map();
  for(let i=0;i<book.nodes.length;i++){
    let changed=false;
    cy.nodes().forEach(n=>{
      if(ranks.has(n.id()))return;
      const parents=n.incomers('node').map(p=>ranks.get(p.id()));
      if(parents.every(Number.isFinite)){ranks.set(n.id(),Math.max(-1,...parents)+1);changed=true}
    });
    if(!changed)break;
  }
  cy.destroy();
  if(ranks.size!==book.nodes.length)throw new Error('存在循环，先修正连线。');
  const levels=[];
  book.nodes.forEach(n=>(levels[ranks.get(n.id)]??=[]).push(n));
  let y=50;
  levels.forEach((layer,i)=>{
    layer.forEach((n,j)=>{
      n.x=Math.round(420+225*(j-(layer.length-1)/2));n.y=y;
    });
    y+=Math.max(...layer.map(height))+(['if','switch'].includes(layer[0].type)?56:35);
  });
  const tail=levels.slice(-4);
  if(levels.length>7&&tail.every(g=>g.length===1)&&tail.map(g=>g[0].type).join(',')==='review,report,score,stop'){
    const first=tail[0][0];
    tail.forEach(([n],i)=>{n.x=420+(i===0?0:i===1?1:i===2?1:0)*220;n.y=first.y+(i>1?94:0)});
  }
}

export function canvasShell(editable){
  return `<div class="pb-field" id="pb-field"><div class="pb-world" id="pb-world"></div>
     <div class="pb-zoom">${control('out','−')}<span id="pb-scale"></span>${control('in','＋')}${control('fit','适应')}
     ${editable?control('layout','自动布局'):''}</div>
     <span class="pb-wire-note" hidden id="pb-wire-note"></span></div>`;
}

export function createCanvas(book,meta,edit,select,changed,toast,run=null){
  const root=$('pb-field'),world=$('pb-world'),titles=Object.assign({},...Object.values(meta.groups));
  let zoom=1,x=0,y=0,selected='',link=null,drag=null;
  const past=[],future=[];
  const find=k=>book.nodes.find(n=>n.id===k);
  const transform=()=>{
    world.style.transform=`translate(${x}px,${y}px) scale(${zoom})`;
    $('pb-scale').textContent=Math.round(zoom*100)+'%';
  };
  const fit=()=>{
    if(!book.nodes.length){zoom=1;x=0;y=0;transform();return}
    const xs=book.nodes.map(n=>n.x),ys=book.nodes.map(n=>n.y);
    const w=Math.max(...xs)-Math.min(...xs)+width+64,h=Math.max(...ys)-Math.min(...ys)+135;
    zoom=clamp(Math.min(root.clientWidth/w,root.clientHeight/h),.2,1.15);
    x=(root.clientWidth-(Math.max(...xs)+Math.min(...xs))*zoom)/2;
    y=(root.clientHeight-30-(Math.max(...ys)+Math.min(...ys))*zoom)/2;
    transform();
  };
  const scale=(delta,cx=root.clientWidth/2,cy=root.clientHeight/2)=>{
    const next=clamp(zoom*delta,.2,2.2);
    x=cx-(cx-x)*next/zoom;y=cy-(cy-y)*next/zoom;zoom=next;transform();
  };
  function remember(previous=clone(book)){
    if(edit)run=null;
    past.push(previous);if(past.length>60)past.shift();future.length=0;
    changed();
  }
  function change(fn){
    const old=clone(book);fn();remember(old);draw();select(selected);
  }
  function output(n,port){
    const keys=Object.keys(meta.ports[n.type]);
    return [n.x+width*((keys.indexOf(port)+1)/(keys.length+1)-.5),n.y+height(n)/2];
  }
  function paths(){
    return `<svg class="pb-wires" width="1" height="1" overflow="visible"><defs>
      ${['normal','live','muted','focus'].map(k=>`<marker id="pb-tip-${k}" markerWidth="6" markerHeight="6" refX="5" refY="3" orient="auto"><path class="${k}" d="M0 0L6 3L0 6Z"/></marker>`).join('')}</defs>
      ${book.edges.map((e,i)=>{
        const a=find(e.source),b=find(e.target);
        const horizontal=a.y===b.y;
        const dir=b.x>a.x?1:-1;
        const [sx,sy]=horizontal?[a.x+dir*width/2,a.y]:output(a,e.port);
        const tx=horizontal?b.x-dir*(width/2+4):b.x,ty=horizontal?b.y:b.y-height(b)/2-5;
        const mid=(sy+ty)/2;
        const d=horizontal?`M${sx} ${sy}L${tx} ${ty}`:`M${sx} ${sy}C${sx} ${mid} ${tx} ${mid} ${tx} ${ty}`;
        const picked=selected===a.id||selected===b.id;
        const active=run?.outputs[a.id]?.branch===e.port&&run?.tasks[b.id]?.status!=='skipped';
        const state=run?(active?'live':'muted'):picked?'focus':'normal';
        const label=meta.ports[a.type][e.port];
        return `<g data-wire="${i}"><path d="${d}" class="pb-stroke ${state}" marker-end="url(#pb-tip-${state})"/>
          <path d="${d}" class="pb-hit"/>
          ${label&&e.port!=='next'?`<text x="${(sx+tx)/2}" y="${mid-5}" text-anchor="middle">${esc(label)}</text>`:''}</g>`;
      }).join('')}</svg>`;
  }
  function position(el,n){
    el.style.left=(n.x-width/2)+'px';el.style.top=(n.y-height(n)/2)+'px';el.style.height=height(n)+'px';
  }
  function draw(){
    world.innerHTML=paths();
    for(const n of book.nodes){
      const el=document.createElement('div');
      el.className='pb-node '+(selected===n.id?'picked ':'')+(run?.tasks[n.id]?.status||'');
      const stat=meta.heat?.[n.id];
      if(stat)el.classList.add('op-'+stat.heat);
      el.dataset.node=n.id;position(el,n);
      const cfg=n.config, label=cfg.profile?meta.roles[cfg.profile]:cfg.team?meta.teams[cfg.team]:titles[n.type];
      const outputs=Object.entries(meta.ports[n.type]);
      el.innerHTML=`<button class="pb-node-title" type="button" aria-pressed="${selected===n.id}">${glyph(n.type)}<span>
        <b>${esc(n.label)}</b>${height(n)>45?`<small>${esc(stat?.caption||run?.outputs[n.id]?.summary||label||n.type)}</small>`:''}</span></button>
        ${n.type==='start'?'':'<span class="pb-input"></span>'}
        ${outputs.map(([k,v])=>`<button class="pb-pin" type="button" data-port="${k}" aria-label="从 ${esc(n.label)} 连接 · ${v}" title="${v}" ${edit?'':'disabled'}></button>`).join('')}`;
      el.querySelectorAll('.pb-pin').forEach((pin,i)=>pin.style.left=100*(i+1)/(outputs.length+1)+'%');
      world.append(el);
    }
    const note=$('pb-wire-note');
    note.hidden=!link;
    if(link)note.textContent='选择目标节点 · '+meta.ports[find(link.source).type][link.port]+'　Esc 取消';
    transform();
  }
  function choose(k){
    if(link&&k&&edit){
      const edge={...link,target:k};link=null;
      if(k===edge.source||find(k).type==='start'){toast('不能连接自身或调查起点。',true);draw();return}
      change(()=>{
        if(find(edge.source).type!=='parallel')book.edges=book.edges.filter(e=>e.source!==edge.source||e.port!==edge.port);
        if(!book.edges.some(e=>e.source===edge.source&&e.port===edge.port&&e.target===k))book.edges.push(edge);
      });return;
    }
    link=null;selected=k;draw();select(k);
  }
  function connect(source,port){
    if(!find(source)||!Object.hasOwn(meta.ports[find(source).type],port))return;
    link={source,port};selected=source;draw();select(source);
  }
  function insert(kind,cx,cy,src){
    if(!edit||!Object.hasOwn(titles,kind))return;
    const config={assign:{minutes:60},supply:{minutes:60},approve:{minutes:60,independent:false},
      cosign:{minutes:60,reviewers:[],independent:true},if:{test:'before_block'},filter:{rule:'high'},agent:{profile:'network'},ai:{profile:'reviewer'},
      team:{team:'standard'},foreach:{profile:'intel',limit:5},network:{refresh:false}};
    const n=src?clone(src):{type:kind,label:titles[kind],config:config[kind]||{}};
    n.id=id();n.x=Math.round(cx??(root.clientWidth/2-x)/zoom);n.y=Math.round(cy??(root.clientHeight/2-y)/zoom);
    while(book.nodes.some(t=>Math.abs(t.x-n.x)<90&&Math.abs(t.y-n.y)<34)){n.x+=26;n.y+=46}
    selected=n.id;link=null;change(()=>book.nodes.push(n));
  }
  function command(cmd,key){
    try{
      if(cmd==='in'||cmd==='out')return scale(cmd==='in'?1.18:.85);
      if(cmd==='fit')return fit();
      if(!edit)return;
      if(cmd==='layout'){change(()=>layout(book));fit()}
      if(cmd==='undo'||cmd==='redo'){
        const from=cmd==='undo'?past:future,to=cmd==='undo'?future:past;
        if(!from.length)return;
        to.push(clone(book));Object.assign(book,from.pop());link=null;
        if(!find(selected))selected='';draw();select(selected);changed();
      }
      if(cmd==='remove'&&selected){
        change(()=>{book.nodes=book.nodes.filter(n=>n.id!==selected);
          book.edges=book.edges.filter(e=>e.source!==selected&&e.target!==selected);selected='';link=null});
      }
      if(cmd==='copy'&&find(selected)){
        const n=find(selected);insert(n.type,n.x+37,n.y+74,n);
      }
      if(cmd==='unlink')change(()=>book.edges.splice(+key,1));
    }catch(e){toast(e.message,true)}
  }
  function keydown(e){
    if($('dialog').open||e.target.closest('input,textarea,select'))return;
    if(e.key==='Escape'){link=null;draw()}
    if((e.ctrlKey||e.metaKey)&&e.key.toLowerCase()==='z'){e.preventDefault();command(e.shiftKey?'redo':'undo')}
    if((e.key==='Delete'||e.key==='Backspace')&&edit&&selected){e.preventDefault();command('remove')}
  }
  root.addEventListener('wheel',e=>{
    e.preventDefault();const box=root.getBoundingClientRect();
    scale(e.deltaY>0?.91:1.1,e.clientX-box.left,e.clientY-box.top);
  },{passive:false});
  root.onpointerdown=e=>{
    if(e.button!==0||e.target.closest('.pb-zoom,[data-wire]'))return;
    const node=e.target.closest('[data-node]'),pin=e.target.closest('[data-port]');
    const item=node&&find(node.dataset.node);
    drag={cx:e.clientX,cy:e.clientY,x,y,item,node,px:item?.x,py:item?.y,port:pin?.dataset.port,old:edit&&item?clone(book):null};
    root.setPointerCapture(e.pointerId);
  };
  root.onpointermove=e=>{
    if(!drag)return;
    const dx=e.clientX-drag.cx,dy=e.clientY-drag.cy;
    if(Math.abs(dx)+Math.abs(dy)<5&&!drag.moved)return;
    drag.moved=true;
    if(drag.port)return;
    if(drag.item&&edit&&!link){
      const n=drag.item;n.x=Math.round(clamp(drag.px+dx/zoom,-50000,50000));n.y=Math.round(clamp(drag.py+dy/zoom,-50000,50000));
      position(drag.node,n);world.querySelector('.pb-wires').outerHTML=paths();
    }else if(!drag.item){x=drag.x+dx;y=drag.y+dy;transform()}
  };
  root.onpointerup=e=>{
    if(!drag)return;
    const d=drag;drag=null;
    if(d.port){
      const dest=document.elementFromPoint(e.clientX,e.clientY)?.closest('[data-node]')?.dataset.node;
      connect(d.item.id,d.port);if(d.moved&&dest&&dest!==d.item.id)choose(dest);return;
    }
    if(d.item&&d.moved&&edit&&!link)remember(d.old);
    if(!d.moved||d.item)choose(d.item?.id||'');
  };
  root.onpointercancel=()=>{drag=null};
  root.onclick=e=>{
    const act=e.target.closest('[data-pb-canvas]'),wire=e.target.closest('[data-wire]');
    if(act)command(act.dataset.pbCanvas);
    if(wire&&edit&&confirm('移除这条连线？'))command('unlink',wire.dataset.wire);
    if(e.detail===0&&e.target.closest('[data-node]')){
      const k=e.target.closest('[data-node]').dataset.node,port=e.target.closest('[data-port]')?.dataset.port;
      if(port)connect(k,port);else choose(k);
    }
  };
  root.ondragover=e=>{if(edit)e.preventDefault()};
  root.ondrop=e=>{
    e.preventDefault();const box=root.getBoundingClientRect();
    insert(e.dataTransfer.getData('text/plain'),(e.clientX-box.left-x)/zoom,(e.clientY-box.top-y)/zoom);
  };
  document.addEventListener('keydown',keydown);
  const observer=new ResizeObserver(fit);
  observer.observe(root);
  if(edit&&book.nodes.length)selected=book.nodes.find(n=>n.type==='if')?.id||book.nodes[0].id;
  draw();fit();select(selected);
  return {insert,command,choose,connect,change,update(next){run=next;draw();select(selected)},
    destroy(){observer.disconnect();document.removeEventListener('keydown',keydown)}};
}
