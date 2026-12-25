export const esc = value => String(value ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
export function stamp(seconds) { return seconds ? new Date(seconds*1000).toLocaleString('zh-CN',{hour12:false}) : '未知'; }
export function localInput(seconds) {const date=new Date(seconds*1000); date.setMinutes(date.getMinutes()-date.getTimezoneOffset()); return date.toISOString().slice(0,16);}
export function badge(text,tone='') {return `<span class="badge ${tone}">${esc(text)}</span>`;}
export function inputField(label,name,value='',type='text',hint='',extra='') {return `<div class="field"><label for="${name}">${label}</label><input id="${name}" name="${name}" type="${type}" value="${esc(value)}" ${extra}>${hint?`<small>${hint}</small>`:''}</div>`;}

const shapes = {
  home:'M3 11 12 3l9 8v10h-6v-7H9v7H3z',
  sun:'M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
  moon:'M21 14a9 9 0 0 1-11-11A9.4 9.4 0 1 0 21 14Z',
  plus:'M12 5v14M5 12h14',
  activity:'M2 12h5l3-8 4 16 3-8h5',
  archive:'M3 4h18v5H3z M5 9v11h14V9 M9 13h6',
  check:'m4 12 5 5L20 6',
  alert:'M12 3 2 20h20L12 3Zm0 6v4m0 3v.2',
  columns:'M3 4h18v16H3z M9 4v16M15 4v16',
  help:'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0 M12 11v5m0-9v.3',
  tag:'M3 4h9l9 9-8 8L3 11z M7 8h.1',
  box:'M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5m-9 5v10',
  ops:'M3 3v18h18 M6 15l5-5 4 3 6-8 M16 5h5v5',
  desk:'M9 5H5a2 2 0 0 0-2 2v13h16v-5 M9 3h6v4H9z M7 13l3 3L21 5',
  playbooks:'M4 2h7v6H4z M14 16h7v6h-7z M7 8v10h4 M11 5h6v8 M14 10l3 3 3-3',
  evaluation:'M3 3v18h18 M7 16v-3 M12 16V7 M17 16v-6 M7 7l3-3 3 2 6-4',
  management:'M8 3h8v6H8z M3 15h7v6H3z M14 15h7v6h-7z M12 9v3 M6 15v-3h12v3',
  collab:'M12 2a3 3 0 1 1-.01 0M5 12a3 3 0 1 1-.01 0M19 12a3 3 0 1 1-.01 0M10 7l-3 5M14 7l3 5M8 17l4 4 4-4',
  exchange:'M3 8h18l-5-5M21 16H3l5 5',
  fusion:'M5 3v18M5 7h9M5 17h6M14 4h6v6h-6zM11 14h7v6h-7z',
  intel:'M12 2l8.6 5v10L12 22l-8.6-5V7z M12 7a5 5 0 1 0 .01 0 M12 10v4m-2-2h4',
  sources:'M3 6a9 3 0 1 0 18 0 9 3 0 1 0-18 0v12c0 4 18 4 18 0V6M3 12c0 4 18 4 18 0',
  memory:'M3 5q5-2 9 1 4-3 9-1v15q-5-2-9 0-4-2-9 0z M12 6v14',
  mcp:'M7 7l-5 5 5 5 M17 7l5 5-5 5 M14 4l-4 16',
  watch:'M12 2a10 10 0 1 0 10 10 M12 7a5 5 0 1 0 5 5 M12 12 21 3 M12 11v2',
  overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
  agent:'M12 3a3 3 0 1 1-.01 0 M5 15a3 3 0 1 1-.01 0 M19 15a3 3 0 1 1-.01 0 M10 8l-4 7m8-7 4 7M8 18h8',
  cases:'M3 6h7l2 2h9v12H3z M3 11h18',
  settings:'M3 6h4m4 0h10M3 12h10m4 0h4M3 18h5m4 0h9 M9 4a2 2 0 1 1-.01 0 M15 10a2 2 0 1 1-.01 0 M10 16a2 2 0 1 1-.01 0',
  search:'M17 17l5 5 M10.5 3a7.5 7.5 0 1 1-.01 0',
  arrow:'M4 12h16m-7-7 7 7-7 7',
  download:'M12 3v12m-5-5 5 5 5-5M4 15v5h16v-5',
  shield:'M12 2 4 5v6c0 5 4 9 8 11 4-2 8-6 8-11V5z M9 12l2 2 4-5',
  monitor:'M3 4h18v13H3z M12 17v3m-5 0h10',
  globe:'M12 2a10 10 0 1 0 .01 0 M2 12h20 M12 2c-6 5-6 15 0 20 6-5 6-15 0-20',
  clock:'M12 2a10 10 0 1 0 .01 0 M12 6v6l4 2',
  stop:'M5 5h14v14H5z',
  refresh:'M21 5v6h-6M3 19v-6h6 M20 10A8 8 0 0 0 5 7M4 14a8 8 0 0 0 15 3',
};
export function icon(name) {
  return `<svg class="icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" role="presentation"><path d="${shapes[name]}"/></svg>`;
}

export const examples = [
  ['192.0.2.10','财务终端','异常外连','追查远控域名和关联主机'],
  ['192.0.2.30','运维终端','授权运维','对照变更记录与扫描范围'],
  ['192.0.2.40','待核主机','证据不足','识别日志缺失和采集盲区'],
];
