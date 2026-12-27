// Render all project data as text nodes. The only SVG paths below are fixed interface icons.
const paths = {
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  send: 'M3 11 21 3l-7 18-3-7-8-3ZM11 14 21 3',
  plus: 'M12 5v14M5 12h14',
  repo: 'M5 18V5a2 2 0 0 1 2-2h12v14H7a2 2 0 0 0 0 4h12v-4M9 7h6',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  shield: 'M12 2l8 3v6q0 7-8 11-8-4-8-11V5zM8 12l3 3 5-6',
  budget: 'M21 8V6H5a2 2 0 0 1 0-4h13v4M3 4v15a2 2 0 0 0 2 2h16V8M21 11h-5v5h5',
  lab: 'M9 3h6m-5 0v7L4 19q-.6 2 2 2h12q2.6 0 2-2l-6-9V3M8 14h8',
  license: 'M5 3h14v12H5zM9 15v7l3-2 3 2v-7M9 7h6M9 11h4',
  layers: 'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  clock: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM12 6v6l4 2',
  terminal: 'M3 5h18v14H3zM7 9l3 3-3 3M13 15h4',
  refresh: 'M21 11a9 9 0 0 0-16.5-4L3 9m0-5v5h5M3 13a9 9 0 0 0 16.5 4l1.5-2m0 5v-5h-5',
  play: 'M6 4l14 8-14 8z',
  left: 'M19 12H5m6-6-6 6 6 6',
  right: 'M5 12h14m-6-6 6 6-6 6',
  chevron: 'M9 6l6 6-6 6',
  down: 'M6 9l6 6 6-6',
  close: 'M5 5l14 14M19 5 5 19',
  menu: 'M3 6h18M3 12h18M3 18h18',
  search: 'M17 10.5a6.5 6.5 0 1 1-13 0 6.5 6.5 0 0 1 13 0ZM15 15l6 6',
  ok: 'M5 12l4 4L19 6',
  alert: 'M12 3L2 21h20zM12 10v4m0 3.5v.2',
  info: 'M22 12a10 10 0 1 1-20 0 10 10 0 0 1 20 0ZM12 11v6M12 7v.2',
  copy: 'M9 9h12v12H9zM15 6V3H3v12h3',
  branch: 'M6 2v14m3 3a3 3 0 1 1-6 0 3 3 0 0 1 6 0zm12-14a3 3 0 1 1-6 0 3 3 0 0 1 6 0zm-3 3q0 8-10 9',
  lock: 'M5 10h14v11H5zM8 10V7a4 4 0 0 1 8 0v3m-4 5v2',
  next: 'M2 7h13m-4-4 4 4-4 4M22 17H9m4-4-4 4 4 4',
  calendar: 'M3 5h18v16H3zM3 10h18M8 3v4m8-4v4M7 14h3m3 0h3m-9 3h3',
  gate: 'M4 12h4l3 4L20 6M3 20h18',
};

export const $ = (id) => document.getElementById(id);
export const states = {
  healthy:'通过', blocked:'有阻断', unavailable:'未完成', unscanned:'未巡检', stale:'待重建',
  disabled:'已停用', advisory:'发布提示', skipped:'不适用', pass:'通过', fail:'需处理',
  ok:'已读取', partial:'部分数据', error:'出错', due:'待复查', pending:'进行中',
};
export const changes = {
  baseline:'建立基线', changed:'工作树有变化', unchanged:'结果稳定', regressed:'新增阻断',
  new:'首次发现', coverage_lost:'检查范围缩小', improving:'部分解决', persisting:'仍有阻断',
  recovered:'已恢复', unavailable:'未取得结果',
};
export const gates = {
  dlp_privacy:'隐私与资产', workflow_supply_chain:'工作流', license_ast_boundary:'许可边界',
  sponsor_catalog:'赞助目录', governance_pack:'治理文件', clean_genesis_export:'首次公开历史',
};
export function h(tag, cls, ...children) {
  const node = document.createElement(tag);
  if (cls) node.className = cls;
  node.append(...children.flat(Infinity).filter(v => v !== null && v !== undefined && v !== false));
  return node;
}
export function icon(name, size = 18) {
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
  for (const [key,value] of Object.entries({
    width:size, height:size, viewBox:'0 0 24 24', fill:'none', stroke:'currentColor',
    'stroke-width':'1.8', 'stroke-linecap':'round', 'stroke-linejoin':'round', 'aria-hidden':'true',
  })) svg.setAttribute(key, String(value));
  const path = document.createElementNS(svg.namespaceURI,'path');
  path.setAttribute('d', paths[name]);
  svg.append(path);
  return svg;
}
export function btn(label, handler, style = 'secondary', symbol) {
  const b = h('button', 'button '+style, symbol && icon(symbol, 16), label);
  b.type = 'button';
  b.addEventListener('click', handler);
  return b;
}
export function link(text, href, cls, glyph) {
  const a = h('a', cls, glyph && icon(glyph), text);
  a.href = href;
  return a;
}
export function tag(code, label) {
  return h('span','tag '+code, label || states[code] || code);
}
export function kv(rows) {
  return h('dl','kv', rows.map(([k,v]) => [h('dt','',k), h('dd','',v ?? '—')]));
}
export function gridTable(headings, rows) {
  const table = h('table','data',h('thead','',h('tr','',headings.map(t=>h('th','',t)))),
    h('tbody','', rows.map(cells=>h('tr','',cells.map(v=>h('td','',v ?? '—'))))));
  const wrapper = h('div','table-wrap',table);
  wrapper.tabIndex = 0;
  return wrapper;
}
export function panel(title, body, extra = null, cls = '') {
  return h('section','panel '+cls, h('header','panel-heading', h('h2','',title),extra), body);
}
export function title(name, desc, acts = null) {
  return h('div','page-heading',h('div','',h('h1','',name), desc && h('p','subtitle',desc)), acts);
}
export function stamp(iso, type = 'date') {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return '—';
  const hm = d.toLocaleTimeString('zh-CN',{hour12:false,hour:'2-digit',minute:'2-digit'});
  if (type === 'time') return hm;
  const day = (d.getMonth()+1)+'月'+d.getDate()+'日';
  return (type === 'full' ? d.getFullYear()+'年' : '') + day + ' ' + hm;
}
export function hint(text, tone = '') {
  return h('div','hint '+tone,icon(tone==='warn' ? 'alert' : 'info',17),h('span','',text));
}
export function empty(text) {
  return h('p','empty',text);
}
export function showDialog(title, content) {
  const dialog = $('dialog');
  const close = btn('关闭',()=>dialog.close(),'subtle','close');
  dialog.replaceChildren(h('header','panel-heading',h('h2','',title),close),content);
  dialog.querySelector('h2').id = 'dialog-title';
  if (!dialog.open) dialog.showModal();
}
let timer;
export function toast(text, error = false) {
  clearTimeout(timer);
  const root = $('toast');
  root.className = error ? 'bad' : '';
  const close = btn('',()=>root.replaceChildren(),'subtle','close');
  close.setAttribute('aria-label','关闭提示');
  root.replaceChildren(icon(error ? 'alert' : 'ok'), h('span','',text),close);
  timer = setTimeout(()=>root.replaceChildren(), error ? 9500 : 4700);
}
export function snippet(text) {
  const code = h('pre','',text);
  const copy = btn('复制',async()=>{
    try {
      await navigator.clipboard.writeText(text);
      toast('已复制到剪贴板');
    } catch {
      const sel = window.getSelection();
      sel.selectAllChildren(code);
      toast('已选中内容，请按 Ctrl+C 复制。');
    }
  },'subtle','copy');
  return h('div','snippet',code,copy);
}
let serverInstance;
export async function api(path, body, signal, operator='') {
  if (body && !serverInstance) throw new Error('尚未连接 Warden 服务。');
  const res = await fetch('/api/'+path,{
    method:body ? 'POST':'GET', cache:'no-store', signal,
    headers:{...(body ? {'Content-Type':'application/json','X-Warden-Instance':serverInstance} : {}),
             ...(operator && (path.startsWith('ops') || path.startsWith('promo/')) ? {'X-Warden-Operator':operator} : {})},
    redirect:'error',
    body:body ? JSON.stringify(body) : undefined,
  });
  const instance=res.headers.get('X-Warden-Instance');
  if (serverInstance && instance!==serverInstance) {
    window.dispatchEvent(new Event('warden:restarted'));
    throw new Error('服务已更换，请重新加载后核对项目。');
  }
  if (!instance && path==='fleet') throw new Error('当前端口的服务版本不兼容，请启动新版 Warden 后使用新地址。');
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || '请求失败 ('+res.status+')');
  if (path==='fleet') {
    if (data.server_instance!==instance) throw new Error('服务标识不一致，请重新加载页面。');
    serverInstance=instance;
  }
  return data;
}
