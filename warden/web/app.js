import { $, h, icon, btn, tag, link, panel, title, kv, empty, hint, stamp, toast, showDialog,
         states, gates, changes, snippet, api } from './ui.js';
import { detail } from './details.js';

const sections = {
  overview:['项目详情','pulse'], security:['检查明细','shield'], budget:['预算演练','budget'],
  lab:['策略实验室','lab'], sponsors:['赞助与许可','license'], slimming:['迁移预览','layers'],
};
const labels = {fleet:'项目巡检', connect:'接入项目', ops:'AI 运维', promotion:'推广发布'};
const watchNames = {
  off:'手动巡检', running:'正在值守', waiting:'值守中', restart_required:'等待重启',
  error:'值守异常', stopped:'值守已停止',
};
let registry, screen = 'fleet', chosen = '', project = '', scope = 0, turn = 0;
let controller, filter = 'all', query = '', batch = false, drawing = false;
let updateHeader, shownSnapshot, remoteSample, replaced=false;
const active = new Set();
const pendingRequests = new Set();
const address = (id, view='overview') => '#/project/'+encodeURIComponent(id)+'/'+view;
const launcher = () => registry.launch.user_service ? '~/.local/share/warden/bin/warden' : registry.launch.use_script ? '.\\warden.ps1' :
  registry.launch.windows ? 'python -m warden' : 'python3 -m warden';
const quotePath = path => "'" + path.replaceAll("'",registry.launch.windows ? "''" : "'\\''") + "'";
const rowFor = id => registry.projects.find(p => p.id === id);

function menu(open) {
  $('rail').classList.toggle('open',open);
  $('shade').hidden = !open;
  $('menu').setAttribute('aria-expanded', String(open));
  if (open) $('close-menu').focus();
}
function nav() {
  const host = $('navigation');
  const item = (label, url, glyph, selected=false) => {
    const a = link(label,url,'nav-item'+(selected?' selected':''),glyph);
    if (selected) a.setAttribute('aria-current','page');
    return a;
  };
  const primary = item(labels.fleet,'#/fleet','grid',screen==='fleet');
  primary.append(h('span','rail-count',registry.counts.total));
  host.replaceChildren(primary,item(labels.connect,'#/connect','plus',screen==='connect'));
  if (registry.operations_supported)
    primary.after(item(labels.ops,'#/ops','pulse',screen==='ops'));
  if (registry.promotion_supported)
    host.append(item(labels.promotion,'#/promotion','send',screen==='promotion'));
  const available = registry.projects.filter(p=>p.enabled);
  if (available.length) {
    const id = project || (rowFor(chosen)?.enabled ? chosen : '');
    const select = h('select','',available.map(p=>{
      const opt = h('option','',p.name);
      opt.value = p.id;
      return opt;
    }));
    if (!id) {
      const prompt=h('option','','选择已启用项目');
      prompt.value=''; prompt.disabled=true; select.prepend(prompt);
    }
    select.value=id;
    select.setAttribute('aria-label','切换项目');
    select.onchange = () => {
      if(screen==='promotion'){
        const next=select.value; select.value=id;
        window.dispatchEvent(new CustomEvent('promotion:project',{detail:next}));
      }else location.hash = address(select.value,sections[screen]?screen:'overview');
    };
    host.append(h('label','project-select',h('span','','项目工作区'),
      h('span','select-box',icon('repo',16),select,icon('down',15))));
    if (id) {
      const extra=document.createElement('details');
      extra.append(h('summary','nav-item','高级工具'));
      for (const [key,[label,glyph]] of Object.entries(sections)) {
        const advanced=!['overview','security'].includes(key);
        if (advanced && screen===key) extra.open=true;
        (advanced?extra:host).append(item(label,address(id,key),glyph,screen===key));
      }
      host.append(extra);
    }
  }
  const watch=registry.watch, scheduled=registry.review?.scheduled?.length;
  const service = btn(h('span','',h('strong','',scheduled?'调度器在线':watchNames[watch.state]),
    h('small','',scheduled?'定时复查 '+scheduled+' 个项目':'本地工作树巡检')),
    showWatch,'service',scheduled || watch.alive ? 'pulse':'terminal');
  service.append(icon('chevron',15));
  $('service').replaceChildren(service);
  $('breadcrumbs').replaceChildren(link('工作区','#/fleet','crumb'), icon('chevron',14),
    ...(project && rowFor(project) ? [h('span','crumb-project',rowFor(project).name),icon('chevron',14)] : []),
    h('strong','',labels[screen] || sections[screen]?.[0] || '未找到页面'));
  $('sync').replaceChildren(icon('clock',15),'快照同步于 '+stamp(registry.generated_at,'time'));
  $('notice').replaceChildren();
  if (registry.restart_required)
    $('notice').append(hint('配置已更改或不可读取。页面保留旧记录，操作已暂停。请重启本机 Warden 服务。','warn'));
  else if (watch.last_error) $('notice').append(hint(watch.last_error,'warn'));
}
function showWatch() {
  const w=registry.watch, c=registry.maintenance;
  const body=h('div','dialog-body',kv([
    ['服务状态',watchNames[w.state]],['最近心跳',stamp(w.last_heartbeat)],
    ['下次检查到期列表',stamp(w.next_poll_at)],['巡检策略',c.adaptive?'自适应':'固定间隔'],
    ['常规间隔',c.base_hours+' 小时'],['单次超时',c.timeout_seconds+' 秒'],['每项目留存',c.retention+' 次'],
  ]));
  if (w.last_round) body.append(hint('最近一轮执行 '+w.last_round.executed+' 项，完成于 '+stamp(w.last_round.completed_at)+'。'));
  if (registry.review?.scheduled?.length)
    body.append(hint('运维调度器正在自动复查已登记的工作树，其他项目仍按本机巡检设置执行。'));
  else if (w.state==='off') {
    const base=registry.launch.registry;
    if (base) body.append(h('p','','若已有值守进程，请先将其关闭。在启动服务的目录执行以下命令。'),
      snippet(launcher()+' --config '+base+' serve --watch --port 0'));
    else body.append(h('p','','请在本机复用当前服务的启动命令，保留原有 --config 参数，并追加 --watch --port 0。'));
  }
  body.append(h('p','muted','值守每隔 '+w.poll_seconds+' 秒查看哪些项目到期，仅在本机进程运行时生效。Ctrl+C 停止服务。关掉浏览器不会停止进程。'));
  showDialog('本机巡检服务',body);
}
async function showReport() {
  const current=scope;
  try {
    const report=await api('report',null,controller.signal);
    if (current===scope) showDialog('巡检简报',h('div','dialog-body',
      h('p','muted','按处理优先级排列。简报包含项目 ID，分享前请先核对。'),snippet(report.markdown)));
  } catch(e) {
    if (current===scope && e.name!=='AbortError') toast(e.message,true);
  }
}
function showHistory(p) {
  const list=h('ol','history-list');
  const deltaText=(names)=> names.map(id=>gates[id] || id).join('、');
  for(const item of p.history) {
    const d=item.delta;
    const metrics=item.gates_total ? item.gates_passed+'/'+item.gates_total : '';
    list.append(h('li','',h('div','row wrap',tag(item.status),
      h('strong','',stamp(item.audited_at,'full')), h('span','muted',metrics)),
      h('p','', changes[item.change]+' · '+item.reason),
      d.added.length ? h('p','red','新增 '+deltaText(d.added)) : null,
      d.persisting.length ? h('p','muted','持续 '+deltaText(d.persisting)) : null,
      d.resolved.length ? h('p','green','解决 '+deltaText(d.resolved)) : null));
  }
  showDialog(p.name+'的近期记录',h('div','dialog-body',list));
}
function history(p) {
  if (!p.history.length) return h('span','muted','暂无记录');
  const points=h('span','points');
  for(const data of p.history.slice().reverse()) {
    const point=h('i',data.status);
    point.title=stamp(data.audited_at)+' '+states[data.status];
    points.append(point);
  }
  const b=btn([points,h('span','small',p.history.length+' 次')],()=>showHistory(p),'samples');
  b.setAttribute('aria-label',p.name+'的最近 '+p.history.length+' 次记录');
  return b;
}
function resultTag(p) {
  if (p.busy || active.has(p.id)) return tag('pending','巡检中');
  if (p.status==='healthy' && p.due) return tag('due');
  return tag(p.status);
}

function timeline(p) {
  const f=p.last, c=registry.maintenance;
  if (!f) return empty(p.action);
  const watch=(registry.watch.alive || registry.review?.scheduled?.includes(p.id)) && !registry.restart_required;
  const strip=h('div','schedule',
    h('div','',h('span','muted','最近一次'), h('strong','time',stamp(f.audited_at,'time')),h('small','',stamp(f.audited_at).split(' ')[0])),
    h('div','interval',h('span','',f.interval_hours+' 小时'), h('div','track'), h('small','',c.adaptive?'自适应间隔':'固定间隔')),
    h('div','',h('span','muted',p.due ? '已到期':'下次到期'),h('strong','time',stamp(f.next_due_at,'time')),h('small','',stamp(f.next_due_at).split(' ')[0])));
  const explain=h('p','',f.reason+'。');
  if (f.status==='healthy' && c.adaptive && f.clean) {
    const more=c.stable_runs-f.stable_streak%c.stable_runs;
    explain.append(f.interval_hours<c.max_hours ? '再稳定 '+more+' 轮后，间隔可延长至 '+Math.min(c.max_hours,f.interval_hours*2)+' 小时。' : '已达到最长间隔。');
  }
  return h('div','schedule-body',strip,explain,
    h('div','service-note',icon(watch?'pulse':'info',16),watch?'值守中，到期后会自动复查。':'手动模式，到期后需主动巡检。'));
}
function focusPanel(p) {
  if (!p) return h('div','');
  if (!p.enabled) return hint(p.name+' 已停用。若需恢复，请核对注册表并重新启动服务。');
  const f=p.last;
  const evid=h('div','evidence');
  if (f?.evidence.length) {
    for (const item of f.evidence) {
      const first=f.first_seen_at?.[item.id];
      evid.append(h('div','issue',icon('alert'),h('div','',h('strong','',gates[item.id]||item.label),
        h('p','',item.detail), first && h('small','muted','最早记录于 '+stamp(first,'full')))));
    }
    if (f.status==='unavailable' && f.last_valid_at)
      evid.append(h('p','muted','上次有效检查 '+stamp(f.last_valid_at)+(f.failed.length?'，当时有 '+f.failed.length+' 项阻断。':'。')));
  } else if (f) {
    const labels=f.expected.map(id=>h('span','gate-token',icon('ok',15),gates[id] || id));
    evid.append(h('div','gate-tokens',labels));
  }
  if (!f || f.status!=='healthy' || p.due || !f.clean) evid.append(h('p','action-note',p.action));
  const buttons=h('div','row wrap',link('查看项目',address(p.id),'button secondary','repo'));
  const audit=btn('单独巡检',()=>inspect(p.id,audit),'subtle','refresh');
  audit.disabled=locked(p);
  buttons.append(audit);
  const summary=h('div','project-focus',
    h('div','row wrap',resultTag(p),h('strong','',p.name)),
    f && h('p','branch',icon('branch',14),f.status==='unavailable'?'本轮无版本证据':(f.branch || '')+'  '+f.head_sha?.slice(0,8)),
    evid, buttons);
  return h('div','pair focus-pair',
    panel('巡检摘要', summary, f && h('span','small',changes[f.change])),
    panel('复查安排',timeline(p),btn('值守说明',showWatch,'text','clock')));
}
function locked(p) {
  return batch || active.has(p.id) || p.busy || !p.enabled || registry.restart_required;
}
function renderFleet() {
  const reg=registry, counts=reg.counts;
  const all=btn(batch?'巡检中…':'巡检全部',()=>runBatch(false),'primary','play');
  const due=btn('仅查到期 ('+counts.due+')',()=>runBatch(true),'secondary','clock');
  all.disabled=batch || !!active.size || !!counts.busy || !counts.enabled || reg.restart_required;
  due.disabled=all.disabled || !counts.due;
  const actions=h('div','row wrap fleet-actions',btn('巡检简报',showReport,'subtle','calendar'),due,all);
  const caption='已启用 '+counts.enabled+' 个项目，'+counts.blocked+' 个有阻断，'+counts.unavailable+' 个未完成采集。';
  const header=title('项目巡检',caption,actions);
  const filters=h('div','filter-tabs');
  const search=h('input','');
  search.type='search'; search.value=query; search.placeholder='搜索项目'; search.setAttribute('aria-label','搜索项目');
  const tools=h('div','tools',filters,h('label','search',icon('search',17),search));
  const body=h('div','fleet-body'), focus=h('div','');
  const tabs = {
    all:['全部',()=>true], issues:['工作树异常',p=>['blocked','unavailable'].includes(p.status)],
    due:['已到期',p=>p.due], disabled:['已停用',p=>!p.enabled],
  };
  function draw() {
    for (const button of filters.children) button.setAttribute('aria-pressed',String(button.dataset.filter===filter));
    const rows=reg.projects.filter(tabs[filter][1]).filter(p=>
      [p.name,p.id,p.repo_slug].join(' ').toLowerCase().includes(query.trim().toLowerCase()));
    if (!rows.length) {
      body.replaceChildren(empty(query?'没有找到匹配的项目。':'这个分类下暂无项目。')); focus.replaceChildren(); return;
    }
    if (!rows.some(p=>p.id===chosen)) {chosen=(rows.find(p=>p.enabled)||rows[0]).id;nav();}
    const list=h('div','fleet-rows');
    for(const p of rows) {
      const f=p.last;
      const pick=btn([h('span','repo-icon',icon('repo',20)),h('span','repo-text',
        h('strong','',p.name),h('small','',p.repo_slug || p.id))],()=>{
        const scroll=list.scrollTop;
        chosen=p.id; draw(); nav();
        body.querySelector('.fleet-rows').scrollTop=scroll;
        body.querySelector('.picked .pick')?.focus({preventScroll:true});
      },'pick');
      pick.setAttribute('aria-pressed',String(p.id===chosen));
      pick.setAttribute('aria-label','查看 '+p.name+' 摘要');
      const metric=f?.gates_total ? f.gates_passed+'/'+f.gates_total+' 项'+(f.lost?.length?' · 缺 '+f.lost.length+' 项':'') : states[p.status];
      const status=h('div','status-col',resultTag(p),h('small','',f?.gates_total?metric:stamp(f?.audited_at)));
      const next = h('div','next-col',h('strong','',p.enabled?(f ? stamp(f.next_due_at) : '等待首次巡检'):'—'),
        h('small','',f? (p.due?'已到复查时间':changes[f.change]) : ''));
      const enter= p.enabled ? link('详情',address(p.id),'detail-link') : h('span','muted','—');
      if(p.enabled) enter.append(icon('chevron',15));
      list.append(h('div','fleet-row'+(p.id===chosen?' picked':''),pick,status,
        h('div','recent-col',history(p)),next,enter));
    }
    body.replaceChildren(h('div','fleet-row row-head',['项目','最近结果','近期记录','复查时间',''].map(x=>h('span','',x))),list);
    focus.replaceChildren(focusPanel(rowFor(chosen)));
  }
  for (const [key,[label,match]] of Object.entries(tabs)) {
    const b=btn([label,h('span','',reg.projects.filter(match).length)],()=>{filter=key;draw();},'filter');
    b.dataset.filter=key; filters.append(b);
  }
  search.oninput=()=>{query=search.value;draw();};
  draw();
  const footer=h('div','table-foot',h('span','',icon('lock',14),'本地快照 · 目标仓库只读'),
    link('接入项目','#/connect','button text','plus'));
  const jobs = [];
  if (reg.review) {
    const {pending,ready}=reg.review;
    const status= h('div','review-band',h('span','review-flag',icon('pulse',18),'日常检查与任务'),
      tag(pending?'due':'healthy',pending+' 项待人工处理'),
      h('span','muted',ready+' 个候选补丁'),h('span','review-more','查看任务队列',icon('chevron',15)));
    jobs.push(link(status,'#/ops','review-link'));
  } else if (reg.review===null) {
    jobs.push(link('暂时无法读取任务，打开队列检查状态','#/ops','review-link','pulse'));
  }
  return [header,...jobs,h('section','panel fleet-panel',tools,body,footer),focus];
}
function connect() {
  const input=(label,example)=>{
    const node=h('input','input'); node.placeholder=example; node.autocomplete='off';
    return [h('label','field',label,node),node];
  };
  const [pathField,path]=input('Git 工作树完整路径',registry.launch.windows?'D:\\projects\\example':'/srv/projects/example');
  const [idField,id]=input('项目 ID','example-app');
  const [branchField,branch]=input('受信默认分支','main');
  branch.value='main';branchField.hidden=true;
  const base=registry.launch.user_service?'~/.config/warden/warden.json':registry.launch.registry, command=launcher();
  const extra=h('input',''); extra.type='checkbox'; extra.disabled=!base;
  const observe=h('input',''); observe.type='checkbox';
  const out=h('div','');
  function generate() {
    const key=id.value.trim(), root=path.value.trim();
    branchField.hidden=!observe.checked;
    out.replaceChildren();
    if (!/^[a-z0-9][a-z0-9_-]{1,63}$/.test(key) || rowFor(key) || !root || /[\r\n\x00]/.test(root)) {
      out.append(hint('请填写本机仓库路径和唯一的项目 ID。ID 为 2 至 64 位小写字母、数字、短横线或下划线，以字母或数字开头。'));
      return;
    }
    if(observe.checked && (!/^[A-Za-z0-9_][A-Za-z0-9_./-]{0,199}$/.test(branch.value.trim())||branch.value.trim()==='HEAD')) {
      out.append(hint('请填写受信默认分支名，命令会核对当前 Git 分支。'));return;
    }
    const combined=extra.checked&&base;
    const file=(combined&&registry.launch.user_service?'~/.config/warden/':'')+(combined?'warden.local-team-':'warden.local-')+key+'.json';
    const merge=extra.checked&&base?' --merge-with '+base:'';
    const ops=observe.checked?' --ops-observe --branch '+quotePath(branch.value.trim()):'';
    const cmd=command+' init --target '+quotePath(root)+' --id '+key+ops+merge+' --out '+file;
    out.append(h('h3','',registry.launch.windows?'在启动服务的目录用 PowerShell 执行':'在启动服务的目录用终端执行'),snippet(cmd),
      h('p','muted','只创建新文件。若文件名已用，请统一替换。核对配置后，先检查新增的项目。'),
      snippet(command+' --config '+file+(observe.checked&&!combined?' ops tick --target ':' maintain --target ')+key));
    if(combined && observe.checked)out.append(hint('候选配置保留原项目授权。请备份原注册表，核对后再替换配置并重启现有服务。不要重复启动调度器。'));
    else out.append(h('p','muted','用候选配置在空闲端口启动，打开终端打印的新地址。'),
      snippet(command+' --config '+file+' serve '+(observe.checked?'--ops ':'')+'--port 0'));
  }
  path.oninput=id.oninput=branch.oninput=extra.onchange=observe.onchange=generate;generate();
  return [title('接入项目','生成本机命令。页面不会读取输入的目录，也不会自动注册或修改项目。'),
    h('div','pair',panel('只读接入草稿',h('div','stack',pathField,idField,
      h('label','checkbox',observe,'加入 AI 运维，仅开启每日只读检查'),branchField,
      h('label','checkbox',extra,base?'合并当前注册表 '+base+' 中的项目':'当前注册表需手动指定合并路径'),
      h('p','muted',base?'默认仅试用新项目。合并时会在同一目录创建候选文件，原注册表保持不变。':'先试用独立配置。合并时请在命令中指定 --merge-with 原注册表路径，--out 需指向原注册表所在目录。'))),
      panel('生成与验证',out)),
    panel('新项目的默认策略',kv([['本地观察','工作流存在时检查，已登记的治理文件缺失时提醒。'],
      ['AI 操作','暂停，自动修改白名单为空。'],['GitHub','不读取远端。需要手动填写 repo_slug 后才可请求。']]))];
}

async function runBatch(dueOnly) {
  if (batch || active.size || registry.restart_required) return;
  batch=true;
  const local=scope;
  $('page').replaceChildren(...renderFleet());
  try {
    const r=await api('maintain',{due_only:dueOnly});
    if (scope===local) {
      const details=r.results.filter(x=>['storage_error','expired','busy'].includes(x.execution_status));
      toast('本轮巡检 '+r.executed+' 个项目'+(details.length?'，'+details.length+' 个未能保存或正在运行。':'。')+
        '有阻断 '+r.counts.blocked+' 个，未完成 '+r.counts.unavailable+' 个。', r.exit_code>0);
    }
  } catch(e) {
    if(scope===local) toast(e.message,true);
  } finally {
    batch=false;
    await refresh(false, true);
  }
}

async function inspect(id,button) {
  const p=rowFor(id);
  if(!p || locked(p)) return;
  const local=scope;
  active.add(id);
  button.disabled=true;
  button.textContent='巡检中…';
  if (screen==='fleet') $('page').replaceChildren(...renderFleet());
  try {
    const r=await api('targets/'+encodeURIComponent(id)+'/audit',{});
    if (scope===local && r.fresh_audit.target_id===id) {
      const f=r.fresh_audit.maintenance;
      toast(p.name+' · '+states[f.status]+'。'+f.action, f.status!=='healthy');
    }
  } catch(e) {
    if(scope===local) toast(e.message,true);
  } finally {
    active.delete(id);
    await refresh(false, true);
  }
}

async function drawProject() {
  const local=scope, id=project, section=screen;
  if (!rowFor(id)?.enabled) throw new Error('此项目未登记或已停用。');
  const url='targets/'+encodeURIComponent(id)+'/';
  const valid=()=>scope===local && project===id && screen===section;
  const data=await api(url+'overview',null,controller.signal);
  if (!valid()) return;
  if(data.target.id!==id || data.project.id!==id) throw new Error('项目记录不一致，请重新加载。');
  const target=data.project;
  const audit=btn('单独巡检',()=>inspect(id,audit),'primary','refresh');
  const actions=h('div','row wrap',link('返回总览','#/fleet','button subtle','left'),audit);
  const lead=title(section==='overview'?target.name:sections[section][0],
    section==='overview' ? (target.repo_slug || target.id) : target.name, actions);
  const horizon=h('div','info-strip');
  function paintHeader(row) {
    if (!valid() || !row || row.id!==id) return;
    const current=row.last;
    audit.disabled=locked(row);
    audit.replaceChildren(icon('refresh',16),active.has(id)||row.busy?'巡检中…':'单独巡检');
    const items=[resultTag(row),h('span','',current ? '本地快照 '+stamp(current.audited_at) : '暂无可用快照')];
    if (current) items.push(h('span','',(row.due?'已到期 ':'下次到期 ')+stamp(current.next_due_at)),
      btn('查看历史',()=>showHistory(row),'text','clock'));
    horizon.replaceChildren(...items);
  }
  paintHeader(target);
  async function send(action, body, button, receive) {
    if (!valid() || button.disabled || registry.restart_required) return;
    button.disabled=true;
    pendingRequests.add(button);
    button.setAttribute('aria-busy','true');
    try {
      const reply=await api(url+action,body,controller.signal);
      if (!valid()) return;
      const returned=reply.target_id || reply.ledger?.target_id;
      if (returned && returned!==id) throw new Error('返回项目不匹配，已忽略本次结果。');
      if (action==='github') remoteSample=reply;
      receive(reply);
    } catch(e) {
      if(valid() && e.name!=='AbortError') toast(e.message,true);
    } finally {
      pendingRequests.delete(button);
      if(valid()) {button.disabled=registry.restart_required;button.removeAttribute('aria-busy');}
    }
  }
  if (section==='overview' && remoteSample) data.github_telemetry=remoteSample;
  const body = await detail(section,data,send,controller.signal);
  if (!valid()) return;
  shownSnapshot=target.last?.snapshot_id;
  updateHeader=paintHeader;
  $('page').replaceChildren(lead,horizon,...body);
  if (registry.restart_required) {
    $('page').querySelectorAll('button').forEach(b=>{b.disabled=true;});
  }
}
function getRoute() {
  const parts=location.hash.split('/');
  project='';
  screen=parts[1] || 'fleet';
  if(screen==='project') {
    project=parts[2] || '';
    screen=parts[3] || 'overview';
    if(!Object.hasOwn(sections,screen) || !rowFor(project)?.enabled) {
      screen='fleet';project='';
    }
    if(project) chosen=project;
  } else if(!Object.hasOwn(labels,screen)) screen='fleet';
  if (screen==='ops' && !registry.operations_supported) screen='fleet';
  if (screen==='promotion' && !registry.promotion_supported) screen='fleet';
  if(!rowFor(chosen)?.enabled) chosen=registry.projects.find(p=>p.enabled)?.id || '';
}
async function draw(changed=false) {
  scope++;
  controller?.abort();
  controller=new AbortController();
  const local=scope;
  drawing=true;
  updateHeader=null;
  pendingRequests.clear();
  if(changed) {
    remoteSample=null;
    $('dialog').close();
    $('toast').replaceChildren();
    menu(false);
    window.scrollTo(0,0);
    $('content').focus({preventScroll:true});
  }
  getRoute();
  nav();
  document.title=(project?rowFor(project).name+' · ':'')+(sections[screen]?.[0] || labels[screen])+' · Warden';
  $('page').setAttribute('aria-busy','true');
  $('page').replaceChildren();
  try {
    if (screen==='fleet') $('page').replaceChildren(...renderFleet());
    else if (screen==='ops') {
      if (!$('ops-style')) {
        const sheet=h('link'); sheet.id='ops-style'; sheet.rel='stylesheet'; sheet.href='/ops.css';
        document.head.append(sheet);
      }
      const view=await import('./ops.js');
      if (local===scope) await view.renderOperations(registry,controller.signal,()=>refresh(true));
    }
    else if (screen==='promotion') {
      if (!$('promotion-style')) {
        const sheet=h('link');sheet.id='promotion-style';sheet.rel='stylesheet';sheet.href='/promotion.css';
        document.head.append(sheet);
      }
      const mod=await import('./promotion.js');
      if (local===scope) await mod.renderPromotion(registry,controller.signal,id=>{
        if(local===scope&&rowFor(id)?.enabled&&chosen!==id){chosen=id;nav()}
      });
    }
    else if (screen==='connect') $('page').replaceChildren(...connect());
    else {
      $('page').append(empty('正在读取项目记录…'));
      await drawProject();
    }
  } catch(e) {
    if(local===scope && e.name!=='AbortError') {
      $('page').replaceChildren(hint('无法读取项目。'+e.message,'warn'),btn('重新读取',()=>refresh(true),'secondary','refresh'));
    }
  } finally {
    if(local===scope) {drawing=false;$('page').setAttribute('aria-busy','false');}
  }
}
function version(data) {
  return JSON.stringify([data.restart_required,data.watch.state,data.review,
    data.projects.map(p=>[p.id,p.busy,p.due,p.last?.snapshot_id])]);
}
async function refresh(force=false,afterRun=false) {
  if (replaced) return;
  const request=++turn;
  const refreshButton=$('refresh');
  refreshButton.setAttribute('aria-busy','true');
  try {
    const fresh=await api('fleet');
    if (request!==turn) return;
    const previous=registry;
    registry=fresh;
    const projectRow=project && rowFor(project);
    const currentUpdated=projectRow && shownSnapshot!==projectRow.last?.snapshot_id;
    const actionChanged=previous && previous.restart_required!==fresh.restart_required;
    const changed=previous && version(previous)!==version(fresh);
    const needsFleet=screen==='fleet' && (force || changed || afterRun);
    const keepInput=['lab','connect'].includes(screen);
    const needsDetail=projectRow && !keepInput && !pendingRequests.size &&
        (force || (!['budget'].includes(screen) && currentUpdated));
    if (!previous || (!drawing && (needsFleet || needsDetail || (project && !updateHeader && force)
      || (screen==='ops' && (force || !$('dialog').open && !$('page').contains(document.activeElement)))))) {
      await draw(false);
    } else {
      $('sync').replaceChildren(icon('clock',15),'快照同步于 '+stamp(fresh.generated_at,'time'));
      if (previous.watch.state!==fresh.watch.state || previous.watch.last_error!==fresh.watch.last_error ||
          actionChanged || $('notice').dataset.disconnected) nav();
      if (projectRow && updateHeader && (!currentUpdated || keepInput || screen==='budget')) updateHeader(projectRow);
      if (registry.restart_required && project) {
        $('page').querySelectorAll('button').forEach(b=>{b.disabled=true;});
      }
    }
    delete $('notice').dataset.disconnected;
  } catch(e) {
    if (request!==turn || replaced) return;
    if(!registry) {
      $('page').replaceChildren(hint(e.message?.includes('版本') ? e.message : '无法连接本机 Warden 服务，请确认服务已启动。','warn'),
        btn('重试',()=>refresh(true),'secondary','refresh'));
      $('page').setAttribute('aria-busy','false');
    } else {
      $('notice').dataset.disconnected='true';
      $('notice').replaceChildren(hint('连接已中断。以下为上次显示的记录，请刷新并确认服务状态。','warn'));
    }
  } finally {if(request===turn) refreshButton.removeAttribute('aria-busy');}
}

$('menu').append(icon('menu')); $('menu').onclick=()=>menu(true);
$('close-menu').append(icon('close')); $('close-menu').onclick=()=>menu(false);
$('shade').onclick=()=>menu(false);
$('rail').onclick=e=>{if(e.target.closest('a'))menu(false);};
$('refresh').append(icon('refresh')); $('refresh').onclick=()=>screen==='promotion'?window.dispatchEvent(new Event('promotion:reload')):refresh(true);
document.querySelector('.skip').onclick=e=>{e.preventDefault();$('content').focus();};
document.addEventListener('keydown',e=>{if (e.key==='Escape' && !$('shade').hidden) menu(false);});
window.addEventListener('warden:restarted',()=>{
  replaced=true;
  controller?.abort();
  if (registry) registry.restart_required=true;
  $('dialog').close();
  $('page').querySelectorAll('button').forEach(b=>{b.disabled=true;});
  $('notice').replaceChildren(hint('服务已经重启，当前页面的操作已暂停。请先保留表单内容，重新加载后核对项目。','warn'),
    btn('重新加载',()=>location.reload(),'secondary','refresh'));
});
window.addEventListener('hashchange',()=>{if(registry && !replaced) draw(true);});
refresh();
setInterval(()=>{
  if (!document.hidden && !drawing && !$('dialog').open && !active.size && !batch &&
      !['INPUT','TEXTAREA','SELECT'].includes(document.activeElement.tagName)) refresh(false);
},15000);
