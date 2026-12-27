import { $, h, btn, link, icon, tag, panel, title, kv, empty, stamp, hint, showDialog, toast, snippet, api } from './ui.js';

const statuses = {
  queued:'已排队', running:'执行中', waiting:'等待重试', pending_approval:'待批准', ready:'补丁就绪',
  diagnosed:'已提交分析', failed:'执行失败', cancelled:'已取消', recovered:'已恢复', archived:'已归档',
  rejected:'已拒绝', succeeded:'已执行', unknown:'待核对', stale:'依据已变化', expired:'确认已过期',
  needs_review:'待复核', healthy:'正常', incident:'持续故障', suspect:'等待复查', recovering:'正在恢复',
  unconfigured:'尚未接入', error:'采集异常', rate_limited:'限流中', partial:'部分完成', ok:'已同步',
  attention:'有发现', blocked:'有阻断', unavailable:'未完成', unscanned:'待巡检', pending:'采集中',
  approved:'已批准', preparing:'准备环境', applying:'执行预设', cancelling:'正在取消', writing:'编写候选',
  testing:'执行校验', reviewing:'独立复审', revising:'针对性返工', diagnosing:'分析原因',
  accepted:'已采纳', declined:'未采纳', resolved:'已处理', note:'已记录', paused:'已暂停派工',
};
const kinds = {patch:'候选补丁', diagnose:'故障与问题分析', plan:'方案', action:'服务操作'};
const origins = {daily:'每日检查', gate:'项目巡检', issue:'Issue', pr:'PR', ci_failed:'CI 失败', ci_recovered:'CI 恢复',
  release:'版本发布', commit:'分支更新', incident:'健康告警', recovery:'恢复通知', repair:'故障复现',
  manual:'人工派工', retry:'人工重试', operator:'操作审批'};
const agents = {codex:'Codex',claude:'Claude Code',antigravity:'Antigravity'};
const modes = {observe:'仅观测',diagnose:'诊断与规划',patch:'可生成补丁'};
const actions = {restart:'重启',deploy:'部署',rollback:'回滚'};
const sections = {jobs:'任务队列', services:'服务与故障', approvals:'审批中心', team:'执行器与用量', projects:'项目档案'};
const fmt = n => n == null ? '未知' : Number(n).toLocaleString('zh-CN');
const profiles = {'python-unittest':'Python 单元测试','warden-json-parity':'翻译与占位符',
  'warden-daily-markdown':'文档链接','warden-daily-dependency':'依赖版本'};
const projectLabel = p => p.name===p.id?p.id:p.name+' · '+p.id;
const manualPaths = p => !p || !p.has_source || p.mode!=='patch' ? [] : p.paths.filter(s=>
  p.profile==='python3' ? s.endsWith('.py') : p.profile==='warden-json-parity' &&
  s.endsWith('.json') && !s.endsWith('package.json'));
const status = name => statuses[name] || name || '—';
const badge = code => tag(
  ['ready','healthy','ok','recovered','diagnosed','succeeded','approved'].includes(code) ? 'healthy' :
  ['incident','blocked','failed','error'].includes(code) ? 'blocked' :
  ['waiting','needs_review','suspect','attention','unknown','partial','pending_approval','stale'].includes(code) ? 'due' :
  ['queued','running','writing','testing','reviewing','revising'].includes(code) ? 'pending' : 'skipped',status(code));
const bar = (...items) => h('div','row wrap',...items);
const stack = (...items) => h('div','stack',...items);
const field = (label, control) => h('label','ops-field',h('span','',label),control);
function input(placeholder='', limit=160, lines=0) {
  const e=h(lines?'textarea':'input','input');
  if (lines) e.rows=lines;
  e.maxLength=limit; e.placeholder=placeholder; e.autocomplete='off';
  return e;
}
function select(name, choices) {
  const s=h('select','input',choices.map(([v,label])=>{
    const option=h('option','',label);option.value=v;return option;
  }));
  s.setAttribute('aria-label',name);
  return s;
}

let key='', expires, selected='', projectNames=[], cursors=[], anchor='', lastScreen='', attached='';
function lock() { key=''; clearTimeout(expires); }
window.addEventListener('pagehide',lock);
window.addEventListener('warden:restarted',lock);
window.addEventListener('hashchange',()=>{ if(!location.hash.startsWith('#/ops')) lock(); });
const route = section => '#/ops/'+section;

export async function renderOperations(registry,signal,refresh) {
  const screen=location.hash.split('/')[2] || 'jobs';
  if (attached !== registry.server_instance || lastScreen !== screen) {
    cursors=[];anchor='';lastScreen=screen;
    if (attached !== registry.server_instance) { lock(); selected='';attached=registry.server_instance; }
  }
  const view=Object.hasOwn(sections,screen)?screen:'jobs';
  const host=$('page');
  const call=(suffix='',body=null,token=key)=>api('ops'+suffix,body,signal,token);
  const query=new URLSearchParams();
  if(selected)query.set('target',selected);
  if(anchor)query.set('before',anchor);
  const data=await call(query.size ? '?'+query : '');
  if (signal.aborted) return;
  if(!selected)projectNames=data.projects.map(p=>[p.id,projectLabel(p)]);
  if (!data.unlocked) lock();
  const named=id=>data.projects.find(p=>p.id===id)?.name || id;
  const prefix = registry.launch.use_script ? '.\\warden.ps1' : registry.launch.windows ? 'python -m warden' : 'python3 -m warden';
  const config=registry.launch.registry || data.config_file;
  const base=registry.launch.user_service?'~/.local/share/warden/bin/warden':
    config && !/[\r\n]/.test(config) ? prefix+" --config '"+config.replaceAll("'",registry.launch.windows?"''":"'\\''")+"'" : '';
  const command=cmd=>base?snippet(base+' '+cmd):hint('在服务端复用启动时的命令和 --config 参数，将子命令替换为 '+cmd+'。');
  function safe(fn) {
    return async e=>{
      const b=e.currentTarget;
      if (b.disabled || signal.aborted) return;
      b.disabled=true;
      try { await fn(); }
      catch(err) {
        if(err.name!=='AbortError') {
          const message=err.message || '请求失败，请确认服务在线。';
          if ($('dialog').open) {
            const body=$('dialog').querySelector('.dialog-body');
            body.querySelector('.ops-error')?.remove();
            const errBox=hint(message,'warn');errBox.classList.add('ops-error');errBox.setAttribute('role','alert');
            body.prepend(errBox);$('dialog').scrollTop=0;
          } else toast(message,true);
        }
      } finally { b.disabled=false; }
    };
  }
  const action=(label,handler,cls='secondary',glyph)=>btn(label,safe(handler),cls,glyph);
  const popup=(heading,...children)=>showDialog(heading,h('div','dialog-body stack ops-dialog',...children));
  async function commit(suffix,body,message) {
    const result=await call('/'+suffix,body);
    if(signal.aborted)return;
    $('dialog').close();toast(result.created===false?'已找到相同任务，没有重复派工。':message);
    await refresh();
  }
  function confirm(label,desc,suffix,body) {
    popup(label,h('p','',desc),bar(action(label,()=>commit(suffix,body,'已记录操作。'),'primary'),
        btn('返回',()=>$('dialog').close())));
  }
  function login() {
    const password=input('粘贴当前服务的操作员密钥',100);
    password.type='password';password.autocomplete='new-password';password.spellcheck=false;
    const ok=action('解锁操作',async()=>{
      const candidate=password.value.trim();
      password.value='';
      if(!/^[A-Za-z0-9_-]{43,100}$/.test(candidate))throw new Error('请输入有效的操作员密钥。');
      await call('/unlock',{},candidate);
      if(signal.aborted)return;
      key=candidate;clearTimeout(expires);
      expires=setTimeout(()=>{lock();$('dialog').close();if(location.hash.startsWith('#/ops'))refresh();},15*60*1000);
      $('dialog').close();toast('已解锁，15 分钟后自动锁定。');await refresh();
    },'primary','lock');
    password.onkeydown=e=>{if(e.key==='Enter')ok.click();};
    popup('操作员验证',
      data.operator?hint('请读取服务端状态目录中的 operator.key。密钥只在本页内存中保留，离开运维页面后失效。'):
        stack(hint('该服务尚未创建密钥。请在运行服务的电脑上执行一次初始化。'),command('ops init-owner')),
      field('操作员密钥',password),bar(ok));
    password.focus();
  }
  function newJob(project,plan) {
    if (!key) return login();
    const available=data.projects.filter(p=>p.mode!=='observe' && !p.paused && (!plan || p.id===plan.target_id));
    if(!available.length)return popup('暂时无法派工',hint('请先为项目配置执行器与授权范围，或恢复已暂停的项目。'));
    const target=select('项目',available.map(p=>[p.id,projectLabel(p)]));
    if (available.some(p=>p.id===project)) target.value=project;
    const kind=select('任务类型',Object.entries(kinds).filter(([k])=>k!=='action'));
    kind.value='diagnose';
    const name=input('简述要解决的问题'), context=input('提供现象、范围与限制，不要填写凭据',5000,3);
    const accept=input('候选补丁必须填写可复核的验收标准',1200,2);
    const scope=h('div','stack'), reason=h('div');
    if(plan) {kind.value='patch';name.value=plan.title;context.value=plan.summary;}
    function choices() {
      const p=available.find(item=>item.id===target.value);
      const paths=manualPaths(p);
      const patchOpt=kind.querySelector('[value=patch]');
      patchOpt.disabled=!paths.length;
      kind.querySelector('[value=plan]').disabled=!p.has_source;
      if((patchOpt.disabled && kind.value==='patch') || (!p.has_source && kind.value==='plan'))kind.value='diagnose';
      if(plan) kind.disabled=true;
      const patch=kind.value==='patch';
      scope.hidden=!patch;scope.replaceChildren();
      if(patch) scope.append(h('strong','','允许修改的文件'),...paths.map((path,i)=>{
        const choice=h('input'); choice.value=path;choice.name='scope';
        choice.type=p.profile==='python3'?'checkbox':'radio';choice.checked=i===0||choice.type==='checkbox';
        return h('label','row',choice,h('code','',path));
      }));
      reason.replaceChildren(hint(!p.has_source?'此项目只接收无源码诊断。提交任务可能产生模型费用。':
        patch?'仅在临时副本生成补丁。通过测试与复审后，由你决定是否合并。':
        '执行器将读取已授权的上下文，返回分析或方案。任务可能产生真实模型费用。'));
    }
    target.onchange=kind.onchange=choices;choices();
    popup(plan?'按方案派工':'新建任务',field('项目',target),field('任务类型',kind),field('标题',name),
      field('背景',context),plan?stack(h('strong','','同步交给工程会话的步骤'),
        h('ol','',plan.evidence.steps.map(t=>h('li','',t)))):null,
      scope,field('验收标准',accept),reason,bar(action('确认派工',()=>{
        const paths=Array.from(scope.querySelectorAll('input:checked'),el=>el.value);
        if(kind.value==='patch' && !paths.length)throw new Error('请至少勾选一个允许修改的文件。');
        if(plan && kind.value!=='patch')throw new Error('该项目未启用候选补丁。');
        return commit('jobs',{target:target.value,kind:kind.value,title:name.value,context:context.value,
          accept:accept.value,paths,parent:plan?.id || ''},'任务已登记。');
      },'primary','play')));
  }
  function decision(job) {
    const n=input('记录原因，便于后续工程任务查阅',1200,3);
    const d=select('处理结果',[['resolved','已处理'],...(['ready','diagnosed'].includes(job.status) ?
      [['accepted','采纳建议'],['declined','未采纳']]:[])]);
    popup('记录处理结果',h('strong','',job.title),field('处理结果',d),field('说明',n),
      hint('归档只记录你的决定，不会合并补丁、更新线上服务或更改权限。'),
      bar(action('保存并归档',()=>commit('resolve',{id:job.id,note:n.value,decision:d.value},'已写入项目档案。'),'primary')));
  }
  async function inspect(id) {
    const j=await call('/jobs/'+id);
    if(signal.aborted)return;
    const v=j.verification, ev=j.evidence || {}, doList=bar();
    const story=h('ol','ops-story',j.timeline.map(s=>h('li','',h('time','',stamp(s.at)),stack(
      h('strong','',status(s.status)),s.note?h('p','muted',s.note):null))));
    const proof=v.baseline?stack(h('h3','','Warden 独立验收'),bar(
      tag('blocked','基线失败 '+v.baseline.failures+' / '+v.baseline.cases),icon('right',15),
      v.candidate?tag(v.candidate.failures?'blocked':'healthy','修改后通过 '+(v.candidate.cases-v.candidate.failures)+' / '+v.candidate.cases):tag('skipped','未完成'),
      v.decision==='approve'?tag('healthy','复审通过'):tag('skipped',v.decision?'复审未通过':'尚无复审结果')),
      h('small','',v.baseline.profile),ev.review?.summary && h('p','',ev.review.summary)):null;
    const approval=stack();
    if(j.status==='pending_approval') {
      approval.append(hint('操作仅限有权限的本机操作员在终端逐次批准。状态变化后确认单失效。','warn'),
        kv([['截止时间',stamp(j.expires_at)],['服务',j.service_id],['操作',actions[j.action]]]));
      if(key && ev.fingerprint) {
        approval.append(command('jobs approve '+j.id+' --confirm '+ev.fingerprint));
        doList.append(action('拒绝申请',()=>confirm('拒绝申请',j.title,'reject',{id})));
      }
    }
    if (!key) doList.append(action('解锁更多操作',login,'secondary','lock'));
    else if (['queued','waiting','pending_approval'].includes(j.status) || j.status==='running' && j.kind!=='action')
      doList.append(action('取消任务',()=>confirm('取消任务',j.title,'cancel',{id})));
    else if(j.status!=='running' && j.status!=='archived') {
      if(j.kind!=='action' && ((j.attempt && ['failed','needs_review'].includes(j.status)) ||
          (j.origin==='manual' && j.status==='cancelled')))
        doList.append(action('重新派工',()=>confirm('重新派工','将重新调用模型，请先核对失败原因与费用。','retry',{id})));
      const project=data.projects.find(p=>p.id===j.target_id);
      if(j.kind==='plan' && j.status==='diagnosed' && ev.steps?.length && !project?.paused && manualPaths(project).length)
        doList.append(action('按方案派工',()=>newJob(j.target_id,j),'primary'));
      doList.append(action('记录处理结果',()=>decision(j)));
    }
    const usage=j.usage.map(u=>h('div','row wrap spread',
      h('span','',status(u.stage)+' · '+(agents[u.agent]||u.agent)),h('small','',u.model+' · 输入 '+fmt(u.tokens_in)+' / 输出 '+fmt(u.tokens_out))));
    popup('任务回执',bar(j.observation==='recovered'?tag('healthy','已恢复，待确认'):badge(j.status),h('small','',named(j.target_id)+' · '+(origins[j.origin]||j.origin))),
      h('h2','',j.title),proof,
      j.summary && (j.code==='verified'?stack(h('h3','','实施会话说明'),h('p','',j.summary)):h('p','',j.summary)),
      !key?hint('操作员解锁后可查看标题、会话说明、项目材料和补丁内容。'):null,
      j.code?h('small','','结果代码 · '+j.code):null,approval,doList.childNodes.length?doList:null,
      j.context && h('p','ops-prose',j.context),j.accept && hint(j.accept),
      ev.steps?.length?h('ol','',ev.steps.map(s=>h('li','',s))):null,
      j.patch && v.sha256?stack(h('h3','','候选补丁'),snippet(j.patch),h('small','','SHA-256 · '+v.sha256),
        hint(ev.rollback || '尚未合并。'),command('jobs export '+id+' --out '+id.slice(0,10)+'.patch')):null,
      kv([['基准提交',j.base_sha||'无需代码'],['任务编号',j.id],['创建时间',stamp(j.created_at,'full')],['优先级',j.priority]]),
      usage.length?stack(h('h3','','调用记录'),...usage):null,h('h3','','执行时间线'),story);
  }
  function jobLine(j) {
    const tone=j.kind==='patch'?'branch':j.kind==='action'?'lock':j.origin==='incident'?'alert':'pulse';
    const item=action([h('span','op-glyph '+tone,icon(tone,17)),
      h('span','op-job-name',h('strong','',j.title),h('small','',named(j.target_id)+'  /  '+(origins[j.origin] || j.origin)+'  ·  '+(kinds[j.kind] || j.kind))),
      j.observation==='recovered'?tag('healthy','已恢复，待确认'):badge(j.stage || j.status),h('time','',stamp(j.updated_at)),icon('chevron',15)],()=>inspect(j.id),'op-job');
    return item;
  }
  function jobs() {
    const body=h('div','op-jobs',data.jobs.map(jobLine));
    if(!data.jobs.length) body.append(empty('暂无任务。发现问题后，调度器会在这里登记。'));
    const next=bar();
    if(cursors.length)next.append(action('上一页',()=>{anchor=cursors.pop();return refresh();},'text','left'));
    if(data.next)next.append(action('下一页',()=>{cursors.push(anchor);anchor=data.next;return refresh();},'text','right'));
    if(next.childNodes.length)body.append(next);
    return panel('最近任务',body,action('刷新',refresh,'text','refresh'),'op-queue');
  }
  async function latestProof() {
    if(anchor)return null;
    const ready=data.jobs.filter(j=>j.status==='ready').sort((a,b)=>b.updated_at.localeCompare(a.updated_at))[0];
    if(!ready)return null;
    // Use the public receipt even when unlocked. A diff is only read on explicit inspection.
    const j=await call('/jobs/'+ready.id,null,'');
    const v=j.verification, before=v?.baseline, after=v?.candidate;
    if(signal.aborted||j.status!=='ready'||!before||!after||v.decision!=='approve')return null;
    const author=j.usage.find(u=>u.stage==='writing'), reviewer=j.usage.findLast(u=>u.stage==='reviewing');
    const step=(tone,title,result,info)=>h('div','op-result '+tone,
      h('small','',title),h('strong','',result),h('small','',info));
    return panel('最近通过验收的补丁',stack(
      h('div','op-proof-name',h('strong','',named(j.target_id)),h('code','',profiles[before.profile]||before.profile)),
      h('div','op-results',
        step('red','基准版本',before.failures+' 项失败',before.cases+' 项检查'),
        step('green','候选版本',after.cases+' 项通过',after.failures+' 项失败'),
        step('green','独立复审','已通过',agents[reviewer?.agent]||'单独会话')),
      h('div','op-proof-foot',h('small','',author?.model || before.profile),
        h('small','',j.patch_size+' B · 尚未写入项目'))),
      action('查看回执',()=>inspect(j.id),'text','chevron'),'op-proof');
  }
  function serviceBoard() {
    const services=[];
    for(const p of data.projects) for(const spec of p.services){
      const s=data.sources.find(r=>r.target_id===p.id && r.name==='service:'+spec.id);
      const measures=s?.evidence || {};
      const proposals=bar();
      if (s?.status==='incident' && !p.paused) for (const a of spec.actions)
        proposals.append(action('申请'+actions[a],()=>key?confirm('申请'+actions[a],
          '仅生成确认单。实际操作仍需人工核对并在终端批准。','propose',{target:p.id,service:spec.id,action:a}):login()));
      services.push(panel(spec.name,stack(h('p','muted',p.name+' · '+(s?.summary||'等待首次检查')),
        kv([['最近观测',stamp(s?.updated_at)],['检查频率',spec.poll_seconds+' 秒'],
          ['HTTP 状态',measures.http_status || '—'],['耗时',measures.latency_ms!=null?measures.latency_ms+' ms':'—'],
          ['运行方式',spec.runtime==='none'?'HTTP 探测':spec.runtime],['连续异常',(measures.failures || 0)+' / 3']]),
        measures.logs?.length?h('div','ops-logs',measures.logs.map(t=>h('p','',t))):null,
        proposals.childNodes.length?proposals:hint(spec.actions.length?'持续故障时可申请已登记的操作。':'未授权任何线上操作。')),
        badge(s?.status || 'pending')));
    }
    return services.length?h('div','op-cards',services):panel('服务与故障',empty('还没有登记健康检查地址。可在项目的 services 中配置。'));
  }
  function team() {
    const tools=Object.entries(data.agents).map(([a,info])=>{
      const calls=data.usage.filter(u=>u.agent===a).reduce((n,r)=>n+r.calls,0);
      return h('div','op-provider',h('div','',h('strong','',agents[a]||a),h('small','',info.version?'CLI '+info.version:'命令行接口')),
        tag(!info.available?'skipped':info.text_only?'healthy':'due',!info.available?'未安装':info.text_only?'已检测':'环境待核对'),
        h('span','muted',fmt(calls)+' 次调用'));
    });
    const rows=data.usage.map(u=>h('div','op-usage',
      stack(h('strong','',named(u.target_id)+' · '+(agents[u.agent] || u.agent)),h('small','',u.model)),
      h('span','',fmt(u.calls)+' 次'),h('span','',fmt(u.input_tokens)+' / '+fmt(u.output_tokens)),
      h('span','',u.unknown_cost===u.calls?'未知':u.known_usd==null?'未知':'$'+u.known_usd.toFixed(4)+(u.unknown_cost?' + 未知':''))));
    const notices=data.notices || {};
    return stack(panel('本机执行器',stack(...tools,hint('检测结果只说明本机能找到对应程序。实际登录、额度和执行结果以任务回执为准。'))),
      panel('真实调用用量 · '+data.month,stack(
        rows.length?h('div','op-usage op-usage-head',h('span','','项目与模型'),h('span','','调用'),h('span','','输入 / 输出 Token'),h('span','','费用')):null,
        ...rows,!rows.length?empty('本月尚未记录模型调用。'):null,
        hint('真实执行不设月度金额上限。次数包含已尝试但未收到完整回执的调用。缺少计费数据时费用标为未知。预算演练单独记账。'))),
      panel(data.avalon?'Avalon 通知':'外部通知',data.avalon?stack(bar(tag('healthy','已发送 '+(notices.sent||0)),
        tag('pending','待发送 '+((notices.pending||0)+(notices.sending||0))),
        tag(notices.failed?'blocked':'skipped','失败 '+(notices.failed||0))),
        hint('发送内容仅含事件类型和标识。转发失败时请核对目标帖子、连接和专用凭据。')):
        h('p','muted','未启用。仅在明确配置中继、帖子与凭据后才会发送通知。')));
  }
  async function dossier(p) {
    if(!key)return login();
    const d=await call('/dossier?target='+encodeURIComponent(p.id));
    if(signal.aborted)return;
    const note=input('只填写确认过的项目约束或决策，不要填写凭据',1200,3);
    popup(p.name+' · 项目档案',h('p','ops-prose',d.brief||'尚未填写项目背景。'),
      kv([['默认分支',d.branch],['验证方式',d.test_argv.join(' ') || '只读'],['补丁范围',d.patch_paths.join('、') || '无']]),
      Object.keys(d.older_than_seven_days).length?hint('超过七天未处理 · '+Object.entries(d.older_than_seven_days).map(([k,n])=>status(k)+' '+n+' 项').join('、'),'warn'):null,
      field('新增项目决策',note),bar(action('记入档案',()=>commit('note',{target:p.id,note:note.value},'项目决策已保存。'),'primary')),
      h('h3','','历史决策'),d.decisions.length?d.decisions.map(r=>h('div','',h('small','',stamp(r.at)+' · '+status(r.decision)),h('p','',r.note))):empty('还没有人工记录。'));
  }
  function projects() {
    return h('div','op-cards',data.projects.map(p=>panel(projectLabel(p),stack(
      p.paused?hint(data.pause_reasons?.[p.id]||'该项目已暂停派工。','warn'):null,
      !p.has_source && p.mode!=='observe'?hint('仅支持无源码诊断。需要方案或补丁时请登记受信工作树或启用 GitHub 取源。'):null,
      kv([['执行策略',modes[p.mode]],['工程实施',[agents[p.writer],p.model,p.effort].filter(Boolean).join(' · ')||'—'],
        ['独立审查',[agents[p.reviewer],p.review_model].filter(Boolean).join(' · ')||'—'],
        ['自动触发',p.triggers.map(t=>origins[t]||t).join('、')||'无'],
        ['补丁范围',p.path_count?p.path_count+' 个文件，解锁后查看':p.paths.join('、')||'无']]),
      bar(action('查阅档案',()=>dossier(p),'secondary','repo'),
        action(p.paused?'恢复派工':'暂停派工',()=>key?confirm(p.paused?'恢复派工':'暂停派工',
          p.paused?'将允许领取本项目的排队任务。':'继续观测。停止领取新任务，取消仍在运行的工程任务，撤销待批确认单。',
          p.paused?'resume':'pause',{target:p.id}):login(),'text'),
        p.mode!=='observe'&&!p.paused?action('新建任务',()=>newJob(p.id),'text','plus'):null)),
      tag(p.paused?'due':'healthy',p.paused?'已暂停':'已接入'))));
  }
  function sources() {
    const rows=data.sources.map(s=>h('div','op-source',
      h('div','row spread',h('strong','',s.name.startsWith('service:')?'服务健康':s.name==='github'?'GitHub':s.name==='gate'?'项目巡检':'每日检查'),
        badge(s.busy?'pending':s.status)),
      h('small','',named(s.target_id)),h('p','',s.summary||'等待检查结果。'),
      s.evidence.tests?.cases?h('small','','基线测试 '+fmt(s.evidence.tests.cases)+' 项，失败 '+fmt(s.evidence.tests.failures)+' 项'):null,
      h('small','',s.name==='gate'&&s.evidence.next_due_at?'下次巡检 '+stamp(s.evidence.next_due_at):'下次采集 '+stamp(s.due_at))));
    return panel('监测来源',rows.length?h('div','op-sources',rows):empty('暂无采集记录。'));
  }
  const filter=select('按项目筛选',[['','全部项目'],...projectNames]);
  filter.classList.add('op-filter');filter.value=selected;
  filter.onchange=()=>{selected=filter.value;anchor='';cursors=[];refresh();};
  const header=title('AI 运维',data.enabled?'查看持续监测、工程任务与人工决策。':'为每个项目指定允许的工作范围。',
    bar(projectNames.length>1?filter:null,
      data.enabled?action(key?'锁定操作':'操作员解锁',key?()=>{lock();return refresh();}:login,'secondary','lock'):null,
      data.enabled && data.projects.some(p=>p.mode!=='observe')?action('新建任务',()=>newJob(selected),'primary','plus'):null));
  if(!data.enabled) {
    host.replaceChildren(header,panel('当前注册表尚未启用 AI 运维',stack(
      hint('现有巡检功能仍可使用。启用调度和执行器后，任务会保存在当前服务的状态库。'),
      h('h3','','1　选择已登记的项目'),
      h('p','muted','在 control_plane.operations 中逐个登记项目，设置监测来源、执行权限和测试方式。'),
      link('查看项目接入','#/connect','button secondary','repo'),
      h('h3','','2　检查配置后分别启动调度器和执行器'),
      command('doctor'),command('serve --ops'),command('worker'),
      h('small','','生产操作始终需要单次人工批准。'))));
    return;
  }
  const total=(...names)=>names.reduce((n,k)=>n+(data.counts[k]||0),0);
  const roles=[['scheduler','调度器'],['worker','工程执行器']].map(([id,label])=>{
    if(id==='worker' && data.projects.every(t=>t.mode==='observe'))
      return h('span','', '只读观察 · 无需执行器');
    const p=data.processes[id], alive=p?.alive && p.state!=='degraded';
    const partial=alive && p.covered_targets && data.projects.some(t=>t.mode!=='observe'&&!p.covered_targets.includes(t.id));
    return h('span',alive&&!partial?'op-live':'op-missing',h('i'),label+' '+(partial?'仅部分项目':
      alive?(p.state==='busy'?'工作中':'在线'):p?.state==='degraded'?'异常':'未在线'));
  });
  const banner=h('div','op-overview',
    h('div','op-host',bar(icon('pulse',21),h('strong','',data.platform+' 节点')),bar(...roles)),
    ...[[data.projects.length,'托管项目'],[total('running','queued','waiting'),'进行中与排队'],
      [total('ready'),'候选补丁'],[total('pending_approval','needs_review','unknown','failed'),'待人工处理']].map(([n,t])=>
        h('div','op-number',h('strong','',fmt(n)),h('small','',t))));
  const scheduler=data.processes.scheduler, live=scheduler?.alive && scheduler.state!=='degraded';
  const info=link(h('span','',h('strong','',live?'调度器在线':scheduler?.alive?'调度异常':'调度器离线'),
    h('small','',data.platform+' · AI 运维')),route('team'),'button service','pulse');
  info.append(icon('chevron',15));
  $('service').replaceChildren(info);
  const tabs=h('nav','op-tabs',Object.entries(sections).map(([id,label])=>{
    const item=link(label,route(id)); if(id===view)item.setAttribute('aria-current','page');return item;
  }));
  tabs.setAttribute('aria-label','运维视图');
  let content;
  if(view==='services')content=serviceBoard();
  else if(view==='team')content=team();
  else if(view==='projects')content=projects();
  else if(view==='approvals'){
    const records=(await call('/approvals'+(selected?'?target='+encodeURIComponent(selected):''))).approvals;
    content=panel('操作确认单',stack(hint('线上重启、部署和回滚均须在终端逐次批准。确认单 10 分钟内有效，状态变化即失效。'),
      records.length?records.map(jobLine):empty('暂无操作确认单。')));
  } else content=h('div','op-columns',stack(jobs(),await latestProof()),sources());
  const pauses=data.projects.filter(p=>p.paused).map(p=>hint(p.name+' · '+(data.pause_reasons?.[p.id]||'已暂停派工。'),'warn'));
  if(!signal.aborted)host.replaceChildren(header,banner,...(view==='projects'?[]:pauses),tabs,content);
}
