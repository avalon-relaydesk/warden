import {h, icon, tag, kv, gridTable, panel, btn, stamp, hint, empty, snippet, toast, api, gates} from './ui.js';

const flag = yes => yes==null ? '—' : tag(yes ? 'pass':'fail');
const list = values => h('ul','violations',values.map(value=>h('li','',value)));
const notice = (a, project) => a.available ? null : hint(a.error || project.action, a.error?'warn':'');
const money = value => '$'+Number(value).toLocaleString('en-US',{minimumFractionDigits:2,maximumFractionDigits:6});

function remoteBox(data,send) {
  const render=g=>{
    const nodes=[];
    const prefix=endpoint=>g.coverage?.[endpoint]?.lower_bound ? '≥ ' : '';
    const metric=(endpoint,v)=>v==null?'—':prefix(endpoint)+v;
    if (g.connected) nodes.push(kv([
      ['Stars / Forks',(g.repo?.stars??'—')+' / '+(g.repo?.forks??'—')],
      ['开放 PR', metric('pulls',g.queues?.open_prs)],
      ['开放 Issue',metric('issues',g.queues?.open_issues)],
      ['待分诊',metric('issues',g.queues?.triage_new_backlog)],
      ['RFC 标签',metric('issues',g.queues?.active_rfcs)],
      ['执行中工作流',g.actions_health?.in_progress_runs],
    ]));
    nodes.push(hint(g.reason, g.partial || (g.checked_at && !g.connected)?'warn':''));
    if(g.checked_at) nodes.push(h('p','muted','手动读取于 '+stamp(g.checked_at)+'。队列各取首批 50 项，≥ 表示下限。'));
    if(g.errors?.length) nodes.push(list(g.errors.map(e=>e.endpoint+' · '+e.code)));
    if(g.status==='offline') nodes.push(h('p','muted','手动读取需在服务进程配置专用的 WARDEN_GITHUB_TOKEN。数据只在当前页面展示。'));
    remote.replaceChildren(...nodes);
    state.replaceChildren(tag(g.complete?'ok':g.partial?'partial':'skipped',g.complete?'采集完成':g.partial?'部分数据':'未连接'));
  };
  const state=h('span',''), remote=h('div','stack');
  render(data.github_telemetry);
  const read=btn('读取 GitHub',()=>send('github',{},read,render),'secondary','refresh');
  read.disabled=!data.target.repo_slug;
  return panel('GitHub 队列',[remote, h('div','actions',read)],state);
}
function overview(data,send) {
  const {local_audit:a,project:p,target:t}=data;
  const primary=h('div','stack'), facts=h('div','stack');
  const message=notice(a,p);
  if(message) primary.append(message);
  if(a.available) {
    const git=a.git;
    if(p.last.lost.length) primary.append(hint('与上次相比缺少检查项 · '+p.last.lost.map(id=>gates[id]||id).join('、'),'warn'));
    if(p.status==='blocked') primary.append(hint(p.action,'warn'));
    primary.append(h('div','gates',a.gate_matrix.map(g=>
      h('div','gate-line',h('div','',h('strong','',gates[g.id]||g.label),h('p','muted',g.detail)),tag(g.status)))));
    const labels={clean:'干净',dirty:'有未提交变更',uncertain:'有文件状态待确认'};
    facts.append(kv([['分支',git.branch],['提交',h('code','',git.head_short)],['工作树',labels[git.worktree_state]],
      ['最近提交',stamp(git.head_committed_at,'full')],['复查依据',p.last.reason],
      ['本次耗时',(p.last.duration_ms/1000).toFixed(1)+' 秒']]));
  }
  facts.append(kv([['仅本地读取',t.local_path || '未配置'],['最近有效',stamp(p.last?.last_valid_at)],
    ['最近通过',stamp(p.last?.last_healthy_at)]]));
  const blocks=[h('div','pair uneven',
    panel('适用门禁',primary,a.available?tag(p.status,a.summary.gates_passed+' / '+a.summary.gates_total+' 项通过'):null),
    panel('工作树记录',facts))];
  const bars=h('div','stack');
  if(a.available) {
    const l=a.path_layers;
    bars.append(h('p','muted','共跟踪 '+l.total_tracked_files+' 个文件。未列入白名单的变更默认需要人工审阅。'));
    for(const [key,name] of Object.entries({
      layer_c_constitutional:'永久保护',layer_c_core:'RFC 审批',layer_a:'窄白名单',layer_b:'默认拒绝',
    })) {
      const count=l.counts[key], meter=h('progress',key);
      meter.max=Math.max(1,l.total_tracked_files);meter.value=count;
      meter.setAttribute('aria-label',name+' '+count+' 个文件');
      bars.append(h('div','distribution',h('span','',name),meter,h('strong','',count)),
        h('p','samples-text',l.samples[key].slice(0,3).join('、')));
    }
  } else bars.append(empty('完成一次有效巡检后显示文件分布。'));
  blocks.push(h('div','pair uneven',panel('路径分级',bars),remoteBox(data,send)));
  const events=data.events.map(e=>h('li','event',h('time','',stamp(e.created_at)),e.summary));
  blocks.push(panel('近期事件',events.length?h('ul','events',events):empty('本项目尚无操作记录。')));
  return blocks;
}

function security(data) {
  const {local_audit:a}=data;
  if(!a.available) return [notice(a,data.project)];
  const w=a.workflows, d=a.dlp, l=a.license_boundary, gov=a.governance;
  const wfGate=a.gate_matrix.find(g=>g.id==='workflow_supply_chain');
  const work=[h('p','muted','本地静态规则检查动作引用格式、检出、权限声明和脚本插值。未联网核验提交来源或实际运行环境。')];
  if(w.workflows.length) work.push(gridTable(['工作流','40 位引用','敏感事件零检出','顶层权限声明','脚本插值','Windows 防火墙声明'],
    w.workflows.map(item=>[h('code','',item.name),item.uses_unpinned ? tag('fail',item.uses_unpinned+' 未固定'):item.uses_pinned,
      item.pull_request_target?flag(item.zero_checkout_ok):'—',flag(item.top_permissions_ok),
      flag(item.run_interpolation_ok),flag(item.windows_firewall_verified)])));
  else work.push(empty(wfGate.status==='skipped'?'自动识别模式下未发现工作流。':'项目要求工作流，但没有找到可检查的文件。'));
  if(w.unpinned_uses.length) work.push(list(w.unpinned_uses));
  if(w.manual_review?.length) work.push(list(w.manual_review.map(file=>file+' · 无法判读工作流格式，请人工复核。')));
  if(data.project.last?.lost?.includes('workflow_supply_chain'))
    work.push(hint('之前检查过的工作流本轮缺失。请核实文件是否仍纳入 Git。','warn'));
  if(w.scheduled_workflows.length) work.push(h('p','muted','定时声明 · '+w.scheduled_workflows.map(x=>x.workflow+' '+x.crons.join(' / ')).join('、')));
  const privacy=[kv([['候选文件',d.checked_candidates],['品牌资产核验通过',d.brand_assets_verified],['告警',d.issue_count]])];
  if(d.issues.length) privacy.push(list(d.issues.slice(0,100).map(i=>i.path+' · '+i.reason)));
  if(d.issues.length>100) privacy.push(h('p','muted','此处仅列前 100 条，可通过 audit --json 查看完整报告。'));
  const license=l.enabled?[kv([['已检查的包',l.checked_packages.join('、')||'—'],['Python 文件',l.checked_files]]),
    l.violations.length?list(l.violations):null]:empty('此项目未配置独立许可包检查。');
  return [panel('工作流规则',work,tag(wfGate.status)),
    h('div','pair',panel('隐私与品牌资产',privacy,flag(d.ok)),panel('许可边界',license,l.enabled?flag(l.ok):tag('skipped'))),
    panel('治理文件与 FAQ',[kv([['治理文件',gov.required_total?gov.present_count+' / '+gov.required_total:'未配置'],
      ['FAQ 条目',gov.faq_hosted_by==='missing'?'未取得':gov.faq_entries_count],
      ['FAQ 来源',({warden_external:'Warden',target_repo:'项目仓库'})[gov.faq_hosted_by]||'—']]),
      gov.missing_files.length?list(gov.missing_files.map(f=>'缺少 '+f)):null])];
}

const ledgerReasons={
  'manual-or-persisted-paused':'注册策略、继承限制或手动设置已暂停演练。',
  'level3-internal-sandbox-violation':'检测到内部沙箱违规，演练已暂停。',
  'level3-monthly-cap-reached':'本项目达到月度暂停阈值。',
  'level3-hourly-spike':'小时用量超过阈值，演练已暂停。',
  'level2-triage-only':'当前设置或月度用量限制了补丁和方案演练。',
  'level1-throttle-offpeak-recommended':'本月用量已进入节流区间，建议错峰处理。',
  'ai-ops-paused':'当前模式已暂停',
  'user-dlp-24h-cooldown':'该用户处于 24 小时冷却期',
  'tier1-thread-cooldown':'同一会话仍在冷却',
  'tier1-thread-turn-cap':'该会话已达到轮次上限',
  'tier1-user-daily-cap':'该用户已达到每日次数上限',
  'tier1-user-monthly-cap':'该用户已达到每月次数上限',
  'tier1-hourly-call-cap':'分诊已达到每小时次数上限',
  'tier1-single-call-cap-exceeded':'超过单次分诊额度',
  'tier1-6h-sub-bucket-exhausted':'当前 6 小时分诊余额不足',
  'tier1-daily-cap-exhausted':'当日分诊余额不足',
  'tier1-monthly-cap-exhausted':'本月分诊余额不足',
  'tier2-blocked-by-mode':'当前模式不允许补丁演练',
  'tier2a-single-task-cap-exceeded':'超过单次补丁额度',
  'tier2a-daily-cap-exhausted':'当日补丁余额不足',
  'tier2a-monthly-cap-exhausted':'本月补丁余额不足',
  'hourly-spike-cap-exceeded':'将超过每小时用量上限',
  'global-monthly-cap-exhausted':'本项目月度余额不足',
  'registry-monthly-cap-exhausted':'同库项目共享的月度余额不足',
};
const ledgerReason=code=>ledgerReasons[code.split(':')[0]] || code;

function ledgerMessage(o,d) {
  const decision=x=>x.allowed?'允许':'拦截（'+ledgerReason(x.reason)+'）';
  let message;
  if(o.decision) message=o.decision.allowed?'本次演练已允许。':'演练被拦截，'+ledgerReason(o.decision.reason)+'。';
  else if(o.new_mode) message='手动设置已保存为 '+d.manual_mode+'。';
  else if(o.reset_month) message='本月演练金额、计数和冷却已重置，保留手动设置。';
  else if(o.tier1_next_decision) message='当前 6 小时配额'+(o.bucket_filled?'已耗尽':'未用尽')+
    '。下次分诊复测'+decision(o.tier1_next_decision)+'，Tier 2A 复测'+decision(o.tier2a_immunity_check)+'。';
  else message='已模拟单用户冷却。命中用户'+decision(o.offending_user_decision)+
    '，其他用户复测'+decision(o.innocent_user_decision)+'。';
  return message+'当前生效模式为 '+d.effective_mode+'。';
}

function budget(data,send) {
  if(!data.ledger) return [panel('预算演练暂不可用',h('div','stack',
    hint(data.ledger_error || '无法读取演练额度，请检查本机配置后刷新。','warn'),
    h('p','muted','本页已停用演练操作。你仍可查看巡检记录和检查明细。')),tag('unavailable','已停用'))];
  const view=h('div','stack'), output=h('div','stack'), feedback=h('div','stack');
  feedback.setAttribute('role','status');
  const actions=h('div','row wrap'), modes=h('div','row wrap');
  modes.setAttribute('role','group');
  modes.setAttribute('aria-label','手动设置演练模式');
  const fire=async(button,payload)=>{
    actions.inert=modes.inert=true;
    feedback.replaceChildren();
    output.replaceChildren();
    try {
      await send('ledger-action',payload,button,r=>{
        if(r.ledger.target_id!==data.target.id) return;
        const d=r.ledger, o=r.outcome;
        draw(d);
        const warn=o.decision?.allowed===false || (o.new_mode && d.manual_mode!==d.effective_mode);
        feedback.replaceChildren(hint(ledgerMessage(o,d),warn?'warn':''));
        output.replaceChildren(snippet(JSON.stringify(o,null,2)));
      });
    } finally {
      actions.inert=modes.inert=false;
      if(button.isConnected && document.activeElement===document.body) button.focus({preventScroll:true});
    }
  };
  for(const [label,action,cost] of [
    ['分诊 $0.005','simulate_tier1',.005],['补丁 $0.65','simulate_tier2a',.65],['模拟时段耗尽','fill_current_6h_bucket'],
    ['模拟单用户冷却','simulate_public_dlp'],['重置本月演练','reset_month'],
  ]) {
    const b=btn(label,()=>fire(b,{action,cost_usd:cost}),action==='reset_month'?'subtle':'secondary');
    actions.append(b);
  }
  const modeNames=['ACTIVE','TRIAGE_ONLY','PAUSED'];
  for(const [index,label] of ['开启','仅分诊','暂停'].entries()) {
    const mode=modeNames[index];
    const b=btn(label,()=>fire(b,{action:'set_mode',mode}),'chip');
    b.value=mode;
    modes.append(b);
  }
  function draw(d) {
    const progress=(spent,cap)=>{
      const meter=h('progress','');meter.max=cap;meter.value=spent;meter.setAttribute('aria-label',money(spent)+' / '+money(cap));
      return meter;
    };
    const totals=[
      ['本项目',d.combined_monthly_usd,d.monthly_budget_cap_usd],['同库全部项目',d.registry_monthly_usd,d.registry_monthly_cap_usd],
      ['Tier 1 分诊',d.tier1_monthly_usd,d.tier1_monthly_cap_usd],['Tier 2A 补丁',d.tier2a_monthly_usd,d.tier2a_monthly_cap_usd],
      ['Tier 2B 方案',d.tier2b_monthly_usd,d.tier2b_monthly_cap_usd],
    ];
    const limit=Math.max(modeNames.indexOf(d.policy_mode),modeNames.indexOf(d.legacy_mode));
    for(const b of modes.children) {
      b.setAttribute('aria-pressed',String(d.manual_mode===b.value));
      b.disabled=modeNames.indexOf(b.value)<limit;
      b.title=b.disabled?'注册策略或继承限制不允许此模式':b.value;
    }
    const warnings=d.warnings.filter(w=>!w.startsWith('model-pricing-stale:')).map(ledgerReason);
    if(d.pricing_stale) warnings.push('基准费率已过期，请复核。');
    view.replaceChildren(hint('以下均为本地模拟金额，不会调用模型或产生账单。限额按 UTC 月和当前状态库计算。'),
      h('div','pair',panel('月度演练额度',h('div','stack',totals.map(([label,n,cap])=>
        h('div','amount',h('div','row spread',label,h('strong','',money(n)+' / '+money(cap))),progress(n,cap))),
        kv([['本月模拟命中',d.public_dlp_blocks+' 次'],['当前冷却用户',d.active_dlp_cooldowns+' 人']])),d.month),
        panel('演练模式',h('div','stack',kv([['注册策略',d.policy_mode],['继承限制',d.legacy_mode||'无'],
          ['手动设置',d.manual_mode||'未设置'],['当前生效',h('strong','',d.effective_mode)]]),modes,
          h('p','muted','选中项表示手动设置。注册策略、继承限制和用量阈值共同决定生效模式。'),
          warnings.length?hint(warnings.join(' '),'warn'):null,
          h('p','muted','基准费率记录于 '+(d.pricing_verified_at||'未知日期')+'。')))),
      panel('今日分诊额度',h('div','buckets',d.sub_buckets.map(bucket=>
        h('div','bucket'+(bucket.active?' now':''),h('small','',bucket.window_utc),
          h('strong','',money(bucket.spent_usd)+' / '+money(bucket.cap_usd)),progress(bucket.spent_usd,bucket.cap_usd),
          h('small','',bucket.exhausted?'已耗尽':bucket.active?'当前时段':'其他时段')))),money(d.tier1_daily_usd)+' / '+money(d.tier1_daily_cap_usd)),
      panel('隔离演练',h('div','stack',actions,feedback,output)));
  }
  draw(data.ledger);
  return [view];
}

function field(label, value, rows=0) {
  const input=h(rows?'textarea':'input','input');
  input.value=value;
  if(rows) input.rows=rows;
  input.spellcheck=false;
  return [h('label','field',label,input),input];
}

function policyRows(report) {
  const layers={layer_c_constitutional:'永久保护',layer_c_core:'核心路径',layer_a:'窄白名单',layer_b:'默认拒绝'};
  const reasons={
    'invalid-path':'请输入有效的仓库相对路径。',
    'layer-c-constitutional-hard-deny':'永久保护路径始终拒绝修改。',
    'layer-c-core-hard-deny':report.rfc_approved?'已模拟 RFC 审批，还需明确允许该路径。':'核心路径需同时通过 RFC 审批并获得明确许可。',
    'layer-b-default-deny':'未列入白名单，需明确允许该路径。',
    'root-python-file-denied':'根目录中的 Python 文件不能通过单独列名放行。',
  };
  const allowed={
    layer_a:'命中项目白名单。',layer_b:'已明确允许该路径。',layer_c_core:'已模拟 RFC 审批并明确允许该路径。',
  };
  return report.path_results.map(x=>{
    const why=x.allowed?allowed[x.layer]:x.violations.map(v=>reasons[v.split(':')[0]] || v).join(' ');
    const layer=h('span','',layers[x.layer]||x.layer);
    layer.title=x.layer;
    return [h('code','',x.path),layer,h('div','',tag(x.allowed?'pass':'fail',x.allowed?'允许':'拒绝'),h('p','muted',why))];
  });
}

function labs(data, send) {
  const [paths,input]=field('项目路径，每行一条','.github/workflows/ci.yml\nweb/locales/zh-CN.json',3);
  const [allowed,allow]=field('模拟明确允许的路径，每行一条','',2);
  allow.placeholder='可留空。请填写与上方对应的完整相对路径';
  const rfc=h('input','');rfc.type='checkbox';
  const help=h('p','small','核心路径需同时勾选 RFC 审批并明确列出允许的路径。永久保护路径始终拒绝修改。');
  help.id='rfc-help';
  for(const control of [rfc,allow]) control.setAttribute('aria-describedby',help.id);
  const [pyPath,pyName]=field('Python 文件名','tests/test_example.py');
  const [python,py]=field('Python 源码','def test_example():\n    assert 1 + 1 == 2',4);
  const [jsPath,jsName]=field('JavaScript 文件名','web/command-palette.js');
  const [javascript,js]=field('JavaScript 源码',"node.textContent = label;",3);
  const result=h('div','stack');
  result.setAttribute('aria-live','polite');
  const lines=node=>node.value.split(/\r?\n/).map(v=>v.trim()).filter(Boolean);
  let revision=0;
  const invalidate=()=>{revision++;result.replaceChildren();};
  for(const control of [input,allow,rfc,pyName,py,jsName,js]) control.addEventListener('input',invalidate);
  const run=btn('预演门禁',()=>{
    invalidate();
    for(const [language,source,file] of [['Python',py,pyName],['JavaScript',js,jsName]]) {
      if(source.value.trim() && !file.value.trim()) {
        result.append(hint('请填写 '+language+' 文件名，确保按该文件的规则检查。','warn'));
        file.focus();
        return;
      }
    }
    const current=revision;
    const payload={
      paths:lines(input),explicit_allow:lines(allow),rfc_approved:rfc.checked,
      python_source:py.value,python_path:pyName.value.trim(),js_source:js.value,js_path:jsName.value.trim(),
    };
    send('simulate-policy',payload,run,r=>{
      if(current!==revision) return;
      const rows=policyRows(r);
      result.replaceChildren(h('h3','','路径判定'),rows.length?gridTable(['路径','规则层','判定与原因'],rows):hint('没有输入待判定的路径。'));
      for(const [label,source,check] of [['Python',payload.python_source,r.python_ast],['JavaScript',payload.js_source,r.js_security]]) {
        if(!source.trim()) continue;
        result.append(h('div','',h('div','row wrap',h('strong','',label),h('code','',check.path),
          tag(check.ok?'pass':'fail',check.ok?'未触发源码规则':'触发源码规则')),check.violations.length?list(check.violations):null));
      }
      if(!payload.python_source.trim() && !payload.js_source.trim()) result.append(hint('没有输入源码。'));
    });
  },'primary','play');
  const presets=h('div','row wrap',
    btn('受保护路径',()=>{input.value='.github/workflows/ci.yml\nSECURITY.md';allow.value='.github/workflows/ci.yml';rfc.checked=true;},'chip'),
    btn('文档与测试',()=>{input.value='docs/guide.md\ntests/test_example.py';allow.value='docs/guide.md';rfc.checked=false;},'chip'),
    btn('Python 规则样例',()=>{py.value='import subprocess';},'chip'),
    btn('JS 规则样例',()=>{js.value='el.innerHTML = label;';},'chip'));
  presets.addEventListener('click',invalidate);
  const [heading,name]=field('Issue 标题','窄屏下按钮换行');
  const [markdown,raw]=field('待处理的 Markdown','在 390px 宽的窗口中，保存按钮会换行。\n<!-- 隐藏说明 -->\n复现步骤：缩小窗口，打开设置页。',7);
  const [files,suspects]=field('参考路径，用逗号分隔','web/app.css');
  const card=h('div','stack');
  const clean=btn('净化并生成规格卡草稿',()=>send('sanitize',{
    title:name.value,raw_markdown:raw.value,issue_ref:'#demo',suspected_files:suspects.value.split(',').map(v=>v.trim()),
  },clean,r=>{
    card.replaceChildren(kv([['规格摘要',h('code','',r.spec_sha16)],['估算词元',r.raw_tokens_estimate+' → '+r.sanitized_tokens_estimate],
      ['路由预演',r.sponsor_conflict_detected?'赞助冲突，转人工复核':'常规']]),
      h('h3','','净化文本'),h('pre','light',r.sanitized_markdown||'无可用文本'),snippet(r.frozen_spec_card));
  }),'primary','play');
  const sample=btn('载入赞助投诉样例',()=>{
    name.value='赞助商服务中断';raw.value='服务中断后仍然扣费，请核对账单。\n[//]: # (隐藏内容)\n<!-- 仅供测试 -->';
  },'chip');
  return [hint('仅在本机对输入内容做静态检查。不会执行代码、核实文件存在性、授予权限或发布评论。'),
    h('div','pair top',panel('路径与源码',h('div','stack',presets,paths,allowed,h('label','checkbox',rfc,'模拟 RFC 已审批'),help,
      h('p','small','下方文件名用于选择源码规则。要检查路径权限，也请把文件名填入上方的项目路径。'),
      pyPath,python,jsPath,javascript,run,result)),
      panel('内容净化与规格卡',h('div','stack',sample,heading,markdown,files,clean,card)))];
}

function sponsors(data, send) {
  const a=data.local_audit, s=a.sponsors, m=data.github_telemetry.maturity;
  const catalog=!a.available ? notice(a,data.project) : !s.enabled ? empty('该项目未配置赞助目录。') : [
    h('p','muted',s.stage+' · '+s.providers.length+' 家提供方'),
    gridTable(['提供方','分类','赞助 / 返佣','隐私模式','有效至'],s.providers.map(r=>[
      r.name,r.tier,(r.sponsored?'有':'无')+' / '+(r.affiliate_url?'有':'无'),r.recommended_privacy_mode,r.expires_at])),
    s.violations.length?list(s.violations):null,
  ];
  const answer=h('div','');
  const check=btn('运行离线自检',()=>send('revocation-selfcheck',{seq:2},check,r=>{
    const passed=r.verify_valid.verified && r.rollback_guard.blocked && r.tamper_guard.blocked;
    answer.replaceChildren(kv([['后端',r.backend],['正常签名',flag(r.verify_valid.verified)],
      ['回放拦截',flag(r.rollback_guard.blocked)],['篡改拦截',flag(r.tamper_guard.blocked)],
      ['临时公钥',h('code','',r.ephemeral_public_key_hex)]]));
    toast(passed?'离线签名与两项拦截自检通过。':'未通过全部签名检查。',!passed);
  }),'secondary','shield');
  const usable=data.control_plane.ed25519_backend!=='unavailable';
  check.disabled=!usable;
  const selfcheck=h('div','stack',h('p','muted','使用临时密钥验证签名、回放和篡改拦截。此项无法证明生产吊销清单有效。'),
    !usable?hint('需本机安装 Node.js、PyNaCl 或 cryptography。','warn'):null,check,answer);
  return [panel('赞助目录',catalog,s?.enabled?flag(s.ok):null),panel('离线 Ed25519 自检',selfcheck),
    panel('许可演进条件',m.tiers.length?[
      hint('下表展示项目设置的阈值。尚未核验留存、贡献者和算力自给情况。'),
      gridTable(['阶段','Stars','CLA / 活跃人数','自给月数','适用范围'],m.tiers.map(t=>[t.label,t.thresholds.stars,
        (t.thresholds.cla_contributors??'—')+' / '+(t.thresholds.active_aged_participants_90d??'—'),t.thresholds.self_funded_months,t.scope])),
    ]:empty('该项目未设置许可演进条件。'))];
}

async function migration(data,signal) {
  const preview=await api('targets/'+encodeURIComponent(data.target.id)+'/thin-preview',null,signal);
  if(preview.target_id!==data.target.id) throw new Error('预览项目不匹配。');
  const tabs=h('div','row wrap'), content=h('div','');
  function choose(key) {
    for(const b of tabs.children) b.setAttribute('aria-pressed',String(b.dataset.key===key));
    content.replaceChildren(snippet(preview[key]));
  }
  for(const [k,label] of [['slimming_plan_md','迁移评估'],['warden_target_yml','接入声明'],['warden_ops_bridge_yml','工作流示例']]) {
    const b=btn(label,()=>choose(k),'chip');b.dataset.key=k;tabs.append(b);
  }
  choose('slimming_plan_md');
  const items=preview.slimming.candidates;
  const rows=items.length ? gridTable(['候选路径','类型','文件','行数'],items.map(i=>[i.path,i.kind,i.files,i.lines])) : null;
  return [hint('仅供人工评审。模板不含有效触发器，也不会生成或部署 GitHub 工作流。'),
    panel('迁移草稿',h('div','stack',tabs,rows,content))];
}
export async function detail(section,data,send,signal) {
  switch(section) {
    case 'overview':return overview(data,send);
    case 'security':return security(data);
    case 'budget':return budget(data,send);
    case 'lab':return labs(data,send);
    case 'sponsors':return sponsors(data,send);
    case 'slimming':return migration(data,signal);
    default:throw new Error('未找到视图');
  }
}
