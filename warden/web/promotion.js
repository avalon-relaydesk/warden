import { $, h, icon, btn, link, showDialog, toast, api } from './ui.js';

const statuses={draft:'草稿',ready:'已复核',handoff:'待回填',review:'审核中',scheduled:'平台已排期',
  queued:'本机已排期',sending:'发送中',posted:'已发布',failed:'未发出',uncertain:'待核对'};
const marks={x:'X',youtube:'▶',producthunt:'P',linkedin:'in',instagram:'◎',threads:'@',
  bluesky:'B',facebook:'f',pinterest:'P',reddit:'r/',bilibili:'哔',juejin:'掘',
  tiktok:'♪',hn:'Y',devto:'D',medium:'M',linuxdo:'L',v2ex:'V',xiaohongshu:'红',douyin:'抖',zhihu:'知',wechat:'微'};
const authorRules={hn:'https://news.ycombinator.com/newsguidelines.html',v2ex:'https://www.v2ex.com/about',
  linuxdo:'https://linux.do/guidelines'};
const words={Post:'正文',Body:'正文',Name:'产品名称',Title:'标题',Description:'简介',Website:'官网',
  Tagline:'一句话介绍','First comment':'首评',Caption:'正文',Destination:'落地页'};
const row=(...kids)=>h('div','pm-row',...kids);
const flex=(...kids)=>h('div','pm-row pm-between',...kids);
const col=(...kids)=>h('div','pm-col',...kids);
const note=t=>h('small','pm-note',t);
const label=(t,input)=>h('label','pm-label',t,input);
const stage=s=>h('span','pm-status pm-'+s,statuses[s]||s);
const mark=k=>h('span','pm-mark pm-'+k,marks[k]);
const size=n=>n>1024*1024?(n/1048576).toFixed(1)+' MB':Math.ceil(n/1024)+' KB';
const fmt=t=>new Date(t).toLocaleString('zh-CN',{hour12:false});
function option(value,title){const o=h('option','',title);o.value=value;return o}
function select(list,value){
  const input=h('select','pm-input',list.map(([v,t])=>option(v,t)));
  if(value!==undefined) input.value=value;
  return input;
}
function input(placeholder='',value='',type='text'){
  const i=h('input','pm-input');i.type=type;i.placeholder=placeholder;i.value=value;return i;
}
function checkbox(text,checked=false){
  const i=input('','','checkbox');i.checked=checked;
  return [i,h('label','pm-check',i,text)];
}
function external(title,href){
  const a=link(title,href,'pm-link');a.target='_blank';a.rel='noopener noreferrer';return a;
}
function action(title,fn,style='secondary',glyph){
  return btn(title,async e=>{
    const el=e.currentTarget;if(el.disabled)return;
    el.disabled=true;
    try{await fn()}catch(err){if(err.name!=='AbortError')toast(err.message||'操作未完成',true)}
    finally{el.disabled=false}
  },style,glyph);
}
async function copy(t){
  try{await navigator.clipboard.writeText(t);toast('已复制到剪贴板。')}
  catch{const f=h('textarea','pm-input');f.value=t;showDialog('请按 Ctrl+C 复制',h('div','dialog-body',f));f.select()}
}
function overlay(title,...content){
  showDialog(title,h('div','dialog-body pm-pop',content));
}
function confirmAction(title,description,yes,run){
  overlay(title,h('p','',description),row(action('取消',()=>$('dialog').close()),action(yes,run,'primary')));
}

let activeCampaign='',activeChannel='x';
export async function renderPromotion(reg,signal,setActive){
  const call=(path,body={},operator='')=>api('promo/'+path,body,signal,operator);
  let data,tab='drafts',draft,changed=false,sequence=0,autoTimer=null;
  const page=$('page');
  const warning=e=>{if(changed){e.preventDefault();e.returnValue=''}};
  window.addEventListener('beforeunload',warning,{signal});
  signal.addEventListener('abort',()=>clearTimeout(autoTimer),{once:true});
  const project=()=>data.campaigns.find(c=>c.id===data.id);
  const channel=()=>data.posts?.find(x=>x.channel===activeChannel)||data.posts?.[0];
  const meta=()=>({id:data.id,site:channel().channel,rev:channel().rev});
  const mediaURL=k=>'/api/promo/file/'+data.id+'/'+k;
  const asset=k=>data.assets.find(a=>a.key===k);
  const download=k=>{
    const a=link(asset(k).name,mediaURL(k),'pm-download','down');a.download=asset(k).name;return a;
  };
  function leave(fn){
    if(!changed)return fn();
    confirmAction('未保存的改动','切换前可以先保存稿件。继续会放弃当前编辑。','放弃改动',()=>{$('dialog').close();changed=false;return fn()});
  }
  async function load(id=activeCampaign){
    const n=++sequence;
    const result=await call('load',{id});
    if(signal.aborted||n!==sequence)return;
    data=result;activeCampaign=data.id;activeChannel=channel()?.channel||'x';
    changed=false;paint();
  }
  function reload(){return load().catch(err=>{if(!signal.aborted)toast(err.message,true)})}
  window.addEventListener('promotion:reload',()=>leave(reload),{signal});
  async function done(name,payload,msg){
    const info=meta();
    await call(name,{...info,...payload});
    if(signal.aborted)return;
    $('dialog').close();toast(msg);if(data.id===info.id)await reload();
  }
  window.addEventListener('promotion:project',e=>{
    const campaign=data.campaigns.find(c=>c.target===e.detail);
    if(project()?.target!==e.detail)leave(()=>campaign?
      load(campaign.id).catch(err=>toast(err.message,true)):newCampaign(false,e.detail));
  },{signal});
  function newCampaign(adding=false,targetId=''){
    const target=select(Object.entries(data.targets),targetId||project()?.target||Object.keys(data.targets)[0]);
    const name=input('例如 0.5 版本更新'),release=input('例如 v0.5.0'),commit=input('选填，完整的 Git 提交号'),website=input('https://','', 'url');
    const items=Object.entries(data.names).filter(([k])=>!adding||!data.posts.some(p=>p.channel===k))
      .map(([key,n])=>[key,...checkbox(n,!adding)]);
    const en=input('English headline'),zh=input('中文标题');
    const eng=h('textarea','pm-input'),cn=h('textarea','pm-input');
    eng.placeholder='English copy';cn.placeholder='中文正文';eng.rows=cn.rows=4;
    const source=h('details','pm-seed',h('summary','','从双语原稿生成各渠道草稿（可选）'),
      col(note('国内社区使用中文，其余用英文。HN、V2EX、LINUX DO 留空，需作者本人撰写。'),
        label('英文标题',en),label('英文正文',eng),label('中文标题',zh),label('中文正文',cn)));
    const all=action('全选 / 清空',()=>{const enabled=!items.every(v=>v[1].checked);items.forEach(v=>v[1].checked=enabled)},'text');
    overlay(adding?'为当前计划补充渠道':'新建推广计划',
      adding?note(project().name+' · '+project().version):[label('已登记项目',target),label('计划名称',name),label('版本',release),
      label('版本提交',commit),label('官网',website)],source,flex(h('b','','发布渠道'),all),
      h('div','pm-checks',items.map(v=>v[2])),note(adding?'只新建缺少的稿件。已有稿件和记录保持原样。':'每个渠道单独复核，创建草稿不会发帖。'),
      action('创建本地草稿',async()=>{
        const channels=items.filter(v=>v[1].checked).map(v=>v[0]);
        const out=await call(adding?'expand':'create',{id:data.id,target:target.value,name:name.value,version:release.value,
          commit:commit.value,website:website.value,channels,
          copy:{en:{title:en.value,body:eng.value},zh:{title:zh.value,body:cn.value}}});
        $('dialog').close();tab='drafts';activeChannel=channels[0];await load(out.id);
      },'primary','plus'));
  }
  function selectChannel(ch){
    leave(()=>{tab='drafts';activeChannel=ch;paint()})
  }
  function chooseMedia(){
    const selected=new Set(draft.assets);
    const file=input('','','file');file.accept='.mp4,.jpg,.jpeg,.png,.srt,.vtt';file.multiple=true;
    const files=h('div','pm-files');
    const draw=()=>{
      files.replaceChildren(...data.assets.map(a=>{
        const [pick,box]=checkbox(a.name+' ('+size(a.bytes)+')',selected.has(a.key));
        pick.onchange=()=>pick.checked?selected.add(a.key):selected.delete(a.key);
        return box;
      }));
    };
    draw();
    const status=note('仅复制到本地素材库，单份最大 256 MB。');
    const attach=action('添加所选文件',async()=>{
      if(!file.files.length)throw Error('请先选择本机文件。');
      for(const item of file.files){
        if(item.size>256*1024*1024)throw Error('文件大于 256 MB。');
        status.textContent='本机导入中…';
        const res=await fetch('/api/promo/asset?'+new URLSearchParams({id:data.id,name:item.name}),{
          method:'POST',headers:{'Content-Type':'application/octet-stream','X-Warden-Instance':reg.server_instance},
          signal,body:item,redirect:'error'});
        const info=await res.json();if(!res.ok)throw Error(info.error);
        if(!asset(info.key))data.assets.push({key:info.key,name:item.name,bytes:item.size});
        selected.add(info.key);draw();
      }
      file.value='';status.textContent='已添加到本机。确认选用后请保存稿件。';
    });
    overlay('选择本机素材',files,file,flex(status,attach),action('选用素材',()=>{
      draft.assets=[...selected];if(!selected.has(draft.media))draft.media=draft.assets.find(k=>k.endsWith('.mp4'))||'';
      changed=true;$('dialog').close();compose();
    },'primary'));
  }
  function confirmReview(){
    const [checked,c]=checkbox('已核对项目、版本、稿件和素材，允许用于该渠道。');
    const [rights,r]=checkbox('已检查素材授权、敏感信息和 AI 内容标记要求。');
    const [original,o]=checkbox('我本人已核实社区规则，正文为本人撰写，符合原创及推广要求。');
    overlay('复核 '+data.names[activeChannel]+' 稿件',h('b','',project().name+'  '+project().version),c,r,authorRules[activeChannel]&&o,
      note('只记录本地复核，不会发帖。修改稿件或素材后需重新复核。'),
      action('确认本版',()=>{if(!checked.checked||!rights.checked)throw Error('请完成两项核对。');return save(true,original.checked)},'primary','ok'));
  }
  function save(approve=false,original=false){
    return done(approve?'approve':'save',{values:draft.fields.map(f=>f[1]),media:draft.media,assets:draft.assets,
      synthetic:draft.synthetic,original},approve?'已复核。你可以打开官方投稿页。':'草稿已保存在本机。');
  }
  function record(){
    const outcome=select([['review','已提交，等待审核'],['posted','已发布，登记作品链接'],
      ['scheduled','已在平台排期'],['uncertain','状态不明，需核对'],['failed','确认没有发布']]);
    const receipt=input('https://',channel().receipt,'url'),memo=input('记录审核单号、排期时间或核查依据');
    const [known,k]=checkbox('我已确认平台没有发布或排期。');
    k.hidden=true;outcome.onchange=()=>k.hidden=outcome.value!=='failed';
    overlay('登记平台结果',label('结果',outcome),label('公开链接',receipt),label('备注',memo),k,
      note('手工回填与平台自动核验会分别标明。已发布的记录锁定，不重复发送。'),
      action('保存回执',()=>done('record',{outcome:outcome.value,receipt:receipt.value,note:memo.value,
        confirmed_absent:known.checked},'已记录平台结果。'),'primary'));
  }
  function unlock(){
    const [checked,q]=checkbox('已查过原服务与平台后台，确认既未发出也没有排期。');
    const memo=input('请写明复核依据');
    overlay('恢复编辑',q,label('核查依据',memo),note('未核实前不要重新投递。历史回执会留在发布记录中。'),
      action('恢复草稿',()=>done('unlock',{confirmed_absent:checked.checked,note:memo.value},'已恢复编辑。'),'primary'));
  }
  async function handoff(){
    const w=window.open('about:blank','_blank');
    if(!w)throw Error('浏览器拦截了新窗口，请允许本机页面打开官方投稿页。');
    w.opener=null;
    try{
      const result=await call('handoff',meta());
      w.location.replace(result.url);
    }catch(e){w.close();throw e}
    $('dialog').close();await reload();toast('已交接。请在平台完成发布后回填链接。');
  }
  function direct(){
    const mode=data.direct[activeChannel];
    const t=data.names[activeChannel];
    if(!mode||mode==='missing'){
      overlay('官方直连',h('p','','本渠道可使用网页投稿。X 和 YouTube 支持独立的官方接口。'),
        note(!mode?'当前服务未为这个项目启用直连。':'本机尚未配置该平台的开发者应用。'),
        h('p','','本机启动时用 --publish-target 指定一个项目。X 需要自己的公共应用 Client ID。YouTube 需要自己的桌面 OAuth 客户端文件。'),
        note('直连需要 Warden 操作员密钥。平台可能收取费用或限制配额。无需接入 Upload-Post。'));
      return;
    }
    const key=input('仅用于这一次确认','','password');key.autocomplete='off';
    const keyField=label('本机操作员密钥',key);
    const cost=note('X 的账号查询、上传和发帖可能收费。YouTube 上传使用项目配额。仅向所选平台提交主视频与正文，封面和字幕不自动上传。');
    if(mode==='configured'){
      overlay('连接 '+t,keyField,cost,action('前往官方授权页面',async()=>{
        const win=window.open('about:blank','_blank');if(!win)throw Error('请允许新窗口');
        win.opener=null;
        try{const r=await call('authorize',meta(),key.value);win.location.replace(r.url);$('dialog').close()}
        catch(e){win.close();throw e}finally{key.value=''}
      },'primary'));
      return;
    }
    const verify=channel().stage==='review';
    overlay(verify?'核对线上视频':'确认直连账号',keyField,cost,
      action(verify?'重新查询状态':'核对平台账号',async()=>{
        let userkey=key.value;key.value='';
        if(verify){await call('recheck',meta(),userkey);$('dialog').close();return reload()}
        const result=await call('prepare',meta(),userkey);
        const date=input('','','datetime-local');
        const [check,confirm]=checkbox('我确认发布到此账号，并接受平台可能扣除费用或配额。');
        overlay('确认公开发布',h('b','',t+'  '+result.account+'  ('+result.remote_id+')'),
          h('p','',channel().fields[0][1]),note(channel().media?asset(channel().media).name:'纯文字'),
          label('本机时间，留空则立即发送',date),note('排期只在本次服务持续运行和授权有效时执行。重启后必须人工核对。'),confirm,
          action('确认发送或排期',async()=>{
            const due=date.value?new Date(date.value).getTime()/1000:0;
            if(!check.checked||!Number.isFinite(due))throw Error('请核对时间并勾选确认。');
            await call('submit',{...meta(),proof:result.proof,confirm:true,account:result.account,due},userkey);
            userkey='';$('dialog').close();await reload()
          },'primary','send'));
        $('dialog').addEventListener('close',()=>{userkey=''},{once:true});
      },'primary'));
  }
  function preview(keys,main){
    const poster=keys.find(v=>/\.(png|jpg|jpeg)$/.test(v));
    if(!main&&!poster)return null;
    const art=h(main?'video':'img','pm-art');
    if(main){
      art.controls=true;art.preload='metadata';art.playsInline=true;
      if(poster)art.poster=mediaURL(poster);
    }else art.alt=asset(poster).name;
    art.src=mediaURL(main||poster);
    return art;
  }
  function compose(){
    const post=channel(),s=post.stage,site=post.channel;
    const locked=!['draft','ready','failed'].includes(s);
    const isApi=['x','youtube'].includes(site);
    const badge=stage(s);
    const workflow=row();
    function actions(){
      workflow.replaceChildren();
      if(changed){badge.className='pm-status pm-edited';badge.textContent='未保存'}
      if(!locked){
        if(s!=='ready'||changed){
          workflow.append(action('保存草稿',()=>save()),action('复核稿件',confirmReview,'primary','ok'));
        }else{
          if(isApi) workflow.append(action('官方直连',direct));
          workflow.append(action('打开投稿页',()=>confirmAction('前往 '+data.names[site],
            '请核实浏览器内的项目账号。'+(['x','bluesky'].includes(site)?'正文会填入平台编辑器。':'需在平台粘贴文案并选择文件。')+
            '打开后状态会变为待回填，素材不会自动发送。','确认前往',handoff),'primary','send'));
        }
      }else if(s==='queued'){
        workflow.append(action('取消本机排期',()=>done('cancel',{},'已取消本机排期。')));
      }else if(s!=='posted'&&s!=='sending'){
        if(s==='review'&&post.provider==='api'&&site==='youtube')
          workflow.append(action('核对视频',direct));
        workflow.append(action('恢复编辑',unlock,'text'),action('登记结果',record,'primary','ok'));
      }
    }
    const edit=()=>{if(!changed){changed=true;actions()}};
    actions();
    const fields=draft.fields.map((f,i)=>{
      const v=h('textarea','pm-input pm-field');v.value=f[1];v.readOnly=locked;
      const n=note([...f[1]].length+' 字');
      v.rows=draft.fields.length===1?Math.min(15,Math.max(8,Math.ceil(f[1].length/37)+f[1].split('\n').length-1)):Math.min(10,Math.max(i?3:1,Math.ceil(f[1].length/46)));
      v.setAttribute('aria-label',words[f[0]]||f[0]);
      v.oninput=()=>{f[1]=v.value;n.textContent=[...v.value].length+' 字';edit()};
      return col(flex(h('b','',words[f[0]]||f[0]),row(n,action('复制',()=>copy(f[1]),'text','copy'))),v)
    });
    const [ai,aiCheck]=checkbox('含 AI 合成内容',draft.synthetic);
    ai.disabled=locked;ai.onchange=()=>{draft.synthetic=ai.checked;edit()};
    const media=col(flex(h('b','','随稿素材 · '+draft.assets.length),!locked&&action('选择素材',chooseMedia,'text','plus')),
      preview(draft.assets,draft.media));
    const options=draft.assets.filter(k=>k.endsWith('.mp4'));
    if(!locked&&options.length){
      const pick=select([['','无主视频'],...options.map(k=>[k,asset(k).name])],draft.media);
      pick.onchange=()=>{draft.media=pick.value;edit();compose()};
      media.append(label('主视频',pick));
    }
    for(const k of draft.assets)media.append(flex(download(k),note(size(asset(k).bytes))));
    if(!draft.assets.length)media.append(note('可添加视频、封面与字幕。'));
    const hints=[];
    if(data.reminders[site])hints.push('跟进时间 '+fmt(data.reminders[site]*1000));
    if(post.account)hints.push('账号 '+post.account);
    if(s==='queued')hints.push('本机排期 '+fmt(post.due*1000));
    if(post.provider)hints.push(({web:'网页交接',api:'官方接口',manual:'手工回填'})[post.provider]);
    if(post.note)hints.push(post.note);
    if(s==='handoff')hints.push('请到官方页面完成发布，并在这里登记结果。');
    if(s==='ready'&&!changed)hints.push('本版已复核，修改后需重新确认。');
    $('pm-editor').replaceChildren(
      flex(row(mark(site),h('h2','',data.names[site]),badge),workflow),
      ...((hints.length||post.receipt)?[h('div','pm-details',hints.join(' · '),' ',post.receipt&&external('查看原始链接 ↗',post.receipt))]:[]),
      ...(authorRules[site]?[h('div','pm-details','本渠道需作者本人撰写，按社区规则核查推广资格。 ',
        external('社区规则 ↗',authorRules[site]),site==='linuxdo'&&external(' · 开源推广声明 ↗','https://linux.do/t/topic/1776670'))]:[]),
      h('div','pm-split',col(fields,aiCheck,
        note(isApi?'网页投稿时请按平台要求自行标记。直连仅发送正文与主视频。':'打开官方网页后，请核对账号和平台的 AI 标注要求。')),media),
      flex(note('第 '+post.rev+' 版 · '+fmt(post.updated)),
        !locked&&action('已在别处提交？登记结果',()=>leave(record),'text')));
  }
  function desk(){
    const editor=h('div','pm-card pm-editor');editor.id='pm-editor';
    const menu=h('div','pm-card pm-channels',flex(h('h2','','发布渠道'),note(data.posts.length+' 个')));
    const channels=h('div','pm-platforms',data.posts.map(p=>{
      const b=h('button','pm-channel',mark(p.channel),h('span','pm-network',data.names[p.channel]),stage(p.stage));
      b.setAttribute('aria-pressed',p.channel===activeChannel);
      b.onclick=()=>{if(p.channel!==activeChannel)selectChannel(p.channel)};
      return b;
    }));
    if(data.posts.length<Object.keys(data.names).length)
      channels.append(action('补充渠道',()=>leave(()=>newCampaign(true)),'text','plus'));
    menu.append(channels);
    return h('div','pm-board',menu,editor);
  }
  function library(){
    return h('div','pm-gallery',data.assets.length?data.assets.map(a=>{
      const sites=data.posts.filter(p=>p.assets.includes(a.key)).map(p=>data.names[p.channel]);
      return h('div','pm-card pm-tile',preview([a.key],a.key.endsWith('.mp4')?a.key:'')||h('div','pm-caption','CC'),
        download(a.key),note(size(a.bytes)+' · '+(sites.join(' / ')||'尚未选用')));
    }):note('当前计划暂无本机素材。请在渠道稿件内选择素材。'));
  }
  function remind(p){
    const current=data.reminders[p.channel]||0;
    const date=new Date(current?current*1000:Date.now()+3600000);
    const local=new Date(date.getTime()-date.getTimezoneOffset()*60000).toISOString().slice(0,16);
    const when=input('',local,'datetime-local');
    async function apply(value){
      await call('remind',{id:data.id,site:p.channel,rev:p.rev,when:value,previous:current});
      $('dialog').close();await reload();
    }
    overlay('跟进 '+data.names[p.channel],label('本机时间',when),
      note('提醒保存在本机日历。需要系统通知时请导出并导入日历应用。不会发布内容。'),
      row(current>0&&action('完成提醒',()=>apply(0)),action('保存提醒',()=>{
        const value=Math.floor(new Date(when.value).getTime()/1000);
        if(!Number.isFinite(value)||value<=Date.now()/1000)throw Error('请选择未来时间。');
        return apply(value);
      },'primary')));
  }
  function exportCalendar(){
    const entries=Object.entries(data.reminders);
    if(!entries.length)throw Error('请先设置一条跟进提醒。');
    const utc=t=>new Date(t).toISOString().replace(/[:-]|\.\d{3}/g,'');
    const lines=['BEGIN:VCALENDAR','VERSION:2.0','PRODID:-//Warden//Campaigns//EN'];
    for(const [site,when] of entries){
      lines.push('BEGIN:VEVENT','UID:'+data.id+'-'+site+'@warden.local','DTSTAMP:'+utc(Date.now()),
        'DTSTART:'+utc(when*1000),'DTEND:'+utc((when+900)*1000),
        'SUMMARY:Warden '+project().target.replace(/[^a-z0-9_-]/gi,'').slice(0,25)+' / '+data.names[site],
        'BEGIN:VALARM','TRIGGER:PT0S','ACTION:DISPLAY','DESCRIPTION:Warden follow-up','END:VALARM','END:VEVENT');
    }
    lines.push('END:VCALENDAR','');
    const url=URL.createObjectURL(new Blob([lines.join('\r\n')],{type:'text/calendar;charset=utf-8'}));
    const a=h('a');a.download='warden-reminders.ics';a.href=url;a.click();
    setTimeout(()=>URL.revokeObjectURL(url),1000);
  }
  function calendar(){
    const posts=[...data.posts];
    const time=p=>data.reminders[p.channel]||Infinity;
    posts.sort((a,b)=>time(a)-time(b));
    return h('div','pm-card pm-log',flex(h('h2','','跟进日历'),action('导出日历',exportCalendar,'secondary','calendar')),
      note('按本机时间排列。提醒适合手工投稿、核对审核结果和复盘，不会自动投递。导出为日历快照，改期后需重新导入。'),
      posts.map(p=>{
        const due=data.reminders[p.channel];
        return h('div','pm-follow',row(mark(p.channel),action(data.names[p.channel],()=>selectChannel(p.channel),'text')),
          stage(p.stage),due?h('span',due<Date.now()/1000?'red':'',fmt(due*1000)):note('待安排'),
          action(due?'管理提醒':'设置提醒',()=>remind(p),'secondary'));
      }));
  }
  function ledger(){
    const exportLogs=action('导出记录',()=>{
      const a=h('a');
      const file={project:project(),events:data.events,channels:data.posts.map(({channel,rev,stage,provider,account,receipt,updated,note})=>
        ({channel,rev,stage,provider,account,receipt,updated,note}))};
      const url=URL.createObjectURL(new Blob([JSON.stringify(file,null,2)],{type:'application/json'}));
      a.download='warden-'+data.id+'.json';a.href=url;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000);
    },'secondary','down');
    return h('div','pm-card pm-log',flex(h('h2','','最近 '+data.events.length+' 条记录'),exportLogs),
      note('最多显示和导出最近 120 条，含人工登记的链接与备注，请保存在本机。'),
      data.events.map(entry=>h('div','pm-event',note(fmt(entry.stamp)),h('b','',data.names[entry.site]||'计划'),
        stage(entry.stage),h('div','',entry.note,' ',entry.receipt&&external('原始链接 ↗',entry.receipt)))));
  }
  function metrics(){
    const stat=project().metrics;
    const labels={stars:'Star',forks:'Fork',downloads:'附件下载',issues:'外部 Issue',pulls:'外部 PR',views:'独立访客',clones:'独立克隆'};
    return h('div','pm-card pm-metrics',h('h2','','仓库传播数据'),
      stat?[note(stat.repo+' · 最新采样 '+fmt(stat.at)),
        h('div','pm-counters',Object.entries(labels).map(([k,title])=>col(note(title),h('strong','',String(stat[k]))))),
        note('数据来自项目的 GitHub 统计快照，各计划共用。无法据此判定某个渠道带来了多少新增用户。')]:
        note('还没有匹配此仓库的统计快照。数据缺失时不记为零。'),
      h('h2','','本次推广进度'),
      h('div','pm-counters',Object.keys(statuses).filter(k=>data.posts.some(x=>x.stage===k)).map(k=>
        col(note(statuses[k]),h('strong','',String(data.posts.filter(p=>p.stage===k).length))))),
      note('已发布含人工回填与历史导入。可在发布记录中查看依据。'));
  }
  function paint(){
    clearTimeout(autoTimer);
    const add=action('新建计划',()=>leave(newCampaign),'secondary','plus');
    if(!data.id){
      page.replaceChildren(h('div','pm-card pm-metrics',h('h1','','推广发布'),
        note('选一个已登记的项目，按版本准备各渠道的稿件、素材和回执。'),Object.keys(data.targets).length?add:link('接入项目','#/connect','pm-link')));
      return;
    }
    const c=project();
    setActive(c.target);
    draft=structuredClone(channel());
    const pick=select(data.campaigns.map(p=>[p.id,p.name+'  ·  '+p.version]),c.id);
    pick.setAttribute('aria-label','切换推广计划');
    pick.onchange=()=>{const next=pick.value;pick.value=c.id;leave(()=>load(next).catch(e=>toast(e.message,true)))};
    const posted=data.posts.filter(p=>p.stage==='posted').length;
    const header=flex(col(row(h('h1','','推广发布'),h('span','pm-local',icon('lock',13),'本机工作区')),
      row(note(data.targets[c.target]),c.commit_id&&h('code','',c.commit_id.slice(0,8)),c.website&&external('项目主页 ↗',c.website))),
      row(pick,add));
    const nav=h('div','pm-tabs',Object.entries({drafts:'渠道稿件',library:'素材库  '+data.assets.length,calendar:'跟进日历',records:'发布记录',stats:'传播数据'}).map(([key,title])=>{
      const b=h('button',tab===key?'pm-on':'',title);
      b.onclick=()=>{if(tab!==key)leave(()=>{tab=key;paint()})};return b;
    }));
    const count=row(note('已发布'),h('b','',posted+' / '+data.posts.length));
    const body={drafts:desk,library,calendar,records:ledger,stats:metrics}[tab]();
    page.replaceChildren(h('div','pm-wrap',header,flex(nav,count),body));
    if(tab==='drafts'){
      compose();
      const active=page.querySelector('.pm-channel[aria-pressed="true"]');
      if(active&&active.parentNode.scrollWidth>active.parentNode.clientWidth){
        active.parentNode.scrollLeft=active.offsetLeft-active.parentNode.offsetLeft-12;
      }
    }
    if(data.posts.some(p=>['sending','queued'].includes(p.stage))){
      const update=()=>{
        if(changed||$('dialog').open||page.querySelector('video:not([paused])')?.paused===false){
          autoTimer=setTimeout(update,4000);return;
        }
        reload();
      };
      autoTimer=setTimeout(update,4500);
    }
  }
  document.addEventListener('click',e=>{
    const a=e.target.closest('a[href^="#/"]');
    if(a&&changed&&!e.ctrlKey&&!e.metaKey){
      e.preventDefault();leave(()=>{window.location.hash=a.hash})
    }
  },{signal,capture:true});
  await load();
}
