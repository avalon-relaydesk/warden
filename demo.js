'use strict'
const $=id=>document.getElementById(id)
const base='https://github.com/avalon-relaydesk/warden'
const path=base+'/releases/download/v0.4.0-alpha.1/'
const cases=[
 ['Working link','正常链接','The guide opens.','链接正常。','README.md points to guide.md. The file exists, so there’s nothing to review.','README.md 指向现有的 guide.md，没有待复核的问题。',0,0,0],
 ['Break the link','引入断链','A ticket opens.','新建一张工单。','A commit changes the link to docs/guide.md. That file is missing.','新提交把链接改成了 docs/guide.md，这个文件不存在。',1,1,0],
 ['Check again','复查同一提交','One ticket stays open.','仍然只有一张工单。','The same check runs again on the same revision. No duplicate appears.','同一提交再次执行检查，没有产生重复工单。',0,1,0],
 ['Edit an unrelated note','只改无关笔记','New commit, same problem.','提交变了，问题没变。','Only note.txt changed. Warden adds the latest observation to the open ticket.','只有 note.txt 发生变化。Warden 把新检查结果追加到原工单。',0,1,0],
 ['Repair the README','修复原文档','Recovered, awaiting review.','已恢复，等待复核。','A full recheck finds the link working again. A missing or skipped document would not be enough.','完整检查原文档后，链接已经恢复。缺页或检查不完整都不能确认恢复。',0,1,0],
 ['Confirm the fix','确认归档','One ticket is archived.','一张工单归档。','The test explicitly simulates your confirmation. For a real project, you decide when to close it.','演练脚本明确模拟了人工确认。真实项目由维护者决定何时归档。',0,0,1]]
let zh=new URLSearchParams(location.search).get('lang')==='zh',active=3
const fields=[...document.querySelectorAll('[data-zh]')].map(el=>[el,el.textContent])
function choose(i){
 active=i
 const v=cases[i]
 for(const [k,b] of [...document.querySelectorAll('li button')].entries())b.setAttribute('aria-pressed',String(i===k))
 $('state').textContent=i===0?(zh?'正常基线':'Baseline'):(zh?'工单 001':'Ticket 001')
 $('count').textContent=(zh?'检查 ':'Check ')+(i+1)+' / 6'
 $('detail').textContent=v[zh?3:2]
 $('explain').textContent=v[zh?5:4]
 for (const [i,k] of ['new','pending','archived'].entries())$(k).textContent=v[i+6]
}
let phase=0,revision=1
function renderExample(){
 const t=(en,cn)=>zh?cn:en
 const phases=[
   [t('Draft','草稿'),revision>1?t('The edit cleared the earlier review. Check this version again.','文案改了，上一版的复核失效了。请再次确认。'):t('Read the sample before you mark it ready.','读完示例，再确认这版可以交接。'),t('Review draft','确认稿件')],
   [t('Reviewed','已复核'),t('Try editing one word, or simulate opening the editor.','试着改一个词，或模拟打开投稿页。'),t('Simulate handoff','模拟交接')],
   [t('Awaiting evidence','待回填'),t('Opening the editor leaves the outcome unknown. Add a sample receipt.','打开投稿页后，结果仍然未知。试着登记一份模拟回执。'),t('Add sample receipt','登记模拟回执')],
   [t('Recorded · demo 014','已登记 · 模拟回执 014'),t('This entry is locked. The demo made no real submission.','这条记录已锁定。本次演练没有对外发帖。'),t('Locked','已锁定')]]
 const [label,note,action]=phases[phase];
 $('line').textContent=revision%2?t('Save your route. Open it offline on the trail.','保存出行路线，徒步时也能离线查看。'):t('Save your map. Open it offline on the trail.','保存出行地图，徒步时也能离线查看。')
 $('rev').textContent=t('Draft ','稿件版本 ')+revision
 $('status').textContent=label
 $('status').dataset.done=String(phase===3)
 $('hint').textContent=note
 $('action').textContent=action
 $('action').disabled=phase===3
 $('edit').hidden=phase>1
 $('edit').textContent=t('Edit one word','改一个词')
}
$('action').onclick=()=>{phase=Math.min(3,phase+1);renderExample()}
$('reset').onclick=()=>{phase=0;revision=1;renderExample()}
$('edit').onclick=()=>{if(phase<2){phase=0;revision++;renderExample()}}
function translate(){
 document.documentElement.lang=zh?'zh-CN':'en'
 document.title=zh?'Warden Alpha 2 — 代码发版了，帖子呢？':'Warden Alpha 2 — Did the post go live?'
 $('promocover').src='alpha2/cover-'+(zh?'zh-CN':'en')+'.jpg'
 renderExample()
 for(const [el,en] of fields)el.textContent=zh?el.dataset.zh:en
 $('lang').textContent=zh?'English':'中文'
 $('lang').lang=zh?'en':'zh-CN'
 $('manual').href=base+(zh?'/blob/main/README.zh-CN.md':'#watch-two-projects-together')
 $('steps').replaceChildren()
 cases.forEach((row,i)=>{
   const li=document.createElement('li'),b=document.createElement('button'),n=document.createElement('span')
   n.textContent='0'+(i+1);b.append(n,row[zh?1:0]);li.append(b);$('steps').append(li)
   b.onclick=()=>choose(i)
 })
 choose(active)
}
$('lang').onclick=()=>{zh=!zh;translate();const u=new URL(location.href);if(zh)u.searchParams.set('lang','zh');else u.searchParams.delete('lang');history.replaceState(null,'',u)}
translate()
const player=document.querySelector('video'),modal=$('cinema')
for(const b of document.querySelectorAll('[data-play]')){
 b.onclick=()=>{
   const publishing=b.dataset.play==='publishing'
   const vertical=(publishing||b.dataset.play==='demo') && matchMedia('(max-width: 700px) and (orientation: portrait)').matches
   modal.dataset.vertical=String(vertical)
   const clip=(vertical?(publishing?'publishing-vertical':'warden-vertical'):b.dataset.play)+'-'+(zh?'zh-CN':'en')
   $('filmname').textContent=b.textContent
   $('download').href=player.src=(publishing?base+'/releases/download/v0.4.0-alpha.2/':path)+clip+'.mp4'
   player.replaceChildren()
   const track=document.createElement('track')
   track.kind='captions';track.label=zh?'中文':'English';track.srclang=zh?'zh-CN':'en';track.src=(publishing?'alpha2/':'')+clip+'.vtt'
   player.append(track)
   modal.showModal()
   player.play().catch(()=>{})
 }
}
$('close').onclick=()=>modal.close()
modal.onclose=()=>{player.pause();player.removeAttribute('src');player.load()}
$('copy').onclick=async()=>{
 try{await navigator.clipboard.writeText($('cmd').textContent);$('copy').textContent=zh?'已复制':'Copied'}
 catch{const s=getSelection();s.selectAllChildren($('cmd'));$('copy').textContent=zh?'请选择复制':'Select & copy'}
 setTimeout(()=>$('copy').textContent=zh?'复制命令':'Copy commands',2300)
}
