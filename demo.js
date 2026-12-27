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
function translate(){
 document.documentElement.lang=zh?'zh-CN':'en'
 document.title=zh?'Warden — 两次提交，一张工单。':'Warden — Two commits. One ticket.'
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
   const vertical=b.dataset.play==='demo' && matchMedia('(max-width: 700px) and (orientation: portrait)').matches
   modal.dataset.vertical=String(vertical)
   const clip=(vertical?'warden-vertical':b.dataset.play)+'-'+(zh?'zh-CN':'en')
   $('filmname').textContent=b.textContent
   $('download').href=player.src=path+clip+'.mp4'
   player.replaceChildren()
   const track=document.createElement('track')
   track.kind='captions';track.label=zh?'中文':'English';track.srclang=zh?'zh-CN':'en';track.src=clip+'.vtt'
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
