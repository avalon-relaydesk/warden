"""Warden campaign ledger. Opening a composer never proves publication."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import threading
import time
from urllib.parse import urlsplit, urlencode, parse_qs

from .publishers import DeliveryError, Direct, Unknown
from .repo_io import checked_path, checked_root, read_file

# Auth destinations are fixed in the client, never imported from a draft.
CHANNELS = {
    'x': ('X', 'https://twitter.com/intent/tweet', 'x.com twitter.com', ['Post']),
    'youtube': ('YouTube', 'https://studio.youtube.com/', 'youtube.com youtu.be', ['Title','Description']),
    'producthunt': ('Product Hunt', 'https://www.producthunt.com/posts/new','producthunt.com',
                    ['Name','Tagline','Website','Description','First comment']),
    'linkedin': ('LinkedIn','https://www.linkedin.com/feed/', 'linkedin.com', ['Post']),
    'instagram': ('Instagram','https://www.instagram.com/', 'instagram.com', ['Caption']),
    'threads': ('Threads','https://www.threads.com/', 'threads.com threads.net', ['Post']),
    'bluesky': ('Bluesky','https://bsky.app/intent/compose', 'bsky.app', ['Post']),
    'facebook': ('Facebook','https://www.facebook.com/', 'facebook.com fb.watch', ['Post']),
    'pinterest': ('Pinterest','https://www.pinterest.com/pin-creation-tool/', 'pinterest.com pin.it',
                  ['Title','Description','Destination']),
    'reddit': ('Reddit','https://www.reddit.com/r/SideProject/submit/','reddit.com redd.it',['Title','Body']),
    'bilibili': ('Bilibili','https://member.bilibili.com/platform/upload/video/frame','bilibili.com b23.tv',
                 ['标题','简介','标签']),
    'juejin': ('掘金','https://juejin.cn/editor/drafts/new?v=2','juejin.cn',['标题','Markdown 正文']),
    'tiktok': ('TikTok','https://www.tiktok.com/tiktokstudio/upload','tiktok.com',['Caption']),
    'hn': ('Hacker News','https://news.ycombinator.com/submit','news.ycombinator.com',['Title','Website','Body']),
    'devto': ('DEV','https://dev.to/new','dev.to',['Title','Body']),
    'medium': ('Medium','https://medium.com/new-story','medium.com',['Title','Body']),
    'linuxdo': ('LINUX DO','https://linux.do/','linux.do',['标题','正文']),
    'v2ex': ('V2EX','https://www.v2ex.com/new','v2ex.com',['标题','正文']),
    'xiaohongshu': ('小红书','https://creator.xiaohongshu.com/','xiaohongshu.com xhslink.com',['标题','正文']),
    'douyin': ('抖音','https://creator.douyin.com/','douyin.com',['正文']),
    'zhihu': ('知乎','https://zhuanlan.zhihu.com/write','zhihu.com',['标题','正文']),
    'wechat': ('微信公众号','https://mp.weixin.qq.com/','mp.weixin.qq.com',['标题','正文']),
}
PERSONAL = {'hn','linuxdo','v2ex'}
CHINESE = {'bilibili','juejin','linuxdo','v2ex','xiaohongshu','douyin','zhihu','wechat'}
NAMES = {v[0]: k for k,v in CHANNELS.items()}
TYPES = {'.mp4':'video/mp4','.png':'image/png','.jpg':'image/jpeg','.jpeg':'image/jpeg',
         '.srt':'text/plain','.vtt':'text/vtt'}
MAX_FILE = 256*1024*1024
KEY = re.compile(r'[a-f0-9]{64}\.(mp4|png|jpg|jpeg|srt|vtt)')


def compact(v):
    return json.dumps(v,ensure_ascii=False,separators=(',',':'),allow_nan=False)


def stamp():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def field(s,limit=200,empty=False):
    if (not isinstance(s,str) or len(s)>limit or (not empty and not s.strip())
            or any(ord(c)<32 and c not in '\t\r\n' for c in s)):
        raise ValueError('内容为空、包含控制字符或过长。')
    return s.strip()


def web_link(link,channel=None):
    if not link:
        return ''
    link = field(link,2048)
    p = urlsplit(link)
    h = p.hostname or ''
    if (not h or p.scheme!='https' or p.username is not None or p.password is not None
            or p.port not in (None,443) or '\\' in link or any(c.isspace() for c in link)):
        raise ValueError('请使用公开的 HTTPS 链接。')
    if channel:
        hosts = CHANNELS[channel][2].split()
        if (not any(h==x or h.endswith('.'+x) for x in hosts) or not p.path.strip('/')
                or p.path.rstrip('/') == urlsplit(CHANNELS[channel][1]).path.rstrip('/')):
            raise ValueError('请填写该渠道的实际发布链接。')
        if channel=='x' and not re.fullmatch(r'/[^/]+/status/[0-9]+/?',p.path):
            raise ValueError('请填写具体的 X 帖子链接。')
        if channel=='youtube' and not (h=='youtu.be' or p.path.startswith(('/shorts/','/live/'))
                or p.path=='/watch' and parse_qs(p.query).get('v')):
            raise ValueError('请填写具体的 YouTube 视频链接。')
        if channel=='hn' and (p.path!='/item' or not parse_qs(p.query).get('id',[''])[0].isdecimal()):
            raise ValueError('请填写 Hacker News 条目链接。')
    return link


def receipt_id(site,link):
    p=urlsplit(link)
    if site=='x':
        return p.path.strip('/').rsplit('/',1)[-1]
    if site=='youtube':
        return parse_qs(p.query).get('v',[p.path.strip('/').rsplit('/',1)[-1]])[0]
    if site=='hn' or site=='wechat':
        return link
    return (p.hostname,p.path.rstrip('/'))


def composer(channel,fields):
    url = CHANNELS[channel][1]
    if channel in ('x','bluesky'):
        url += '?' + urlencode({'text':fields[0][1]})
    return url


def blank_post(k):
    return dict(channel=k,fields=[[title,''] for title in CHANNELS[k][3]],assets=[],media='',
                synthetic=False,stage='draft',receipt='',note='',rev=0,due=0,provider='',account='',
                confirmed='',updated=stamp(),remote_id='')


def validate_post(post):
    fields=post['fields']
    if not fields or not fields[0][1].strip():
        raise ValueError('先填写标题或正文。')
    ch=post['channel']
    if ch=='youtube':
        if len(fields[0][1])>100 or len(fields[1][1].encode())>5000 or not post['media']:
            raise ValueError('YouTube 需要 MP4，标题最多 100 字，说明不超过 5000 字节。')
    if ch=='producthunt':
        if any(not v for _,v in fields[:4]) or len(fields[0][1])>40 or len(fields[1][1])>60:
            raise ValueError('请补齐产品名、简介、网址和描述，并核对长度。')
        web_link(fields[2][1])
    if ch in ('tiktok','bilibili','douyin') and not post['media']:
        raise ValueError('请先选择主视频。')
    if ch in ('instagram','xiaohongshu','pinterest') and not post['assets']:
        raise ValueError('请先添加素材。')


def read_kit(path):
    # Data only. Never execute a kit script or use an imported composer URL.
    root=checked_root(path)
    if (root/'campaign.json').is_file():
        posts=json.loads(read_file(checked_path(root,'campaign.json')).decode('utf-8-sig'))['posts']
    else:
        src=read_file(checked_path(root,'index.html')).decode('utf-8-sig')
        _,mark,tail=src.partition('const posts=')
        if not mark:
            raise ValueError('未找到发布包数据。')
        posts,_=json.JSONDecoder().raw_decode(tail.lstrip())
    if not isinstance(posts,dict) or not posts or set(posts)-set(NAMES):
        raise ValueError('发布包渠道无法识别。')
    return posts


def public_metrics(path):
    records=json.loads(read_file(path,limit=12*1024*1024))
    row=records[-1]
    stats={k:row.get(k) for k in ('repo','at','stars','forks','downloads')}
    for k in ('issues','pulls'):
        stats[k]=sum(x['author']=='external' for x in row[k])
    for k in ('views','clones'):
        stats[k]=row[k]['unique']
    if not isinstance(stats['at'],str) or not all(type(stats[k]) is int and stats[k]>=0 for k in
                                                 ('stars','forks','downloads','issues','pulls','views','clones')):
        raise ValueError('传播快照不可用。')
    return stats


class Promotion:
    def __init__(self,control,direct=None):
        self.cp=control
        self.cfg=control.config
        self.direct=direct or Direct()
        self.root=self.cfg.output_path(self.cfg.state_dir/'promotion')
        self.root.mkdir(parents=True,exist_ok=True,mode=0o700)
        self.file=self.root/'campaigns.sqlite3'
        self.media=self.cfg.output_path(self.root/'media')
        self.media.mkdir(exist_ok=True,mode=0o700)
        self.proofs={}
        self.lock=threading.Lock()
        self.running=set()
        self.session=secrets.token_hex(16)
        with self.db() as c:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS campaigns(
              id TEXT PRIMARY KEY, target TEXT, binding TEXT, name TEXT, version TEXT, commit_id TEXT,
              website TEXT, created TEXT, metrics TEXT, UNIQUE(binding,name,version));
            CREATE TABLE IF NOT EXISTS drafts(
              campaign TEXT, site TEXT, body TEXT, PRIMARY KEY(campaign,site));
            CREATE TABLE IF NOT EXISTS assets(
              campaign TEXT, key TEXT, name TEXT, bytes INTEGER, PRIMARY KEY(campaign,key));
            CREATE TABLE IF NOT EXISTS events(
              seq INTEGER PRIMARY KEY, campaign TEXT, site TEXT, stage TEXT, stamp TEXT, note TEXT, receipt TEXT);
            CREATE TABLE IF NOT EXISTS reminders(
              campaign TEXT, site TEXT, due INTEGER, PRIMARY KEY(campaign,site));
            """)

    @contextmanager
    def db(self):
        self.cp.fleet.require_current()
        for tail in ('','-journal','-wal','-shm'):
            self.cfg.output_path(self.file.with_name(self.file.name+tail))
        db=sqlite3.connect(self.file,timeout=5)
        db.row_factory=sqlite3.Row
        try:
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        finally:
            db.close()

    def binding(self,tid):
        t=self.cfg.get_target(tid)
        return hashlib.sha256(compact([t.id,t.repo_slug,str(t.local_path),t.default_branch]).encode()).hexdigest()

    def campaign(self,c,id):
        row=c.execute('SELECT * FROM campaigns WHERE id=?',(id,)).fetchone()
        if not row or row['binding']!=self.binding(row['target']):
            raise ValueError('项目范围已变化，请重新选择。')
        return row

    def create(self,tid,name,version='',commit='',website='',channels=None,source=None):
        key=secrets.token_hex(12)
        binding=self.binding(tid)
        sites=list(CHANNELS) if channels is None else channels
        if not isinstance(sites,list) or not sites or len(sites)>len(CHANNELS) or not set(sites)<=set(CHANNELS):
            raise ValueError('请选择可用渠道。')
        if commit and not re.fullmatch('[a-f0-9]{40}(?:[a-f0-9]{24})?',commit):
            raise ValueError('请使用完整 Git 提交号。')
        try:
            with self.db() as c:
                c.execute('INSERT INTO campaigns VALUES(?,?,?,?,?,?,?,?,NULL)',
                          (key,tid,binding,field(name,88),field(version,72,True),commit,web_link(website),stamp()))
                row=self.campaign(c,key)
                for channel in dict.fromkeys(sites):
                    self.seed(c,row,channel,source or {})
                self.log(c,key,'','draft','新建发布计划')
        except sqlite3.IntegrityError:
            raise ValueError('同一项目已有同名同版本计划，请打开原计划。') from None
        return key

    @staticmethod
    def log(c,key,site,status,detail,url=''):
        c.execute('INSERT INTO events(campaign,site,stage,stamp,note,receipt) VALUES(?,?,?,?,?,?)',
                  (key,site,status,stamp(),detail,url))

    @staticmethod
    def put(c,key,post):
        post['updated']=stamp()
        post['rev']+=1
        c.execute('INSERT OR REPLACE INTO drafts VALUES(?,?,?)',(key,post['channel'],compact(post)))

    def get(self,c,key,site,rev=None):
        self.campaign(c,key)
        r=c.execute('SELECT body FROM drafts WHERE campaign=? AND site=?',(key,site)).fetchone()
        if not r:
            raise ValueError('该计划没有此渠道。')
        data=json.loads(r[0])
        if rev is not None and (type(rev) is not int or data['rev']!=rev):
            raise ValueError('稿件已在其他窗口更新，请刷新后核对。')
        return data

    def snapshot(self,key=''):
        targets={k:t.name for k,t in self.cfg.targets.items() if t.enabled}
        with self.db() as c:
            rows=[dict(a) for a in c.execute('SELECT * FROM campaigns ORDER BY rowid DESC')
                  if a['target'] in targets and a['binding']==self.binding(a['target'])]
            for row in rows:
                row.pop('binding')
                row['metrics']=json.loads(row['metrics']) if row['metrics'] else None
            if not key and rows:
                key=rows[0]['id']
            out={'campaigns':rows,'targets':targets,'id':key,'names':{k:v[0] for k,v in CHANNELS.items()}}
            if key:
                current=self.campaign(c,key)
                posts=[json.loads(r[0]) for r in c.execute('SELECT body FROM drafts WHERE campaign=?',(key,))]
                for post in posts:
                    if post['stage'] in ('sending','queued') and post.get('session')!=self.session:
                        post['stage']='uncertain'
                        post['note']='运行实例已变化。请先核实原进程和平台记录，禁止盲目重发。'
                    post.pop('session',None)
                reminders={r['site']:r['due'] for r in c.execute('SELECT * FROM reminders WHERE campaign=?',(key,))}
                out.update(reminders=reminders,personal=sorted(PERSONAL),posts=sorted(posts,key=lambda v:list(CHANNELS).index(v['channel'])),
                  assets=[dict(a) for a in c.execute('SELECT key,name,bytes FROM assets WHERE campaign=?',(key,))],
                  events=[dict(a) for a in c.execute('SELECT * FROM events WHERE campaign=? ORDER BY seq DESC LIMIT 120',(key,))],
                  direct=self.direct.availability(current['target']))
            return out

    def store_file(self,name,data):
        name=field(name,160)
        ext=Path(name).suffix.lower()
        if '/' in name or '\\' in name or ':' in name or ext not in TYPES or len(data)>MAX_FILE or not data:
            raise ValueError('仅支持不超过 256 MB 的 MP4、JPG、PNG、SRT 或 VTT。')
        if (ext=='.mp4' and data[4:8]!=b'ftyp' or ext=='.png' and not data.startswith(b'\x89PNG\r\n\x1a\n')
                or ext in ('.jpg','.jpeg') and not data.startswith(b'\xff\xd8\xff')):
            raise ValueError('素材与文件类型不符。')
        if ext in ('.srt','.vtt'):
            data.decode('utf-8-sig')
        ref=hashlib.sha256(data).hexdigest()+ext
        dest=self.cfg.output_path(self.media/ref)
        if not dest.exists():
            from .onboarding import write_new
            try:
                write_new(dest,data)
            except FileExistsError:
                pass
        if dest.stat().st_size!=len(data):
            raise ValueError('素材写入不完整。')
        return ref,name,len(data)

    def attach(self,key,name,data):
        with self.db() as c:
            self.campaign(c,key)
        entry=self.store_file(name,data)
        with self.db() as c:
            self.campaign(c,key)
            c.execute('INSERT OR IGNORE INTO assets VALUES(?,?,?,?)',(key,*entry))
        return entry[0]

    def resolve_asset(self,c,key,ref):
        if not isinstance(ref,str) or not KEY.fullmatch(ref):
            raise ValueError('素材编号无效。')
        self.campaign(c,key)
        found=c.execute('SELECT * FROM assets WHERE campaign=? AND key=?',(key,ref)).fetchone()
        path=self.cfg.output_path(self.media/ref)
        if not found or not path.is_file() or path.stat().st_size!=found['bytes']:
            raise ValueError('素材缺失或长度已变。')
        return path

    def import_kit(self,key,path):
        path=checked_root(path)
        raw=read_kit(path)
        prepared={}
        assets={}
        for label,doc in raw.items():
            k=NAMES[label]
            if k in PERSONAL:
                raise ValueError('该社区请通过控制台创建空白渠道，并由作者本人按社区规则撰写。')
            post=blank_post(k)
            if (not isinstance(doc,dict) or not isinstance(doc.get('fields'),list)
                    or len(doc['fields'])<len(post['fields'])
                    or not all(isinstance(pair,list) and len(pair)==2 for pair in doc['fields'])):
                raise ValueError('稿件字段不完整。')
            for i,item in enumerate(post['fields']):
                item[1]=field(doc['fields'][i][1],64000,True)
            entries=doc.get('assets',[])
            if not isinstance(entries,list) or len(entries)>32:
                raise ValueError('素材清单不符合要求。')
            for _,relative in entries:
                src=checked_path(path,relative)
                if relative not in assets:
                    if len(assets)>=96:
                        raise ValueError('单次最多导入 96 份素材。')
                    assets[relative]=self.store_file(src.name,read_file(src,limit=MAX_FILE))
                ref=assets[relative][0]
                if ref not in post['assets']:
                    post['assets'].append(ref)
                if not post['media'] and ref.endswith('.mp4'):
                    post['media']=ref
            post['synthetic']=doc.get('synthetic',True) is True
            prepared[k]=post
        with self.db() as c:
            self.campaign(c,key)
            for k,item in prepared.items():
                previous=self.get(c,key,k)
                if previous['rev']!=1 or previous['stage']!='draft':
                    raise ValueError('为保护已有稿件，发布包只可导入空白计划。')
                item['rev']=1
                self.put(c,key,item)
            for entry in assets.values():
                c.execute('INSERT OR IGNORE INTO assets VALUES(?,?,?,?)',(key,*entry))
            self.log(c,key,'','draft',f'导入 {len(prepared)} 份渠道稿件与 {len(assets)} 份素材，未向外发送')

    def sync_metrics(self,key,path):
        data=public_metrics(checked_root(path))
        with self.db() as c:
            target=self.cfg.get_target(self.campaign(c,key)['target'])
            if not target.repo_slug or data['repo']!=target.repo_slug:
                raise ValueError('数据来源与当前登记项目不一致。')
            c.execute('UPDATE campaigns SET metrics=? WHERE binding=?',(compact(data),self.binding(target.id)))

    @staticmethod
    def sender_alive(post):
        pid=post.get('worker_pid',0)
        if not pid:
            return False
        if os.name=='nt':
            import ctypes
            from ctypes import wintypes
            lib=ctypes.WinDLL('kernel32',use_last_error=True)
            lib.OpenProcess.restype=wintypes.HANDLE
            handle=lib.OpenProcess(0x1000,0,pid)
            if not handle:
                return ctypes.get_last_error()!=87
            lib.CloseHandle(wintypes.HANDLE(handle))
            return True
        try:
            os.kill(pid,0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def expand(self,body):
        # Batch creation writes new rows only. Existing drafts and evidence stay intact.
        key=body['id']
        sites=body['channels']
        if not isinstance(sites,list) or not sites or len(sites)>len(CHANNELS) or not set(sites)<=set(CHANNELS):
            raise ValueError('请选择有效渠道。')
        with self.db() as c:
            row=self.campaign(c,key)
            existing={r[0] for r in c.execute('SELECT site FROM drafts WHERE campaign=?',(key,))}
            if existing.intersection(sites):
                raise ValueError('所选渠道已有稿件，请刷新后核对。')
            for site in dict.fromkeys(sites):
                self.seed(c,row,site,body.get('copy',{}))
            self.log(c,key,'','draft',f'新增 {len(set(sites))} 个渠道，未覆盖已有内容')
        return self.snapshot(key)

    def seed(self,c,row,site,source):
        post=blank_post(site)
        if site in PERSONAL:
            self.put(c,row['id'],post)
            return
        if not isinstance(source,dict):
            raise ValueError('双语稿件格式错误。')
        fields=source.get('zh' if site in CHINESE else 'en',{})
        if not isinstance(fields,dict):
            raise ValueError('双语稿件格式错误。')
        title=field(fields.get('title',''),150,True)
        body=field(fields.get('body',''),16000,True)
        for item in post['fields']:
            if item[0] in ('Title','标题','Name'):
                item[1]=title
            if item[0] in ('Post','Body','Description','简介','Caption','Markdown 正文','正文'):
                item[1]=body
            if item[0] in ('Website','Destination') and (title or body):
                item[1]=row['website']
        self.put(c,row['id'],post)

    def change(self,action,body):
        if action=='load':
            return self.snapshot(body.get('id',''))
        if action=='create':
            key=self.create(body['target'],body['name'],body.get('version',''),body.get('commit',''),
                            body.get('website',''),body.get('channels'),body.get('copy'))
            return self.snapshot(key)
        if action=='expand':
            return self.expand(body)
        key,site=body['id'],body['site']
        if type(body.get('rev')) is not int:
            raise ValueError('请刷新并核对稿件版本。')
        if action in ('prepare','authorize','recheck'):
            return self.remote_action(action,key,site,body)
        with self.db() as c:
            row=self.campaign(c,key)
            post=self.get(c,key,site,body['rev'])
            stage=post['stage']
            if stage in ('sending','queued') and post.get('session')!=self.session:
                stage='uncertain'
                if action in ('record','unlock') and self.sender_alive(post):
                    raise ValueError('旧服务仍在运行。请回原窗口核对，避免重复发布。')
            result={}
            if action=='remind':
                due=body['when']
                if type(due) is not int or due and not time.time()<due<time.time()+2*366*86400:
                    raise ValueError('请选未来两年内的本机时间。')
                old=c.execute('SELECT due FROM reminders WHERE campaign=? AND site=?',(key,site)).fetchone()
                if (old[0] if old else 0)!=body.get('previous',0):
                    raise ValueError('提醒已在其他窗口更新，请刷新。')
                if due:
                    c.execute('INSERT OR REPLACE INTO reminders VALUES(?,?,?)',(key,site,due))
                    msg='本地跟进提醒 · '+datetime.fromtimestamp(due,timezone.utc).isoformat()
                else:
                    c.execute('DELETE FROM reminders WHERE campaign=? AND site=?',(key,site))
                    msg='已完成本地提醒'
                self.log(c,key,site,stage,msg)
                return {'when':due}
            if action in ('save','approve'):
                if stage not in ('draft','ready','failed'):
                    raise ValueError('此记录已交接或已锁定。请先核实实际状态。')
                values=body['values']
                if not isinstance(values,list) or len(values)!=len(post['fields']):
                    raise ValueError('稿件字段与渠道不一致。')
                for item,value in zip(post['fields'],values):
                    item[1]=field(value,64000,True)
                selected=body['assets']
                if not isinstance(selected,list) or len(selected)>32 or len(set(selected))!=len(selected):
                    raise ValueError('素材清单无效。')
                for ref in selected:
                    self.resolve_asset(c,key,ref)
                video=body.get('media','')
                if not isinstance(video,str) or video and (video not in selected or not video.endswith('.mp4')):
                    raise ValueError('主视频不属于所选素材。')
                post.update(assets=selected,media=video,synthetic=body.get('synthetic') is True,
                            stage='draft',confirmed='',note='',receipt='',due=0,provider='',account='',remote_id='')
                msg='已保存，原复核失效'
                if action=='approve':
                    if site in PERSONAL and (body.get('original') is not True or post['synthetic']):
                        raise ValueError('请核实社区要求并确认作者本人撰写，勿批量投递。')
                    validate_post(post)
                    post.update(stage='ready',confirmed=stamp())
                    msg='已复核本版文案及素材'
            elif action=='handoff':
                if stage!='ready':
                    raise ValueError('请先复核这版文案。')
                result['url']=composer(site,post['fields'])
                post.update(stage='handoff',provider='web')
                msg='已准备官方网页交接，等待实际结果'
            elif action=='record':
                if stage in ('sending','queued','posted'):
                    raise ValueError('该记录不能手工覆盖。')
                outcome=body['outcome']
                if outcome not in {'posted','scheduled','review','failed','uncertain'}:
                    raise ValueError('无效的处理结果。')
                link=web_link(body.get('receipt',''),site)
                note=field(body.get('note',''),500,True)
                if (outcome=='posted' and not link) or (not note and not link):
                    raise ValueError('公开结果需要具体链接，其他状态至少要有一项凭据。')
                if outcome=='failed' and (not note or body.get('confirmed_absent') is not True):
                    raise ValueError('只有核实未发布并记录原因后才可重试。')
                if outcome=='posted':
                    for other in c.execute("SELECT campaign,receipt FROM events WHERE site=? AND stage='posted'",(site,)):
                        if other['campaign']!=key and receipt_id(site,other['receipt'])==receipt_id(site,link):
                            raise ValueError('此作品已登记在其他计划中。')
                post.update(stage=outcome,receipt=link,note=note,provider='manual',due=0)
                msg='人工登记 · '+(note or '已核对链接')
            elif action=='unlock':
                if stage not in ('handoff','scheduled','review','uncertain','sending','queued'):
                    raise ValueError('当前状态无需恢复。')
                if stage in ('queued','sending') and post.get('session')==self.session:
                    raise ValueError('请先取消排期或等待执行结果。')
                if body.get('confirmed_absent') is not True:
                    raise ValueError('请先到平台确认没有草稿排期或已发布内容。')
                msg='核实未发出，恢复草稿 · '+field(body.get('note',''),500)
                post.update(stage='draft',confirmed='',note='',receipt='',provider='',due=0,account='',remote_id='')
            elif action=='cancel':
                if stage!='queued' or post.get('session')!=self.session:
                    raise ValueError('任务已开始或不属于本次会话。')
                post.update(stage='ready',due=0,account='',provider='')
                msg='已取消本地排期，没有发送'
            elif action=='submit':
                with self.lock:
                    proof=self.proofs.pop(body.get('proof',''),None)
                if (not proof or proof['expires']<time.time() or proof['key']!=key or proof['site']!=site
                        or proof['rev']!=post['rev'] or stage!='ready' or row['target']!=self.direct.target
                        or body.get('account')!=proof['account'] or body.get('confirm') is not True):
                    raise ValueError('请重新核对版本与目标账号。')
                due=body.get('due',0)
                if type(due) not in (int,float) or due and not time.time()-2<due<proof['until']:
                    raise ValueError('排期需在本次授权有效期内。')
                post.update(stage='queued',due=due or time.time(),account=proof['account'],
                            remote_id=proof['remote_id'],session=self.session,worker_pid=os.getpid(),provider='api')
                msg='已确认单渠道发布 · '+post['account']
            else:
                raise ValueError('未知操作。')
            self.put(c,key,post)
            self.log(c,key,site,post['stage'],msg,post['receipt'])
        return result | {'post':post}

    def remote_action(self,action,key,site,body):
        with self.db() as c:
            project=self.campaign(c,key)['target']
            post=self.get(c,key,site,body.get('rev',-1))
        if site not in ('x','youtube') or self.direct.target!=project:
            raise ValueError('这个项目没有开启平台直连。')
        if action=='authorize':
            return {'url':self.direct.authorize(site)}
        if action=='recheck':
            if post['provider']!='api' or site!='youtube' or post['stage']!='review':
                raise ValueError('当前没有可复查的上传记录。')
            token=self.direct.token(site)
            if self.direct.identify(site,token)[0]!=post['remote_id']:
                raise ValueError('请切换回原频道。')
            vid=parse_qs(urlsplit(post['receipt']).query)['v'][0]
            state,link,note=self.direct.video_result(token,post['remote_id'],vid,post['receipt'])
            with self.db() as c:
                self.get(c,key,site,post['rev'])
                post.update(stage=state,note=note)
                self.put(c,key,post)
                self.log(c,key,site,state,note,link)
            return {'post':post}
        if post['stage']!='ready':
            raise ValueError('本版内容尚未复核，或已完成交接。')
        validate_post(post)
        if len([r for r in post['assets'] if r.endswith('.mp4')])>1 and not post['media']:
            raise ValueError('请选择唯一主视频。')
        if site=='x' and post['assets'] and not post['media']:
            raise ValueError('X 直连只发纯文字或一段主视频。图片稿请使用官方网页。')
        account_id,name=self.direct.identify(site,self.direct.token(site))
        code=secrets.token_urlsafe(24)
        with self.direct.lock:
            until=self.direct.sessions[site][1]-30
        with self.lock:
            self.proofs={k:v for k,v in self.proofs.items() if v['expires']>time.time()}
            self.proofs[code]=dict(key=key,site=site,rev=post['rev'],remote_id=account_id,
                account=name,expires=time.time()+120,until=until)
        return {'proof':code,'account':name,'until':until,'remote_id':account_id}

    def dispatch(self,key,site):
        # Claim under a database lock. No remote calls inside the transaction.
        with self.db() as c:
            row=self.campaign(c,key)
            post=self.get(c,key,site)
            if (post['stage']!='queued' or post['due']>time.time()
                    or self.direct.target!=row['target'] or post.get('session')!=self.session):
                return
            post['stage']='sending'
            self.put(c,key,post)
            self.log(c,key,site,'sending','已领取任务，正在核对账号和素材')
        link=''
        try:
            media=None
            if post['media']:
                with self.db() as c:
                    media=self.resolve_asset(c,key,post['media'])
                with media.open('rb') as stream:
                    if hashlib.file_digest(stream,'sha256').hexdigest()!=post['media'].split('.')[0]:
                        raise DeliveryError('主视频内容已变化，未发送。')
            self.cp.fleet.require_current()
            stage,link,note=self.direct.send(site,post['remote_id'],post['fields'],media,post['synthetic'])
        except Unknown as exc:
            stage,note='uncertain',str(exc)
        except DeliveryError as exc:
            stage,note='failed',str(exc)
        except Exception:
            stage,note='uncertain','未得到确定回执，请核对平台记录，不自动重发。'
        with self.db() as c:
            self.get(c,key,site,post['rev'])
            post.update(stage=stage,note=note,receipt=link)
            self.put(c,key,post)
            self.log(c,key,site,stage,note,link)

    def tick(self):
        if not self.direct.target:
            return
        with self.db() as c:
            rows=list(c.execute("""SELECT d.campaign,d.site FROM drafts d JOIN campaigns a ON a.id=d.campaign
                 WHERE a.binding=? AND json_extract(d.body,'$.stage')='queued'
                 AND json_extract(d.body,'$.session')=? AND json_extract(d.body,'$.due')<=?""",
                 (self.binding(self.direct.target),self.session,time.time())))
        for row in rows:
            args=tuple(row)
            with self.lock:
                if args in self.running:
                    continue
                self.running.add(args)
            def worker(pair=args):
                try:
                    self.dispatch(*pair)
                except Exception:
                    pass  # Remain locked; a later instance requires reconciliation.
                finally:
                    with self.lock:
                        self.running.discard(pair)
            threading.Thread(target=worker,daemon=True,name='warden-publish').start()


def promo_get(handler,path,qs):
    svc=handler.server.promotion
    if path.startswith('/oauth/warden/'):
        try:
            site=path[len('/oauth/warden/'):]
            svc.direct.finish(site,qs)
            result="账号授权完成。关闭此页，返回 Warden 刷新发布计划。"
        except Exception:
            result="授权未完成或已过期。请返回 Warden 重新开始。"
        raw=result.encode('utf-8')
        handler._send_headers(200,'text/plain; charset=utf-8',len(raw))
        handler.wfile.write(raw)
        return True
    match=re.fullmatch(r'/api/promo/file/([0-9a-f]{24})/([0-9a-f]{64}\.[a-z0-9]+)',path)
    if not match:
        return False
    if handler.headers.get('Sec-Fetch-Site') not in ('same-origin','none',None):
        raise PermissionError()
    key,ref=match.groups()
    with svc.db() as db:
        file=svc.resolve_asset(db,key,ref)
    total=file.stat().st_size
    start,stop=0,total-1
    ranges=handler.headers.get('Range')
    if ranges:
        parsed=re.fullmatch(r'bytes=([0-9]{1,12})-([0-9]{0,12})',ranges)
        if not parsed:
            handler._send_headers(416,"text/plain",0)
            return True
        start=int(parsed[1])
        stop=min(total-1,int(parsed[2])) if parsed[2] else total-1
        if start>stop:
            handler._send_headers(416,"text/plain",0)
            return True
    length=stop-start+1
    headers={'Accept-Ranges':'bytes','Cross-Origin-Resource-Policy':'same-origin'}
    if ranges:
        headers['Content-Range']=f'bytes {start}-{stop}/{total}'
    with file.open('rb') as src:
        handler._send_headers(206 if ranges else 200,TYPES[file.suffix],length,headers)
        src.seek(start)
        while length>0:
            buf=src.read(min(length,262144))
            if not buf:
                break
            try:
                handler.wfile.write(buf)
            except ConnectionError:
                # A seek, tab change or preview close can cancel an in-flight range.
                break
            length-=len(buf)
    return True


def promo_post(handler,path,qs):
    svc=handler.server.promotion
    parts=path.split('/')
    if (len(parts)!=4 or handler.headers.get_all('X-Warden-Instance',[])!=[handler.server.instance]
            or not handler.headers.get('Origin')):
        raise PermissionError()
    action=parts[-1]
    if action=='asset':
        size=int(handler.headers.get('Content-Length','0'))
        if not (0<size<=MAX_FILE) or set(qs)!={'id','name'} or any(len(a)!=1 for a in qs.values()):
            raise ValueError('单份素材最大 256 MB。')
        blob=handler.rfile.read(size)
        if len(blob)!=size:
            raise ValueError('素材传输不完整。')
        return {'key':svc.attach(qs['id'][0],qs['name'][0],blob)}
    if qs:
        raise ValueError('无效的发布请求。')
    if action in ('prepare','submit','authorize','recheck') and not handler._operator():
        raise PermissionError()
    body=handler._read_json_body()
    try:
        return svc.change(action,body)
    except DeliveryError as exc:
        raise ValueError(str(exc)) from None


def setup(server,target=''):
    if target:
        server.control_plane.config.get_target(target)
    server.promotion=Promotion(server.control_plane,Direct(target,server.server_port))
    server.next_promo_check=0.


def local_cli(cp,args):
    svc=Promotion(cp)
    if args.action=='import':
        raw=read_kit(args.kit)
        key=svc.create(args.target,args.name,args.release,args.commit,args.website,[NAMES[k] for k in raw])
        try:
            svc.import_kit(key,args.kit)
        except Exception:
            with svc.db() as c:
                for name in ('assets','drafts','events'):
                    c.execute(f'DELETE FROM {name} WHERE campaign=?',(key,))
                c.execute('DELETE FROM campaigns WHERE id=?',(key,))
            raise
        return {'campaign':key,'project':args.target,'channels':len(raw),'sent':False}
    if args.action=='metrics':
        svc.sync_metrics(args.id,args.file)
        return {'campaign':args.id,'updated':True}
    return {'campaigns':[{k:c[k] for k in ('id','target','name','version','commit_id')}
                         for c in svc.snapshot()['campaigns']]}
