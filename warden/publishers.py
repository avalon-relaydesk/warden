"""Opt-in, process-local clients for the official X and YouTube APIs.

No web session, browser profile or external scheduling service is used. A session
only belongs to the target chosen at startup. No automatic write retries.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import threading
import time
from urllib import error, parse, request

from .repo_io import read_file

X = "https://api.x.com/2"
GOOGLE = "https://www.googleapis.com"
YT = GOOGLE + "/youtube/v3"
HOSTS = {"api.x.com", "www.googleapis.com", "youtube.googleapis.com", "oauth2.googleapis.com"}
ID = re.compile(r"[A-Za-z0-9_-]{1,96}")


class DeliveryError(Exception):
    """Only fixed, public messages may reach the journal."""


class Unknown(DeliveryError):
    pass


class NoRedirect(request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        raise DeliveryError("平台要求重定向，已停止。")


def call(method, url, token="", payload=None, mime="application/json", headers=None):
    part = parse.urlsplit(url)
    if part.scheme != "https" or part.netloc not in HOSTS or part.fragment:
        raise DeliveryError("平台地址不符合约定。")
    opts = {"Accept": "application/json", "User-Agent": "Warden-Publisher/1"}
    if headers:
        opts.update(headers)
    if token:
        opts["Authorization"] = "Bearer " + token
    if payload is not None:
        opts['Content-Type'] = mime
        if isinstance(payload, dict):
            payload = json.dumps(payload, ensure_ascii=False).encode()
    req = request.Request(url, data=payload, headers=opts, method=method)
    try:
        with request.build_opener(NoRedirect).open(req, timeout=75) as res:
            data = res.read(2_000_001)
            if len(data) > 2_000_000:
                raise Unknown("回执过大，请在平台核对。")
            reply = json.loads(data) if data else {}
            if not isinstance(reply, dict):
                raise Unknown("回执格式异常，请在平台核对。")
            return reply, res.headers.get('Location', '')
    except error.HTTPError as exc:
        code = exc.code
        exc.close()
        if code in (401, 403):
            raise DeliveryError("平台未授权操作，请核对账号、应用权限及配额。") from None
        if code == 429:
            raise DeliveryError("平台要求降低频率。未自动重试。") from None
        if code in (400, 402, 404, 413, 415, 422):
            raise DeliveryError(f"平台拒绝请求（HTTP {code}），请核对内容与账户条件。") from None
        raise Unknown(f"未取得确定结果（HTTP {code}），先检查平台记录。") from None
    except (OSError, ValueError, TimeoutError):
        raise Unknown("连接中断或回执无法解析，先在平台核实。") from None


def must_id(value):
    if not isinstance(value, str) or not ID.fullmatch(value):
        raise Unknown("缺少明确的平台编号，请在平台核对。")
    return value


class Direct:
    def __init__(self, target="", port=0, client=call):
        self.target, self.port, self.call = target, port, client
        self.lock = threading.Lock()
        self.pending, self.sessions = {}, {}
        self.x_id = os.getenv("WARDEN_X_CLIENT_ID", "") if target else ""
        self.google_file = os.getenv("WARDEN_YOUTUBE_CLIENT_FILE", "") if target else ""

    def availability(self, project):
        if not self.target or self.target != project:
            return {}
        with self.lock:
            return {site: ("connected" if self.sessions.get(site, ("", 0))[1] > time.time()
                          else "configured" if configured else "missing")
                    for site, configured in [("x", self.x_id), ("youtube", self.google_file)]}

    def credentials(self, site):
        if self.target and site == "x" and self.x_id:
            return self.x_id, ""
        if self.target and site == "youtube" and self.google_file:
            try:
                client = json.loads(read_file(Path(self.google_file), limit=32768))["installed"]
                return client['client_id'], client.get('client_secret', '')
            except (KeyError, TypeError, ValueError, OSError):
                pass
        raise DeliveryError("请先配置自己的平台应用。")

    def redirect(self, site):
        return f"http://127.0.0.1:{self.port}/oauth/warden/{site}"

    def authorize(self, site):
        client_id, _ = self.credentials(site)
        state, verifier = secrets.token_urlsafe(32), secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
        with self.lock:
            self.pending[site] = (state, verifier, time.time()+600)
        if site == 'x':
            base, scopes = "https://x.com/i/oauth2/authorize", "tweet.read users.read tweet.write media.write"
        else:
            base = "https://accounts.google.com/o/oauth2/v2/auth"
            scopes = GOOGLE + "/auth/youtube.upload " + GOOGLE + "/auth/youtube.readonly"
        return base + '?' + parse.urlencode(dict(response_type='code', client_id=client_id,
            redirect_uri=self.redirect(site), state=state, scope=scopes,
            code_challenge=challenge, code_challenge_method='S256'))

    def finish(self, site, qs):
        with self.lock:
            item = self.pending.get(site)
            if (not item or item[2] < time.time() or len(qs.get("state", [])) != 1
                    or not secrets.compare_digest(item[0], qs["state"][0]) or len(qs.get("code", [])) != 1):
                raise DeliveryError("授权已取消或过期。")
            self.pending.pop(site)
        client_id, secret = self.credentials(site)
        params = dict(client_id=client_id, redirect_uri=self.redirect(site), code=qs['code'][0],
                      grant_type="authorization_code", code_verifier=item[1])
        if secret:
            params.update(client_secret=secret)
        endpoint = X + "/oauth2/token" if site == "x" else "https://oauth2.googleapis.com/token"
        data, _ = self.call("POST", endpoint, payload=parse.urlencode(params).encode(),
                            mime="application/x-www-form-urlencoded")
        token = data.get("access_token")
        if not token or not isinstance(token, str):
            raise DeliveryError("未完成授权。")
        with self.lock:
            self.sessions[site] = (token, time.time()+min(int(data.get("expires_in", 3600)), 86400)-60)

    def token(self, site):
        with self.lock:
            token, expiry = self.sessions.get(site, ("", 0))
        if not token or expiry <= time.time():
            raise DeliveryError("请重新连接平台。会话只在本次运行有效。")
        return token

    def identify(self, site, token):
        if site == "x":
            data = self.call("GET", X + "/users/me?user.fields=protected", token)[0].get("data", {})
            if data.get("protected") is not False:
                raise DeliveryError("请先确认这是可公开发布的项目账号。")
            return must_id(data.get("id")), "@" + must_id(data.get("username"))
        if site != "youtube":
            raise DeliveryError("此渠道请使用官方网页。")
        found = self.call('GET', YT + "/channels?part=snippet&mine=true", token)[0].get("items", [])
        if len(found) != 1:
            raise DeliveryError("需要唯一可核对的频道。")
        return must_id(found[0].get('id')), str(found[0]['snippet']['title'])[:96]

    def x_video(self, token, filename):
        init, _ = self.call('POST', X+'/media/upload/initialize', token, {
            'total_bytes': filename.stat().st_size, 'media_type':'video/mp4', 'media_category':'tweet_video'})
        mid = must_id(init.get('data', {}).get('id'))
        base = X+'/media/upload/'+mid
        with filename.open('rb') as stream:
            i = 0
            while chunk := stream.read(4*1024*1024):
                boundary = secrets.token_hex(20)
                content = (f'--{boundary}\r\nContent-Disposition: form-data; name="segment_index"\r\n\r\n{i}\r\n'
                           f'--{boundary}\r\nContent-Disposition: form-data; name="media"; filename="clip.mp4"\r\n'
                           'Content-Type: video/mp4\r\n\r\n').encode() + chunk + f'\r\n--{boundary}--\r\n'.encode()
                self.call('POST', base+'/append', token, content, 'multipart/form-data; boundary='+boundary)
                i += 1
        data = self.call('POST', base+'/finalize', token, b'')[0].get('data', {})
        for _ in range(32):
            if must_id(data.get('id')) != mid:
                raise DeliveryError("媒体编号不一致，未发布。")
            info = data.get('processing_info') or {}
            if not info or info.get('state') == 'succeeded':
                return mid
            if info.get('state') not in ('pending', 'in_progress'):
                break
            time.sleep(min(12,max(1,int(info.get('check_after_secs', 3)))))
            data = self.call('GET', X+'/media/upload?media_id='+mid, token)[0].get('data', {})
        raise DeliveryError("视频还未处理成功，未发帖。")

    def send(self, site, account, fields, media, synthetic):
        token = self.token(site)
        if self.identify(site, token)[0] != account:
            raise DeliveryError("登录账号已变化，停止发送。")
        if site == 'x':
            post = {'text':fields[0][1]}
            if media:
                post['media'] = {'media_ids':[self.x_video(token, media)]}
            if synthetic:
                post['made_with_ai'] = True
            data = self.call('POST', X+'/tweets', token, post)[0].get('data', {})
            post_id = must_id(data.get('id'))
            if not post_id.isdecimal():
                raise Unknown("平台未返回有效帖子编号。")
            return 'posted', 'https://x.com/i/status/'+post_id, 'X 已返回帖子编号'
        if site != "youtube" or not media:
            raise DeliveryError("YouTube 需要 MP4 视频。")
        size = media.stat().st_size
        params = {'snippet':{'title':fields[0][1], 'description':fields[1][1], 'categoryId':'28'},
                  'status':{'privacyStatus':'public','containsSyntheticMedia':synthetic}}
        _, location = self.call('POST', GOOGLE+'/upload/youtube/v3/videos?part=snippet,status&uploadType=resumable',
            token, params, headers={'X-Upload-Content-Length':str(size),'X-Upload-Content-Type':'video/mp4'})
        parsed = parse.urlsplit(location)
        if (parsed.scheme != 'https' or parsed.netloc not in ('www.googleapis.com','youtube.googleapis.com')
                or parsed.path != '/upload/youtube/v3/videos' or not parsed.query or parsed.fragment):
            raise DeliveryError("未收到预期的官方上传地址。")
        with media.open('rb') as f:
            data, _ = self.call('PUT',location,token,f,'video/mp4',{'Content-Length':str(size)})
        vid = must_id(data.get('id'))
        link = 'https://www.youtube.com/watch?v='+vid
        return self.video_result(token, account, vid, link)

    def video_result(self, token, account, vid, link):
        try:
            rows = self.call('GET', YT+'/videos?part=snippet,status&id='+must_id(vid),token)[0].get('items', [])
            if len(rows)==1 and rows[0]['id']==vid and rows[0]['snippet']['channelId']==account:
                status=rows[0]['status']
                if status.get('uploadStatus') in ('failed','rejected','deleted'):
                    return 'uncertain', link, '平台未通过，请核对后处理'
                if status.get('uploadStatus')=='processed' and status.get('privacyStatus')=='public':
                    return 'posted', link, 'YouTube 已确认公开'
        except (DeliveryError, KeyError, TypeError):
            pass
        return 'review', link, '已收到视频编号，待核对公开状态'
