# Release campaigns in Warden

Source preview · This feature is opt-in. The Alpha 1 downloads predate it. The local console is in Chinese.

Run Warden from this checkout using an existing project registry. For first-time setup, follow [the project guide](../../README.md). The commands below assume a registry named `warden.json`.

```sh
python -m warden --config warden.json serve --promotion --port 0
```

Open the printed loopback address and choose **推广发布** (Publishing), or append `/#/promotion` to the address. The publishing UI and its data live in Warden. This mode needs no social API connection. It runs no background repository checks unless you explicitly request them. A browser tab can close while the server keeps running. Ctrl+C stops the foreground server.

## One campaign per release

1. Select a registered project, then **新建计划** (New campaign). Record the version, optionally its full commit ID and HTTPS project page. The commit is a maintainer-supplied reference. Warden does not claim that the checkout matches it.
2. Choose destinations. The optional bilingual source text populates English fields for international destinations and Chinese fields for Chinese sites. The editor does no translation. The three author-only destinations below receive empty fields. **补充渠道** adds missing destinations without overwriting previous work.
3. Attach local assets, pick a primary video if needed and check the actual copy and media. Review disclosure, rights, language and private information. Click **复核稿件** to approve a revision locally. Saving changes invalidates that review. You must still review each site’s current terms, content limits and account.
4. **打开投稿页** opens the approved official website. X and Bluesky include the text in their composer URL, which may enter browser history. For other sites copy individual fields and select the files on the destination website. Some links lead to the dashboard or home page. Verify the signed-in identity. No cookies are read or copied.
5. After completing submission on the platform, **登记结果** records evidence. Track a pending review, platform schedule, published link, confirmed absence or unknown result separately. A handoff alone always remains pending. A manually entered link records your assertion. It never performs a remote check.
6. **跟进日历** sets local follow-ups for any channel. Export the calendar file and import it into your calendar app for notifications. It is a snapshot containing project IDs, channels and times. It never authorizes delivery. **发布记录** exports the latest 120 events and current channel states to local JSON, which may contain handles, links and private notes. The local database retains earlier events. **传播数据** shows a repository snapshot alongside campaign progress. Repository traffic is shared across campaigns and cannot establish channel attribution.

The 22 web destinations are X, YouTube, Product Hunt, LinkedIn, Instagram, Threads, Bluesky, Facebook, Pinterest, Reddit, Bilibili, Juejin, TikTok, Hacker News, DEV, Medium, LINUX DO, V2EX, Xiaohongshu, Douyin, Zhihu and WeChat Official Accounts. They are web entry points. Account availability, permissions, posting requirements and moderation vary. Check [Hacker News](https://news.ycombinator.com/newsguidelines.html), [V2EX](https://www.v2ex.com/about), [LINUX DO](https://linux.do/guidelines) and its [open-source promotion rules](https://linux.do/t/topic/1776670) before drafting. Warden skips bulk copy for these three communities and requires the author to confirm original writing.

## Import, export and backups

```sh
python -m warden --config warden.json promotion import --target sample --kit ./kit --name Launch --release v1
python -m warden --config warden.json promotion list
python -m warden --config warden.json promotion metrics --id CAMPAIGN_ID --file ./history.json
```

Example `kit/campaign.json` with the optional files placed alongside it. Use the exact channel names and field order defined in [CHANNELS](../../warden/promotion.py). Any provided submission URLs are ignored. A previous offline kit with a literal `const posts=` object in `index.html` is also read as JSON data only. Author-only channels must be created by hand in the UI.

```json
{"posts":{
  "X":{"fields":[["Post","New release"]],"assets":[],"synthetic":false},
  "YouTube":{"fields":[["Title","Release walkthrough"],["Description","Demo with captions"]],
    "assets":[["Video","demo.mp4"],["Captions","demo.srt"]],"synthetic":true}
}}
```

Media types are MP4, JPG, JPEG, PNG, SRT and VTT, up to 256 MiB each. The library deduplicates identical files by content and extension. Only files assigned to the campaign are offered. Additional covers and subtitles must be uploaded on the platform. The history file is a local JSON array. The last sample must match the registered repository. The importer retains only the following aggregate fields and counts entries marked `external`.

```json
[{"repo":"example/sample","at":"2026-01-01T00:00:00Z","stars":1,"forks":0,"downloads":2,
  "views":{"unique":3},"clones":{"unique":1},"issues":[],"pulls":[{"author":"external"}]}]
```

Keep the configured state directory outside all managed repositories. Back up the whole `promotion/` subdirectory including the SQLite database and `media/` with the server stopped. Use a trusted single-user host. Local processes with the same user's file access can read these files. They are not encrypted by Warden. Changing a project's ID, repository, local path or default branch hides its existing campaigns until the binding matches again. Never include operational state or operator keys in release packages.

## Optional official APIs

Only X and YouTube have direct clients. They were tested with simulated transports. Live provider eligibility, cost and public visibility must be confirmed with your own application and account. The default web-only mode requires none of this setup.

1. Read the [X pricing](https://docs.x.com/x-api/getting-started/pricing) or [YouTube upload requirements](https://developers.google.com/youtube/v3/docs/videos/insert) before making API requests. Even identity reads can consume quota or cost money.
2. Create the Warden operator key once if the registry has none, using `python -m warden --config warden.json ops init-owner`. Keep it local and private. It is shared with other privileged Warden operations.
3. For X use a public client with [OAuth 2.0 and PKCE](https://docs.x.com/fundamentals/authentication/oauth-2-0/authorization-code), set `WARDEN_X_CLIENT_ID`, and register the exact callback `http://127.0.0.1:47111/oauth/warden/x`. Requested scopes are `tweet.read users.read tweet.write media.write`. For YouTube enable the Data API and set `WARDEN_YOUTUBE_CLIENT_FILE` to an absolute path outside the repository containing a [desktop OAuth client](https://developers.google.com/identity/protocols/oauth2/native-app) JSON. It uses the loopback callback `/oauth/warden/youtube` and the upload and read-only scopes. Set only the provider you intend to use.
4. Start `python -m warden --config warden.json serve --publish-target sample --port 47111`. Substitute one enabled target ID and use the matching port for callbacks. No other project can use this session. Finish the browser authorization under **官方直连**, then refresh in Warden. Tokens remain in memory, with no refresh tokens persisted.
5. Confirm the destination account, disclosure flag, content, time and potential charges. X supports text or text with one MP4. YouTube sends title, description and a primary MP4 with a public visibility request. Neither client posts extra assets. The short-lived confirmation is tied to the account, campaign and draft revision. An account change at delivery time halts the operation.
6. A local scheduled delivery requires this server process to remain running with valid authorization. Cancel a queued send before it starts. After a restart check the original process and platform before any new attempt. An ambiguous result is locked for reconciliation. A YouTube ID remains pending until a status read confirms public processing. X records a returned post ID, which cannot guarantee continuing visibility. Warden does not automatically resend uncertain writes.

## 中文速查

在现有配置下使用 `serve --promotion`，打开左侧「推广发布」。选项目和版本，填中英文原稿，再分渠道复核。默认仅在本机处理。网页交接后在平台完成投稿，手工登记回执。跟进日历只做提醒，跨设备同步取决于使用的日历软件。

X 和 YouTube 的可选直连需要自己的平台应用、操作员密钥和逐条确认。排期依赖当前进程与本次授权。平台权限、用量和收费独立计算。重启后遇到「待核对」请先查平台记录和原进程，确认没有发布或排期后才恢复编辑。
