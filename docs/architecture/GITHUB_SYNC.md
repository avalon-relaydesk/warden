# Warden · GitHub 只读同步

私有值守进程主动连接 GitHub.com，无需开放 Webhook 端口。每个项目单独启用。普通本地巡检、读取缓存或缺少凭据时不会启动这个读端。同步记录不会自动授予改代码、评论、创建 PR 或合并权限。

使用隔离启动命令 `-I -S` 时通常无法访问 pip 安装的 Python 包。GitHub App 签名应在**服务账号的 PATH** 内提供受信任的 Node.js，或者确认签名库可用。也可按下文配置只读短期令牌。工程核验与导出同样需要复核可见性和当前提交。安装入口的交互 CLI 不读取角色文件，导出前在本次受信终端单独提供该项目对应的只读 GitHub 凭据。旧巡检页面的手动 GitHub 采样与本节自动同步各自配置。

## 从只读观察开始

先在 GitHub App 的安装设置中只选所需仓库，仓库权限只开 Metadata、Contents、Issues、Pull requests、Actions 的读取。把下面的项目 ID、仓库名、默认分支和两个数字换成真实值。向已有配置添加时合并同名区段，保留原来的状态目录与项目列表。

```yaml
schema_version: 1
control_plane:
  operations:
    enabled: true
    projects:
      demo-repo:
        mode: observe
        daily: false
        github:
          app_id: 123456
          installation_id: 789012
          private_key_env: WARDEN_GITHUB_APP_KEY
          poll_seconds: 300
          sync_source: false
targets:
  - id: demo-repo
    repo_slug: sample-org/demo
    default_branch: main
    enabled: true
    ai_ops_mode: PAUSED
```

让服务管理器从密钥库为值守进程注入 `WARDEN_GITHUB_APP_KEY`。值为完整的 RSA 私钥 PEM 文本，保留换行。配置只填变量名。不要把私钥或令牌放进仓库、命令行、工单或日志。值守主机需保持时钟同步。

App 签名使用 Python 的可选 `cryptography` 包，未安装时调用 Node.js 内置 crypto。两者有一个即可。Node 通过标准输入接收材料。每次轮询或复核重新签发短期 JWT，唯一的 REST POST 用于申请只读、限单仓的安装令牌。复核和取源只申请 Contents 读取。密钥、JWT 和安装令牌均不写入 Warden 状态库。

也可以由密钥管理器注入仅限目标仓和上述读取权限的短期令牌。用下面的映射替换整个 `github` 区段。此方式仅需 Python 标准库，令牌有效期和轮换由发放方管理。

```yaml
github:
  token_env: WARDEN_GITHUB_TOKEN
  poll_seconds: 300
  sync_source: false
```

两种认证方式互斥。变量名要求 `WARDEN_GITHUB_` 前缀，未指定时分别用示例中的默认名。不会退回读取 `GITHUB_TOKEN`、Git 凭据助手或匿名访问。轮询间隔允许 60 至 86400 秒。去掉项目的 `github` 配置可停用同步。变更配置后按主手册重新启动值守进程。

## 读懂结果

- 首次成功读取各类记录时建立基线。已有工单和旧失败不会批量生成任务。之后分别记录新建、既有记录更新、关闭、合并、默认分支提交变化、发布变化、Actions 失败和已知失败工作流的恢复。
- Issue 和 PR 按更新时间读取。每类每轮最多两页，每页 25 条。变更较多时保留下一页游标，翻页结束才移动时间边界。Actions 和 Release 持续检查首页并轮转复查第 2 至 8 页，最多覆盖最近 200 条。长时间运行的旧任务若离开窗口，其后续状态可能漏掉。两次轮询之间的多次编辑可能被合并，删除记录也可能观察不到。
- 只保存必要的仓库 ID、可见性、提交、时间、页码、合法 ETag、有限数量的版本摘要和工作流结论。事件可带过滤后的短标题、时间和由固定域名构造的链接。工单正文、评论、工作流日志、发布附件和外部链接均不转发。标题始终按不可信输入处理。
- REST 请求仅发往 `api.github.com`。客户端不跟随重定向或分页 URL。单个 JSON 响应上限为 4 MiB，令牌响应上限 32 KiB。单页无效时保留上个有效游标。成功页及事件由调用方一起提交，稳定事件键用于去重。
- `partial` 表示仍有增量页或部分端点读取失败。缺少凭据会显示 `unconfigured`。遇到 `rate_limited` 后停止本轮请求，并根据 Retry-After 或额度恢复时间给出重试间隔。仓库或默认分支不匹配、可见性未知、身份校验失败时不提供新的可信提交。

## 可选取源

仅在已审核的工程任务需要时开启 `sync_source: true`，值守机需安装 Git。启用该项本身不会执行工程任务。PR 只提供元数据。来自 fork、PR、历史提交或无法确认来源的 CI 结果也只供查看。仅本仓的 push、schedule、workflow_dispatch 且分支和提交都匹配时，CI 才携带可信基线。

取源前重新读取仓库与默认分支，核对预期仓库 ID、可见性和完整 40 位提交。只从 `https://github.com/所有者/仓库.git` 抓取指定默认分支的一层历史，抓取后再次核对 SHA，HEAD 固定到该提交。出现竞态会停止任务。每次使用独立空目录中的裸仓，不复用已有目录，不触碰已登记工作树。调用方在任务退出时清理该临时目录。

Git 禁用系统和全局配置、模板、hooks、递归子模块、凭据助手与重定向。取源凭据只在该次 Git 抓取进程环境中传入。运行器从固定提交读取受准许的文件。建议将私有状态目录与密钥放在专用服务账户下，限制同机其他进程读取权限，并为临时目录配置磁盘配额。一次浅抓仍可能包含较大的文件。

## 离线验证

在 Warden 源码根目录执行以下命令。签名用例使用 Node.js 生成一次性测试密钥，无 Node 时该项跳过。HTTP 响应全部来自模拟连接，Git 测试使用本地临时 bundle。通过这些测试只说明本地行为符合约定，真实 App 安装、联网、限额和组织授权仍需在部署环境核验。

```bash
python -B -X utf8 -m unittest discover -s tests -p "test_ops_github*.py" -v
```
