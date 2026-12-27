# Warden

[English](README.md) · [下载 Alpha 2](https://github.com/avalon-relaydesk/warden/releases/tag/v0.4.0-alpha.2) · [中文演示](https://avalon-relaydesk.github.io/warden/?lang=zh) · [推广发布指南](docs/publishing/README.md)

**代码发版了，哪条帖子真的发出去了？**

Warden 是个人开发者的本地项目管理台。你可以跟踪跨提交的同一个问题，也能在发版后按项目和版本管理渠道稿、素材与发布回执。

[![投稿页打开了。发出去了吗？查看 Alpha 2 演示](https://avalon-relaydesk.github.io/warden/alpha2/cover-zh-CN.jpg)](https://avalon-relaydesk.github.io/warden/?lang=zh)

Alpha 2 新增「推广发布」。同一份演示可以交给多个渠道，各自复核。打开投稿页只会记为待回填。已登记发布的记录锁定，遇到不确定结果先查平台。22 个网页入口中有 2 个可选官方直连客户端，默认关闭。当前两个客户端均只做过离线模拟测试。

## 第一次使用

准备 Python 3.12 或更新版本和 Git。以下命令在空目录执行。Windows 可把 `python` 换成 `py -3.12`，Linux 可换成 `python3`。

```sh
python -m venv .venv
```

Windows PowerShell 激活 `.\.venv\Scripts\Activate.ps1`，Linux 使用 `source .venv/bin/activate`。然后安装这个版本。

```sh
python -m pip install --no-deps https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.2/warden_control_plane-0.4.0a2-py3-none-any.whl
warden start
```

打开终端打印的本机地址，进入「AI 运维」。示例仓库有意留了一处失效链接，应看到一项待复核问题。按 Ctrl+C 结束本次值守并清理正常退出的临时示例。关闭网页不会停止进程。只看一次结果可运行 `warden start --once`。

## 试用推广发布

安装后在项目仓库以外的空目录运行，把示例路径换成自己的 Git 工作树。若已有项目登记表，直接运行第二行并替换配置文件名。

```sh
warden init --target /path/to/your/repo --id sample --out launch.json
warden --config launch.json serve --promotion --port 0
```

打开终端显示的本机地址，在左侧选择「推广发布」。创建一个计划，选择 X，保存测试稿。复核后改一个字再保存，观察它回到草稿。这个实验无需连接社交账号。请勿点击真实投稿入口做测试。

[两分钟旧版工单演示](https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.1/guide-zh-CN.mp4)展示了断链、两次提交和手工确认归档。示例采用临时仓库和模拟数据。

## 接入自己的项目

```sh
warden start /path/to/repo
```

选择一个已有提交的 Git 工作树根目录。Warden 观察当前分支，单独保存配置和历史到用户主目录下的 `.warden/projects/`。使用同一路径和分支可读回观察记录。它不会把文件写进受管项目。只使用信任的本地 Warden 安装和配置。不要让别人提交的项目配置决定你的执行权限。

| 你想知道什么 | 在哪里看 |
| --- | --- |
| 哪个项目检查没通过，数据是否过期 | 项目巡检 → 项目详情 → 检查明细 |
| 哪个问题持续存在，修复后是否复发 | AI 运维 → 任务队列。恢复后仍需人工确认 |
| 怎么在多仓间切换 | 从「接入项目」生成登记命令，用独立配置明确合并 |
| 哪些需要额外授权 | GitHub、模型、外部通知和服务操作均需分别配置 |

### 多仓与可重复执行的命令

在项目外新建工作目录。把路径和分支替换成你的本地值。`init` 只创建新文件，不覆盖已有登记。

```sh
warden init --target /path/to/notes --id notes --ops-observe --branch trunk --out warden.local.json
warden --config warden.local.json ops tick --target notes --force
warden --config warden.local.json jobs list --target notes --json
warden --config warden.local.json brief --target notes --json
warden init --target /path/to/app --id app --ops-observe --branch main --merge-with warden.local.json --out warden.local-team.json
warden --config warden.local-team.json serve --ops --port 0
```

[停用的配置示例](examples/warden.example.yaml)只供查看策略。没有默认接入的公司、云服务或项目。只读观察不启动模型、不推送、不自动合并，也不会自动执行生产修复。

## 这个 Alpha 能做什么

- 本地工作树巡检、提交快照、问题历史、人工归档。日常 Markdown 检查仅扫描提交中的根目录及 `docs/` 下最多 40 份文档，每次最多登记 100 个不同断链，超限标为部分覆盖。不会打开链接。
- 同文档指向同一缺失目标的链接在只读模式下合并。无关提交更新观测记录。完整重检并读到原文档后才能标记恢复。补丁和审批仍依赖精确版本。
- [可选 GitHub 只读同步](docs/architecture/GITHUB_SYNC.md)、[多仓维护](docs/architecture/MAINTENANCE_RUNBOOK.md)、[服务观察](docs/architecture/SERVICE_OPS.md)。
- [候选补丁](docs/architecture/ENGINEERING_RUNNER.md)、[模型执行](docs/architecture/AI_OPS_RUNBOOK.md)和[常驻部署](docs/architecture/LINUX_DEPLOYMENT.md)为高级功能。需自行授权、隔离、计费与复核。预算演练不是模型账单上限。
- 本版本面向 Windows 与 Linux。本机控制台仅供本机使用。没有托管服务、手机推送承诺或自动收集使用数据。Avalon 和 Saber 均不是依赖项。

## 从源码运行

```sh
git clone --single-branch https://github.com/avalon-relaydesk/warden.git
cd warden
python -m warden start --once
python -B -X utf8 -m unittest discover -s tests
```

验签相关测试可选用 Node.js 22 或受支持的 Python 后端。详见[构建与验收](docs/RELEASING.md)、[版本记录](CHANGELOG.md)、[安全反馈](SECURITY.md)和[支持](SUPPORT.md)。

## 一起改进

如果某一步需要靠猜，欢迎用中英文[反馈你卡住的地方](https://github.com/avalon-relaydesk/warden/issues/new/choose)。只用虚构示例，别贴真实路径、日志或凭据。也可以从[适合第一次参与的任务](https://github.com/avalon-relaydesk/warden/issues?q=is%3Aissue%20is%3Aopen%20label%3A%22good%20first%20issue%22)开始。

## License

Warden is distributed under [GNU AGPL-3.0-or-later](LICENSE). See [NOTICE](NOTICE) and [third-party notices](THIRD_PARTY.md). If you modify Warden and let users interact with it remotely, provide those users a prominent way to obtain the corresponding source for the running version. The source link in the console must match the build you deploy.
