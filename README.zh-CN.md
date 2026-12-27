# Warden

[English](README.md) · [下载 Alpha](https://github.com/avalon-relaydesk/warden/releases/tag/v0.4.0-alpha.1) · [40 秒中文短片](https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.1/demo-zh-CN.mp4) · [两分钟中文实操](https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.1/guide-zh-CN.mp4)

**一个人维护几个 Git 仓库，今天有哪些事情在等你决定？**

Warden 把项目巡检和待复核工单放在本机。文档链接断了，第一次检查建一张工单。接下来只改了笔记，Warden 把新的检查结果记到原工单里。等你提交修复、完整复查通过，工单会显示「已恢复，待确认」。

[![提交两次，只开一单。点击播放 Warden 演示](https://raw.githubusercontent.com/avalon-relaydesk/warden/c2da10b0e4bb11349dc8a529d93c9e6791ece9d7/cover-zh-CN.jpg)](https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.1/demo-zh-CN.mp4)

短片中的工单机是动画示意。控制台来自本机的临时项目。从 [00:40 开始跟做](https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.1/guide-zh-CN.mp4)，演示会在独立的测试仓库里引入断链、提交无关文件、修复并模拟人工确认。激活已安装 Warden 的虚拟环境后，在源码目录运行 `python operations/standalone/check_first_project.py --require-one-incident` 即可[复现实验](operations/standalone/check_first_project.py)。

**源码预览** · [推广发布](docs/publishing/README.md)按项目和版本管理双语渠道稿、素材、复核和回执。此功能默认关闭，已发布的 Alpha 安装包尚未包含。

## 第一次使用

准备 Python 3.12 或更新版本和 Git。以下命令在空目录执行。Windows 可把 `python` 换成 `py -3.12`，Linux 可换成 `python3`。

```sh
python -m venv .venv
```

Windows PowerShell 激活 `.\.venv\Scripts\Activate.ps1`，Linux 使用 `source .venv/bin/activate`。然后安装这个版本。

```sh
python -m pip install --no-deps https://github.com/avalon-relaydesk/warden/releases/download/v0.4.0-alpha.1/warden_control_plane-0.4.0a1-py3-none-any.whl
warden start
```

打开终端打印的本机地址，进入「AI 运维」。示例仓库有意留了一处失效链接，应看到一项待复核问题。按 Ctrl+C 结束本次值守并清理正常退出的临时示例。关闭网页不会停止进程。只看一次结果可运行 `warden start --once`。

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
