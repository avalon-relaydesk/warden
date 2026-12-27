# Ubuntu 上的 Antigravity 工程任务

仅限已授权将所选内容交给 Google 处理的私有项目。操作员需信任本机安装的 `agy`、当前 Linux 账号和该账号已登录的 Google 身份。公开仓、外部 PR、来历不明的提交或未核实可见性的仓库均不得借用此身份。带 GitHub 标识的项目还须配置[只读同步与可见性核验](GITHUB_SYNC.md)。

## 注册与预检

在受信任注册表的 `control_plane.operations.projects.<项目 ID>` 下合入以下片段。先用不含真实项目数据的诊断任务验收。选择 `patch` 仍需另行配置允许改动的路径、只读上下文及验证方案。

```yaml
mode: diagnose
engineering:
  visibility: private
  writer: antigravity
  reviewer: antigravity
  effort: high
  agent_timeout_seconds: 180
```

可以只把其中一个角色设为 `antigravity`。省略 `model` 和 `review_model` 时使用干净配置下的 CLI 默认模型。需要固定时使用已核对的模型标识。禁止显式选择 Orchestrator。每个阶段都是一次新对话，使用相同提供方的两个角色不保证模型独立。

在可信 Warden 目录或已安装 Warden 的 Python 3.12+ 环境中，以普通用户执行以下命令。第一条只做静态发现，第二条在独立临时目录运行 `--version` 和 `--help`，不发送提示词、不访问用户会话总线。

```sh
python3 -B -X utf8 -c 'from warden.ops.agent_cli import doctor; print(doctor()["antigravity"])'
python3 -B -X utf8 -c 'from shutil import which; from warden.ops.agy_cli import preflight; print(preflight([which("agy") or ""]))'
```

1. `available` 仅表示 PATH 找到了可执行文件。`text_only` 是本地适配条件检查。两项均不保证已认证或模型可用。
2. 预检当前只接受 Linux 上的 `1.5.24` 和对应参数集。安装位置限系统账号主目录下的 `.local/bin/agy`、`/usr/local/bin/agy`、`/usr/bin/agy`。要求常规可执行文件，路径无符号链接，归当前用户或 root 所有，其他用户不能改写。版本更新后应核实[命令行参数与设置](https://antigravity.google/docs/cli/reference/)、权限和事件格式，补充回归测试后再更新支持范围。文件元数据与版本号不能证明软件来源。
3. 已登录的桌面会话需有受用户本人控制的 `/run/user/<uid>/bus` 和可用的 Linux Secret Service。登录由操作员按[官方认证说明](https://antigravity.google/docs/install/)完成。Warden 只向受信任的 CLI 提供经检查的本机总线地址。未继承父进程的凭据、API 密钥、任意总线地址、模型端点或用户配置。若临时主目录下的 CLI 无法读取已授权的登录状态，保持停用。切勿复制令牌、复用日常配置目录或关闭主机保护。

## 2026-12-19 Ubuntu 现场验证

目标机的版本与参数预检通过，实际版本为 `1.5.24`。空输入探测在 15 秒后超时，无法用空输入证明服务可用。随后使用合成的布尔值请求，CLI 初始化事件报告 `permission_mode=strict`，接着出现 `user_input` 和 `error_message`，最终状态为 `ERROR`，退出码为 3。提供方返回了额度限制信息，同时写入标准错误。

此次实测确认了严格权限模式，**尚未验证真实模型成功返回工程 JSON**。Warden 拒绝这次结果，不会自动重试、切换身份或放宽权限。运行器不保留标准错误，也不根据退出码或错误文本推断额度状态。额度恢复后，应先以合成诊断任务核对完整成功回包和证据检查，再接入真实项目。

## 调用边界

- 每次为 CLI 建立独立的临时 HOME 和空工作目录，并检查上级目录不存在 Git 或 Jujutsu 仓库。项目、全局扩展、规则、技能、钩子、MCP 配置和自定义代理都有各自的[发现位置](https://antigravity.google/docs/customization-discovery/)，单独覆盖 `settings.json` 无法隔离它们。
- 使用 `--mode plan`、`--sandbox`、`--disable-slash-commands` 和会话级 `toolPermission=strict`。显式拒绝所有命令、文件读写、网页读取与操作、MCP 调用，授权列表为空。根据[权限规则](https://antigravity.google/docs/permissions/)，`command(*)` 同时覆盖沙箱内外命令。禁用超额使用 AI credits。CLI 沙箱只约束终端命令，不能取代对 CLI 程序自身的信任。
- 标准输入只写一行 JSON 的 `user` 事件，`message.content` 为纯文本，然后关闭输入。提示词不进入进程参数。输入输出均用 `stream-json`，同时传入当前阶段的 JSON Schema。Google 的[无界面运行文档](https://antigravity.google/docs/cli/headless/)说明，工具请求遭拒后仍可能退出 0。Warden 对实际调用拒绝任何标准错误输出、非零退出、权限降级、未知事件、工具或子代理步骤、多轮、会话不符、工作目录遗留文件以及结构化结果与文本不一致。仅版本与帮助预检合并两路输出。
- 工具执行前的限制依赖可信 CLI 落实权限策略。返回流检查只决定是否接纳结果，不能撤销已发生的活动。即使 CLI 在初始化中列出内置工具，也不意味着这些工具获得任何授权。实际输出仍须通过 Warden 的证据、路径、差异和验证检查。模型只提交 JSON 建议，不接触工作树、运行测试或提交改动。

## 失败处理

| 诊断 | 处理 |
| --- | --- |
| `agy_private_only` | 核实真实仓库可见性。公开内容不得改标私有。 |
| `agy_untrusted_install`、`agy_user_bus_unavailable`、`agy_local_profile_unavailable` | 核实安装路径、所有者、权限、用户会话与登录状态。 |
| `agy_version_unverified`、`agy_flags_unavailable` | 当前版本或参数未经核验，停止调用。 |
| `unexpected_process_warning`、`agent_exit` | 可能是认证、额度、参数或权限问题。先用合成输入排查，避免记录原始标准错误、会话 ID 和工程内容。 |
| `agy_session_unverified`、`unexpected_agent_tool`、`unexpected_agent_event` | 当前权限、工具或事件流不符合适配要求，保持停用，核对实际版本行为。 |

从受信任源码目录运行离线回归。测试使用模拟 CLI、合成事件与本地 Python 子进程，不依赖凭据或网络。

```sh
python3 -B -X utf8 -m unittest discover -s tests -p 'test_ops_agy*.py' -v
```
