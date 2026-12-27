# Warden 维护手册

本手册适用于本机维护者。先读 [快速上手](../../README.md)。新增项目、恢复故障和检查输出都使用显式选择的注册表。

## 一次审查窗口

1. 打开“项目巡检”，先看“需处理”，再看“已到期”。第一项列出阻断及未完成的观察，第二项还包括从未巡检和需要重建基线的项目。分类会重叠。页顶“巡检全部”始终适用于全部启用项目，搜索只过滤显示。
2. 点项目名查看摘要和建议。点历史条查看最近 12 次同一序列的结果。查证具体文件时进入“检查明细”。只看日常通过率可能漏掉覆盖缺失，请同时看阻断原因。
3. 在自己的审核流程中修订产品。返回 Warden 单独复查该项目。新发现、持续、部分解决和已恢复按检查项 ID 比较。隐私规则的两条不同告警属于同一检查项，持续时长不等于单条告警的年龄。
4. 生成“巡检简报”作为当次记录。它会列出短 ID、待处理门禁、最早记录时间及下一次复查。未完成的观察保留此前未解决的门禁。只含快照，不包含实时远端数据。对外分享前检查项目 ID 和组织信息。

```powershell
.\warden.ps1 --config warden.local-team.json fleet --json
.\warden.ps1 --config warden.local-team.json maintain --due-only --json
.\warden.ps1 --config warden.local-team.json report --out .warden-state/review-01.md
```

每次导出请换用新文件名。`report`、`init`、`emit-thin` 和离线生成文件均检查目标边界并拒绝覆盖。不要使用 shell 重定向把输出写进受管仓库。

## 接入与隔离

注册表支持 UTF-8 JSON 或仓库所附的 YAML 子集。行内数组、对象用合法 JSON，不使用 YAML 标签、引用、锚点或多行标量。布尔值写为 `true` / `false`，同一个键只能出现一次。主配置在当前目录查找，`--config` 是全局参数，放在子命令前。Windows 启动器将源码根目录作为工作目录。文件中的相对路径以注册表目录为准。

```yaml
schema_version: 1
control_plane:
  state_dir: ".warden-state"
  bind_host: "127.0.0.1"
  bind_port: 0
  maintenance:
    adaptive: true
    min_hours: 1
    base_hours: 6
    max_hours: 24
    stable_runs: 3
    poll_seconds: 60
    timeout_seconds: 180
    retention: 120
targets:
  - id: "my-app"
    name: "My App"
    local_path: "../my-app"
    repo_slug: ""
    enabled: true
    ai_ops_mode: "PAUSED"
    pr_intake_freeze: true
    governance:
      workflows: "auto"
      required_files: ["LICENSE"]
    policy:
      layer_c_constitutional: [".github/**", "LICENSE*"]
      layer_c_core: ["src/**"]
      layer_a: []
```

保存为 `warden.local-example.yaml` 后，在 `../my-app` 指向预期 Git 工作树的前提下，执行 `.\warden.ps1 --config warden.local-example.yaml maintain --target my-app`。没有 LICENSE 的项目会按此示例产生治理阻断。实际接入优先用 `init` 识别现有文件，再由维护者补齐必需项。

| 选择 | 后果 |
| --- | --- |
| 单仓试用 | `init` 以 ID 和根路径摘要生成独立状态子目录，不读 Git remote，不会把其他仓带入试运行。同一根路径及 ID 重用这段试用记录。 |
| 合并候选 | `init --merge-with FILE --out NEW.json` 从现役配置重新生成候选，保留旧路径和状态库。生成器不会把另一份草稿里的人为调整自动带入。 |
| 停用 | 修改当前文件的 `enabled` 为 `false`，停止旧进程，再启动新进程。不会自动扫描、读 GitHub 或接受单仓操作。保留原状态，输出仍避开停用项目。 |
| 改变项目身份 | 同一 ID 换路径、远端标识、默认分支或更换工作树实例时，旧状态不能证明新项目通过。路径、远端和默认分支参与演练账本的身份绑定。 |
| 改变检查策略 | 门禁配置或有效隐私名单变化会使旧证据失效。只改唤醒、超时、保留量不影响既有覆盖。改变调频参数会立即复查，保留未解决项。 |
| 重新启用 | 沿用匹配身份的记录。若停用期间有改动，建议马上执行一次单仓巡检。 |

控制面与产品目录应分离。工作树要有至少一个提交。不要将状态目录设到目标内。避免 UNC 路径、目录联接、符号链接及共享硬链接。多个独立状态库不会互相协调，正式使用时指定一个现役注册表和一个值守进程。不要在其他同端口的旧实例中操作新版状态。

## 复查如何调整

时间使用带时区的 UTC 记录，浏览器显示本地时间，账本分桶与简报显示 UTC。默认按下表执行。

| 情况 | 下一次及原因 |
| --- | --- |
| 首次有效且干净 | 6 小时。开始累计稳定轮次。 |
| 到期且同版本、同覆盖、干净 | 第 3 轮后 12 小时，第 6 轮后 24 小时。上限保持 24 小时。 |
| 提前手动复查 | 同状态不延后原先的到期时间，不额外累计稳定轮次。界面显示策略间隔和实际到期时间，两次观察的时间差可能更短。 |
| 新提交、脏工作树、无法确认行尾转换、检查项扩大或恢复 | 回到常规周期。持续不确定不会延长。 |
| 适用检查失败，或此前有的检查不再有证据 | 1 小时复查。已通过的其他检查不能抵消缺失。 |
| 无法观察 | 1、2、4、8、16、24 小时退避。计数未知，保留上次有效时间和原有阻断，等待新证据。 |
| 停机后重启 | 每个已到期项目补一次，不追赶历史轮次。系统时钟回拨触发保守复查。 |

`adaptive: false` 时所有状态使用 `base_hours`。最短、常规、最长均为 1 到 24 的整数且依次不减。`stable_runs` 可选 2–100，`poll_seconds` 可选 5–3600，`timeout_seconds` 可选 10–1800，`retention` 可选 12–1000。调频只响应实际观察到的变化。它不会监听文件系统，刚提交时如需即时结论请点单独巡检。

前台值守先成功绑定端口再检查到期列表。逐仓运行，下一次轮询从上轮结束起算。单仓探针默认最多运行 180 秒，不含排队和状态库等待。进程异常中断时，认领票据在超时上限加 30 秒后失效。工作线程在写锁内核对票据、当前配置与取消信号。快照、决策和事件在同一事务中提交。反复的存储失败会延长唤醒间隔，并在页面显示错误。

## 证据边界

| 组件 | 范围与限制 |
| --- | --- |
| 工作树 | 只读 Git 清单、索引、提交和文件。检查已跟踪与未被忽略的工作区候选。未提交改动可以参与预览，不能据此延长周期。仓库在读取期间变化会使本轮无效。 |
| 隐私与资产 | 确定性本地模式、敏感路径及配置的资产清单。`PUBLICATION_DENY_HASHES` 可配置额外的私有规则。普通文件有大小限制，允许的品牌文件使用各自上限。若未提供私有名单，只运行内置规则。结果不能保证发现所有敏感内容。 |
| 工作流 | `required` 要求存在可检查的文件，`auto` 首次无文件时跳过。检查静态声明，包括引用格式、权限、事件检出和脚本表达式。未能解析的结构列入 `manual_review`。40 位格式不证明提交真实、归属可信或运行环境达标。 |
| 许可和赞助 | 只在显式配置时检查。核对 TOML 许可声明、许可标题及部分 Python 导入，赞助项按巡检时的剩余期限评估。无法由此证明许可证全文、运行时行为、总签发期限、实际页面展示或商业合规。 |
| 治理与公开 | `required_files` 决定文件存在性检查。FAQ 条数是信息，未配置项不计分。首次公开的提交和标签历史单列，日常通过不授权发布。 |
| GitHub | 需有 `repo_slug` 和服务进程的 `WARDEN_GITHUB_TOKEN`，仅由页面按钮或 `github --target ID` 手动请求。不会使用普通 `GITHUB_TOKEN`。PR 与 Issue 列表各取首批最多 50 条，Issue 列表剔除 PR。计数下限、部分失败和未知值分开显示。不推算贡献者、留存或可用并发槽。 |
| 演练账本 | 只计算模拟金额。按 UTC 月和项目记账，同库所有项目共享 45 美元月度演练上限，项目还受单独配置限制。分诊每天 0.40 美元，4 个 6 小时桶各最多 0.10 美元。手动模式不能放宽注册策略和继承限制。48 美元为预付配置上限，未接供应商账户。 |
| 审批与生成 | 预演只检查所填数据。核心路径需同时模拟 RFC 批准和显式列出路径，永久保护路径依然拒绝。`gate-diff` 仅在内存重放受支持的 Git 统一文本补丁。二进制、重命名、上下文不匹配等输入会被拒绝。`emit-thin` 只导出人工评估与注释样例。 |

## CLI 和 API

```powershell
.\warden.ps1 --config warden.local-team.json maintain --target my-app --target example-notes --json
.\warden.ps1 --config warden.local-team.json gate-diff --target my-app --patch review.diff --json
.\warden.ps1 --config warden.local-team.json ledger --target my-app
.\warden.ps1 --config warden.local-team.json revocation selfcheck --target my-app
.\warden.ps1 --config warden.local-team.json emit-thin --target my-app --out .warden-state/my-app-review-01
```

自检用临时密钥，不读取生产私钥。验签使用受信来源提供的项目公钥和上次接受的序号，要求新序号严格递增。`--cached-seq` 由调用者提供，CLI 不替维护者保管序号。有效期服从项目设置且最多 30 天。签发、发布、密钥管理和吊销清单分发均需独立的维护者流程。

| 方法与路径 | 行为 |
| --- | --- |
| `GET /api/health` | 进程版本、值守状态、心跳和重启要求。`ok` 只说明服务响应。 |
| `GET /api/fleet`、`GET /api/report` | 汇总缓存、项目顺序与时间，或返回 Markdown 简报。 |
| `GET /api/targets`、`GET /api/targets/{id}/overview` | 注册信息、快照、近期事件和可用的演练状态。详情可能包含本机路径。缺少费率不会抹掉巡检证据。 |
| `GET /api/targets/{id}/thin-preview` | 读取迁移评估草稿。 |
| `POST /api/maintain` | JSON 对象，`due_only` 默认 true。可传非空且无重复的 `target_ids` 数组。请求全部启用项目时省略数组。 |
| `POST /api/targets/{id}/audit` | 发送空 JSON 对象，返回本次观察和快照编号。HTTP 200 后仍须看 `fresh_audit.exit_code`。 |
| `POST /api/targets/{id}/github` | 手动采样远端。缺令牌时不发出请求。 |
| `POST /api/targets/{id}/simulate-policy`、`sanitize`、`ledger-action`、`revocation-selfcheck` | 同一前缀下的本地演练操作。只有账本操作需要保留模拟状态。 |

仅监听 `127.0.0.1`。POST 采用 `application/json`，请求体上限 256 KiB。浏览器请求必须同源，并用 `GET /api/fleet` 返回的 `server_instance` 设置 `X-Warden-Instance`。旧页面遇到重启会停用。这个标识用于核对服务实例，不提供用户认证。不要代理到公网，也不要在共享主机上给不受信任的用户开放本机服务。

## 故障与恢复

| 表现 | 处理 |
| --- | --- |
| 端口被占、页面提示版本不同 | 用 `serve --port 0`，打开新进程打印的地址。保留需要继续运行的旧会话。 |
| 未完成、超时、目录不见 | 检查挂载、Git 命令、工作树根目录和提交历史。若有文件正在写入，待稳定后再查。大仓库可适当提高超时。 |
| 检查范围缩小 | 在明细中核对先前存在的工作流等证据，确认是否移除、被忽略或未提交。先恢复覆盖，确实需要调整策略时再审阅配置。 |
| 已改配置、旧标签失效 | 保存未提交的表单文字，停止旧服务，使用目标配置启动新进程，重新加载后核对项目和模式。 |
| 账本不可用 | 核对费率文件和本地 SQLite。禁止把未知值当作零支出。修改模式时以“当前生效”为准。 |
| 正在巡检、存储出错 | 检查是否有另一进程持有同库票据、目录权限及磁盘空间，等待票据释放。核对快照时间，旧结果不代表本次成功。 |

## 状态、备份与回退

- 默认库为 `.warden-state/warden.db`。保留历次摘要、扫描证据、演练数据和事件。默认每个项目 ID 留存 120 份有版本的快照。换路径或规则会隔离显示历史，留存总数仍以短 ID 计算。旧版无身份快照和旧账本保留，不参与新基线判断。
- 变更前备份源码、使用的注册表和对应状态库。停止所有使用该库的服务再复制，或使用 SQLite 的在线备份接口。保存到本机受控目录。切勿把数据库、凭据、私有历史和本机草稿放进交付包。
- 仅撤销新注册表时，使用原注册表启动，检查 `fleet` 后按需复查。回退旧程序时，在空目录恢复配套旧源码、配置和旧库副本。先验证副本，另存升级后的数据。不要把两套版本同时指向同一个正在写入的库。
- 交付源码从根目录运行 `python scripts/build_release.py` 构建，运行 `python scripts/build_release.py --verify dist/warden-0.2.0.zip` 验证。解压后在首次修改前用 `.\warden.ps1 verify-package` 复核。清单用于发现传输或文件漂移，发布者身份需另行确认。
- 如已取得本地 wheel，可在独立 Python 环境运行 `python -m pip install --no-index --no-deps .\warden_control_plane-0.2.0-py3-none-any.whl`。wheel 自带网页和基准费率，不含本机注册表。进入空的管理目录，先执行 `warden init --target 'D:\Projects\my-app' --id my-app --out warden.local-my-app.json`，后续使用 `warden --config warden.local-my-app.json serve --port 0`。
