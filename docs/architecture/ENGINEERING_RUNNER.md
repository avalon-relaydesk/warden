# Warden 工程任务与候选补丁

工程任务只在已启用的运维项目内执行。`diagnose` 和 `plan` 产出带出处的诊断或步骤。`patch` 通过全部检查后提供可下载的候选差异。执行器不改登记仓的工作树、索引和引用，不安装依赖，不向托管平台写入，也不负责合并。

## 先做离线验收

在 Warden 源码目录运行，使用 Python 3.12 和 Git。用例在临时目录构造提交，用模拟回复替代模型调用，检查真实 Git 差异、策略门禁、静态回归、进程退出和取消。无需密钥，不调用任何真实模型。

```powershell
python -B -X utf8 -m unittest discover -s tests -p "test_ops_engineering*.py" -v
```

例如，合成仓的英语文件含 `hello`、`bye`，中文文件缺少 `bye`。基线检测到一个缺项。补丁只能补足缺失译文并保留原有 `{name}` 占位符。若基线已经通过，任务会在调用模型前停止。测试还覆盖裸仓、未提交修改、复核期间 HEAD 变化、额外依赖、未授权路径、凭据和错误行号。

## 项目配置

下面是一份可单独加载的示例。先核对工作树根目录、受信默认分支和本项目允许传给模型的文件，再按主手册启动运维进程。启用每日触发器后，受权的依赖检查会查询公开包注册表，工程任务会调用配置的模型，可能产生费用。只需人工发起时省略 `triggers`，并设 `daily: false`。

```yaml
schema_version: 1
control_plane:
  operations:
    enabled: true
    projects:
      sample-app:
        mode: patch
        daily: true
        triggers: ["daily"]
        dependencies:
          - registry: npm
            package: widget
            file: client/package.json
          - registry: pypi
            package: example
            file: server/requirements.txt
        engineering:
          visibility: public
          writer: codex
          reviewer: codex
          api_key_env: WARDEN_SAMPLE_CODEX_KEY
          model: gpt-6.3-astra
          effort: high
          patch_paths: ["locales/zh.json", "docs/intro.md", "client/package.json", "server/requirements.txt"]
          context_paths: ["locales/en.json"]
          test_argv: ["warden-json-parity", "locales/en.json"]
          agent_timeout_seconds: 180
          test_timeout_seconds: 30
targets:
  - id: sample-app
    local_path: "../maintenance-demo"
    default_branch: main
    enabled: true
    ai_ops_mode: ACTIVE
    policy:
      layer_a: ["locales/zh.json", "docs/intro.md", "client/package.json", "server/requirements.txt"]
```

`test_argv` 选择固定的检查方式，不能填任意命令。每天生成的断链或依赖任务另有绑定到具体提交、文件及新旧值的巡检记录。单个项目可以同时使用上面的三种检查。若只做断链和依赖，改为 `test_argv: ["warden-daily"]` 并移除翻译文件配置。此时没有巡检记录的手工任务不能生成补丁。

| 检查方式 | 执行条件和验收标准 |
| --- | --- |
| JSON 翻译 | 单个目标文件与已登记的参考文件比较。只接受嵌套对象与字符串，拒绝重复键、活动内容和原有正确译文的变化。键集合、非空译文和受支持的格式占位符必须一致。语义质量仍需人工审阅。 |
| Markdown 断链 | 只处理一处可确定的普通 带有文字和目标路径的 Markdown 链接。旧目标在同一 Git 提交中缺失，新目标为同名、受准许且确实存在的普通 Markdown 文件。代码示例、图片、外链、锚点、查询串和不明确的目标不会自动修复。逐字节核对只改了链接目标。 |
| 依赖小版本 | 只处理登记的子目录 `package.json` 中 `dependencies` 或 `devDependencies` 的精确版本，或 `requirements*.txt` 中的单个 `name==x.y.z`。版本须上升且主版本不变，`0.x` 只升末位。PyPI 文件只接受空行、整行注释和精确固定行。逐字节核对只改了指定版本。未安装依赖或更新锁文件，兼容性与全量 CI 留待后续审阅。 |

### Linux 纯 Python 单测

项目若要修复可由现有单测复现的纯 Python 错误，将上例的工程文件列表及检查方式替换如下。目标 `policy.layer_a` 须同时明确允许 `src/add.py`。测试文件始终不可改。`test_paths` 只交给隔离测试进程，另列在 `context_paths` 的文件才同时提供给模型。

```yaml
patch_paths: ["src/add.py"]
context_paths: ["tests/test_add.py"]
test_paths: ["tests/test_add.py"]
test_argv: ["python3", "-I", "-m", "unittest", "discover", "-s", "tests"]
```

例如，`def add(a, b)` 原来返回 `a - b`，固定测试断言 `add(5, 3) == 8`。每日基线检查可单独复现断言失败，无需调用模型。生成候选时重新核对基准提交并复现问题，候选必须在相同的测试名称集合下全部通过。两轮分别启动新的隔离进程。空套件、导入错误、跳过、预期失败或测试集合变化均不能通过。

Linux 执行器要求非特权的 x86-64 Linux 用户、系统 `/usr/bin/python3` 为 CPython 3.12、可用的 Landlock 与 `libseccomp.so.2`。先预载受信任的标准库模块，再设置资源上限、限制文件及系统调用并做实际拒绝检查。仅在检查通过后导入内存中的指定源码和 `tests/**/test*.py`。文件名和包目录须为有效 Python 标识符。项目不能依赖宿主虚拟环境、网络、文件读取、子进程或另装的软件包。内核或运行环境不满足条件时停止。Windows 和其他未支持的平台可运行上面的静态检查以及无代码执行的诊断。

## 模型与凭据

- 默认写作和复核均为 `codex`。两次运行使用不同的空目录和新会话。复核者看到候选代码、实际差异、任务及验证证据，不继承作者对话。可使用 `review_model` 指定复核模型。同一供应商省略时沿用 `model`，切换供应商时须分别选择适用的模型，Codex 省略时默认 `gpt-6.3-astra`，其他执行器省略时使用对应 CLI 默认值。`effort` 默认 `high`，两端都是 Codex 时也可设 `xhigh`。
- 公开项目默认使用 `visibility: public`，只向 Codex 子进程提供 `api_key_env` 指向的项目专用密钥。私有项目设 `visibility: private` 并删除 `api_key_env`，使用受信任执行账户的现有 ChatGPT CLI 登录。带 GitHub 标识的私有项目还须启用 [GitHub 只读同步](GITHUB_SYNC.md) 核对仓库身份和可见性。
- 可将任一角色设为 `claude`，并配置单独的 `claude_api_key_env: WARDEN_SAMPLE_CLAUDE_KEY`。以 `--bare` 模式禁用工具、技能和会话保留。密钥变量使用独立的 `WARDEN_*_KEY`，由服务管理器注入，禁止传入生产凭据、GitHub 私钥或令牌。
- 可选 `antigravity` 适配器针对私有项目的 Linux `agy`。先检查安装位置、版本和所需功能。进程使用独立临时配置，严格权限、文本流和工具拒绝规则。需要当前用户的本地凭据服务。出现未识别事件、工具活动或模型进程标准错误即拒收结果。发现可执行文件不能证明账户可用或某版本能正常响应。
- 当网关需要本机代理时，执行账户可显式设置 `WARDEN_USE_SYSTEM_PROXY=1` 和 `HTTP_PROXY`、`HTTPS_PROXY` 中的一个或两个。仅接受有端口、无凭据、无路径的 HTTP(S) 回环代理。仅模型 CLI 使用此设置，工程任务的 Git 与测试进程不继承代理。请只使用受信任的本机代理。

CLI 安装位置和账户是部署方的信任边界。请使用专用执行账户，确保 PATH 和安装目录不受被维护项目控制。任务文本通过标准输入传递。Codex 使用只读沙箱，关闭交互审批、用户配置、外部工具和钩子。缺凭据、命令不兼容或供应商失败时不会自动切换账户或模型。用量缺失记为未知。

## 输出与故障处理

每份配置最多登记 5 个允许修改的具体文件、16 个上下文文件和 16 个测试文件。只读取批准提交中的普通 UTF-8 文件，单文件上限 32 KiB，模型可见的原始文件合计上限 64 KiB，测试快照上限 128 KiB。过滤敏感路径、已知凭据和不可见控制字符。内容检查不能识别一切私密数据，登记前仍应人工核对文件和工程说明。不得通过工单文字扩大路径或执行权限。

模型按文件提出唯一原文和替换内容。执行器在独立临时副本上生成真实 Git 差异，重放并检查完整修改结果，核对引用行、路径、变更量、语法与策略。候选测试失败或复核要求修改时，最多再提一次方案并重新验收。单次模型和测试超时上限分别为 600 秒、120 秒。任务停止后清理临时副本。

| 状态或代码 | 维护者应检查的内容 |
| --- | --- |
| `diagnosed` | 查看诊断、步骤和引用。无文件任务只能引用事件本身。 |
| `ready` | 核对基准提交、补丁摘要、差异、测试记录和复核意见，再由维护者决定下一步。 |
| `baseline_not_reproduced`、`base_changed` | 核对最新目标提交和复现条件，旧候选不会交付。 |
| `needs_review` | 检查范围、受保护内容、测试或审查意见。人工确认前不放宽白名单。 |
| `unavailable` | 检查 CLI、登录方式、专用密钥变量、可信提交或 Linux 隔离能力。诊断任务无需启动测试进程。 |
| `failed`、`cancelled` | 核对诊断码和已发生的调用记录。中断付费调用不能保证供应商撤销计费。 |
