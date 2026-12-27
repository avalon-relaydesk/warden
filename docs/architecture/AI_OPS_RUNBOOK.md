# Warden 运维手册

Warden 负责持续值守、派工和验收。Codex、Claude Code 或 Antigravity 只在任务需要时启动。关闭聊天或网页后，只要主机及服务仍在线，调度和已授权的任务就会继续。主机断电、睡眠或断网会影响值守。单机不能可靠地发现自己掉电，关键服务还需要独立的外部监测。

## 先看哪里

打开启动地址的 `/#/ops`。先确认平台名称，调度器和工程执行器分别有新鲜心跳。再按项目筛选，查看监测来源的采集时间、最近任务与复核材料。服务自检只检查本机 HTTP 接口。外部项目需单独登记。

| 看到的状态 | 建议操作 |
| --- | --- |
| 调度器离线或心跳超过 90 秒 | 检查 `serve --ops` 与服务日志。普通 `serve` 只提供控制台 |
| 执行器离线或只覆盖部分项目 | 检查 `worker`。`--once` 处理至多一单后退出，`--target` 限制领单范围 |
| 等待重试 | 没有模型调用记录的暂时性错误，间隔 5、10、20 分钟再检查，最多尝试四次 |
| 补丁就绪 | 核对基准提交、候选差异、测试集合、失败数和复审。导出到项目外的新文件 |
| 已提交分析 | 阅读建议和步骤。可登记人工决定，具备授权文件与测试时可从方案派工 |
| 待复核或依据变化 | 查看结果代码和项目权限。提交变化后以新版本重新发起任务 |
| 待核对 | 执行中断，先核实外部状态和用量。系统不自动重放 |
| 已暂停 | 观测继续。检查“项目档案”中的暂停原因，修正后由操作员恢复 |
| 无法解锁 | 只在对应节点的受信终端读取 `state_dir/operator.key`，首次运行 `ops init-owner` 创建。不要粘贴到聊天、工单或 URL |

控制台只监听 `127.0.0.1`。回环地址并不隔离同机其他账号。锁定时可见项目名、来源状态、任务编号、提交、检查计数与用量。任务标题、模型回复、授权文件清单、详细上下文、补丁和档案需解锁。解锁仅在当前运维页内存保留，离开或 15 分钟到期即清除。服务器重启后应重新加载并确认节点。

## 在没有业务仓库的情况下试用

运行源码包中的脚本，要求 Python 3.12+ 与 Git。生成器只在指定的全新目录创建合成仓库和配置，不会访问已有项目。下例默认没有模型授权。实验端口同时用于 HTTP 自检，启动时保持相同端口。若要验证真实 Codex，请在创建另一个全新样例时明确添加 `--enable-ai`，并预先核对私有工程账号、登录方式和费用。不要在两个实例上同时运行同一份注册表。

### Windows 前台节点

```powershell
$Lab = Join-Path (Get-Location).Path '.warden-state\translation-demo'
python -B -X utf8 .\scripts\create_lab.py --out $Lab --port 57832
$Registry = Join-Path $Lab 'warden-lab.json'
.\warden.ps1 --config $Registry ops init-owner
.\warden.ps1 --config $Registry doctor --json
.\scripts\windows_node.ps1 -Config $Registry -Port 57832
```

打开 [Windows 实验控制台](http://127.0.0.1:57832/#/ops)。Ctrl+C 会停止两个进程。后台节点、回环代理选项、工作目录和退出行为见 [Windows 手册](WINDOWS_NODE.md)。Windows 支持静态验证与诊断。执行项目 Python 代码需要 Linux 测试隔离条件。

### Linux 现有账号的用户级安装

下面适用于**从未安装 Warden 的普通账号**。已有安装请按[升级与回退](LINUX_DEPLOYMENT.md)操作。先确认 `loginctl show-user "$USER" -p Linger`，提前核对系统 Python、固定高端口和用户级 systemd。两次校验中的 `--check` 和 `--verify` 不会创建运行数据库。使用 `--linux-service` 后，先安装，再通过安装入口执行 `doctor` 或 `init-owner`，避免提前创建保留目录。

```sh
LAB="$HOME/.local/share/warden-samples/trial"
REGISTRY="$LAB/warden-lab.json"
/usr/bin/python3 -I -S -B scripts/create_lab.py --out "$LAB" --port 57831 --linux-service --python-profile
/usr/bin/python3 -I -S -B scripts/install_linux.py --check --config "$REGISTRY" --port 57831
/usr/bin/python3 -I -S -B scripts/install_linux.py --config "$REGISTRY" --port 57831
/usr/bin/python3 -I -S -B scripts/install_linux.py --verify
W="$HOME/.local/share/warden/bin/warden"
"$W" ops init-owner
/usr/bin/python3 -I -S -B scripts/install_linux.py --activate
"$W" doctor --json
"$W" jobs list --limit 10 --json
```

管理器使用 `~/.config/warden/warden.json`，不再读取生成器输出的原件。默认不使用代理。若模型 CLI 需现有的本机回环代理，在首次安装命令中加 `--use-system-proxy`。该参数不会改变系统代理。SSH 访问、服务日志、凭据和停止命令见 [Linux 手册](LINUX_DEPLOYMENT.md)。

## 接入多个项目

### 用命令生成只读草稿

以下命令运行在项目实际所在的机器。生成器只读已指定 Git 工作树，核对分支并新建独立 JSON。第一个项目默认分支为 `main`，第二个项目显式指定 `stable`。将路径换成本机已授权工作树。

```powershell
.\warden.ps1 init --target 'D:\Projects\docs' --id docs --ops-observe --out warden.local-docs.json
.\warden.ps1 init --target 'D:\Projects\api' --id api --ops-observe --branch stable --merge-with warden.local-docs.json --out warden.local-team.json
.\warden.ps1 --config warden.local-team.json doctor --json
.\warden.ps1 --config warden.local-team.json ops tick --target docs
.\warden.ps1 --config warden.local-team.json serve --ops --port 0
```

生成的项目只读，`ai_ops_mode` 为 `PAUSED`，不调用模型，未授权 GitHub。`--merge-with` 保留现有项目的授权、状态目录和通知设置。输出文件需与原注册表同目录。为避免意外启动原有任务，若原注册表包含已停用的运维区段，先独立生成草稿再人工合并。

在已安装的 Linux 节点，以 `~/.local/share/warden/bin/warden init --target /srv/project --id project --ops-observe --merge-with ~/.config/warden/warden.json --out ~/.config/warden/warden.local-next.json` 生成候选。先用发行包的 `scripts/install_linux.py --check --config "$HOME/.config/warden/warden.local-next.json" --port 57831` 核验，端口按实际安装值替换。暂停领单、核实空闲、备份原件后再由维护者选择是否切换配置。

### 配置内容

以当前注册表为基础，保留原有项目、目录、工作流策略和状态库。每个项目在 `targets` 有唯一 ID，在 `control_plane.operations.projects` 使用同名键授权。文件为 UTF-8，支持 JSON，源码运行也支持项目内置的 YAML 子集。下面是**独立的只读示例**。替换路径和服务地址，并确认有权访问数据。用户级安装须使用展开的绝对状态目录。

```json
{
  "schema_version": 1,
  "control_plane": {
    "state_dir": ".warden-state",
    "bind_host": "127.0.0.1",
    "bind_port": 57831,
    "operations": {
      "enabled": true,
      "projects": {
        "docs": { "mode": "observe", "daily": true, "brief": "默认分支为 main。" },
        "api": {
          "mode": "observe", "daily": false,
          "services": [
            { "id": "api-live", "name": "API 健康检查", "health_url": "http://127.0.0.1:8080/health" }
          ]
        }
      }
    }
  },
  "targets": [
    { "id": "docs", "name": "文档站", "local_path": "/srv/warden-mirrors/docs", "default_branch": "main" },
    { "id": "api", "name": "服务端" }
  ]
}
```

1. 在候选注册表中逐项核对访问范围。`observe` 只观察，`diagnose` 可诊断及拟订方案，`patch` 可生成受限候选。后两者须明确声明 `engineering`。`ai_ops_mode: PAUSED` 禁用工程授权，补丁要求 `ACTIVE`。`triggers` 为空时只允许人工派工。手动和自动均受相同文件与测试限制。
2. 只读 GitHub App 配置见 [GitHub 同步](GITHUB_SYNC.md)。默认每 300 秒增量采集，遵守限流。只有元数据时支持无源码诊断。方案和补丁需要本地默认分支或 `github.sync_source: true`。公开与私有可见性必须和实际一致，发给模型前再次核对仓库身份与提交。
3. 加入最小文件集、测试和显式触发器，示例见 [工程授权](ENGINEERING_RUNNER.md)。可选 `daily`、`incident`、`gate`、`ci_failed`、`issue`、`pr`、`release`。Issue 和 PR 只提供有限的事件数据，不执行 PR 分支。依赖只检查登记的公开包和固定版本。启用会向对应注册表查询包名。
4. 每个项目登记 `brief`、不可变测试与允许改动的准确路径。项目密钥分开注入。只有受信的私有项目才使用已登录的 Codex。公开项目用专用 API 执行凭据。Claude 使用单独密钥，Antigravity 有[独立兼容性检查](ANTIGRAVITY_RUNNER.md)。不会因一种模型不可用自动切换供应商。
5. 先停止领单，备份状态与配置，在可信终端校验新版本，再启动服务。原有项目与目录、权限、规则、身份匹配时继续使用历史。敏感身份或规则改变会切换项目历史范围。历史还在原库中，切换前应导出已验收的成果。不要让两个不共享同一本机 SQLite 的调度器同时值守同一业务项目。

## 日常处置

以下命令使用 Linux 安装入口。在 Windows 中，以 `.\warden.ps1 --config $Registry` 替换 `"$W"`。把示例 ID 换成实际值。CLI 拥有当前系统用户的本地权限。运行模型和提交确认单前先看当前配置。

```sh
W="$HOME/.local/share/warden/bin/warden"
PROJECT=lab-sample
"$W" jobs list --target "$PROJECT" --json
"$W" ops dossier --target "$PROJECT"
"$W" ops note --target "$PROJECT" --note '保留既有接口和不可变验收测试'
"$W" jobs pause --target "$PROJECT"
"$W" jobs resume --target "$PROJECT"
```

```sh
"$W" jobs add --target "$PROJECT" --kind diagnose --title '检查本次失败原因'
"$W" jobs show "$JOB_ID"
"$W" jobs export "$JOB_ID" --out "./$JOB_ID.patch"
"$W" jobs resolve "$JOB_ID" --decision accepted --note '已核对测试和差异，待人工合并'
```

导出需有效的补丁任务编号、未变化的受信提交、匹配的摘要和项目外的全新文件。已归档的已验证候选也能再次校验导出。`resolve` 只写入人工决定，不会应用补丁。`jobs cancel` 请求取消排队或运行中的工程任务。`jobs retry` 创建关联的新单，手动重试可能产生新费用。`ops tick` 执行一轮已到期检查，`--force` 只适用于刻意要求提前复查的场合。

## 自动调整和停止条件

- 本地门禁每分钟检查是否到期，实际巡检按历史稳定性在 6、12、24 小时之间调整。阻断时更早复查。每日检查针对受信提交，覆盖部分文档链接、已授权依赖、翻译键或隔离单测，并标出长期未处理项。未覆盖项目不能算作通过。
- 默认 60 秒一次服务采集。连续三次异常开启故障。首次恢复暂缓领取故障任务，两次恢复后关闭并取消待处理的修复。按项目和服务归并复发，1 小时内达到 10 单阈值后继续记录告警，新增任务转人工。GitHub 和项目门禁按来源限流。
- 同项目同时执行一个工程任务。历史失败与排队时长影响优先级。写作与审查是独立会话。先复现，再生成、审查差异和复测，最多返工一次，证据缺失就停。不会自批、放宽白名单、写回工作树、推送、建 PR 或合并。
- 每次模型启动前登记尝试，收到回复后补充输入、输出和可核实费用。按 UTC 月统计。缺失费用显示未知，实际执行不设置月度金额上限，旧 45 美元演练账本保持独立。1 小时内 3 个不同任务出现模型或凭据故障，会暂停这个项目的派工。恢复前应核查角色、模型、额度与网络。
- 用户级部署只监测 HTTP/HTTPS。Docker、Compose、systemd 和部署预设需另行配置受限助手。只有人工终端可对持续故障发起有时效的最终批准，面板和工程会话无法执行生产动作。通知需明确指定 Avalon 目的地和授权，默认关闭。参阅[服务与审批](SERVICE_OPS.md)。

## 交付检查

查看 [独立版验收流程](../RELEASING.md)。源码包运行 `python scripts/build_release.py --verify-tree` 校验内容，再运行 `python -B -X utf8 -m unittest discover -s tests`。离线测试使用临时注册表和合成仓库，无需接入实际项目。安装轮包可使用 `warden --version` 和 `warden --config <path> doctor --json`，安装器、完整测试与文档在源码包中。
