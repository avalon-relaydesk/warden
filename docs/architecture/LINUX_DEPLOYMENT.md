# Warden 在 Linux 上持续运行

单机安装面向可信的普通用户。Web 负责本机面板和定时采集，Worker 从同一个 SQLite 队列领取工程任务。两个进程均由 systemd 用户管理器托管。安装器只依赖 Python 标准库，不安装软件、模型、登录凭据、生产助手或系统级单元，不修改代理、路由和防火墙。

**同一 UID 下的两个服务共享该账号的文件权限。** 独立进程、清空环境和测试沙箱都不能隔离同一账号的其他进程。不要使用具有生产写权限、可写 Docker socket 或免密 sudo 的账号。多用户主机上的其他本机进程也能访问回环端口。涉及敏感项目时先看文末的系统级部署方案。

## 1. 核对设备和发行包

在目标账号下，从已解压的可信发行包根目录运行。先用独立渠道拿到的摘要校对 ZIP。包内的 SHA256SUMS 用于检查文件完整性，不能证明发行人身份。

```sh
id -u
/usr/bin/python3 -I -S -B --version
loginctl show-user "$USER" -p Linger
systemctl --user is-active default.target
/usr/bin/python3 -I -S -B scripts/build_release.py --verify-tree
/usr/bin/python3 -I -S -B scripts/install_linux.py --check
```

要求非 root、系统 Python 3.12+、标准登录 HOME、systemd 用户管理器及空闲的本机高端口。确认 `Linger=yes`，否则注销后和重启未登录时可能无人值守。安装器不会代为启用 linger。需要运行项目 Python 测试时，还须通过[内核沙箱验收](LINUX_TEST_SANDBOX.md)，包括 x86-64、系统 CPython 3.12、Landlock 与 libseccomp 的实际探测。

受信开发树也可以直接运行安装器。开发树没有 SHA256SUMS 时省略 `--verify-tree`，自行核对代码来源。安装器只读取构建白名单中的 Warden 运行源码、Web 静态资源和 `engine/model_pricing.json`，不会递归打包工程目录、读取默认注册表或复制目标仓库。已有清单时，它会核对安装脚本、构建脚本和运行文件。保留解压目录，后续校验、升级、回退仍需从可信发行包运行脚本。

## 2. 建立只观察的演示配置

先把 `PROJECT` 改成明确允许 Warden 读取的现有本地 Git 项目绝对路径。下面的命令只新建一个 JSON 文件，已存在时会失败。示例关闭自动工程触发，未配置服务动作、GitHub、通知或模型。每日巡检会读取指定项目。

```sh
umask 077
PROJECT="$HOME/projects/demo"
REGISTRY="$HOME/warden-demo.json"
PORT=57831
/usr/bin/python3 -I -S -B - "$PROJECT" "$REGISTRY" "$PORT" <<'PY'
import json, sys
from pathlib import Path
project, registry = map(Path, sys.argv[1:3])
if not project.is_absolute() or not (project / ".git").exists():
    raise SystemExit("Choose a local Git project")
data = {
    "schema_version": 1,
    "control_plane": {
        "state_dir": str(Path.home() / ".local/state/warden"),
        "bind_host": "127.0.0.1", "bind_port": int(sys.argv[3]),
        "operations": {"enabled": True, "projects": {
            "demo": {"mode": "observe", "daily": True, "triggers": []}
        }}
    },
    "targets": [{"id": "demo", "local_path": str(project), "default_branch": "main"}]
}
with registry.open("x", encoding="utf-8") as f:
    json.dump(data, f, ensure_ascii=False, indent=2)
PY
```

按项目实际情况核对默认分支。已有演示 JSON 可直接指定其绝对路径。要求 `state_dir` 等于该账号的 `$HOME/.local/state/warden` 展开值，所有 `local_path` 使用绝对路径并与安装目录分离。省略 `pricing_file`，随发行物加载定价表。注册表至少启用一个运维项目，用户级安装仅支持 HTTP/HTTPS 服务，要求 `runtime` 为 `none` 且 `actions` 为空。`NoNewPrivileges=yes` 禁止直接使用需要 sudo 的运行时助手。不要在 JSON 中放入密钥、登录材料或含凭据的 URL。安装器会拒绝已知凭据特征，无法识别所有敏感信息。

## 3. 检查、安装、激活

```sh
/usr/bin/python3 -I -S -B scripts/install_linux.py --check --config "$REGISTRY" --port "$PORT"
/usr/bin/python3 -I -S -B scripts/install_linux.py --config "$REGISTRY" --port "$PORT"
/usr/bin/python3 -I -S -B scripts/install_linux.py --verify
/usr/bin/python3 -I -S -B scripts/install_linux.py --activate
```

- `--check` 不写入安装目录。带配置时会调用该版本的配置校验器与 CLI 参数解析器，不打开数据库、不运行 Agent。
- 全新账号应先安装，再运行 `doctor`、`ops init-owner`、`serve` 等会打开状态库的命令。首次安装默认仅落盘。可在首次安装命令中同时加 `--activate`。只有此开关允许安装器控制用户服务。端口默认 57831，可选 1024 至 65535。JSON 中若指定了端口则须一致。
- 如需使用**已有的无认证回环代理**，在首次安装命令加 `--use-system-proxy`。只有 Worker 读取用户管理器已有的 `HTTP_PROXY`、`HTTPS_PROXY`。要求显式端口、回环主机、无用户名密码、无查询或片段。缺少代理或校验失败会阻止模型 CLI 请求，值守进程继续工作。此选项不配置代理、不继承例外列表，也不改变 Web 的服务探测方式。
- `--verify` 检查当前版本、单元内容、配置、关键路径及私有权限，不启动或重启服务。它不核验持久库内容或外部登录。安装、检查、升级不会写入真实仓库。
- `--activate` 会重新加载用户单元，核对实际来源和覆盖项，停止这两个 Warden 服务，检查端口，依次启动 Web、Worker。回退到旧版时会额外等待端口完全释放，最多 70 秒。只有健康接口成功、调度器和 Worker 均产生本次启动后的心跳且单元活动时才执行 enable。再次激活会重启两个进程，请避开运行中的任务。已授权的采集、通知和工程任务在启动后即可发生。

| 位置 | 用途 |
| --- | --- |
| `~/.local/share/warden/releases/<SHA-256>/warden` | 逐文件校验的程序和静态资源 |
| `~/.local/share/warden/current`、`previous` | 当前和上一个版本的相对符号链接 |
| `~/.local/share/warden/bin/warden` | 仅当前用户可执行的 CLI 入口 |
| `~/.local/share/warden/bin/warden-service` | systemd 调用的受信 Python 启动脚本 |
| `~/.config/warden/warden.json` | 首次复制的受信配置，后续服务仅用这份 |
| `~/.config/warden/install.json` | 固定端口和代理开关 |
| `~/.local/state/warden/warden.db` | 两个服务共用的本机 SQLite 库 |
| `~/.local/state/warden/logs/{web,worker}.log` | 标准输出和错误追加日志 |
| `~/.config/systemd/user/warden-{web,worker}.service` | 两个独立用户单元 |

专用目录和 CLI 入口使用 0700，其他文件使用 0600，服务使用 `UMask=0077`、`NoNewPrivileges=yes` 和 `Restart=always`。systemd 先进入 `current` 对应的物理版本目录。Web 和默认 Worker 通过 `/usr/bin/env -i` 设置固定 HOME、PATH 和语言。启用代理的 Worker 清空继承环境，校验代理后通过 `os.execve` 的环境参数重新启动系统 Python，只增加 `WARDEN_USE_SYSTEM_PROXY=1` 和通过校验的代理。代理值不会进入命令行。系统 Python 用 `-I -S -B` 忽略 Python 自定义环境、跳过 site 初始化并禁止生成字节码。启动代码只向解释器路径显式添加当前版本目录，然后调用 `warden.cli.main`。目标仓库始终留在程序搜索路径之外。

PATH 包含 `/usr/local/bin`、`/usr/bin`、`/bin`、`$HOME/.local/bin`。安装器不会登录或调用模型，也不会继承任意 API 令牌。启用受信私有项目的工程任务后，Worker 可能使用该账号已有的 CLI 登录。请先核对[工程执行配置](ENGINEERING_RUNNER.md)和 [Antigravity 运行条件](ANTIGRAVITY_RUNNER.md)。需要独立系统身份或生产动作时请使用单独管理的系统级部署。

## 4. 验收和日常维护

```sh
systemctl --user is-enabled warden-web.service warden-worker.service
systemctl --user show warden-web.service warden-worker.service -p Id -p ActiveState -p MainPID -p NRestarts
curl --noproxy '*' -fsS "http://127.0.0.1:$PORT/api/health"
curl --noproxy '*' -fsS "http://127.0.0.1:$PORT/api/ops/agents?limit=1"
~/.local/share/warden/bin/warden doctor --json
~/.local/share/warden/bin/warden jobs list --limit 5 --json
```

CLI 入口可从任何目录调用，使用系统 Python 和 `current` 对应的程序。它默认读取 `~/.config/warden/warden.json`，也接受显式全局 `--config /绝对路径/其他.json`。`init` 沿用原始参数规则。相对导出路径以执行命令时的目录为准。安装器不写 `~/.local/bin`，不修改 shell 配置。交互命令会继承当前终端环境，勿在不受信的终端或账号下运行。

### 激活后按需配置身份

只观察本地项目可以跳过本节。需要解锁面板写入功能时，在受信终端运行一次 `~/.local/share/warden/bin/warden ops init-owner`。它只创建私有的 `~/.local/state/warden/operator.key`，仅报告文件位置。不要把操作员密钥放入常驻进程的环境、下列 JSON 或启动命令。用户态部署始终保持生产动作关闭。

需要外部集成时，先核对在用的 `~/.config/warden/warden.json`。只在配置里写变量名称。例如已登记 GitHub 仓库的项目可使用 `"github": {"token_env": "WARDEN_GITHUB_DEMO"}`。公开项目的工程配置可指定 `"api_key_env": "WARDEN_DEMO_KEY"`。这些片段分别依赖完整的[只读 GitHub 配置](GITHUB_SYNC.md)和[工程配置](ENGINEERING_RUNNER.md)。私有项目使用本机 Codex 登录时不要同时指定 API 密钥。Avalon 还需启用[专用中继和帖子](SERVICE_OPS.md)。

服务启动脚本在清理继承环境后才加载各自的可选文件。二者缺省时无需创建。每份文件都是 UTF-8 JSON 对象，只接受在已启用项目中有效的变量以及非空字符串值。

| 文件 | 可用变量 |
| --- | --- |
| `~/.config/warden/web.secrets.json` | GitHub 的 `token_env` 或 `private_key_env` 对应的 `WARDEN_GITHUB_*`，启用 Avalon 时还可使用 `WARDEN_AVALON_TOKEN` |
| `~/.config/warden/worker.secrets.json` | GitHub 的 `WARDEN_GITHUB_*`，以及非观察项目的 `api_key_env`、`claude_api_key_env` 指向的工程专用 `WARDEN_*_KEY` |

例如下列两个文件分别用于采集和工程。示意值不可用于真实接入。按实际配置删去不用的项。GitHub App 使用已登记的私钥变量代替令牌，JSON 字符串内的换行应正确转义。

**web.secrets.json**

```json
{
  "WARDEN_GITHUB_DEMO": "<web read-only credential>",
  "WARDEN_AVALON_TOKEN": "<relay credential>"
}
```

**worker.secrets.json**

```json
{
  "WARDEN_GITHUB_DEMO": "<worker read-only credential>",
  "WARDEN_DEMO_KEY": "<engineering provider credential>"
}
```

通过受信的本地密钥管理方式分别写入，目录 0700、文件 0600 且归服务账号所有，不使用链接。禁止将值放入命令参数、单元、shell 历史、版本库或日志。启动器拒绝其他角色的变量、未知名称、重复键、链接或超出 128 KiB 的文件。它不会在错误输出中打印内容。**同一 UID 仍然能直接读取另一角色的文件**，获准的凭据也会存在于对应服务或提供方进程的内存中。交互 CLI 不自动加载这两份文件。

轮换后可执行下列命令。验证阶段只检查程序和注册表，不解析私密文件。激活时两个服务分别读取自己的文件，随后核对双心跳。`doctor` 不发起外部鉴权，需另行核对真实的只读同步或获准任务回执。

```sh
/usr/bin/python3 -I -S -B scripts/install_linux.py --verify
/usr/bin/python3 -I -S -B scripts/install_linux.py --activate
~/.local/share/warden/bin/warden doctor --json
```

检查 `restart_required=false`，调度器 `scheduler` 和执行器 `worker` 均为 `alive=true`。间隔 15 秒重复检查两次，确认时间戳在更新。CLI 可发现不表示登录有效或模型可用。面板仅监听 `127.0.0.1`，不要把它暴露为公网服务。注销再登录后复查，计划重启主机后再确认启动记录。一次启动成功不能证明 24 小时无中断。

故障时查看私有日志和 `journalctl --user -u warden-web.service -u warden-worker.service -n 40 --no-pager`。不要公开日志、完整进程环境或配置。安装器不配置日志轮转，需按容量安排保留周期。进程仍在但心跳中断时，先核对磁盘、SQLite、项目配置和队列中未确认的任务，再决定是否重启。停止并取消开机启用可执行下列命令，配置、证据和版本都会保留。

```sh
systemctl --user disable --now warden-worker.service warden-web.service
```

## 5. 升级与回退

首次安装遇到同名目录、单元或链接会拒绝覆盖。不要删除现有配置、数据库或不明文件来强行重装。升级前确认两个服务都没有执行中的任务，停服后在可信私有位置备份完整状态目录和配置，核对新旧版本的数据库兼容性。以下命令在**新**的可信发行包根目录执行。

```sh
/usr/bin/python3 -I -S -B scripts/build_release.py --verify-tree
/usr/bin/python3 -I -S -B scripts/install_linux.py --check
/usr/bin/python3 -I -S -B scripts/install_linux.py --upgrade --activate
/usr/bin/python3 -I -S -B scripts/install_linux.py --verify
```

升级会在专用目录中暂存并校验内容，以新代码检查原配置，再原子替换 `current`。同一摘要不会覆盖已有版本或丢失上一次回退点。配置、端口、代理、日志和数据库保留不变。单元模板必须兼容，发现漂移时先人工核对。省略 `--activate` 仍会切换下一次启动使用的版本，现有进程继续使用原来进入的物理目录。

如需退回上一版，在确认数据库兼容后运行以下命令。该操作只切换 Warden 自身的程序版本，不回放任何项目动作，不恢复或降级数据库。遇到校验失败或旧版无法读新库时保持停服，人工核对备份，勿自动重试生产操作。

```sh
/usr/bin/python3 -I -S -B scripts/install_linux.py --rollback --activate
/usr/bin/python3 -I -S -B scripts/install_linux.py --verify
```

## 6. 系统级部署与身份分离

以下是管理员单独实施的方案。用户态安装器不会创建账号、写入系统目录或授予生产权限。

| 账号 | 所需权限 | 明确排除 |
| --- | --- | --- |
| `warden-web` | 只读受信程序、配置、允许的项目镜像，写队列状态，按需授予只读采集凭据 | 工程账号 HOME、模型登录、生产动作 |
| `warden-engineering` | 只读受信程序、配置、固定提交镜像，写队列和私有暂存区，独享工程 CLI 身份 | 生产密钥、Docker socket、sudo、目标仓写权限 |
| `warden-operator` | 独立人工登录和审批渠道，逐一授予经审核的固定动作 | 模型进程、目标代码执行、通用 root 命令 |

源码包内提供 [Web 服务](../../deploy/systemd/warden-web.service)、[工程服务](../../deploy/systemd/warden-worker.service) 和 [受限启动入口](../../scripts/system_node.py)。模板采用固定身份和目录，避免把个人登录、部署令牌和业务仓库写入权限交给工程进程。两个常驻单元只支持 HTTP/HTTPS 监测和工程任务，禁止运行时操作。生产运维助手由不同的管理员按[服务手册](SERVICE_OPS.md)单独审核，不应放宽模板中的提权限制。

### 核对模板约定

1. 在独立主机或专用系统环境由管理员创建两个无交互登录的非 root 账号，主组为各自同名组或 `warden-queue`，附加组仅限队列组。禁止 Docker 组和通用 sudo。不得与当前用户级实例共用端口或状态库。
2. 用只读的 root 目录 `/opt/warden/releases/<版本摘要>` 存放完整、已验证、未经编辑的源码包。以管理员维护的 `/opt/warden/current` 指向物理版本目录。目录链与所有程序禁止普通账号改写。单元启动前验证包内清单，版本变更需同时重启两个单元。清单无法代替可信发布渠道。
3. `/etc/warden/warden.json` 由 root 持有、对服务组只读。配置 `bind_host` 为 `127.0.0.1`，`bind_port` 为固定非特权端口，`state_dir` 固定为 `/var/lib/warden/queue`。本地镜像置于服务可读的专用路径，例如 `/srv/warden-mirrors`。禁止登记个人 HOME、程序、凭据或状态目录。保持业务树只读，必要时配置经审核的 Git 目录信任策略，禁止通配信任。
4. `/var/lib/warden/queue` 的属主、属组与模式为 `root:warden-queue 2770`。首次部署时准备独立空文件 `warden.db`，模式 `0660`，组为 `warden-queue`。保留既有数据库。验证两个身份均能打开和提交 SQLite 事务，包括临时日志文件。操作员面板密钥 `operator.key` 由管理员在部署前独立生成，使用 36 随机字节的 URL-safe Base64，文件归 `warden-web` 所有，模式 `0400`。Web 挂载只读，Worker 通过 `InaccessiblePaths` 隔离。此密钥只用于面板操作。生产执行凭据不可置于共享路径。
5. `/etc/warden/web.secrets.json` 和 `/etc/warden/worker.secrets.json` 由 root 持有，模式 `0600`，格式参照上文角色表。无凭据时仍需两个内容为 `{}` 的文件。依赖系统级 systemd 的 `LoadCredential=`，明文不进入启动命令。只提取注册表中属于对应角色的变量。工程账号的专用 HOME 为 `/var/lib/warden-engineering`，采集端为 `/var/lib/warden-web`。系统模板不继承个人登录代理、用户总线或桌面密钥环，需独立核对模型授权。
6. 保留 `NoNewPrivileges=yes`、`ProtectSystem=strict`、`ProtectHome=true`、`PrivateTmp=true` 和独立 UID。管理员先静态核验，再在隔离主机上以关闭模型的观察配置做完整启动、并发写库、停服、回退与恢复试验。确认心跳和凭据边界后才接入授权项目。

```sh
systemd-analyze verify --man=no deploy/systemd/warden-web.service deploy/systemd/warden-worker.service
```

**共享可写队列意味着两个账号仍处于同一任务信任域。** 此部署适用于同一信任域内的项目。若需防止不可信 Worker 伪造任务或证据，应使用经独立鉴权的队列服务。单元模板只经过离线语法与角色校验，不能替代管理员对实际主机、文件权限和服务状态的验收。
