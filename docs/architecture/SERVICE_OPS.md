# Warden 服务观测、人工操作与 Avalon 通知

## 先只读接入

以下片段合入受信任的本机注册表。把 `demo` 换成已启用项目的 ID。配置文件、Warden 程序和状态目录由运维人员管理，目标仓、模型和测试进程均不应有写权限。示例关闭总开关和通知。启用前逐个核对固定地址，确认 GET 不会改变服务状态。

```yaml
operations:
  enabled: false
  projects:
    demo:
      mode: observe
      services:
        - id: demo-api
          name: Demo API
          health_url: http://127.0.0.1:8080/health
          poll_seconds: 60
          timeout_seconds: 5
          runtime: none
          log_lines: 0
          actions: []
  avalon:
    enabled: false
    base_url: https://relay.example.org
    thread_id: "123"
```

服务 ID 在全局唯一，限 2 至 64 位小写字母、数字、下划线和短横线，首位为字母或数字。名称默认同 ID。使用允许公开的简称。每项至少配置一个健康地址或运行时。

| 配置 | 默认与限制 |
| --- | --- |
| `health_url` | HTTP 或 HTTPS 的固定 ASCII 地址。禁止用户信息、查询、片段、转义和相对路径。仅取状态码与延迟，2xx 通过。禁止代理、重定向、认证头和自动重试。 |
| `poll_seconds` / `timeout_seconds` | 默认每 60 秒一次，可选 15 至 3600 秒。HTTP 单次默认 5 秒，可选 1 至 10 秒。 |
| `runtime` | 默认 `none`。可选 `systemd`、`docker`、`compose`，均需下节的同机 Linux 助手。 |
| `log_lines` | 默认 0。运行时可取 1 至 40 行，受助手策略上限约束。只保留级别与预定义诊断，如“ERROR · 连接被拒绝”。其余文本隐藏。 |
| `actions` | 默认空列表。只有运行时服务可申请 `restart`、`deploy`、`rollback`。每次均须人工批准。 |

HTTPS 使用系统证书并校验主机名。域名解析结果须全为公网地址，`localhost` 须全为回环地址。每次只连接本轮检查过的第一个地址。内网探测请显式登记固定 IP。拒绝链路本地、未指定、多播等特殊地址。建议同时设置主机出口白名单，禁止访问凭据服务。Windows 可直接使用 HTTP 观测，未装助手的运行时显示证据不足。

HTTP 和运行时同时启用时，任一明确失败即算失败。连续 3 次失败开故障，随后连续 2 次通过才恢复。中间缺失运行证据会中断连续计数，保留已开故障。日志读取错误单独标记。故障与恢复均只触发一次状态变化。故障不会自动重启、发布或回滚。

## Linux 受限助手

1. 由管理员核对 `/usr/bin/python3` 为 Python 3.12+、`/usr/bin/sudo` 与所需的 `/usr/bin/systemctl`、`/usr/bin/journalctl` 或 `/usr/bin/docker` 来自受信任安装。系统工具路径固定。Warden 不加入 docker 组，也不挂载 Docker socket。该组授予的权限见 [Docker 安装说明](https://docs.docker.com/engine/install/linux-postinstall/#manage-docker-as-a-non-root-user)。
2. 从核验过的交付包独立安装 `warden/ops/services.py` 到 `/usr/local/libexec/warden-operator.py`。建议文件 root:root、0555。该副本仅使用 Python 标准库。禁止以 root 运行工作树内的文件。助手、策略、预设及所有父目录必须属于 root，不允许链接、组写或其他人写。升级时暂停操作，核对新副本后再更换。
3. 创建 `/etc/warden/services.json`，建议 root:root、0400，目录 0700。下例各项独立，实际仅保留获准项。将 Warden 对应服务的 `runtime` 改成同名类型，例如 `demo-api` 使用 `systemd`。需要日志再在两侧分别开放行数。

```json
{
  "demo-api": {"runtime":"systemd", "unit":"demo-api.service", "log_lines":10},
  "demo-worker": {"runtime":"docker", "container":"demo-worker"},
  "demo-web": {"runtime":"compose", "project":"demo", "service":"web"}
}
```

助手通过 [systemctl show](https://man7.org/linux/man-pages/man1/systemctl.1.html) 读取固定字段并校验单元 ID。Docker 按容器名和完整 ID 复核。Compose 通过 [Docker 容器过滤器](https://docs.docker.com/reference/cli/docker/container/ls/#filter) 按项目、服务标签定位并核验，要求恰好一个现存容器。零个或多个匹配项会拒绝，助手不会加载项目的 Compose 文件、插件或环境文件。运行时只读命令每次最多 3 秒，单次输出上限 64 KiB。助手在本机完成日志脱敏，原始输出不进入 Warden。

4. 用 `visudo` 配置下列只读规则，按现场替换账号名并验证语法。参数需完整匹配，不允许通配、环境注入或任意解释器权限。详见 [sudoers 的参数匹配](https://man7.org/linux/man-pages/man5/sudoers.5.html) 和 [Python 隔离启动](https://docs.python.org/3.12/using/cmdline.html#cmdoption-I)。

```text
warden-observe ALL=(root) NOPASSWD: NOSETENV: /usr/bin/python3 -I -S /usr/local/libexec/warden-operator.py --observe
```

助手从标准输入接收最多 1024 字节的固定结构 JSON。服务 ID 只用于查找策略。策略限制资源、动作、日志行数和预设摘要。助手禁用 shell，清空父级命令环境后传入最小固定环境，工作目录为根目录。只读入口拒绝带执行指纹的请求。

## 人工操作与撤销

建议首先只开放一次可控的非生产重启。Warden 服务配置添加 `actions: ["restart"]`，助手对应策略项添加 `"actions":{"restart":true}`。由管理员仅对独立、可信、交互式操作员账号开放下列规则。此账号需要访问相同的受信任配置与状态库。切勿把写权限授予面板、值守或模型账号。

```text
warden-operator ALL=(root) NOPASSWD: NOSETENV: /usr/bin/python3 -I -S /usr/local/libexec/warden-operator.py --observe
warden-operator ALL=(root) NOPASSWD: NOSETENV: /usr/bin/python3 -I -S /usr/local/libexec/warden-operator.py --apply
```

通过受控环境向人工操作进程单独注入 `WARDEN_OPERATOR_TOKEN`，勿将令牌写入配置、命令行或共享日志。面板可提交与拒绝草案。CLI 提交后核对服务、动作、当前状态与预设，使用返回的任务号和完整指纹确认。

```sh
warden --config FILE jobs propose --target ID --service SERVICE --action restart
warden --config FILE jobs approve JOB --confirm FINGERPRINT
```

Warden 核心负责人工认证和一次性审批。助手在执行前再次核对服务 ID、运行实例、配置和预设摘要，并串行化写入。指纹用于检测变化，**持有 `--apply` 权限的系统账号本身就有能力直接调用助手**。必须将该身份视为受信任的操作员。不要在此身份下运行项目代码。实例或策略发生变化时重新申请。助手超时、回执丢失或中断时先人工核对，不自动重放。命令完成后仍需确认服务恢复。

部署、回滚须由管理员预装固定的零参数可执行文件 `/usr/local/libexec/warden-presets/SERVICE.deploy` 或 `SERVICE.rollback`，建议 root:root、0500，最大 16 MiB。核验文件的 SHA-256 后，将 64 位小写十六进制摘要写入助手策略 `actions` 的对应键，同时在 Warden 侧开放该动作。预设必须绑定已审阅的不可变版本、目标和依赖，拒绝读取工作树脚本、浮动标签或可写环境，前台运行且 60 秒内退出。助手只核对预设文件本身，外部依赖和部署结果需要现场核验。若无法满足条件，保持相应动作关闭。

撤销时先移除操作员的写授权和助手策略中的动作，再清空 Warden 的 `actions` 并重新加载配置。停用观测时移除相应注册项和助手授权。已发出的动作需要现场检查。

## Avalon 通知

为 Warden 创建专用身份和已有帖子。仅向负责投递的进程注入 `WARDEN_AVALON_TOKEN`。配置 `operations.avalon` 的 `base_url`、`thread_id` 并显式设置 `enabled: true`。地址只接受 HTTPS 源，数字回环地址允许 HTTP。使用允许分享的项目和服务 ID。

只向 `POST /api/threads/{id}/messages` 提交 `text`、`key`。摘要仅含项目、服务、任务 ID 与固定类别和状态。标题、日志、仓库地址、补丁和回执正文均不会转发。重复投递同一事件沿用同一键与正文。HTTP 200 表示中继确认，409 需检查键冲突。成功投递不表示收件人已读。停用时关闭开关并撤销专用令牌。

## 离线验收

```sh
python3 -B -X utf8 -m unittest discover -s tests -p "test_ops_services*.py" -v
```

测试以模拟 socket、进程和文件元数据覆盖传输、阈值、权限、漂移与脱敏。交付时未连接真实服务、执行系统操作或发送消息。部署前还需在隔离 Linux 环境核对权限、系统工具输出、单实例选择、失效审批和滚动升级期间的行为。
