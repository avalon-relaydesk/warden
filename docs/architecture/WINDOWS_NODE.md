# Windows 前台运维节点

在受信任的 Warden 源码目录或解压后的发行包中打开 Windows PowerShell 5.1 或 PowerShell 7，使用 Python 3.12 及以上版本。已有 Windows 配置时，在包根目录运行一条命令。

```powershell
.\scripts\windows_node.ps1 -Config '.\Windows 节点\warden.json'
```

按终端打印的 `http://127.0.0.1:端口/` 打开面板。保留此窗口，按 **Ctrl+C** 停止本次节点。启动时会立即按配置调度数据源、处理已授权队列，可能产生模型费用。首次试跑可用下方的空队列示例。

- `-Config` 支持绝对路径或相对于当前 PowerShell 目录的路径。省略时读取包根的 `warden.config.yaml`。要求 `control_plane.operations.enabled` 为真，并至少登记一个已启用项目。配置文件内部的相对路径以该文件所在目录为准。
- `-Port` 仅覆盖本次监听端口。省略时使用配置值，配置也省略时为 8787。传 `-Port 0` 由 Windows 分配空闲端口。只绑定 IPv4 回环地址。端口冲突时直接退出，已有进程保持运行。先确认没有为同一状态库重复启动节点。
- `-UseSystemProxy` 仅在显式指定时读取当前用户的 Windows Internet Settings。要求 `ProxyEnable` 为 DWORD 1，`ProxyServer` 是单个无认证的 `127.0.0.1:端口` 或 `localhost:端口`，端口范围为 1 至 65535。多协议列表、带凭据的地址、仅有 PAC 或设置不可读时启动失败。启动器只向 worker 的进程环境注入 `WARDEN_USE_SYSTEM_PROXY=1`、`HTTP_PROXY` 和 `HTTPS_PROXY`，不输出代理值，不改动系统设置或当前终端。此开关供支持该选项的工程 CLI 使用，服务探测和 GitHub 采集继续沿用各自的网络策略。
- 如果自动发现的 Python 不合适，可在当前窗口设置 `$env:WARDEN_PYTHON` 为受信任的 `python.exe` 完整路径后再启动。

## 仅验证本机启动

以下命令创建一个全新的临时目录并写入只观察的示例配置。示例未登记实际仓库、GitHub、服务、通知或模型。终端中会保留临时目录路径，供第二个窗口核对。

```powershell
$demo = New-Item -ItemType Directory -Path (Join-Path ([IO.Path]::GetTempPath()) ('Warden demo ' + [guid]::NewGuid()))
$config = Join-Path $demo.FullName 'warden.json'
@'
{
  "schema_version": 1,
  "targets": [{"id": "example"}],
  "control_plane": {
    "state_dir": "state",
    "operations": {
      "enabled": true,
      "projects": {"example": {"mode": "observe", "daily": false}}
    }
  }
}
'@ | Set-Content -LiteralPath $config -Encoding UTF8
Write-Output $config
.\scripts\windows_node.ps1 -Config $config -Port 0
```

在包根的另一个窗口运行 `.\warden.ps1 --config '上一步打印的完整配置路径' doctor --json`。等几秒后核对 `processes.scheduler.alive` 和 `processes.worker.alive` 均为 `true`。这只验证了本机调度与执行进程的心跳。按 Ctrl+C 正常停止后，两项状态应变为 `stopped`。示例配置和状态保留在刚创建的目录。

## 进程与数据边界

前台进程复用 `serve --ops` 的 Web 服务和调度器。它先独占监听端口，再用同一解释器启动隐藏的独立 worker，检查双方配置摘要一致，并等待 worker 写出首个心跳。退出时通过专用管道通知 worker 停止，等待最多 10 秒，随后清理本次 worker 的 Windows 作业对象。避免在任务执行期间强制关闭终端。异常退出后应先核对队列和任务回执再决定是否重试。配置变化或任一组件退出时，请检查配置并手动重新启动。

前台 Web 进程继承当前终端环境，请使用受信任的终端。worker 仅保留必要的 Windows 路径、用户目录、CLI 路径和已启用项目明确指定的 GitHub 与工程凭据。它不会继承操作员和通知令牌。两个进程仍使用相同的 Windows 账户。

启动器不注册系统服务、计划任务或开机启动项。Windows 节点使用自己的项目配置和状态目录，不与 Linux 常驻节点共享正在写入的 SQLite 文件。仅查看 Linux 节点时，使用 [Linux 部署指南](LINUX_DEPLOYMENT.md) 中的 SSH 隧道。Windows 上的项目权限和验证能力仍受现有执行器限制，依赖 Linux 隔离环境的测试请在 Linux 节点执行。
