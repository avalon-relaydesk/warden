# 上手、验证和停用

| 现象 | 先核对什么 |
| --- | --- |
| 提示缺少配置 | 运行 `warden start`，或在登记所在目录明确传入 `--config`。从源码运行可把 `warden` 换成 `python -m warden` |
| 分支校验失败 | 选择仓库顶层、有效本地分支和至少一条提交。`init` 要显式指定非 main 分支 |
| 项目巡检正常，但有待复核 | 工作树检查与提交中的日常检查分开。打开任务队列核对问题和时间 |
| 看不到完整任务 | 网页默认隐藏可识别内容。仅在可信本机用 `jobs show JOB_ID` 查看。不要公开复制 |
| 同一个问题为什么还在 | 未提交的修复不会进入日常检查。提交修复后再检查。部分覆盖、缺页、超时不算确认恢复 |
| 观察配置不一致 | 检查项目路径、分支、治理规则与本机登记。不要覆盖原登记。需要改变策略时用 `init` 新建配置 |
| 服务端口占用 | 选择 `--port 0`，以实际输出地址为准。不要把本机控制台暴露到公网 |

Windows 的临时目录可能采用 8.3 短名称。Warden 先检查原路径和上级目录，再核实长名称指向同一对象。测试时保留短名称场景，不要用关闭目录检查的方式绕过差异。

## 确认一项恢复

用 `init` 创建的只读登记运行下列命令。把项目和任务 ID 替换成实际值。先核对受管仓库中已提交的修复，再执行最后一步。事后可用 `jobs list` 查阅归档。

```sh
warden --config warden.local.json ops tick --target notes --force
warden --config warden.local.json jobs list --target notes --json
warden --config warden.local.json jobs show JOB_ID
warden --config warden.local.json jobs resolve JOB_ID --decision resolved --note "Rechecked the committed fix"
```

## 更新、回退和卸载

按 Ctrl+C 停止前台服务。请勿让同一份登记被不同版本同时调度。停止常驻服务参见 [Linux 用户部署](architecture/LINUX_DEPLOYMENT.md) 或 [Windows 节点](architecture/WINDOWS_NODE.md)。

在服务停止后完整备份本机登记与其 state_dir，保留旧环境和对应源码。先在独立虚拟环境和副本上验证新版本。需要回退时恢复成对的旧版与备份。请勿让旧版本直接打开已迁移的数据。早期版本的旧工单保留原记录。仅当项目、提交、旧观测标识和单个断链均能核实时沿用旧工单。跨版本、多处目标或覆盖不完整的旧记录需人工复核。

在安装它的虚拟环境里运行 `python -m pip uninstall warden-control-plane`。配置、历史和受管 Git 仓库不会随 wheel 一起删除。按需在本地单独处理历史，注意它可能包含私人信息。


## Worked example: partial Markdown coverage

Imagine a disposable repository in observe mode with a broken link in `docs/guide.md`. The link is fixed and committed, but a later commit adds enough Markdown files that `docs/guide.md` is outside the first 40 eligible files in sorted order. A scan that reports no new broken links is not proof that the earlier finding has recovered: the document was not rechecked.

Even if the document is within the window and its link is now valid, a scan with `partial` status cannot establish recovery. Check the committed fix on the registered branch and the daily scan status and coverage. Once a non-partial scan (`healthy` or `attention`) has successfully rechecked the document without finding that link, the existing ticket can show recovery pending confirmation. Review the evidence before resolving it. Do not treat missing or unreadable documents as a successful recheck.

中文摘要：日常检查最多覆盖按顺序排列的 40 份 Markdown 文档。超出范围、文件无法读取或扫描状态为 `partial` 时，不应将未再次发现的断链视为已恢复。确认已提交的修复，并在完整复查后核对工单证据，再决定是否关闭。
