# Linux 固定单元测试

本配置用于维护者审过的、锁定在指定提交上的小型纯 Python 单测。每次基线、候选和修订都启动独立进程。没有可用的内核隔离时停止验证，不能切换到本机普通 Python、容器守护进程或弱化的启动参数。

## 适用条件

- x86-64 Linux，普通用户，系统 `/usr/bin/python3` 为 64 位 CPython 3.12，具备标准库和 `libseccomp.so.2`。内核须支持 Landlock ABI ≥ 3、seccomp 过滤和资源限制。进程须能读取自己的 `/proc/self/status`。
- 运行账户不能拥有 root 身份、root 组或有效、许可及环境能力。使用受信的 Warden 安装、系统动态加载器、解释器和标准库。测试不需要 sudo、用户命名空间、Docker、网络或系统配置改动。
- 仅认可显式选择的 UTF-8 `.py` 文件。目录和模块名必须是 Python 标识符，顶层包不能与标准库同名。单文件不超过 32 KiB，最多 37 个文件、合计不超过 128 KiB。允许空的包初始化文件。

工程配置片段如下。还须满足项目自身的权限、提交与路径规则。

```json
{
  "patch_paths": ["src/add.py"],
  "context_paths": [],
  "test_paths": ["tests/test_add.py"],
  "test_argv": ["python3", "-I", "-m", "unittest", "discover", "-s", "tests"],
  "test_timeout_seconds": 10
}
```

`test_argv` 是固定配置标识。执行器从内存按路径排序，递归选取 `tests/` 下的 `test*.py`，以包名加载每个模块并调用 `unittest.TestLoader.loadTestsFromModule`。例如 `tests/test_add.py` 可用 `from src.add import add`。支持显式包和省略 `__init__.py` 的目录。没有文件系统搜索路径，测试辅助模块也应按包名导入并明确列入配置。

仅可依赖内建模块、冻结模块及引导程序已加载的标准库，例如 `math`、`decimal`、`fractions`、`statistics`、`datetime`、`json`、`typing`、`unittest`。依赖磁盘夹具、动态导入其他库、文件写入、线程、子进程、睡眠或联网的测试不适用。每个选中的测试模块都须提供至少一个用例。

## 从启动到验证

1. 父进程从私有临时目录 `warden-job-*/a` 或 `b` 读取批准的快照，拒绝链接、特殊文件、非 Python 文件及超限输入。不会把仓库目录交给解释器。受信脚本以 `/usr/bin/python3 -I -S -B` 启动，工作目录为根目录，环境仅显式设置 UTF-8 语言选项。源文件通过有界标准输入管道传输。
2. 受信引导先读取有界字节、加载运行库、核对账户、能力、跟踪状态、单线程和管道。父进程关闭其他继承描述符。子进程禁用转储和提权，设置父进程退出时的终止信号。CPU 上限 20 秒，地址空间 256 MiB，栈 8 MiB，文件描述符 16 个，文件增长、进程数、锁定内存和核心转储上限为零。已有更严格的硬限制仍然生效。父进程另行执行 1 至 120 秒的墙钟时限及取消操作。
3. [Landlock](https://docs.kernel.org/userspace-api/landlock.html) 处理前 15 种文件系统权限，规则集不给任何路径授权。引导核对先前可打开的解释器和根目录均返回 `EACCES`。它随后使用 [libseccomp](https://man7.org/linux/man-pages/man3/seccomp_rule_add.3.html) 安装原生 x86-64 的[系统调用过滤器](https://docs.kernel.org/userspace-api/seccomp_filter.html)，默认拒绝。仅放行退出、信号返回、堆调整、解除映射、匿名私有可读写内存映射、实时时钟和单调时钟查询，以及向描述符 1 的结果管道写入。文件元数据查询、其他读写、启动程序、创建进程或线程、发送信号和套接字均不在许可范围。
4. 过滤后探测路径查询、打开文件、读取标准输入、写入标准错误、信号检查、互联网与本机套接字创建及无效的零长度 `clone3` 请求。每一项都须返回 `EPERM`。探针不发起网络连接、不创建子进程。通过后才解析快照、编译项目源码和加载测试。
5. 结果只接受一份受限报告，包含用例总数、失败数和排好序的测试 ID 列表摘要。空套件、重复 ID、超过一万个用例、用例数量不符、异常、跳过、预期失败和意外成功都停止验证。普通断言失败会计入基线。工程层要求基线重现失败、候选通过，并比较两次的测试配置、数量和 ID 摘要。

## 验证和故障定位

从受信的 Warden 项目根目录，以普通用户执行以下命令。测试只使用临时生成的合成文件，不需要模型、登录或真实业务仓库。

```sh
/usr/bin/python3 -B -m unittest discover -s tests -p test_ops_linux_sandbox.py -v
```

请检查 `LinuxKernelTests` 逐项通过。Windows 上的边界测试和跳过的用例均无法证明 Linux 保护有效。

| 诊断码 | 排查方向 |
| --- | --- |
| `sandbox_unavailable` | 平台、系统 Python、进程身份、权限、调试器或启动方式不符合条件 |
| `sandbox_snapshot_invalid` | 快照路径、所有者、私有目录权限、链接、类型或尺寸不合规 |
| `sandbox_limits_unavailable` | 资源限制、禁用转储、父进程退出信号或禁止提权设置失败 |
| `sandbox_landlock_unavailable` | Landlock ABI、安装或读权限探针失败 |
| `sandbox_seccomp_unavailable` | 动态库、架构、规则创建或过滤器装载失败 |
| `sandbox_self_check_failed` | 过滤后的实际拒绝行为与预期不符 |
| `unittest_suite_invalid` | 模块加载、依赖、用例或执行结果不符合固定配置 |
| `process_timeout`、`output_limit`、`sandbox_worker_failed` | 超出墙钟时限、输出限制或进程异常退出，可能触及 CPU 或内存上限 |
| `invalid_test_evidence` | 结果通道内容缺失、受干扰或格式非法 |

## 仍需人工把关

系统调用边界限制项目代码对宿主的访问。受信的解释器启动、运行库加载和进程自检在边界生效前完成。项目代码执行时不能读取宿主 HOME、`/etc` 或工作树。执行器仍会看到传入的全部源文件，须在输入阶段排除凭据和隐私数据。

项目与测试共享同一个 Python 解释器和结果管道。恶意实现可以干扰测试或伪造格式正确的报告。摘要只能用于比较测试集合，无法认证断言内容或证明结果真实。仅使用维护者已审查的测试和来源，结合独立代码审查决定是否接受补丁。不要据此自动合并、部署或执行不受信提交。具有相同系统身份的恶意外部进程、被篡改的运行库、内核漏洞和侧信道不在此边界内。
