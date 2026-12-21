<div align="center">

<pre>
    _                    _   _
   / \   __ _  ___ _ __| |_| |    ___  _   _ _ __   ___
  / _ \ / _` |/ _ \ '_ \ __| |   / _ \| | | | '_ \ / _ \
 / ___ \ (_| |  __/ | | | |_| |__| (_) | |_| | |_) |  __/
/_/   \_\__, |\___|_| |_|\__|_____\___/ \__,_| .__/ \___|
        |___/                                  |_|
</pre>

**看清每一次模型调用，追踪它在系统中引发的一切。**

[![Paper](https://img.shields.io/badge/paper-10.1145%2F3843967.3844687-b31b1b)](https://doi.org/10.1145/3843967.3844687)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-2f855a)
![Kernel](https://img.shields.io/badge/kernel-5.17%2B-555555)
![Status](https://img.shields.io/badge/status-developer%20alpha-b7791f)

[English](README.md) | **中文**

</div>

AgentLoupe 是一个面向 Linux 上 AI Agent 的本地、非侵入式可观测工具。它用 eBPF
在用户态 TLS 调用边界读取明文，在内核里识别 LLM 请求与回复，并把因果标签从每一次
模型调用传播到 Agent 随后触及的进程、文件、可执行文件和套接字。

不需要 Agent SDK、框架回调或代理。只要 TLS 实现可被探测，闭源 CLI（如 Claude Code）
也能观测；所有数据都只留在本机。

> **开发者预览版（Developer Alpha）。** 面向在自己的 Linux 机器上工作的开发者和安全
> 研究者，不是加固过的多租户服务。采集任何不希望落盘的内容之前，请先阅读
> [数据与隐私](#数据与隐私)。

## 快速开始

要求：Linux x86_64，内核 5.17 及以上并启用 BTF（`/sys/kernel/btf/vmlinux`），
Python 3.11+，采集器需要 root 或 `sudo`。

```bash
git clone https://github.com/Byforacle/AgentLoupe.git
cd AgentLoupe
./scripts/install_linux.sh          # 安装依赖，构建采集器，把 CLI 和 Web UI 装进 .venv
agentloupe doctor                   # 检查内核、BTF、采集器和权限

agentloupe record -- claude         # 采集一个 Agent 及它启动的全部进程
agentloupe serve                    # 然后浏览采集结果
```

`agentloupe record` 以你的身份运行命令，只有采集器通过 `sudo` 启动；命令会先被挂起，
直到探针挂载完成才放行，所以不会漏掉第一个模型请求。命令退出后会打印摘要：

```text
Captured 12 model calls, 31 tool calls, 9 processes, 1840 events
  capture  cap-20261201-101500-3f9a2c  (~/.local/share/agentloupe/agentloupe.db)
  view     agentloupe serve
```

`agentloupe serve` 会打印带访问令牌的链接，在浏览器中打开即可。

### 不需要 root 也能体验界面

```bash
python3 -m venv .venv && .venv/bin/pip install -e ./web
.venv/bin/agentloupe ingest examples/demo_capture.jsonl --payload full
.venv/bin/agentloupe serve
```

`examples/demo_capture.jsonl` 是合成数据：一个 Agent 写脚本、运行脚本、再访问状态页。

## 采集范围

AgentLoupe 只采集你指定的进程的 TLS 明文。每次采集都有且只有一个范围，采集器在没有
范围时拒绝启动。

| 命令 | 采集谁的 TLS | 适用场景 |
| --- | --- | --- |
| `agentloupe record -- CMD` | `CMD` 及其启动的所有进程（默认方式） | 在观测下运行一个 Agent |
| `agentloupe live --pid PID` | 一个运行中的进程及它之后启动的所有进程 | 挂到已在运行的 Agent 上 |
| `agentloupe live --uid UID` | 某个用户的全部进程 | 由服务管理器启动的 Agent |
| `agentloupe live --claude` | Claude Code 内置的 TLS，限于你自己的用户 | 在别处启动的 Claude Code 会话 |
| `agentloupe live --system-wide` | 本机全部进程，需要输入确认 | 仅限实验机 |

**TLS 采集受范围限制，系统调用追踪覆盖整台机器。** 范围只决定读取谁的 TLS 明文，也就是
因果链可以从哪里*开始*。fork、exec、文件和套接字探针对本机所有进程生效，因此因果链会跟随
Agent 的影响走到任何地方：它的子进程、几秒或几分钟后被一个无关进程（安全扫描、定时任务、
其他用户的程序）打开的文件、或者一条套接字连接。这些进程会以自己的 pid 加入这条链，
跨进程、跨时间的关联正是这样被发现的。传播事件只携带元数据（路径、命令行、网络端点），
从不包含 TLS 载荷。

`record` 在命令退出后继续追踪 `--linger` 秒（默认 3 秒）。要捕获更晚发生的影响
（例如定时任务执行了 Agent 写下的脚本），调大这个值或使用 `live`。

Web 界面会显示当前采集的范围和载荷模式。

**探测哪些 TLS 代码。** 系统 OpenSSL（`libssl.so`）始终探测。对 `record`，AgentLoupe
还会沿命令找到真正运行的可执行文件（会跟随 `#!` 解释器，如 `openclaw` → `node`），并挂到
其中自带的 TLS 代码上：Node.js 内置的 OpenSSL 按符号挂载，Claude Code（Bun）剥离了符号的
BoringSSL 按函数特征定位。其他自带 TLS 的运行时可加 `--binary-path PATH`。

## 数据与隐私

采到的 TLS 明文可能包含提示词、模型回复、工具参数、凭据、文件内容和命令行。
AgentLoupe 默认尽量少存。

### 载荷模式

| `--payload` | 保存 | 不保存 |
| --- | --- | --- |
| `metadata`（默认） | 模型、厂商、时间、Token 用量、状态、停止原因、工具名和参数字段名、消息角色和长度、进程/文件/网络行为 | 提示词、回复和思考过程正文、工具参数、文件写入样本、原始 TLS 片段 |
| `redacted` | `metadata` 的全部内容，加上已对密钥打码的提示词/回复/工具正文 | 文件写入样本、原始 TLS 片段、可识别的密钥 |
| `full` | 按原样保存全部内容（会打印警告） | 只有凭据类请求头和 URL 中的凭据除外 |

在任何模式下，`Authorization`、`Cookie`、`X-API-Key` 等请求头以及 URL、查询参数中的
凭据都会被替换为 `[REDACTED]`。`redacted` 模式的打码基于规则（API Key 格式、Bearer
令牌、JWT、私钥、正文/命令行/环境变量中 `password=`、`token=` 一类的赋值），可能漏掉
不常见的密钥。

### 数据存放位置

- 数据库：`~/.local/share/agentloupe/agentloupe.db`（可用 `$AGENTLOUPE_HOME` 或
  `$XDG_DATA_HOME` 改目录）。目录权限 `0700`；数据库、WAL/SHM 文件和导出文件为
  `0600`，与 umask 无关。
- 采集器通过管道把数据交给 CLI，`record` 和 `live` 不会把原始 TLS 输出写到磁盘。
- 每次开始新采集时，删除 30 天前的采集（`--retention-days N`，`0` 表示全部保留）。
  删除的数据会被覆写（`secure_delete`），WAL 会被截断。

### 管理采集

```bash
agentloupe captures list
agentloupe captures export CAPTURE_ID -o capture.json          # 默认导出为 redacted
agentloupe captures export CAPTURE_ID -o meta.json --payload metadata
agentloupe captures delete CAPTURE_ID
agentloupe captures prune --older-than-days 7
agentloupe captures purge --yes                                # 删除整个数据库
```

导出永远不会比原采集更宽松，并以 `O_NOFOLLOW` 和 `0600` 权限写入。

### Web 界面的访问控制

`serve`、`live` 和 `record --ui` 监听 `127.0.0.1:7395`，并需要访问令牌：打开启动时打印的
`http://127.0.0.1:7395/?token=…` 链接一次，浏览器会把令牌存进 HttpOnly、SameSite=Strict
的 Cookie。可用 `AGENTLOUPE_TOKEN` 指定令牌。在单用户机器上，`--no-auth` 只能在回环地址上
关闭认证（此时服务也会拒绝非回环的 `Host` 头）。绑定到其他地址时必须使用令牌。

## Web 界面

界面是由 API 进程提供的静态页面，不从网络加载任何内容。支持中英文、浅色和深色主题，
共五个视图：

- **时间线**：每个进程一条泳道，每次模型调用一条横条，每个事件一个标记；可缩放、平移，
  并用回放指针重放整个采集。
- **对话**：每条因果链一张卡片，包含请求、回复（思考过程、正文、工具调用、Token）以及
  这条链上的系统事件。
- **进程树**：父子进程及其命令行和归属事件。
- **传播图**：进程、文件、可执行文件和套接字通过传播步骤相连，可按调用链筛选。
- **原始日志**：全部事件，可按类型、进程和文本筛选。

按 `/` 打开采集选择器，在数据库中的不同采集之间切换。

下面的截图来自一次真实的 OpenClaw 运行，用 `agentloupe ingest --payload redacted` 导入：
两个会话并行，各自让 Agent 写一个小脚本并执行。会话 1 中 Agent 写下 `/tmp/print1111.sh`，
2.7 秒后主机上的安全扫描进程（`AliYunDunMonito`，并非 Agent 启动）打开了这个脚本，继承了
链标签并写入自己的日志。AgentLoupe 把扫描进程关联到产生这个文件的那次模型调用上，同时两个
会话各自保持在独立的链上。

**传播图**：两个会话、脚本文件，以及被关联到会话 1 调用链上的扫描进程。

![传播图](docs/images/prop-graph.png)

**对话**：链 1，从模型的 `write` 工具调用一直到扫描进程打开该文件。

![对话](docs/images/conversation.png)

**时间线**：每个进程一条泳道，扫描进程也在其中。

![时间线](docs/images/timeline.png)

## 工作原理

```text
        TLS 库调用                               Linux 系统调用
   (SSL_read/SSL_write, BoringSSL)      (fork, exec, write, open, connect, ...)
                 |                                      |
                 v                                      v
   bpf/agentloupe.bpf.c: uprobes ---- 标签 ----> kprobes
     范围检查、语义扫描                 (R1-R14)     标签传播
                 |                                      |
            ring buffer                            perf buffer
           （TLS 记录）                            （PROP 记录）
                  \                                    /
                   v                                  v
          agentloupe-collector (bpf/agentloupe.c)：向 stdout 输出 JSONL
                                  |
                                  v
   agentloupe (web/consumer)：解码 -> 排序 -> 按 chain_id 分组
          -> HTTP/SSE 重组 -> 载荷策略 -> SQLite（按采集存放）
                                  |
                                  v
            web/api：快照、传播图、实时 SSE
                                  |
                                  v
                     web/agentloupe/ui：五个视图
```

1. TLS 库读写函数上的 uprobe 只接受采集范围内的调用，把明文复制进 ring buffer 记录，
   并在内核里扫描开头的字节寻找 LLM 和 MCP 标记。识别出的请求会开启一条新的因果链，
   分配新的 `chain_id`。
2. 进程、文件和套接字系统调用上的 kprobe 传播链标签（下表的 R1-R14），并把每一步
   通过 perf buffer 报告出来。
3. 采集器每行输出一个 JSON 对象。每次运行的第一行是 `SESSION` 记录（运行编号、范围、
   时钟偏移）。
4. CLI 按内核时间戳排序，按 `chain_id` 分组，重组 HTTP 请求和 SSE 回复（Anthropic
   Messages 与 OpenAI Chat Completions），应用载荷模式，再以 `capture_id` 写入 SQLite。
   行 ID 由 `(capture_id, chain_id)` 派生，因此即使每次运行的 chain 编号都从 1 开始，
   不同采集之间也不会互相覆盖。

### 标签传播规则

| 规则 | 作用 | 输出 |
| --- | --- | --- |
| R1 | 由 TLS 语义检测创建线程/连接标签 | 每条链/类别转换输出一次 |
| R2 | 更新线程与 SSL 流的标签状态和关联 ID | 内部 |
| R3 | 跨 `clone`、`clone3`、`fork`、`vfork` 继承标签 | 输出 |
| R4 | 把带标签的写入传播到普通文件 inode | 输出 |
| R5 | 把带标签的 `connect` 关联到套接字 | 输出 |
| R6 | 跨 `execve` 继承标签，并结合可执行文件 inode 的标签 | 输出 |
| R7 | 60 秒后过期短期的提示词/回复标签 | 内部 |
| R8 | 打开带标签的文件时附着标签或记录跨链关系 | 输出 |
| R9 | 把带标签的管道读取归回原链 | 默认关闭 |
| R10 | `close` 时清理 fd、路径和套接字别名 | 内部 |
| R11 | 被 accept 的套接字继承流标签 | `--net-prop accept/full` |
| R12 | 把线程标签传播到套接字发送状态 | `--net-prop state/full` |
| R13 | 把套接字接收状态传回线程 | `--net-prop state/full` |
| R14 | 跨 `dup*`、`fcntl` 的 fd 别名传播标签 | `state` 下内部使用，`full` 下输出 |

`record` 和 `live` 默认使用 `--net-prop state`。

## 命令参考

| 命令 | 用途 |
| --- | --- |
| `agentloupe record [选项] -- CMD` | 采集 `CMD` 及其后代进程；`--ui` 同时提供实时界面，`--linger N` 在命令退出后继续追踪 N 秒 |
| `agentloupe live --pid/--uid/--claude/--system-wide` | 带实时界面地采集一个运行中的范围 |
| `agentloupe serve` | 浏览已保存的采集 |
| `agentloupe ingest FILE` | 导入采集器 JSONL（文件里每次采集器运行对应一个采集） |
| `agentloupe captures list/export/delete/prune/purge` | 管理已保存的数据 |
| `agentloupe doctor [--pid PID]` | 检查运行前提 |
| `agentloupe-collector` | 底层采集器，向 stdout 输出 JSONL |

也可以直接使用采集器，同样必须给出范围：

```bash
sudo ./agentloupe-collector --target-tree "$PID" --net-prop state > capture.jsonl
sudo ./agentloupe-collector --uid 1000 --no-payload > metadata-only.jsonl
agentloupe ingest capture.jsonl --payload redacted
```

`--no-payload` 让采集器自身不输出 TLS 明文和文件样本。用这种方式（或任何其他方式）写出的
JSONL 文件不受 AgentLoupe 的保留期限和权限控制，需要自行保护。

## 从源码构建

`./scripts/install_linux.sh` 会用 `apt-get`、`dnf`、`yum`、`zypper` 或 `pacman` 安装构建
依赖，然后构建全部组件。其他系统请自行安装 GCC、make、clang/LLVM、bpftool、libbpf、
libelf、zlib、pkg-config 和 Python 3.11+，再以 `AGENTLOUPE_SKIP_SYSTEM_PACKAGES=1` 运行。
手动构建：

```bash
make                                   # ./agentloupe-collector（CO-RE，内嵌 BPF 对象）
python3 -m venv .venv
.venv/bin/pip install -e ./web
.venv/bin/agentloupe doctor
```

构建时会从本机 BTF 生成 `.output/vmlinux.h`。完全静态链接的发布版采集器在 Docker 中构建，
见 [docs/static_build.md](docs/static_build.md)。

## API

除非服务以 `--no-auth` 运行，所有接口都需要访问令牌。

| 接口 | 用途 |
| --- | --- |
| `GET /api/v1/captures` | 已保存的采集，含范围、载荷模式和数量 |
| `GET /api/v1/snapshot?capture_id=…` | 某次采集的事件、进程、工具调用和 Token 用量 |
| `GET /api/v1/prop_graph?capture_id=…` | 传播图的节点和边 |
| `GET /api/v1/live/status` | 实时模式下采集器状态、范围和丢失计数 |
| `GET /api/v1/live/events` | 实时变化的 Server-Sent Events |

## 测试

```bash
./scripts/check_release.sh          # 单元测试、界面检查、许可证与隐私数据扫描
make && sudo tests/e2e/run_e2e.sh   # Linux 上的 eBPF 端到端测试
```

端到端测试会启动本地 HTTPS 模型端点和一个无关的 TLS 客户端，采集一个会派生子进程的命令，
并检查：只采到了该命令的进程树；命令退出后由树外独立进程读取 Agent 写下的文件，该进程
仍被关联进这条链；两次都从 `chain_id` 1 开始的采集保留了各自全部调用；`live --pid`；
载荷模式、文件权限、令牌校验，以及针对运行中服务的目录穿越尝试。设置
`CLAUDE_BIN=/path/to/claude` 时还会采集真实的 Claude Code（剥离符号的 BoringSSL）执行一次
Bash 工具调用的全过程。

## 已知限制

见 [docs/known_limitations.md](docs/known_limitations.md)。

## 安全

漏洞报告方式见 [SECURITY.md](SECURITY.md)。请不要在公开 issue 中附带采集文件、数据库或
真实数据的截图。

## 参与贡献

见 [CONTRIBUTING.md](CONTRIBUTING.md)。

## 引用

如果你在研究中使用了 AgentLoupe，请引用我们的论文：

```bibtex
@inproceedings{bao2026agentloupe,
  title={AgentLoupe: Kernel-Resident Semantic Causal Labels for AI Agent Observability},
  author={Bao, Yifei and Liu, Ting and Ren, Yuxin and Huang, Ruizhe and Luo, Likang and Xu, Ziteng and Wang, Yu and Jiang, Peng},
  booktitle={Proceedings of the 5th Workshop on Practical Adoption Challenges of ML for Systems},
  pages={53--57},
  year={2026},
  doi={10.1145/3843967.3844687}
}
```

## 许可证

Apache-2.0；内核侧 eBPF 源码为 GPL-2.0-only OR BSD-2-Clause。见 [LICENSE](LICENSE)、
[NOTICE](NOTICE) 和 [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。
