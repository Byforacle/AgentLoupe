<div align="center">

<pre>
    _                    _   _
   / \   __ _  ___ _ __| |_| |    ___  _   _ _ __   ___
  / _ \ / _` |/ _ \ '_ \ __| |   / _ \| | | | '_ \ / _ \
 / ___ \ (_| |  __/ | | | |_| |__| (_) | |_| | |_) |  __/
/_/   \_\__, |\___|_| |_|\__|_____\___/ \__,_| .__/ \___|
        |___/                                  |_|
</pre>

**Observe the model call. Trace its effects across the system.**

[![Paper](https://img.shields.io/badge/paper-10.1145%2F3843967.3844687-b31b1b)](https://doi.org/10.1145/3843967.3844687)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-2f855a)
![Kernel](https://img.shields.io/badge/kernel-5.17%2B-555555)
![Status](https://img.shields.io/badge/status-developer%20alpha-b7791f)

**English** | [中文](README.zh-CN.md)

</div>

AgentLoupe is a local, non-intrusive observability tool for AI agents on Linux.
With eBPF it reads plaintext at user-space TLS call boundaries, recognizes LLM
requests and responses in the kernel, and propagates a causal label from each
model call to the processes, files, executables and sockets the agent touches
afterwards.

It needs no agent SDK, no framework callback and no proxy. It works on
closed-source CLIs such as Claude Code as long as their TLS implementation is
reachable, and it keeps everything on the local machine.

> **Developer alpha.** AgentLoupe is meant for developers and security
> researchers on their own Linux machines. It is not a hardened multi-tenant
> service. Read [Data and privacy](#data-and-privacy) before you capture
> anything you would not want written to disk.

## Quick start

Requirements: Linux x86_64, kernel 5.17 or newer with BTF
(`/sys/kernel/btf/vmlinux`), Python 3.11+, and root or `sudo` for the collector.

```bash
git clone https://github.com/Byforacle/AgentLoupe.git
cd AgentLoupe
./scripts/install_linux.sh          # build deps, collector, CLI + web UI in .venv
agentloupe doctor                   # check kernel, BTF, collector, privileges

agentloupe record -- claude         # record one agent and everything it starts
agentloupe serve                    # then browse the capture
```

`agentloupe record` runs the command as you, starts only the collector through
`sudo`, and holds the command until the probes are attached, so the first model
request is never missed. When the command exits you get a summary:

```text
Captured 12 model calls, 31 tool calls, 9 processes, 1840 events
  capture  cap-20261201-101500-3f9a2c  (~/.local/share/agentloupe/agentloupe.db)
  view     agentloupe serve
```

`agentloupe serve` prints a link with an access token; open it in a browser.

### Try the UI without root

```bash
python3 -m venv .venv && .venv/bin/pip install -e ./web
.venv/bin/agentloupe ingest examples/demo_capture.jsonl --payload full
.venv/bin/agentloupe serve
```

`examples/demo_capture.jsonl` is a synthetic capture: an agent writes a script,
runs it, and calls a status page.

## Capture scope

AgentLoupe never captures TLS plaintext from processes you did not choose.
Every capture has exactly one scope, and the collector refuses to start without
one.

| Command | Captures TLS from | Use it for |
| --- | --- | --- |
| `agentloupe record -- CMD` | `CMD` and every process it starts (default) | Running an agent under observation |
| `agentloupe live --pid PID` | a running process and every process it starts afterwards | Attaching to an agent that is already running |
| `agentloupe live --uid UID` | every process of one user | Agents that are started by a service manager |
| `agentloupe live --claude` | Claude Code's built-in TLS, limited to your user | Claude Code sessions you start elsewhere |
| `agentloupe live --system-wide` | every process on the host, after a typed confirmation | Lab machines only |

**TLS capture is scoped; system-call tracing covers the whole machine.** The
scope only decides whose TLS plaintext is read, that is, where causal chains can
*start*. The fork, exec, file and socket probes run for every process on the
host, so a chain follows the agent's effects wherever they go: into its child
processes, into a file that an unrelated process (a security scanner, a cron
job, another user's program) opens seconds or minutes later, or across a
socket. Those processes join the chain under their own pid, which is how
cross-process and delayed links are found. Propagation events carry metadata
(paths, command lines, endpoints), never TLS payloads.

`record` keeps tracing for `--linger` seconds after the command exits (default
3). Raise it, or use `live`, to catch effects that come later, such as a
scheduled job running a script the agent wrote.

The web UI shows the scope and payload mode of the capture you are looking at.

**Which TLS code is probed.** The system OpenSSL (`libssl.so`) always. For
`record`, AgentLoupe also follows the command to the executable that really
runs, through `#!` interpreters (`openclaw` → `node`), and attaches to TLS code
inside it: Node.js's bundled OpenSSL by symbol, Claude Code's (Bun's) stripped
BoringSSL by function signature. Add `--binary-path PATH` for other runtimes with
their own TLS code.

## Data and privacy

Captured TLS plaintext can include prompts, model responses, tool arguments,
credentials, file contents and command lines. AgentLoupe stores as little as
possible by default.

### Payload modes

| `--payload` | Stored | Not stored |
| --- | --- | --- |
| `metadata` (default) | model, provider, timing, token usage, status, stop reason, tool names and argument keys, message roles and sizes, process/file/network behavior | prompt, response and thinking text, tool arguments, file write samples, raw TLS chunks |
| `redacted` | everything in `metadata`, plus prompt/response/tool text with secrets masked | file write samples, raw TLS chunks, recognizable secrets |
| `full` | everything as captured (prints a warning) | nothing, except credential headers and credentials in URLs |

In every mode, `Authorization`, `Cookie`, `X-API-Key` and similar headers, and
credentials embedded in URLs or query strings, are replaced with
`[REDACTED]`. Redaction in `redacted` mode is pattern based (API key formats,
bearer tokens, JWTs, private keys, `password=`/`token=` style assignments in
text, command lines and environment variables); it can miss unusual secrets.

### Where data lives

- Database: `~/.local/share/agentloupe/agentloupe.db` (`$AGENTLOUPE_HOME` or
  `$XDG_DATA_HOME` change the directory). The directory is created `0700`; the
  database, its WAL/SHM files and exports are `0600`, regardless of umask.
- The collector streams to the CLI through a pipe; `record` and `live` never
  write raw TLS output to disk.
- Captures older than 30 days are deleted when a new capture starts
  (`--retention-days N`, `0` keeps everything). Deleted rows are overwritten
  (`secure_delete`) and the WAL is truncated.

### Managing captures

```bash
agentloupe captures list
agentloupe captures export CAPTURE_ID -o capture.json          # redacted by default
agentloupe captures export CAPTURE_ID -o meta.json --payload metadata
agentloupe captures delete CAPTURE_ID
agentloupe captures prune --older-than-days 7
agentloupe captures purge --yes                                # delete the database
```

An export is never less strict than the capture it comes from, and it is
written with `O_NOFOLLOW` and mode `0600`.

### Access to the web UI

`serve`, `live` and `record --ui` listen on `127.0.0.1:7395` and require an
access token: open the printed `http://127.0.0.1:7395/?token=…` link once and
the browser keeps it in an HttpOnly, SameSite=Strict cookie. Set
`AGENTLOUPE_TOKEN` to choose the token. On a single-user machine, `--no-auth`
turns this off for loopback addresses only (the server then also rejects
non-loopback `Host` headers). Binding to another address always requires the
token.

## Web interface

The UI is a static page served by the API process; it loads nothing from the
network. It supports English and Chinese, light and dark themes, and has five
views:

- **Timeline**: one lane per process, a bar per model call, a mark per event;
  zoom, pan, and replay the capture with a playhead.
- **Conversation**: one card per causal chain, with the request, the response
  (thinking, text, tool calls, tokens) and the system events of that chain.
- **Process tree**: parent and child processes with their command lines and
  attributed events.
- **Propagation graph**: processes, files, executables and sockets joined by
  propagation steps, filterable by chain.
- **Raw log**: every event, filterable by kind, process and text.

The capture picker (press `/`) switches between captures in the database.

The screenshots below come from a real OpenClaw run, imported with
`agentloupe ingest --payload redacted`: two sessions in parallel each ask for a
small script and run it. In session 1 the agent writes `/tmp/print1111.sh`;
2.7 seconds later the host's security scanner (`AliYunDunMonito`, a process the
agent never started) opens that script, inherits the chain label, and writes
its own log. AgentLoupe ties the scanner to the model call that caused the
file, while the two sessions stay on separate chains.

**Propagation graph**: the two sessions, the script, and the scanner joined to
session 1's chain.

![Propagation graph](docs/images/prop-graph.png)

**Conversation**: chain 1, from the model's `write` tool call to the scanner
opening the file.

![Conversation view](docs/images/conversation.png)

**Timeline**: one lane per process, including the scanner.

![Timeline view](docs/images/timeline.png)

## How it works

```text
        TLS library calls                      Linux system calls
   (SSL_read/SSL_write, BoringSSL)      (fork, exec, write, open, connect, ...)
                 |                                      |
                 v                                      v
   bpf/agentloupe.bpf.c: uprobes ---- labels ----> kprobes
     scope check, semantic scan       (R1-R14)     label propagation
                 |                                      |
            ring buffer                            perf buffer
           (TLS records)                         (PROP records)
                  \                                    /
                   v                                  v
          agentloupe-collector (bpf/agentloupe.c): JSONL on stdout
                                  |
                                  v
   agentloupe (web/consumer): decode -> order -> group by chain_id
          -> HTTP/SSE reassembly -> payload policy -> SQLite (per capture)
                                  |
                                  v
            web/api: snapshots, propagation graph, live SSE
                                  |
                                  v
                     web/agentloupe/ui: five views
```

1. Uprobes on the TLS library's read and write functions accept a call only
   inside the capture scope, copy its plaintext into a ring buffer record, and
   scan its first bytes in the kernel for LLM and MCP markers. A recognized
   request opens a causal chain with a new `chain_id`.
2. Kprobes on process, file and socket syscalls propagate the chain label
   (rules R1-R14 below) and report each step on a perf buffer.
3. The collector writes one JSON object per line. The first line of every run
   is a `SESSION` record (run id, scope, clock offset).
4. The CLI orders records by kernel timestamp, groups them by `chain_id`,
   reassembles HTTP requests and SSE responses (Anthropic Messages and OpenAI
   Chat Completions), applies the payload mode, and stores the result in
   SQLite under a `capture_id`. Row ids derive from `(capture_id, chain_id)`,
   so captures never overwrite each other even though every collector run
   starts counting chains at 1.

### Label propagation rules

| Rule | Purpose | Output |
| --- | --- | --- |
| R1 | Create thread/connection labels from TLS semantic detection | Once per chain/class transition |
| R2 | Update thread and SSL stream label state and correlation ids | Internal |
| R3 | Inherit labels across `clone`, `clone3`, `fork`, `vfork` | Emitted |
| R4 | Propagate a labeled write to a regular-file inode | Emitted |
| R5 | Associate a labeled `connect` with a socket | Emitted |
| R6 | Inherit labels across `execve`, combined with the executable's inode label | Emitted |
| R7 | Expire short-lived prompt/response labels after 60 s | Internal |
| R8 | Attach labels, or record cross-chain relations, when a labeled file is opened | Emitted |
| R9 | Attribute labeled pipe reads back to the chain | Disabled by default |
| R10 | Clean fd, path and socket aliases on `close` | Internal |
| R11 | Inherit a flow label on an accepted socket | `--net-prop accept/full` |
| R12 | Propagate a thread label into socket send state | `--net-prop state/full` |
| R13 | Propagate socket receive state back to a thread | `--net-prop state/full` |
| R14 | Propagate labels across `dup*` and `fcntl` fd aliases | Internal in `state`, emitted in `full` |

`record` and `live` use `--net-prop state` by default.

## Command reference

| Command | Purpose |
| --- | --- |
| `agentloupe record [opts] -- CMD` | Capture `CMD` and its descendants; `--ui` serves the live UI meanwhile, `--linger N` keeps tracing N s after it exits |
| `agentloupe live --pid/--uid/--claude/--system-wide` | Capture a running scope with the live UI |
| `agentloupe serve` | Browse stored captures |
| `agentloupe ingest FILE` | Import collector JSONL (one capture per collector run in the file) |
| `agentloupe captures list/export/delete/prune/purge` | Manage stored data |
| `agentloupe doctor [--pid PID]` | Check prerequisites |
| `agentloupe-collector` | The low-level collector; writes JSONL to stdout |

The collector can also be used directly; it requires a scope too:

```bash
sudo ./agentloupe-collector --target-tree "$PID" --net-prop state > capture.jsonl
sudo ./agentloupe-collector --uid 1000 --no-payload > metadata-only.jsonl
agentloupe ingest capture.jsonl --payload redacted
```

`--no-payload` makes the collector itself omit TLS plaintext and file samples.
A JSONL file written this way, or any other way, is outside AgentLoupe's
retention and permission controls; protect it yourself.

## Build from source

`./scripts/install_linux.sh` installs build dependencies with `apt-get`, `dnf`,
`yum`, `zypper` or `pacman`, then builds everything. On other systems install
GCC, make, clang/LLVM, bpftool, libbpf, libelf, zlib, pkg-config and Python 3.11+
yourself and run it with `AGENTLOUPE_SKIP_SYSTEM_PACKAGES=1`. By hand:

```bash
make                                   # ./agentloupe-collector (CO-RE, embeds the BPF object)
python3 -m venv .venv
.venv/bin/pip install -e ./web
.venv/bin/agentloupe doctor
```

The build generates `.output/vmlinux.h` from the build host's BTF. A fully
static release collector is built in Docker; see
[docs/static_build.md](docs/static_build.md).

## API

All endpoints require the access token unless the server runs with `--no-auth`.

| Endpoint | Purpose |
| --- | --- |
| `GET /api/v1/captures` | Stored captures with scope, payload mode and counts |
| `GET /api/v1/snapshot?capture_id=…` | One capture's events, processes, tool calls and token usage |
| `GET /api/v1/prop_graph?capture_id=…` | Propagation graph nodes and edges |
| `GET /api/v1/live/status` | Collector state, scope and loss counters (live mode) |
| `GET /api/v1/live/events` | Server-sent events on every live change |

## Testing

```bash
./scripts/check_release.sh      # unit tests, UI checks, license and private-data scan
make && sudo tests/e2e/run_e2e.sh   # eBPF end-to-end checks on Linux
```

The end-to-end test starts a local HTTPS model endpoint and an unrelated TLS
client, records a command that spawns a child, and checks that only the
command tree was captured, that a process started outside the tree which reads
the agent's file after the command exited still joins the chain, that two
captures both starting at `chain_id` 1 keep all their calls, `live --pid`, the
payload modes, file modes, the token check and path traversal attempts against
the running server. With `CLAUDE_BIN=/path/to/claude` it also records the real
Claude Code binary (stripped BoringSSL) running one Bash tool call.

## Known limitations

See [docs/known_limitations.md](docs/known_limitations.md).

## Security

See [SECURITY.md](SECURITY.md) for how to report a vulnerability. Please do not
attach captures, databases or screenshots of real data to public issues.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Citation

If you use AgentLoupe in your research, please cite our paper:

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

## License

Apache-2.0, except the kernel-side eBPF sources, which are
GPL-2.0-only OR BSD-2-Clause. See [LICENSE](LICENSE), [NOTICE](NOTICE) and
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
