# Known Limitations

AgentLoupe 0.1.0-alpha is a developer tool. These limits are known.

## Platform

- Linux x86_64 only, kernel 5.17 or newer (the semantic scan uses `bpf_loop`)
  with BTF at `/sys/kernel/btf/vmlinux`. Ubuntu 26.04 is the release-gating
  environment; other distributions are best effort. No arm64 build yet.
- The collector needs root (or `CAP_BPF`, `CAP_PERFMON` and related
  capabilities with `--no-sudo`).

## Capture

- TLS is captured at OpenSSL-compatible `SSL_read`/`SSL_write`
  (`_ex`) functions, in the system `libssl`, in executables that export those
  symbols (Node.js), and in Claude Code's stripped BoringSSL, located by
  function prologue. Other TLS stacks (Go's crypto/tls, rustls, GnuTLS, NSS,
  Java) are not captured. A new Bun/BoringSSL build can change the prologue.
- A private `libssl` copy that is loaded only after the recorded command
  starts (for example from a virtual environment) is not attached
  automatically; pass `--binary-path` for it.
- `record` scopes by process tree. A process the agent hands work to without
  forking it (a daemon reached over a socket, a container runtime) is outside
  the TLS scope; its effects are still followed when a label reaches it
  through files or sockets.
- HTTP/1.1 is reassembled; HTTP/2 and WebSocket model traffic is not.
  Response normalization covers Anthropic Messages and OpenAI Chat
  Completions, not the OpenAI Responses API.
- Very large requests are capped at 128 KiB per TLS call.
- OpenClaw-specific path rules take part in R8 label inheritance inside the
  eBPF program.

## Data

- `redacted` mode masks secrets by pattern and can miss unusual formats.
- Propagation events keep file paths, executable paths and command lines (with
  secrets masked outside `full` mode); these can still identify a user or a
  project.
- Retention is enforced when a capture starts, not continuously.
- SQLite `secure_delete` overwrites deleted pages, but storage devices and
  file systems may keep copies (SSD wear levelling, snapshots, backups).

## Packaging

- No deb/rpm/Homebrew packages, no supported runtime container, and no API or
  schema stability promise during the alpha.
- The static collector release archive requires a legal review of the
  LGPL/GPL source and relinking obligations before distribution
  (see `THIRD_PARTY_NOTICES.md`).
