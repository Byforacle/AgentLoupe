# Changelog

## 0.1.0-alpha (unreleased)

First public developer alpha.

### Capture
- eBPF collector (`agentloupe-collector`) with TLS uprobes for OpenSSL,
  Node.js's bundled OpenSSL and Claude Code's (Bun's) BoringSSL, in-kernel
  LLM/MCP semantic detection, and causal label propagation (R1-R14).
- An explicit capture scope is mandatory: `--target-tree`, `--pid`, `--uid`
  or `--system-wide`. The kernel only emits TLS records for threads in scope.
- `agentloupe record -- CMD` captures a command and every process it starts,
  holding the command until the probes are attached. It follows `#!`
  interpreters to find TLS code inside the runtime.
- System-call propagation stays machine-wide: processes outside the scope that
  touch what the agent produced (for example a scanner opening a script it
  wrote) join the chain. `record --linger N` keeps tracing after the command
  exits to catch such delayed effects.
- Exec events are reported only for processes that carry a chain label or are
  inside the capture scope; other programs on the host and their command lines
  are not recorded.
- `agentloupe live` requires `--pid`, `--uid`, `--claude` (scoped to the
  invoking user) or a confirmed `--system-wide`.
- Each collector run begins with a `SESSION` record (run id, scope, clock
  offset); kernel timestamps are stored as wall-clock time.
- `--no-payload` makes the collector omit TLS plaintext and file samples.

### Storage and privacy
- Captures: every run (or ingested session) gets a `capture_id`; row ids derive
  from `(capture_id, chain_id)`, so captures never overwrite each other.
  Databases from earlier builds are migrated into a `legacy` capture.
- Payload modes `metadata` (default), `redacted` and `full`; credential
  headers and URL credentials are masked in every mode.
- Data lives in `~/.local/share/agentloupe` (`0700`), files are `0600`;
  30-day default retention; `captures list/export/delete/prune/purge`.

### Web
- New web UI (HTML/CSS/JS, no build step): timeline with replay,
  conversation, process tree, propagation graph and raw log; capture picker;
  scope and payload-mode indicators; English/Chinese; light/dark.
- Access token required by default and always for non-loopback binds;
  strict Content-Security-Policy; static files served from an allowlist with
  path containment.
