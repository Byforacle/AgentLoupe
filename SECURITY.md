# Security Policy

AgentLoupe captures TLS plaintext from AI agents. A capture can contain prompts,
model responses, tool arguments, credentials, file contents, command lines and
network endpoints, so bugs that expose stored data are security bugs.

## Supported versions

Only the latest `0.1.x` alpha release and `main` receive fixes.

## Reporting a vulnerability

Report privately through GitHub's
[private vulnerability reporting](https://github.com/Byforacle/AgentLoupe/security/advisories/new).
Do not open a public issue for a vulnerability.

Please include the affected commit or release, the OS and kernel version, and
minimal reproduction steps. Never attach real captures, databases, logs or
screenshots of captured data; describe them instead.

We aim to acknowledge reports within 7 days and to agree on a disclosure date
with the reporter.

## Security model

- **Capture scope.** The collector refuses to run without an explicit scope
  (`--pid`, `--uid`, `--target-tree`, or `--system-wide`). `agentloupe record`
  scopes capture to the recorded command and its descendants; system-wide
  capture needs a typed confirmation.
- **Least privilege.** Only the collector runs as root. The CLI, database,
  API and UI run as the invoking user, and the recorded command keeps that
  user's identity.
- **Minimal retention.** The default payload mode stores metadata only;
  `redacted` masks secrets; `full` must be chosen explicitly. Credential
  headers and URL credentials are masked in every mode. Captures expire after
  30 days by default.
- **Local files.** The data directory is `0700`; databases, WAL/SHM files and
  exports are `0600`. Deletion uses SQLite `secure_delete` and truncates the WAL.
- **Web access.** The UI listens on `127.0.0.1` and requires an access token
  by default; non-loopback binds always require it. Without a token
  (`--no-auth`, loopback only) the server rejects non-loopback `Host`
  headers. Responses carry a strict Content-Security-Policy, and the UI never
  renders captured text as HTML.
- **Static files.** Only a fixed set of UI routes and files inside the UI
  directory are served; traversal, encoded separators, hidden files and
  symlinks that leave the directory are rejected.

## Out of scope

- A user who can already read your files, or root on the same host, can read
  your captures.
- Raw JSONL that you write yourself with `agentloupe-collector > file`
  is not protected by AgentLoupe's permission and retention controls.
- Pattern-based redaction cannot recognize every secret. Use `metadata` mode
  when in doubt.
