# Contributing

Thanks for helping. AgentLoupe is a developer alpha; small, focused changes
with tests are the easiest to review.

## Development setup

```bash
./scripts/install_linux.sh        # or: make && python3 -m venv .venv && .venv/bin/pip install -e './web[test]'
./scripts/check_release.sh        # unit tests, UI checks, license and private-data scan
sudo tests/e2e/run_e2e.sh         # eBPF end-to-end checks (Linux, root)
```

The web UI is plain HTML/CSS/JavaScript in `web/agentloupe/ui/`; there is no
build step. Reload the page after editing.

## Guidelines

- Build UI elements with the `h()`/`fill()` helpers in `ui/assets/lib.js`.
  Captured text is untrusted: never insert it as HTML.
- New collector behavior must keep the scope rule: no TLS record may be
  emitted for a process outside the capture scope.
- New stored fields must go through the payload policy in
  `web/consumer/privacy.py`, and new tables need a `capture_id` column.
- Keep every source file's SPDX header. Kernel-side eBPF code is
  `GPL-2.0-only OR BSD-2-Clause`; everything else is `Apache-2.0`.
- Do not commit real captures, prompts, responses, API keys, host names,
  user names or IP addresses. Use `examples/demo_capture.jsonl` or the
  fixtures in `web/tests/` and `tests/e2e/`.

## Pull requests

- Describe the user-visible change and how you tested it.
- Note kernel, distribution or privilege assumptions.
- Add or update tests for behavior changes; `./scripts/check_release.sh`
  must pass.

By contributing you agree that your contribution is licensed under the
license of the files you change.
