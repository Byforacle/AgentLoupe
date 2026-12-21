"""Synthetic collector records shared by the tests."""
from __future__ import annotations

import json

SECRET_KEY = "sk-ant-test0-SECRETSECRETSECRETSECRET"


def session_record(run_id: str = "run-a", monotonic_ns: int = 1_000_000_000) -> dict:
    return {
        "type": "SESSION",
        "run_id": run_id,
        "collector_version": "test",
        "monotonic_ns": monotonic_ns,
        "realtime_ns": 1_800_000_000_000_000_000 + monotonic_ns,
        "scope": {"mode": "tree", "pid": 123},
        "payload": True,
        "net_prop": "state",
        "tls_targets": ["/usr/lib/x86_64-linux-gnu/libssl.so.3"],
    }


def call_records(
    *,
    chain_id: int = 7,
    model: str = "claude-test",
    prompt: str = "hi",
    answer: str = "hello",
    base_ns: int = 1_000_000_000,
    pid: int = 123,
    event_base: int = 1,
) -> list[dict]:
    body = json.dumps({
        "model": model,
        "max_tokens": 64,
        "messages": [{"role": "user", "content": prompt}],
        "tools": [{"name": "Bash", "description": "run", "input_schema": {}}],
    })
    request = (
        "POST /v1/messages?beta=true&api_key=querysecret123 HTTP/1.1\r\n"
        "Host: api.anthropic.com\r\n"
        "Authorization: Bearer secret-test-token\r\n"
        f"x-api-key: {SECRET_KEY}\r\n"
        "Content-Type: application/json\r\n\r\n"
        f"{body}"
    )
    tool_input = json.dumps({"command": f"curl -H 'Authorization: Bearer {SECRET_KEY}' x"})
    events = [
        ("message_start", {"type": "message_start", "message": {
            "id": f"msg_{chain_id}", "model": model, "usage": {"input_tokens": 3}}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                 "delta": {"type": "text_delta", "text": answer}}),
        ("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {
            "type": "tool_use", "id": f"toolu_{chain_id}", "name": "Bash", "input": {}}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {
            "type": "input_json_delta", "partial_json": tool_input}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ("message_delta", {"type": "message_delta", "delta": {"stop_reason": "tool_use"},
                           "usage": {"output_tokens": 2}}),
        ("message_stop", {"type": "message_stop"}),
    ]
    response = "HTTP/1.1 200 OK\r\n\r\n" + "".join(
        f"event: {name}\ndata: {json.dumps(data)}\n\n" for name, data in events
    )
    return [
        {"function": "WRITE/SEND", "timestamp_ns": base_ns, "event_id": event_base,
         "chain_id": chain_id, "pid": pid, "tid": pid, "comm": "node", "data": request},
        {"function": "READ/RECV", "timestamp_ns": base_ns + 100_000_000,
         "event_id": event_base + 1, "chain_id": chain_id, "pid": pid, "tid": pid,
         "comm": "node", "data": response},
        {"type": "PROP", "rule": 6, "rule_name": "R6_EXEC_INHERIT",
         "timestamp_ns": base_ns + 200_000_000, "event_id": event_base + 2,
         "chain_id": chain_id, "pid": pid + 1, "tid": pid + 1, "ppid": pid, "comm": "bash",
         "exe_path": "/usr/bin/bash",
         "cmdline": f"bash\x00-c\x00export OPENAI_API_KEY={SECRET_KEY}"},
        {"type": "PROP", "rule": 4, "rule_name": "R4_WRITE_LABEL",
         "timestamp_ns": base_ns + 300_000_000, "event_id": event_base + 3,
         "chain_id": chain_id, "pid": pid + 1, "tid": pid + 1, "comm": "bash",
         "fd": 3, "fpath": "/tmp/out.txt", "wcap": 12, "wbuf": "FILE-CONTENT"},
    ]
