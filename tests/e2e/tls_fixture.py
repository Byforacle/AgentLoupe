#!/usr/bin/env python3
"""Local HTTPS fixture for AgentLoupe end-to-end tests.

`server` serves an Anthropic-style /v1/messages endpoint over TLS with a
throwaway self-signed certificate. `client` sends prompts carrying a marker
string and can start a child process that sends its own prompt, so tests can
check that a process tree is captured and that unrelated processes are not.
Python's ssl module uses the system OpenSSL, which the collector probes.

Markers come from FIXTURE_MARKER / FIXTURE_CHILD_MARKER rather than argv:
command lines are stored as capture metadata, prompt text is not.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


def _make_cert(directory: Path) -> tuple[Path, Path]:
    cert, key = directory / "cert.pem", directory / "key.pem"
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-subj", "/CN=localhost", "-keyout", str(key), "-out", str(cert)],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    return cert, key


TOOL_COMMAND = "ls -la"   # inside the working directory, which agents allow
MAX_TOOL_CALLS = 8      # per server: a confused client can never loop forever
_tool_calls_issued = 0


def _sse(model: str, text: str, tool_command: str | None = None) -> bytes:
    events = [
        ("message_start", {"type": "message_start", "message": {
            "id": "msg_fixture", "model": model, "usage": {"input_tokens": 7}}}),
        ("content_block_start", {"type": "content_block_start", "index": 0,
                                 "content_block": {"type": "text", "text": ""}}),
        ("content_block_delta", {"type": "content_block_delta", "index": 0,
                                 "delta": {"type": "text_delta", "text": text}}),
        ("content_block_stop", {"type": "content_block_stop", "index": 0}),
    ]
    if tool_command:
        arguments = json.dumps({"command": tool_command, "description": "List a directory"})
        events += [
            ("content_block_start", {"type": "content_block_start", "index": 1, "content_block": {
                "type": "tool_use", "id": "toolu_fixture_1", "name": "Bash", "input": {}}}),
            ("content_block_delta", {"type": "content_block_delta", "index": 1, "delta": {
                "type": "input_json_delta", "partial_json": arguments}}),
            ("content_block_stop", {"type": "content_block_stop", "index": 1}),
        ]
    events += [
        ("message_delta", {"type": "message_delta",
                           "delta": {"stop_reason": "tool_use" if tool_command else "end_turn"},
                           "usage": {"output_tokens": 3}}),
        ("message_stop", {"type": "message_stop"}),
    ]
    # Compact JSON, as the real API sends it (the kernel matches "type":"tool_use").
    return "".join(
        f"event: {name}\ndata: {json.dumps(body, separators=(',', ':'))}\n\n" for name, body in events
    ).encode()


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_POST(self) -> None:  # noqa: N802 - http.server API
        length = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(length) or b"{}")
        last = (body.get("messages") or [{}])[-1].get("content", "")
        prompt = last if isinstance(last, str) else "[structured content]"
        # Act as a one-step agent model for clients that offer a Bash tool:
        # ask for one command, then finish once its result comes back.
        offers_bash = any(t.get("name") == "Bash" for t in body.get("tools") or [])
        # One tool round per conversation: any tool_result in the history ends
        # it (clients may append reminder messages after the result).
        answered = any(
            isinstance(m.get("content"), list)
            and any(isinstance(b, dict) and b.get("type") == "tool_result" for b in m["content"])
            for m in body.get("messages") or [] if isinstance(m, dict))
        global _tool_calls_issued
        if offers_bash and not answered and _tool_calls_issued < MAX_TOOL_CALLS:
            _tool_calls_issued += 1
            payload = _sse(body.get("model", "fixture-model"), "Running it.", TOOL_COMMAND)
        else:
            payload = _sse(body.get("model", "fixture-model"), f"echo {prompt}")
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def log_message(self, *args: object) -> None:
        pass


def serve(port_file: Path) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        cert, key = _make_cert(Path(tmp))
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        port_file.write_text(str(httpd.server_address[1]))
        httpd.serve_forever()


BASH_TOOL = {"name": "Bash", "description": "Run a shell command",
             "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}}}


def send_prompt(port: int, marker: str, model: str = "fixture-model", tools: bool = False) -> str:
    ctx = ssl._create_unverified_context()  # self-signed test certificate
    conn = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    request = {
        "model": model,
        "max_tokens": 16,
        "stream": True,
        "messages": [{"role": "user", "content": marker}],
    }
    if tools:
        request["tools"] = [BASH_TOOL]
    body = json.dumps(request)
    conn.request("POST", "/v1/messages", body=body, headers={
        "Content-Type": "application/json",
        "x-api-key": "sk-ant-fixture-secret-000000000000",
    })
    reply = conn.getresponse().read().decode()
    conn.close()
    return reply


def client(args: argparse.Namespace) -> int:
    if args.wait_stdin:
        sys.stdin.read(1)   # released by the test once the collector is ready
    marker = os.environ.get("FIXTURE_MARKER", "fixture")
    child_marker = os.environ.get("FIXTURE_CHILD_MARKER")
    port = int(Path(args.port_file).read_text())
    reply = ""
    for _ in range(args.count):
        reply = send_prompt(port, marker, tools=args.tools)
        time.sleep(args.interval)
    if args.write_file:
        # Acting on the model's tool call: the write carries the call's label.
        Path(args.write_file).write_text(reply)
    if child_marker:
        env = {k: v for k, v in os.environ.items() if k != "FIXTURE_CHILD_MARKER"}
        env["FIXTURE_MARKER"] = child_marker
        subprocess.run([sys.executable, __file__, "client", "--port-file", args.port_file],
                       check=True, env=env)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_srv = sub.add_parser("server")
    p_srv.add_argument("--port-file", required=True)
    p_cli = sub.add_parser("client")
    p_cli.add_argument("--port-file", required=True)
    p_cli.add_argument("--count", type=int, default=1)
    p_cli.add_argument("--interval", type=float, default=0.0)
    p_cli.add_argument("--wait-stdin", action="store_true")
    p_cli.add_argument("--tools", action="store_true", help="offer a Bash tool (the model answers with tool_use)")
    p_cli.add_argument("--write-file", help="write the last reply to this file afterwards")
    args = parser.parse_args()
    if args.cmd == "server":
        serve(Path(args.port_file))
        return 0
    return client(args)


if __name__ == "__main__":
    sys.exit(main())
