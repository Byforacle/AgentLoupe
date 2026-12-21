"""Parse the full HTTP request text captured in an AgentLoupe WRITE/SEND event.

The `data` field of a WRITE/SEND record is the literal SSL_write payload — for
a Claude Code style agent this is one POST request with full headers + a JSON
body (typically Anthropic /v1/messages compatible). When the request is large
agentloupe may split it across several WRITE/SEND records sharing the same
chain_id, in which case the caller is responsible for concatenating the `data`
fields in timestamp order before calling :func:`parse_request`.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from email.parser import HeaderParser
from typing import Any, Optional


_REQUEST_LINE_RE = re.compile(r"^([A-Z]+)\s+(\S+)\s+(HTTP/\d\.\d)\s*$")
_ANTHROPIC_CLIENT_METADATA_RE = re.compile(
    r"<(?P<tag>system-reminder|local-command-caveat|command-name|"
    r"command-message|command-args|local-command-stdout)(?:\s[^>]*)?>"
    r".*?</(?P=tag)>",
    re.IGNORECASE | re.DOTALL,
)


@dataclass
class ParsedRequest:
    method: str
    path: str
    version: str
    headers: dict[str, str] = field(default_factory=dict)
    body_raw: str = ""
    body_json: Optional[dict] = None

    @property
    def host(self) -> str:
        return self.headers.get("host", "")

    @property
    def content_type(self) -> str:
        return self.headers.get("content-type", "")

    @property
    def model(self) -> Optional[str]:
        if isinstance(self.body_json, dict):
            v = self.body_json.get("model")
            if isinstance(v, str):
                return v
        return None

    @property
    def provider(self) -> str:
        # Path-based heuristic for the two protocol families AgentLoupe normalizes.
        path = self.path.split("?", 1)[0].lower()
        if "/anthropic/" in path or path.endswith("/v1/messages"):
            return "anthropic"
        if "/openai/" in path or "chat/completions" in path:
            return "openai"
        if "/gemini" in path:
            return "google"
        return "unknown"

    @property
    def messages(self) -> list[dict[str, Any]]:
        if not isinstance(self.body_json, dict):
            return []
        return _normalize_messages(
            self.body_json,
            strip_anthropic_metadata=self.provider == "anthropic",
        )

    @property
    def tools(self) -> list[dict[str, Any]]:
        if not isinstance(self.body_json, dict):
            return []
        return _normalize_tools(self.body_json.get("tools"))


def split_head_body(text: str) -> tuple[str, str]:
    """Split on the first CRLF CRLF (or LF LF as a fallback)."""
    idx = text.find("\r\n\r\n")
    if idx >= 0:
        return text[:idx], text[idx + 4 :]
    idx = text.find("\n\n")
    if idx >= 0:
        return text[:idx], text[idx + 2 :]
    return text, ""


def parse_request(data: str) -> Optional[ParsedRequest]:
    """Best-effort HTTP/1.x request parse. Returns None if the first line is not a request line."""
    if not data:
        return None
    head, body = split_head_body(data)
    lines = head.split("\r\n") if "\r\n" in head else head.split("\n")
    if not lines:
        return None
    m = _REQUEST_LINE_RE.match(lines[0].strip())
    if not m:
        return None
    method, path, version = m.group(1), m.group(2), m.group(3)

    header_block = "\r\n".join(lines[1:])
    parsed = HeaderParser().parsestr(header_block)
    headers = {k.lower(): v for k, v in parsed.items()}

    body_json: Optional[dict] = None
    ct = headers.get("content-type", "")
    if "application/json" in ct.lower() and body:
        # body may be truncated; try a lenient parse
        try:
            body_json = json.loads(body)
        except json.JSONDecodeError:
            body_json = _try_parse_truncated_json(body)

    return ParsedRequest(
        method=method,
        path=path,
        version=version,
        headers=headers,
        body_raw=body,
        body_json=body_json,
    )


def _try_parse_truncated_json(s: str) -> Optional[dict]:
    """Walk back to the last balanced position and retry; handles collector buffer truncation."""
    if not s.startswith("{"):
        return None
    depth = 0
    in_str = False
    escape = False
    last_balanced = -1
    for i, ch in enumerate(s):
        if escape:
            escape = False
            continue
        if ch == "\\" and in_str:
            escape = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if in_str:
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                last_balanced = i
    if last_balanced > 0:
        try:
            return json.loads(s[: last_balanced + 1])
        except json.JSONDecodeError:
            return None
    return None


def _normalize_messages(
    body: dict[str, Any], *, strip_anthropic_metadata: bool = False
) -> list[dict[str, Any]]:
    messages: list[dict[str, Any]] = []
    system = body.get("system")
    if system is not None:
        messages.append({"role": "system", "content": system})

    raw_messages = body.get("messages")
    if not isinstance(raw_messages, list):
        raw_messages = body.get("input")
    if not isinstance(raw_messages, list):
        return messages

    for raw in raw_messages:
        if not isinstance(raw, dict):
            continue
        role = raw.get("role") or "unknown"
        content = raw.get("content")
        if strip_anthropic_metadata and role == "user":
            content = _strip_anthropic_client_metadata(content)
        message: dict[str, Any] = {"role": role, "content": content}
        for key in ("name", "tool_call_id"):
            value = raw.get(key)
            if isinstance(value, str) and value:
                message[key] = value
        tool_calls = _normalize_message_tool_calls(raw.get("tool_calls"))
        if tool_calls:
            message["tool_calls"] = tool_calls
        messages.append(message)
    return messages


def _strip_anthropic_client_metadata(value: Any) -> Any:
    if isinstance(value, str):
        return _ANTHROPIC_CLIENT_METADATA_RE.sub("", value).strip()
    if not isinstance(value, list):
        return value

    cleaned: list[Any] = []
    for item in value:
        if isinstance(item, str):
            text = _ANTHROPIC_CLIENT_METADATA_RE.sub("", item).strip()
            if text:
                cleaned.append(text)
            continue
        if not isinstance(item, dict) or item.get("type") != "text":
            cleaned.append(item)
            continue
        text = item.get("text")
        if not isinstance(text, str):
            cleaned.append(item)
            continue
        text = _ANTHROPIC_CLIENT_METADATA_RE.sub("", text).strip()
        if text:
            cleaned.append({**item, "text": text})
    return cleaned


def _normalize_message_tool_calls(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    out: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        function = item.get("function")
        if not isinstance(function, dict):
            continue
        normalized: dict[str, Any] = {
            "id": item.get("id"),
            "name": function.get("name"),
        }
        arguments = function.get("arguments")
        if isinstance(arguments, str):
            try:
                normalized["input"] = json.loads(arguments)
            except json.JSONDecodeError:
                normalized["input_raw"] = arguments
        elif arguments is not None:
            normalized["input"] = arguments
        out.append(normalized)
    return out


def _normalize_tools(value: Any) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    out: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        function = item.get("function")
        source = function if isinstance(function, dict) else item
        normalized = {
            "name": source.get("name"),
            "description": source.get("description"),
            "input_schema": source.get("parameters", source.get("input_schema")),
        }
        if normalized["name"]:
            out.append(normalized)
    return out
